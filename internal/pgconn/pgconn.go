// Package pgconn opens PgBouncer/Supavisor/Neon-safe, least-privilege Postgres
// connections for pgseal catalog capture.
//
// Every connection uses the simple query protocol with statement/description
// caches disabled, so it works behind transaction-mode poolers. No startup
// "options=-c ..." parameters are ever injected (PgBouncer and Supavisor reject
// them); read-only enforcement lives in the role (see RoleSQL) and in the
// per-capture READ ONLY transaction.
package pgconn

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/jackc/pgx/v5"
	pgxconn "github.com/jackc/pgx/v5/pgconn"
)

// Provider identifiers returned by DetectProvider.
const (
	ProviderSupabase = "supabase"
	ProviderNeon     = "neon"
	ProviderPostgres = "postgres"
)

const (
	defaultConnectTimeout     = 10 * time.Second
	defaultNeonConnectTimeout = 30 * time.Second
	defaultMaxRetries         = 4
	supabasePoolerHost        = "aws-0-us-east-1.pooler.supabase.com"
	supabasePoolerPort        = "6543"
	defaultRoleName           = "pgseal_ro"
	defaultDatabase           = "postgres"
)

// Backoff tuning (package vars so tests can shrink them).
var (
	backoffBase = 250 * time.Millisecond
	backoffCap  = 3 * time.Second
)

// Options controls connection establishment.
type Options struct {
	// ConnectTimeout is the total budget for all connection attempts.
	// Zero means: DSN connect_timeout if set, else 10s (30s for Neon cold starts).
	ConnectTimeout time.Duration
	// StatementTimeout / LockTimeout are informational defaults surfaced to callers;
	// they are applied with SET LOCAL inside the capture transaction (never as
	// startup parameters, which transaction poolers reject).
	StatementTimeout time.Duration
	LockTimeout      time.Duration
	// MaxRetries bounds retries of transient errors. Zero means the default (4);
	// a negative value disables retries.
	MaxRetries int
}

var (
	reSupabaseDirect = regexp.MustCompile(`^db\.([a-z0-9]+)\.supabase\.co$`)
	reKVHost         = regexp.MustCompile(`(?i)(^|\s)host\s*=\s*('[^']*'|\S+)`)
	reKVPort         = regexp.MustCompile(`(?i)(^|\s)port\s*=\s*('[^']*'|\S+)`)
	reKVUser         = regexp.MustCompile(`(?i)(^|\s)user\s*=\s*('[^']*'|\S+)`)
)

// hostsOf extracts lowercased host names from a URL or keyword/value DSN.
func hostsOf(dsn string) []string {
	dsn = strings.TrimSpace(dsn)
	var raw string
	if u, err := url.Parse(dsn); err == nil && (u.Scheme == "postgres" || u.Scheme == "postgresql") {
		raw = u.Host
		if raw == "" {
			raw = u.Query().Get("host")
		}
	} else if m := reKVHost.FindStringSubmatch(dsn); m != nil {
		raw = strings.Trim(m[2], "'")
	} else {
		raw = dsn
	}
	var out []string
	for _, h := range strings.Split(raw, ",") {
		h = strings.TrimSpace(strings.ToLower(h))
		if host, _, err := net.SplitHostPort(h); err == nil {
			h = host
		}
		h = strings.Trim(h, "[]")
		if h != "" {
			out = append(out, h)
		}
	}
	return out
}

// DetectProvider classifies a DSN (or bare host) as "supabase", "neon" or "postgres".
func DetectProvider(dsn string) string {
	for _, h := range hostsOf(dsn) {
		switch {
		case strings.HasSuffix(h, ".supabase.co") || strings.HasSuffix(h, ".supabase.com"):
			return ProviderSupabase
		case strings.HasSuffix(h, ".neon.tech") || strings.HasSuffix(h, ".neon.build"):
			return ProviderNeon
		}
	}
	return ProviderPostgres
}

// DetectPooler reports which transaction pooler a host/port most likely points at:
// "supavisor", "neon-pooler", "pgbouncer" or "" (direct).
func DetectPooler(host string, port uint16) string {
	h := strings.ToLower(strings.TrimSpace(host))
	switch {
	case strings.HasSuffix(h, ".pooler.supabase.com") || (strings.HasSuffix(h, ".supabase.co") && port == 6543):
		return "supavisor"
	case strings.HasSuffix(h, ".neon.tech") && strings.Contains(strings.SplitN(h, ".", 2)[0], "-pooler"):
		return "neon-pooler"
	case port == 6432 || port == 6543:
		return "pgbouncer"
	}
	return ""
}

// RewriteSupabasePooler detects the IPv6-only direct host db.<ref>.supabase.co and
// rewrites the DSN to the IPv4-reachable Supavisor transaction pooler
// (aws-0-us-east-1.pooler.supabase.com:6543, user "<user>.<ref>").
// The region is a default suggestion; confirm it in the Supabase dashboard
// (Project Settings → Database → Connection pooling). Returns (dsn, false) when
// the DSN is not a Supabase direct host.
func RewriteSupabasePooler(dsn string) (string, bool) {
	trimmed := strings.TrimSpace(dsn)
	if u, err := url.Parse(trimmed); err == nil && (u.Scheme == "postgres" || u.Scheme == "postgresql") {
		m := reSupabaseDirect.FindStringSubmatch(strings.ToLower(u.Hostname()))
		if m == nil {
			return dsn, false
		}
		ref := m[1]
		u.Host = supabasePoolerHost + ":" + supabasePoolerPort
		user := "postgres"
		if u.User != nil && u.User.Username() != "" {
			user = u.User.Username()
		}
		if !strings.Contains(user, ".") {
			user = user + "." + ref
		}
		if u.User != nil {
			if pw, ok := u.User.Password(); ok {
				u.User = url.UserPassword(user, pw)
			} else {
				u.User = url.User(user)
			}
		} else {
			u.User = url.User(user)
		}
		return u.String(), true
	}

	m := reKVHost.FindStringSubmatch(trimmed)
	if m == nil {
		return dsn, false
	}
	hm := reSupabaseDirect.FindStringSubmatch(strings.ToLower(strings.Trim(m[2], "'")))
	if hm == nil {
		return dsn, false
	}
	ref := hm[1]
	out := reKVHost.ReplaceAllString(trimmed, "${1}host="+supabasePoolerHost)
	if reKVPort.MatchString(out) {
		out = reKVPort.ReplaceAllString(out, "${1}port="+supabasePoolerPort)
	} else {
		out += " port=" + supabasePoolerPort
	}
	if um := reKVUser.FindStringSubmatch(out); um != nil {
		user := strings.Trim(um[2], "'")
		if !strings.Contains(user, ".") {
			user = user + "." + ref
		}
		out = reKVUser.ReplaceAllString(out, "${1}user="+user)
	} else {
		out += " user=postgres." + ref
	}
	return out, true
}

func quoteIdent(s string) string {
	return `"` + strings.ReplaceAll(s, `"`, `""`) + `"`
}

// RoleSQL returns the zero-data-access, least-privilege role DDL that an admin
// runs once. The role can read pg_catalog/pg_stat_* (visible to every role) but
// is granted SELECT on no user table.
func RoleSQL(role, db string) string {
	role = strings.TrimSpace(role)
	if role == "" {
		role = defaultRoleName
	}
	db = strings.TrimSpace(db)
	if db == "" {
		db = defaultDatabase
	}
	r := quoteIdent(role)
	var b strings.Builder
	b.WriteString("-- pgseal least-privilege role: catalog metadata only, zero user-table SELECT.\n")
	b.WriteString("-- Replace the password placeholder with a strong random secret before running.\n")
	fmt.Fprintf(&b, "CREATE ROLE %s WITH LOGIN PASSWORD 'CHANGE_ME_STRONG_RANDOM' NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS NOINHERIT CONNECTION LIMIT 2;\n", r)
	fmt.Fprintf(&b, "GRANT CONNECT ON DATABASE %s TO %s;\n", quoteIdent(db), r)
	fmt.Fprintf(&b, "ALTER ROLE %s SET default_transaction_read_only = on;\n", r)
	fmt.Fprintf(&b, "ALTER ROLE %s SET statement_timeout = '3s';\n", r)
	fmt.Fprintf(&b, "ALTER ROLE %s SET lock_timeout = '200ms';\n", r)
	return b.String()
}

// buildConfig parses the DSN into a pooler-safe pgx config and returns the total
// connect budget.
func buildConfig(dsn string, opts Options) (*pgx.ConnConfig, time.Duration, error) {
	cfg, err := pgx.ParseConfig(dsn)
	if err != nil {
		// pgx parse errors may echo the connection string; never wrap the DSN itself.
		return nil, 0, errors.New("pgseal: invalid connection string (check DSN syntax)")
	}
	cfg.DefaultQueryExecMode = pgx.QueryExecModeSimpleProtocol
	cfg.StatementCacheCapacity = 0
	cfg.DescriptionCacheCapacity = 0
	if cfg.RuntimeParams == nil {
		cfg.RuntimeParams = map[string]string{}
	}
	// Never inject startup "options": transaction poolers reject them.
	delete(cfg.RuntimeParams, "options")
	if _, ok := cfg.RuntimeParams["application_name"]; !ok {
		cfg.RuntimeParams["application_name"] = "pgseal"
	}

	budget := opts.ConnectTimeout
	if budget <= 0 {
		budget = cfg.ConnectTimeout
	}
	if budget <= 0 {
		budget = defaultConnectTimeout
		if DetectProvider(dsn) == ProviderNeon {
			budget = defaultNeonConnectTimeout
		}
	}
	cfg.ConnectTimeout = budget
	return cfg, budget, nil
}

// IsAuthError reports whether err is a Postgres authentication failure
// (28P01 invalid_password, 28000 invalid_authorization_specification).
func IsAuthError(err error) bool {
	var pe *pgxconn.PgError
	if errors.As(err, &pe) {
		return pe.Code == "28P01" || pe.Code == "28000"
	}
	return false
}

// isRetryable classifies transient startup/network errors. Auth errors are never retryable.
func isRetryable(err error) bool {
	if err == nil || IsAuthError(err) {
		return false
	}
	if errors.Is(err, context.Canceled) {
		return false
	}
	var pe *pgxconn.PgError
	if errors.As(err, &pe) {
		switch pe.Code {
		case "57P03", // cannot_connect_now (starting up / recovery)
			"53300",                   // too_many_connections
			"08000", "08001", "08006": // connection exceptions
			return true
		}
		return false
	}
	if errors.Is(err, syscall.ECONNREFUSED) || errors.Is(err, syscall.ECONNRESET) ||
		errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) ||
		errors.Is(err, context.DeadlineExceeded) {
		return true
	}
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		return true
	}
	var de *net.DNSError
	if errors.As(err, &de) && (de.IsTemporary || de.IsTimeout) {
		return true
	}
	return false
}

func backoff(attempt int) time.Duration {
	d := backoffBase << uint(attempt)
	if d <= 0 || d > backoffCap {
		d = backoffCap
	}
	// Equal jitter: [d/2, d).
	half := d / 2
	return half + time.Duration(rand.Int64N(int64(half)+1))
}

// Open connects with simple protocol, no statement cache, and jittered retries of
// transient errors bounded by the connect budget. Authentication errors
// (28P01/28000) are returned immediately and never retried.
func Open(ctx context.Context, dsn string, opts Options) (*pgx.Conn, error) {
	cfg, budget, err := buildConfig(dsn, opts)
	if err != nil {
		return nil, err
	}
	maxRetries := opts.MaxRetries
	if maxRetries == 0 {
		maxRetries = defaultMaxRetries
	}
	if maxRetries < 0 {
		maxRetries = 0
	}

	deadline := time.Now().Add(budget)
	var lastErr error
	for attempt := 0; ; attempt++ {
		remaining := time.Until(deadline)
		if remaining <= 0 {
			break
		}
		actx, cancel := context.WithTimeout(ctx, remaining)
		conn, cerr := pgx.ConnectConfig(actx, cfg)
		cancel()
		if cerr == nil {
			return conn, nil
		}
		lastErr = cerr
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		if IsAuthError(cerr) {
			return nil, fmt.Errorf("pgseal: authentication failed (not retried): %w", cerr)
		}
		if !isRetryable(cerr) || attempt >= maxRetries {
			break
		}
		wait := backoff(attempt)
		if left := time.Until(deadline); wait > left {
			if left <= 0 {
				break
			}
			wait = left
		}
		t := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			t.Stop()
			return nil, ctx.Err()
		case <-t.C:
		}
	}
	if lastErr == nil {
		lastErr = context.DeadlineExceeded
	}
	return nil, fmt.Errorf("pgseal: connect failed after %s: %w", budget, lastErr)
}

// neonAPIBase is overridable in tests.
var neonAPIBase = "https://console.neon.tech/api/v2"

// IsNeonComputeIdle asks the Neon API whether the endpoint compute is suspended
// ("idle"), so callers can explain a slow cold-start connect. Uses a 5s timeout.
func IsNeonComputeIdle(ctx context.Context, apiKey, projectID, endpointID string) (bool, error) {
	if apiKey == "" || projectID == "" || endpointID == "" {
		return false, errors.New("pgseal: neon api key, project id and endpoint id are required")
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	u := neonAPIBase + "/projects/" + url.PathEscape(projectID) + "/endpoints/" + url.PathEscape(endpointID)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return false, errors.New("pgseal: build neon api request failed")
	}
	req.Header.Set("Authorization", "Bearer "+apiKey)
	req.Header.Set("Accept", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		var ue *url.Error
		if errors.As(err, &ue) {
			err = ue.Err // never leak URL
		}
		return false, fmt.Errorf("pgseal: neon api request failed: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<16))
		return false, errors.New("pgseal: neon api returned HTTP " + strconv.Itoa(resp.StatusCode))
	}
	var body struct {
		Endpoint struct {
			CurrentState string `json:"current_state"`
		} `json:"endpoint"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&body); err != nil {
		return false, fmt.Errorf("pgseal: decode neon api response: %w", err)
	}
	return body.Endpoint.CurrentState == "idle", nil
}
