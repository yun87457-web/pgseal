package pgconn

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	pgxconn "github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgproto3"
)

func TestDetectProvider(t *testing.T) {
	cases := map[string]string{
		"postgresql://postgres:pw@db.abcdefghijklmnop.supabase.co:5432/postgres":                 ProviderSupabase,
		"postgres://postgres.abcdefghij:pw@aws-0-us-east-1.pooler.supabase.com:6543/postgres":    ProviderSupabase,
		"host=db.abcdefgh.supabase.co port=5432 user=postgres dbname=postgres":                   ProviderSupabase,
		"postgres://u:pw@ep-cool-darkness-123456.us-east-2.aws.neon.tech/neondb?sslmode=require": ProviderNeon,
		"postgres://u:pw@ep-cool-darkness-123456-pooler.us-east-2.aws.neon.tech/neondb":          ProviderNeon,
		"postgres://u:pw@mydb.c9akciq32.us-east-1.rds.amazonaws.com:5432/app":                    ProviderPostgres,
		"postgres://u:pw@localhost:5432/app":                                                     ProviderPostgres,
		"host=10.0.0.5 user=app dbname=app":                                                      ProviderPostgres,
		"postgres://u:supabase.co@localhost/app":                                                 ProviderPostgres, // password must not fool detection
		"postgres://u:pw@[::1]:5432/app":                                                         ProviderPostgres,
	}
	for dsn, want := range cases {
		if got := DetectProvider(dsn); got != want {
			t.Errorf("DetectProvider(%q) = %q, want %q", dsn, got, want)
		}
	}
}

func TestDetectPooler(t *testing.T) {
	cases := []struct {
		host string
		port uint16
		want string
	}{
		{"aws-0-us-east-1.pooler.supabase.com", 6543, "supavisor"},
		{"ep-x-123-pooler.us-east-2.aws.neon.tech", 5432, "neon-pooler"},
		{"ep-x-123.us-east-2.aws.neon.tech", 5432, ""},
		{"pgbouncer.internal", 6432, "pgbouncer"},
		{"localhost", 5432, ""},
	}
	for _, c := range cases {
		if got := DetectPooler(c.host, c.port); got != c.want {
			t.Errorf("DetectPooler(%q,%d)=%q want %q", c.host, c.port, got, c.want)
		}
	}
}

func TestRewriteSupabasePooler(t *testing.T) {
	out, ok := RewriteSupabasePooler("postgresql://postgres:s3cr%40t@db.abcdefghijklmnop.supabase.co:5432/postgres?sslmode=require")
	if !ok {
		t.Fatal("expected rewrite")
	}
	cfg, err := pgx.ParseConfig(out)
	if err != nil {
		t.Fatalf("rewritten DSN does not parse: %v", err)
	}
	if cfg.Host != "aws-0-us-east-1.pooler.supabase.com" || cfg.Port != 6543 {
		t.Errorf("host/port = %s:%d", cfg.Host, cfg.Port)
	}
	if cfg.User != "postgres.abcdefghijklmnop" {
		t.Errorf("user = %q", cfg.User)
	}
	if cfg.Password != "s3cr@t" {
		t.Errorf("password not preserved")
	}
	if cfg.Database != "postgres" {
		t.Errorf("db = %q", cfg.Database)
	}

	kv, ok := RewriteSupabasePooler("host=db.abcdefgh.supabase.co port=5432 user=postgres password=x dbname=postgres")
	if !ok {
		t.Fatal("expected kv rewrite")
	}
	cfg, err = pgx.ParseConfig(kv)
	if err != nil {
		t.Fatalf("kv parse: %v", err)
	}
	if cfg.Host != "aws-0-us-east-1.pooler.supabase.com" || cfg.Port != 6543 || cfg.User != "postgres.abcdefgh" {
		t.Errorf("kv rewrite wrong: %s:%d user=%s", cfg.Host, cfg.Port, cfg.User)
	}

	// Already-pooled user is not double-suffixed.
	out, ok = RewriteSupabasePooler("postgres://postgres.ref1:pw@db.ref1.supabase.co:5432/postgres")
	if !ok || !strings.Contains(out, "postgres.ref1:") || strings.Contains(out, "ref1.ref1") {
		t.Errorf("unexpected: %s", out)
	}

	for _, dsn := range []string{
		"postgres://u:pw@aws-0-us-east-1.pooler.supabase.com:6543/postgres",
		"postgres://u:pw@ep-x.neon.tech/db",
		"host=localhost user=x",
	} {
		if got, ok := RewriteSupabasePooler(dsn); ok || got != dsn {
			t.Errorf("unexpected rewrite of %q -> %q", dsn, got)
		}
	}
}

func TestRoleSQLHygiene(t *testing.T) {
	sql := RoleSQL("pgseal_ro", "app")
	for _, must := range []string{
		`CREATE ROLE "pgseal_ro" WITH LOGIN`,
		"NOSUPERUSER", "NOCREATEDB", "NOCREATEROLE", "NOREPLICATION", "NOBYPASSRLS", "NOINHERIT", "CONNECTION LIMIT 2;",
		`GRANT CONNECT ON DATABASE "app" TO "pgseal_ro";`,
		`ALTER ROLE "pgseal_ro" SET default_transaction_read_only = on;`,
		`ALTER ROLE "pgseal_ro" SET statement_timeout = '3s';`,
		`ALTER ROLE "pgseal_ro" SET lock_timeout = '200ms';`,
	} {
		if !strings.Contains(sql, must) {
			t.Errorf("RoleSQL missing %q\n%s", must, sql)
		}
	}
	upper := strings.ToUpper(sql)
	for _, bad := range []string{"GRANT SELECT", "GRANT ALL", "GRANT USAGE", "PG_READ_ALL_DATA", "PG_MONITOR", "GRANT POSTGRES", " SUPERUSER", " BYPASSRLS", "OPTIONS="} {
		if strings.Contains(upper, bad) {
			t.Errorf("RoleSQL contains forbidden %q", bad)
		}
	}
	// Identifier injection is neutralized by quoting.
	evil := RoleSQL(`x"; DROP DATABASE prod; --`, `d"b`)
	if !strings.Contains(evil, `"x""; DROP DATABASE prod; --"`) || !strings.Contains(evil, `"d""b"`) {
		t.Errorf("identifiers not quoted:\n%s", evil)
	}
	if def := RoleSQL("", ""); !strings.Contains(def, `"pgseal_ro"`) || !strings.Contains(def, `DATABASE "postgres"`) {
		t.Errorf("defaults not applied:\n%s", def)
	}
}

func TestBuildConfigSimpleProtocol(t *testing.T) {
	cfg, budget, err := buildConfig("postgres://u:pw@localhost:5432/app?sslmode=disable", Options{})
	if err != nil {
		t.Fatal(err)
	}
	if cfg.DefaultQueryExecMode != pgx.QueryExecModeSimpleProtocol {
		t.Errorf("exec mode = %v, want simple protocol", cfg.DefaultQueryExecMode)
	}
	if cfg.StatementCacheCapacity != 0 || cfg.DescriptionCacheCapacity != 0 {
		t.Errorf("caches not disabled: %d/%d", cfg.StatementCacheCapacity, cfg.DescriptionCacheCapacity)
	}
	if _, ok := cfg.RuntimeParams["options"]; ok {
		t.Error("startup options param must never be sent (poolers reject it)")
	}
	for k, v := range cfg.RuntimeParams {
		if strings.Contains(v, "default_transaction_read_only") {
			t.Errorf("runtime param %s=%s injects read-only startup option", k, v)
		}
	}
	if budget != defaultConnectTimeout {
		t.Errorf("budget = %v", budget)
	}
	_, nb, err := buildConfig("postgres://u:pw@ep-x-1.us-east-2.aws.neon.tech/db", Options{})
	if err != nil || nb != defaultNeonConnectTimeout {
		t.Errorf("neon budget = %v err=%v", nb, err)
	}
	_, ob, _ := buildConfig("postgres://u:pw@ep-x-1.us-east-2.aws.neon.tech/db", Options{ConnectTimeout: 3 * time.Second})
	if ob != 3*time.Second {
		t.Errorf("explicit budget = %v", ob)
	}
	if _, _, err := buildConfig("postgres://u:hunter2@host:notaport/db", Options{}); err == nil || strings.Contains(err.Error(), "hunter2") {
		t.Errorf("parse error must not leak DSN: %v", err)
	}
}

func TestIsRetryable(t *testing.T) {
	auth := &pgxconn.PgError{Code: "28P01", Message: "password authentication failed"}
	if isRetryable(auth) || isRetryable(fmt.Errorf("wrap: %w", auth)) || !IsAuthError(fmt.Errorf("x: %w", auth)) {
		t.Error("28P01 must never be retryable")
	}
	if isRetryable(&pgxconn.PgError{Code: "28000"}) {
		t.Error("28000 must never be retryable")
	}
	if isRetryable(errors.Join(errors.New("a"), auth, syscall.ECONNREFUSED)) {
		t.Error("joined error containing auth failure must not be retried")
	}
	for _, e := range []error{
		&pgxconn.PgError{Code: "57P03"},
		&pgxconn.PgError{Code: "53300"},
		fmt.Errorf("dial: %w", syscall.ECONNREFUSED),
		context.DeadlineExceeded,
	} {
		if !isRetryable(e) {
			t.Errorf("%v should be retryable", e)
		}
	}
	for _, e := range []error{&pgxconn.PgError{Code: "3D000"}, context.Canceled, errors.New("tls: bad certificate")} {
		if isRetryable(e) {
			t.Errorf("%v should not be retryable", e)
		}
	}
}

// fakeServer speaks just enough of the Postgres v3 protocol to fail or accept startup.
type fakeServer struct {
	ln       net.Listener
	attempts atomic.Int32
	failWith func(n int32) *pgproto3.ErrorResponse // nil response => accept
}

func newFakeServer(t *testing.T, failWith func(n int32) *pgproto3.ErrorResponse) *fakeServer {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	fs := &fakeServer{ln: ln, failWith: failWith}
	go fs.serve()
	t.Cleanup(func() { _ = ln.Close() })
	return fs
}

func (fs *fakeServer) serve() {
	for {
		c, err := fs.ln.Accept()
		if err != nil {
			return
		}
		n := fs.attempts.Add(1)
		go func(c net.Conn, n int32) {
			defer c.Close()
			_ = c.SetDeadline(time.Now().Add(5 * time.Second))
			be := pgproto3.NewBackend(c, c)
			msg, err := be.ReceiveStartupMessage()
			if err != nil {
				return
			}
			if _, ok := msg.(*pgproto3.StartupMessage); !ok {
				return
			}
			if er := fs.failWith(n); er != nil {
				be.Send(er)
				_ = be.Flush()
				return
			}
			be.Send(&pgproto3.AuthenticationOk{})
			be.Send(&pgproto3.ParameterStatus{Name: "server_version", Value: "16.4"})
			be.Send(&pgproto3.ParameterStatus{Name: "standard_conforming_strings", Value: "on"})
			be.Send(&pgproto3.ParameterStatus{Name: "client_encoding", Value: "UTF8"})
			be.Send(&pgproto3.BackendKeyData{ProcessID: 1, SecretKey: []byte{0, 0, 0, 1}})
			be.Send(&pgproto3.ReadyForQuery{TxStatus: 'I'})
			_ = be.Flush()
			for {
				m, err := be.Receive()
				if err != nil {
					return
				}
				if _, ok := m.(*pgproto3.Terminate); ok {
					return
				}
			}
		}(c, n)
	}
}

func (fs *fakeServer) dsn() string {
	return fmt.Sprintf("postgres://pgseal_ro:wrong@%s/postgres?sslmode=disable", fs.ln.Addr().String())
}

func shrinkBackoff(t *testing.T) {
	ob, oc := backoffBase, backoffCap
	backoffBase, backoffCap = 5*time.Millisecond, 20*time.Millisecond
	t.Cleanup(func() { backoffBase, backoffCap = ob, oc })
}

func TestOpenAuthErrorNeverRetried(t *testing.T) {
	shrinkBackoff(t)
	fs := newFakeServer(t, func(int32) *pgproto3.ErrorResponse {
		return &pgproto3.ErrorResponse{Severity: "FATAL", Code: "28P01", Message: "password authentication failed for user \"pgseal_ro\""}
	})
	_, err := Open(context.Background(), fs.dsn(), Options{ConnectTimeout: 3 * time.Second, MaxRetries: 5})
	if err == nil {
		t.Fatal("expected auth error")
	}
	if !IsAuthError(err) {
		t.Fatalf("expected 28P01 auth error, got %v", err)
	}
	time.Sleep(50 * time.Millisecond)
	if n := fs.attempts.Load(); n != 1 {
		t.Fatalf("auth failure was retried: %d attempts", n)
	}
}

func TestOpenRetriesStartingUp(t *testing.T) {
	shrinkBackoff(t)
	fs := newFakeServer(t, func(n int32) *pgproto3.ErrorResponse {
		if n <= 2 {
			return &pgproto3.ErrorResponse{Severity: "FATAL", Code: "57P03", Message: "the database system is starting up"}
		}
		return nil
	})
	conn, err := Open(context.Background(), fs.dsn(), Options{ConnectTimeout: 5 * time.Second})
	if err != nil {
		t.Fatalf("expected success after retries: %v", err)
	}
	defer conn.Close(context.Background())
	if n := fs.attempts.Load(); n != 3 {
		t.Fatalf("attempts = %d, want 3", n)
	}
	if conn.Config().DefaultQueryExecMode != pgx.QueryExecModeSimpleProtocol {
		t.Error("live connection not in simple protocol mode")
	}
}

func TestOpenRespectsMaxRetries(t *testing.T) {
	shrinkBackoff(t)
	fs := newFakeServer(t, func(int32) *pgproto3.ErrorResponse {
		return &pgproto3.ErrorResponse{Severity: "FATAL", Code: "57P03", Message: "starting up"}
	})
	_, err := Open(context.Background(), fs.dsn(), Options{ConnectTimeout: 5 * time.Second, MaxRetries: -1})
	if err == nil {
		t.Fatal("expected error")
	}
	time.Sleep(50 * time.Millisecond)
	if n := fs.attempts.Load(); n != 1 {
		t.Fatalf("attempts = %d, want 1 with retries disabled", n)
	}
}

func TestOpenConnRefusedBoundedByBudget(t *testing.T) {
	shrinkBackoff(t)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()
	start := time.Now()
	_, err = Open(context.Background(), "postgres://u:pw@"+addr+"/db?sslmode=disable", Options{ConnectTimeout: 400 * time.Millisecond, MaxRetries: 100})
	if err == nil {
		t.Fatal("expected error")
	}
	if el := time.Since(start); el > 2*time.Second {
		t.Fatalf("retry loop exceeded budget: %v", el)
	}
}

func TestIsNeonComputeIdle(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer key" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		if strings.HasSuffix(r.URL.Path, "/endpoints/ep-idle") {
			_, _ = w.Write([]byte(`{"endpoint":{"current_state":"idle"}}`))
			return
		}
		_, _ = w.Write([]byte(`{"endpoint":{"current_state":"active"}}`))
	}))
	defer srv.Close()
	old := neonAPIBase
	neonAPIBase = srv.URL
	defer func() { neonAPIBase = old }()

	idle, err := IsNeonComputeIdle(context.Background(), "key", "proj", "ep-idle")
	if err != nil || !idle {
		t.Errorf("idle=%v err=%v", idle, err)
	}
	idle, err = IsNeonComputeIdle(context.Background(), "key", "proj", "ep-live")
	if err != nil || idle {
		t.Errorf("active: idle=%v err=%v", idle, err)
	}
	if _, err := IsNeonComputeIdle(context.Background(), "bad", "proj", "ep"); err == nil || strings.Contains(err.Error(), "bad") {
		t.Errorf("expected sanitized HTTP error, got %v", err)
	}
	if _, err := IsNeonComputeIdle(context.Background(), "", "p", "e"); err == nil {
		t.Error("expected validation error")
	}
}
