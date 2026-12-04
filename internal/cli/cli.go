package cli

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/yun87457-web/pgseal/internal/catalog"
	"github.com/yun87457-web/pgseal/internal/diff"
	"github.com/yun87457-web/pgseal/internal/fresh"
	"github.com/yun87457-web/pgseal/internal/model"
	"github.com/yun87457-web/pgseal/internal/notify"
	"github.com/yun87457-web/pgseal/internal/pgconn"
	"github.com/yun87457-web/pgseal/internal/redact"
	"github.com/yun87457-web/pgseal/internal/report"
	"github.com/yun87457-web/pgseal/internal/rls"
	"github.com/yun87457-web/pgseal/internal/sqlcheck"
)

// Build metadata injected via -ldflags.
var (
	Version = "dev"
	Commit  = "none"
	Date    = "unknown"
)

const (
	ExitOK        = 0
	ExitError     = 1
	ExitDrift     = 2
	ExitFreshness = 3
)

// Deps holds injectable side-effecting dependencies for deterministic CLI testing.
type Deps struct {
	Capture func(ctx context.Context, dsn string, pgOpts pgconn.Options, catOpts catalog.Options) (*model.Snapshot, *model.StatsSample, error)
	Doctor  func(ctx context.Context, dsn string, pgOpts pgconn.Options, catOpts catalog.Options) (model.Attestation, error)
	Notify  func(ctx context.Context, webhookURL string, payload []byte, opts notify.Options) error
	Now     func() time.Time
}

// DefaultDeps returns production runtime dependencies.
func DefaultDeps() Deps {
	return Deps{
		Capture: func(ctx context.Context, dsn string, pgOpts pgconn.Options, catOpts catalog.Options) (*model.Snapshot, *model.StatsSample, error) {
			conn, err := pgconn.Open(ctx, dsn, pgOpts)
			if err != nil {
				return nil, nil, err
			}
			defer conn.Close(ctx)
			return catalog.Capture(ctx, conn, catOpts)
		},
		Doctor: func(ctx context.Context, dsn string, pgOpts pgconn.Options, catOpts catalog.Options) (model.Attestation, error) {
			conn, err := pgconn.Open(ctx, dsn, pgOpts)
			if err != nil {
				return model.Attestation{}, err
			}
			defer conn.Close(ctx)
			return catalog.Doctor(ctx, conn, catOpts)
		},
		Notify: notify.SendWebhook,
		Now:    time.Now,
	}
}

type commonFlags struct {
	dsn            string
	dsnFile        string
	out            string
	baseline       string
	live           bool
	failOn         string
	perspective    string
	format         string
	includeSchemas string
	excludeSchemas string
	ignoreTables   string
	state          string
	tz             string
	maxStaleness   time.Duration
	connectTimeout time.Duration
	notifySlack    string
	strictNotify   bool
	redactLiterals bool
	label          string
	quiet          bool
	role           string
	db             string
	allowEmpty     bool
	allowShrink    bool
}

// ComputeExitCode enforces frozen exit-code precedence: 1 > 2 > 3 > 0.
func ComputeExitCode(opErr bool, findings []model.Finding, failOn string) int {
	if opErr {
		return ExitError
	}
	failOn = strings.ToLower(strings.TrimSpace(failOn))
	if failOn == "" {
		failOn = "breaking"
	}
	if failOn == "never" {
		return ExitOK
	}

	threshold := model.SeverityBreaking.Rank()
	if failOn == "warn" {
		threshold = model.SeverityWarn.Rank()
	}

	hasDrift := false
	hasFresh := false
	for _, f := range findings {
		isFresh := strings.HasPrefix(f.RuleID, "FRESH-")
		if isFresh {
			// Freshness breaches (including TRUNCATE_SUSPECTED) map to exit code 3.
			if f.Severity.Rank() >= threshold || strings.Contains(strings.ToUpper(f.Kind), "TRUNCATE") || f.Severity == model.SeverityBreaking {
				hasFresh = true
			}
			continue
		}
		if f.Severity.Rank() >= threshold {
			hasDrift = true
		}
	}

	if hasDrift {
		return ExitDrift
	}
	if hasFresh {
		return ExitFreshness
	}
	return ExitOK
}

// Main executes the pgseal CLI and returns the process exit code (0/1/2/3).
func Main(args []string, env map[string]string, stdin io.Reader, stdout, stderr io.Writer, deps Deps) int {
	if deps.Now == nil {
		deps.Now = time.Now
	}
	if deps.Notify == nil {
		deps.Notify = notify.SendWebhook
	}
	if env == nil {
		env = map[string]string{}
	}

	reg := redact.NewRegistry()
	if v := env["DATABASE_URL"]; v != "" {
		reg.RegisterDSN(v)
	}
	if v := env["PGSEAL_DSN"]; v != "" {
		reg.RegisterDSN(v)
	}
	if v := env["PGSEAL_SLACK_WEBHOOK"]; v != "" {
		reg.Register(v)
	}

	redOut := redact.NewWriter(stdout, reg)
	redErr := redact.NewWriter(stderr, reg)

	if len(args) == 0 {
		printUsage(redOut)
		return ExitOK
	}

	cmd := args[0]
	switch cmd {
	case "help", "-h", "--help":
		printUsage(redOut)
		return ExitOK
	case "version", "-v", "--version":
		fmt.Fprintf(redOut, "pgseal %s (commit=%s, date=%s)\n", Version, Commit, Date)
		return ExitOK
	}

	fs := flag.NewFlagSet("pgseal "+cmd, flag.ContinueOnError)
	fs.SetOutput(redErr)
	cfg := bindFlags(fs)

	if err := fs.Parse(reorderFlagArgs(fs, args[1:])); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return ExitOK
		}
		return ExitError
	}

	// Track whether --connect-timeout was explicitly passed.
	connectTimeoutExplicit := false
	fs.Visit(func(f *flag.Flag) {
		if f.Name == "connect-timeout" {
			connectTimeoutExplicit = true
		}
	})

	// Validate enums early.
	if err := validateFailOn(cfg.failOn); err != nil {
		fmt.Fprintf(redErr, "error: %v\n", err)
		return ExitError
	}
	persp, err := parsePerspective(cfg.perspective)
	if err != nil {
		fmt.Fprintf(redErr, "error: %v\n", err)
		return ExitError
	}
	fmtType, err := report.ParseFormat(cfg.format)
	if err != nil {
		fmt.Fprintf(redErr, "error: %v\n", err)
		return ExitError
	}

	// Resolve secrets & emit GitHub Actions ::add-mask:: ONLY when GITHUB_ACTIONS=true.
	dsn, err := resolveDSN(*cfg, env)
	if err != nil {
		fmt.Fprintf(redErr, "error: %s\n", reg.SanitizeError(err))
		return ExitError
	}
	webhookURL := strings.TrimSpace(cfg.notifySlack)
	if webhookURL == "" {
		webhookURL = strings.TrimSpace(env["PGSEAL_SLACK_WEBHOOK"])
	}

	isGHA := strings.EqualFold(env["GITHUB_ACTIONS"], "true")
	if dsn != "" {
		if isGHA {
			// Emit ::add-mask:: to stderr ONLY so redirected stdout (JSON/MD reports & PR comments)
			// never receives raw secrets or corrupted output.
			emitGHAAddMask(stderr, dsn)
			if pw := extractDSNPassword(dsn); pw != "" {
				emitGHAAddMask(stderr, pw)
			}
		}
		reg.RegisterDSN(dsn)
	}
	if webhookURL != "" {
		if isGHA {
			emitGHAAddMask(stderr, webhookURL)
		}
		reg.Register(webhookURL)
	}

	// Connect timeout defaults: 10s, auto 30s for Neon hosts unless explicitly set.
	connTimeout := cfg.connectTimeout
	if !connectTimeoutExplicit {
		if pgconn.DetectProvider(dsn) == "neon" {
			connTimeout = 30 * time.Second
		} else {
			connTimeout = 10 * time.Second
		}
	}

	pgOpts := pgconn.Options{
		ConnectTimeout:   connTimeout,
		StatementTimeout: 3 * time.Second,
		LockTimeout:      200 * time.Millisecond,
		MaxRetries:       3,
	}
	catOpts := catalog.Options{
		IncludeSchemas: splitCSV(cfg.includeSchemas),
		ExcludeSchemas: splitCSV(cfg.excludeSchemas),
		Label:          cfg.label,
	}
	ignoreTables := splitCSV(cfg.ignoreTables)
	exposedSchemas := splitCSV(cfg.includeSchemas)
	if len(exposedSchemas) == 0 {
		exposedSchemas = []string{"public"}
	}

	ctx := context.Background()
	posArgs := fs.Args()

	switch cmd {
	case "init":
		role := cfg.role
		if role == "" {
			role = "pgseal_ro"
		}
		db := cfg.db
		if db == "" {
			db = "postgres"
		}
		fmt.Fprintln(redOut, pgconn.RoleSQL(role, db))
		return ExitOK

	case "doctor":
		if dsn == "" {
			fmt.Fprintln(redErr, "error: doctor requires --dsn, --dsn-file, or DATABASE_URL")
			return ExitError
		}
		if suggested, ok := pgconn.RewriteSupabasePooler(dsn); ok && !cfg.quiet {
			fmt.Fprintf(redErr, "hint: detected IPv6-only Supabase direct host; consider Supavisor pooler (%s)\n", reg.String(suggested))
		}
		att, err := deps.Doctor(ctx, dsn, pgOpts, catOpts)
		if err != nil {
			fmt.Fprintf(redErr, "error: doctor failed: %s\n", reg.SanitizeError(err))
			return ExitError
		}
		var findings []model.Finding
		if att.SelectPrivilegedTables > 0 {
			findings = append(findings, model.Finding{
				RuleID:   "DOC-001",
				Kind:     "excess_select_privilege",
				Severity: model.SeverityBreaking,
				Object:   "role",
				Message:  fmt.Sprintf("role has SELECT privilege on %d user table(s); expected 0", att.SelectPrivilegedTables),
				Hint:     "Run 'pgseal init' to create a zero-data-access least-privilege role",
			})
		}
		if att.IsSuperuser {
			findings = append(findings, model.Finding{
				RuleID:   "DOC-002",
				Kind:     "superuser_role",
				Severity: model.SeverityBreaking,
				Object:   "role",
				Message:  "connected role is a PostgreSQL superuser",
				Hint:     "Use a NOSUPERUSER role for pgseal",
			})
		}
		if att.BypassRLS {
			findings = append(findings, model.Finding{
				RuleID:   "DOC-003",
				Kind:     "bypassrls_role",
				Severity: model.SeverityWarn,
				Object:   "role",
				Message:  "connected role has BYPASSRLS enabled",
				Hint:     "Alter role to NOBYPASSRLS",
			})
		}
		if !att.ReadOnlyTx {
			findings = append(findings, model.Finding{
				RuleID:   "DOC-004",
				Kind:     "writable_session",
				Severity: model.SeverityWarn,
				Object:   "role",
				Message:  "default_transaction_read_only is not enabled on role",
				Hint:     "ALTER ROLE <role> SET default_transaction_read_only = on",
			})
		}
		rep := report.Report{
			Command:     "doctor",
			Label:       cfg.label,
			Version:     Version,
			Timestamp:   deps.Now().UTC(),
			Attestation: &att,
			Findings:    findings,
		}
		return finalizeReport(ctx, rep, cfg, fmtType, webhookURL, reg, redOut, redErr, deps)

	case "snapshot":
		if dsn == "" {
			fmt.Fprintln(redErr, "error: snapshot requires --dsn, --dsn-file, or DATABASE_URL")
			return ExitError
		}
		snap, _, err := deps.Capture(ctx, dsn, pgOpts, catOpts)
		if err != nil {
			fmt.Fprintf(redErr, "error: snapshot capture failed: %s\n", reg.SanitizeError(err))
			return ExitError
		}
		raw, err := snap.MarshalCanonical()
		if err != nil {
			fmt.Fprintf(redErr, "error: marshal snapshot: %s\n", reg.SanitizeError(err))
			return ExitError
		}
		outPath := cfg.out
		if outPath == "" {
			outPath = ".pgseal/schema.lock.json"
		}
		if outPath == "-" {
			_, _ = redOut.Write(raw)
			return ExitOK
		}
		isEmpty := len(snap.Body.Tables) == 0 && len(snap.Body.Views) == 0 && len(snap.Body.Functions) == 0
		if !cfg.allowEmpty || !cfg.allowShrink {
			if _, statErr := os.Lstat(outPath); statErr == nil {
				prev, readErr := ReadSnapshot(outPath)
				if isEmpty && !cfg.allowEmpty {
					if readErr != nil {
						fmt.Fprintf(redErr, "error: refusing to overwrite existing baseline %s with an empty scan (existing file unreadable: %s; pass --allow-empty to force)\n", outPath, reg.SanitizeError(readErr))
						return ExitError
					}
					if len(prev.Body.Tables)+len(prev.Body.Views)+len(prev.Body.Functions) > 0 {
						fmt.Fprintf(redErr, "error: refusing to overwrite non-empty baseline %s with an empty scan (0 tables/views/functions); pass --allow-empty to force\n", outPath)
						return ExitError
					}
				}
				if !cfg.allowShrink && !(isEmpty && cfg.allowEmpty) && readErr == nil {
					if missing := missingNamespaces(prev.EffectiveNamespaces(), snap.EffectiveNamespaces()); len(missing) > 0 {
						fmt.Fprintf(redErr, "error: refusing to overwrite baseline %s because scanned namespace set shrank (missing: %s); pass --allow-shrink to force\n", outPath, strings.Join(missing, ", "))
						return ExitError
					}
				}
			}
		}
		if err := WriteFileAtomic(outPath, raw, 0o644); err != nil {
			fmt.Fprintf(redErr, "error: write snapshot: %s\n", reg.SanitizeError(err))
			return ExitError
		}
		if !cfg.quiet {
			fmt.Fprintf(redOut, "Wrote snapshot to %s (tables=%d, hash=%s)\n", outPath, len(snap.Body.Tables), snap.ContentHash)
		}
		return ExitOK

	case "diff":
		baselinePath := cfg.baseline
		if baselinePath == "" {
			baselinePath = ".pgseal/schema.lock.json"
		}
		beforeSnap, err := ReadSnapshot(baselinePath)
		if err != nil {
			fmt.Fprintf(redErr, "error: %s\n", reg.SanitizeError(err))
			return ExitError
		}

		var afterSnap *model.Snapshot
		if cfg.live || len(posArgs) == 0 {
			if dsn == "" {
				fmt.Fprintln(redErr, "error: diff --live requires --dsn, --dsn-file, or DATABASE_URL (or pass target snapshot file)")
				return ExitError
			}
			afterSnap, _, err = deps.Capture(ctx, dsn, pgOpts, catOpts)
			if err != nil {
				fmt.Fprintf(redErr, "error: capture live schema: %s\n", reg.SanitizeError(err))
				return ExitError
			}
		} else {
			afterSnap, err = ReadSnapshot(posArgs[0])
			if err != nil {
				fmt.Fprintf(redErr, "error: %s\n", reg.SanitizeError(err))
				return ExitError
			}
		}

		findings := diff.Diff(*beforeSnap, *afterSnap, diff.Options{
			Perspective:  persp,
			IgnoreTables: ignoreTables,
		})
		att := afterSnap.Meta.Attestation
		rep := report.Report{
			Command:     "diff",
			Label:       cfg.label,
			Version:     Version,
			Timestamp:   deps.Now().UTC(),
			ContentHash: afterSnap.ContentHash,
			Attestation: &att,
			Findings:    findings,
		}
		return finalizeReport(ctx, rep, cfg, fmtType, webhookURL, reg, redOut, redErr, deps)

	case "rls":
		var beforeSnap *model.Snapshot
		if cfg.baseline != "" {
			var err error
			beforeSnap, err = ReadSnapshot(cfg.baseline)
			if err != nil {
				fmt.Fprintf(redErr, "error: %s\n", reg.SanitizeError(err))
				return ExitError
			}
		}

		var afterSnap *model.Snapshot
		if cfg.live || len(posArgs) == 0 {
			if dsn == "" {
				fmt.Fprintln(redErr, "error: rls --live requires --dsn, --dsn-file, or DATABASE_URL (or pass snapshot file)")
				return ExitError
			}
			var err error
			afterSnap, _, err = deps.Capture(ctx, dsn, pgOpts, catOpts)
			if err != nil {
				fmt.Fprintf(redErr, "error: capture live schema: %s\n", reg.SanitizeError(err))
				return ExitError
			}
		} else {
			var err error
			afterSnap, err = ReadSnapshot(posArgs[0])
			if err != nil {
				fmt.Fprintf(redErr, "error: %s\n", reg.SanitizeError(err))
				return ExitError
			}
		}

		findings := rls.Audit(beforeSnap, *afterSnap, rls.Options{
			ExposedSchemas: exposedSchemas,
			IgnoreTables:   ignoreTables,
		})
		att := afterSnap.Meta.Attestation
		rep := report.Report{
			Command:     "rls",
			Label:       cfg.label,
			Version:     Version,
			Timestamp:   deps.Now().UTC(),
			ContentHash: afterSnap.ContentHash,
			Attestation: &att,
			Findings:    findings,
		}
		return finalizeReport(ctx, rep, cfg, fmtType, webhookURL, reg, redOut, redErr, deps)

	case "check-sql":
		var lockSnap *model.Snapshot
		if cfg.baseline != "" {
			var err error
			lockSnap, err = ReadSnapshot(cfg.baseline)
			if err != nil {
				fmt.Fprintf(redErr, "error: %s\n", reg.SanitizeError(err))
				return ExitError
			}
		}
		sqlOpts := sqlcheck.Options{
			ExposedSchemas: exposedSchemas,
		}
		if lockSnap != nil {
			sqlOpts.ServerVersion = lockSnap.Meta.ServerVersion
		}

		var findings []model.Finding
		if len(posArgs) == 0 || (len(posArgs) == 1 && posArgs[0] == "-") {
			if stdin == nil {
				fmt.Fprintln(redErr, "error: check-sql requires one or more SQL file/directory paths")
				return ExitError
			}
			data, err := io.ReadAll(io.LimitReader(stdin, MaxFileSize+1))
			if err != nil {
				fmt.Fprintf(redErr, "error: read stdin: %s\n", reg.SanitizeError(err))
				return ExitError
			}
			if len(data) > MaxFileSize {
				fmt.Fprintf(redErr, "error: stdin exceeds %d byte safety limit\n", MaxFileSize)
				return ExitError
			}
			findings = sqlcheck.CheckSQL("<stdin>", string(data), lockSnap, sqlOpts)
		} else {
			var err error
			findings, err = sqlcheck.CheckPaths(posArgs, lockSnap, sqlOpts)
			if err != nil {
				fmt.Fprintf(redErr, "error: check-sql failed: %s\n", reg.SanitizeError(err))
				return ExitError
			}
		}

		rep := report.Report{
			Command:   "check-sql",
			Label:     cfg.label,
			Version:   Version,
			Timestamp: deps.Now().UTC(),
			Findings:  findings,
		}
		return finalizeReport(ctx, rep, cfg, fmtType, webhookURL, reg, redOut, redErr, deps)

	case "watch":
		if dsn == "" {
			fmt.Fprintln(redErr, "error: watch requires --dsn, --dsn-file, or DATABASE_URL")
			return ExitError
		}
		statePath := cfg.state
		if statePath == "" {
			statePath = ".pgseal/watch-state.json.gz"
		}
		st, err := fresh.LoadState(statePath)
		if err != nil {
			fmt.Fprintf(redErr, "error: load watch state: %s\n", reg.SanitizeError(err))
			return ExitError
		}

		snap, stats, err := deps.Capture(ctx, dsn, pgOpts, catOpts)
		if err != nil {
			fmt.Fprintf(redErr, "error: watch capture failed: %s\n", reg.SanitizeError(err))
			return ExitError
		}

		var allFindings []model.Finding
		if cfg.baseline != "" {
			beforeSnap, err := ReadSnapshot(cfg.baseline)
			if err != nil {
				fmt.Fprintf(redErr, "error: %s\n", reg.SanitizeError(err))
				return ExitError
			}
			allFindings = append(allFindings, diff.Diff(*beforeSnap, *snap, diff.Options{
				Perspective:  persp,
				IgnoreTables: ignoreTables,
			})...)
			allFindings = append(allFindings, rls.Audit(beforeSnap, *snap, rls.Options{
				ExposedSchemas: exposedSchemas,
				IgnoreTables:   ignoreTables,
			})...)
		}

		if stats != nil {
			freshFindings, _ := fresh.Evaluate(st, *stats, fresh.Options{
				Timezone:     cfg.tz,
				MaxStaleness: cfg.maxStaleness,
				IgnoreTables: ignoreTables,
				Now:          deps.Now().UTC(),
			})
			allFindings = append(allFindings, freshFindings...)
		}

		if err := fresh.SaveStateAtomic(statePath, st); err != nil {
			fmt.Fprintf(redErr, "error: save watch state: %s\n", reg.SanitizeError(err))
			return ExitError
		}

		att := snap.Meta.Attestation
		rep := report.Report{
			Command:     "watch",
			Label:       cfg.label,
			Version:     Version,
			Timestamp:   deps.Now().UTC(),
			ContentHash: snap.ContentHash,
			Attestation: &att,
			Findings:    allFindings,
		}
		return finalizeReport(ctx, rep, cfg, fmtType, webhookURL, reg, redOut, redErr, deps)

	default:
		fmt.Fprintf(redErr, "error: unknown command %q\n\n", cmd)
		printUsage(redErr)
		return ExitError
	}
}

func finalizeReport(
	ctx context.Context,
	rep report.Report,
	cfg *commonFlags,
	fmtType report.Format,
	webhookURL string,
	reg *redact.Registry,
	redOut, redErr io.Writer,
	deps Deps,
) int {
	exitCode := ComputeExitCode(false, rep.Findings, cfg.failOn)
	rep.ExitCode = exitCode

	rendered, err := report.Render(rep, report.Options{
		Format:         fmtType,
		RedactLiterals: cfg.redactLiterals && fmtType == report.FormatSlack,
		Registry:       reg,
	})
	if err != nil {
		fmt.Fprintf(redErr, "error: render report: %s\n", reg.SanitizeError(err))
		return ExitError
	}

	if cfg.out != "" && cfg.out != "-" {
		if err := WriteFileAtomic(cfg.out, rendered, 0o644); err != nil {
			fmt.Fprintf(redErr, "error: write output: %s\n", reg.SanitizeError(err))
			return ExitError
		}
	} else if !cfg.quiet {
		_, _ = redOut.Write(rendered)
	}

	// Send Slack/webhook notification if configured and there are findings or non-zero exit.
	if webhookURL != "" && (len(rep.Findings) > 0 || exitCode != ExitOK) {
		slackPayload, err := report.Render(rep, report.Options{
			Format:         report.FormatSlack,
			RedactLiterals: cfg.redactLiterals,
			Registry:       reg,
		})
		if err != nil {
			fmt.Fprintf(redErr, "warning: render slack payload failed: %s\n", reg.SanitizeError(err))
			if cfg.strictNotify {
				return ExitError
			}
		} else if err := deps.Notify(ctx, webhookURL, slackPayload, notify.Options{Registry: reg}); err != nil {
			fmt.Fprintf(redErr, "warning: webhook notify failed: %s\n", reg.SanitizeError(err))
			if cfg.strictNotify {
				return ExitError
			}
		}
	}

	return exitCode
}

func bindFlags(fs *flag.FlagSet) *commonFlags {
	c := &commonFlags{}
	fs.StringVar(&c.dsn, "dsn", "", "PostgreSQL connection string (prefer DATABASE_URL or --dsn-file)")
	fs.StringVar(&c.dsnFile, "dsn-file", "", "Path to file containing PostgreSQL connection string")
	fs.StringVar(&c.out, "out", "", "Output file path (use '-' for stdout)")
	fs.StringVar(&c.baseline, "baseline", "", "Path to baseline schema lockfile")
	fs.BoolVar(&c.live, "live", false, "Capture live database schema")
	fs.StringVar(&c.failOn, "fail-on", "breaking", "Fail threshold: breaking | warn | never")
	fs.StringVar(&c.perspective, "perspective", "both", "Diff perspective: both | consumer | producer")
	fs.StringVar(&c.format, "format", "text", "Output format: text | json | md | sarif | github | slack")
	fs.StringVar(&c.includeSchemas, "include-schemas", "", "Comma-separated schemas to include")
	fs.StringVar(&c.excludeSchemas, "exclude-schemas", "", "Comma-separated schemas to exclude")
	fs.StringVar(&c.ignoreTables, "ignore-tables", "", "Comma-separated schema.table globs to ignore")
	fs.StringVar(&c.state, "state", ".pgseal/watch-state.json.gz", "Watch mode state file path")
	fs.StringVar(&c.tz, "tz", "UTC", "IANA timezone for watch mode seasonality")
	fs.DurationVar(&c.maxStaleness, "max-staleness", 0, "Static max staleness threshold (e.g. 24h)")
	fs.DurationVar(&c.connectTimeout, "connect-timeout", 10*time.Second, "Database connection timeout (auto 30s on Neon)")
	fs.StringVar(&c.notifySlack, "notify-slack", "", "Slack or generic webhook URL")
	fs.BoolVar(&c.strictNotify, "strict-notify", false, "Exit 1 if webhook notification fails")
	fs.BoolVar(&c.redactLiterals, "redact-literals", true, "Scrub SQL string literals in webhook notifications")
	fs.StringVar(&c.label, "label", "", "Environment label for report headers")
	fs.BoolVar(&c.quiet, "quiet", false, "Suppress stdout report output")
	fs.StringVar(&c.role, "role", "pgseal_ro", "Role name for 'init' SQL generation")
	fs.StringVar(&c.db, "db", "postgres", "Database name for 'init' SQL generation")
	fs.BoolVar(&c.allowEmpty, "allow-empty", false, "Allow snapshot to overwrite a non-empty baseline with an empty scan")
	fs.BoolVar(&c.allowShrink, "allow-shrink", false, "Allow snapshot to overwrite a baseline when previously scanned namespaces disappear")
	return c
}

func resolveDSN(cfg commonFlags, env map[string]string) (string, error) {
	if strings.TrimSpace(cfg.dsn) != "" {
		return strings.TrimSpace(cfg.dsn), nil
	}
	if strings.TrimSpace(cfg.dsnFile) != "" {
		return ReadDSNFromFile(cfg.dsnFile)
	}
	if v := strings.TrimSpace(env["PGSEAL_DSN"]); v != "" {
		return v, nil
	}
	if v := strings.TrimSpace(env["DATABASE_URL"]); v != "" {
		return v, nil
	}
	return "", nil
}

func validateFailOn(v string) error {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "", "breaking", "warn", "never":
		return nil
	default:
		return fmt.Errorf("invalid --fail-on %q (valid: breaking, warn, never)", v)
	}
}

func parsePerspective(v string) (model.Perspective, error) {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "", "both":
		return model.PerspectiveBoth, nil
	case "consumer":
		return model.PerspectiveConsumer, nil
	case "producer":
		return model.PerspectiveProducer, nil
	default:
		return "", fmt.Errorf("invalid --perspective %q (valid: both, consumer, producer)", v)
	}
}

func splitCSV(s string) []string {
	if strings.TrimSpace(s) == "" {
		return nil
	}
	parts := strings.Split(s, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		p = strings.TrimSpace(p)
		if p != "" {
			out = append(out, p)
		}
	}
	return out
}

func missingNamespaces(prev, next []string) []string {
	if len(prev) == 0 {
		return nil
	}
	nextSet := make(map[string]struct{}, len(next))
	for _, ns := range next {
		nextSet[ns] = struct{}{}
	}
	var missing []string
	for _, ns := range prev {
		if _, ok := nextSet[ns]; !ok {
			missing = append(missing, ns)
		}
	}
	return missing
}

func emitGHAAddMask(rawOut io.Writer, secret string) {
	secret = strings.TrimSpace(secret)
	if len(secret) < 4 {
		return
	}
	// Strip CR/LF to avoid workflow command injection.
	secret = strings.NewReplacer("\r", "", "\n", "").Replace(secret)
	fmt.Fprintf(rawOut, "::add-mask::%s\n", secret)
}

func extractDSNPassword(dsn string) string {
	u, err := url.Parse(dsn)
	if err != nil || u.User == nil {
		return ""
	}
	pw, _ := u.User.Password()
	return pw
}

// reorderFlagArgs moves flag arguments ahead of positional arguments so users can run
// e.g. `pgseal check-sql migration.sql --format md` as well as `--format md migration.sql`.
func reorderFlagArgs(fs *flag.FlagSet, args []string) []string {
	type boolFlagger interface{ IsBoolFlag() bool }
	var flags, pos []string
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			pos = append(pos, args[i:]...)
			break
		}
		if len(a) > 1 && a[0] == '-' {
			flags = append(flags, a)
			if strings.Contains(a, "=") {
				continue
			}
			name := strings.TrimLeft(a, "-")
			f := fs.Lookup(name)
			if f == nil {
				continue
			}
			if bf, ok := f.Value.(boolFlagger); ok && bf.IsBoolFlag() {
				continue
			}
			if i+1 < len(args) {
				i++
				flags = append(flags, args[i])
			}
		} else {
			pos = append(pos, a)
		}
	}
	return append(flags, pos...)
}

func printUsage(w io.Writer) {
	fmt.Fprint(w, `pgseal — Zero-data-access PostgreSQL schema drift, RLS, SQL safety & freshness guard

Usage:
  pgseal <command> [flags] [args]

Commands:
  init        Print least-privilege zero-data-access PostgreSQL role SQL
  doctor      Verify least-privilege role & zero user-table SELECT attestation
  snapshot    Capture deterministic schema lockfile (.pgseal/schema.lock.json)
  diff        Compare baseline lockfile against live DB or target lockfile
  rls         Audit Row-Level Security policies, views & SECURITY DEFINER functions
  check-sql   Lint SQL migration files for lock hazards and missing RLS
  watch       Evaluate table freshness, volume drops & optional schema/RLS drift
  version     Print pgseal version
  help        Show this help

Exit Codes (precedence 1 > 2 > 3 > 0):
  0  Clean (or findings below --fail-on threshold)
  1  Operational error (or notify error with --strict-notify)
  2  Schema drift, RLS exposure, or SQL check finding >= --fail-on
  3  Freshness staleness or volume drop breach in watch mode
`)
}
