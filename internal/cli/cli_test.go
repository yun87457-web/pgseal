package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/yun87457-web/pgseal/internal/catalog"
	"github.com/yun87457-web/pgseal/internal/model"
	"github.com/yun87457-web/pgseal/internal/notify"
	"github.com/yun87457-web/pgseal/internal/pgconn"
)

func makeSnap(cols []model.Column, rlsEnabled bool) *model.Snapshot {
	s := &model.Snapshot{
		SchemaVersion: model.SchemaVersion,
		Meta: model.SnapshotMeta{
			CapturedAt:    time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC),
			ServerVersion: 160004,
			Attestation: model.Attestation{
				SelectPrivilegedTables: 0,
				ReadOnlyTx:             true,
			},
		},
		Body: model.SchemaBody{
			Tables: []model.Table{
				{
					Schema:     "public",
					Name:       "users",
					RelKind:    "r",
					RLSEnabled: rlsEnabled,
					Grants:     []model.Grant{{Grantee: "anon", Privilege: "SELECT"}},
					Columns:    cols,
				},
			},
		},
	}
	_ = s.Canonicalize()
	return s
}

func TestExitCodePrecedence(t *testing.T) {
	driftFinding := model.Finding{RuleID: "DIFF-COL-DROP", Severity: model.SeverityBreaking}
	freshFinding := model.Finding{RuleID: "FRESH-001", Severity: model.SeverityBreaking}
	warnFinding := model.Finding{RuleID: "DIFF-TYPE-WIDEN", Severity: model.SeverityWarn}

	cases := []struct {
		name     string
		opErr    bool
		findings []model.Finding
		failOn   string
		want     int
	}{
		{"clean", false, nil, "breaking", ExitOK},
		{"op_err_beats_all", true, []model.Finding{driftFinding, freshFinding}, "breaking", ExitError},
		{"drift_beats_fresh", false, []model.Finding{freshFinding, driftFinding}, "breaking", ExitDrift},
		{"fresh_alone", false, []model.Finding{freshFinding}, "breaking", ExitFreshness},
		{"warn_below_breaking", false, []model.Finding{warnFinding}, "breaking", ExitOK},
		{"warn_at_warn", false, []model.Finding{warnFinding}, "warn", ExitDrift},
		{"never_suppresses_drift", false, []model.Finding{driftFinding, freshFinding}, "never", ExitOK},
		{"never_does_not_suppress_op_err", true, []model.Finding{driftFinding}, "never", ExitError},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := ComputeExitCode(tc.opErr, tc.findings, tc.failOn)
			if got != tc.want {
				t.Fatalf("ComputeExitCode(%v, ..., %q) = %d, want %d", tc.opErr, tc.failOn, got, tc.want)
			}
		})
	}
}

func TestMainCommandsAndAddMask(t *testing.T) {
	t.Run("version_and_init", func(t *testing.T) {
		var out, errBuf bytes.Buffer
		code := Main([]string{"version"}, nil, nil, &out, &errBuf, Deps{})
		if code != ExitOK || !strings.Contains(out.String(), "pgseal ") {
			t.Fatalf("version failed: code=%d out=%q err=%q", code, out.String(), errBuf.String())
		}

		out.Reset()
		code = Main([]string{"init", "--role", "auditor", "--db", "mydb"}, nil, nil, &out, &errBuf, Deps{})
		if code != ExitOK || !strings.Contains(out.String(), `CREATE ROLE "auditor"`) || !strings.Contains(out.String(), `"mydb"`) {
			t.Fatalf("init failed: code=%d out=%q err=%q", code, out.String(), errBuf.String())
		}
	})

	t.Run("gha_add_mask_only_when_github_actions_true", func(t *testing.T) {
		dsn := "postgres://pgseal:TopSecretPW99@db.example.com:5432/app"
		deps := Deps{
			Doctor: func(ctx context.Context, d string, po pgconn.Options, co catalog.Options) (model.Attestation, error) {
				return model.Attestation{ReadOnlyTx: true}, nil
			},
		}

		// Without GITHUB_ACTIONS=true: MUST NOT emit ::add-mask:: anywhere
		var out1, err1 bytes.Buffer
		code := Main([]string{"doctor", "--dsn", dsn}, map[string]string{}, nil, &out1, &err1, deps)
		if code != ExitOK {
			t.Fatalf("doctor without GHA failed: code=%d err=%s", code, err1.String())
		}
		if strings.Contains(out1.String(), "::add-mask::") || strings.Contains(err1.String(), "::add-mask::") {
			t.Fatalf("must not emit ::add-mask:: outside GitHub Actions:\nout=%s\nerr=%s", out1.String(), err1.String())
		}

		// With GITHUB_ACTIONS=true: MUST emit ::add-mask:: on stderr ONLY (never polluting stdout!)
		var out2, err2 bytes.Buffer
		code = Main([]string{"doctor", "--dsn", dsn}, map[string]string{"GITHUB_ACTIONS": "true"}, nil, &out2, &err2, deps)
		if code != ExitOK {
			t.Fatalf("doctor with GHA failed: code=%d err=%s", code, err2.String())
		}
		if strings.Contains(out2.String(), "::add-mask::") || strings.Contains(out2.String(), "TopSecretPW99") {
			t.Fatalf("secret or ::add-mask:: leaked into stdout:\n%s", out2.String())
		}
		if !strings.Contains(err2.String(), "::add-mask::"+dsn) || !strings.Contains(err2.String(), "::add-mask::TopSecretPW99") {
			t.Fatalf("expected ::add-mask:: lines on GHA stderr:\n%s", err2.String())
		}
	})

	t.Run("snapshot_diff_rls_strict_notify", func(t *testing.T) {
		tmp := t.TempDir()
		basePath := filepath.Join(tmp, "schema.lock.json")

		before := makeSnap([]model.Column{
			{Name: "id", Type: "bigint", NotNull: true},
			{Name: "email", Type: "text", NotNull: true},
		}, true)
		after := makeSnap([]model.Column{
			{Name: "id", Type: "bigint", NotNull: true},
		}, false)

		deps := Deps{
			Capture: func(ctx context.Context, d string, po pgconn.Options, co catalog.Options) (*model.Snapshot, *model.StatsSample, error) {
				return before, &model.StatsSample{}, nil
			},
		}

		// Write baseline snapshot atomically.
		var out, errBuf bytes.Buffer
		code := Main([]string{"snapshot", "--dsn", "postgres://u:p@h/db", "--out", basePath}, nil, nil, &out, &errBuf, deps)
		if code != ExitOK {
			t.Fatalf("snapshot failed: code=%d err=%s", code, errBuf.String())
		}

		// Diff live against baseline -> breaking drop -> exit 2.
		deps.Capture = func(ctx context.Context, d string, po pgconn.Options, co catalog.Options) (*model.Snapshot, *model.StatsSample, error) {
			return after, &model.StatsSample{}, nil
		}
		deps.Notify = func(ctx context.Context, webhookURL string, payload []byte, opts notify.Options) error {
			return errors.New("slack 503")
		}

		out.Reset()
		errBuf.Reset()
		code = Main([]string{
			"diff", "--baseline", basePath, "--live", "--dsn", "postgres://u:p@h/db",
			"--format", "json", "--notify-slack", "https://hooks.slack.com/services/T1/B1/SECRET",
		}, nil, nil, &out, &errBuf, deps)
		if code != ExitDrift {
			t.Fatalf("expected exit 2 (drift, non-strict notify), got %d; err=%s", code, errBuf.String())
		}
		var parsed map[string]any
		if err := json.Unmarshal(out.Bytes(), &parsed); err != nil {
			t.Fatalf("expected valid json output, got %v:\n%s", err, out.String())
		}

		// Same diff with --strict-notify -> exit 1 (1 > 2 precedence).
		out.Reset()
		errBuf.Reset()
		code = Main([]string{
			"diff", "--baseline", basePath, "--live", "--dsn", "postgres://u:p@h/db",
			"--notify-slack", "https://hooks.slack.com/services/T1/B1/SECRET", "--strict-notify",
		}, nil, nil, &out, &errBuf, deps)
		if code != ExitError {
			t.Fatalf("expected exit 1 with --strict-notify, got %d; err=%s", code, errBuf.String())
		}
	})
}

func TestSafeFileRejectsSymlinkAndOversized(t *testing.T) {
	tmp := t.TempDir()
	realFile := filepath.Join(tmp, "real.json")
	if err := os.WriteFile(realFile, []byte(`{}`), 0o644); err != nil {
		t.Fatal(err)
	}
	linkPath := filepath.Join(tmp, "link.json")
	if err := os.Symlink(realFile, linkPath); err != nil {
		t.Skipf("symlink unsupported: %v", err)
	}

	if _, err := ReadSafeFile(linkPath); err == nil || !strings.Contains(err.Error(), "symlink") {
		t.Fatalf("expected symlink rejection on read, got: %v", err)
	}
	if err := WriteFileAtomic(linkPath, []byte(`{}`), 0o644); err == nil || !strings.Contains(err.Error(), "symlink") {
		t.Fatalf("expected symlink rejection on write, got: %v", err)
	}

	// Sparse oversized file (>50MB).
	bigPath := filepath.Join(tmp, "huge.json")
	f, err := os.Create(bigPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.Truncate(MaxFileSize + 1024); err != nil {
		f.Close()
		t.Fatal(err)
	}
	f.Close()

	if _, err := ReadSafeFile(bigPath); err == nil || !strings.Contains(err.Error(), "safety limit") {
		t.Fatalf("expected >50MB rejection, got: %v", err)
	}
}

func TestNeonAutoConnectTimeoutAndDSNFile(t *testing.T) {
	tmp := t.TempDir()
	dsnFile := filepath.Join(tmp, "dsn.txt")
	neonDSN := "postgres://user:NeonSecretPW@ep-cool-1234.us-east-2.aws.neon.tech/neondb?sslmode=require"
	if err := os.WriteFile(dsnFile, []byte(neonDSN+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	var gotTimeout time.Duration
	deps := Deps{
		Doctor: func(ctx context.Context, d string, po pgconn.Options, co catalog.Options) (model.Attestation, error) {
			gotTimeout = po.ConnectTimeout
			return model.Attestation{ReadOnlyTx: true}, nil
		},
	}

	var out, errBuf bytes.Buffer
	code := Main([]string{"doctor", "--dsn-file", dsnFile}, nil, nil, &out, &errBuf, deps)
	if code != ExitOK {
		t.Fatalf("doctor --dsn-file failed: code=%d err=%s", code, errBuf.String())
	}
	if gotTimeout != 30*time.Second {
		t.Fatalf("expected Neon auto connect timeout 30s, got %v", gotTimeout)
	}
	if strings.Contains(out.String(), "NeonSecretPW") || strings.Contains(errBuf.String(), "NeonSecretPW") {
		t.Fatalf("DSN password leaked in output")
	}
}

func TestCheckSQLAndRLSAndWatchCLI(t *testing.T) {
	tmp := t.TempDir()

	// 1. check-sql from stdin with lock hazard -> exit 2
	var out, errBuf bytes.Buffer
	sqlIn := strings.NewReader("CREATE INDEX idx_users_email ON public.users (email);\n")
	code := Main([]string{"check-sql", "--format", "github", "--fail-on", "warn", "-"}, nil, sqlIn, &out, &errBuf, Deps{})
	if code != ExitDrift {
		t.Fatalf("expected check-sql exit 2, got %d; out=%q err=%q", code, out.String(), errBuf.String())
	}

	// 2. rls on snapshot file with exposed table and RLS disabled -> exit 2
	snapPath := filepath.Join(tmp, "exposed.lock.json")
	exposed := makeSnap([]model.Column{{Name: "id", Type: "bigint", NotNull: true}}, false)
	raw, err := exposed.MarshalCanonical()
	if err != nil {
		t.Fatal(err)
	}
	if err := WriteFileAtomic(snapPath, raw, 0o644); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	errBuf.Reset()
	code = Main([]string{"rls", "--format", "sarif", snapPath}, nil, nil, &out, &errBuf, Deps{})
	if code != ExitDrift {
		t.Fatalf("expected rls exit 2 on exposed table without RLS, got %d; out=%q err=%q", code, out.String(), errBuf.String())
	}

	// 3. watch mode writes state atomically and returns exit 0 on cold start clean run.
	statePath := filepath.Join(tmp, "watch.json.gz")
	now := time.Date(2026, 2, 10, 12, 0, 0, 0, time.UTC)
	deps := Deps{
		Now: func() time.Time { return now },
		Capture: func(ctx context.Context, d string, po pgconn.Options, co catalog.Options) (*model.Snapshot, *model.StatsSample, error) {
			return makeSnap([]model.Column{{Name: "id", Type: "bigint", NotNull: true}}, true),
				&model.StatsSample{
					CapturedAt:      now,
					PostmasterStart: now.Add(-24 * time.Hour),
					Tables: []model.TableStats{
						{Schema: "public", Name: "users", LiveTup: 100, TupIns: 100},
					},
				}, nil
		},
	}
	out.Reset()
	errBuf.Reset()
	code = Main([]string{"watch", "--dsn", "postgres://u:p@h/db", "--state", statePath, "--format", "md"}, nil, nil, &out, &errBuf, deps)
	if code != ExitOK {
		t.Fatalf("expected watch cold start exit 0, got %d; err=%s", code, errBuf.String())
	}
	if _, err := os.Stat(statePath); err != nil {
		t.Fatalf("expected watch state file to exist: %v", err)
	}
}

func TestSnapshotFailClosedBaselineGuard(t *testing.T) {
	tmp := t.TempDir()
	basePath := filepath.Join(tmp, "schema.lock.json")

	nonEmpty := makeSnap([]model.Column{{Name: "id", Type: "bigint", NotNull: true}}, true)
	empty := &model.Snapshot{
		SchemaVersion: model.SchemaVersion,
		Meta:          nonEmpty.Meta,
		Body:          model.SchemaBody{},
	}
	_ = empty.Canonicalize()

	deps := Deps{
		Capture: func(ctx context.Context, d string, po pgconn.Options, co catalog.Options) (*model.Snapshot, *model.StatsSample, error) {
			return nonEmpty, &model.StatsSample{}, nil
		},
	}

	var out, errBuf bytes.Buffer
	code := Main([]string{"snapshot", "--dsn", "postgres://u:p@h/db", "--out", basePath}, nil, nil, &out, &errBuf, deps)
	if code != ExitOK {
		t.Fatalf("initial snapshot failed: code=%d err=%s", code, errBuf.String())
	}

	// Empty capture without --allow-empty must fail closed and preserve the existing baseline.
	deps.Capture = func(ctx context.Context, d string, po pgconn.Options, co catalog.Options) (*model.Snapshot, *model.StatsSample, error) {
		return empty, &model.StatsSample{}, nil
	}
	out.Reset()
	errBuf.Reset()
	code = Main([]string{"snapshot", "--dsn", "postgres://u:p@h/db", "--out", basePath}, nil, nil, &out, &errBuf, deps)
	if code != ExitError {
		t.Fatalf("expected ExitError when overwriting non-empty baseline with empty scan, got %d; out=%s err=%s", code, out.String(), errBuf.String())
	}
	if !strings.Contains(errBuf.String(), "--allow-empty") {
		t.Fatalf("expected error message mentioning --allow-empty, got: %s", errBuf.String())
	}
	preserved, err := ReadSnapshot(basePath)
	if err != nil || len(preserved.Body.Tables) != 1 {
		t.Fatalf("existing baseline was modified or corrupted: err=%v tables=%d", err, len(preserved.Body.Tables))
	}

	// Passing --allow-empty permits overwriting the non-empty baseline.
	out.Reset()
	errBuf.Reset()
	code = Main([]string{"snapshot", "--dsn", "postgres://u:p@h/db", "--out", basePath, "--allow-empty"}, nil, nil, &out, &errBuf, deps)
	if code != ExitOK {
		t.Fatalf("expected ExitOK with --allow-empty, got %d; err=%s", code, errBuf.String())
	}
	overwritten, err := ReadSnapshot(basePath)
	if err != nil || len(overwritten.Body.Tables) != 0 {
		t.Fatalf("expected baseline overwritten with empty snapshot: err=%v tables=%d", err, len(overwritten.Body.Tables))
	}
}

func TestSnapshotRefusesNamespaceShrinkUnlessAllowed(t *testing.T) {
	dir := t.TempDir()
	basePath := filepath.Join(dir, "schema.lock.json")

	// 1) Write baseline covering ["app", "public"] (with explicit ScannedNamespaces).
	full := &model.Snapshot{
		Meta: model.SnapshotMeta{
			ScannedNamespaces: []string{"app", "public"},
		},
		Body: model.SchemaBody{
			Tables: []model.Table{
				{Schema: "app", Name: "orders", RelKind: "r"},
				{Schema: "public", Name: "users", RelKind: "r"},
			},
		},
	}
	raw, err := full.MarshalCanonical()
	if err != nil {
		t.Fatalf("marshal baseline: %v", err)
	}
	if err := WriteFileAtomic(basePath, raw, 0o644); err != nil {
		t.Fatalf("write baseline: %v", err)
	}

	// Non-empty partial capture missing "app".
	partial := &model.Snapshot{
		Meta: model.SnapshotMeta{
			ScannedNamespaces: []string{"public"},
		},
		Body: model.SchemaBody{
			Tables: []model.Table{
				{Schema: "public", Name: "users", RelKind: "r"},
			},
		},
	}
	deps := Deps{
		Capture: func(_ context.Context, _ string, _ pgconn.Options, _ catalog.Options) (*model.Snapshot, *model.StatsSample, error) {
			cp := *partial
			return &cp, &model.StatsSample{}, nil
		},
		Now: func() time.Time { return time.Date(2026, 12, 4, 14, 0, 0, 0, time.UTC) },
	}

	// Default invocation must fail closed and preserve baseline.
	var out, errBuf bytes.Buffer
	code := Main([]string{"snapshot", "--dsn", "postgres://u:p@h/db", "--out", basePath}, nil, nil, &out, &errBuf, deps)
	if code != ExitError {
		t.Fatalf("expected ExitError on namespace shrink, got %d; out=%s err=%s", code, out.String(), errBuf.String())
	}
	if !strings.Contains(errBuf.String(), "app") || !strings.Contains(errBuf.String(), "--allow-shrink") {
		t.Fatalf("expected missing namespace and --allow-shrink hint, got: %s", errBuf.String())
	}
	stillThere, err := ReadSnapshot(basePath)
	if err != nil || len(stillThere.Body.Tables) != 2 {
		t.Fatalf("expected baseline preserved after shrink refusal: err=%v tables=%d", err, len(stillThere.Body.Tables))
	}

	// Legacy baseline (no Meta.ScannedNamespaces) must still be protected via Body fallback.
	legacyPath := filepath.Join(dir, "legacy.lock.json")
	legacy := &model.Snapshot{
		Body: model.SchemaBody{
			Tables: []model.Table{
				{Schema: "app", Name: "orders", RelKind: "r"},
				{Schema: "public", Name: "users", RelKind: "r"},
			},
		},
	}
	legacyRaw, _ := legacy.MarshalCanonical()
	if err := WriteFileAtomic(legacyPath, legacyRaw, 0o644); err != nil {
		t.Fatalf("write legacy baseline: %v", err)
	}
	errBuf.Reset()
	code = Main([]string{"snapshot", "--dsn", "postgres://u:p@h/db", "--out", legacyPath}, nil, nil, &out, &errBuf, deps)
	if code != ExitError {
		t.Fatalf("expected ExitError on legacy baseline namespace shrink, got %d; err=%s", code, errBuf.String())
	}

	// Explicit --allow-shrink permits overwrite.
	errBuf.Reset()
	code = Main([]string{"snapshot", "--dsn", "postgres://u:p@h/db", "--out", basePath, "--allow-shrink"}, nil, nil, &out, &errBuf, deps)
	if code != ExitOK {
		t.Fatalf("expected ExitOK with --allow-shrink, got %d; err=%s", code, errBuf.String())
	}
	updated, err := ReadSnapshot(basePath)
	if err != nil || len(updated.Body.Tables) != 1 || len(updated.Meta.ScannedNamespaces) != 1 || updated.Meta.ScannedNamespaces[0] != "public" {
		t.Fatalf("expected baseline updated after --allow-shrink: err=%v tables=%d ns=%v", err, len(updated.Body.Tables), updated.Meta.ScannedNamespaces)
	}

	// Expanding namespace set (["public"] -> ["app", "public"]) succeeds without --allow-shrink.
	expandDeps := Deps{
		Capture: func(_ context.Context, _ string, _ pgconn.Options, _ catalog.Options) (*model.Snapshot, *model.StatsSample, error) {
			cp := *full
			return &cp, &model.StatsSample{}, nil
		},
		Now: func() time.Time { return time.Date(2026, 12, 4, 14, 0, 0, 0, time.UTC) },
	}
	errBuf.Reset()
	code = Main([]string{"snapshot", "--dsn", "postgres://u:p@h/db", "--out", basePath}, nil, nil, &out, &errBuf, expandDeps)
	if code != ExitOK {
		t.Fatalf("expected ExitOK on namespace expansion, got %d; err=%s", code, errBuf.String())
	}
}
