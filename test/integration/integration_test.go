//go:build integration

package integration

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/yun87457-web/pgseal/internal/catalog"
	sealpg "github.com/yun87457-web/pgseal/internal/pgconn"
)

const (
	testRoleName = "pgseal_it_ro"
	testRolePass = "pgseal_it_ro_pass_99"
)

func requireAdminDSN(t *testing.T) string {
	t.Helper()
	dsn := os.Getenv("PGSEAL_TEST_ADMIN_DSN")
	if dsn == "" {
		t.Skip("PGSEAL_TEST_ADMIN_DSN not set; skipping integration test")
	}
	return dsn
}

func setupFixtureAndRole(t *testing.T, adminDSN string) (roleDSN string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	admin, err := pgx.Connect(ctx, adminDSN)
	if err != nil {
		t.Fatalf("admin connect: %v", err)
	}
	defer admin.Close(ctx)

	var dbName string
	if err := admin.QueryRow(ctx, "SELECT current_database()").Scan(&dbName); err != nil {
		t.Fatalf("current_database: %v", err)
	}

	stmts := []string{
		`CREATE TABLE IF NOT EXISTS public.pgseal_it_users (
			id bigint PRIMARY KEY,
			email text NOT NULL,
			created_at timestamptz DEFAULT now()
		)`,
		`INSERT INTO public.pgseal_it_users (id, email)
		 VALUES (1, 'a@example.com'), (2, 'b@example.com')
		 ON CONFLICT (id) DO NOTHING`,
		`REVOKE ALL ON TABLE public.pgseal_it_users FROM PUBLIC`,
		fmt.Sprintf(`DO $$
		BEGIN
			IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = '%s') THEN
				CREATE ROLE %s LOGIN PASSWORD '%s'
					NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS NOINHERIT
					CONNECTION LIMIT 5;
			END IF;
		END $$`, testRoleName, testRoleName, testRolePass),
		fmt.Sprintf(`GRANT CONNECT ON DATABASE "%s" TO %s`, dbName, testRoleName),
		fmt.Sprintf(`REVOKE ALL ON ALL TABLES IN SCHEMA public FROM %s`, testRoleName),
		fmt.Sprintf(`ALTER ROLE %s SET default_transaction_read_only = on`, testRoleName),
		fmt.Sprintf(`ALTER ROLE %s SET statement_timeout = '3s'`, testRoleName),
		fmt.Sprintf(`ALTER ROLE %s SET lock_timeout = '200ms'`, testRoleName),
	}
	for _, s := range stmts {
		if _, err := admin.Exec(ctx, s); err != nil {
			t.Fatalf("setup SQL failed (%s): %v", s, err)
		}
	}

	if explicit := os.Getenv("PGSEAL_TEST_ROLE_DSN"); explicit != "" {
		return explicit
	}
	u, err := url.Parse(adminDSN)
	if err != nil {
		t.Fatalf("parse admin DSN: %v", err)
	}
	u.User = url.UserPassword(testRoleName, testRolePass)
	return u.String()
}

func TestZeroScan(t *testing.T) {
	adminDSN := requireAdminDSN(t)
	roleDSN := setupFixtureAndRole(t, adminDSN)

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	admin, err := pgx.Connect(ctx, adminDSN)
	if err != nil {
		t.Fatalf("admin connect: %v", err)
	}
	defer admin.Close(ctx)

	// Force stats flush and clear backend stats snapshot for immediate PG15+ visibility.
	readScans := func() (int64, int64) {
		t.Helper()
		_, _ = admin.Exec(ctx, `SELECT pg_stat_force_next_flush()`)
		_, _ = admin.Exec(ctx, `SELECT pg_stat_clear_snapshot()`)
		time.Sleep(100 * time.Millisecond)
		var seq, idx int64
		err := admin.QueryRow(ctx,
			`SELECT COALESCE(seq_scan, 0), COALESCE(idx_scan, 0)
			 FROM pg_stat_user_tables
			 WHERE schemaname = 'public' AND relname = 'pgseal_it_users'`).Scan(&seq, &idx)
		if err != nil {
			t.Fatalf("read pg_stat_user_tables: %v", err)
		}
		return seq, idx
	}

	beforeSeq, beforeIdx := readScans()

	// Run catalog.Capture using least-privilege role and close conn so backend flushes stats.
	conn, err := sealpg.Open(ctx, roleDSN, sealpg.Options{ConnectTimeout: 10 * time.Second})
	if err != nil {
		t.Fatalf("open role conn: %v", err)
	}

	snap, stats, err := catalog.Capture(ctx, conn, catalog.Options{IncludeSchemas: []string{"public"}})
	_ = conn.Close(ctx)
	if err != nil {
		t.Fatalf("catalog.Capture: %v", err)
	}
	if snap == nil || stats == nil || len(snap.Body.Tables) == 0 {
		t.Fatalf("expected non-empty snapshot & stats")
	}

	afterCaptureSeq, afterCaptureIdx := readScans()
	if afterCaptureSeq != beforeSeq || afterCaptureIdx != beforeIdx {
		t.Fatalf("catalog.Capture touched user table! before=(%d,%d) after=(%d,%d)",
			beforeSeq, beforeIdx, afterCaptureSeq, afterCaptureIdx)
	}

	// Negative control: execute SELECT count(*) on a fresh connection and close it so stats flush immediately.
	probe, err := pgx.Connect(ctx, adminDSN)
	if err != nil {
		t.Fatalf("negative control connect: %v", err)
	}
	var dummy int64
	if err := probe.QueryRow(ctx, `SELECT count(*) FROM public.pgseal_it_users`).Scan(&dummy); err != nil {
		_ = probe.Close(ctx)
		t.Fatalf("negative control SELECT: %v", err)
	}
	_ = probe.Close(ctx)

	afterSelectSeq, afterSelectIdx := readScans()
	if afterSelectSeq == afterCaptureSeq && afterSelectIdx == afterCaptureIdx {
		t.Fatalf("negative control failed: SELECT count(*) did not increment seq_scan/idx_scan")
	}
}

func TestLeastPrivilege42501(t *testing.T) {
	adminDSN := requireAdminDSN(t)
	roleDSN := setupFixtureAndRole(t, adminDSN)

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	conn, err := sealpg.Open(ctx, roleDSN, sealpg.Options{ConnectTimeout: 10 * time.Second})
	if err != nil {
		t.Fatalf("open role conn: %v", err)
	}
	defer conn.Close(ctx)

	// Attempting to read user table rows MUST fail with 42501 (insufficient_privilege).
	var email string
	err = conn.QueryRow(ctx, `SELECT email FROM public.pgseal_it_users LIMIT 1`).Scan(&email)
	if err == nil {
		t.Fatalf("expected 42501 error reading user table as least-privilege role, got row %q", email)
	}
	var pgErr *pgconn.PgError
	if !errors.As(err, &pgErr) || pgErr.Code != "42501" {
		t.Fatalf("expected SQLSTATE 42501, got: %v", err)
	}

	// Doctor and Capture MUST still succeed cleanly with zero-data-access attestation.
	att, err := catalog.Doctor(ctx, conn, catalog.Options{IncludeSchemas: []string{"public"}})
	if err != nil {
		t.Fatalf("catalog.Doctor: %v", err)
	}
	if att.SelectPrivilegedTables != 0 || att.IsSuperuser || att.BypassRLS || !att.ReadOnlyTx {
		t.Fatalf("unexpected attestation: %+v", att)
	}
}

func TestPgBouncerTransactionPooler(t *testing.T) {
	poolerDSN := os.Getenv("PGSEAL_TEST_PGBOUNCER_DSN")
	if poolerDSN == "" {
		t.Skip("PGSEAL_TEST_PGBOUNCER_DSN not set; skipping PgBouncer test")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	conn, err := sealpg.Open(ctx, poolerDSN, sealpg.Options{ConnectTimeout: 10 * time.Second})
	if err != nil {
		t.Fatalf("open pgbouncer conn: %v", err)
	}
	defer conn.Close(ctx)

	// Run multiple captures in sequence through transaction-mode PgBouncer.
	for i := 0; i < 3; i++ {
		snap, _, err := catalog.Capture(ctx, conn, catalog.Options{IncludeSchemas: []string{"public"}})
		if err != nil {
			t.Fatalf("capture #%d via pgbouncer failed: %v", i+1, err)
		}
		if snap.ContentHash == "" {
			t.Fatalf("capture #%d returned empty ContentHash", i+1)
		}
	}
}

func TestLockAndTimeoutSafety(t *testing.T) {
	adminDSN := requireAdminDSN(t)
	roleDSN := setupFixtureAndRole(t, adminDSN)

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	// Hold an ACCESS EXCLUSIVE lock on the user table in an uncommitted admin transaction.
	locker, err := pgx.Connect(ctx, adminDSN)
	if err != nil {
		t.Fatalf("locker connect: %v", err)
	}
	defer locker.Close(ctx)

	tx, err := locker.Begin(ctx)
	if err != nil {
		t.Fatalf("locker begin: %v", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()

	if _, err := tx.Exec(ctx, `LOCK TABLE public.pgseal_it_users IN ACCESS EXCLUSIVE MODE`); err != nil {
		t.Fatalf("lock table: %v", err)
	}

	conn, err := sealpg.Open(ctx, roleDSN, sealpg.Options{ConnectTimeout: 10 * time.Second})
	if err != nil {
		t.Fatalf("open role conn: %v", err)
	}
	defer conn.Close(ctx)

	// Catalog capture must finish rapidly without waiting indefinitely on user-table locks.
	start := time.Now()
	_, _, err = catalog.Capture(ctx, conn, catalog.Options{IncludeSchemas: []string{"public"}})
	elapsed := time.Since(start)
	if elapsed > 5*time.Second {
		t.Fatalf("catalog.Capture blocked for %v under ACCESS EXCLUSIVE table lock", elapsed)
	}
	// Either succeeds (catalog-only read) or cleanly aborts via lock_timeout (55P03) within <1s.
	if err != nil {
		var pgErr *pgconn.PgError
		if !errors.As(err, &pgErr) || pgErr.Code != "55P03" {
			t.Fatalf("unexpected error under lock: %v", err)
		}
	}
}

func TestReadOnlyEnforcement(t *testing.T) {
	adminDSN := requireAdminDSN(t)
	roleDSN := setupFixtureAndRole(t, adminDSN)

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	conn, err := sealpg.Open(ctx, roleDSN, sealpg.Options{ConnectTimeout: 10 * time.Second})
	if err != nil {
		t.Fatalf("open role conn: %v", err)
	}
	defer conn.Close(ctx)

	_, err = conn.Exec(ctx, `CREATE TEMP TABLE pgseal_should_fail (id int)`)
	if err == nil {
		t.Fatalf("expected write statement to fail on read-only role")
	}
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) {
		if pgErr.Code != "25006" && pgErr.Code != "42501" {
			t.Fatalf("expected SQLSTATE 25006 or 42501, got %s (%s)", pgErr.Code, pgErr.Message)
		}
	} else if !strings.Contains(strings.ToLower(err.Error()), "read-only") {
		t.Fatalf("unexpected write error: %v", err)
	}
}
