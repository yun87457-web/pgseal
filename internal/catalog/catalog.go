// Package catalog captures a deterministic schema snapshot using ONLY pg_catalog
// and pg_stat_* views inside a single READ ONLY, REPEATABLE READ transaction.
//
// It never reads user-table rows, never touches information_schema, never calls
// size functions that take relation locks, and is safe behind transaction-mode
// poolers (simple protocol, SET LOCAL only).
package catalog

import (
	"context"
	"embed"
	"errors"
	"fmt"
	"io/fs"
	"path"
	"regexp"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"

	"github.com/yun87457-web/pgseal/internal/model"
	"github.com/yun87457-web/pgseal/internal/pgconn"
)

//go:embed sql/*.sql
var sqlFS embed.FS

// DefaultExcludedSchemas are managed-platform schemas (mostly Supabase) skipped unless explicitly included.
var DefaultExcludedSchemas = []string{"auth", "storage", "realtime", "vault", "extensions", "graphql", "graphql_public", "pgsodium", "pgsodium_masks", "supabase_functions", "supabase_migrations", "net", "cron"}

// Options controls which schemas are captured.
type Options struct {
	// IncludeSchemas, when non-empty, restricts capture to these schemas. Explicitly
	// included schemas override DefaultExcludedSchemas.
	IncludeSchemas []string
	// ExcludeSchemas are excluded in addition to DefaultExcludedSchemas.
	ExcludeSchemas []string
	// Label is stored in SnapshotMeta (e.g. "prod", "staging").
	Label string
}

// Query file names, executed in this order inside one transaction.
const (
	qEnv         = "q00_env.sql"
	qRelations   = "q01_relations.sql"
	qColumns     = "q02_columns.sql"
	qConstraints = "q03_constraints.sql"
	qIndexes     = "q04_indexes.sql"
	qPolicies    = "q05_policies.sql"
	qEnums       = "q06_enums.sql"
	qFunctions   = "q07_functions.sql"
	qViews       = "q08_views.sql"
	qTriggers    = "q09_triggers.sql"
	qStats       = "q10_stats.sql"
	qAttestation = "q11_attestation.sql"
)

var queryOrder = []string{qEnv, qRelations, qColumns, qConstraints, qIndexes, qPolicies, qEnums, qFunctions, qViews, qTriggers, qStats, qAttestation}

// txPreamble runs right after BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY.
// SET LOCAL is transaction-scoped and therefore safe behind PgBouncer/Supavisor.
const txPreamble = "SET LOCAL statement_timeout = '3s'; " +
	"SET LOCAL lock_timeout = '200ms'; " +
	"SET LOCAL idle_in_transaction_session_timeout = '5s'; " +
	"SET LOCAL search_path = pg_catalog"

var (
	reFilterToken = regexp.MustCompile(`\{\{(SCHEMA_FILTER|SYSTEM_SCHEMA_FILTER):([a-z_]+\.[a-z_]+)\}\}`)
	reFilterCol   = regexp.MustCompile(`^[a-z_]+\.[a-z_]+$`)
)

// maxIdentBytes mirrors Postgres NAMEDATALEN-1.
const maxIdentBytes = 63

// ---------------------------------------------------------------------------
// Schema filter (all user input is rendered as escaped SQL literals).
// ---------------------------------------------------------------------------

type schemaFilter struct {
	include []string
	exclude []string
}

func normalizeSchemas(in []string) ([]string, error) {
	seen := make(map[string]struct{}, len(in))
	out := make([]string, 0, len(in))
	for _, s := range in {
		s = strings.TrimSpace(s)
		if s == "" {
			continue
		}
		if !utf8.ValidString(s) {
			return nil, fmt.Errorf("catalog: schema name is not valid UTF-8")
		}
		if strings.IndexByte(s, 0) >= 0 {
			return nil, fmt.Errorf("catalog: schema name contains NUL byte")
		}
		if len(s) > maxIdentBytes {
			return nil, fmt.Errorf("catalog: schema name exceeds %d bytes", maxIdentBytes)
		}
		if _, ok := seen[s]; ok {
			continue
		}
		seen[s] = struct{}{}
		out = append(out, s)
	}
	sort.Strings(out)
	return out, nil
}

func newSchemaFilter(opts Options) (schemaFilter, error) {
	inc, err := normalizeSchemas(opts.IncludeSchemas)
	if err != nil {
		return schemaFilter{}, err
	}
	exRaw := make([]string, 0, len(DefaultExcludedSchemas)+len(opts.ExcludeSchemas))
	exRaw = append(exRaw, DefaultExcludedSchemas...)
	exRaw = append(exRaw, opts.ExcludeSchemas...)
	ex, err := normalizeSchemas(exRaw)
	if err != nil {
		return schemaFilter{}, err
	}
	// Explicit includes override the *default* exclusions (but not explicit excludes).
	explicitEx, _ := normalizeSchemas(opts.ExcludeSchemas)
	explicit := make(map[string]struct{}, len(explicitEx))
	for _, s := range explicitEx {
		explicit[s] = struct{}{}
	}
	incSet := make(map[string]struct{}, len(inc))
	for _, s := range inc {
		incSet[s] = struct{}{}
	}
	filtered := ex[:0]
	for _, s := range ex {
		if _, isInc := incSet[s]; isInc {
			if _, isExplicit := explicit[s]; !isExplicit {
				continue
			}
		}
		filtered = append(filtered, s)
	}
	return schemaFilter{include: inc, exclude: filtered}, nil
}

func isSystemSchema(s string) bool {
	return s == sqlStdMetaSchema || strings.HasPrefix(s, "pg_")
}

func (f schemaFilter) allows(schema string) bool {
	if isSystemSchema(schema) {
		return false
	}
	for _, e := range f.exclude {
		if e == schema {
			return false
		}
	}
	if len(f.include) == 0 {
		return true
	}
	for _, i := range f.include {
		if i == schema {
			return true
		}
	}
	return false
}

// quoteLiteral renders s as a Postgres string literal that is safe regardless of
// standard_conforming_strings (mirrors quote_literal(): E” form when backslashes appear).
func quoteLiteral(s string) string {
	if strings.ContainsRune(s, '\\') {
		esc := strings.ReplaceAll(s, `\`, `\\`)
		esc = strings.ReplaceAll(esc, `'`, `''`)
		return `E'` + esc + `'`
	}
	return `'` + strings.ReplaceAll(s, `'`, `''`) + `'`
}

func textArrayLiteral(vals []string) string {
	parts := make([]string, len(vals))
	for i, v := range vals {
		parts[i] = quoteLiteral(v)
	}
	return "ARRAY[" + strings.Join(parts, ", ") + "]::text[]"
}

// systemPredicate renders the WHERE fragment excluding Postgres system schemas
// (pg_* and the SQL-standard metadata schema). It compares names only; the
// metadata schema itself is never queried.
func systemPredicate(col string) (string, error) {
	if !reFilterCol.MatchString(col) {
		return "", fmt.Errorf("catalog: invalid filter column %q", col)
	}
	c := col + "::text"
	return "(" + c + " <> " + quoteLiteral(sqlStdMetaSchema) + " AND pg_catalog.left(" + c + ", 3) <> 'pg_')", nil
}

// sqlStdMetaSchema is the name of the SQL-standard metadata schema, excluded by name.
const sqlStdMetaSchema = "information_schema"

// predicate renders the WHERE fragment for a schema-name column expression.
func (f schemaFilter) predicate(col string) (string, error) {
	sys, err := systemPredicate(col)
	if err != nil {
		return "", err
	}
	c := col + "::text"
	var b strings.Builder
	b.WriteString("(")
	b.WriteString(sys)
	if len(f.exclude) > 0 {
		b.WriteString(" AND " + c + " <> ALL (" + textArrayLiteral(f.exclude) + ")")
	}
	if len(f.include) > 0 {
		b.WriteString(" AND " + c + " = ANY (" + textArrayLiteral(f.include) + ")")
	}
	b.WriteString(")")
	return b.String(), nil
}

// ---------------------------------------------------------------------------
// Embedded SQL loading / rendering.
// ---------------------------------------------------------------------------

func loadQuery(name string) (string, error) {
	b, err := fs.ReadFile(sqlFS, path.Join("sql", name))
	if err != nil {
		return "", fmt.Errorf("catalog: missing embedded query %s: %w", name, err)
	}
	return string(b), nil
}

func renderQuery(name string, f schemaFilter) (string, error) {
	raw, err := loadQuery(name)
	if err != nil {
		return "", err
	}
	var rerr error
	out := reFilterToken.ReplaceAllStringFunc(raw, func(tok string) string {
		m := reFilterToken.FindStringSubmatch(tok)
		var p string
		var err error
		if m[1] == "SYSTEM_SCHEMA_FILTER" {
			p, err = systemPredicate(m[2])
		} else {
			p, err = f.predicate(m[2])
		}
		if err != nil && rerr == nil {
			rerr = err
		}
		return p
	})
	if rerr != nil {
		return "", rerr
	}
	if strings.Contains(out, "{{") {
		return "", fmt.Errorf("catalog: unrendered template token in %s", name)
	}
	return out, nil
}

func renderAll(f schemaFilter) (map[string]string, error) {
	out := make(map[string]string, len(queryOrder))
	for _, name := range queryOrder {
		q, err := renderQuery(name, f)
		if err != nil {
			return nil, err
		}
		out[name] = q
	}
	return out, nil
}

// ---------------------------------------------------------------------------
// Raw rows and assembly (pure, unit-testable).
// ---------------------------------------------------------------------------

type envRow struct {
	ServerVersion     int
	InRecovery        bool
	PostmasterStart   time.Time
	StatsReset        *time.Time
	BlockSize         int
	ScannedNamespaces []string
}

type relRow struct {
	OID         uint32
	Schema      string
	Name        string
	RelKind     string
	Persistence string
	IsPartition bool
	Parent      string
	PartKey     string
	RLS         bool
	ForceRLS    bool
	Owner       string
	Grants      []model.Grant
}

type colRow struct {
	RelOID uint32
	Col    model.Column
}

type conRow struct {
	RelOID uint32
	Con    model.Constraint
}

type idxRow struct {
	RelOID uint32
	Idx    model.Index
}

type polRow struct {
	RelOID uint32
	Pol    model.Policy
}

type trgRow struct {
	RelOID uint32
	Trg    model.Trigger
}

type rawCatalog struct {
	Env         envRow
	Relations   []relRow
	Columns     []colRow
	Constraints []conRow
	Indexes     []idxRow
	Policies    []polRow
	Enums       []model.EnumType
	Functions   []model.Function
	Views       []model.View
	Triggers    []trgRow
	Stats       []model.TableStats
	Attestation model.Attestation
	Provider    string
	Pooler      string
}

// parseGrants converts "grantee|PRIVILEGE" strings (from aclexplode) to model grants.
// The split is on the LAST '|' because role names may contain '|' but privilege types never do.
func parseGrants(raw []string) []model.Grant {
	if len(raw) == 0 {
		return nil
	}
	out := make([]model.Grant, 0, len(raw))
	seen := make(map[model.Grant]struct{}, len(raw))
	for _, r := range raw {
		i := strings.LastIndexByte(r, '|')
		if i <= 0 || i == len(r)-1 {
			continue
		}
		g := model.Grant{Grantee: r[:i], Privilege: r[i+1:]}
		if _, dup := seen[g]; dup {
			continue
		}
		seen[g] = struct{}{}
		out = append(out, g)
	}
	return out
}

// securityInvoker parses security_invoker from view reloptions (PG15+).
func securityInvoker(relopts []string) bool {
	for _, o := range relopts {
		k, v, ok := strings.Cut(o, "=")
		if !ok || !strings.EqualFold(strings.TrimSpace(k), "security_invoker") {
			continue
		}
		switch strings.ToLower(strings.TrimSpace(v)) {
		case "true", "on", "1", "yes", "t", "y":
			return true
		}
		return false
	}
	return false
}

func nonNilStrings(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}

// assemble builds the Snapshot/StatsSample from raw rows and canonicalizes the snapshot.
func assemble(raw *rawCatalog, f schemaFilter, label string, capturedAt time.Time) (*model.Snapshot, *model.StatsSample, error) {
	capturedAt = capturedAt.UTC()
	snap := &model.Snapshot{
		SchemaVersion: model.SchemaVersion,
		Meta: model.SnapshotMeta{
			CapturedAt:      capturedAt,
			ServerVersion:   raw.Env.ServerVersion,
			InRecovery:      raw.Env.InRecovery,
			PostmasterStart: raw.Env.PostmasterStart,
			StatsReset:      raw.Env.StatsReset,
			BlockSize:       raw.Env.BlockSize,
			Provider:        raw.Provider,
			Label:           label,
			Attestation:     raw.Attestation,
		},
	}
	snap.Meta.Attestation.PoolerDetected = raw.Pooler

	tables := make([]model.Table, 0, len(raw.Relations))
	byOID := make(map[uint32]int, len(raw.Relations))
	byName := make(map[string]int, len(raw.Relations))
	for _, r := range raw.Relations {
		if !f.allows(r.Schema) {
			continue
		}
		if _, dup := byOID[r.OID]; dup {
			continue
		}
		t := model.Table{
			OID:          r.OID,
			Schema:       r.Schema,
			Name:         r.Name,
			RelKind:      r.RelKind,
			Persistence:  r.Persistence,
			IsPartition:  r.IsPartition,
			ParentTable:  r.Parent,
			PartitionKey: r.PartKey,
			RLSEnabled:   r.RLS,
			ForceRLS:     r.ForceRLS,
			Owner:        r.Owner,
			Grants:       r.Grants,
			Columns:      []model.Column{},
		}
		byOID[r.OID] = len(tables)
		byName[t.QualifiedName()] = len(tables)
		tables = append(tables, t)
	}
	for _, t := range tables {
		if t.IsPartition && t.ParentTable != "" {
			if pi, ok := byName[t.ParentTable]; ok {
				tables[pi].Partitions = append(tables[pi].Partitions, t.QualifiedName())
				tables[pi].PartitionCount++
			}
		}
	}
	for _, c := range raw.Columns {
		if i, ok := byOID[c.RelOID]; ok {
			tables[i].Columns = append(tables[i].Columns, c.Col)
		}
	}
	for _, c := range raw.Constraints {
		if i, ok := byOID[c.RelOID]; ok {
			tables[i].Constraints = append(tables[i].Constraints, c.Con)
		}
	}
	for _, x := range raw.Indexes {
		if i, ok := byOID[x.RelOID]; ok {
			tables[i].Indexes = append(tables[i].Indexes, x.Idx)
		}
	}
	for _, p := range raw.Policies {
		if i, ok := byOID[p.RelOID]; ok {
			pol := p.Pol
			pol.Roles = nonNilStrings(pol.Roles)
			tables[i].Policies = append(tables[i].Policies, pol)
		}
	}
	for _, tr := range raw.Triggers {
		if i, ok := byOID[tr.RelOID]; ok {
			tables[i].Triggers = append(tables[i].Triggers, tr.Trg)
		}
	}
	snap.Body.Tables = tables

	views := make([]model.View, 0, len(raw.Views))
	for _, v := range raw.Views {
		if f.allows(v.Schema) {
			views = append(views, v)
		}
	}
	snap.Body.Views = views

	enums := make([]model.EnumType, 0, len(raw.Enums))
	for _, e := range raw.Enums {
		if f.allows(e.Schema) {
			e.Labels = nonNilStrings(e.Labels)
			enums = append(enums, e)
		}
	}
	snap.Body.Enums = enums

	funcs := make([]model.Function, 0, len(raw.Functions))
	for _, fn := range raw.Functions {
		if f.allows(fn.Schema) {
			if len(fn.Config) == 0 {
				fn.Config = nil
			}
			funcs = append(funcs, fn)
		}
	}
	snap.Body.Functions = funcs

	nsSet := make(map[string]struct{}, len(raw.Env.ScannedNamespaces))
	for _, ns := range raw.Env.ScannedNamespaces {
		if f.allows(ns) {
			nsSet[ns] = struct{}{}
		}
	}
	for _, t := range snap.Body.Tables {
		nsSet[t.Schema] = struct{}{}
	}
	for _, v := range snap.Body.Views {
		nsSet[v.Schema] = struct{}{}
	}
	for _, e := range snap.Body.Enums {
		nsSet[e.Schema] = struct{}{}
	}
	for _, fn := range snap.Body.Functions {
		nsSet[fn.Schema] = struct{}{}
	}
	if len(nsSet) > 0 {
		scanned := make([]string, 0, len(nsSet))
		for ns := range nsSet {
			scanned = append(scanned, ns)
		}
		sort.Strings(scanned)
		snap.Meta.ScannedNamespaces = scanned
	}

	if err := snap.Canonicalize(); err != nil {
		return nil, nil, fmt.Errorf("catalog: canonicalize: %w", err)
	}

	stats := &model.StatsSample{
		CapturedAt:      capturedAt,
		InRecovery:      raw.Env.InRecovery,
		PostmasterStart: raw.Env.PostmasterStart,
		StatsReset:      raw.Env.StatsReset,
		Tables:          make([]model.TableStats, 0, len(raw.Stats)),
	}
	for _, s := range raw.Stats {
		if f.allows(s.Schema) {
			stats.Tables = append(stats.Tables, s)
		}
	}
	sort.Slice(stats.Tables, func(i, j int) bool {
		a, b := stats.Tables[i], stats.Tables[j]
		if a.Schema != b.Schema {
			return a.Schema < b.Schema
		}
		return a.Name < b.Name
	})
	return snap, stats, nil
}

// ---------------------------------------------------------------------------
// Live execution.
// ---------------------------------------------------------------------------

// withReadOnlyTx runs fn inside BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY with
// SET LOCAL timeouts, then COMMITs. On any error the deferred ROLLBACK ends the
// transaction so a pooled server connection is never left idle-in-transaction.
func withReadOnlyTx(ctx context.Context, conn *pgx.Conn, fn func(pgx.Tx) error) error {
	if conn == nil {
		return errors.New("catalog: nil connection")
	}
	tx, err := conn.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
	if err != nil {
		return fmt.Errorf("catalog: begin read-only tx: %w", err)
	}
	defer func() {
		rctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		_ = tx.Rollback(rctx)
	}()
	if _, err := tx.Exec(ctx, txPreamble); err != nil {
		return fmt.Errorf("catalog: set local timeouts: %w", err)
	}
	if err := fn(tx); err != nil {
		return err
	}
	if err := tx.Commit(ctx); err != nil {
		return fmt.Errorf("catalog: commit read-only tx: %w", err)
	}
	return nil
}

func queryEach(ctx context.Context, tx pgx.Tx, name, sql string, scan func(pgx.Rows) error) error {
	rows, err := tx.Query(ctx, sql)
	if err != nil {
		return fmt.Errorf("catalog %s: %w", name, err)
	}
	defer rows.Close()
	for rows.Next() {
		if err := scan(rows); err != nil {
			return fmt.Errorf("catalog %s scan: %w", name, err)
		}
	}
	if err := rows.Err(); err != nil {
		return fmt.Errorf("catalog %s: %w", name, err)
	}
	return nil
}

func scanAttestation(ctx context.Context, tx pgx.Tx, sql string, att *model.Attestation) error {
	return queryEach(ctx, tx, qAttestation, sql, func(r pgx.Rows) error {
		return r.Scan(&att.SelectPrivilegedTables, &att.IsSuperuser, &att.BypassRLS, &att.ReadOnlyTx)
	})
}

func connPooler(conn *pgx.Conn) (provider, pooler string) {
	cfg := conn.Config()
	return pgconn.DetectProvider(cfg.Host), pgconn.DetectPooler(cfg.Host, cfg.Port)
}

func runAll(ctx context.Context, tx pgx.Tx, qs map[string]string, raw *rawCatalog) error {
	steps := []struct {
		name string
		scan func(pgx.Rows) error
	}{
		{qEnv, func(r pgx.Rows) error {
			e := &raw.Env
			return r.Scan(&e.ServerVersion, &e.InRecovery, &e.PostmasterStart, &e.StatsReset, &e.BlockSize, &e.ScannedNamespaces)
		}},
		{qRelations, func(r pgx.Rows) error {
			var rr relRow
			var grants []string
			if err := r.Scan(&rr.OID, &rr.Schema, &rr.Name, &rr.RelKind, &rr.Persistence, &rr.IsPartition,
				&rr.Parent, &rr.PartKey, &rr.RLS, &rr.ForceRLS, &rr.Owner, &grants); err != nil {
				return err
			}
			rr.Grants = parseGrants(grants)
			raw.Relations = append(raw.Relations, rr)
			return nil
		}},
		{qColumns, func(r pgx.Rows) error {
			var c colRow
			if err := r.Scan(&c.RelOID, &c.Col.AttNum, &c.Col.Name, &c.Col.Type, &c.Col.TypeOID, &c.Col.TypeMod,
				&c.Col.NotNull, &c.Col.Default, &c.Col.Identity, &c.Col.Generated); err != nil {
				return err
			}
			raw.Columns = append(raw.Columns, c)
			return nil
		}},
		{qConstraints, func(r pgx.Rows) error {
			var c conRow
			if err := r.Scan(&c.RelOID, &c.Con.Name, &c.Con.Type, &c.Con.Validated, &c.Con.RefTable, &c.Con.Definition); err != nil {
				return err
			}
			raw.Constraints = append(raw.Constraints, c)
			return nil
		}},
		{qIndexes, func(r pgx.Rows) error {
			var x idxRow
			if err := r.Scan(&x.RelOID, &x.Idx.Name, &x.Idx.AccessMeth, &x.Idx.Unique, &x.Idx.Primary, &x.Idx.Valid,
				&x.Idx.Ready, &x.Idx.KeyAttNums, &x.Idx.Predicate, &x.Idx.Definition); err != nil {
				return err
			}
			raw.Indexes = append(raw.Indexes, x)
			return nil
		}},
		{qPolicies, func(r pgx.Rows) error {
			var p polRow
			if err := r.Scan(&p.RelOID, &p.Pol.Name, &p.Pol.Command, &p.Pol.Permissive, &p.Pol.Roles, &p.Pol.Qual, &p.Pol.WithCheck); err != nil {
				return err
			}
			raw.Policies = append(raw.Policies, p)
			return nil
		}},
		{qEnums, func(r pgx.Rows) error {
			var e model.EnumType
			if err := r.Scan(&e.Schema, &e.Name, &e.Labels); err != nil {
				return err
			}
			raw.Enums = append(raw.Enums, e)
			return nil
		}},
		{qFunctions, func(r pgx.Rows) error {
			var fn model.Function
			var grants []string
			if err := r.Scan(&fn.Schema, &fn.Name, &fn.IdentityArgs, &fn.Kind, &fn.SecurityDefiner,
				&fn.Owner, &fn.OwnerSuperuser, &fn.OwnerBypassRLS, &fn.Volatile,
				&fn.Config, &fn.BodyHash, &grants); err != nil {
				return err
			}
			fn.Grants = parseGrants(grants)
			raw.Functions = append(raw.Functions, fn)
			return nil
		}},
		{qViews, func(r pgx.Rows) error {
			var v model.View
			var grants []string
			if err := r.Scan(&v.OID, &v.Schema, &v.Name, &v.RelKind, &v.Owner, &v.RelOptions, &v.DefinitionHash, &grants); err != nil {
				return err
			}
			v.SecurityInvoker = securityInvoker(v.RelOptions)
			if len(v.RelOptions) == 0 {
				v.RelOptions = nil
			}
			v.Grants = parseGrants(grants)
			raw.Views = append(raw.Views, v)
			return nil
		}},
		{qTriggers, func(r pgx.Rows) error {
			var t trgRow
			if err := r.Scan(&t.RelOID, &t.Trg.Name, &t.Trg.Enabled, &t.Trg.Definition); err != nil {
				return err
			}
			raw.Triggers = append(raw.Triggers, t)
			return nil
		}},
		{qStats, func(r pgx.Rows) error {
			var s model.TableStats
			if err := r.Scan(&s.OID, &s.Schema, &s.Name, &s.RelTuples, &s.RelPages, &s.LiveTup, &s.DeadTup,
				&s.TupIns, &s.TupUpd, &s.TupDel, &s.ModSinceAnalyze, &s.SeqScan, &s.IdxScan,
				&s.LastAutoAnalyze, &s.LastAnalyze); err != nil {
				return err
			}
			raw.Stats = append(raw.Stats, s)
			return nil
		}},
	}
	for _, st := range steps {
		if err := queryEach(ctx, tx, st.name, qs[st.name], st.scan); err != nil {
			return err
		}
	}
	return scanAttestation(ctx, tx, qs[qAttestation], &raw.Attestation)
}

// Capture snapshots the schema (Q0–Q10 + attestation) in one read-only transaction
// and returns the canonicalized Snapshot plus a volatile StatsSample.
func Capture(ctx context.Context, conn *pgx.Conn, opts Options) (*model.Snapshot, *model.StatsSample, error) {
	if conn == nil {
		return nil, nil, errors.New("catalog: nil connection")
	}
	f, err := newSchemaFilter(opts)
	if err != nil {
		return nil, nil, err
	}
	qs, err := renderAll(f)
	if err != nil {
		return nil, nil, err
	}
	raw := &rawCatalog{}
	raw.Provider, raw.Pooler = connPooler(conn)
	if err := withReadOnlyTx(ctx, conn, func(tx pgx.Tx) error { return runAll(ctx, tx, qs, raw) }); err != nil {
		return nil, nil, err
	}
	return assemble(raw, f, opts.Label, time.Now())
}

// Doctor runs only the attestation query (inside the same read-only tx discipline)
// so users can verify their role has zero row access before the first capture.
func Doctor(ctx context.Context, conn *pgx.Conn, opts Options) (model.Attestation, error) {
	var att model.Attestation
	if conn == nil {
		return att, errors.New("catalog: nil connection")
	}
	f, err := newSchemaFilter(opts)
	if err != nil {
		return att, err
	}
	q, err := renderQuery(qAttestation, f)
	if err != nil {
		return att, err
	}
	_, pooler := connPooler(conn)
	if err := withReadOnlyTx(ctx, conn, func(tx pgx.Tx) error { return scanAttestation(ctx, tx, q, &att) }); err != nil {
		return att, err
	}
	att.PoolerDetected = pooler
	return att, nil
}
