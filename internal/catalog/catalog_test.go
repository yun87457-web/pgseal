package catalog

import (
	"context"
	"io/fs"
	"math/rand/v2"
	"os"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/yun87457-web/pgseal/internal/model"
	"github.com/yun87457-web/pgseal/internal/pgconn"
)

// ---------------------------------------------------------------------------
// SQL audit helpers
// ---------------------------------------------------------------------------

var (
	reLineComment  = regexp.MustCompile(`--[^\n]*`)
	reBlockComment = regexp.MustCompile(`(?s)/\*.*?\*/`)
	reFromJoin     = regexp.MustCompile(`\b(from|join)\s+([^\s]+)`)
	reQualifiedRel = regexp.MustCompile(`^pg_catalog\.([a-z_]+)`)
)

func stripComments(s string) string {
	s = reBlockComment.ReplaceAllString(s, " ")
	return reLineComment.ReplaceAllString(s, " ")
}

func isIdentByte(c byte) bool {
	return c == '_' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9'
}

// scanLiterals replaces every SQL string literal (standard '..' and E'..') with '?',
// drops comments outside literals, and returns the decoded values, emulating the
// Postgres lexer.
func scanLiterals(t *testing.T, sql string) (string, []string) {
	t.Helper()
	var skel strings.Builder
	var lits []string
	for i := 0; i < len(sql); {
		escape := false
		start := i
		if strings.HasPrefix(sql[i:], "--") {
			j := strings.IndexByte(sql[i:], '\n')
			if j < 0 {
				break
			}
			skel.WriteByte(' ')
			i += j
			continue
		}
		if strings.HasPrefix(sql[i:], "/*") {
			j := strings.Index(sql[i+2:], "*/")
			if j < 0 {
				t.Fatalf("unterminated block comment in: %s", sql)
			}
			skel.WriteByte(' ')
			i += j + 4
			continue
		}
		if (sql[i] == 'e' || sql[i] == 'E') && i+1 < len(sql) && sql[i+1] == '\'' && (i == 0 || !isIdentByte(sql[i-1])) {
			escape = true
			i++
		}
		if sql[i] != '\'' {
			skel.WriteByte(sql[start])
			i = start + 1
			continue
		}
		i++
		var lit strings.Builder
		closed := false
		for i < len(sql) {
			c := sql[i]
			if escape && c == '\\' && i+1 < len(sql) {
				lit.WriteByte(sql[i+1])
				i += 2
				continue
			}
			if c == '\'' {
				if i+1 < len(sql) && sql[i+1] == '\'' {
					lit.WriteByte('\'')
					i += 2
					continue
				}
				i++
				closed = true
				break
			}
			lit.WriteByte(c)
			i++
		}
		if !closed {
			t.Fatalf("unterminated literal in: %s", sql)
		}
		lits = append(lits, lit.String())
		skel.WriteString("'?'")
	}
	return skel.String(), lits
}

var forbiddenSQL = []*regexp.Regexp{
	regexp.MustCompile(`\binformation_schema\b`),
	regexp.MustCompile(`\bpg_(total_)?relation_size\b`),
	regexp.MustCompile(`\bpg_(table|indexes|database|tablespace)_size\b`),
	regexp.MustCompile(`\bfor\s+(no\s+key\s+)?update\b`),
	regexp.MustCompile(`\bfor\s+(key\s+)?share\b`),
	regexp.MustCompile(`\b(insert|update|delete|merge|upsert|truncate|drop|alter|create|grant|revoke|copy|vacuum|analyze|cluster|reindex|lock|call|do|set|reset|into|listen|notify|execute|prepare|refresh|discard|checkpoint|load|import|begin|commit|rollback|savepoint)\b`),
	regexp.MustCompile(`\b(pg_sleep|pg_read_file|pg_read_binary_file|pg_ls_dir|pg_stat_file|lo_import|lo_export|lo_get|dblink\w*|nextval|setval|pg_advisory\w*|pg_try_advisory\w*|pg_terminate_backend|pg_cancel_backend|pg_reload_conf|txid_current|pg_current_xact_id|pg_notify|set_config|pg_logical\w*|pg_switch_wal|pg_create\w*|query_to_xml|table_to_xml\w*|cursor_to_xml)\b`),
	regexp.MustCompile(`;`),  // exactly one statement per file
	regexp.MustCompile(`"`),  // no quoted identifiers (could smuggle relation names)
	regexp.MustCompile(`\$`), // no dollar quoting / bind params
}

// allowedRelations is the closed set of relations/functions any FROM/JOIN may reference.
var allowedRelations = map[string]bool{
	"pg_class": true, "pg_namespace": true, "pg_inherits": true, "pg_attribute": true, "pg_attrdef": true,
	"pg_constraint": true, "pg_index": true, "pg_am": true, "pg_policy": true, "pg_type": true, "pg_enum": true,
	"pg_proc": true, "pg_trigger": true, "pg_depend": true, "pg_roles": true,
	"pg_stat_user_tables": true, "pg_stat_database": true,
	"aclexplode": true, "unnest": true,
}

func auditSQL(t *testing.T, name, sql string, stripLits bool) {
	t.Helper()
	body := strings.ToLower(stripComments(sql))
	if stripLits {
		body, _ = scanLiterals(t, strings.ToLower(sql))
	}
	for _, re := range forbiddenSQL {
		if m := re.FindString(body); m != "" {
			t.Errorf("%s: forbidden token %q (pattern %s)", name, m, re)
		}
	}
	refs := reFromJoin.FindAllStringSubmatch(body, -1)
	if len(refs) == 0 && !strings.Contains(name, "env") {
		t.Errorf("%s: no FROM clause found", name)
	}
	for _, m := range refs {
		target := m[2]
		if strings.HasPrefix(target, "(") {
			continue // subquery
		}
		rm := reQualifiedRel.FindStringSubmatch(target)
		if rm == nil {
			t.Errorf("%s: %s target %q is not schema-qualified pg_catalog.*", name, m[1], target)
			continue
		}
		if !allowedRelations[rm[1]] {
			t.Errorf("%s: %s target pg_catalog.%s is not in the catalog-only allowlist", name, m[1], rm[1])
		}
		if !strings.HasPrefix(rm[1], "pg_") && rm[1] != "aclexplode" && rm[1] != "unnest" {
			t.Errorf("%s: unexpected relation %s", name, rm[1])
		}
	}
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

func TestSQLCatalogOnly(t *testing.T) {
	entries, err := fs.ReadDir(sqlFS, "sql")
	if err != nil {
		t.Fatal(err)
	}
	var files []string
	for _, e := range entries {
		files = append(files, e.Name())
		b, err := fs.ReadFile(sqlFS, "sql/"+e.Name())
		if err != nil {
			t.Fatal(err)
		}
		auditSQL(t, e.Name(), string(b), false)
	}
	// Every embedded file is executed, and every executed query is embedded.
	for _, q := range queryOrder {
		if !slices.Contains(files, q) {
			t.Errorf("query %s missing from embedded sql/", q)
		}
	}
	for _, f := range files {
		if !slices.Contains(queryOrder, f) {
			t.Errorf("embedded %s is never executed (dead SQL)", f)
		}
	}
	if len(queryOrder) != 12 {
		t.Errorf("expected Q0–Q10 + attestation = 12 queries, got %d", len(queryOrder))
	}
}

func TestRenderedSQLStaysCatalogOnly(t *testing.T) {
	f, err := newSchemaFilter(Options{
		IncludeSchemas: []string{"public", `x'); DROP TABLE users; --`, `a\'; DELETE FROM t; --`},
		ExcludeSchemas: []string{`*/ UPDATE t SET a=1 /*`, `$$; TRUNCATE t; $$`},
	})
	if err != nil {
		t.Fatal(err)
	}
	qs, err := renderAll(f)
	if err != nil {
		t.Fatal(err)
	}
	for name, q := range qs {
		if strings.Contains(q, "{{") {
			t.Errorf("%s: unrendered token", name)
		}
		// After literal removal, rendered SQL must still pass the full audit.
		auditSQL(t, name+" (rendered)", q, true)
	}
}

func TestTxPreambleIsPoolerSafe(t *testing.T) {
	for _, want := range []string{"SET LOCAL statement_timeout = '3s'", "SET LOCAL lock_timeout = '200ms'",
		"SET LOCAL idle_in_transaction_session_timeout = '5s'", "SET LOCAL search_path = pg_catalog"} {
		if !strings.Contains(txPreamble, want) {
			t.Errorf("preamble missing %q", want)
		}
	}
	for _, stmt := range strings.Split(txPreamble, ";") {
		if s := strings.TrimSpace(stmt); s != "" && !strings.HasPrefix(s, "SET LOCAL ") {
			t.Errorf("non-transaction-scoped statement in preamble: %q", s)
		}
	}
}

func TestSchemaFilterLiteralSanitization(t *testing.T) {
	hostile := []string{
		`public'); DROP TABLE users; --`,
		`a\'; DELETE FROM x; --`,
		`\`,
		`trailing\`,
		`x''y`,
		`ünï'côdé`,
		`$$; DROP SCHEMA public CASCADE; $$`,
		`*/ DROP /*`,
		"tab\tnew\nline",
	}
	for _, h := range hostile {
		f, err := newSchemaFilter(Options{IncludeSchemas: []string{h}, ExcludeSchemas: []string{h + "_x"}})
		if err != nil {
			t.Fatalf("%q: %v", h, err)
		}
		pred, err := f.predicate("n.nspname")
		if err != nil {
			t.Fatal(err)
		}
		skel, lits := scanLiterals(t, pred)
		if !slices.Contains(lits, h) || !slices.Contains(lits, h+"_x") {
			t.Errorf("%q: literal did not round-trip; decoded=%q", h, lits)
		}
		low := strings.ToLower(skel)
		for _, bad := range []string{";", "drop", "delete", "--", "/*", "$$", "cascade"} {
			if strings.Contains(low, bad) {
				t.Errorf("%q escaped literal context: skeleton %q contains %q", h, skel, bad)
			}
		}
		// Skeleton shape is independent of the hostile input.
		benign, _ := newSchemaFilter(Options{IncludeSchemas: []string{"zz"}, ExcludeSchemas: []string{"zz_x"}})
		bp, _ := benign.predicate("n.nspname")
		bskel, _ := scanLiterals(t, bp)
		if skel != bskel {
			t.Errorf("%q changed SQL structure:\n got %s\nwant %s", h, skel, bskel)
		}
	}

	if got := quoteLiteral(`it's`); got != `'it''s'` {
		t.Errorf("quoteLiteral = %s", got)
	}
	if got := quoteLiteral(`a\b'c`); got != `E'a\\b''c'` {
		t.Errorf("quoteLiteral backslash = %s", got)
	}
	if _, err := newSchemaFilter(Options{ExcludeSchemas: []string{"a\x00b"}}); err == nil {
		t.Error("NUL byte must be rejected")
	}
	if _, err := newSchemaFilter(Options{IncludeSchemas: []string{strings.Repeat("s", 64)}}); err == nil {
		t.Error(">63-byte identifier must be rejected")
	}
	if _, err := newSchemaFilter(Options{IncludeSchemas: []string{"\xff\xfe"}}); err == nil {
		t.Error("invalid UTF-8 must be rejected")
	}
	if _, err := (schemaFilter{}).predicate("n.nspname; drop"); err == nil {
		t.Error("filter column must be validated")
	}
}

func TestSchemaFilterSemantics(t *testing.T) {
	f, err := newSchemaFilter(Options{})
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range DefaultExcludedSchemas {
		if f.allows(s) {
			t.Errorf("default-excluded %s allowed", s)
		}
	}
	for _, s := range []string{"pg_catalog", "pg_toast", "pg_temp_3", "information_schema"} {
		if f.allows(s) {
			t.Errorf("system schema %s allowed", s)
		}
	}
	if !f.allows("public") || !f.allows("app") {
		t.Error("user schemas should be allowed by default")
	}

	f, _ = newSchemaFilter(Options{IncludeSchemas: []string{" public ", "auth", "public"}, ExcludeSchemas: []string{"legacy"}})
	if !f.allows("public") || !f.allows("auth") {
		t.Error("explicit include must override default exclusion")
	}
	if f.allows("app") || f.allows("storage") || f.allows("pg_catalog") {
		t.Error("include list must restrict capture")
	}
	if !slices.Equal(f.include, []string{"auth", "public"}) {
		t.Errorf("include not normalized: %q", f.include)
	}

	f, _ = newSchemaFilter(Options{IncludeSchemas: []string{"legacy"}, ExcludeSchemas: []string{"legacy"}})
	if f.allows("legacy") {
		t.Error("explicit exclude must win over include")
	}

	// DefaultExcludedSchemas must not be mutated by filter construction.
	before := slices.Clone(DefaultExcludedSchemas)
	_, _ = newSchemaFilter(Options{IncludeSchemas: []string{"auth", "cron"}})
	if !slices.Equal(before, DefaultExcludedSchemas) {
		t.Error("DefaultExcludedSchemas mutated")
	}
}

func TestParseGrants(t *testing.T) {
	got := parseGrants([]string{"anon|SELECT", "public|EXECUTE", "we|ird|role|UPDATE", "anon|SELECT", "bad", "|X", "y|"})
	want := []model.Grant{g("anon", "SELECT"), g("public", "EXECUTE"), g("we|ird|role", "UPDATE")}
	if !slices.Equal(got, want) {
		t.Errorf("parseGrants = %+v", got)
	}
	if parseGrants(nil) != nil {
		t.Error("nil in -> nil out")
	}
}

func TestSecurityInvoker(t *testing.T) {
	cases := map[string]bool{
		"security_invoker=true": true, "security_invoker=on": true, "security_invoker=1": true,
		"security_invoker=false": false, "security_invoker=off": false, "check_option=local": false,
	}
	for opt, want := range cases {
		if got := securityInvoker([]string{"security_barrier=true", opt}); got != want {
			t.Errorf("%s -> %v", opt, got)
		}
	}
	if securityInvoker(nil) {
		t.Error("nil reloptions")
	}
}

func fixture(oidBase uint32) *rawCatalog {
	reset := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	o := func(n uint32) uint32 { return oidBase + n }
	return &rawCatalog{
		Env: envRow{ServerVersion: 160004, PostmasterStart: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC), StatsReset: &reset, BlockSize: 8192},
		Relations: []relRow{
			{OID: o(1), Schema: "public", Name: "users", RelKind: "r", Persistence: "p", RLS: true, Owner: "postgres",
				Grants: []model.Grant{g("postgres", "SELECT"), g("anon", "SELECT")}},
			{OID: o(2), Schema: "public", Name: "events", RelKind: "p", Persistence: "p", PartKey: "RANGE (created_at)", Owner: "postgres"},
			{OID: o(3), Schema: "public", Name: "events_2026_01", RelKind: "r", Persistence: "p", IsPartition: true, Parent: "public.events", Owner: "postgres"},
			{OID: o(4), Schema: "auth", Name: "users", RelKind: "r", Persistence: "p"}, // default-excluded
		},
		Columns: []colRow{
			{o(1), model.Column{AttNum: 2, Name: "email", Type: "text", TypeOID: 25, NotNull: true}},
			{o(1), model.Column{AttNum: 1, Name: "id", Type: "bigint", TypeOID: 20, NotNull: true, Identity: "a"}},
			{o(2), model.Column{AttNum: 1, Name: "created_at", Type: "timestamp with time zone", TypeOID: 1184}},
			{o(4), model.Column{AttNum: 1, Name: "secret", Type: "text"}},
			{o(99), model.Column{AttNum: 1, Name: "orphan", Type: "text"}},
		},
		Constraints: []conRow{{o(1), model.Constraint{Name: "users_pkey", Type: "p", Validated: true, Definition: "PRIMARY KEY (id)"}}},
		Indexes: []idxRow{
			{o(1), model.Index{Name: "users_pkey", AccessMeth: "btree", Unique: true, Primary: true, Valid: true, Ready: true, KeyAttNums: []int16{1}, Definition: "CREATE UNIQUE INDEX users_pkey ON public.users USING btree (id)"}},
			{o(1), model.Index{Name: "users_email_idx", AccessMeth: "btree", Valid: false, Ready: true, KeyAttNums: []int16{2}, Definition: "CREATE INDEX users_email_idx ON public.users USING btree (email)"}},
		},
		Policies: []polRow{
			{o(1), model.Policy{Name: "own_row", Command: "r", Permissive: true, Roles: []string{"authenticated", "anon"}, Qual: "(auth.uid() = id)"}},
			{o(1), model.Policy{Name: "all_roles", Command: "*", Permissive: true}},
		},
		Triggers:  []trgRow{{o(1), model.Trigger{Name: "set_updated", Enabled: "O", Definition: "CREATE TRIGGER set_updated ..."}}},
		Enums:     []model.EnumType{{Schema: "public", Name: "mood", Labels: []string{"sad", "ok", "happy"}}, {Schema: "auth", Name: "aal_level", Labels: []string{"aal1"}}, {Schema: "public", Name: "empty"}},
		Functions: []model.Function{{Schema: "public", Name: "is_admin", IdentityArgs: "", Kind: "f", SecurityDefiner: true, Volatile: "s", Config: []string{}, BodyHash: "abc", Grants: []model.Grant{g("public", "EXECUTE")}}},
		Views:     []model.View{{OID: o(10), Schema: "public", Name: "v_users", RelKind: "v", SecurityInvoker: true, DefinitionHash: "def"}, {OID: o(11), Schema: "storage", Name: "v"}},
		Stats: []model.TableStats{
			{OID: o(1), Schema: "public", Name: "users", RelTuples: 100, LiveTup: 100},
			{OID: o(3), Schema: "public", Name: "events_2026_01", RelTuples: -1},
			{OID: o(4), Schema: "auth", Name: "users"},
		},
		Attestation: model.Attestation{SelectPrivilegedTables: 0, ReadOnlyTx: true},
		Provider:    "supabase",
		Pooler:      "supavisor",
	}
}

func withDuplicate(r *rawCatalog) *rawCatalog {
	// Identical duplicate rows (e.g. from a multi-row LEFT JOIN) must be ignored.
	r.Relations = append(r.Relations, r.Relations[0])
	return r
}

func shuffled(r *rawCatalog, seed uint64) *rawCatalog {
	rng := rand.New(rand.NewPCG(seed, seed^0x9e3779b97f4a7c15))
	sh := func(n int, swap func(i, j int)) { rng.Shuffle(n, swap) }
	sh(len(r.Relations), func(i, j int) { r.Relations[i], r.Relations[j] = r.Relations[j], r.Relations[i] })
	sh(len(r.Columns), func(i, j int) { r.Columns[i], r.Columns[j] = r.Columns[j], r.Columns[i] })
	sh(len(r.Indexes), func(i, j int) { r.Indexes[i], r.Indexes[j] = r.Indexes[j], r.Indexes[i] })
	sh(len(r.Policies), func(i, j int) { r.Policies[i], r.Policies[j] = r.Policies[j], r.Policies[i] })
	sh(len(r.Enums), func(i, j int) { r.Enums[i], r.Enums[j] = r.Enums[j], r.Enums[i] })
	sh(len(r.Views), func(i, j int) { r.Views[i], r.Views[j] = r.Views[j], r.Views[i] })
	sh(len(r.Stats), func(i, j int) { r.Stats[i], r.Stats[j] = r.Stats[j], r.Stats[i] })
	return r
}

func TestAssembleRowsAndCanonicalize(t *testing.T) {
	f, _ := newSchemaFilter(Options{})
	at := time.Date(2026, 11, 26, 12, 0, 0, 0, time.FixedZone("EST", -5*3600))
	snap, stats, err := assemble(withDuplicate(fixture(16384)), f, "prod", at)
	if err != nil {
		t.Fatal(err)
	}
	if snap.ContentHash == "" || len(snap.ContentHash) != 64 {
		t.Fatalf("ContentHash = %q", snap.ContentHash)
	}
	if snap.SchemaVersion != model.SchemaVersion {
		t.Errorf("schema version %d", snap.SchemaVersion)
	}
	m := snap.Meta
	if m.Label != "prod" || m.ServerVersion != 160004 || m.BlockSize != 8192 || m.Provider != "supabase" ||
		m.Attestation.PoolerDetected != "supavisor" || !m.Attestation.ReadOnlyTx || m.CapturedAt.Location() != time.UTC {
		t.Errorf("meta wrong: %+v", m)
	}

	var names []string
	for _, tb := range snap.Body.Tables {
		names = append(names, tb.QualifiedName())
	}
	if !slices.Equal(names, []string{"public.events", "public.events_2026_01", "public.users"}) {
		t.Fatalf("tables = %v (auth.* must be excluded, duplicates dropped, sorted)", names)
	}
	events, part, users := snap.Body.Tables[0], snap.Body.Tables[1], snap.Body.Tables[2]
	if events.PartitionCount != 1 || !slices.Equal(events.Partitions, []string{"public.events_2026_01"}) {
		t.Errorf("partition linkage wrong: %+v", events)
	}
	if !part.IsPartition || part.ParentTable != "public.events" || part.Columns == nil {
		t.Errorf("partition child wrong: %+v", part)
	}
	if len(users.Columns) != 2 || users.Columns[0].Name != "email" || users.Columns[1].Name != "id" {
		t.Errorf("columns not attached/sorted: %+v", users.Columns)
	}
	if len(users.Indexes) != 2 || users.Indexes[0].Name != "users_email_idx" || users.Indexes[0].Valid {
		t.Errorf("indexes wrong: %+v", users.Indexes)
	}
	if len(users.Policies) != 2 || users.Policies[0].Name != "all_roles" || users.Policies[0].Roles == nil ||
		!slices.Equal(users.Policies[1].Roles, []string{"anon", "authenticated"}) {
		t.Errorf("policies wrong: %+v", users.Policies)
	}
	if users.Grants[0].Grantee != "anon" {
		t.Errorf("grants not sorted: %+v", users.Grants)
	}
	if len(users.Constraints) != 1 || len(users.Triggers) != 1 || !users.RLSEnabled {
		t.Errorf("constraints/triggers/rls wrong: %+v", users)
	}
	if len(snap.Body.Enums) != 2 || snap.Body.Enums[0].Name != "empty" || snap.Body.Enums[0].Labels == nil ||
		!slices.Equal(snap.Body.Enums[1].Labels, []string{"sad", "ok", "happy"}) {
		t.Errorf("enums wrong (label order must be preserved): %+v", snap.Body.Enums)
	}
	if len(snap.Body.Views) != 1 || !snap.Body.Views[0].SecurityInvoker {
		t.Errorf("views wrong: %+v", snap.Body.Views)
	}
	if len(snap.Body.Functions) != 1 || snap.Body.Functions[0].Config != nil {
		t.Errorf("functions wrong: %+v", snap.Body.Functions)
	}
	if _, ok := snap.TableHashes["public.users"]; !ok || snap.SchemaHashes["public"] == "" || snap.SchemaHashes["auth"] != "" {
		t.Errorf("merkle hashes wrong: %v / %v", snap.TableHashes, snap.SchemaHashes)
	}

	if len(stats.Tables) != 2 || stats.Tables[0].Name != "events_2026_01" || stats.Tables[1].Name != "users" {
		t.Errorf("stats wrong (auth excluded, sorted): %+v", stats.Tables)
	}
	if stats.StatsReset == nil || stats.CapturedAt != m.CapturedAt {
		t.Errorf("stats meta wrong: %+v", stats)
	}

	// Determinism: row order and OIDs (staging vs prod) must not change ContentHash.
	for seed := uint64(1); seed <= 5; seed++ {
		other, _, err := assemble(shuffled(withDuplicate(fixture(900000)), seed), f, "staging", at.Add(time.Hour))
		if err != nil {
			t.Fatal(err)
		}
		if other.ContentHash != snap.ContentHash {
			t.Fatalf("seed %d: ContentHash changed with row order/OIDs: %s vs %s", seed, other.ContentHash, snap.ContentHash)
		}
		a, _ := snap.MarshalCanonical()
		b, _ := other.MarshalCanonical()
		if strings.Contains(string(b), "events_2026_01\",\n      \"relkind\": \"r\"") != strings.Contains(string(a), "events_2026_01\",\n      \"relkind\": \"r\"") {
			t.Fatal("canonical JSON shape differs")
		}
	}

	// A real structural change must change the hash.
	changed := fixture(16384)
	changed.Relations[0].RLS = false
	cs, _, _ := assemble(changed, f, "prod", at)
	if cs.ContentHash == snap.ContentHash {
		t.Error("disabling RLS did not change ContentHash")
	}
	// Volatile stats must not affect the hash.
	vol := fixture(16384)
	vol.Stats[0].LiveTup = 999999
	vs, _, _ := assemble(vol, f, "prod", at)
	if vs.ContentHash != snap.ContentHash {
		t.Error("volatile stats leaked into ContentHash")
	}
}

func TestAssembleEmpty(t *testing.T) {
	f, _ := newSchemaFilter(Options{})
	snap, stats, err := assemble(&rawCatalog{}, f, "", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if snap.Body.Tables == nil || snap.Body.Views == nil || snap.Body.Enums == nil || snap.Body.Functions == nil || stats.Tables == nil {
		t.Error("empty catalog must produce non-nil slices for stable JSON")
	}
	if snap.ContentHash == "" {
		t.Error("empty catalog still needs a ContentHash")
	}
}

func TestNilConn(t *testing.T) {
	if _, _, err := Capture(context.Background(), nil, Options{}); err == nil {
		t.Error("Capture(nil) must error")
	}
	if _, err := Doctor(context.Background(), nil, Options{}); err == nil {
		t.Error("Doctor(nil) must error")
	}
}

func g(grantee, priv string) model.Grant { return model.Grant{Grantee: grantee, Privilege: priv} }

// TestCaptureLive runs the full capture against a real database when PGSEAL_TEST_DSN is set.
func TestCaptureLive(t *testing.T) {
	dsn := os.Getenv("PGSEAL_TEST_DSN")
	if dsn == "" {
		t.Skip("PGSEAL_TEST_DSN not set")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	conn, err := pgconn.Open(ctx, dsn, pgconn.Options{})
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	defer conn.Close(ctx)
	snap, stats, err := Capture(ctx, conn, Options{Label: "live"})
	if err != nil {
		t.Fatalf("capture: %v", err)
	}
	if snap.ContentHash == "" || snap.Meta.ServerVersion == 0 || stats == nil {
		t.Fatalf("incomplete snapshot: %+v", snap.Meta)
	}
	again, _, err := Capture(ctx, conn, Options{Label: "live"})
	if err != nil {
		t.Fatal(err)
	}
	if again.ContentHash != snap.ContentHash {
		t.Error("two consecutive captures differ")
	}
	att, err := Doctor(ctx, conn, Options{})
	if err != nil {
		t.Fatalf("doctor: %v", err)
	}
	t.Logf("tables=%d views=%d funcs=%d attestation=%+v", len(snap.Body.Tables), len(snap.Body.Views), len(snap.Body.Functions), att)
}
