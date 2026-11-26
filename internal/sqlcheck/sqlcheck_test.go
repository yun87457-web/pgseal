package sqlcheck

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/yun87457-web/pgseal/internal/model"
)

func lockSnap() *model.Snapshot {
	mk := func(schema, name string) model.Table {
		return model.Table{Schema: schema, Name: name, RelKind: "r", Columns: []model.Column{{Name: "id", Type: "bigint"}, {Name: "email", Type: "text"}}}
	}
	accounts := mk("public", "accounts")
	accounts.Constraints = []model.Constraint{{Name: "accounts_email_nn", Type: "c", Validated: true, Definition: "CHECK ((email IS NOT NULL))"}}
	return &model.Snapshot{Body: model.SchemaBody{Tables: []model.Table{mk("public", "users"), mk("public", "orders"), accounts, mk("app", "events")}}}
}

const pre = "SET lock_timeout = '5s'; "

func run(sql string) []model.Finding { return CheckSQL("m.sql", pre+sql, lockSnap(), Options{}) }

func rules(fs []model.Finding) string {
	var r []string
	for _, f := range fs {
		r = append(r, f.RuleID)
	}
	return strings.Join(r, ",")
}

func expect(t *testing.T, name string, fs []model.Finding, want string) {
	t.Helper()
	if got := rules(fs); got != want {
		t.Errorf("%s: rules = %q, want %q\n%+v", name, got, want, fs)
	}
}

func TestSQL001CreateIndex(t *testing.T) {
	f := run("CREATE INDEX idx ON users (email);")
	expect(t, "plain", f, "SQL-001")
	if f[0].Severity != model.SeverityBreaking || f[0].Object != "public.users" || f[0].Line != 1 || f[0].File != "m.sql" {
		t.Errorf("%+v", f[0])
	}
	expect(t, "unique", run("CREATE UNIQUE INDEX idx ON public.users (email);"), "SQL-001")
	expect(t, "concurrently", run("CREATE INDEX CONCURRENTLY idx ON users (email);"), "")
	expect(t, "created in same file", run("CREATE TABLE fresh_t (id int); ALTER TABLE fresh_t ENABLE ROW LEVEL SECURITY; CREATE INDEX i ON fresh_t (id);"), "")
	expect(t, "unknown table", run("CREATE INDEX i ON ghosts (id);"), "")
	expect(t, "quoted + only", run(`CREATE INDEX i ON ONLY "users" (id);`), "SQL-001")
	expect(t, "no lock = assume existing", CheckSQL("m.sql", pre+"CREATE INDEX i ON anything (id);", nil, Options{}), "SQL-001")
}

func TestSQL002ConcurrentlyInTxn(t *testing.T) {
	f := run("BEGIN;\nCREATE INDEX CONCURRENTLY idx ON users (email);\nCOMMIT;\nCREATE INDEX CONCURRENTLY idx2 ON users (id);")
	expect(t, "create", f, "SQL-002")
	if f[0].Line != 2 {
		t.Errorf("line %d", f[0].Line)
	}
	expect(t, "drop", run("START TRANSACTION; DROP INDEX CONCURRENTLY i; COMMIT;"), "SQL-002")
	expect(t, "reindex", run("BEGIN; REINDEX INDEX CONCURRENTLY i; END;"), "SQL-002")
	expect(t, "rollback ends txn", run("BEGIN; SELECT 1; ROLLBACK; CREATE INDEX CONCURRENTLY i ON users (id);"), "")
}

func TestSQL003VolatileDefault(t *testing.T) {
	expect(t, "now", run("ALTER TABLE users ADD COLUMN created_at timestamptz DEFAULT now();"), "SQL-003")
	expect(t, "random", run("ALTER TABLE users ADD COLUMN r float8 NOT NULL DEFAULT random();"), "SQL-003")
	expect(t, "uuid", run("ALTER TABLE users ADD COLUMN u uuid DEFAULT gen_random_uuid() NOT NULL;"), "SQL-003")
	expect(t, "clock", run("ALTER TABLE users ADD COLUMN c timestamptz DEFAULT clock_timestamp();"), "SQL-003")
	expect(t, "constant ok", run("ALTER TABLE users ADD COLUMN n int NOT NULL DEFAULT 0;"), "")
	expect(t, "text const mentioning now() ok", run("ALTER TABLE users ADD COLUMN n text DEFAULT 'now()';"), "")
	expect(t, "new table ok", run("CREATE TABLE tt (id int); ALTER TABLE tt ENABLE ROW LEVEL SECURITY; ALTER TABLE tt ADD COLUMN c timestamptz DEFAULT now();"), "")
	f := run("ALTER TABLE users\n  ADD COLUMN a int,\n  ADD COLUMN b uuid DEFAULT gen_random_uuid();")
	expect(t, "multi action", f, "SQL-003")
	if f[0].Line != 3 {
		t.Errorf("multi-action line = %d, want 3", f[0].Line)
	}
	expect(t, "old server const default", CheckSQL("m.sql", pre+"ALTER TABLE users ADD COLUMN n int DEFAULT 0;", lockSnap(), Options{ServerVersion: 100000}), "SQL-003")
}

func TestSQL004SetNotNull(t *testing.T) {
	expect(t, "bare", run("ALTER TABLE users ALTER COLUMN email SET NOT NULL;"), "SQL-004")
	expect(t, "check+validate", run("ALTER TABLE users ADD CONSTRAINT e_nn CHECK (email IS NOT NULL) NOT VALID;\nALTER TABLE users VALIDATE CONSTRAINT e_nn;\nALTER TABLE users ALTER COLUMN email SET NOT NULL;"), "")
	f := run("ALTER TABLE users ADD CONSTRAINT e_nn CHECK (email IS NOT NULL) NOT VALID;\nALTER TABLE users ALTER email SET NOT NULL;")
	expect(t, "check never validated", f, "SQL-004")
	if !strings.Contains(f[0].Hint, "VALIDATE") {
		t.Errorf("hint should mention VALIDATE: %q", f[0].Hint)
	}
	expect(t, "lock has validated check", run("ALTER TABLE accounts ALTER COLUMN email SET NOT NULL;"), "")
	expect(t, "pg11 ignores check trick", CheckSQL("m.sql", pre+"ALTER TABLE accounts ALTER COLUMN email SET NOT NULL;", lockSnap(), Options{ServerVersion: 110000}), "SQL-004")
	expect(t, "other column still flagged", run("ALTER TABLE accounts ALTER COLUMN id SET NOT NULL;"), "SQL-004")
	expect(t, "drop not null ok", run("ALTER TABLE users ALTER COLUMN email DROP NOT NULL;"), "")
}

func TestSQL005ConstraintNotValid(t *testing.T) {
	expect(t, "fk", run("ALTER TABLE orders ADD CONSTRAINT fk FOREIGN KEY (id) REFERENCES users(id);"), "SQL-005")
	expect(t, "fk not valid", run("ALTER TABLE orders ADD CONSTRAINT fk FOREIGN KEY (id) REFERENCES users(id) NOT VALID;"), "")
	expect(t, "check", run("ALTER TABLE orders ADD CONSTRAINT c CHECK (id > 0);"), "SQL-005")
	expect(t, "unnamed check", run("ALTER TABLE orders ADD CHECK (id > 0);"), "SQL-005")
	expect(t, "check not valid", run("ALTER TABLE orders ADD CONSTRAINT c CHECK (id > 0) NOT VALID;"), "")
	expect(t, "unique ok", run("ALTER TABLE orders ADD CONSTRAINT u UNIQUE (id);"), "")
	expect(t, "new table ok", run("CREATE TABLE nt (id int); ALTER TABLE nt ENABLE ROW LEVEL SECURITY; ALTER TABLE nt ADD CONSTRAINT c CHECK (id > 0);"), "")
}

func TestSQL006Destructive(t *testing.T) {
	expect(t, "drop column", run("ALTER TABLE users DROP COLUMN email;"), "SQL-006")
	expect(t, "drop column if exists", run("ALTER TABLE users DROP COLUMN IF EXISTS email;"), "SQL-006")
	expect(t, "drop without COLUMN keyword", run("ALTER TABLE users DROP email;"), "SQL-006")
	expect(t, "drop table", run("DROP TABLE orders;"), "SQL-006")
	expect(t, "drop table multi", run("DROP TABLE IF EXISTS a, b;"), "SQL-006")
	expect(t, "rename column", run("ALTER TABLE users RENAME COLUMN email TO mail;"), "SQL-006")
	expect(t, "rename table", run("ALTER TABLE users RENAME TO people;"), "SQL-006")
	expect(t, "rename view", run("ALTER VIEW v RENAME TO v2;"), "SQL-006")
	expect(t, "drop constraint ok", run("ALTER TABLE users DROP CONSTRAINT c;"), "")
	expect(t, "allow above", run("\n-- pgseal:allow-drop\nALTER TABLE users DROP COLUMN email;"), "")
	expect(t, "allow trailing", run("ALTER TABLE users DROP COLUMN email; -- pgseal:allow-drop"), "")
	expect(t, "allow block comment", run("/* pgseal:allow-drop */ DROP TABLE orders;"), "")
	f := run("\n-- pgseal:allow-drop\nDROP TABLE a;\nDROP TABLE b;")
	expect(t, "allow does not leak", f, "SQL-006")
	if f[0].Line != 4 || f[0].Object != "public.b" {
		t.Errorf("%+v", f[0])
	}
}

func TestSQL007Rewrites(t *testing.T) {
	expect(t, "vacuum full", run("VACUUM FULL users;"), "SQL-007")
	expect(t, "vacuum full analyze", run("VACUUM FULL ANALYZE users;"), "SQL-007")
	expect(t, "vacuum options", run("VACUUM (FULL, ANALYZE) users;"), "SQL-007")
	expect(t, "vacuum full false", run("VACUUM (FULL false) users;"), "")
	expect(t, "plain vacuum ok", run("VACUUM ANALYZE users;"), "")
	expect(t, "cluster", run("CLUSTER users USING users_pkey;"), "SQL-007")
	expect(t, "reindex", run("REINDEX TABLE users;"), "SQL-007")
	expect(t, "reindex concurrently", run("REINDEX TABLE CONCURRENTLY users;"), "")
	expect(t, "reindex paren concurrently", run("REINDEX (CONCURRENTLY) INDEX i;"), "")
	f := CheckSQL("m.sql", pre+"REINDEX INDEX i;", lockSnap(), Options{ServerVersion: 110000})
	if len(f) != 1 || !strings.Contains(f[0].Hint, "12") {
		t.Errorf("%+v", f)
	}
}

func TestSQL008LockTimeout(t *testing.T) {
	cs := lockSnap()
	f := CheckSQL("m.sql", "-- header\nALTER TABLE users ADD COLUMN a int;\nALTER TABLE orders ADD COLUMN b int;", cs, Options{})
	expect(t, "missing", f, "SQL-008")
	if f[0].Severity != model.SeverityWarn || f[0].Line != 2 {
		t.Errorf("%+v", f[0])
	}
	expect(t, "set before", CheckSQL("m.sql", "SET lock_timeout = '3s';\nALTER TABLE users ADD COLUMN a int;", cs, Options{}), "")
	expect(t, "set local", CheckSQL("m.sql", "BEGIN;\nSET LOCAL lock_timeout TO '3s';\nALTER TABLE users ADD COLUMN a int;\nCOMMIT;", cs, Options{}), "")
	expect(t, "set_config", CheckSQL("m.sql", "SELECT set_config('lock_timeout', '3s', false);\nALTER TABLE users ADD COLUMN a int;", cs, Options{}), "")
	expect(t, "set zero is unset", CheckSQL("m.sql", "SET lock_timeout = 0;\nALTER TABLE users ADD COLUMN a int;", cs, Options{}), "SQL-008")
	expect(t, "set after is too late", CheckSQL("m.sql", "ALTER TABLE users ADD COLUMN a int;\nSET lock_timeout='1s';", cs, Options{}), "SQL-008")
	expect(t, "fresh table only", CheckSQL("m.sql", "CREATE TABLE zz (id int);\nALTER TABLE zz ENABLE ROW LEVEL SECURITY;\nALTER TABLE zz ADD COLUMN a int;", cs, Options{}), "")
	expect(t, "drop table", CheckSQL("m.sql", "-- pgseal:allow-drop\nDROP TABLE users;", cs, Options{}), "SQL-008")
}

func TestSQL009CreateTableRLS(t *testing.T) {
	expect(t, "no rls", run("CREATE TABLE posts (id int);"), "SQL-009")
	expect(t, "enabled", run("CREATE TABLE posts (id int); ALTER TABLE posts ENABLE ROW LEVEL SECURITY;"), "")
	f := run("CREATE TABLE posts (id int); ALTER TABLE posts DISABLE ROW LEVEL SECURITY;")
	expect(t, "disabled", f, "SQL-009")
	if !strings.Contains(f[0].Message, "DISABLED") {
		t.Errorf("%q", f[0].Message)
	}
	f = run("CREATE TABLE public.posts (id int);\nALTER TABLE public.posts ENABLE ROW LEVEL SECURITY;\nCREATE POLICY p ON public.posts FOR SELECT TO anon USING (true);")
	expect(t, "using true anon", f, "SQL-009")
	if f[0].Severity != model.SeverityBreaking || f[0].Line != 1 {
		t.Errorf("%+v", f[0])
	}
	f = run("CREATE TABLE posts (id int); ALTER TABLE posts ENABLE ROW LEVEL SECURITY; CREATE POLICY p ON posts TO authenticated USING ((true));")
	if len(f) != 1 || f[0].Severity != model.SeverityWarn {
		t.Errorf("authenticated: %+v", f)
	}
	expect(t, "service_role only", run("CREATE TABLE posts (id int); ALTER TABLE posts ENABLE ROW LEVEL SECURITY; CREATE POLICY p ON posts TO service_role USING (true);"), "")
	expect(t, "scoped policy", run("CREATE TABLE posts (id int); ALTER TABLE posts ENABLE ROW LEVEL SECURITY; CREATE POLICY p ON posts USING (auth.uid() = id);"), "")
	expect(t, "restrictive true", run("CREATE TABLE posts (id int); ALTER TABLE posts ENABLE ROW LEVEL SECURITY; CREATE POLICY p ON posts AS RESTRICTIVE USING (true);"), "")
	expect(t, "private schema", run("CREATE TABLE private.posts (id int);"), "")
	expect(t, "temp table", run("CREATE TEMP TABLE posts (id int);"), "")
	expect(t, "partition child", run("CREATE TABLE posts_p1 PARTITION OF posts FOR VALUES FROM (1) TO (2);"), "")
	expect(t, "if not exists quoted", run(`CREATE TABLE IF NOT EXISTS public."Posts" (id int);`), "SQL-009")
	f = CheckSQL("m.sql", "CREATE TABLE api.t (id int);\nCREATE TABLE public.u (id int);", nil, Options{ExposedSchemas: []string{"api"}})
	if len(f) != 1 || f[0].Object != "api.t" || f[0].Line != 1 {
		t.Errorf("custom exposed: %+v", f)
	}
}

func TestLexerIgnoresNonCode(t *testing.T) {
	sql := `-- DROP TABLE users;
/* DROP TABLE orders; /* nested DROP TABLE users; */ still comment; DROP TABLE x; */
SELECT 'DROP TABLE users;', E'it\'s; DROP TABLE orders;', "DROP TABLE";
CREATE FUNCTION f() RETURNS void LANGUAGE plpgsql AS $$
BEGIN
  DROP TABLE users;
  ALTER TABLE users ALTER COLUMN email SET NOT NULL;
  EXECUTE $inner$ DROP TABLE orders $inner$;
END;
$$;
CREATE FUNCTION g() RETURNS void LANGUAGE sql AS $body$ DROP TABLE users; CREATE INDEX i ON users(id); $body$;
`
	expect(t, "non-code", run(sql), "")
}

func TestLexerBeginAtomic(t *testing.T) {
	sql := "CREATE FUNCTION f() RETURNS int LANGUAGE sql BEGIN ATOMIC\n  SELECT CASE WHEN true THEN 1 ELSE 2 END;\n  SELECT 2;\nEND;\nDROP TABLE users;"
	f := run(sql)
	expect(t, "atomic", f, "SQL-006")
	if f[0].Line != 5 {
		t.Errorf("line %d, want 5", f[0].Line)
	}
}

func TestLineNumberAccuracy(t *testing.T) {
	sql := "\n\n-- comment\n/* multi\nline\ncomment */\nSELECT 1;\n\nCREATE FUNCTION f() RETURNS void AS $$\nline a\nline b\n$$ LANGUAGE sql;\n\nCREATE INDEX i1 ON users (id);\n" +
		"SELECT 'multi\nline string';\nALTER TABLE users\n  ADD COLUMN x int,\n  DROP COLUMN email;\r\nDROP TABLE orders;\n"
	f := CheckSQL("m.sql", "SET lock_timeout='1s';"+sql, lockSnap(), Options{})
	var got []string
	for _, x := range f {
		got = append(got, x.RuleID+"@"+itoa(x.Line))
	}
	want := "SQL-001@14,SQL-006@19,SQL-006@20"
	if strings.Join(got, ",") != want {
		t.Errorf("got %v want %s", got, want)
	}
	// CRLF files keep the same line numbers.
	crlf := strings.ReplaceAll("SET lock_timeout='1s';\nSELECT 1;\n\nCREATE INDEX i ON users (id);", "\n", "\r\n")
	if f := CheckSQL("m.sql", crlf, lockSnap(), Options{}); len(f) != 1 || f[0].Line != 4 {
		t.Errorf("crlf: %+v", f)
	}
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	s := ""
	for n > 0 {
		s = string(rune('0'+n%10)) + s
		n /= 10
	}
	return s
}

func TestCheckPaths(t *testing.T) {
	dir := t.TempDir()
	must := func(p, c string) string {
		full := filepath.Join(dir, p)
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(c), 0o600); err != nil {
			t.Fatal(err)
		}
		return full
	}
	a := must("001_a.sql", "SET lock_timeout='1s';\nCREATE INDEX i ON users (id);\n")
	b := must("sub/002_b.sql", "SET lock_timeout='1s';\nDROP TABLE orders;\n")
	must("notes.txt", "DROP TABLE users;")
	f, err := CheckPaths([]string{dir}, lockSnap(), Options{})
	if err != nil || len(f) != 2 {
		t.Fatalf("%v %+v", err, f)
	}
	if f[0].File != a || f[1].File != b || f[0].RuleID != "SQL-001" || f[1].RuleID != "SQL-006" {
		t.Errorf("%+v", f)
	}
	f, err = CheckPaths([]string{b}, lockSnap(), Options{})
	if err != nil || len(f) != 1 {
		t.Fatalf("single file: %v %+v", err, f)
	}
	if _, err := CheckPaths([]string{filepath.Join(dir, "missing.sql")}, nil, Options{}); err == nil {
		t.Fatal("missing path must error")
	}
	if f, err := CheckPaths(nil, nil, Options{}); err != nil || f == nil || len(f) != 0 {
		t.Fatalf("empty: %v %v", f, err)
	}
}

func TestEmptyAndBOM(t *testing.T) {
	if f := CheckSQL("m.sql", "", nil, Options{}); f == nil || len(f) != 0 {
		t.Fatal("empty content")
	}
	expect(t, "bom", CheckSQL("m.sql", "\ufeffSET lock_timeout='1s';\nCREATE INDEX i ON users (id);", lockSnap(), Options{}), "SQL-001")
}

func FuzzCheckSQL(f *testing.F) {
	for _, s := range []string{"", "DROP TABLE x;", "$$", "$a$ x", "/* /* */", "'unterminated", "E'\\'", "ALTER TABLE", "ALTER TABLE t ADD", "CREATE POLICY p ON", "VACUUM (", "CREATE TABLE t (", "BEGIN ATOMIC", "\"", "ALTER TABLE t ALTER COLUMN"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		a := CheckSQL("f.sql", s, lockSnap(), Options{})
		b := CheckSQL("f.sql", s, lockSnap(), Options{})
		if len(a) != len(b) {
			t.Fatal("nondeterministic")
		}
		for _, x := range a {
			if x.Line < 1 {
				t.Fatalf("bad line in %+v", x)
			}
		}
	})
}
