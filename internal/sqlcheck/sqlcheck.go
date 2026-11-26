// Package sqlcheck lints SQL migrations against a catalog snapshot for
// lock-heavy, destructive, and RLS-unsafe DDL.
package sqlcheck

import (
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/yun87457-web/pgseal/internal/model"
)

// Options controls the checker.
type Options struct {
	ExposedSchemas []string // default: ["public"]
	ServerVersion  int      // server_version_num; 0 = assume modern (>= 12)
}

const maxFileBytes = 16 << 20

type createdTable struct {
	schema, name string
	line         int
	enabled      bool
	disabled     bool
	policyReach  int // 0 none, 1 authenticated, 2 public/anon
	policyName   string
}

type notNullCheck struct {
	col       string
	validated bool
}

type checker struct {
	file       string
	lock       *model.Snapshot
	opts       Options
	exposed    map[string]bool
	lockTables map[string]*model.Table

	created      map[string]*createdTable
	createdOrder []string
	checks       map[string]map[string]*notNullCheck // table key -> constraint name -> info

	txn            bool
	lockTimeoutSet bool
	reported008    bool
	out            []model.Finding
}

// CheckSQL lints one migration file's content.
func CheckSQL(filename, content string, lock *model.Snapshot, opts Options) []model.Finding {
	content = strings.TrimPrefix(content, "\ufeff")
	c := &checker{file: filename, lock: lock, opts: opts, exposed: map[string]bool{},
		lockTables: map[string]*model.Table{}, created: map[string]*createdTable{}, checks: map[string]map[string]*notNullCheck{}}
	schemas := opts.ExposedSchemas
	if len(schemas) == 0 {
		schemas = []string{"public"}
	}
	for _, s := range schemas {
		c.exposed[s] = true
	}
	if lock != nil {
		for i := range lock.Body.Tables {
			t := &lock.Body.Tables[i]
			c.lockTables[t.QualifiedName()] = t
		}
	}
	toks, cmts := lex(content)
	stmts := split(toks, cmts)
	for i := range stmts {
		c.statement(&stmts[i])
	}
	c.finish()
	sort.SliceStable(c.out, func(i, j int) bool {
		if c.out[i].Line != c.out[j].Line {
			return c.out[i].Line < c.out[j].Line
		}
		return c.out[i].RuleID < c.out[j].RuleID
	})
	if c.out == nil {
		return []model.Finding{}
	}
	return c.out
}

// CheckPaths lints files and directories (recursively, *.sql only).
func CheckPaths(paths []string, lock *model.Snapshot, opts Options) ([]model.Finding, error) {
	var files []string
	for _, p := range paths {
		fi, err := os.Stat(p)
		if err != nil {
			if m, gerr := filepath.Glob(p); gerr == nil && len(m) > 0 {
				sort.Strings(m)
				files = append(files, m...)
				continue
			}
			return nil, fmt.Errorf("sqlcheck: %w", err)
		}
		if !fi.IsDir() {
			files = append(files, p)
			continue
		}
		err = filepath.WalkDir(p, func(path string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if !d.IsDir() && strings.EqualFold(filepath.Ext(path), ".sql") {
				files = append(files, path)
			}
			return nil
		})
		if err != nil {
			return nil, fmt.Errorf("sqlcheck: walk %s: %w", p, err)
		}
	}
	out := []model.Finding{}
	for _, f := range files {
		fi, err := os.Stat(f)
		if err != nil {
			return nil, fmt.Errorf("sqlcheck: %w", err)
		}
		if fi.Size() > maxFileBytes {
			return nil, fmt.Errorf("sqlcheck: %s is %d bytes, exceeds %d byte limit", f, fi.Size(), maxFileBytes)
		}
		b, err := os.ReadFile(f)
		if err != nil {
			return nil, fmt.Errorf("sqlcheck: %w", err)
		}
		out = append(out, CheckSQL(f, string(b), lock, opts)...)
	}
	return out, nil
}

// ---------------------------------------------------------------- helpers

func (c *checker) add(rule, kind string, sev model.Severity, line int, obj, msg, hint string) {
	c.out = append(c.out, model.Finding{RuleID: rule, Kind: kind, Severity: sev, Object: obj,
		Message: msg, Hint: hint, File: c.file, Line: line})
}

func parseName(toks []token, i int) (schema, name string, next int, ok bool) {
	part := func(j int) (string, bool) {
		if j >= len(toks) {
			return "", false
		}
		switch toks[j].kind {
		case tWord:
			return strings.ToLower(toks[j].text), true
		case tIdent:
			return toks[j].text, true
		}
		return "", false
	}
	p1, ok := part(i)
	if !ok {
		return "", "", i, false
	}
	parts := []string{p1}
	j := i + 1
	for len(parts) < 3 && j+1 < len(toks) && toks[j].kind == tPunct && toks[j].text == "." {
		p, ok := part(j + 1)
		if !ok {
			break
		}
		parts = append(parts, p)
		j += 2
	}
	switch len(parts) {
	case 1:
		name = parts[0]
	case 2:
		schema, name = parts[0], parts[1]
	default:
		schema, name = parts[1], parts[2]
	}
	return schema, name, j, true
}

// resolve returns the catalog key for a possibly unqualified table name.
func (c *checker) resolve(schema, name string) (string, string) {
	if schema != "" {
		return schema, name
	}
	if _, ok := c.lockTables["public."+name]; ok {
		return "public", name
	}
	var cands []string
	for k, t := range c.lockTables {
		if t.Name == name {
			cands = append(cands, k)
		}
	}
	if len(cands) > 0 {
		sort.Strings(cands)
		t := c.lockTables[cands[0]]
		return t.Schema, t.Name
	}
	return "public", name
}

// exists reports whether the table pre-exists this migration.
func (c *checker) exists(schema, name string) bool {
	s, n := c.resolve(schema, name)
	key := s + "." + n
	if _, ok := c.created[key]; ok {
		return false
	}
	if c.lock == nil {
		return true
	}
	_, ok := c.lockTables[key]
	return ok
}

func (c *checker) key(schema, name string) string {
	s, n := c.resolve(schema, name)
	return s + "." + n
}

func (s *statement) allowDrop() bool {
	for _, cm := range s.comments {
		if strings.Contains(strings.ToLower(cm.text), "pgseal:allow-drop") {
			return true
		}
	}
	return false
}

func splitActions(toks []token) [][]token {
	var out [][]token
	var cur []token
	depth := 0
	for _, t := range toks {
		if t.kind == tPunct {
			switch t.text {
			case "(":
				depth++
			case ")":
				if depth > 0 {
					depth--
				}
			case ",":
				if depth == 0 {
					out = append(out, cur)
					cur = nil
					continue
				}
			case ";":
				if depth == 0 {
					continue
				}
			}
		}
		cur = append(cur, t)
	}
	if len(cur) > 0 {
		out = append(out, cur)
	}
	return out
}

func upAt(toks []token, i int) string {
	if i < 0 || i >= len(toks) || toks[i].kind != tWord {
		return ""
	}
	return toks[i].up
}

func (c *checker) lockRisk(line int, what string) {
	if c.lockTimeoutSet || c.reported008 {
		return
	}
	c.reported008 = true
	c.add("SQL-008", "MISSING_LOCK_TIMEOUT", model.SeverityWarn, line, c.file,
		fmt.Sprintf("%s takes a lock but the migration never sets lock_timeout: it can queue behind a long transaction and block all traffic", what),
		"Add SET lock_timeout = '5s'; (or SET LOCAL inside the transaction) before the first DDL statement.")
}

// ---------------------------------------------------------------- statements

func (c *checker) statement(s *statement) {
	switch s.up(0) {
	case "BEGIN":
		if s.up(1) != "ATOMIC" {
			c.txn = true
		}
	case "START":
		if s.up(1) == "TRANSACTION" {
			c.txn = true
		}
	case "COMMIT", "END", "ROLLBACK", "ABORT":
		c.txn = false
	case "SET":
		c.setStmt(s)
	case "SELECT":
		for i, t := range s.toks {
			if t.kind == tWord && strings.EqualFold(t.text, "set_config") && i+2 < len(s.toks) &&
				s.toks[i+2].kind == tString && strings.EqualFold(strings.Trim(s.toks[i+2].text, "'"), "lock_timeout") {
				c.lockTimeoutSet = true
			}
		}
	case "CREATE":
		c.create(s)
	case "ALTER":
		c.alter(s)
	case "DROP":
		c.drop(s)
	case "VACUUM":
		c.vacuum(s)
	case "CLUSTER":
		c.add("SQL-007", "TABLE_REWRITE_LOCK", model.SeverityBreaking, s.line, c.file,
			"CLUSTER rewrites the table under an ACCESS EXCLUSIVE lock", "Use pg_repack, or schedule a maintenance window.")
		c.lockRisk(s.line, "CLUSTER")
	case "REINDEX":
		c.reindex(s)
	case "TRUNCATE":
		c.lockRisk(s.line, "TRUNCATE")
	case "LOCK":
		c.lockRisk(s.line, "LOCK TABLE")
	}
}

func (c *checker) setStmt(s *statement) {
	i := 1
	if w := s.up(i); w == "SESSION" || w == "LOCAL" {
		i++
	}
	if !strings.EqualFold(tokText(s.toks, i), "lock_timeout") {
		return
	}
	i++
	if t := s.toks; i < len(t) && (t[i].text == "=" || upAt(t, i) == "TO") {
		i++
	}
	if i >= len(s.toks) {
		return
	}
	v := strings.Trim(s.toks[i].text, "'")
	if v == "0" || strings.EqualFold(v, "default") || strings.HasPrefix(v, "0ms") || v == "0s" {
		c.lockTimeoutSet = false
		return
	}
	c.lockTimeoutSet = true
}

func tokText(toks []token, i int) string {
	if i < 0 || i >= len(toks) {
		return ""
	}
	return toks[i].text
}

func (c *checker) create(s *statement) {
	i := 1
	if s.up(i) == "OR" && s.up(i+1) == "REPLACE" {
		i += 2
	}
	switch s.up(i) {
	case "UNIQUE":
		i++
		if s.up(i) == "INDEX" {
			c.createIndex(s, i)
		}
	case "INDEX":
		c.createIndex(s, i)
	case "TABLE":
		c.createTable(s, i)
	case "UNLOGGED":
		if s.up(i+1) == "TABLE" {
			c.createTable(s, i+1)
		}
	case "POLICY":
		c.createPolicy(s, i)
	case "TRIGGER", "CONSTRAINT":
		for j := i + 1; j < len(s.toks); j++ {
			if s.up(j) == "ON" {
				sch, n, _, ok := parseName(s.toks, j+1)
				if ok && c.exists(sch, n) {
					c.lockRisk(s.line, "CREATE TRIGGER")
				}
				break
			}
		}
	}
}

func (c *checker) createIndex(s *statement, at int) {
	i := at + 1
	concurrently := false
	if s.up(i) == "CONCURRENTLY" {
		concurrently = true
		i++
	}
	on := -1
	for j := i; j < len(s.toks); j++ {
		if s.up(j) == "ON" {
			on = j
			break
		}
	}
	if on < 0 {
		return
	}
	j := on + 1
	if s.up(j) == "ONLY" {
		j++
	}
	sch, name, _, ok := parseName(s.toks, j)
	if !ok {
		return
	}
	q := c.key(sch, name)
	exists := c.exists(sch, name)
	if concurrently {
		if c.txn {
			c.add("SQL-002", "CONCURRENTLY_IN_TXN", model.SeverityBreaking, s.line, q,
				"CREATE INDEX CONCURRENTLY cannot run inside a transaction block (BEGIN ... COMMIT); it will fail at runtime",
				"Remove the surrounding BEGIN/COMMIT or run this statement in its own migration (no implicit transaction).")
		}
		if exists {
			c.lockRisk(s.line, "CREATE INDEX CONCURRENTLY")
		}
		return
	}
	if exists {
		c.add("SQL-001", "INDEX_NOT_CONCURRENT", model.SeverityBreaking, s.line, q,
			fmt.Sprintf("CREATE INDEX on existing table %s blocks all writes for the duration of the build", q),
			"Use CREATE INDEX CONCURRENTLY (outside a transaction block).")
		c.lockRisk(s.line, "CREATE INDEX")
	}
}

func (c *checker) createTable(s *statement, at int) {
	i := at + 1
	if s.up(i) == "IF" && s.up(i+1) == "NOT" && s.up(i+2) == "EXISTS" {
		i += 3
	}
	sch, name, next, ok := parseName(s.toks, i)
	if !ok {
		return
	}
	// Temp tables are session-local, partitions inherit management from their parent.
	for j := 1; j < at; j++ {
		if w := s.up(j); w == "TEMP" || w == "TEMPORARY" {
			return
		}
	}
	for j := next; j < len(s.toks) && j < next+4; j++ {
		if s.up(j) == "PARTITION" && s.up(j+1) == "OF" {
			return
		}
	}
	s2, n2 := c.resolveNew(sch, name)
	key := s2 + "." + n2
	if _, dup := c.created[key]; !dup {
		c.createdOrder = append(c.createdOrder, key)
	}
	c.created[key] = &createdTable{schema: s2, name: n2, line: s.line}
}

// resolveNew qualifies a table being created: unqualified means public (default search_path).
func (c *checker) resolveNew(schema, name string) (string, string) {
	if schema == "" {
		schema = "public"
	}
	return schema, name
}

func (c *checker) createPolicy(s *statement, at int) {
	on := -1
	for j := at + 1; j < len(s.toks); j++ {
		if s.up(j) == "ON" {
			on = j
			break
		}
	}
	if on < 0 {
		return
	}
	sch, name, next, ok := parseName(s.toks, on+1)
	if !ok {
		return
	}
	key := c.key(sch, name)
	if sch == "" {
		key = "public." + name
	}
	ct := c.created[key]
	if ct == nil {
		return
	}
	permissive := true
	reach := 2 // no TO clause means PUBLIC
	var useExpr, chkExpr []token
	for j := next; j < len(s.toks); j++ {
		switch s.up(j) {
		case "AS":
			if s.up(j+1) == "RESTRICTIVE" {
				permissive = false
			}
		case "TO":
			reach = 0
			for k := j + 1; k < len(s.toks); k++ {
				w := strings.ToLower(s.toks[k].text)
				if s.up(k) == "USING" || s.up(k) == "WITH" || s.toks[k].text == ";" {
					break
				}
				switch w {
				case "public", "anon":
					reach = 2
				case "authenticated":
					if reach < 1 {
						reach = 1
					}
				}
			}
		case "USING":
			useExpr, j = parenGroup(s.toks, j+1)
		case "WITH":
			if s.up(j+1) == "CHECK" {
				chkExpr, j = parenGroup(s.toks, j+2)
			}
		}
	}
	if !permissive {
		return
	}
	if (isTrueExpr(useExpr) || isTrueExpr(chkExpr)) && reach > ct.policyReach {
		ct.policyReach = reach
		ct.policyName = tokText(s.toks, at+1)
	}
}

// parenGroup returns the tokens inside the parenthesised group starting at toks[i] and the index of its last token.
func parenGroup(toks []token, i int) ([]token, int) {
	if i >= len(toks) || toks[i].text != "(" || toks[i].kind != tPunct {
		return nil, i - 1
	}
	depth := 0
	for j := i; j < len(toks); j++ {
		if toks[j].kind == tPunct {
			switch toks[j].text {
			case "(":
				depth++
			case ")":
				depth--
				if depth == 0 {
					return toks[i+1 : j], j
				}
			}
		}
	}
	return toks[i+1:], len(toks) - 1
}

func isTrueExpr(toks []token) bool {
	if len(toks) == 0 {
		return false
	}
	var b strings.Builder
	for _, t := range toks {
		b.WriteString(strings.ToLower(t.text))
	}
	e := b.String()
	for len(e) >= 2 && e[0] == '(' && e[len(e)-1] == ')' {
		e = e[1 : len(e)-1]
	}
	return e == "true" || e == "1=1"
}

func (c *checker) drop(s *statement) {
	switch s.up(1) {
	case "TABLE":
		i := 2
		if s.up(i) == "IF" && s.up(i+1) == "EXISTS" {
			i += 2
		}
		var names []string
		for i < len(s.toks) {
			sch, n, next, ok := parseName(s.toks, i)
			if !ok {
				break
			}
			if sch == "" {
				sch = "public"
			}
			names = append(names, sch+"."+n)
			i = next
			if i < len(s.toks) && s.toks[i].text == "," {
				i++
				continue
			}
			break
		}
		obj := strings.Join(names, ", ")
		if obj == "" {
			obj = c.file
		}
		if !s.allowDrop() {
			c.add("SQL-006", "DESTRUCTIVE_DDL", model.SeverityBreaking, s.line, obj,
				fmt.Sprintf("DROP TABLE %s permanently destroys data and breaks every consumer", obj),
				"Add a '-- pgseal:allow-drop' comment on the line above if this is intentional.")
		}
		c.lockRisk(s.line, "DROP TABLE")
	case "INDEX":
		i := 2
		if s.up(i) == "CONCURRENTLY" {
			if c.txn {
				c.add("SQL-002", "CONCURRENTLY_IN_TXN", model.SeverityBreaking, s.line, c.file,
					"DROP INDEX CONCURRENTLY cannot run inside a transaction block (BEGIN ... COMMIT)",
					"Run it in its own migration without an enclosing transaction.")
			}
			return
		}
		c.lockRisk(s.line, "DROP INDEX")
	}
}

func (c *checker) vacuum(s *statement) {
	full := false
	i := 1
	if i < len(s.toks) && s.toks[i].text == "(" {
		grp, _ := parenGroup(s.toks, i)
		for k, t := range grp {
			if t.kind == tWord && t.up == "FULL" {
				full = true
				if k+1 < len(grp) {
					if v := strings.ToUpper(grp[k+1].text); v == "FALSE" || v == "OFF" || v == "0" {
						full = false
					}
				}
			}
		}
	} else {
		for ; i < len(s.toks); i++ {
			w := s.up(i)
			if w == "FULL" {
				full = true
			} else if w != "FREEZE" && w != "VERBOSE" && w != "ANALYZE" && w != "ANALYSE" {
				break
			}
		}
	}
	if full {
		c.add("SQL-007", "TABLE_REWRITE_LOCK", model.SeverityBreaking, s.line, c.file,
			"VACUUM FULL rewrites the table under an ACCESS EXCLUSIVE lock",
			"Use plain VACUUM, or pg_repack for online compaction.")
		c.lockRisk(s.line, "VACUUM FULL")
	}
}

func (c *checker) reindex(s *statement) {
	conc := false
	for j := 1; j < len(s.toks) && j < 12; j++ {
		if s.up(j) == "CONCURRENTLY" {
			conc = true
		}
	}
	if conc {
		if c.txn {
			c.add("SQL-002", "CONCURRENTLY_IN_TXN", model.SeverityBreaking, s.line, c.file,
				"REINDEX CONCURRENTLY cannot run inside a transaction block (BEGIN ... COMMIT)",
				"Run it in its own migration without an enclosing transaction.")
		}
		return
	}
	hint := "Use REINDEX ... CONCURRENTLY (PostgreSQL 12+)."
	if v := c.opts.ServerVersion; v > 0 && v < 120000 {
		hint = "REINDEX CONCURRENTLY needs PostgreSQL 12+; on this server create a new index CONCURRENTLY and swap."
	}
	c.add("SQL-007", "TABLE_REWRITE_LOCK", model.SeverityBreaking, s.line, c.file,
		"REINDEX without CONCURRENTLY blocks reads or writes on the table while it rebuilds", hint)
	c.lockRisk(s.line, "REINDEX")
}

// ---------------------------------------------------------------- ALTER

func (c *checker) alter(s *statement) {
	if s.up(1) != "TABLE" {
		c.alterOther(s)
		return
	}
	i := 2
	if s.up(i) == "IF" && s.up(i+1) == "EXISTS" {
		i += 2
	}
	if s.up(i) == "ONLY" {
		i++
	}
	sch, name, next, ok := parseName(s.toks, i)
	if !ok {
		return
	}
	if next < len(s.toks) && s.toks[next].text == "*" {
		next++
	}
	existing := c.exists(sch, name)
	key := c.key(sch, name)
	if sch == "" {
		if _, ok := c.created["public."+name]; ok {
			key = "public." + name
		}
	}
	if existing {
		c.lockRisk(s.line, "ALTER TABLE")
	}
	for _, act := range splitActions(s.toks[next:]) {
		if len(act) == 0 {
			continue
		}
		c.alterAction(s, key, existing, act)
	}
}

func (c *checker) alterOther(s *statement) {
	switch s.up(1) {
	case "VIEW", "MATERIALIZED", "SCHEMA", "TYPE", "SEQUENCE", "INDEX", "FOREIGN", "FUNCTION", "DOMAIN":
	default:
		return
	}
	depth := 0
	for _, t := range s.toks {
		if t.kind == tPunct {
			if t.text == "(" {
				depth++
			} else if t.text == ")" && depth > 0 {
				depth--
			}
		}
		if depth == 0 && t.kind == tWord && t.up == "RENAME" && !s.allowDrop() {
			c.add("SQL-006", "DESTRUCTIVE_DDL", model.SeverityBreaking, t.line, c.file,
				fmt.Sprintf("ALTER %s ... RENAME breaks every consumer that uses the old name", s.up(1)),
				"Add a '-- pgseal:allow-drop' comment if the rename is coordinated with consumers.")
			return
		}
	}
}

var volatileFns = map[string]bool{
	"now": true, "random": true, "gen_random_uuid": true, "clock_timestamp": true, "uuid_generate_v4": true,
	"uuid_generate_v1": true, "timeofday": true, "nextval": true, "statement_timestamp": true,
	"transaction_timestamp": true, "txid_current": true, "gen_random_bytes": true, "uuid_generate_v1mc": true,
}

var defaultStop = map[string]bool{
	"NOT": true, "NULL": true, "CONSTRAINT": true, "CHECK": true, "REFERENCES": true, "PRIMARY": true,
	"UNIQUE": true, "GENERATED": true, "COLLATE": true, "DEFAULT": true,
}

func (c *checker) alterAction(s *statement, key string, existing bool, act []token) {
	line := act[0].line
	switch upAt(act, 0) {
	case "ADD":
		j := 1
		if upAt(act, j) == "COLUMN" {
			c.addColumn(key, existing, act, j+1, line)
			return
		}
		switch upAt(act, j) {
		case "CONSTRAINT", "CHECK", "FOREIGN", "UNIQUE", "PRIMARY", "EXCLUDE":
			c.addConstraint(key, existing, act, line)
			return
		}
		c.addColumn(key, existing, act, j, line)
	case "DROP":
		if upAt(act, 1) == "CONSTRAINT" {
			return
		}
		j := 1
		if upAt(act, j) == "COLUMN" {
			j++
		}
		if upAt(act, j) == "IF" && upAt(act, j+1) == "EXISTS" {
			j += 2
		}
		col := tokText(act, j)
		if !s.allowDrop() {
			c.add("SQL-006", "DESTRUCTIVE_DDL", model.SeverityBreaking, line, key+"."+col,
				fmt.Sprintf("DROP COLUMN %s.%s permanently destroys data and breaks consumers still selecting it", key, col),
				"Add a '-- pgseal:allow-drop' comment on the line above if this is intentional.")
		}
	case "RENAME":
		if !s.allowDrop() {
			c.add("SQL-006", "DESTRUCTIVE_DDL", model.SeverityBreaking, line, key,
				fmt.Sprintf("RENAME on %s breaks every consumer that uses the old name", key),
				"Add a '-- pgseal:allow-drop' comment if the rename is coordinated with consumers; otherwise add the new name and migrate gradually.")
		}
	case "ALTER":
		c.alterColumn(key, existing, act, line)
	case "VALIDATE":
		if upAt(act, 1) == "CONSTRAINT" {
			if ck := c.checks[key][tokText(act, 2)]; ck != nil {
				ck.validated = true
			}
		}
	case "ENABLE", "DISABLE":
		if upAt(act, 1) == "ROW" && upAt(act, 2) == "LEVEL" && upAt(act, 3) == "SECURITY" {
			if ct := c.created[key]; ct != nil {
				if upAt(act, 0) == "ENABLE" {
					ct.enabled, ct.disabled = true, false
				} else {
					ct.enabled, ct.disabled = false, true
				}
			}
		}
	}
}

func (c *checker) addColumn(key string, existing bool, act []token, j, line int) {
	if !existing {
		return
	}
	if upAt(act, j) == "IF" && upAt(act, j+1) == "NOT" && upAt(act, j+2) == "EXISTS" {
		j += 3
	}
	col := tokText(act, j)
	depth := 0
	for k := j; k < len(act); k++ {
		t := act[k]
		if t.kind == tPunct {
			if t.text == "(" {
				depth++
			} else if t.text == ")" && depth > 0 {
				depth--
			}
		}
		if depth != 0 || t.kind != tWord || t.up != "DEFAULT" {
			continue
		}
		var expr []token
		d2 := 0
		for m := k + 1; m < len(act); m++ {
			x := act[m]
			if x.kind == tPunct {
				if x.text == "(" {
					d2++
				} else if x.text == ")" && d2 > 0 {
					d2--
				}
			}
			if d2 == 0 && x.kind == tWord && defaultStop[x.up] {
				break
			}
			expr = append(expr, x)
		}
		volatile := ""
		for m, x := range expr {
			if x.kind == tWord && volatileFns[strings.ToLower(x.text)] && m+1 < len(expr) && expr[m+1].text == "(" {
				volatile = strings.ToLower(x.text) + "()"
				break
			}
		}
		oldServer := c.opts.ServerVersion > 0 && c.opts.ServerVersion < 110000
		switch {
		case volatile != "":
			c.add("SQL-003", "VOLATILE_DEFAULT_REWRITE", model.SeverityBreaking, line, key+"."+col,
				fmt.Sprintf("ADD COLUMN %s.%s DEFAULT %s is volatile: Postgres rewrites the whole table under an ACCESS EXCLUSIVE lock", key, col, volatile),
				"Add the column without a default, backfill in batches, then SET DEFAULT.")
		case oldServer:
			c.add("SQL-003", "VOLATILE_DEFAULT_REWRITE", model.SeverityBreaking, line, key+"."+col,
				fmt.Sprintf("ADD COLUMN %s.%s with a DEFAULT rewrites the table on PostgreSQL < 11", key, col),
				"Add the column without a default, backfill in batches, then SET DEFAULT.")
		}
		return
	}
}

func (c *checker) addConstraint(key string, existing bool, act []token, line int) {
	name := ""
	j := 1
	if upAt(act, 1) == "CONSTRAINT" {
		name = tokText(act, 2)
		j = 3
	}
	kind := upAt(act, j)
	notValid := false
	for k := 0; k+1 < len(act); k++ {
		if upAt(act, k) == "NOT" && upAt(act, k+1) == "VALID" {
			notValid = true
		}
	}
	if kind == "CHECK" {
		grp, _ := parenGroup(act, j+1)
		for k := 0; k+2 < len(grp); k++ {
			if upAt(grp, k+1) == "IS" && upAt(grp, k+2) == "NOT" && upAt(grp, k+3) == "NULL" && name != "" {
				if c.checks[key] == nil {
					c.checks[key] = map[string]*notNullCheck{}
				}
				c.checks[key][name] = &notNullCheck{col: strings.ToLower(grp[k].text), validated: !notValid}
			}
		}
	}
	if (kind == "CHECK" || kind == "FOREIGN") && !notValid && existing {
		c.add("SQL-005", "CONSTRAINT_NOT_NOT_VALID", model.SeverityWarn, line, key,
			fmt.Sprintf("ADD %s constraint on existing table %s validates every row while holding a blocking lock", kind, key),
			"Add the constraint with NOT VALID, then run ALTER TABLE ... VALIDATE CONSTRAINT in a separate step.")
	}
}

func (c *checker) alterColumn(key string, existing bool, act []token, line int) {
	idx := 1
	if upAt(act, idx) == "COLUMN" {
		idx++
	}
	col := tokText(act, idx)
	for k := idx + 1; k+2 < len(act); k++ {
		if upAt(act, k) == "SET" && upAt(act, k+1) == "NOT" && upAt(act, k+2) == "NULL" {
			c.setNotNull(key, existing, col, line)
			return
		}
	}
}

func (c *checker) setNotNull(key string, existing bool, col string, line int) {
	if !existing {
		return
	}
	lcol := strings.ToLower(col)
	v := c.opts.ServerVersion
	modern := v == 0 || v >= 120000
	safe := false
	pending := false
	if modern {
		for _, ck := range c.checks[key] {
			if ck.col == lcol {
				if ck.validated {
					safe = true
				} else {
					pending = true
				}
			}
		}
		if !safe {
			if t := c.lockTables[key]; t != nil {
				for _, k := range t.Constraints {
					d := strings.ToLower(k.Definition)
					if k.Type == "c" && k.Validated && strings.Contains(d, "is not null") && strings.Contains(d, lcol) {
						safe = true
					}
				}
			}
		}
	}
	if safe {
		return
	}
	hint := "First ADD CONSTRAINT ... CHECK (" + col + " IS NOT NULL) NOT VALID, VALIDATE CONSTRAINT it, then SET NOT NULL (PostgreSQL 12+ skips the scan)."
	if !modern {
		hint = "PostgreSQL < 12 always scans the table for SET NOT NULL; schedule a window or use a trigger-backed backfill."
	} else if pending {
		hint = "A NOT VALID CHECK exists but was never validated; run ALTER TABLE ... VALIDATE CONSTRAINT before SET NOT NULL."
	}
	c.add("SQL-004", "SET_NOT_NULL_SCAN", model.SeverityWarn, line, key+"."+col,
		fmt.Sprintf("SET NOT NULL on %s.%s scans the whole table under an ACCESS EXCLUSIVE lock", key, col), hint)
}

// ---------------------------------------------------------------- end of file

func (c *checker) finish() {
	for _, key := range c.createdOrder {
		ct := c.created[key]
		if !c.exposed[ct.schema] {
			continue
		}
		switch {
		case ct.disabled:
			c.add("SQL-009", "CREATE_TABLE_WITHOUT_RLS", model.SeverityBreaking, ct.line, key,
				fmt.Sprintf("table %s is created in an exposed schema and row level security is explicitly DISABLED", key),
				"Use ALTER TABLE ... ENABLE ROW LEVEL SECURITY and add owner-scoped policies.")
		case !ct.enabled:
			c.add("SQL-009", "CREATE_TABLE_WITHOUT_RLS", model.SeverityBreaking, ct.line, key,
				fmt.Sprintf("table %s is created in an exposed schema without ENABLE ROW LEVEL SECURITY in the same migration", key),
				"Add ALTER TABLE "+key+" ENABLE ROW LEVEL SECURITY; plus policies in the same migration.")
		case ct.policyReach == 2:
			c.add("SQL-009", "CREATE_TABLE_WITHOUT_RLS", model.SeverityBreaking, ct.line, key,
				fmt.Sprintf("table %s enables RLS but policy %s uses USING (true) for anonymous/public callers: RLS is a no-op", key, ct.policyName),
				"Scope the policy, e.g. USING (auth.uid() = user_id).")
		case ct.policyReach == 1:
			c.add("SQL-009", "CREATE_TABLE_WITHOUT_RLS", model.SeverityWarn, ct.line, key,
				fmt.Sprintf("table %s enables RLS but policy %s uses USING (true) for authenticated users: every signed-in user sees every row", key, ct.policyName),
				"Scope the policy, e.g. USING (auth.uid() = user_id).")
		}
	}
}
