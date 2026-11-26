// Package diff compares two schema snapshots and produces deterministic findings.
package diff

import (
	"fmt"
	"path/filepath"
	"sort"
	"strings"

	"github.com/yun87457-web/pgseal/internal/model"
)

// Options controls Diff behavior.
type Options struct {
	Perspective  model.Perspective
	IgnoreTables []string
}

var ruleIDs = map[string]string{
	"TABLE_DROPPED": "DIFF-001", "TABLE_ADDED": "DIFF-002", "TABLE_RENAMED": "DIFF-003",
	"TABLE_KIND_CHANGED": "DIFF-004", "TABLE_PERSISTENCE_CHANGED": "DIFF-005", "PARTITION_KEY_CHANGED": "DIFF-006",
	"COLUMN_DROPPED": "DIFF-010", "COLUMN_ADDED": "DIFF-011", "COLUMN_RENAMED": "DIFF-012",
	"COLUMN_TYPE_CHANGED": "DIFF-013", "COLUMN_NULLABILITY_CHANGED": "DIFF-014",
	"COLUMN_DEFAULT_CHANGED": "DIFF-015", "COLUMN_GENERATION_CHANGED": "DIFF-016",
	"CONSTRAINT_ADDED": "DIFF-020", "CONSTRAINT_DROPPED": "DIFF-021", "CONSTRAINT_CHANGED": "DIFF-022",
	"CONSTRAINT_RENAMED": "DIFF-023", "CONSTRAINT_VALIDATION_CHANGED": "DIFF-024",
	"INDEX_ADDED": "DIFF-030", "INDEX_DROPPED": "DIFF-031", "INDEX_CHANGED": "DIFF-032",
	"INDEX_INVALID": "DIFF-033", "INDEX_REVALIDATED": "DIFF-034",
	"ENUM_ADDED": "DIFF-040", "ENUM_DROPPED": "DIFF-041", "ENUM_LABEL_REMOVED": "DIFF-042",
	"ENUM_LABEL_ADDED": "DIFF-043", "ENUM_REORDERED": "DIFF-044",
	"TRIGGER_ADDED": "DIFF-050", "TRIGGER_DROPPED": "DIFF-051", "TRIGGER_CHANGED": "DIFF-052",
	"TRIGGER_DISABLED": "DIFF-053", "TRIGGER_ENABLED": "DIFF-054",
	"PARTITIONS_ADDED": "DIFF-060", "PARTITIONS_DROPPED": "DIFF-061", "PARTITIONS_CHANGED": "DIFF-062",
	"VIEW_ADDED": "DIFF-070", "VIEW_DROPPED": "DIFF-071", "VIEW_CHANGED": "DIFF-072",
	"VIEW_KIND_CHANGED": "DIFF-073", "VIEW_SECURITY_CHANGED": "DIFF-074",
	"FUNCTION_ADDED": "DIFF-080", "FUNCTION_DROPPED": "DIFF-081", "FUNCTION_CHANGED": "DIFF-082",
	"FUNCTION_SECURITY_CHANGED": "DIFF-083",
	"GRANTS_REVOKED":            "DIFF-090", "GRANTS_GRANTED": "DIFF-091",
}

type differ struct {
	persp  model.Perspective
	ignore []string
	bh, ah map[string]string
	out    []model.Finding
}

// Diff compares before and after snapshots. It is pure, deterministic, and nil-safe.
func Diff(before, after model.Snapshot, opts Options) []model.Finding {
	d := &differ{persp: opts.Perspective, ignore: opts.IgnoreTables, bh: before.TableHashes, ah: after.TableHashes}
	if d.persp == "" {
		d.persp = model.PerspectiveBoth
	}
	d.tables(before.Body.Tables, after.Body.Tables)
	d.views(before.Body.Views, after.Body.Views)
	d.enums(before.Body.Enums, after.Body.Enums)
	d.functions(before.Body.Functions, after.Body.Functions)
	sortFindings(d.out)
	if d.out == nil {
		return []model.Finding{}
	}
	return d.out
}

func sortFindings(f []model.Finding) {
	sort.SliceStable(f, func(i, j int) bool {
		a, b := f[i], f[j]
		if a.Severity.Rank() != b.Severity.Rank() {
			return a.Severity.Rank() > b.Severity.Rank()
		}
		if a.Object != b.Object {
			return a.Object < b.Object
		}
		if a.RuleID != b.RuleID {
			return a.RuleID < b.RuleID
		}
		if a.Kind != b.Kind {
			return a.Kind < b.Kind
		}
		if a.Message != b.Message {
			return a.Message < b.Message
		}
		if a.Before != b.Before {
			return a.Before < b.Before
		}
		return a.After < b.After
	})
}

// pick resolves severity under the configured perspective.
func (d *differ) pick(c, p model.Severity) model.Severity {
	switch d.persp {
	case model.PerspectiveConsumer:
		return c
	case model.PerspectiveProducer:
		return p
	}
	if c.Rank() >= p.Rank() {
		return c
	}
	return p
}

func (d *differ) add(kind string, sev model.Severity, object, msg, before, after, hint string) {
	d.out = append(d.out, model.Finding{
		RuleID: ruleIDs[kind], Kind: kind, Severity: sev, Object: object,
		Message: msg, Before: before, After: after, Hint: hint,
	})
}

func (d *differ) ignored(schema, name string) bool {
	for _, p := range d.ignore {
		if ok, _ := filepath.Match(p, schema+"."+name); ok {
			return true
		}
		if ok, _ := filepath.Match(p, name); ok {
			return true
		}
	}
	return false
}

func sortedKeys[V any](m map[string]V) []string {
	ks := make([]string, 0, len(m))
	for k := range m {
		ks = append(ks, k)
	}
	sort.Strings(ks)
	return ks
}

// ---------------------------------------------------------------- tables

type partRollup struct {
	schema                string
	added, dropped, chang map[string]struct{}
}

type rollups map[string]*partRollup

func (r rollups) get(parent, schema string) *partRollup {
	p, ok := r[parent]
	if !ok {
		p = &partRollup{schema: schema, added: map[string]struct{}{}, dropped: map[string]struct{}{}, chang: map[string]struct{}{}}
		r[parent] = p
	}
	return p
}

func parentOf(t *model.Table) string {
	p := t.ParentTable
	if p == "" {
		return t.QualifiedName()
	}
	if !strings.Contains(p, ".") {
		p = t.Schema + "." + p
	}
	return p
}

func qualify(schema, name string) string {
	if strings.Contains(name, ".") {
		return name
	}
	return schema + "." + name
}

func (d *differ) sameHash(k string) bool {
	bh, ok1 := d.bh[k]
	ah, ok2 := d.ah[k]
	return ok1 && ok2 && bh == ah
}

func (d *differ) indexTables(ts []model.Table) map[string]*model.Table {
	m := make(map[string]*model.Table, len(ts))
	for i := range ts {
		t := &ts[i]
		if d.ignored(t.Schema, t.Name) {
			continue
		}
		m[t.QualifiedName()] = t
	}
	return m
}

func (d *differ) tables(b, a []model.Table) {
	bm, am := d.indexTables(b), d.indexTables(a)
	parts := rollups{}
	var dropped, added []*model.Table
	for _, k := range sortedKeys(bm) {
		bt := bm[k]
		at, ok := am[k]
		if !ok {
			if bt.IsPartition {
				parts.get(parentOf(bt), bt.Schema).dropped[k] = struct{}{}
			} else {
				dropped = append(dropped, bt)
			}
			continue
		}
		if d.sameHash(k) {
			continue
		}
		if bt.IsPartition && at.IsPartition {
			parts.get(parentOf(at), at.Schema).chang[k] = struct{}{}
			continue
		}
		if len(bt.Partitions) > 0 || len(at.Partitions) > 0 {
			bs := map[string]struct{}{}
			for _, p := range bt.Partitions {
				bs[qualify(bt.Schema, p)] = struct{}{}
			}
			as := map[string]struct{}{}
			for _, p := range at.Partitions {
				as[qualify(at.Schema, p)] = struct{}{}
			}
			for p := range as {
				if _, ok := bs[p]; !ok {
					parts.get(k, at.Schema).added[p] = struct{}{}
				}
			}
			for p := range bs {
				if _, ok := as[p]; !ok {
					parts.get(k, at.Schema).dropped[p] = struct{}{}
				}
			}
		}
		d.tableChanged(bt, at, true, k)
	}
	for _, k := range sortedKeys(am) {
		if _, ok := bm[k]; ok {
			continue
		}
		at := am[k]
		if at.IsPartition {
			parts.get(parentOf(at), at.Schema).added[k] = struct{}{}
		} else {
			added = append(added, at)
		}
	}

	pairs, dropped, added := matchRenames(dropped, added)
	for _, p := range pairs {
		bq, aq := p.b.QualifiedName(), p.a.QualifiedName()
		msg := fmt.Sprintf("table %s renamed to %s", bq, aq)
		if p.heuristic {
			msg = fmt.Sprintf("table %s likely renamed to %s (similarity %.2f)", bq, aq, p.score)
		}
		d.add("TABLE_RENAMED", model.SeverityBreaking, aq, msg, bq, aq,
			"Update every consumer query, view, and function that references the old name.")
		d.tableChanged(p.b, p.a, !p.heuristic, aq)
	}
	for _, t := range dropped {
		q := t.QualifiedName()
		d.add("TABLE_DROPPED", model.SeverityBreaking, q, fmt.Sprintf("table %s dropped", q), q, "",
			"Consumers reading or writing this table will fail.")
	}
	for _, t := range added {
		q := t.QualifiedName()
		d.add("TABLE_ADDED", model.SeverityInfo, q, fmt.Sprintf("table %s added", q), "", q, "")
	}
	d.emitRollups(parts)
}

func nameList(set map[string]struct{}) string {
	ns := sortedKeys(set)
	if len(ns) > 3 {
		return strings.Join(ns[:3], ", ") + fmt.Sprintf(", ... (+%d more)", len(ns)-3)
	}
	return strings.Join(ns, ", ")
}

func (d *differ) emitRollups(r rollups) {
	for _, parent := range sortedKeys(r) {
		p := r[parent]
		if n := len(p.added); n > 0 {
			d.add("PARTITIONS_ADDED", model.SeverityInfo, parent,
				fmt.Sprintf("%d partitions added to %s (%s)", n, parent, nameList(p.added)), "", fmt.Sprintf("%d", n), "")
		}
		if n := len(p.dropped); n > 0 {
			d.add("PARTITIONS_DROPPED", model.SeverityWarn, parent,
				fmt.Sprintf("%d partitions dropped from %s (%s)", n, parent, nameList(p.dropped)), fmt.Sprintf("%d", n), "",
				"Dropping a partition permanently discards its rows.")
		}
		if n := len(p.chang); n > 0 {
			d.add("PARTITIONS_CHANGED", model.SeverityInfo, parent,
				fmt.Sprintf("%d partitions of %s changed (%s)", n, parent, nameList(p.chang)), "", "", "")
		}
	}
}

func (d *differ) tableChanged(bt, at *model.Table, sameDB bool, qn string) {
	if bt.RelKind != at.RelKind {
		d.add("TABLE_KIND_CHANGED", model.SeverityBreaking, qn,
			fmt.Sprintf("table %s relkind changed %q -> %q", qn, bt.RelKind, at.RelKind), bt.RelKind, at.RelKind, "")
	}
	if bt.Persistence != at.Persistence {
		d.add("TABLE_PERSISTENCE_CHANGED", model.SeverityWarn, qn,
			fmt.Sprintf("table %s persistence changed %q -> %q", qn, bt.Persistence, at.Persistence), bt.Persistence, at.Persistence,
			"UNLOGGED tables are truncated after a crash and are not replicated.")
	}
	if bt.PartitionKey != at.PartitionKey {
		d.add("PARTITION_KEY_CHANGED", model.SeverityBreaking, qn,
			fmt.Sprintf("partition key of %s changed", qn), bt.PartitionKey, at.PartitionKey, "")
	}
	sameOID := sameDB && bt.OID != 0 && bt.OID == at.OID
	renamedTable := bt.Name != at.Name || bt.Schema != at.Schema
	d.columns(bt, at, sameOID, qn)
	d.constraints(bt, at, qn, renamedTable)
	d.indexes(bt, at, qn, renamedTable)
	d.triggers(bt, at, qn, renamedTable)
	d.grants(qn, "table", bt.Grants, at.Grants)
}

// ---------------------------------------------------------------- columns

func colMap(cs []model.Column) map[string]*model.Column {
	m := make(map[string]*model.Column, len(cs))
	for i := range cs {
		m[cs[i].Name] = &cs[i]
	}
	return m
}

func (d *differ) columns(bt, at *model.Table, sameOID bool, qn string) {
	bc, ac := colMap(bt.Columns), colMap(at.Columns)
	renamed := map[string]string{} // before -> after
	target := map[string]bool{}
	if sameOID {
		byAtt := map[int16]string{}
		for n, c := range ac {
			if _, ok := bc[n]; ok || c.AttNum == 0 {
				continue
			}
			if cur, ok := byAtt[c.AttNum]; !ok || n < cur {
				byAtt[c.AttNum] = n
			}
		}
		for _, n := range sortedKeys(bc) {
			c := bc[n]
			if _, ok := ac[n]; ok || c.AttNum == 0 {
				continue
			}
			if an, ok := byAtt[c.AttNum]; ok && !target[an] {
				renamed[n] = an
				target[an] = true
			}
		}
	}
	for _, n := range sortedKeys(bc) {
		b := bc[n]
		if an, ok := renamed[n]; ok {
			obj := qn + "." + an
			d.add("COLUMN_RENAMED", model.SeverityBreaking, obj,
				fmt.Sprintf("column %s.%s renamed to %s", qn, n, an), n, an,
				"Matched by (OID, attnum); update consumers that reference the old column name.")
			d.columnChanged(qn, b, ac[an])
			continue
		}
		a, ok := ac[n]
		if !ok {
			d.add("COLUMN_DROPPED", model.SeverityBreaking, qn+"."+n,
				fmt.Sprintf("column %s.%s dropped", qn, n), b.Type, "", "Consumers selecting or writing this column will fail.")
			continue
		}
		d.columnChanged(qn, b, a)
	}
	for _, n := range sortedKeys(ac) {
		if _, ok := bc[n]; ok || target[n] {
			continue
		}
		c := ac[n]
		sev := model.SeverityInfo
		hint := ""
		if c.NotNull && c.Default == "" && c.Identity == "" && c.Generated == "" {
			sev = d.pick(model.SeverityInfo, model.SeverityBreaking)
			hint = "NOT NULL without a default: writers that do not supply this column will fail."
		}
		d.add("COLUMN_ADDED", sev, qn+"."+n, fmt.Sprintf("column %s.%s added (%s)", qn, n, c.Type), "", c.Type, hint)
	}
}

func (d *differ) columnChanged(qn string, b, a *model.Column) {
	obj := qn + "." + a.Name
	if ch, note := ClassifyTypeChange(b.Type, a.Type); ch != ChangeNone {
		var sev model.Severity
		switch ch {
		case ChangeWidenSafe:
			sev = model.SeverityInfo
		case ChangeWidenInt:
			sev = d.pick(model.SeverityWarn, model.SeverityInfo)
		case ChangeTZ:
			sev = model.SeverityWarn
		default:
			sev = model.SeverityBreaking
		}
		d.add("COLUMN_TYPE_CHANGED", sev, obj,
			fmt.Sprintf("column %s type changed %s -> %s (%s)", obj, b.Type, a.Type, note), b.Type, a.Type, note)
	}
	if b.NotNull != a.NotNull {
		if a.NotNull {
			d.add("COLUMN_NULLABILITY_CHANGED", d.pick(model.SeverityInfo, model.SeverityBreaking), obj,
				fmt.Sprintf("column %s is now NOT NULL", obj), "NULL", "NOT NULL",
				"Writers that insert NULL will fail.")
		} else {
			d.add("COLUMN_NULLABILITY_CHANGED", d.pick(model.SeverityWarn, model.SeverityInfo), obj,
				fmt.Sprintf("column %s is now nullable", obj), "NOT NULL", "NULL",
				"Readers that assume a non-null value may break.")
		}
	}
	if b.Default != a.Default {
		d.add("COLUMN_DEFAULT_CHANGED", model.SeverityInfo, obj,
			fmt.Sprintf("column %s default changed", obj), b.Default, a.Default, "")
	}
	if b.Identity != a.Identity || b.Generated != a.Generated {
		d.add("COLUMN_GENERATION_CHANGED", model.SeverityWarn, obj,
			fmt.Sprintf("column %s identity/generated mode changed", obj),
			b.Identity+"/"+b.Generated, a.Identity+"/"+a.Generated, "")
	}
}

// ---------------------------------------------------------------- constraints

func constraintDropSeverity(t string) model.Severity {
	switch t {
	case "p":
		return model.SeverityBreaking
	case "c":
		return model.SeverityInfo
	}
	return model.SeverityWarn
}

func constraintTypeName(t string) string {
	switch t {
	case "p":
		return "PRIMARY KEY"
	case "u":
		return "UNIQUE"
	case "f":
		return "FOREIGN KEY"
	case "c":
		return "CHECK"
	case "x":
		return "EXCLUDE"
	}
	return t
}

func renamer(on bool, from, to string) func(string) string {
	if !on || from == "" || from == to {
		return func(s string) string { return s }
	}
	return func(s string) string { return strings.ReplaceAll(s, from, to) }
}

func (d *differ) constraints(bt, at *model.Table, qn string, renamedTable bool) {
	norm := renamer(renamedTable, bt.Name, at.Name)
	bm := map[string]*model.Constraint{}
	for i := range bt.Constraints {
		c := &bt.Constraints[i]
		bm[norm(c.Name)] = c
	}
	am := map[string]*model.Constraint{}
	for i := range at.Constraints {
		am[at.Constraints[i].Name] = &at.Constraints[i]
	}
	var droppedN, addedN []string
	for _, n := range sortedKeys(bm) {
		b := bm[n]
		a, ok := am[n]
		if !ok {
			droppedN = append(droppedN, n)
			continue
		}
		obj := qn + ":constraint:" + n
		if b.Type != a.Type || norm(b.Definition) != a.Definition {
			d.add("CONSTRAINT_CHANGED", model.SeverityWarn, obj,
				fmt.Sprintf("%s constraint %s on %s changed", constraintTypeName(a.Type), n, qn), b.Definition, a.Definition, "")
		}
		if b.Validated != a.Validated {
			if !a.Validated {
				d.add("CONSTRAINT_VALIDATION_CHANGED", model.SeverityWarn, obj,
					fmt.Sprintf("constraint %s on %s is no longer validated", n, qn), "validated", "not valid", "")
			} else {
				d.add("CONSTRAINT_VALIDATION_CHANGED", model.SeverityInfo, obj,
					fmt.Sprintf("constraint %s on %s validated", n, qn), "not valid", "validated", "")
			}
		}
	}
	for _, n := range sortedKeys(am) {
		if _, ok := bm[n]; !ok {
			addedN = append(addedN, n)
		}
	}
	// Pair dropped+added constraints with identical type+definition as renames.
	usedAdd := map[string]bool{}
	for _, dn := range droppedN {
		b := bm[dn]
		match := ""
		for _, an := range addedN {
			if usedAdd[an] {
				continue
			}
			a := am[an]
			if a.Type == b.Type && a.Definition == norm(b.Definition) {
				match = an
				break
			}
		}
		if match != "" {
			usedAdd[match] = true
			d.add("CONSTRAINT_RENAMED", model.SeverityInfo, qn+":constraint:"+match,
				fmt.Sprintf("constraint %s on %s renamed to %s", dn, qn, match), dn, match, "")
			continue
		}
		d.add("CONSTRAINT_DROPPED", constraintDropSeverity(b.Type), qn+":constraint:"+dn,
			fmt.Sprintf("%s constraint %s dropped from %s", constraintTypeName(b.Type), dn, qn), b.Definition, "", "")
	}
	for _, an := range addedN {
		if usedAdd[an] {
			continue
		}
		a := am[an]
		sev := d.pick(model.SeverityInfo, model.SeverityWarn)
		hint := "New constraint may reject writes that previously succeeded."
		if !a.Validated {
			sev = model.SeverityInfo
			hint = "Constraint added NOT VALID: enforced for new writes only; run VALIDATE CONSTRAINT."
		}
		d.add("CONSTRAINT_ADDED", sev, qn+":constraint:"+an,
			fmt.Sprintf("%s constraint %s added to %s", constraintTypeName(a.Type), an, qn), "", a.Definition, hint)
	}
}

// ---------------------------------------------------------------- indexes

func (d *differ) indexes(bt, at *model.Table, qn string, renamedTable bool) {
	norm := renamer(renamedTable, bt.Name, at.Name)
	cn := map[string]bool{}
	for _, c := range bt.Constraints {
		cn[norm(c.Name)] = true
	}
	for _, c := range at.Constraints {
		cn[c.Name] = true
	}
	bm := map[string]*model.Index{}
	for i := range bt.Indexes {
		bm[norm(bt.Indexes[i].Name)] = &bt.Indexes[i]
	}
	am := map[string]*model.Index{}
	for i := range at.Indexes {
		am[at.Indexes[i].Name] = &at.Indexes[i]
	}
	for _, n := range sortedKeys(am) {
		a := am[n]
		b, existed := bm[n]
		obj := qn + ":index:" + n
		broken := !a.Valid || !a.Ready
		if broken && (!existed || (b.Valid && b.Ready)) {
			d.add("INDEX_INVALID", model.SeverityWarn, obj,
				fmt.Sprintf("index %s on %s is invalid (indisvalid=%t, indisready=%t)", n, qn, a.Valid, a.Ready), "", a.Definition,
				"A failed CREATE INDEX CONCURRENTLY leaves an invalid index: it costs write overhead but is never used. DROP and recreate it.")
			continue
		}
		if existed && !broken && (!b.Valid || !b.Ready) {
			d.add("INDEX_REVALIDATED", model.SeverityInfo, obj, fmt.Sprintf("index %s on %s is valid again", n, qn), "", "", "")
		}
		if !existed {
			if a.Primary || cn[n] {
				continue
			}
			d.add("INDEX_ADDED", model.SeverityInfo, obj, fmt.Sprintf("index %s added to %s", n, qn), "", a.Definition, "")
			continue
		}
		if a.Primary || cn[n] {
			continue
		}
		if b.Unique != a.Unique || norm(b.Definition) != a.Definition || b.Predicate != a.Predicate {
			d.add("INDEX_CHANGED", model.SeverityWarn, obj, fmt.Sprintf("index %s on %s changed", n, qn), b.Definition, a.Definition, "")
		}
	}
	for _, n := range sortedKeys(bm) {
		if _, ok := am[n]; ok {
			continue
		}
		b := bm[n]
		if b.Primary || cn[n] {
			continue
		}
		sev := model.SeverityInfo
		if b.Unique {
			sev = model.SeverityWarn
		}
		d.add("INDEX_DROPPED", sev, qn+":index:"+n, fmt.Sprintf("index %s dropped from %s", n, qn), b.Definition, "",
			"Queries relying on this index may regress.")
	}
}

// ---------------------------------------------------------------- triggers

func (d *differ) triggers(bt, at *model.Table, qn string, renamedTable bool) {
	norm := renamer(renamedTable, bt.Name, at.Name)
	bm := map[string]*model.Trigger{}
	for i := range bt.Triggers {
		bm[norm(bt.Triggers[i].Name)] = &bt.Triggers[i]
	}
	am := map[string]*model.Trigger{}
	for i := range at.Triggers {
		am[at.Triggers[i].Name] = &at.Triggers[i]
	}
	for _, n := range sortedKeys(am) {
		a := am[n]
		obj := qn + ":trigger:" + n
		b, ok := bm[n]
		if !ok {
			if a.Enabled == "D" {
				d.add("TRIGGER_DISABLED", model.SeverityWarn, obj,
					fmt.Sprintf("trigger %s on %s was added in DISABLED state", n, qn), "", "D", "A disabled trigger enforces nothing.")
			} else {
				d.add("TRIGGER_ADDED", model.SeverityInfo, obj, fmt.Sprintf("trigger %s added to %s", n, qn), "", a.Definition, "")
			}
			continue
		}
		if norm(b.Definition) != a.Definition {
			d.add("TRIGGER_CHANGED", model.SeverityWarn, obj, fmt.Sprintf("trigger %s on %s changed", n, qn), b.Definition, a.Definition, "")
		}
		if b.Enabled != a.Enabled {
			switch {
			case a.Enabled == "D":
				d.add("TRIGGER_DISABLED", model.SeverityWarn, obj,
					fmt.Sprintf("trigger %s on %s is now DISABLED", n, qn), b.Enabled, a.Enabled, "A disabled trigger enforces nothing.")
			case b.Enabled == "D":
				d.add("TRIGGER_ENABLED", model.SeverityInfo, obj,
					fmt.Sprintf("trigger %s on %s re-enabled", n, qn), b.Enabled, a.Enabled, "")
			default:
				d.add("TRIGGER_CHANGED", model.SeverityWarn, obj,
					fmt.Sprintf("trigger %s on %s firing mode changed %s -> %s", n, qn, b.Enabled, a.Enabled), b.Enabled, a.Enabled, "")
			}
		}
	}
	for _, n := range sortedKeys(bm) {
		if _, ok := am[n]; !ok {
			d.add("TRIGGER_DROPPED", model.SeverityWarn, qn+":trigger:"+n,
				fmt.Sprintf("trigger %s dropped from %s", n, qn), bm[n].Definition, "", "")
		}
	}
}

// ---------------------------------------------------------------- grants

func grantSet(gs []model.Grant) map[string]struct{} {
	m := make(map[string]struct{}, len(gs))
	for _, g := range gs {
		m[strings.ToLower(g.Grantee)+":"+strings.ToUpper(g.Privilege)] = struct{}{}
	}
	return m
}

func (d *differ) grants(obj, what string, bg, ag []model.Grant) {
	if len(bg) == 0 && len(ag) == 0 {
		return
	}
	bs, as := grantSet(bg), grantSet(ag)
	rev := map[string]struct{}{}
	gra := map[string]struct{}{}
	for k := range bs {
		if _, ok := as[k]; !ok {
			rev[k] = struct{}{}
		}
	}
	for k := range as {
		if _, ok := bs[k]; !ok {
			gra[k] = struct{}{}
		}
	}
	if len(rev) > 0 {
		d.add("GRANTS_REVOKED", model.SeverityWarn, obj,
			fmt.Sprintf("%s %s: %d grant(s) revoked (%s)", what, obj, len(rev), nameList(rev)), strings.Join(sortedKeys(rev), ","), "",
			"Roles that lost privileges will get permission-denied errors.")
	}
	if len(gra) > 0 {
		d.add("GRANTS_GRANTED", model.SeverityInfo, obj,
			fmt.Sprintf("%s %s: %d grant(s) added (%s)", what, obj, len(gra), nameList(gra)), "", strings.Join(sortedKeys(gra), ","), "")
	}
}

// ---------------------------------------------------------------- views

func (d *differ) views(b, a []model.View) {
	bm := map[string]*model.View{}
	for i := range b {
		if !d.ignored(b[i].Schema, b[i].Name) {
			bm[b[i].QualifiedName()] = &b[i]
		}
	}
	am := map[string]*model.View{}
	for i := range a {
		if !d.ignored(a[i].Schema, a[i].Name) {
			am[a[i].QualifiedName()] = &a[i]
		}
	}
	for _, k := range sortedKeys(am) {
		av := am[k]
		bv, ok := bm[k]
		if !ok {
			d.add("VIEW_ADDED", model.SeverityInfo, k, fmt.Sprintf("view %s added", k), "", k, "")
			continue
		}
		if bv.RelKind != av.RelKind {
			d.add("VIEW_KIND_CHANGED", model.SeverityBreaking, k,
				fmt.Sprintf("view %s relkind changed %q -> %q", k, bv.RelKind, av.RelKind), bv.RelKind, av.RelKind, "")
		}
		if bv.DefinitionHash != av.DefinitionHash {
			d.add("VIEW_CHANGED", model.SeverityWarn, k, fmt.Sprintf("view %s definition changed", k), bv.DefinitionHash, av.DefinitionHash,
				"Output columns or row visibility of the view may have changed.")
		}
		if bv.SecurityInvoker != av.SecurityInvoker {
			d.add("VIEW_SECURITY_CHANGED", model.SeverityWarn, k,
				fmt.Sprintf("view %s security_invoker changed %t -> %t", k, bv.SecurityInvoker, av.SecurityInvoker),
				fmt.Sprintf("%t", bv.SecurityInvoker), fmt.Sprintf("%t", av.SecurityInvoker), "")
		}
		d.grants(k, "view", bv.Grants, av.Grants)
	}
	for _, k := range sortedKeys(bm) {
		if _, ok := am[k]; !ok {
			d.add("VIEW_DROPPED", model.SeverityBreaking, k, fmt.Sprintf("view %s dropped", k), k, "",
				"Consumers selecting from this view will fail.")
		}
	}
}

// ---------------------------------------------------------------- enums

func (d *differ) enums(b, a []model.EnumType) {
	bm := map[string]*model.EnumType{}
	for i := range b {
		bm[b[i].QualifiedName()] = &b[i]
	}
	am := map[string]*model.EnumType{}
	for i := range a {
		am[a[i].QualifiedName()] = &a[i]
	}
	for _, k := range sortedKeys(am) {
		ae := am[k]
		be, ok := bm[k]
		if !ok {
			d.add("ENUM_ADDED", model.SeverityInfo, k, fmt.Sprintf("enum %s added", k), "", strings.Join(ae.Labels, ","), "")
			continue
		}
		bl := map[string]int{}
		for i, l := range be.Labels {
			bl[l] = i
		}
		al := map[string]int{}
		for i, l := range ae.Labels {
			al[l] = i
		}
		var removed, addedL []string
		for l := range bl {
			if _, ok := al[l]; !ok {
				removed = append(removed, l)
			}
		}
		for l := range al {
			if _, ok := bl[l]; !ok {
				addedL = append(addedL, l)
			}
		}
		sort.Strings(removed)
		sort.Strings(addedL)
		if len(removed) > 0 {
			d.add("ENUM_LABEL_REMOVED", model.SeverityBreaking, k,
				fmt.Sprintf("enum %s lost label(s): %s", k, strings.Join(removed, ", ")), strings.Join(removed, ","), "",
				"Rows or code using the removed label(s) will fail.")
		}
		if len(addedL) > 0 {
			d.add("ENUM_LABEL_ADDED", d.pick(model.SeverityWarn, model.SeverityInfo), k,
				fmt.Sprintf("enum %s gained label(s): %s", k, strings.Join(addedL, ", ")), "", strings.Join(addedL, ","),
				"Exhaustive switch statements in clients may not handle the new value.")
		}
		var common []string // before order
		for _, l := range be.Labels {
			if _, ok := al[l]; ok {
				common = append(common, l)
			}
		}
		prev := -1
		reordered := false
		for _, l := range common {
			if al[l] < prev {
				reordered = true
				break
			}
			prev = al[l]
		}
		if reordered {
			d.add("ENUM_REORDERED", model.SeverityWarn, k, fmt.Sprintf("enum %s label order changed", k),
				strings.Join(be.Labels, ","), strings.Join(ae.Labels, ","), "ORDER BY on the enum column changes meaning.")
		}
	}
	for _, k := range sortedKeys(bm) {
		if _, ok := am[k]; !ok {
			d.add("ENUM_DROPPED", model.SeverityBreaking, k, fmt.Sprintf("enum %s dropped", k), k, "", "")
		}
	}
}

// ---------------------------------------------------------------- functions

func (d *differ) functions(b, a []model.Function) {
	bm := map[string]*model.Function{}
	for i := range b {
		bm[b[i].Signature()] = &b[i]
	}
	am := map[string]*model.Function{}
	for i := range a {
		am[a[i].Signature()] = &a[i]
	}
	for _, k := range sortedKeys(am) {
		af := am[k]
		bf, ok := bm[k]
		if !ok {
			d.add("FUNCTION_ADDED", model.SeverityInfo, k, fmt.Sprintf("function %s added", k), "", k, "")
			continue
		}
		if bf.Kind != af.Kind {
			d.add("FUNCTION_CHANGED", model.SeverityBreaking, k,
				fmt.Sprintf("function %s kind changed %q -> %q", k, bf.Kind, af.Kind), bf.Kind, af.Kind, "")
		}
		if bf.SecurityDefiner != af.SecurityDefiner {
			d.add("FUNCTION_SECURITY_CHANGED", model.SeverityWarn, k,
				fmt.Sprintf("function %s SECURITY DEFINER changed %t -> %t", k, bf.SecurityDefiner, af.SecurityDefiner),
				fmt.Sprintf("%t", bf.SecurityDefiner), fmt.Sprintf("%t", af.SecurityDefiner), "")
		}
		if bf.Volatile != af.Volatile {
			d.add("FUNCTION_CHANGED", model.SeverityWarn, k,
				fmt.Sprintf("function %s volatility changed %q -> %q", k, bf.Volatile, af.Volatile), bf.Volatile, af.Volatile, "")
		}
		if bf.BodyHash != af.BodyHash {
			d.add("FUNCTION_CHANGED", model.SeverityInfo, k, fmt.Sprintf("function %s body changed", k), bf.BodyHash, af.BodyHash, "")
		}
		d.grants(k, "function", bf.Grants, af.Grants)
	}
	for _, k := range sortedKeys(bm) {
		if _, ok := am[k]; !ok {
			d.add("FUNCTION_DROPPED", model.SeverityBreaking, k, fmt.Sprintf("function %s dropped", k), k, "",
				"RPC and SQL callers of this function will fail.")
		}
	}
}
