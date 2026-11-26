package diff

import (
	"encoding/json"
	"fmt"
	"math/rand"
	"reflect"
	"sort"
	"testing"

	"github.com/yun87457-web/pgseal/internal/model"
)

// ---------------------------------------------------------------- builders

func snap(ts ...model.Table) model.Snapshot {
	s := model.Snapshot{Body: model.SchemaBody{Tables: ts}}
	if err := s.Canonicalize(); err != nil {
		panic(err)
	}
	return s
}

func col(name, typ string) model.Column { return model.Column{Name: name, Type: typ} }

func tbl(name string, cols ...model.Column) model.Table {
	return model.Table{Schema: "public", Name: name, RelKind: "r", Columns: cols}
}

func with(t model.Table, f func(*model.Table)) model.Table { f(&t); return t }

func oid(t model.Table, o uint32) model.Table { t.OID = o; return t }

func attn(c model.Column, n int16) model.Column { c.AttNum = n; return c }

func nn(c model.Column) model.Column { c.NotNull = true; return c }

func ix(name string, valid, unique bool) model.Index {
	return model.Index{Name: name, Valid: valid, Ready: valid, Unique: unique, Definition: "CREATE INDEX " + name + " ON public.t (a)"}
}

func con(name, typ string, validated bool, def string) model.Constraint {
	return model.Constraint{Name: name, Type: typ, Validated: validated, Definition: def}
}

type want struct {
	kind string
	sev  model.Severity
}

func w(kind string, sev model.Severity) want { return want{kind, sev} }

const (
	BR = model.SeverityBreaking
	WN = model.SeverityWarn
	IN = model.SeverityInfo
)

func one(typ1, typ2 string) func() (model.Snapshot, model.Snapshot) {
	return func() (model.Snapshot, model.Snapshot) {
		return snap(tbl("t", col("a", typ1))), snap(tbl("t", col("a", typ2)))
	}
}

func typeCase(name, t1, t2 string, p model.Perspective, wants ...want) tc {
	return tc{name: name, persp: p, mk: one(t1, t2), want: wants}
}

type tc struct {
	name   string
	persp  model.Perspective
	ignore []string
	mk     func() (model.Snapshot, model.Snapshot)
	want   []want
}

func partitions(n int, parent string) []model.Table {
	var ts []model.Table
	for i := 0; i < n; i++ {
		ts = append(ts, model.Table{Schema: "public", Name: fmt.Sprintf("%s_p%03d", parent, i), RelKind: "r",
			IsPartition: true, ParentTable: "public." + parent, Columns: []model.Column{col("id", "bigint")}})
	}
	return ts
}

func cases() []tc {
	base := func() model.Table { return tbl("t", col("id", "bigint"), col("a", "text")) }
	return []tc{
		{name: "D01 identical", mk: func() (model.Snapshot, model.Snapshot) { return snap(base()), snap(base()) }},
		{name: "D02 table added", mk: func() (model.Snapshot, model.Snapshot) { return snap(), snap(base()) },
			want: []want{w("TABLE_ADDED", IN)}},
		{name: "D03 table dropped", mk: func() (model.Snapshot, model.Snapshot) { return snap(base()), snap() },
			want: []want{w("TABLE_DROPPED", BR)}},
		{name: "D04 nullable column added", mk: func() (model.Snapshot, model.Snapshot) {
			return snap(base()), snap(with(base(), func(t *model.Table) { t.Columns = append(t.Columns, col("n", "text")) }))
		}, want: []want{w("COLUMN_ADDED", IN)}},
		{name: "D05a NOT NULL no default both", mk: func() (model.Snapshot, model.Snapshot) {
			return snap(base()), snap(with(base(), func(t *model.Table) { t.Columns = append(t.Columns, nn(col("n", "text"))) }))
		}, want: []want{w("COLUMN_ADDED", BR)}},
		{name: "D05b NOT NULL no default consumer", persp: model.PerspectiveConsumer, mk: func() (model.Snapshot, model.Snapshot) {
			return snap(base()), snap(with(base(), func(t *model.Table) { t.Columns = append(t.Columns, nn(col("n", "text"))) }))
		}, want: []want{w("COLUMN_ADDED", IN)}},
		{name: "D05c NOT NULL with default", mk: func() (model.Snapshot, model.Snapshot) {
			return snap(base()), snap(with(base(), func(t *model.Table) {
				c := nn(col("n", "text"))
				c.Default = "'x'::text"
				t.Columns = append(t.Columns, c)
			}))
		}, want: []want{w("COLUMN_ADDED", IN)}},
		{name: "D06 column dropped", mk: func() (model.Snapshot, model.Snapshot) {
			return snap(base()), snap(with(base(), func(t *model.Table) { t.Columns = t.Columns[:1] }))
		}, want: []want{w("COLUMN_DROPPED", BR)}},
		{name: "D07 column rename same DB", mk: func() (model.Snapshot, model.Snapshot) {
			b := oid(tbl("t", attn(col("id", "bigint"), 1), attn(col("email", "text"), 2)), 10)
			a := oid(tbl("t", attn(col("id", "bigint"), 1), attn(col("email_address", "text"), 2)), 10)
			return snap(b), snap(a)
		}, want: []want{w("COLUMN_RENAMED", BR)}},
		{name: "D08 same attnum different OID is drop+add", mk: func() (model.Snapshot, model.Snapshot) {
			b := oid(tbl("t", attn(col("id", "bigint"), 1), attn(col("email", "text"), 2)), 10)
			a := oid(tbl("t", attn(col("id", "bigint"), 1), attn(col("email_address", "text"), 2)), 99)
			return snap(b), snap(a)
		}, want: []want{w("COLUMN_DROPPED", BR), w("COLUMN_ADDED", IN)}},
		{name: "D09 table rename same OID", mk: func() (model.Snapshot, model.Snapshot) {
			return snap(oid(tbl("users", col("id", "bigint"), col("e", "text")), 7)), snap(oid(tbl("people", col("id", "bigint"), col("e", "text")), 7))
		}, want: []want{w("TABLE_RENAMED", BR)}},
		{name: "D10 table rename heuristic cross-env", mk: func() (model.Snapshot, model.Snapshot) {
			mk := func(n string) model.Table {
				return with(tbl(n, col("id", "bigint"), col("email", "text"), col("created_at", "timestamp with time zone")), func(t *model.Table) {
					t.Constraints = []model.Constraint{con(n+"_pkey", "p", true, "PRIMARY KEY (id)")}
				})
			}
			return snap(mk("users")), snap(mk("accounts"))
		}, want: []want{w("TABLE_RENAMED", BR)}},
		{name: "D11 below rename threshold", mk: func() (model.Snapshot, model.Snapshot) {
			return snap(tbl("users", col("id", "bigint"), col("email", "text"), col("x", "int"))),
				snap(tbl("orders", col("id", "bigint"), col("total", "numeric"), col("y", "int")))
		}, want: []want{w("TABLE_DROPPED", BR), w("TABLE_ADDED", IN)}},
		typeCase("D12 int2->int4", "smallint", "integer", "", w("COLUMN_TYPE_CHANGED", WN)),
		typeCase("D13a int4->int8 default", "integer", "bigint", "", w("COLUMN_TYPE_CHANGED", WN)),
		typeCase("D13b int4->int8 consumer", "integer", "bigint", model.PerspectiveConsumer, w("COLUMN_TYPE_CHANGED", WN)),
		typeCase("D13c int4->int8 producer", "integer", "bigint", model.PerspectiveProducer, w("COLUMN_TYPE_CHANGED", IN)),
		typeCase("D14 int8->int4", "bigint", "integer", "", w("COLUMN_TYPE_CHANGED", BR)),
		typeCase("D15 int8->numeric", "bigint", "numeric", "", w("COLUMN_TYPE_CHANGED", WN)),
		typeCase("D16 numeric widen precision", "numeric(10,2)", "numeric(12,2)", "", w("COLUMN_TYPE_CHANGED", IN)),
		typeCase("D17 numeric int-digit narrowing", "numeric(10,2)", "numeric(8,2)", "", w("COLUMN_TYPE_CHANGED", BR)),
		typeCase("D18 numeric scale growth narrows int digits", "numeric(10,2)", "numeric(10,4)", "", w("COLUMN_TYPE_CHANGED", BR)),
		typeCase("D19 numeric both widen", "numeric(10,2)", "numeric(12,4)", "", w("COLUMN_TYPE_CHANGED", IN)),
		typeCase("D20 varchar widen", "character varying(50)", "character varying(100)", "", w("COLUMN_TYPE_CHANGED", IN)),
		typeCase("D21 varchar shrink", "character varying(100)", "character varying(50)", "", w("COLUMN_TYPE_CHANGED", BR)),
		typeCase("D22 varchar->text", "character varying(50)", "text", "", w("COLUMN_TYPE_CHANGED", IN)),
		typeCase("D23 text->varchar(n)", "text", "character varying(10)", "", w("COLUMN_TYPE_CHANGED", BR)),
		typeCase("D24 timestamp->timestamptz", "timestamp without time zone", "timestamp with time zone", "", w("COLUMN_TYPE_CHANGED", WN)),
		typeCase("D25 timestamptz->timestamp", "timestamp with time zone", "timestamp without time zone", "", w("COLUMN_TYPE_CHANGED", WN)),
		typeCase("D26 float4->float8", "real", "double precision", "", w("COLUMN_TYPE_CHANGED", IN)),
		typeCase("D27 float8->float4", "double precision", "real", "", w("COLUMN_TYPE_CHANGED", BR)),
		typeCase("D28 text->integer", "text", "integer", "", w("COLUMN_TYPE_CHANGED", BR)),
		typeCase("D28b alias equivalence int4", "int4", "integer", ""),
		typeCase("D28c array dims", "integer[]", "integer", "", w("COLUMN_TYPE_CHANGED", BR)),
		{name: "D29 NULL->NOT NULL", mk: func() (model.Snapshot, model.Snapshot) {
			return snap(base()), snap(with(base(), func(t *model.Table) { t.Columns[1].NotNull = true }))
		}, want: []want{w("COLUMN_NULLABILITY_CHANGED", BR)}},
		{name: "D30a NOT NULL->NULL", mk: func() (model.Snapshot, model.Snapshot) {
			return snap(with(base(), func(t *model.Table) { t.Columns[1].NotNull = true })), snap(base())
		}, want: []want{w("COLUMN_NULLABILITY_CHANGED", WN)}},
		{name: "D30b NOT NULL->NULL producer", persp: model.PerspectiveProducer, mk: func() (model.Snapshot, model.Snapshot) {
			return snap(with(base(), func(t *model.Table) { t.Columns[1].NotNull = true })), snap(base())
		}, want: []want{w("COLUMN_NULLABILITY_CHANGED", IN)}},
		{name: "D31 default changed", mk: func() (model.Snapshot, model.Snapshot) {
			return snap(base()), snap(with(base(), func(t *model.Table) { t.Columns[1].Default = "'x'::text" }))
		}, want: []want{w("COLUMN_DEFAULT_CHANGED", IN)}},
		{name: "D32 PK dropped", mk: func() (model.Snapshot, model.Snapshot) {
			b := with(base(), func(t *model.Table) { t.Constraints = []model.Constraint{con("t_pkey", "p", true, "PRIMARY KEY (id)")} })
			return snap(b), snap(base())
		}, want: []want{w("CONSTRAINT_DROPPED", BR)}},
		{name: "D33 UNIQUE dropped", mk: func() (model.Snapshot, model.Snapshot) {
			b := with(base(), func(t *model.Table) { t.Constraints = []model.Constraint{con("t_a_key", "u", true, "UNIQUE (a)")} })
			return snap(b), snap(base())
		}, want: []want{w("CONSTRAINT_DROPPED", WN)}},
		{name: "D34 FK dropped", mk: func() (model.Snapshot, model.Snapshot) {
			b := with(base(), func(t *model.Table) {
				t.Constraints = []model.Constraint{con("t_fk", "f", true, "FOREIGN KEY (a) REFERENCES o(id)")}
			})
			return snap(b), snap(base())
		}, want: []want{w("CONSTRAINT_DROPPED", WN)}},
		{name: "D35 CHECK dropped", mk: func() (model.Snapshot, model.Snapshot) {
			b := with(base(), func(t *model.Table) { t.Constraints = []model.Constraint{con("t_chk", "c", true, "CHECK (id > 0)")} })
			return snap(b), snap(base())
		}, want: []want{w("CONSTRAINT_DROPPED", INFO())}},
		{name: "D36a FK added", mk: func() (model.Snapshot, model.Snapshot) {
			a := with(base(), func(t *model.Table) {
				t.Constraints = []model.Constraint{con("t_fk", "f", true, "FOREIGN KEY (a) REFERENCES o(id)")}
			})
			return snap(base()), snap(a)
		}, want: []want{w("CONSTRAINT_ADDED", WN)}},
		{name: "D36b FK added consumer", persp: model.PerspectiveConsumer, mk: func() (model.Snapshot, model.Snapshot) {
			a := with(base(), func(t *model.Table) {
				t.Constraints = []model.Constraint{con("t_fk", "f", true, "FOREIGN KEY (a) REFERENCES o(id)")}
			})
			return snap(base()), snap(a)
		}, want: []want{w("CONSTRAINT_ADDED", IN)}},
		{name: "D37 CHECK added NOT VALID", mk: func() (model.Snapshot, model.Snapshot) {
			a := with(base(), func(t *model.Table) {
				t.Constraints = []model.Constraint{con("t_chk", "c", false, "CHECK (id > 0) NOT VALID")}
			})
			return snap(base()), snap(a)
		}, want: []want{w("CONSTRAINT_ADDED", IN)}},
		{name: "D38 constraint unvalidated", mk: func() (model.Snapshot, model.Snapshot) {
			b := with(base(), func(t *model.Table) { t.Constraints = []model.Constraint{con("t_chk", "c", true, "CHECK (id > 0)")} })
			a := with(base(), func(t *model.Table) { t.Constraints = []model.Constraint{con("t_chk", "c", false, "CHECK (id > 0)")} })
			return snap(b), snap(a)
		}, want: []want{w("CONSTRAINT_VALIDATION_CHANGED", WN)}},
		{name: "D39 constraint renamed", mk: func() (model.Snapshot, model.Snapshot) {
			b := with(base(), func(t *model.Table) { t.Constraints = []model.Constraint{con("old_chk", "c", true, "CHECK (id > 0)")} })
			a := with(base(), func(t *model.Table) { t.Constraints = []model.Constraint{con("new_chk", "c", true, "CHECK (id > 0)")} })
			return snap(b), snap(a)
		}, want: []want{w("CONSTRAINT_RENAMED", IN)}},
		{name: "D40 index added", mk: func() (model.Snapshot, model.Snapshot) {
			a := with(base(), func(t *model.Table) { t.Indexes = []model.Index{ix("i1", true, false)} })
			return snap(base()), snap(a)
		}, want: []want{w("INDEX_ADDED", IN)}},
		{name: "D41 invalid index added", mk: func() (model.Snapshot, model.Snapshot) {
			a := with(base(), func(t *model.Table) { t.Indexes = []model.Index{ix("i1", false, false)} })
			return snap(base()), snap(a)
		}, want: []want{w("INDEX_INVALID", WN)}},
		{name: "D42 index became invalid", mk: func() (model.Snapshot, model.Snapshot) {
			b := with(base(), func(t *model.Table) { t.Indexes = []model.Index{ix("i1", true, false)} })
			a := with(base(), func(t *model.Table) { t.Indexes = []model.Index{ix("i1", false, false)} })
			return snap(b), snap(a)
		}, want: []want{w("INDEX_INVALID", WN)}},
		{name: "D43 unique index dropped", mk: func() (model.Snapshot, model.Snapshot) {
			b := with(base(), func(t *model.Table) { t.Indexes = []model.Index{ix("i1", true, true)} })
			return snap(b), snap(base())
		}, want: []want{w("INDEX_DROPPED", WN)}},
		{name: "D44 index dropped", mk: func() (model.Snapshot, model.Snapshot) {
			b := with(base(), func(t *model.Table) { t.Indexes = []model.Index{ix("i1", true, false)} })
			return snap(b), snap(base())
		}, want: []want{w("INDEX_DROPPED", IN)}},
		{name: "D45 enum label removed", mk: func() (model.Snapshot, model.Snapshot) {
			b, a := snap(), snap()
			b.Body.Enums = []model.EnumType{{Schema: "public", Name: "mood", Labels: []string{"sad", "ok", "happy"}}}
			a.Body.Enums = []model.EnumType{{Schema: "public", Name: "mood", Labels: []string{"sad", "happy"}}}
			return b, a
		}, want: []want{w("ENUM_LABEL_REMOVED", BR)}},
		{name: "D46a enum label added", mk: func() (model.Snapshot, model.Snapshot) {
			b, a := snap(), snap()
			b.Body.Enums = []model.EnumType{{Schema: "public", Name: "mood", Labels: []string{"sad", "happy"}}}
			a.Body.Enums = []model.EnumType{{Schema: "public", Name: "mood", Labels: []string{"sad", "ok", "happy"}}}
			return b, a
		}, want: []want{w("ENUM_LABEL_ADDED", WN)}},
		{name: "D46b enum label added producer", persp: model.PerspectiveProducer, mk: func() (model.Snapshot, model.Snapshot) {
			b, a := snap(), snap()
			b.Body.Enums = []model.EnumType{{Schema: "public", Name: "mood", Labels: []string{"sad"}}}
			a.Body.Enums = []model.EnumType{{Schema: "public", Name: "mood", Labels: []string{"sad", "ok"}}}
			return b, a
		}, want: []want{w("ENUM_LABEL_ADDED", IN)}},
		{name: "D47 enum reordered", mk: func() (model.Snapshot, model.Snapshot) {
			b, a := snap(), snap()
			b.Body.Enums = []model.EnumType{{Schema: "public", Name: "mood", Labels: []string{"a", "b", "c"}}}
			a.Body.Enums = []model.EnumType{{Schema: "public", Name: "mood", Labels: []string{"c", "a", "b"}}}
			return b, a
		}, want: []want{w("ENUM_REORDERED", WN)}},
		{name: "D48 trigger disabled", mk: func() (model.Snapshot, model.Snapshot) {
			b := with(base(), func(t *model.Table) {
				t.Triggers = []model.Trigger{{Name: "trg", Enabled: "O", Definition: "CREATE TRIGGER trg"}}
			})
			a := with(base(), func(t *model.Table) {
				t.Triggers = []model.Trigger{{Name: "trg", Enabled: "D", Definition: "CREATE TRIGGER trg"}}
			})
			return snap(b), snap(a)
		}, want: []want{w("TRIGGER_DISABLED", WN)}},
		{name: "D49 trigger dropped", mk: func() (model.Snapshot, model.Snapshot) {
			b := with(base(), func(t *model.Table) {
				t.Triggers = []model.Trigger{{Name: "trg", Enabled: "O", Definition: "CREATE TRIGGER trg"}}
			})
			return snap(b), snap(base())
		}, want: []want{w("TRIGGER_DROPPED", WN)}},
		{name: "D50 100 partitions added roll up", mk: func() (model.Snapshot, model.Snapshot) {
			parent := with(tbl("events", col("id", "bigint")), func(t *model.Table) { t.RelKind = "p" })
			return snap(parent), snap(append([]model.Table{parent}, partitions(100, "events")...)...)
		}, want: []want{w("PARTITIONS_ADDED", IN)}},
		{name: "D51 partitions dropped roll up", mk: func() (model.Snapshot, model.Snapshot) {
			parent := with(tbl("events", col("id", "bigint")), func(t *model.Table) { t.RelKind = "p" })
			return snap(append([]model.Table{parent}, partitions(30, "events")...)...), snap(parent)
		}, want: []want{w("PARTITIONS_DROPPED", WN)}},
		{name: "D52 ignore tables glob", ignore: []string{"tmp_*", "public.audit_*"}, mk: func() (model.Snapshot, model.Snapshot) {
			return snap(base()), snap(base(), tbl("tmp_x", col("a", "int")), tbl("audit_log", col("a", "int")), tbl("keep", col("a", "int")))
		}, want: []want{w("TABLE_ADDED", IN)}},
		{name: "D53 view dropped", mk: func() (model.Snapshot, model.Snapshot) {
			b, a := snap(), snap()
			b.Body.Views = []model.View{{Schema: "public", Name: "v", RelKind: "v"}}
			return b, a
		}, want: []want{w("VIEW_DROPPED", BR)}},
		{name: "D54 function dropped", mk: func() (model.Snapshot, model.Snapshot) {
			b, a := snap(), snap()
			b.Body.Functions = []model.Function{{Schema: "public", Name: "f", IdentityArgs: "integer", Kind: "f"}}
			return b, a
		}, want: []want{w("FUNCTION_DROPPED", BR)}},
		{name: "D55 grants revoked", mk: func() (model.Snapshot, model.Snapshot) {
			b := with(base(), func(t *model.Table) {
				t.Grants = []model.Grant{{Grantee: "app", Privilege: "SELECT"}, {Grantee: "app", Privilege: "INSERT"}}
			})
			a := with(base(), func(t *model.Table) { t.Grants = []model.Grant{{Grantee: "app", Privilege: "SELECT"}} })
			return snap(b), snap(a)
		}, want: []want{w("GRANTS_REVOKED", WN)}},
		{name: "D56 ignored table not renamed", ignore: []string{"users"}, mk: func() (model.Snapshot, model.Snapshot) {
			return snap(tbl("users", col("id", "int"), col("e", "text"))), snap()
		}},
	}
}

func INFO() model.Severity { return model.SeverityInfo }

func TestDiffTable(t *testing.T) {
	for _, c := range cases() {
		t.Run(c.name, func(t *testing.T) {
			b, a := c.mk()
			got := Diff(b, a, Options{Perspective: c.persp, IgnoreTables: c.ignore})
			var g []string
			for _, f := range got {
				g = append(g, f.Kind+"/"+string(f.Severity))
			}
			var wnt []string
			for _, x := range c.want {
				wnt = append(wnt, x.kind+"/"+string(x.sev))
			}
			sort.Strings(g)
			sort.Strings(wnt)
			if !reflect.DeepEqual(g, wnt) && !(len(g) == 0 && len(wnt) == 0) {
				t.Fatalf("findings mismatch\n got: %v\nwant: %v\nfull: %+v", g, wnt, got)
			}
			for _, f := range got {
				if f.RuleID == "" || f.Object == "" || f.Message == "" {
					t.Errorf("incomplete finding %+v", f)
				}
			}
		})
	}
}

func TestPartitionRollupMessage(t *testing.T) {
	parent := with(tbl("events", col("id", "bigint")), func(t *model.Table) { t.RelKind = "p" })
	got := Diff(snap(parent), snap(append([]model.Table{parent}, partitions(100, "events")...)...), Options{})
	if len(got) != 1 || got[0].Object != "public.events" || got[0].After != "100" {
		t.Fatalf("unexpected rollup: %+v", got)
	}
}

func TestMerkleFastPathSkipsIdenticalTables(t *testing.T) {
	b := snap(tbl("a", col("x", "int")), tbl("b", col("y", "int")))
	a := snap(tbl("a", col("x", "int")), tbl("b", col("y", "int")))
	// Poison table "a" in the after snapshot without touching its hash: the
	// fast path must trust the equal Merkle hash and not deep-diff it.
	a.Body.Tables[0].Columns[0].Type = "text"
	if got := Diff(b, a, Options{}); len(got) != 0 {
		t.Fatalf("expected fast path to skip equal-hash table, got %+v", got)
	}
}

func TestClassifyTypeChange(t *testing.T) {
	cases := []struct {
		a, b string
		want Change
	}{
		{"integer", "int4", ChangeNone},
		{"character varying(10)", "varchar(10)", ChangeNone},
		{"numeric(10,2)", "numeric(10,2)", ChangeNone},
		{"integer", "bigint", ChangeWidenInt},
		{"integer", "numeric(5,0)", ChangeNarrow},
		{"smallint", "numeric(5,0)", ChangeWidenInt},
		{"numeric", "numeric(10,2)", ChangeNarrow},
		{"numeric(10,2)", "numeric", ChangeWidenSafe},
		{"timestamp(3) without time zone", "timestamp(6) without time zone", ChangeWidenSafe},
		{"timestamp(6) without time zone", "timestamp(0) without time zone", ChangeNarrow},
		{"uuid", "text", ChangeIncompat},
		{"character(5)", "character(10)", ChangeWidenSafe},
		{"public.mood", "mood", ChangeNone},
	}
	for _, c := range cases {
		if got, _ := ClassifyTypeChange(c.a, c.b); got != c.want {
			t.Errorf("%s -> %s: got %d want %d", c.a, c.b, got, c.want)
		}
	}
}

// ---------------------------------------------------------------- property tests

var typePool = []string{"integer", "bigint", "text", "character varying(50)", "numeric(10,2)", "uuid", "timestamp with time zone", "boolean"}

func randSnap(r *rand.Rand, oidBase uint32) model.Snapshot {
	s := model.Snapshot{}
	nt := r.Intn(8)
	for _, ti := range r.Perm(8)[:nt] {
		t := model.Table{Schema: []string{"public", "app"}[r.Intn(2)], Name: fmt.Sprintf("t%d", ti), RelKind: "r", OID: oidBase + uint32(ti)}
		nc := 1 + r.Intn(6)
		for i, ci := range r.Perm(6)[:nc] {
			t.Columns = append(t.Columns, model.Column{Name: fmt.Sprintf("c%d", ci), AttNum: int16(i + 1), Type: typePool[r.Intn(len(typePool))], NotNull: r.Intn(3) == 0})
		}
		for i := 0; i < r.Intn(3); i++ {
			t.Constraints = append(t.Constraints, con(fmt.Sprintf("k%d", i), []string{"p", "u", "f", "c"}[r.Intn(4)], r.Intn(4) != 0, fmt.Sprintf("DEF %d", r.Intn(3))))
		}
		for i := 0; i < r.Intn(3); i++ {
			t.Indexes = append(t.Indexes, ix(fmt.Sprintf("i%d", i), r.Intn(4) != 0, r.Intn(2) == 0))
		}
		for i := 0; i < r.Intn(2); i++ {
			t.Triggers = append(t.Triggers, model.Trigger{Name: fmt.Sprintf("g%d", i), Enabled: []string{"O", "D"}[r.Intn(2)], Definition: "d"})
		}
		s.Body.Tables = append(s.Body.Tables, t)
	}
	for i := 0; i < r.Intn(3); i++ {
		s.Body.Enums = append(s.Body.Enums, model.EnumType{Schema: "public", Name: fmt.Sprintf("e%d", i), Labels: []string{"a", "b", "c"}[:1+r.Intn(3)]})
	}
	for i := 0; i < r.Intn(3); i++ {
		s.Body.Views = append(s.Body.Views, model.View{Schema: "public", Name: fmt.Sprintf("v%d", i), RelKind: "v", DefinitionHash: fmt.Sprint(r.Intn(2))})
	}
	for i := 0; i < r.Intn(3); i++ {
		s.Body.Functions = append(s.Body.Functions, model.Function{Schema: "public", Name: fmt.Sprintf("f%d", i), Kind: "f", Volatile: "v", BodyHash: fmt.Sprint(r.Intn(2))})
	}
	if err := s.Canonicalize(); err != nil {
		panic(err)
	}
	return s
}

func clone(s model.Snapshot) model.Snapshot {
	raw, _ := json.Marshal(s)
	var out model.Snapshot
	_ = json.Unmarshal(raw, &out)
	return out
}

func mutate(r *rand.Rand, s model.Snapshot) model.Snapshot {
	m := clone(s)
	for n := r.Intn(4); n > 0; n-- {
		if len(m.Body.Tables) == 0 {
			break
		}
		i := r.Intn(len(m.Body.Tables))
		t := &m.Body.Tables[i]
		switch r.Intn(6) {
		case 0:
			m.Body.Tables = append(m.Body.Tables[:i], m.Body.Tables[i+1:]...)
		case 1:
			t.Columns[r.Intn(len(t.Columns))].Type = typePool[r.Intn(len(typePool))]
		case 2:
			t.Columns = append(t.Columns, model.Column{Name: fmt.Sprintf("z%d", r.Intn(100)), Type: "text"})
		case 3:
			t.Columns[r.Intn(len(t.Columns))].NotNull = r.Intn(2) == 0
		case 4:
			t.Name += "_x"
		case 5:
			t.Indexes = append(t.Indexes, ix(fmt.Sprintf("m%d", r.Intn(50)), r.Intn(2) == 0, false))
		}
	}
	if err := m.Canonicalize(); err != nil {
		panic(err)
	}
	return m
}

func shuffled(r *rand.Rand, s model.Snapshot) model.Snapshot {
	m := clone(s)
	sh := func(n int, swap func(i, j int)) { r.Shuffle(n, swap) }
	sh(len(m.Body.Tables), func(i, j int) { m.Body.Tables[i], m.Body.Tables[j] = m.Body.Tables[j], m.Body.Tables[i] })
	for i := range m.Body.Tables {
		t := &m.Body.Tables[i]
		sh(len(t.Columns), func(a, b int) { t.Columns[a], t.Columns[b] = t.Columns[b], t.Columns[a] })
		sh(len(t.Constraints), func(a, b int) { t.Constraints[a], t.Constraints[b] = t.Constraints[b], t.Constraints[a] })
		sh(len(t.Indexes), func(a, b int) { t.Indexes[a], t.Indexes[b] = t.Indexes[b], t.Indexes[a] })
		sh(len(t.Triggers), func(a, b int) { t.Triggers[a], t.Triggers[b] = t.Triggers[b], t.Triggers[a] })
	}
	sh(len(m.Body.Enums), func(i, j int) { m.Body.Enums[i], m.Body.Enums[j] = m.Body.Enums[j], m.Body.Enums[i] })
	sh(len(m.Body.Views), func(i, j int) { m.Body.Views[i], m.Body.Views[j] = m.Body.Views[j], m.Body.Views[i] })
	sh(len(m.Body.Functions), func(i, j int) { m.Body.Functions[i], m.Body.Functions[j] = m.Body.Functions[j], m.Body.Functions[i] })
	return m
}

func checkProps(t *testing.T, seed int64) {
	r := rand.New(rand.NewSource(seed))
	a := randSnap(r, 1000)
	b := mutate(r, a)
	for _, p := range []model.Perspective{"", model.PerspectiveConsumer, model.PerspectiveProducer} {
		o := Options{Perspective: p}
		if got := Diff(a, a, o); len(got) != 0 {
			t.Fatalf("seed %d: Diff(a,a) not empty: %+v", seed, got)
		}
		if got := Diff(b, b, o); len(got) != 0 {
			t.Fatalf("seed %d: Diff(b,b) not empty: %+v", seed, got)
		}
		want := Diff(a, b, o)
		if again := Diff(a, b, o); !reflect.DeepEqual(want, again) {
			t.Fatalf("seed %d: nondeterministic", seed)
		}
		if got := Diff(shuffled(r, a), shuffled(r, b), o); !reflect.DeepEqual(want, got) {
			t.Fatalf("seed %d: order dependent\nwant %+v\n got %+v", seed, want, got)
		}
		for i := 1; i < len(want); i++ {
			if want[i-1].Severity.Rank() < want[i].Severity.Rank() {
				t.Fatalf("seed %d: not sorted by severity", seed)
			}
		}
		for _, f := range want {
			if f.RuleID == "" {
				t.Fatalf("seed %d: finding without rule id %+v", seed, f)
			}
		}
	}
}

func TestPropertiesRandom(t *testing.T) {
	for seed := int64(0); seed < 300; seed++ {
		checkProps(t, seed)
	}
}

func TestAddDropSymmetry(t *testing.T) {
	for seed := int64(0); seed < 100; seed++ {
		r := rand.New(rand.NewSource(seed))
		a := randSnap(r, 1)
		b := clone(a)
		for i := 0; i < 1+r.Intn(3); i++ {
			b.Body.Tables = append(b.Body.Tables, tbl(fmt.Sprintf("extra%d", i), col("zz", "uuid"), col("yy", "text")))
		}
		_ = b.Canonicalize()
		fwd, rev := Diff(a, b, Options{}), Diff(b, a, Options{})
		added, dropped := 0, 0
		for _, f := range fwd {
			if f.Kind == "TABLE_ADDED" {
				added++
			}
		}
		for _, f := range rev {
			if f.Kind == "TABLE_DROPPED" {
				dropped++
			}
		}
		if added != dropped || added == 0 {
			t.Fatalf("seed %d: add/drop asymmetry added=%d dropped=%d", seed, added, dropped)
		}
	}
}

func TestNilSafety(t *testing.T) {
	var z model.Snapshot
	if got := Diff(z, z, Options{}); got == nil || len(got) != 0 {
		t.Fatalf("zero snapshots: %+v", got)
	}
	nilCols := model.Snapshot{Body: model.SchemaBody{Tables: []model.Table{{Schema: "s", Name: "t"}}}}
	if got := Diff(z, nilCols, Options{}); len(got) != 1 || got[0].Kind != "TABLE_ADDED" {
		t.Fatalf("nil cols: %+v", got)
	}
	if got := Diff(nilCols, nilCols, Options{Perspective: "bogus", IgnoreTables: []string{"[invalid"}}); len(got) != 0 {
		t.Fatalf("bogus options: %+v", got)
	}
	if got := Diff(nilCols, z, Options{}); len(got) != 1 || got[0].Kind != "TABLE_DROPPED" {
		t.Fatalf("drop: %+v", got)
	}
}

func FuzzDiffRandomSnaps(f *testing.F) {
	for _, s := range []int64{0, 1, 2, 42, 1337, 987654321} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, seed int64) {
		checkProps(t, seed)
	})
}
