package diff

import (
	"fmt"
	"testing"

	"github.com/yun87457-web/pgseal/internal/model"
)

func bigSnapshot(changed bool) model.Snapshot {
	s := model.Snapshot{}
	for i := 0; i < 500; i++ {
		t := model.Table{Schema: "public", Name: fmt.Sprintf("table_%04d", i), RelKind: "r", OID: uint32(16384 + i), RLSEnabled: true}
		for c := 0; c < 10; c++ {
			typ := "text"
			if c == 0 {
				typ = "bigint"
			}
			if changed && i%20 == 0 && c == 1 {
				typ = "character varying(40)"
			}
			t.Columns = append(t.Columns, model.Column{AttNum: int16(c + 1), Name: fmt.Sprintf("col_%02d", c), Type: typ, NotNull: c == 0})
		}
		t.Constraints = []model.Constraint{{Name: t.Name + "_pkey", Type: "p", Validated: true, Definition: "PRIMARY KEY (col_00)"}}
		t.Policies = []model.Policy{{Name: "p_" + t.Name, Command: "r", Permissive: true, Roles: []string{"authenticated"}, Qual: "(auth.uid() = col_00)"}}
		s.Body.Tables = append(s.Body.Tables, t)
	}
	if err := s.Canonicalize(); err != nil {
		panic(err)
	}
	return s
}

// BenchmarkDiff500T5000C: 500 tables, 5,000 columns, 500 policies, 25 changed tables.
func BenchmarkDiff500T5000C(b *testing.B) {
	before, after := bigSnapshot(false), bigSnapshot(true)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if got := Diff(before, after, Options{}); len(got) != 25 {
			b.Fatalf("expected 25 findings, got %d", len(got))
		}
	}
}

// BenchmarkDiff500T5000CIdentical exercises the pure Merkle fast path.
func BenchmarkDiff500T5000CIdentical(b *testing.B) {
	before, after := bigSnapshot(false), bigSnapshot(false)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if got := Diff(before, after, Options{}); len(got) != 0 {
			b.Fatal("expected no findings")
		}
	}
}
