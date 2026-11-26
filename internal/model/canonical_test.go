package model

import (
	"bytes"
	"testing"
)

func TestSnapshotCanonicalDeterminism(t *testing.T) {
	t.Parallel()
	s1 := Snapshot{
		Body: SchemaBody{
			Tables: []Table{
				{
					OID: 1001, Schema: "public", Name: "orders", RelKind: "r", RLSEnabled: true,
					Columns: []Column{
						{AttNum: 2, Name: "total", Type: "numeric(10,2)", NotNull: true},
						{AttNum: 1, Name: "id", Type: "bigint", NotNull: true},
					},
					Policies: []Policy{
						{Name: "p_b", Command: "r", Permissive: true, Roles: []string{"public", "anon"}, Qual: "(true)"},
						{Name: "p_a", Command: "r", Permissive: true, Roles: []string{"authenticated"}, Qual: "(auth.uid() = user_id)"},
					},
				},
				{OID: 1002, Schema: "public", Name: "accounts", RelKind: "r"},
			},
		},
	}
	// Same schema from a different environment with different OIDs & shuffled order
	s2 := Snapshot{
		Body: SchemaBody{
			Tables: []Table{
				{OID: 9999, Schema: "public", Name: "accounts", RelKind: "r"},
				{
					OID: 8888, Schema: "public", Name: "orders", RelKind: "r", RLSEnabled: true,
					Columns: []Column{
						{AttNum: 1, Name: "id", Type: "bigint", NotNull: true},
						{AttNum: 2, Name: "total", Type: "numeric(10,2)", NotNull: true},
					},
					Policies: []Policy{
						{Name: "p_a", Command: "r", Permissive: true, Roles: []string{"authenticated"}, Qual: "(auth.uid() = user_id)"},
						{Name: "p_b", Command: "r", Permissive: true, Roles: []string{"anon", "public"}, Qual: "(true)"},
					},
				},
			},
		},
	}

	b1, err := s1.MarshalCanonical()
	if err != nil {
		t.Fatalf("s1 marshal: %v", err)
	}
	b2, err := s2.MarshalCanonical()
	if err != nil {
		t.Fatalf("s2 marshal: %v", err)
	}
	if s1.ContentHash != s2.ContentHash {
		t.Fatalf("content hash mismatch across envs: %s != %s", s1.ContentHash, s2.ContentHash)
	}
	if s1.TableHashes["public.orders"] != s2.TableHashes["public.orders"] {
		t.Fatalf("table hash mismatch")
	}
	if bytes.Contains(b1, []byte(`\u003c`)) || bytes.Contains(b2, []byte(`\u003e`)) {
		t.Fatalf("HTML escaping should be disabled")
	}
}
