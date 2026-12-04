package model

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"sort"
)

// Canonicalize sorts all slices deterministically and computes Merkle SHA-256 hashes.
// OIDs are excluded from ContentHash so snapshots across environments (staging vs prod)
// with identical schema produce identical ContentHash values.
func (s *Snapshot) Canonicalize() error {
	if s.SchemaVersion == 0 {
		s.SchemaVersion = SchemaVersion
	}

	sortBody(&s.Body)
	if len(s.Meta.ScannedNamespaces) > 0 {
		s.Meta.ScannedNamespaces = dedupeSortedStrings(s.Meta.ScannedNamespaces)
	}

	s.TableHashes = make(map[string]string, len(s.Body.Tables))
	schemaGroups := make(map[string][]string)

	for _, t := range s.Body.Tables {
		scrubbed := stripTableOIDs(t)
		h, err := hashStruct(scrubbed)
		if err != nil {
			return fmt.Errorf("hash table %s: %w", t.QualifiedName(), err)
		}
		key := t.QualifiedName()
		s.TableHashes[key] = h
		schemaGroups[t.Schema] = append(schemaGroups[t.Schema], "T:"+t.Name+"="+h)
	}
	for _, v := range s.Body.Views {
		scrubbed := v
		scrubbed.OID = 0
		h, err := hashStruct(scrubbed)
		if err != nil {
			return fmt.Errorf("hash view %s: %w", v.QualifiedName(), err)
		}
		schemaGroups[v.Schema] = append(schemaGroups[v.Schema], "V:"+v.Name+"="+h)
	}
	for _, e := range s.Body.Enums {
		h, err := hashStruct(e)
		if err != nil {
			return fmt.Errorf("hash enum %s: %w", e.QualifiedName(), err)
		}
		schemaGroups[e.Schema] = append(schemaGroups[e.Schema], "E:"+e.Name+"="+h)
	}
	for _, f := range s.Body.Functions {
		h, err := hashStruct(f)
		if err != nil {
			return fmt.Errorf("hash function %s: %w", f.Signature(), err)
		}
		schemaGroups[f.Schema] = append(schemaGroups[f.Schema], "F:"+f.Name+"("+f.IdentityArgs+")="+h)
	}

	s.SchemaHashes = make(map[string]string, len(schemaGroups))
	schemaKeys := make([]string, 0, len(schemaGroups))
	for sc, entries := range schemaGroups {
		sort.Strings(entries)
		h, err := hashStruct(entries)
		if err != nil {
			return fmt.Errorf("hash schema %s: %w", sc, err)
		}
		s.SchemaHashes[sc] = h
		schemaKeys = append(schemaKeys, sc)
	}
	sort.Strings(schemaKeys)

	rootParts := make([]string, 0, len(schemaKeys))
	for _, sc := range schemaKeys {
		rootParts = append(rootParts, sc+"="+s.SchemaHashes[sc])
	}
	rootHash, err := hashStruct(rootParts)
	if err != nil {
		return fmt.Errorf("hash root: %w", err)
	}
	s.ContentHash = rootHash
	return nil
}

// MarshalCanonical serializes the snapshot with SetEscapeHTML(false) and deterministic indentation.
func (s *Snapshot) MarshalCanonical() ([]byte, error) {
	if err := s.Canonicalize(); err != nil {
		return nil, err
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(s); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func stripTableOIDs(t Table) Table {
	cp := t
	cp.OID = 0
	cp.Columns = make([]Column, len(t.Columns))
	for i, c := range t.Columns {
		c.AttNum = 0
		c.TypeOID = 0
		cp.Columns[i] = c
	}
	return cp
}

func hashStruct(v any) (string, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return "", err
	}
	sum := sha256.Sum256(buf.Bytes())
	return hex.EncodeToString(sum[:]), nil
}

func sortBody(b *SchemaBody) {
	if b.Tables == nil {
		b.Tables = []Table{}
	}
	if b.Views == nil {
		b.Views = []View{}
	}
	if b.Enums == nil {
		b.Enums = []EnumType{}
	}
	if b.Functions == nil {
		b.Functions = []Function{}
	}

	sort.Slice(b.Tables, func(i, j int) bool {
		if b.Tables[i].Schema != b.Tables[j].Schema {
			return b.Tables[i].Schema < b.Tables[j].Schema
		}
		return b.Tables[i].Name < b.Tables[j].Name
	})

	for i := range b.Tables {
		t := &b.Tables[i]
		sort.Strings(t.Partitions)
		sortGrants(t.Grants)
		sort.Slice(t.Columns, func(a, c int) bool {
			if t.Columns[a].Name != t.Columns[c].Name {
				return t.Columns[a].Name < t.Columns[c].Name
			}
			return t.Columns[a].AttNum < t.Columns[c].AttNum
		})
		sort.Slice(t.Constraints, func(a, c int) bool {
			return t.Constraints[a].Name < t.Constraints[c].Name
		})
		sort.Slice(t.Indexes, func(a, c int) bool {
			return t.Indexes[a].Name < t.Indexes[c].Name
		})
		for pi := range t.Policies {
			sort.Strings(t.Policies[pi].Roles)
		}
		sort.Slice(t.Policies, func(a, c int) bool {
			return t.Policies[a].Name < t.Policies[c].Name
		})
		sort.Slice(t.Triggers, func(a, c int) bool {
			return t.Triggers[a].Name < t.Triggers[c].Name
		})
	}

	sort.Slice(b.Views, func(i, j int) bool {
		if b.Views[i].Schema != b.Views[j].Schema {
			return b.Views[i].Schema < b.Views[j].Schema
		}
		return b.Views[i].Name < b.Views[j].Name
	})
	for i := range b.Views {
		sortGrants(b.Views[i].Grants)
		sort.Strings(b.Views[i].RelOptions)
	}

	sort.Slice(b.Enums, func(i, j int) bool {
		if b.Enums[i].Schema != b.Enums[j].Schema {
			return b.Enums[i].Schema < b.Enums[j].Schema
		}
		return b.Enums[i].Name < b.Enums[j].Name
	})

	sort.Slice(b.Functions, func(i, j int) bool {
		return b.Functions[i].Signature() < b.Functions[j].Signature()
	})
	for i := range b.Functions {
		sortGrants(b.Functions[i].Grants)
		sort.Strings(b.Functions[i].Config)
	}
}

func sortGrants(grants []Grant) {
	sort.Slice(grants, func(i, j int) bool {
		if grants[i].Grantee != grants[j].Grantee {
			return grants[i].Grantee < grants[j].Grantee
		}
		return grants[i].Privilege < grants[j].Privilege
	})
}

// EffectiveNamespaces returns the sorted, deduplicated set of namespaces covered by this snapshot.
// It uses Meta.ScannedNamespaces when populated and falls back to schemas observed in Body for legacy lockfiles.
func (s Snapshot) EffectiveNamespaces() []string {
	if len(s.Meta.ScannedNamespaces) > 0 {
		return dedupeSortedStrings(s.Meta.ScannedNamespaces)
	}
	var all []string
	for _, t := range s.Body.Tables {
		all = append(all, t.Schema)
	}
	for _, v := range s.Body.Views {
		all = append(all, v.Schema)
	}
	for _, e := range s.Body.Enums {
		all = append(all, e.Schema)
	}
	for _, f := range s.Body.Functions {
		all = append(all, f.Schema)
	}
	return dedupeSortedStrings(all)
}

func dedupeSortedStrings(in []string) []string {
	if len(in) == 0 {
		return nil
	}
	seen := make(map[string]struct{}, len(in))
	out := make([]string, 0, len(in))
	for _, s := range in {
		if s == "" {
			continue
		}
		if _, ok := seen[s]; ok {
			continue
		}
		seen[s] = struct{}{}
		out = append(out, s)
	}
	sort.Strings(out)
	return out
}
