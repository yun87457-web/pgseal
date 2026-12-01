package rls

import (
	"reflect"
	"sort"
	"strings"
	"testing"

	"github.com/yun87457-web/pgseal/internal/model"
)

const (
	BR = model.SeverityBreaking
	WN = model.SeverityWarn
)

func snap(ts ...model.Table) model.Snapshot {
	return model.Snapshot{Body: model.SchemaBody{Tables: ts}}
}

func tb(name string, rls bool, pols ...model.Policy) model.Table {
	return model.Table{Schema: "public", Name: name, RelKind: "r", RLSEnabled: rls, Policies: pols}
}

func grant(t model.Table, who ...string) model.Table {
	for _, w := range who {
		t.Grants = append(t.Grants, model.Grant{Grantee: w, Privilege: "SELECT"})
	}
	return t
}

func pol(name, cmd string, permissive bool, roles []string, qual, check string) model.Policy {
	return model.Policy{Name: name, Command: cmd, Permissive: permissive, Roles: roles, Qual: qual, WithCheck: check}
}

var authd = []string{"authenticated"}

func ownerPol(q string) model.Policy { return pol("own", "*", true, authd, q, "") }

type rcase struct {
	name   string
	before *model.Snapshot
	after  model.Snapshot
	opts   Options
	want   []string // "RULE/KIND/SEV"
}

func sp(s model.Snapshot) *model.Snapshot { return &s }

func rcases() []rcase {
	const own = "(auth.uid() = user_id)"
	viewSnap := func(inv bool, grants ...string) model.Snapshot {
		s := snap()
		v := model.View{Schema: "public", Name: "v", RelKind: "v", SecurityInvoker: inv}
		for _, g := range grants {
			v.Grants = append(v.Grants, model.Grant{Grantee: g, Privilege: "SELECT"})
		}
		s.Body.Views = []model.View{v}
		return s
	}
	fnSnap := func(def bool, cfg []string, grants ...string) model.Snapshot {
		s := snap()
		f := model.Function{Schema: "public", Name: "f", IdentityArgs: "", Kind: "f", SecurityDefiner: def, Config: cfg}
		for _, g := range grants {
			f.Grants = append(f.Grants, model.Grant{Grantee: g, Privilege: "EXECUTE"})
		}
		s.Body.Functions = []model.Function{f}
		return s
	}
	fnOwnerSnap := func(owner string, superuser, bypassRLS bool, cfg []string, grants ...string) model.Snapshot {
		s := fnSnap(true, cfg, grants...)
		s.Body.Functions[0].Owner = owner
		s.Body.Functions[0].OwnerSuperuser = superuser
		s.Body.Functions[0].OwnerBypassRLS = bypassRLS
		return s
	}
	return []rcase{
		{name: "R01 RLS off with anon grant", after: snap(grant(tb("t", false), "anon")), want: []string{"RLS-001/EXPOSURE_CRITICAL/BREAKING"}},
		{name: "R02 RLS off no grants", after: snap(tb("t", false))},
		{name: "R03 true->false flip no grants", before: sp(snap(tb("t", true, ownerPol(own)))), after: snap(tb("t", false, ownerPol(own))),
			want: []string{"RLS-001/EXPOSURE_CRITICAL/BREAKING"}},
		{name: "R04 private schema ignored", after: snap(model.Table{Schema: "private", Name: "t", RelKind: "r", Grants: []model.Grant{{Grantee: "anon", Privilege: "SELECT"}}})},
		{name: "R05 USING true anon", after: snap(tb("t", true, pol("p", "r", true, []string{"anon"}, "true", ""))),
			want: []string{"RLS-002/POLICY_TAUTOLOGY/BREAKING"}},
		{name: "R06 ((true)) authenticated", after: snap(tb("t", true, pol("p", "r", true, authd, "((true))", ""))),
			want: []string{"RLS-002/POLICY_TAUTOLOGY/WARN"}},
		{name: "R07 1=1 empty roles", after: snap(tb("t", true, pol("p", "r", true, nil, "( 1 = 1 )", ""))),
			want: []string{"RLS-002/POLICY_TAUTOLOGY/BREAKING"}},
		{name: "R08 WITH CHECK true insert", after: snap(tb("t", true, pol("p", "a", true, authd, "", "true"))),
			want: []string{"RLS-002/POLICY_TAUTOLOGY/WARN"}},
		{name: "R09 restrictive true is harmless", after: snap(tb("t", true, ownerPol(own), pol("r", "r", false, authd, "true", "")))},
		{name: "R10 roles widened to public", before: sp(snap(tb("t", true, pol("p", "r", true, authd, own, "")))),
			after: snap(tb("t", true, pol("p", "r", true, []string{"public"}, own, ""))),
			want:  []string{"RLS-002/POLICY_ROLES_WIDENED/BREAKING"}},
		{name: "R11 RLS on zero policies new", after: snap(tb("t", true)), want: []string{"RLS-003/LOCKOUT_RISK/WARN"}},
		{name: "R12 policies removed lockout", before: sp(snap(tb("t", true, ownerPol(own)))), after: snap(tb("t", true)),
			want: []string{"RLS-003/LOCKOUT/BREAKING"}},
		{name: "R13 security definer view readable by anon", after: viewSnap(false, "anon"), want: []string{"RLS-004/VIEW_SECURITY_DEFINER/BREAKING"}},
		{name: "R14a invoker view ok", after: viewSnap(true, "anon")},
		{name: "R14b definer view without API grants ok", after: viewSnap(false, "service_role")},
		{name: "R15 new definer fn executable by public unpinned", after: fnSnap(true, nil, "public"),
			want: []string{"RLS-005/SECURITY_DEFINER_NEW/BREAKING", "RLS-005/SEARCH_PATH_UNPINNED/WARN"}},
		{name: "R16 preexisting definer fn pinned", before: sp(fnSnap(true, []string{"search_path=\"\""}, "anon")), after: fnSnap(true, []string{"search_path=\"\""}, "anon"),
			want: []string{"RLS-005/SECURITY_DEFINER_EXPOSED/WARN"}},
		{name: "R16b definer fn not executable by anon ok", after: fnSnap(true, nil, "authenticated")},
		{name: "R16c definer fn owned by bypassrls+superuser executable by authenticated", after: fnOwnerSnap("postgres", true, true, nil, "authenticated"),
			want: []string{"RLS-005/SECURITY_DEFINER_BYPASSRLS/BREAKING", "RLS-005/SEARCH_PATH_UNPINNED/WARN"}},
		{name: "R16d definer fn owned by bypassrls executable by public no duplicate unpinned", after: fnOwnerSnap("svc_owner", false, true, nil, "public"),
			want: []string{"RLS-005/SECURITY_DEFINER_NEW/BREAKING", "RLS-005/SECURITY_DEFINER_BYPASSRLS/BREAKING", "RLS-005/SEARCH_PATH_UNPINNED/WARN"}},
		{name: "R16e definer fn owned by regular role executable by authenticated ok", after: fnOwnerSnap("app_owner", false, false, nil, "authenticated")},
		{name: "R17 ForceRLS off", before: sp(snap(with(tb("t", true, ownerPol(own)), func(t *model.Table) { t.ForceRLS = true }))),
			after: snap(tb("t", true, ownerPol(own))), want: []string{"RLS-006/FORCE_RLS_DISABLED/WARN"}},
		{name: "R18a policy expr changed", before: sp(snap(tb("t", true, ownerPol(own)))), after: snap(tb("t", true, ownerPol("(user_id IS NOT NULL)"))),
			want: []string{"RLS-006/POLICY_EXPR_CHANGED/WARN"}},
		{name: "R18b whitespace-only change ignored", before: sp(snap(tb("t", true, ownerPol(own)))), after: snap(tb("t", true, ownerPol("( auth.uid()  =\n user_id )")))},
		{name: "R19a permissive->restrictive", before: sp(snap(tb("t", true, pol("p", "r", true, authd, own, "")))),
			after: snap(tb("t", true, pol("p", "r", false, authd, own, ""))), want: []string{"RLS-006/POLICY_MODE_FLIPPED/WARN"}},
		{name: "R19b restrictive->permissive", before: sp(snap(tb("t", true, pol("p", "r", false, authd, own, "")))),
			after: snap(tb("t", true, pol("p", "r", true, authd, own, ""))), want: []string{"RLS-006/POLICY_MODE_FLIPPED/BREAKING"}},
		{name: "R20a user_metadata", after: snap(tb("t", true, ownerPol("((auth.jwt() -> 'user_metadata') ->> 'role') = 'admin'"))),
			want: []string{"RLS-007/POLICY_USES_USER_METADATA/WARN"}},
		{name: "R20b raw_user_meta_data in check", after: snap(tb("t", true, pol("p", "a", true, authd, "", "raw_user_meta_data ->> 'x' = 'y'"))),
			want: []string{"RLS-007/POLICY_USES_USER_METADATA/WARN"}},
		{name: "R20c app_metadata is fine", after: snap(tb("t", true, ownerPol("(auth.jwt() -> 'app_metadata') ->> 'role' = 'admin'")))},
		{name: "R21 WITH CHECK dropped", before: sp(snap(tb("t", true, pol("p", "w", true, authd, own, own)))),
			after: snap(tb("t", true, pol("p", "w", true, authd, own, ""))), want: []string{"RLS-006/POLICY_WITH_CHECK_DROPPED/WARN"}},
		{name: "R22 ignore tables glob", opts: Options{IgnoreTables: []string{"tmp_*"}}, after: snap(grant(tb("tmp_x", false), "anon"))},
		{name: "R23 custom exposed schema", opts: Options{ExposedSchemas: []string{"api"}},
			after: snap(model.Table{Schema: "api", Name: "t", RelKind: "r", Grants: []model.Grant{{Grantee: "authenticated", Privilege: "SELECT"}}}, grant(tb("t", false), "anon")),
			want:  []string{"RLS-001/EXPOSURE_CRITICAL/BREAKING"}},
		{name: "R24 restrictive dropped widens", before: sp(snap(tb("t", true, ownerPol(own), pol("r", "r", false, authd, own, "")))),
			after: snap(tb("t", true, ownerPol(own))), want: []string{"RLS-006/POLICY_RESTRICTIVE_DROPPED/WARN"}},
		{name: "R25 healthy table", before: sp(snap(tb("t", true, ownerPol(own)))), after: snap(tb("t", true, ownerPol(own)))},
	}
}

func with(t model.Table, f func(*model.Table)) model.Table { f(&t); return t }

func TestAuditTable(t *testing.T) {
	for _, c := range rcases() {
		t.Run(c.name, func(t *testing.T) {
			got := Audit(c.before, c.after, c.opts)
			var g []string
			for _, f := range got {
				g = append(g, f.RuleID+"/"+f.Kind+"/"+string(f.Severity))
				if f.Object == "" || f.Message == "" {
					t.Errorf("incomplete finding %+v", f)
				}
			}
			w := append([]string(nil), c.want...)
			sort.Strings(g)
			sort.Strings(w)
			if len(g) == 0 && len(w) == 0 {
				return
			}
			if !reflect.DeepEqual(g, w) {
				t.Fatalf("got %v want %v", g, w)
			}
		})
	}
}

func TestAuditDeterministicAndNilSafe(t *testing.T) {
	var z model.Snapshot
	if got := Audit(nil, z, Options{}); got == nil || len(got) != 0 {
		t.Fatalf("zero: %+v", got)
	}
	s := snap(grant(tb("a", false), "anon"), grant(tb("b", false), "anon"), tb("c", true))
	a, b := Audit(nil, s, Options{}), Audit(nil, s, Options{})
	if !reflect.DeepEqual(a, b) || len(a) != 3 {
		t.Fatalf("nondeterministic or wrong count: %+v", a)
	}
	for i := 1; i < len(a); i++ {
		if a[i-1].Severity.Rank() < a[i].Severity.Rank() {
			t.Fatal("not sorted")
		}
	}
}

func TestNormalizeExprExamples(t *testing.T) {
	cases := map[string]string{
		"  auth.uid()   =  user_id ":      "auth.uid() = user_id",
		"((true))":                        "true",
		"( ( a = 1 ) )":                   "a = 1",
		"(a) AND (b)":                     "(a) AND (b)",
		"x = 'a   b'":                     "x = 'a   b'",
		"x = 'it''s  ok'  AND  y":         "x = 'it''s  ok' AND y",
		"f(  a ,  b )":                    "f(a , b)",
		"\"My  Col\"  =  1":               "\"My  Col\" = 1",
		"()":                              "",
		"":                                "",
		"(a":                              "(a",
		"('(' = x)":                       "'(' = x",
		"(auth.jwt() ->> 'role') = 'x  '": "(auth.jwt() ->> 'role') = 'x  '",
	}
	for in, want := range cases {
		if got := NormalizeExpr(in); got != want {
			t.Errorf("NormalizeExpr(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestIsTautology(t *testing.T) {
	yes := []string{"true", "TRUE", "(true)", "((true))", "1=1", "( 1 = 1 )", "true::boolean", "'t'::boolean"}
	no := []string{"", "false", "auth.uid() = id", "true AND x", "'true' = x", "(a) OR (true)"}
	for _, s := range yes {
		if !IsTautology(s) {
			t.Errorf("%q should be tautology", s)
		}
	}
	for _, s := range no {
		if IsTautology(s) {
			t.Errorf("%q should not be tautology", s)
		}
	}
}

func quoted(s string) []string {
	var out []string
	var q byte
	start := 0
	for i := 0; i < len(s); i++ {
		c := s[i]
		if q != 0 {
			if c == q {
				out = append(out, s[start:i+1])
				q = 0
			}
			continue
		}
		if c == '\'' || c == '"' {
			q, start = c, i
		}
	}
	if q != 0 {
		out = append(out, s[start:])
	}
	return out
}

func FuzzNormalizeExpr(f *testing.F) {
	for _, s := range []string{"", "(true)", "((a))", "x = 'a   b'", "  ( ( ' q ' ) ) ", "f( a,\n b )", "'unterminated  ", "\"Q  x\" = 'y''z'", "(a) and (b)", "('(' )", "((", "))", "\t(\v1 = 1)\f"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		n := NormalizeExpr(s)
		if n2 := NormalizeExpr(n); n2 != n {
			t.Fatalf("not idempotent: %q -> %q -> %q", s, n, n2)
		}
		pos := 0
		for _, lit := range quoted(s) {
			i := strings.Index(n[pos:], lit)
			if i < 0 {
				t.Fatalf("literal %q lost or reordered in %q (from %q)", lit, n, s)
			}
			pos += i + len(lit)
		}
	})
}
