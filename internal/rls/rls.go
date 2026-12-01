// Package rls audits Row-Level-Security exposure of a schema snapshot.
package rls

import (
	"fmt"
	"path/filepath"
	"sort"
	"strings"

	"github.com/yun87457-web/pgseal/internal/model"
)

// Options controls Audit.
type Options struct {
	ExposedSchemas []string // default: ["public"]
	IgnoreTables   []string // glob patterns matched against "schema.table" and "table"
}

type auditor struct {
	exposed map[string]bool
	ignore  []string
	out     []model.Finding
}

func (a *auditor) add(rule, kind string, sev model.Severity, obj, msg, before, after, hint string) {
	a.out = append(a.out, model.Finding{RuleID: rule, Kind: kind, Severity: sev, Object: obj,
		Message: msg, Before: before, After: after, Hint: hint})
}

func (a *auditor) ignored(schema, name string) bool {
	for _, p := range a.ignore {
		if ok, _ := filepath.Match(p, schema+"."+name); ok {
			return true
		}
		if ok, _ := filepath.Match(p, name); ok {
			return true
		}
	}
	return false
}

var dmlPrivs = map[string]bool{"SELECT": true, "INSERT": true, "UPDATE": true, "DELETE": true, "ALL": true, "ALL PRIVILEGES": true}

// exposedGrantees returns the sorted distinct anon/authenticated/public grantees holding a matching privilege.
func exposedGrantees(gs []model.Grant, privs map[string]bool) []string {
	set := map[string]struct{}{}
	for _, g := range gs {
		who := strings.ToLower(g.Grantee)
		if who != "anon" && who != "authenticated" && who != "public" {
			continue
		}
		if privs != nil && !privs[strings.ToUpper(g.Privilege)] {
			continue
		}
		set[who] = struct{}{}
	}
	out := make([]string, 0, len(set))
	for k := range set {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// reach ranks who a policy's role list reaches: 2 = public/anon, 1 = authenticated, 0 = other.
func reach(roles []string) int {
	if len(roles) == 0 {
		return 2
	}
	r := 0
	for _, x := range roles {
		switch strings.ToLower(x) {
		case "public", "anon":
			return 2
		case "authenticated":
			r = 1
		}
	}
	return r
}

func rolesString(roles []string) string {
	if len(roles) == 0 {
		return "public"
	}
	return strings.Join(roles, ",")
}

func cmdName(c string) string {
	switch c {
	case "r":
		return "SELECT"
	case "a":
		return "INSERT"
	case "w":
		return "UPDATE"
	case "d":
		return "DELETE"
	case "*":
		return "ALL"
	}
	return c
}

// Audit evaluates RLS-001..RLS-007 against after, using before (may be nil) as the baseline.
func Audit(before *model.Snapshot, after model.Snapshot, opts Options) []model.Finding {
	a := &auditor{exposed: map[string]bool{}, ignore: opts.IgnoreTables}
	schemas := opts.ExposedSchemas
	if len(schemas) == 0 {
		schemas = []string{"public"}
	}
	for _, s := range schemas {
		a.exposed[s] = true
	}
	bt := map[string]*model.Table{}
	bf := map[string]*model.Function{}
	if before != nil {
		for i := range before.Body.Tables {
			t := &before.Body.Tables[i]
			bt[t.QualifiedName()] = t
		}
		for i := range before.Body.Functions {
			f := &before.Body.Functions[i]
			bf[f.Signature()] = f
		}
	}
	for i := range after.Body.Tables {
		t := &after.Body.Tables[i]
		if !a.exposed[t.Schema] || a.ignored(t.Schema, t.Name) || t.RelKind == "f" {
			continue
		}
		a.table(bt[t.QualifiedName()], t)
	}
	for i := range after.Body.Views {
		v := &after.Body.Views[i]
		if !a.exposed[v.Schema] || a.ignored(v.Schema, v.Name) {
			continue
		}
		a.view(v)
	}
	for i := range after.Body.Functions {
		f := &after.Body.Functions[i]
		if !a.exposed[f.Schema] {
			continue
		}
		a.function(bf[f.Signature()], f)
	}
	sort.SliceStable(a.out, func(i, j int) bool {
		x, y := a.out[i], a.out[j]
		if x.Severity.Rank() != y.Severity.Rank() {
			return x.Severity.Rank() > y.Severity.Rank()
		}
		if x.Object != y.Object {
			return x.Object < y.Object
		}
		if x.RuleID != y.RuleID {
			return x.RuleID < y.RuleID
		}
		if x.Kind != y.Kind {
			return x.Kind < y.Kind
		}
		return x.Message < y.Message
	})
	if a.out == nil {
		return []model.Finding{}
	}
	return a.out
}

func (a *auditor) table(b, t *model.Table) {
	q := t.QualifiedName()

	// RLS-001: RLS disabled on an exposed table.
	flip := b != nil && b.RLSEnabled && !t.RLSEnabled
	if g := exposedGrantees(t.Grants, dmlPrivs); !t.RLSEnabled && (len(g) > 0 || flip) {
		msg := fmt.Sprintf("table %s has row level security disabled and is accessible to %s", q, strings.Join(g, ", "))
		if len(g) == 0 {
			msg = fmt.Sprintf("table %s had row level security disabled", q)
		}
		if flip {
			msg = fmt.Sprintf("row level security was DISABLED on %s (true -> false)", q)
			if len(g) > 0 {
				msg += fmt.Sprintf("; accessible to %s", strings.Join(g, ", "))
			}
		}
		before := ""
		if b != nil {
			before = fmt.Sprintf("rls_enabled=%t", b.RLSEnabled)
		}
		a.add("RLS-001", "EXPOSURE_CRITICAL", model.SeverityBreaking, q, msg, before, "rls_enabled=false",
			"Run ALTER TABLE ... ENABLE ROW LEVEL SECURITY and add policies, or revoke grants from anon/authenticated.")
	}

	// RLS-003: RLS enabled with zero policies.
	if t.RLSEnabled && len(t.Policies) == 0 {
		if b != nil && len(b.Policies) > 0 {
			a.add("RLS-003", "LOCKOUT", model.SeverityBreaking, q,
				fmt.Sprintf("table %s has RLS enabled but all %d policies were removed: every non-owner query returns zero rows", q, len(b.Policies)),
				fmt.Sprintf("%d policies", len(b.Policies)), "0 policies", "Re-create the policies or disable RLS intentionally.")
		} else {
			a.add("RLS-003", "LOCKOUT_RISK", model.SeverityWarn, q,
				fmt.Sprintf("table %s has RLS enabled with no policies: non-owner roles are denied all access", q),
				"", "0 policies", "Add at least one policy before exposing the table.")
		}
	}

	// RLS-006: ForceRLS turned off.
	if b != nil && b.ForceRLS && !t.ForceRLS {
		a.add("RLS-006", "FORCE_RLS_DISABLED", model.SeverityWarn, q,
			fmt.Sprintf("FORCE ROW LEVEL SECURITY turned off on %s: the table owner now bypasses policies", q),
			"force_rls=true", "force_rls=false", "")
	}

	bp := map[string]*model.Policy{}
	if b != nil {
		for i := range b.Policies {
			bp[b.Policies[i].Name] = &b.Policies[i]
		}
	}
	seen := map[string]bool{}
	for i := range t.Policies {
		p := &t.Policies[i]
		seen[p.Name] = true
		a.policy(q, bp[p.Name], p, b != nil)
	}
	if b != nil {
		for i := range b.Policies {
			p := &b.Policies[i]
			if !seen[p.Name] && !p.Permissive {
				a.add("RLS-006", "POLICY_RESTRICTIVE_DROPPED", model.SeverityWarn, q+":policy:"+p.Name,
					fmt.Sprintf("RESTRICTIVE policy %s on %s was dropped: access is now wider", p.Name, q),
					NormalizeExpr(p.Qual), "", "")
			}
		}
	}
}

func (a *auditor) policy(q string, b, p *model.Policy, hasBaseline bool) {
	obj := q + ":policy:" + p.Name
	cmd := cmdName(p.Command)

	// RLS-002: tautologies and widened roles on permissive policies.
	if p.Permissive {
		useTrue := (p.Command == "r" || p.Command == "w" || p.Command == "d" || p.Command == "*") && IsTautology(p.Qual)
		chkTrue := (p.Command == "a" || p.Command == "w" || p.Command == "*") && IsTautology(p.WithCheck)
		if useTrue || chkTrue {
			where := "USING (true)"
			if chkTrue && !useTrue {
				where = "WITH CHECK (true)"
			} else if chkTrue {
				where = "USING (true) / WITH CHECK (true)"
			}
			switch reach(p.Roles) {
			case 2:
				a.add("RLS-002", "POLICY_TAUTOLOGY", model.SeverityBreaking, obj,
					fmt.Sprintf("permissive %s policy %s on %s uses %s for %s: every row is open to anonymous/public callers", cmd, p.Name, q, where, rolesString(p.Roles)),
					"", NormalizeExpr(p.Qual), "Restrict the expression, e.g. (auth.uid() = user_id).")
			case 1:
				a.add("RLS-002", "POLICY_TAUTOLOGY", model.SeverityWarn, obj,
					fmt.Sprintf("permissive %s policy %s on %s uses %s for authenticated users: any signed-in user can access every row", cmd, p.Name, q, where),
					"", NormalizeExpr(p.Qual), "Restrict the expression, e.g. (auth.uid() = user_id).")
			}
		}
		if b != nil && b.Permissive {
			br, ar := reach(b.Roles), reach(p.Roles)
			if ar > br {
				sev := model.SeverityWarn
				if ar == 2 {
					sev = model.SeverityBreaking
				}
				a.add("RLS-002", "POLICY_ROLES_WIDENED", sev, obj,
					fmt.Sprintf("policy %s on %s widened roles %s -> %s", p.Name, q, rolesString(b.Roles), rolesString(p.Roles)),
					rolesString(b.Roles), rolesString(p.Roles), "")
			}
		}
	}

	// RLS-006: weakening policy edits.
	if b != nil {
		if b.Permissive != p.Permissive {
			sev := model.SeverityWarn
			if !b.Permissive && p.Permissive {
				sev = model.SeverityBreaking
			}
			a.add("RLS-006", "POLICY_MODE_FLIPPED", sev, obj,
				fmt.Sprintf("policy %s on %s flipped %s -> %s", p.Name, q, modeName(b.Permissive), modeName(p.Permissive)),
				modeName(b.Permissive), modeName(p.Permissive), "")
		}
		if b.Command != p.Command {
			a.add("RLS-006", "POLICY_COMMAND_CHANGED", model.SeverityWarn, obj,
				fmt.Sprintf("policy %s on %s command changed %s -> %s", p.Name, q, cmdName(b.Command), cmd),
				cmdName(b.Command), cmd, "")
		}
		bq, aq := NormalizeExpr(b.Qual), NormalizeExpr(p.Qual)
		if bq != aq {
			a.add("RLS-006", "POLICY_EXPR_CHANGED", model.SeverityWarn, obj,
				fmt.Sprintf("USING expression of policy %s on %s changed", p.Name, q), bq, aq, "Review that the new expression is not broader.")
		}
		bw, aw := NormalizeExpr(b.WithCheck), NormalizeExpr(p.WithCheck)
		switch {
		case bw != "" && aw == "":
			a.add("RLS-006", "POLICY_WITH_CHECK_DROPPED", model.SeverityWarn, obj,
				fmt.Sprintf("WITH CHECK of policy %s on %s was dropped", p.Name, q), bw, "", "Without WITH CHECK, writes fall back to the USING expression (or are unchecked for INSERT).")
		case bw != aw:
			a.add("RLS-006", "POLICY_EXPR_CHANGED", model.SeverityWarn, obj,
				fmt.Sprintf("WITH CHECK expression of policy %s on %s changed", p.Name, q), bw, aw, "Review that the new expression is not broader.")
		}
	}

	// RLS-007: client-mutable claims.
	for _, e := range []string{p.Qual, p.WithCheck} {
		l := strings.ToLower(e)
		if strings.Contains(l, "user_metadata") || strings.Contains(l, "user_meta_data") {
			a.add("RLS-007", "POLICY_USES_USER_METADATA", model.SeverityWarn, obj,
				fmt.Sprintf("policy %s on %s depends on user_metadata, which end users can edit themselves", p.Name, q),
				"", NormalizeExpr(e), "Use app_metadata (raw_app_meta_data) or a server-controlled table for authorization.")
			break
		}
	}
	_ = hasBaseline
}

func modeName(permissive bool) string {
	if permissive {
		return "PERMISSIVE"
	}
	return "RESTRICTIVE"
}

func (a *auditor) view(v *model.View) {
	if v.SecurityInvoker {
		return
	}
	g := exposedGrantees(v.Grants, map[string]bool{"SELECT": true, "ALL": true, "ALL PRIVILEGES": true})
	if len(g) == 0 {
		return
	}
	q := v.QualifiedName()
	a.add("RLS-004", "VIEW_SECURITY_DEFINER", model.SeverityBreaking, q,
		fmt.Sprintf("view %s runs with its owner's privileges (security_invoker=false) and is readable by %s: it bypasses RLS on underlying tables", q, strings.Join(g, ", ")),
		"", "security_invoker=false", "ALTER VIEW ... SET (security_invoker = true) on Postgres 15+, or revoke SELECT from API roles.")
}

func pinnedSearchPath(cfg []string) bool {
	for _, c := range cfg {
		l := strings.ToLower(strings.ReplaceAll(c, " ", ""))
		if strings.HasPrefix(l, "search_path=") {
			return true
		}
	}
	return false
}

func (a *auditor) function(b, f *model.Function) {
	if !f.SecurityDefiner {
		return
	}
	var publicAnon []string
	var apiAll []string
	pubSet := map[string]struct{}{}
	apiSet := map[string]struct{}{}
	for _, g := range f.Grants {
		w := strings.ToLower(g.Grantee)
		if !strings.EqualFold(g.Privilege, "EXECUTE") {
			continue
		}
		switch w {
		case "public", "anon":
			pubSet[w] = struct{}{}
			apiSet[w] = struct{}{}
		case "authenticated":
			apiSet[w] = struct{}{}
		}
	}
	for k := range pubSet {
		publicAnon = append(publicAnon, k)
	}
	for k := range apiSet {
		apiAll = append(apiAll, k)
	}
	if len(apiAll) == 0 {
		return
	}
	sort.Strings(publicAnon)
	sort.Strings(apiAll)
	sig := f.Signature()
	unpinnedAlerted := false
	if len(publicAnon) > 0 {
		preexisting := false
		if b != nil && b.SecurityDefiner {
			for _, g := range b.Grants {
				w := strings.ToLower(g.Grantee)
				if strings.EqualFold(g.Privilege, "EXECUTE") && (w == "public" || w == "anon") {
					preexisting = true
				}
			}
		}
		sev := model.SeverityBreaking
		kind := "SECURITY_DEFINER_NEW"
		if preexisting {
			sev, kind = model.SeverityWarn, "SECURITY_DEFINER_EXPOSED"
		}
		a.add("RLS-005", kind, sev, sig,
			fmt.Sprintf("SECURITY DEFINER function %s is executable by %s and runs with its owner's privileges", sig, strings.Join(publicAnon, ", ")),
			"", "security_definer=true", "REVOKE EXECUTE ... FROM PUBLIC, anon; or switch to SECURITY INVOKER.")
		if !pinnedSearchPath(f.Config) {
			a.add("RLS-005", "SEARCH_PATH_UNPINNED", model.SeverityWarn, sig,
				fmt.Sprintf("SECURITY DEFINER function %s does not pin search_path: callers can hijack name resolution", sig),
				"", "", "ALTER FUNCTION ... SET search_path = '' (and schema-qualify every reference).")
			unpinnedAlerted = true
		}
	}
	if f.OwnerSuperuser || f.OwnerBypassRLS {
		var privs []string
		if f.OwnerSuperuser {
			privs = append(privs, "SUPERUSER")
		}
		if f.OwnerBypassRLS {
			privs = append(privs, "BYPASSRLS")
		}
		owner := f.Owner
		if owner == "" {
			owner = "owner"
		}
		a.add("RLS-005", "SECURITY_DEFINER_BYPASSRLS", model.SeverityBreaking, sig,
			fmt.Sprintf("SECURITY DEFINER function %s is owned by %s (%s) and executable by %s: it bypasses RLS on underlying tables", sig, owner, strings.Join(privs, "+"), strings.Join(apiAll, ", ")),
			"", "owner_bypassrls=true", "Change function owner to a NOBYPASSRLS, NOSUPERUSER role, revoke EXECUTE from API roles, or switch to SECURITY INVOKER.")
		if !unpinnedAlerted && !pinnedSearchPath(f.Config) {
			a.add("RLS-005", "SEARCH_PATH_UNPINNED", model.SeverityWarn, sig,
				fmt.Sprintf("SECURITY DEFINER function %s does not pin search_path: callers can hijack name resolution", sig),
				"", "", "ALTER FUNCTION ... SET search_path = '' (and schema-qualify every reference).")
		}
	}
}
