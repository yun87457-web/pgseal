package report

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/yun87457-web/pgseal/internal/model"
	"github.com/yun87457-web/pgseal/internal/redact"
)

func sampleReport() Report {
	return Report{
		Command:     "diff",
		Label:       "prod",
		Version:     "0.1.0",
		Timestamp:   time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC),
		ContentHash: "abc123",
		ExitCode:    2,
		Attestation: &model.Attestation{
			SelectPrivilegedTables: 0,
			IsSuperuser:            false,
			BypassRLS:              false,
			ReadOnlyTx:             true,
		},
		Findings: []model.Finding{
			{
				RuleID:   "DIFF-COL-DROP",
				Kind:     "column_dropped",
				Severity: model.SeverityBreaking,
				Object:   "public.users.email",
				Message:  "column dropped from public.users",
				Before:   "text NOT NULL",
				After:    "<dropped>",
				Hint:     "Verify no readers depend on email",
			},
			{
				RuleID:   "SQL-001",
				Kind:     "index_lock",
				Severity: model.SeverityWarn,
				Object:   "public.orders",
				Message:  "CREATE INDEX without CONCURRENTLY",
				File:     "migrations/002_idx.sql",
				Line:     14,
				Hint:     "Use CREATE INDEX CONCURRENTLY",
			},
			{
				RuleID:   "DIFF-COL-ADD",
				Kind:     "column_added",
				Severity: model.SeverityInfo,
				Object:   "public.users.nickname",
				Message:  "nullable column added",
			},
		},
	}
}

func TestRenderAllFormats(t *testing.T) {
	rep := sampleReport()

	t.Run("text", func(t *testing.T) {
		out, err := Render(rep, Options{Format: FormatText})
		if err != nil {
			t.Fatalf("render text: %v", err)
		}
		s := string(out)
		for _, want := range []string{"pgseal diff [prod]", "3 total (1 breaking, 1 warn, 1 info)", "DIFF-COL-DROP", "migrations/002_idx.sql:14"} {
			if !strings.Contains(s, want) {
				t.Errorf("text output missing %q:\n%s", want, s)
			}
		}
	})

	t.Run("json", func(t *testing.T) {
		out, err := Render(rep, Options{Format: FormatJSON})
		if err != nil {
			t.Fatalf("render json: %v", err)
		}
		var parsed Report
		if err := json.Unmarshal(out, &parsed); err != nil {
			t.Fatalf("unmarshal json: %v", err)
		}
		if parsed.Summary.Breaking != 1 || parsed.Summary.Warn != 1 || parsed.Summary.Info != 1 {
			t.Fatalf("unexpected summary: %+v", parsed.Summary)
		}
		if len(parsed.Findings) != 3 || parsed.Findings[0].Severity != model.SeverityBreaking {
			t.Fatalf("findings not sorted by severity: %+v", parsed.Findings)
		}
	})

	t.Run("markdown_sticky_and_escaping", func(t *testing.T) {
		hostile := sampleReport()
		hostile.Findings[0].Object = "public.t|evil`col<script>@org/team\ninjected"
		out, err := Render(hostile, Options{Format: FormatMD})
		if err != nil {
			t.Fatalf("render md: %v", err)
		}
		s := string(out)
		if !strings.HasPrefix(s, StickyMarker+"\n") {
			t.Fatalf("markdown must start with %q, got:\n%s", StickyMarker, s)
		}
		if strings.Contains(s, "<script>") {
			t.Fatalf("raw HTML not escaped in markdown:\n%s", s)
		}
		if strings.Contains(s, "@org/team") {
			t.Fatalf("@mention not neutralized in markdown:\n%s", s)
		}
		if strings.Contains(s, "t|evil") {
			t.Fatalf("pipe not escaped in markdown table:\n%s", s)
		}
	})

	t.Run("sarif_2_1_0", func(t *testing.T) {
		out, err := Render(rep, Options{Format: FormatSARIF})
		if err != nil {
			t.Fatalf("render sarif: %v", err)
		}
		var parsed map[string]any
		if err := json.Unmarshal(out, &parsed); err != nil {
			t.Fatalf("unmarshal sarif: %v", err)
		}
		if parsed["version"] != "2.1.0" {
			t.Fatalf("expected SARIF 2.1.0, got %v", parsed["version"])
		}
		runs := parsed["runs"].([]any)
		run0 := runs[0].(map[string]any)
		results := run0["results"].([]any)
		if len(results) != 3 {
			t.Fatalf("expected 3 SARIF results, got %d", len(results))
		}
		// Second finding has file+line.
		r1 := results[1].(map[string]any)
		if r1["level"] != "warning" {
			t.Fatalf("expected warning level, got %v", r1["level"])
		}
		locs := r1["locations"].([]any)
		pl := locs[0].(map[string]any)["physicalLocation"].(map[string]any)
		reg := pl["region"].(map[string]any)
		if int(reg["startLine"].(float64)) != 14 {
			t.Fatalf("expected startLine=14, got %v", reg["startLine"])
		}
	})

	t.Run("github_annotations", func(t *testing.T) {
		hostile := sampleReport()
		hostile.Findings[1].Message = "bad\n::add-mask::injected"
		out, err := Render(hostile, Options{Format: FormatGitHub})
		if err != nil {
			t.Fatalf("render github: %v", err)
		}
		s := string(out)
		if !strings.Contains(s, "::warning file=migrations/002_idx.sql,line=14,title=SQL-001::") {
			t.Fatalf("missing github warning annotation:\n%s", s)
		}
		if strings.Contains(s, "\n::add-mask::") {
			t.Fatalf("workflow command injection not escaped:\n%s", s)
		}
		if !strings.Contains(s, "%0A::add-mask::") {
			t.Fatalf("newline not percent-encoded:\n%s", s)
		}
	})

	t.Run("slack_block_kit_escaping_and_cap", func(t *testing.T) {
		big := sampleReport()
		big.Findings = make([]model.Finding, 0, 80)
		for i := 0; i < 80; i++ {
			big.Findings = append(big.Findings, model.Finding{
				RuleID:   fmt.Sprintf("RLS-%03d", i),
				Severity: model.SeverityBreaking,
				Object:   fmt.Sprintf("public.t_%d", i),
				Message:  "policy <script> & > danger 'secret@example.com'",
			})
		}
		out, err := Render(big, Options{Format: FormatSlack, RedactLiterals: true})
		if err != nil {
			t.Fatalf("render slack: %v", err)
		}
		var payload slackPayload
		if err := json.Unmarshal(out, &payload); err != nil {
			t.Fatalf("unmarshal slack: %v", err)
		}
		if len(payload.Blocks) > 50 {
			t.Fatalf("slack blocks exceeded 50: got %d", len(payload.Blocks))
		}
		s := string(out)
		if strings.Contains(s, "secret@example.com") {
			t.Fatalf("SQL literal was not scrubbed in slack output")
		}
		if strings.Contains(s, "<script>") {
			t.Fatalf("slack mrkdwn not escaped")
		}
		if !strings.Contains(s, "&lt;script&gt;") || !strings.Contains(s, "&amp;") {
			t.Fatalf("expected escaped slack mrkdwn entities in:\n%s", s)
		}
	})
}

func TestMarkdownTruncationUnder65k(t *testing.T) {
	rep := Report{
		Command:  "diff",
		ExitCode: 2,
	}
	for i := 0; i < 1500; i++ {
		rep.Findings = append(rep.Findings, model.Finding{
			RuleID:   "DIFF-COL-DROP",
			Severity: model.SeverityBreaking,
			Object:   fmt.Sprintf("public.very_long_table_name_%04d.column_%04d", i, i),
			Message:  strings.Repeat("breaking schema change detail ", 5),
			Hint:     "Check downstream consumers immediately",
		})
	}

	out, err := Render(rep, Options{Format: FormatMD})
	if err != nil {
		t.Fatalf("render md: %v", err)
	}
	if len(out) > DefaultMaxMarkdownChars {
		t.Fatalf("markdown exceeded %d chars: got %d", DefaultMaxMarkdownChars, len(out))
	}
	s := string(out)
	if !strings.HasPrefix(s, StickyMarker+"\n") {
		t.Fatalf("missing sticky marker")
	}
	if !strings.Contains(s, "**Truncated:**") {
		t.Fatalf("expected truncation notice in output")
	}
}

func TestSecretRedactionInReport(t *testing.T) {
	reg := redact.NewRegistry()
	reg.RegisterDSN("postgres://pgseal:SuperSecret99!@db.internal.local:5432/app")

	rep := sampleReport()
	rep.Findings[0].Message = "failed against postgres://pgseal:SuperSecret99!@db.internal.local:5432/app"

	for _, format := range []Format{FormatText, FormatJSON, FormatMD, FormatSARIF, FormatGitHub, FormatSlack} {
		out, err := Render(rep, Options{Format: format, Registry: reg})
		if err != nil {
			t.Fatalf("render %s: %v", format, err)
		}
		if strings.Contains(string(out), "SuperSecret99!") {
			t.Fatalf("secret leaked in %s output:\n%s", format, string(out))
		}
	}
}
