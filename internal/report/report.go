package report

import (
	"bytes"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/yun87457-web/pgseal/internal/model"
	"github.com/yun87457-web/pgseal/internal/redact"
)

const (
	// StickyMarker identifies pgseal PR comments for idempotent updates.
	StickyMarker = "<!-- pgseal -->"

	DefaultMaxMarkdownChars = 65000
	DefaultMaxSlackBlocks   = 50
)

// Format identifies a supported output format.
type Format string

const (
	FormatText   Format = "text"
	FormatJSON   Format = "json"
	FormatMD     Format = "md"
	FormatSARIF  Format = "sarif"
	FormatGitHub Format = "github"
	FormatSlack  Format = "slack"
)

// ParseFormat validates and normalizes a report format flag.
func ParseFormat(s string) (Format, error) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "", "text":
		return FormatText, nil
	case "json":
		return FormatJSON, nil
	case "md", "markdown":
		return FormatMD, nil
	case "sarif":
		return FormatSARIF, nil
	case "github", "gha":
		return FormatGitHub, nil
	case "slack":
		return FormatSlack, nil
	default:
		return "", fmt.Errorf("unsupported format %q (valid: text, json, md, sarif, github, slack)", s)
	}
}

// Summary holds aggregate finding counts.
type Summary struct {
	Total             int `json:"total"`
	Breaking          int `json:"breaking"`
	Warn              int `json:"warn"`
	Info              int `json:"info"`
	FreshnessBreaches int `json:"freshness_breaches,omitempty"`
}

// Report is the canonical report payload rendered across all formats.
type Report struct {
	Command     string             `json:"command"`
	Label       string             `json:"label,omitempty"`
	Version     string             `json:"version,omitempty"`
	Timestamp   time.Time          `json:"timestamp"`
	ContentHash string             `json:"content_hash,omitempty"`
	Attestation *model.Attestation `json:"attestation,omitempty"`
	Findings    []model.Finding    `json:"findings"`
	Summary     Summary            `json:"summary"`
	ExitCode    int                `json:"exit_code"`
	Skipped     bool               `json:"skipped,omitempty"`
	SkipReason  string             `json:"skip_reason,omitempty"`
	Truncated   bool               `json:"truncated,omitempty"`
}

// Options configures rendering and redaction.
type Options struct {
	Format           Format
	RedactLiterals   bool
	MaxMarkdownChars int
	MaxSlackBlocks   int
	Registry         *redact.Registry
}

// Summarize computes deterministic severity and freshness counts.
func Summarize(findings []model.Finding) Summary {
	var s Summary
	s.Total = len(findings)
	for _, f := range findings {
		switch f.Severity {
		case model.SeverityBreaking:
			s.Breaking++
		case model.SeverityWarn:
			s.Warn++
		default:
			s.Info++
		}
		if strings.HasPrefix(f.RuleID, "FRESH-") {
			s.FreshnessBreaches++
		}
	}
	return s
}

// SortFindings orders findings deterministically: highest severity first,
// then RuleID, Object, File, Line, Message.
func SortFindings(in []model.Finding) []model.Finding {
	out := make([]model.Finding, len(in))
	copy(out, in)
	sort.Slice(out, func(i, j int) bool {
		ri, rj := out[i].Severity.Rank(), out[j].Severity.Rank()
		if ri != rj {
			return ri > rj
		}
		if out[i].RuleID != out[j].RuleID {
			return out[i].RuleID < out[j].RuleID
		}
		if out[i].Object != out[j].Object {
			return out[i].Object < out[j].Object
		}
		if out[i].File != out[j].File {
			return out[i].File < out[j].File
		}
		if out[i].Line != out[j].Line {
			return out[i].Line < out[j].Line
		}
		return out[i].Message < out[j].Message
	})
	return out
}

// ScrubFindings returns a redacted copy of findings.
func ScrubFindings(in []model.Finding, reg *redact.Registry, redactLiterals bool) []model.Finding {
	out := make([]model.Finding, len(in))
	for i, f := range in {
		f.RuleID = cleanText(f.RuleID, reg, false)
		f.Kind = cleanText(f.Kind, reg, false)
		f.Object = cleanText(f.Object, reg, false)
		f.Message = cleanText(f.Message, reg, redactLiterals)
		f.Before = cleanText(f.Before, reg, redactLiterals)
		f.After = cleanText(f.After, reg, redactLiterals)
		f.Hint = cleanText(f.Hint, reg, redactLiterals)
		f.File = cleanText(f.File, reg, false)
		out[i] = f
	}
	return out
}

func cleanText(s string, reg *redact.Registry, scrubLiterals bool) string {
	if s == "" {
		return ""
	}
	s = redact.StripANSI(s)
	if scrubLiterals {
		s = redact.ScrubSQLLiterals(s)
	}
	if reg != nil {
		s = reg.String(s)
	} else {
		var nilReg *redact.Registry
		s = nilReg.String(s)
	}
	return s
}

// Render renders a Report into the requested format.
func Render(rep Report, opts Options) ([]byte, error) {
	if opts.Format == "" {
		opts.Format = FormatText
	}
	if opts.MaxMarkdownChars <= 0 {
		opts.MaxMarkdownChars = DefaultMaxMarkdownChars
	}
	if opts.MaxSlackBlocks <= 0 {
		opts.MaxSlackBlocks = DefaultMaxSlackBlocks
	}
	if opts.MaxSlackBlocks > 50 {
		opts.MaxSlackBlocks = 50
	}

	cleaned := rep
	cleaned.Label = cleanText(rep.Label, opts.Registry, false)
	cleaned.SkipReason = cleanText(rep.SkipReason, opts.Registry, false)
	cleaned.Findings = ScrubFindings(SortFindings(rep.Findings), opts.Registry, opts.RedactLiterals)
	if cleaned.Findings == nil {
		cleaned.Findings = []model.Finding{}
	}
	cleaned.Summary = Summarize(cleaned.Findings)

	var (
		out []byte
		err error
	)
	switch opts.Format {
	case FormatText:
		out = renderText(cleaned)
	case FormatJSON:
		out, err = renderJSON(cleaned)
	case FormatMD:
		out = renderMarkdown(cleaned, opts.MaxMarkdownChars)
	case FormatSARIF:
		out, err = renderSARIF(cleaned)
	case FormatGitHub:
		out = renderGitHub(cleaned)
	case FormatSlack:
		out, err = renderSlack(cleaned, opts.MaxSlackBlocks)
	default:
		return nil, fmt.Errorf("unsupported report format: %s", opts.Format)
	}
	if err != nil {
		return nil, err
	}

	// Defense-in-depth pass across rendered bytes.
	if opts.Registry != nil {
		out = []byte(opts.Registry.String(string(out)))
	}
	return out, nil
}

func renderText(rep Report) []byte {
	var b strings.Builder
	title := "pgseal"
	if rep.Command != "" {
		title += " " + rep.Command
	}
	if rep.Label != "" {
		title += " [" + rep.Label + "]"
	}
	b.WriteString(title)
	b.WriteByte('\n')

	if rep.Skipped {
		fmt.Fprintf(&b, "Status: SKIPPED (%s)\n", rep.SkipReason)
		return []byte(b.String())
	}

	fmt.Fprintf(&b, "Summary: %d total (%d breaking, %d warn, %d info)\n",
		rep.Summary.Total, rep.Summary.Breaking, rep.Summary.Warn, rep.Summary.Info)

	if rep.Attestation != nil {
		fmt.Fprintf(&b, "Attestation: select_privileged_tables=%d superuser=%t bypass_rls=%t read_only_tx=%t\n",
			rep.Attestation.SelectPrivilegedTables,
			rep.Attestation.IsSuperuser,
			rep.Attestation.BypassRLS,
			rep.Attestation.ReadOnlyTx)
	}

	if len(rep.Findings) == 0 {
		b.WriteString("No issues found.\n")
		return []byte(b.String())
	}

	b.WriteByte('\n')
	for _, f := range rep.Findings {
		loc := f.Object
		if f.File != "" {
			if f.Line > 0 {
				loc = fmt.Sprintf("%s:%d (%s)", f.File, f.Line, f.Object)
			} else {
				loc = fmt.Sprintf("%s (%s)", f.File, f.Object)
			}
		}
		fmt.Fprintf(&b, "[%s] %s %s: %s\n", f.Severity, f.RuleID, loc, f.Message)
		if f.Before != "" || f.After != "" {
			fmt.Fprintf(&b, "  before: %s\n  after:  %s\n", f.Before, f.After)
		}
		if f.Hint != "" {
			fmt.Fprintf(&b, "  hint:   %s\n", f.Hint)
		}
	}
	return []byte(b.String())
}

func renderJSON(rep Report) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(rep); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func renderMarkdown(rep Report, maxChars int) []byte {
	if maxChars < 512 {
		maxChars = 512
	}

	var header strings.Builder
	header.WriteString(StickyMarker)
	header.WriteByte('\n')

	heading := "### pgseal"
	if rep.Command != "" {
		heading += " `" + redact.EscapeMarkdownCell(rep.Command) + "`"
	}
	if rep.Label != "" {
		heading += " — " + redact.EscapeMarkdownCell(rep.Label)
	}
	header.WriteString(heading)
	header.WriteString("\n\n")

	if rep.Skipped {
		header.WriteString("> **Skipped**: ")
		header.WriteString(redact.EscapeMarkdownCell(rep.SkipReason))
		header.WriteString("\n")
		return clampMarkdown(header.String(), maxChars)
	}

	status := "PASS"
	if rep.ExitCode == 1 {
		status = "ERROR"
	} else if rep.ExitCode == 2 || rep.ExitCode == 3 {
		status = "FAIL"
	} else if rep.Summary.Breaking > 0 {
		status = "BREAKING"
	} else if rep.Summary.Warn > 0 {
		status = "WARN"
	}

	fmt.Fprintf(&header, "**Status:** %s | **Breaking:** %d | **Warn:** %d | **Info:** %d\n\n",
		status, rep.Summary.Breaking, rep.Summary.Warn, rep.Summary.Info)

	if rep.Attestation != nil {
		zeroAccess := "verified (0 selectable user tables)"
		if rep.Attestation.SelectPrivilegedTables > 0 {
			zeroAccess = fmt.Sprintf("WARNING: role can SELECT %d user tables", rep.Attestation.SelectPrivilegedTables)
		}
		fmt.Fprintf(&header, "_Zero-Data-Access Attestation: %s; read_only_tx=%t_\n\n",
			zeroAccess, rep.Attestation.ReadOnlyTx)
	}

	if len(rep.Findings) == 0 {
		header.WriteString("No findings detected.\n")
		return clampMarkdown(header.String(), maxChars)
	}

	tableHeader := "| Severity | Rule | Object | Details |\n| --- | --- | --- | --- |\n"
	header.WriteString(tableHeader)

	// Reserve space for truncation footer so output stays strictly under maxChars.
	const footerReserve = 140
	budget := maxChars - footerReserve
	if budget < header.Len() {
		return clampMarkdown(header.String(), maxChars)
	}

	var body strings.Builder
	body.WriteString(header.String())

	omitted := 0
	for i, f := range rep.Findings {
		details := redact.EscapeMarkdownCell(f.Message)
		if f.Before != "" || f.After != "" {
			details += " (`" + redact.EscapeMarkdownCell(f.Before) + "` -> `" + redact.EscapeMarkdownCell(f.After) + "`)"
		}
		if f.Hint != "" {
			details += " _Hint: " + redact.EscapeMarkdownCell(f.Hint) + "_"
		}
		obj := redact.EscapeMarkdownCell(f.Object)
		if f.File != "" {
			if f.Line > 0 {
				obj = fmt.Sprintf("%s:%d (%s)", redact.EscapeMarkdownCell(f.File), f.Line, obj)
			} else {
				obj = fmt.Sprintf("%s (%s)", redact.EscapeMarkdownCell(f.File), obj)
			}
		}

		row := fmt.Sprintf("| **%s** | `%s` | `%s` | %s |\n",
			redact.EscapeMarkdownCell(string(f.Severity)),
			redact.EscapeMarkdownCell(f.RuleID),
			obj,
			details,
		)

		if body.Len()+len(row) > budget {
			omitted = len(rep.Findings) - i
			break
		}
		body.WriteString(row)
	}

	if omitted > 0 {
		fmt.Fprintf(&body, "\n> **Truncated:** %d additional finding(s) omitted to stay under %d characters.\n", omitted, maxChars)
	}

	return clampMarkdown(body.String(), maxChars)
}

func clampMarkdown(s string, maxChars int) []byte {
	if len(s) <= maxChars {
		return []byte(s)
	}
	suffix := "\n\n_(truncated)_\n"
	cut := maxChars - len(suffix)
	if cut < 0 {
		cut = 0
	}
	return []byte(s[:cut] + suffix)
}

// SARIF 2.1.0 minimal strict structs.
type sarifLog struct {
	Schema  string     `json:"$schema"`
	Version string     `json:"version"`
	Runs    []sarifRun `json:"runs"`
}

type sarifRun struct {
	Tool    sarifTool     `json:"tool"`
	Results []sarifResult `json:"results"`
}

type sarifTool struct {
	Driver sarifDriver `json:"driver"`
}

type sarifDriver struct {
	Name           string      `json:"name"`
	Version        string      `json:"version,omitempty"`
	InformationURI string      `json:"informationUri"`
	Rules          []sarifRule `json:"rules"`
}

type sarifRule struct {
	ID               string           `json:"id"`
	ShortDescription sarifMessageText `json:"shortDescription"`
	DefaultConfig    sarifRuleConfig  `json:"defaultConfiguration"`
}

type sarifRuleConfig struct {
	Level string `json:"level"`
}

type sarifMessageText struct {
	Text string `json:"text"`
}

type sarifResult struct {
	RuleID    string           `json:"ruleId"`
	Level     string           `json:"level"`
	Message   sarifMessageText `json:"message"`
	Locations []sarifLocation  `json:"locations,omitempty"`
}

type sarifLocation struct {
	PhysicalLocation *sarifPhysicalLocation `json:"physicalLocation,omitempty"`
	LogicalLocations []sarifLogicalLocation `json:"logicalLocations,omitempty"`
}

type sarifPhysicalLocation struct {
	ArtifactLocation sarifArtifactLocation `json:"artifactLocation"`
	Region           *sarifRegion          `json:"region,omitempty"`
}

type sarifArtifactLocation struct {
	URI string `json:"uri"`
}

type sarifRegion struct {
	StartLine int `json:"startLine"`
}

type sarifLogicalLocation struct {
	Name               string `json:"name"`
	FullyQualifiedName string `json:"fullyQualifiedName"`
	Kind               string `json:"kind,omitempty"`
}

func sarifLevel(sev model.Severity) string {
	switch sev {
	case model.SeverityBreaking:
		return "error"
	case model.SeverityWarn:
		return "warning"
	default:
		return "note"
	}
}

func renderSARIF(rep Report) ([]byte, error) {
	ruleSeen := make(map[string]struct{})
	rules := make([]sarifRule, 0)
	results := make([]sarifResult, 0, len(rep.Findings))

	for _, f := range rep.Findings {
		ruleID := f.RuleID
		if ruleID == "" {
			ruleID = "PGSEAL-000"
		}
		if _, ok := ruleSeen[ruleID]; !ok {
			ruleSeen[ruleID] = struct{}{}
			desc := f.Kind
			if desc == "" {
				desc = ruleID
			}
			rules = append(rules, sarifRule{
				ID:               ruleID,
				ShortDescription: sarifMessageText{Text: desc},
				DefaultConfig:    sarifRuleConfig{Level: sarifLevel(f.Severity)},
			})
		}

		msg := f.Message
		if f.Hint != "" {
			msg += " Hint: " + f.Hint
		}
		loc := sarifLocation{}
		if f.File != "" {
			pl := &sarifPhysicalLocation{
				ArtifactLocation: sarifArtifactLocation{URI: f.File},
			}
			if f.Line > 0 {
				pl.Region = &sarifRegion{StartLine: f.Line}
			}
			loc.PhysicalLocation = pl
		}
		if f.Object != "" {
			loc.LogicalLocations = []sarifLogicalLocation{{
				Name:               f.Object,
				FullyQualifiedName: f.Object,
				Kind:               "database-object",
			}}
		}
		var locs []sarifLocation
		if loc.PhysicalLocation != nil || len(loc.LogicalLocations) > 0 {
			locs = []sarifLocation{loc}
		}

		results = append(results, sarifResult{
			RuleID:    ruleID,
			Level:     sarifLevel(f.Severity),
			Message:   sarifMessageText{Text: msg},
			Locations: locs,
		})
	}

	sort.Slice(rules, func(i, j int) bool { return rules[i].ID < rules[j].ID })

	log := sarifLog{
		Schema:  "https://json.schemastore.org/sarif-2.1.0.json",
		Version: "2.1.0",
		Runs: []sarifRun{{
			Tool: sarifTool{
				Driver: sarifDriver{
					Name:           "pgseal",
					Version:        rep.Version,
					InformationURI: "https://github.com/yun87457-web/pgseal",
					Rules:          rules,
				},
			},
			Results: results,
		}},
	}

	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(log); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func escapeGHProp(s string) string {
	s = redact.EscapeGHCommand(s)
	r := strings.NewReplacer(":", "%3A", ",", "%2C")
	return r.Replace(s)
}

func renderGitHub(rep Report) []byte {
	var b strings.Builder
	for _, f := range rep.Findings {
		level := "notice"
		switch f.Severity {
		case model.SeverityBreaking:
			level = "error"
		case model.SeverityWarn:
			level = "warning"
		}

		var props []string
		if f.File != "" {
			props = append(props, "file="+escapeGHProp(f.File))
			if f.Line > 0 {
				props = append(props, fmt.Sprintf("line=%d", f.Line))
			}
		}
		if f.RuleID != "" {
			props = append(props, "title="+escapeGHProp(f.RuleID))
		}

		msg := f.Message
		if f.Object != "" {
			msg = f.Object + ": " + msg
		}
		if f.Hint != "" {
			msg += " (" + f.Hint + ")"
		}
		escapedMsg := redact.EscapeGHCommand(msg)

		if len(props) > 0 {
			fmt.Fprintf(&b, "::%s %s::%s\n", level, strings.Join(props, ","), escapedMsg)
		} else {
			fmt.Fprintf(&b, "::%s::%s\n", level, escapedMsg)
		}
	}
	return []byte(b.String())
}

// Slack Block Kit structs.
type slackPayload struct {
	Text   string       `json:"text"`
	Blocks []slackBlock `json:"blocks"`
}

type slackBlock struct {
	Type     string      `json:"type"`
	Text     *slackText  `json:"text,omitempty"`
	Elements []slackText `json:"elements,omitempty"`
}

type slackText struct {
	Type string `json:"type"`
	Text string `json:"text"`
}

func renderSlack(rep Report, maxBlocks int) ([]byte, error) {
	if maxBlocks < 3 {
		maxBlocks = 3
	}
	if maxBlocks > 50 {
		maxBlocks = 50
	}

	headerTitle := "pgseal"
	if rep.Command != "" {
		headerTitle += " " + rep.Command
	}
	if rep.Label != "" {
		headerTitle += " (" + rep.Label + ")"
	}
	if len(headerTitle) > 150 {
		headerTitle = headerTitle[:147] + "..."
	}

	fallback := fmt.Sprintf("%s: %d breaking, %d warn, %d info",
		headerTitle, rep.Summary.Breaking, rep.Summary.Warn, rep.Summary.Info)

	blocks := make([]slackBlock, 0, min(maxBlocks, len(rep.Findings)+3))
	blocks = append(blocks, slackBlock{
		Type: "header",
		Text: &slackText{
			Type: "plain_text",
			Text: headerTitle,
		},
	})

	summaryText := fmt.Sprintf("*Breaking:* %d | *Warn:* %d | *Info:* %d",
		rep.Summary.Breaking, rep.Summary.Warn, rep.Summary.Info)
	if rep.Skipped {
		summaryText = "*Skipped:* " + redact.EscapeSlackMrkdwn(rep.SkipReason)
	}
	blocks = append(blocks, slackBlock{
		Type: "section",
		Text: &slackText{
			Type: "mrkdwn",
			Text: summaryText,
		},
	})

	if len(rep.Findings) == 0 && !rep.Skipped {
		blocks = append(blocks, slackBlock{
			Type: "context",
			Elements: []slackText{{
				Type: "mrkdwn",
				Text: "No findings detected.",
			}},
		})
	} else {
		// Reserve 1 block for truncation notice if needed.
		findingSlots := maxBlocks - len(blocks)
		needTrunc := len(rep.Findings) > findingSlots
		if needTrunc {
			findingSlots--
		}
		if findingSlots < 0 {
			findingSlots = 0
		}

		for i := 0; i < len(rep.Findings) && i < findingSlots; i++ {
			f := rep.Findings[i]
			line := fmt.Sprintf("*[%s]* `%s` *%s*\n%s",
				redact.EscapeSlackMrkdwn(string(f.Severity)),
				redact.EscapeSlackMrkdwn(f.RuleID),
				redact.EscapeSlackMrkdwn(f.Object),
				redact.EscapeSlackMrkdwn(f.Message),
			)
			if f.Hint != "" {
				line += "\n_Hint:_ " + redact.EscapeSlackMrkdwn(f.Hint)
			}
			// Slack section text limit is 3000 chars.
			if len(line) > 2900 {
				line = line[:2897] + "..."
			}
			blocks = append(blocks, slackBlock{
				Type: "section",
				Text: &slackText{
					Type: "mrkdwn",
					Text: line,
				},
			})
		}

		if needTrunc {
			omitted := len(rep.Findings) - findingSlots
			blocks = append(blocks, slackBlock{
				Type: "context",
				Elements: []slackText{{
					Type: "mrkdwn",
					Text: fmt.Sprintf("_+%d additional finding(s) omitted (Slack 50-block limit)._", omitted),
				}},
			})
		}
	}

	payload := slackPayload{
		Text:   fallback,
		Blocks: blocks,
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(payload); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}
