package redact

import (
	"bytes"
	"encoding/base64"
	"errors"
	"net/url"
	"strings"
	"testing"
)

func TestRegistryRedactsCanaries(t *testing.T) {
	t.Parallel()
	pw := "S3cr3t!P@ss/w0rd#"
	dsn := "postgres://pgseal_ro:" + url.QueryEscape(pw) + "@db.canaryref.supabase.co:6543/postgres?sslmode=require"
	slack := "https://hooks.slack.com/services/T0AAAA/B0BBBB/XcanaryTOKEN123"

	reg := NewRegistry()
	reg.RegisterDSN(dsn)
	reg.Register(pw)
	reg.Register(slack)

	samples := []string{
		"failed connecting to " + dsn,
		"raw pw=" + pw,
		"escaped=" + url.QueryEscape(pw),
		"b64=" + base64.StdEncoding.EncodeToString([]byte(pw)),
		"hook=" + slack,
		"host=db.canaryref.supabase.co",
		"kv host=localhost password='my secret pass' dbname=app",
		"token=sk_live_1234567890abcdef",
	}

	canaries := []string{
		pw,
		url.QueryEscape(pw),
		base64.StdEncoding.EncodeToString([]byte(pw)),
		"XcanaryTOKEN123",
		"db.canaryref.supabase.co",
		"my secret pass",
		"sk_live_1234567890abcdef",
	}

	var buf bytes.Buffer
	w := NewWriter(&buf, reg)
	for _, s := range samples {
		if _, err := w.Write([]byte(s + "\n")); err != nil {
			t.Fatalf("write failed: %v", err)
		}
	}
	out := buf.String()
	for _, c := range canaries {
		if strings.Contains(out, c) {
			t.Fatalf("secret canary %q leaked in output:\n%s", c, out)
		}
	}
}

func TestSanitizeURLError(t *testing.T) {
	t.Parallel()
	reg := NewRegistry()
	pw := "SuperSecret99!"
	reg.Register(pw)

	_, parseErr := url.Parse("postgres://u:" + pw + "@host:badport/db")
	if parseErr == nil {
		t.Fatal("expected url.Parse error")
	}
	cleaned := reg.SanitizeError(parseErr)
	if strings.Contains(cleaned, pw) {
		t.Fatalf("password leaked via url.Error: %s", cleaned)
	}

	httpErr := &url.Error{
		Op:  "Post",
		URL: "https://hooks.slack.com/services/T01/B02/MySecretToken999",
		Err: errors.New("dial tcp: connection refused"),
	}
	cleanedHTTP := reg.SanitizeError(httpErr)
	if strings.Contains(cleanedHTTP, "MySecretToken999") {
		t.Fatalf("webhook token leaked via url.Error: %s", cleanedHTTP)
	}
}

func TestScrubSQLLiterals(t *testing.T) {
	t.Parallel()
	in := `(email = 'bob@example.com' AND note = 'it''s secret')`
	out := ScrubSQLLiterals(in)
	if strings.Contains(out, "bob@example.com") || strings.Contains(out, "secret") {
		t.Fatalf("literal survived scrubbing: %s", out)
	}
	if !strings.Contains(out, "<redacted:") {
		t.Fatalf("expected redacted tag, got: %s", out)
	}
}

func TestInjectionEscapers(t *testing.T) {
	t.Parallel()
	if got := EscapeGHCommand("tbl\n::error::pwn%100"); strings.Contains(got, "\n") {
		t.Fatalf("newline not escaped: %q", got)
	}
	md := EscapeMarkdownCell("a|b`<img onerror=1>@org/team")
	if strings.Contains(md, "<img") || strings.Contains(md, "`") || strings.Contains(md, "@org") {
		t.Fatalf("markdown cell unsafe: %q", md)
	}
	if got := StripANSI("\x1b[31mred\x1b[0m"); got != "red" {
		t.Fatalf("ANSI not stripped: %q", got)
	}
}

func FuzzRedact(f *testing.F) {
	f.Add("S3cr3t!P@ss", "postgres://user:S3cr3t!P@ss@host:5432/db")
	f.Add("token12345", "Post https://hooks.slack.com/services/T1/B2/token12345 failed")
	f.Fuzz(func(t *testing.T, secret, text string) {
		reg := NewRegistry()
		reg.Register(secret)
		out := reg.String(text)
		s := strings.TrimSpace(secret)
		if len(s) >= 4 && !strings.Contains(Placeholder, s) && strings.Contains(out, s) {
			t.Fatalf("secret %q survived redaction in %q", s, out)
		}
	})
}
