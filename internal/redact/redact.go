package redact

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"io"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"sync"
)

const Placeholder = "[REDACTED]"

var (
	reDSN         = regexp.MustCompile(`(?i)postgres(?:ql)?://[^\s'"<>@]+@[^\s'"<>]+`)
	reKVPassword  = regexp.MustCompile(`(?i)\bpassword\s*=\s*(?:'(?:\\'|[^'])*'|[^\s]+)`)
	reSlackHook   = regexp.MustCompile(`https?://hooks\.slack\.com/services/[A-Za-z0-9]+/[A-Za-z0-9]+/[A-Za-z0-9_-]+`)
	reDiscordHook = regexp.MustCompile(`https?://(?:ptb\.|canary\.)?discord(?:app)?\.com/api/webhooks/[0-9]+/[A-Za-z0-9_-]+`)
	reANSI        = regexp.MustCompile(`\x1b\[[0-9;]*[a-zA-Z]`)
	reSecretToken = regexp.MustCompile(`\b(?:sk_live_[A-Za-z0-9]{12,}|AKIA[0-9A-Z]{16}|ghp_[A-Za-z0-9]{20,}|eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,})\b`)
)

// Registry holds exact secrets (raw, URL-escaped, base64) to scrub from all outputs.
type Registry struct {
	mu      sync.RWMutex
	secrets map[string]struct{}
	sorted  []string
}

func NewRegistry() *Registry {
	return &Registry{secrets: make(map[string]struct{})}
}

// Register stores a secret and its common URL-encoded and base64 forms.
func (r *Registry) Register(secret string) {
	if r == nil {
		return
	}
	s := strings.TrimSpace(secret)
	if len(s) < 4 {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()

	candidates := []string{
		s,
		url.QueryEscape(s),
		url.PathEscape(s),
		base64.StdEncoding.EncodeToString([]byte(s)),
		base64.RawStdEncoding.EncodeToString([]byte(s)),
	}
	for _, c := range candidates {
		if len(c) >= 4 {
			r.secrets[c] = struct{}{}
		}
	}
	r.rebuildLocked()
}

// RegisterDSN extracts and registers full DSN, raw password, and host from URL or keyword/value DSN.
func (r *Registry) RegisterDSN(dsn string) {
	if r == nil || strings.TrimSpace(dsn) == "" {
		return
	}
	r.Register(dsn)
	if u, err := url.Parse(dsn); err == nil && u.Scheme != "" {
		if u.User != nil {
			if pw, ok := u.User.Password(); ok && pw != "" {
				r.Register(pw)
			}
		}
		if host := u.Hostname(); host != "" {
			r.Register(host)
		}
	}
	// Keyword/value DSN password=... extraction
	for _, m := range reKVPassword.FindAllString(dsn, -1) {
		if idx := strings.IndexByte(m, '='); idx >= 0 {
			val := strings.Trim(strings.TrimSpace(m[idx+1:]), "'\"")
			if val != "" {
				r.Register(val)
			}
		}
	}
}

func (r *Registry) rebuildLocked() {
	out := make([]string, 0, len(r.secrets))
	for k := range r.secrets {
		out = append(out, k)
	}
	// Longest first so composite secrets (full DSN) are masked before substrings.
	sort.Slice(out, func(i, j int) bool {
		if len(out[i]) != len(out[j]) {
			return len(out[i]) > len(out[j])
		}
		return out[i] < out[j]
	})
	r.sorted = out
}

// String scrubs all registered secrets and regex backstops from s.
func (r *Registry) String(s string) string {
	if s == "" {
		return ""
	}
	out := s
	if r != nil {
		r.mu.RLock()
		list := r.sorted
		r.mu.RUnlock()
		for _, sec := range list {
			if strings.Contains(out, sec) {
				out = strings.ReplaceAll(out, sec, Placeholder)
			}
		}
	}
	out = reDSN.ReplaceAllString(out, "postgres://"+Placeholder)
	out = reKVPassword.ReplaceAllString(out, "password="+Placeholder)
	out = reSlackHook.ReplaceAllString(out, "https://hooks.slack.com/services/"+Placeholder)
	out = reDiscordHook.ReplaceAllString(out, "https://discord.com/api/webhooks/"+Placeholder)
	out = reSecretToken.ReplaceAllString(out, Placeholder)
	return out
}

// SanitizeError unwraps *url.Error so raw URLs/credentials never leak in error strings.
func (r *Registry) SanitizeError(err error) string {
	if err == nil {
		return ""
	}
	var ue *url.Error
	if errors.As(err, &ue) {
		inner := ""
		if ue.Err != nil {
			inner = ue.Err.Error()
		}
		return r.String(ue.Op + " " + Placeholder + ": " + inner)
	}
	return r.String(err.Error())
}

// Writer wraps an io.Writer and redacts every write.
type Writer struct {
	dst io.Writer
	reg *Registry
}

func NewWriter(dst io.Writer, reg *Registry) *Writer {
	return &Writer{dst: dst, reg: reg}
}

func (w *Writer) Write(p []byte) (int, error) {
	cleaned := w.reg.String(string(p))
	_, err := w.dst.Write([]byte(cleaned))
	if err != nil {
		return 0, err
	}
	return len(p), nil
}

// ScrubSQLLiterals replaces single-quoted SQL string literals with '<redacted:sha8>'
// so policy expressions or defaults containing emails/tokens never leak in hosted uploads.
func ScrubSQLLiterals(expr string) string {
	if !strings.ContainsRune(expr, '\'') {
		return expr
	}
	var b strings.Builder
	b.Grow(len(expr))
	i := 0
	for i < len(expr) {
		if expr[i] != '\'' {
			b.WriteByte(expr[i])
			i++
			continue
		}
		// Consume single-quoted literal with SQL '' escape handling.
		j := i + 1
		var lit bytes.Buffer
		for j < len(expr) {
			if expr[j] == '\'' {
				if j+1 < len(expr) && expr[j+1] == '\'' {
					lit.WriteByte('\'')
					j += 2
					continue
				}
				j++
				break
			}
			lit.WriteByte(expr[j])
			j++
		}
		sum := sha256.Sum256(lit.Bytes())
		b.WriteString("'<redacted:")
		b.WriteString(hex.EncodeToString(sum[:4]))
		b.WriteString(">'")
		i = j
	}
	return b.String()
}

// StripANSI removes terminal escape sequences.
func StripANSI(s string) string {
	return reANSI.ReplaceAllString(s, "")
}

// EscapeGHCommand prevents GitHub Actions workflow-command injection.
func EscapeGHCommand(s string) string {
	r := strings.NewReplacer("%", "%25", "\r", "%0D", "\n", "%0A")
	return r.Replace(s)
}

// EscapeMarkdownCell escapes hostile identifiers for GitHub Flavored Markdown tables.
func EscapeMarkdownCell(s string) string {
	s = strings.ReplaceAll(s, "\r", " ")
	s = strings.ReplaceAll(s, "\n", " ")
	s = strings.ReplaceAll(s, "|", `\|`)
	s = strings.ReplaceAll(s, "`", "'")
	s = strings.ReplaceAll(s, "<", "&lt;")
	s = strings.ReplaceAll(s, ">", "&gt;")
	// Neutralize @org/team pings inside PR comments.
	s = strings.ReplaceAll(s, "@", "@\u200b")
	return s
}

// EscapeSlackMrkdwn escapes Slack mrkdwn special characters.
func EscapeSlackMrkdwn(s string) string {
	r := strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;")
	return r.Replace(s)
}
