package rls

import "strings"

// NormalizeExpr canonicalizes a Postgres policy expression for comparison.
// It is idempotent: it collapses whitespace runs outside quotes to a single
// space, removes padding just inside parentheses, strips redundant outer
// parentheses, and preserves '...' string literals and "..." identifiers
// byte-for-byte.
func NormalizeExpr(expr string) string {
	var out strings.Builder
	out.Grow(len(expr))
	var quote byte // 0, '\'' or '"'
	pendingSpace := false
	var last byte
	for i := 0; i < len(expr); i++ {
		c := expr[i]
		if quote != 0 {
			out.WriteByte(c)
			last = c
			if c == quote {
				quote = 0
			}
			continue
		}
		if c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == '\f' || c == '\v' {
			pendingSpace = true
			continue
		}
		if pendingSpace && out.Len() > 0 && last != '(' && c != ')' {
			out.WriteByte(' ')
		}
		pendingSpace = false
		out.WriteByte(c)
		last = c
		if c == '\'' || c == '"' {
			quote = c
		}
	}
	s := out.String()
	for len(s) >= 2 && s[0] == '(' && wrapsWhole(s) {
		s = s[1 : len(s)-1]
		s = strings.Trim(s, " ")
	}
	return s
}

// wrapsWhole reports whether the '(' at s[0] is closed by the final byte of s.
func wrapsWhole(s string) bool {
	var quote byte
	depth := 0
	for i := 0; i < len(s); i++ {
		c := s[i]
		if quote != 0 {
			if c == quote {
				quote = 0
			}
			continue
		}
		switch c {
		case '\'', '"':
			quote = c
		case '(':
			depth++
		case ')':
			depth--
			if depth == 0 {
				return i == len(s)-1
			}
		}
	}
	return false
}

// compact lowercases and removes all whitespace outside quotes; used for
// semantic checks (tautology detection), never for display.
func compact(expr string) string {
	n := NormalizeExpr(expr)
	var b strings.Builder
	var quote byte
	for i := 0; i < len(n); i++ {
		c := n[i]
		if quote != 0 {
			b.WriteByte(c)
			if c == quote {
				quote = 0
			}
			continue
		}
		if c == ' ' {
			continue
		}
		if c == '\'' || c == '"' {
			quote = c
			b.WriteByte(c)
			continue
		}
		if c >= 'A' && c <= 'Z' {
			c += 'a' - 'A'
		}
		b.WriteByte(c)
	}
	return b.String()
}

// IsTautology reports whether expr is a trivially-true boolean constant.
func IsTautology(expr string) bool {
	c := compact(expr)
	for len(c) >= 2 && c[0] == '(' && wrapsWhole(c) {
		c = c[1 : len(c)-1]
	}
	switch c {
	case "true", "1=1", "'t'::boolean", "true::boolean", "'true'::boolean", "'1'::boolean", "not(false)", "notfalse", "2>1", "0=0":
		return true
	}
	return false
}
