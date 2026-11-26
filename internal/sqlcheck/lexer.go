package sqlcheck

import "strings"

type tokKind uint8

const (
	tWord   tokKind = iota // unquoted identifier or keyword (Up holds the upper-cased form)
	tIdent                 // "quoted identifier" (Text is unquoted)
	tString                // '...' / E'...' / $tag$...$tag$ (Text is the full raw literal)
	tNumber                // numeric literal or $1 parameter
	tPunct                 // single punctuation/operator byte
)

type token struct {
	kind tokKind
	text string
	up   string
	line int
}

type comment struct {
	line       int
	text       string
	standalone bool // no token precedes it on its line
	after      int  // number of tokens emitted before the comment
	block      bool
	endLine    int
	leading    bool // block comment followed by a token on its last line
}

type statement struct {
	first    int // index of the first token in the file's token stream
	toks     []token
	line     int // 1-based line of the first token
	endLine  int
	comments []comment
}

func (s *statement) up(i int) string {
	if i < 0 || i >= len(s.toks) {
		return ""
	}
	t := s.toks[i]
	if t.kind != tWord {
		return ""
	}
	return t.up
}

func isIdentStart(c byte) bool {
	return c == '_' || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c >= 0x80
}

func isIdentPart(c byte) bool {
	return isIdentStart(c) || (c >= '0' && c <= '9') || c == '$'
}

// lex tokenizes SQL into tokens and comments with 1-based line numbers.
func lex(src string) ([]token, []comment) {
	var toks []token
	var cmts []comment
	line := 1
	lastTokLine := 0
	n := len(src)
	i := 0
	emit := func(k tokKind, text, up string, ln int) {
		for ci := len(cmts) - 1; ci >= 0 && cmts[ci].after == len(toks); ci-- {
			if cmts[ci].block && cmts[ci].endLine == ln {
				cmts[ci].leading = true
			}
		}
		toks = append(toks, token{kind: k, text: text, up: up, line: ln})
		lastTokLine = ln
	}
	for i < n {
		c := src[i]
		switch {
		case c == '\n':
			line++
			i++
		case c == ' ' || c == '\t' || c == '\r' || c == '\f' || c == '\v':
			i++
		case c == '-' && i+1 < n && src[i+1] == '-':
			j := i + 2
			for j < n && src[j] != '\n' {
				j++
			}
			cmts = append(cmts, comment{line: line, endLine: line, text: src[i+2 : j], standalone: lastTokLine != line, after: len(toks)})
			i = j
		case c == '/' && i+1 < n && src[i+1] == '*':
			startLine := line
			standalone := lastTokLine != line
			depth := 1
			j := i + 2
			for j < n && depth > 0 {
				switch {
				case src[j] == '/' && j+1 < n && src[j+1] == '*':
					depth++
					j += 2
				case src[j] == '*' && j+1 < n && src[j+1] == '/':
					depth--
					j += 2
				default:
					if src[j] == '\n' {
						line++
					}
					j++
				}
			}
			end := j
			if depth == 0 {
				end = j - 2
			}
			if end < i+2 {
				end = i + 2
			}
			if end > n {
				end = n
			}
			cmts = append(cmts, comment{line: startLine, endLine: line, text: src[i+2 : end], standalone: standalone, after: len(toks), block: true})
			i = j
		case c == '\'':
			j, nl := scanQuoted(src, i, '\'', false)
			emit(tString, src[i:j], "", line)
			line += nl
			i = j
		case c == '"':
			j, nl := scanQuoted(src, i, '"', false)
			inner := src[i+1 : j]
			if len(inner) > 0 && j-i >= 2 && src[j-1] == '"' {
				inner = src[i+1 : j-1]
			}
			emit(tIdent, strings.ReplaceAll(inner, `""`, `"`), "", line)
			line += nl
			i = j
		case c == '$':
			if tag, ok := dollarTag(src, i); ok {
				bodyStart := i + len(tag)
				end := strings.Index(src[bodyStart:], tag)
				j := n
				if end >= 0 {
					j = bodyStart + end + len(tag)
				}
				emit(tString, src[i:j], "", line)
				line += strings.Count(src[i:j], "\n")
				i = j
				continue
			}
			j := i + 1
			for j < n && src[j] >= '0' && src[j] <= '9' {
				j++
			}
			if j == i+1 {
				emit(tPunct, "$", "", line)
			} else {
				emit(tNumber, src[i:j], "", line)
			}
			i = j
		case c >= '0' && c <= '9' || (c == '.' && i+1 < n && src[i+1] >= '0' && src[i+1] <= '9'):
			j := i + 1
			for j < n && (src[j] >= '0' && src[j] <= '9' || src[j] == '.' || src[j] == '_' ||
				((src[j] == 'e' || src[j] == 'E') && j+1 < n && (src[j+1] == '+' || src[j+1] == '-' || src[j+1] >= '0' && src[j+1] <= '9'))) {
				if (src[j] == 'e' || src[j] == 'E') && j+1 < n && (src[j+1] == '+' || src[j+1] == '-') {
					j++
				}
				j++
			}
			emit(tNumber, src[i:j], "", line)
			i = j
		case isIdentStart(c):
			j := i + 1
			for j < n && isIdentPart(src[j]) {
				j++
			}
			word := src[i:j]
			if j < n && src[j] == '\'' && (word == "E" || word == "e") {
				k, nl := scanQuoted(src, j, '\'', true)
				emit(tString, src[i:k], "", line)
				line += nl
				i = k
				continue
			}
			if j < n && src[j] == '\'' && len(word) == 1 && strings.ContainsAny(word, "BbXxNn") {
				k, nl := scanQuoted(src, j, '\'', false)
				emit(tString, src[i:k], "", line)
				line += nl
				i = k
				continue
			}
			emit(tWord, word, strings.ToUpper(word), line)
			i = j
		default:
			emit(tPunct, string(c), "", line)
			i++
		}
	}
	return toks, cmts
}

// scanQuoted scans a quoted run starting at src[i] == q; doubled quotes escape,
// and with backslash=true, backslash escapes the next byte. It returns the index
// after the closing quote (or len(src)) and the number of newlines consumed.
func scanQuoted(src string, i int, q byte, backslash bool) (int, int) {
	n := len(src)
	j := i + 1
	nl := 0
	for j < n {
		c := src[j]
		if c == '\n' {
			nl++
		}
		if backslash && c == '\\' && j+1 < n {
			if src[j+1] == '\n' {
				nl++
			}
			j += 2
			continue
		}
		if c == q {
			if j+1 < n && src[j+1] == q {
				j += 2
				continue
			}
			return j + 1, nl
		}
		j++
	}
	return n, nl
}

// dollarTag returns the opening dollar-quote tag ("$$" or "$name$") at src[i].
func dollarTag(src string, i int) (string, bool) {
	j := i + 1
	if j < len(src) && src[j] == '$' {
		return "$$", true
	}
	if j >= len(src) || !isIdentStart(src[j]) || src[j] == '$' {
		return "", false
	}
	for j < len(src) && (isIdentPart(src[j]) && src[j] != '$') {
		j++
	}
	if j < len(src) && src[j] == '$' {
		return src[i : j+1], true
	}
	return "", false
}

// split groups tokens into statements at top-level semicolons. SQL-standard
// function bodies (BEGIN ATOMIC ... END) are kept whole.
func split(toks []token, cmts []comment) []statement {
	var out []statement
	var cur []token
	depth := 0
	atomic := false
	caseDepth := 0
	start := 0
	flush := func() {
		if len(cur) == 0 {
			return
		}
		out = append(out, statement{first: start, toks: cur, line: cur[0].line, endLine: cur[len(cur)-1].line})
		start += len(cur)
		cur = nil
		depth, atomic, caseDepth = 0, false, 0
	}
	for idx, t := range toks {
		cur = append(cur, t)
		if t.kind == tPunct {
			switch t.text {
			case "(":
				depth++
			case ")":
				if depth > 0 {
					depth--
				}
			case ";":
				if depth == 0 && !atomic {
					flush()
				}
			}
			continue
		}
		if t.kind != tWord {
			continue
		}
		switch t.up {
		case "ATOMIC":
			if idx > 0 && toks[idx-1].kind == tWord && toks[idx-1].up == "BEGIN" && len(cur) > 2 &&
				cur[0].up == "CREATE" {
				atomic = true
			}
		case "CASE":
			if atomic {
				caseDepth++
			}
		case "END":
			if atomic {
				if caseDepth > 0 {
					caseDepth--
				} else {
					atomic = false
				}
			}
		}
	}
	flush()
	// Attach each comment to a statement: leading/standalone comments to the
	// statement containing the next token; trailing comments to the statement
	// containing the previous token.
	owner := func(tokIdx int) int {
		for si := range out {
			if tokIdx >= out[si].first && tokIdx < out[si].first+len(out[si].toks) {
				return si
			}
		}
		return -1
	}
	for _, c := range cmts {
		var si int
		if c.standalone || c.leading {
			si = owner(c.after)
		} else {
			si = owner(c.after - 1)
		}
		if si >= 0 {
			out[si].comments = append(out[si].comments, c)
		}
	}
	return out
}
