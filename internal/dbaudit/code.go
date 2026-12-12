package dbaudit

import "strings"

// A statement's code is its text without the inside of its quoted strings.
// What a visitor typed reaches an audit line inside a string the application
// quoted; text outside the strings is what the application, or an injection
// that got out of a string, wrote. The trust table (SPEC.md section 5) lets
// a statement that matches only inside a string open an alert, never stop a
// unit.
//
// Each engine is read with its own quoting. Where a setting of the engine
// changes the reading (MySQL's NO_BACKSLASH_ESCAPES and ANSI_QUOTES), every
// reading is tried, and the phrase counts as code only when it is code under
// all of them, so a string the engine read one way cannot be made to look
// like code by assuming the other. A string with no end hides the rest of
// the line.

// reading is one way of reading quotes.
type reading struct {
	// backslash: a backslash escapes the next byte inside '...' (and "..."
	// where that is a string).
	backslash bool
	// dquote: "..." is a string, not a quoted name.
	dquote bool
	// eprefix: E'...' takes backslash escapes (PostgreSQL).
	eprefix bool
	// dollar: $tag$...$tag$ is a string (PostgreSQL).
	dollar bool
	// qquote: q'X...X' is a string with its own delimiter (Oracle).
	qquote bool
	// hash: # starts a comment to the end of the line (MySQL, MariaDB).
	hash bool
	// mysqlDash: -- starts a comment only before a space or a control byte.
	mysqlDash bool
	// bang: /*! ... */ is code, read like the rest (MySQL, MariaDB).
	bang bool
}

func readings(e Engine) []reading {
	switch e {
	case PostgreSQL:
		return []reading{{eprefix: true, dollar: true}}
	case MySQL, MariaDB:
		base := reading{dquote: true, hash: true, mysqlDash: true, bang: true}
		escaped := base
		escaped.backslash = true
		return []reading{escaped, base}
	case SQLServer:
		return []reading{{dquote: true}}
	case Oracle:
		return []reading{{qquote: true, dquote: true}}
	case SQLite:
		return []reading{{dquote: true}}
	}
	// An engine with no reader of its own: every quote is a string.
	return []reading{{dquote: true}}
}

// codeText returns s with the inside of every quoted string, and its quotes,
// replaced by one space. Comments stay: they are code the engine skips or,
// for /*! ... */, runs.
func (r reading) codeText(s string) string {
	var b strings.Builder
	n := len(s)
	for i := 0; i < n; {
		c := s[i]
		switch {
		case c == '-' && i+1 < n && s[i+1] == '-' && (!r.mysqlDash || i+2 >= n || s[i+2] <= ' '):
			end := strings.IndexByte(s[i:], '\n')
			if end < 0 {
				end = n - i
			}
			b.WriteString(s[i : i+end])
			i += end
		case c == '#' && r.hash:
			end := strings.IndexByte(s[i:], '\n')
			if end < 0 {
				end = n - i
			}
			b.WriteString(s[i : i+end])
			i += end
		case c == '/' && i+1 < n && s[i+1] == '*' && !(r.bang && i+2 < n && s[i+2] == '!'):
			end := strings.Index(s[i+2:], "*/")
			if end < 0 {
				b.WriteString(s[i:])
				return b.String()
			}
			b.WriteString(s[i : i+2+end+2])
			i += 2 + end + 2
		case c == '$' && r.dollar && (i == 0 || !wordByte(s[i-1])):
			tag, ok := dollarTag(s[i:])
			if !ok {
				b.WriteByte(c)
				i++
				continue
			}
			end := strings.Index(s[i+len(tag):], tag)
			b.WriteByte(' ')
			if end < 0 {
				return b.String()
			}
			i += len(tag) + end + len(tag)
		case (c == 'q' || c == 'Q') && r.qquote && i+2 < n && s[i+1] == '\'' && (i == 0 || !wordByte(s[i-1])):
			closer := qCloser(s[i+2])
			end := strings.Index(s[i+3:], string(closer)+"'")
			b.WriteByte(' ')
			if end < 0 {
				return b.String()
			}
			i += 3 + end + 2
		case c == '\'' || c == '"' && r.dquote:
			escapes := r.backslash
			if c == '\'' && r.eprefix && i > 0 && (s[i-1] == 'e' || s[i-1] == 'E') && (i == 1 || !wordByte(s[i-2])) {
				escapes = true
			}
			end, ok := stringEnd(s, i, c, escapes)
			b.WriteByte(' ')
			if !ok {
				return b.String()
			}
			i = end
		default:
			b.WriteByte(c)
			i++
		}
	}
	return b.String()
}

// stringEnd returns the index just past the string that opens at s[i] with
// quote q. A doubled quote is a quote inside the string.
func stringEnd(s string, i int, q byte, backslash bool) (int, bool) {
	for j := i + 1; j < len(s); j++ {
		switch {
		case backslash && s[j] == '\\':
			j++
		case s[j] == q:
			if j+1 < len(s) && s[j+1] == q {
				j++
				continue
			}
			return j + 1, true
		}
	}
	return len(s), false
}

// dollarTag returns the opening $tag$ at the start of s.
func dollarTag(s string) (string, bool) {
	for j := 1; j < len(s) && j <= 64; j++ {
		c := s[j]
		if c == '$' {
			return s[:j+1], true
		}
		if !(c == '_' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || j > 1 && c >= '0' && c <= '9') {
			return "", false
		}
	}
	return "", false
}

func qCloser(open byte) byte {
	switch open {
	case '[':
		return ']'
	case '{':
		return '}'
	case '(':
		return ')'
	case '<':
		return '>'
	}
	return open
}

func wordByte(c byte) bool {
	return c == '_' || c == '$' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9'
}

// codeWords returns the words of the statement's code under each reading of
// its engine.
func codeWords(e Engine, statement string) [][]string {
	var out [][]string
	for _, r := range readings(e) {
		out = append(out, Words(r.codeText(statement)))
	}
	return out
}

// inCode reports whether the phrase is in the statement's code under every
// reading.
func inCode(views [][]string, phrase []string) bool {
	for _, words := range views {
		if !hasPhrase(words, phrase) {
			return false
		}
	}
	return len(views) > 0
}
