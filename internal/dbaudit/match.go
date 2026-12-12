package dbaudit

import (
	"fmt"
	"strings"
	"unicode"
)

// Forbid is one statement the database role must not run, from the site part
// of the pack.
type Forbid struct {
	// Name labels the rule in the case. Lower-case letters, digits and "_".
	Name string
	// Role limits the rule to one database role. Empty means every role. A
	// line that names no role, as SQLite's never does, is matched by every
	// rule.
	Role string
	// Phrase is the run of words that marks the statement, such as
	// "drop table" or one function name. Words are compared whole and without
	// case; what separates them in the statement does not matter.
	Phrase string
}

const (
	maxForbid      = 256
	maxPhraseWords = 8
)

type compiled struct {
	name  string
	role  string
	words []string
}

func validName(s string) bool {
	if s == "" || len(s) > 48 {
		return false
	}
	for _, c := range []byte(s) {
		if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '_') {
			return false
		}
	}
	return true
}

func compile(rules []Forbid) ([]compiled, error) {
	if len(rules) > maxForbid {
		return nil, fmt.Errorf("%w: more than %d statement rules", ErrBadSource, maxForbid)
	}
	out := make([]compiled, 0, len(rules))
	for _, r := range rules {
		if !validName(r.Name) {
			return nil, fmt.Errorf("%w: statement rule name %q", ErrBadSource, r.Name)
		}
		words := Words(r.Phrase)
		if len(words) == 0 || len(words) > maxPhraseWords {
			return nil, fmt.Errorf("%w: statement rule %s needs a phrase of 1 to %d words", ErrBadSource, r.Name, maxPhraseWords)
		}
		out = append(out, compiled{name: r.Name, role: strings.ToLower(r.Role), words: words})
	}
	return out, nil
}

func wordChar(r rune) bool {
	return r == '_' || r == '$' || r == '@' || r == '#' || unicode.IsLetter(r) || unicode.IsDigit(r)
}

// Words splits statement text into lower-case words. Everything that is not
// a letter, a digit, or one of _ $ @ # separates words.
//
// Comments and quoted text are split like the rest, not skipped. Engines
// disagree on where a comment or a string ends, and one of them runs the
// inside of a comment, so skipping either would give a statement a place to
// hide. The cost is that a forbidden phrase inside a stored string also
// matches; the case is alert_only, and match reports that the phrase is not
// in the statement's code, so it never triggers an armed action (code.go).
func Words(s string) []string {
	var out []string
	start := -1
	for i, r := range s {
		if wordChar(r) {
			if start < 0 {
				start = i
			}
			continue
		}
		if start >= 0 {
			out = append(out, strings.ToLower(s[start:i]))
			start = -1
		}
	}
	if start >= 0 {
		out = append(out, strings.ToLower(s[start:]))
	}
	return out
}

func hasPhrase(words, phrase []string) bool {
	for i := 0; i+len(phrase) <= len(words); i++ {
		j := 0
		for j < len(phrase) && words[i+j] == phrase[j] {
			j++
		}
		if j == len(phrase) {
			return true
		}
	}
	return false
}

// match returns the name of a rule the record breaks. inCode is true when
// its phrase is in the statement's code, outside every quoted string (see
// code.go); a rule that matches in the code is preferred to one that
// matches only inside a string.
func match(rules []compiled, rec Record) (name string, inCodeToo bool, ok bool) {
	if len(rules) == 0 {
		return "", false, false
	}
	words := Words(rec.Statement)
	user := strings.ToLower(rec.User)
	var views [][]string
	for _, r := range rules {
		if r.role != "" && user != "" && r.role != user {
			continue
		}
		if !hasPhrase(words, r.words) {
			continue
		}
		if views == nil {
			views = codeWords(rec.Engine, rec.Statement)
		}
		if inCode(views, r.words) {
			return r.name, true, true
		}
		if !ok {
			name, ok = r.name, true
		}
	}
	return name, false, ok
}
