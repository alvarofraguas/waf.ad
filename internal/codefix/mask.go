package codefix

import (
	"bytes"
	"fmt"
	"regexp"
	"sort"
	"strings"
)

// Mask remembers which placeholder stands for which secret value of one
// file. It stays on the host. The values never leave it.
type Mask struct {
	prefix string
	values []string
}

// Placeholders are prefix, a number, and "__". The prefix has no digit, and
// MaskSecrets picks one the file does not contain, so a placeholder cannot be
// confused with file text.
const placeholderStem = "__WEA_MASKED"

// PlaceholderStem is the text every placeholder starts with.
const PlaceholderStem = placeholderStem

func (m *Mask) placeholder(i int) string { return fmt.Sprintf("%s%d__", m.prefix, i+1) }

// Count is the number of distinct values masked.
func (m *Mask) Count() int { return len(m.values) }

// minGlobal is the shortest value that is also masked where it appears
// outside the place it was found. Shorter values are masked in place only:
// replacing a short word everywhere would garble the file.
const minGlobal = 8

// Secret values are found three ways.

// assigned finds a quoted literal given to a name that says it is a secret:
// a variable, an array or map member, a constant definition, an attribute.
// The literal starts at the last group.
var assigned = regexp.MustCompile(`(?i)[A-Za-z0-9_$.\-]*(?:passw(?:or)?d|passphrase|pwd|secret|token|api_?key|access_?key|private_?key|secret_?key|signing_?key|encryption_?key|auth_?key|_key|credential|conn(?:ection)?_?str(?:ing)?|dsn)[A-Za-z0-9_\-]*["'\x60\]\)]*(?:\s*:\s*[A-Za-z_][\w<>\[\]?]*)?\s*(?:=>|:=|=|:|,)\s*(["'\x60])`)

// inline finds a secret inside a longer string: the password of a URL, and
// the password or key of a key=value connection string.
var inline = []*regexp.Regexp{
	regexp.MustCompile(`[A-Za-z][A-Za-z0-9+.\-]*://[^\s:/@'"\x60]*:([^\s@/'"\x60]+)@`),
	regexp.MustCompile(`(?i)\b(?:password|pwd|accountkey|sharedaccesskey|sharedsecret|client_secret|access_token|api_?key)\s*=\s*([^;"'\x60\s()\[\]{}&]+)[;"'\x60&]`),
}

// shaped finds values that are secrets by their form, whatever they are
// assigned to: a PEM private key block and the common vendor token forms.
var shaped = []*regexp.Regexp{
	regexp.MustCompile(`-{5}BEGIN [A-Z ]*PRIVATE KEY-{5}[\s\S]*?-{5}END [A-Z ]*PRIVATE KEY-{5}`),
	regexp.MustCompile(`\bAKIA[0-9A-Z]{16}\b`),
	regexp.MustCompile(`\bgh[pousr]_[A-Za-z0-9]{36,}\b`),
	regexp.MustCompile(`\bsk-[A-Za-z0-9_\-]{20,}`),
	regexp.MustCompile(`\bxox[abprs]-[A-Za-z0-9\-]{10,}`),
	regexp.MustCompile(`\beyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}`),
	regexp.MustCompile(`\b\d{8,10}:[A-Za-z0-9_\-]{35}\b`),
}

type span struct{ start, end int }

// MaskSecrets replaces secret values in src (keys, passwords, tokens,
// connection strings) with placeholders and returns the masked text and the
// Mask that restores it. It errs toward masking: a literal that only looks
// like a secret is masked too, which costs nothing, because Restore puts
// every value back.
func MaskSecrets(src []byte) ([]byte, *Mask) {
	s := string(src)
	m := &Mask{prefix: placeholderStem + "_"}
	for strings.Contains(s, m.prefix) {
		m.prefix = strings.TrimSuffix(m.prefix, "_") + "X_"
	}

	var spans []span
	for _, loc := range assigned.FindAllStringSubmatchIndex(s, -1) {
		open := loc[2]
		if end := closingQuote(s, open); end > open+1 {
			spans = append(spans, span{open + 1, end})
		}
	}
	for _, re := range inline {
		for _, loc := range re.FindAllStringSubmatchIndex(s, -1) {
			spans = append(spans, span{loc[2], loc[3]})
		}
	}
	for _, re := range shaped {
		for _, loc := range re.FindAllStringIndex(s, -1) {
			spans = append(spans, span{loc[0], loc[1]})
		}
	}
	if len(spans) == 0 {
		return append([]byte(nil), src...), m
	}

	// Overlapping finds become one value.
	sort.Slice(spans, func(i, j int) bool { return spans[i].start < spans[j].start })
	merged := spans[:1]
	for _, sp := range spans[1:] {
		last := &merged[len(merged)-1]
		if sp.start < last.end {
			if sp.end > last.end {
				last.end = sp.end
			}
			continue
		}
		merged = append(merged, sp)
	}

	index := map[string]int{}
	for _, sp := range merged {
		v := s[sp.start:sp.end]
		if _, ok := index[v]; !ok {
			index[v] = len(m.values)
			m.values = append(m.values, v)
		}
	}

	// A long value is masked wherever else it appears, longest first.
	var long []string
	for _, v := range m.values {
		if len(v) >= minGlobal {
			long = append(long, v)
		}
	}
	sort.SliceStable(long, func(i, j int) bool { return len(long[i]) > len(long[j]) })
	var pairs []string
	for _, v := range long {
		pairs = append(pairs, v, m.placeholder(index[v]))
	}
	elsewhere := strings.NewReplacer(pairs...)

	var out strings.Builder
	pos := 0
	for _, sp := range merged {
		out.WriteString(elsewhere.Replace(s[pos:sp.start]))
		out.WriteString(m.placeholder(index[s[sp.start:sp.end]]))
		pos = sp.end
	}
	out.WriteString(elsewhere.Replace(s[pos:]))
	return []byte(out.String()), m
}

// closingQuote returns the index of the quote that closes the literal opened
// at s[open], or -1. A literal ends on its own line unless it is a backtick
// literal.
func closingQuote(s string, open int) int {
	q := s[open]
	for i := open + 1; i < len(s); i++ {
		switch s[i] {
		case '\\':
			i++
		case '\n':
			if q != '`' {
				return -1
			}
		case q:
			return i
		}
	}
	return -1
}

// Restore puts every masked value back. Restore of the masked text is the
// original, byte for byte.
func (m *Mask) Restore(text []byte) []byte {
	if len(m.values) == 0 {
		return append([]byte(nil), text...)
	}
	pairs := make([]string, 0, 2*len(m.values))
	for i, v := range m.values {
		pairs = append(pairs, m.placeholder(i), v)
	}
	return []byte(strings.NewReplacer(pairs...).Replace(string(text)))
}

// RestoreDiff turns a diff of the masked file into a diff of the real file.
// It is refused when it adds or removes a line that carries a masked value,
// or names a placeholder that was never issued: the model may read past a
// secret, it may not move one.
func (m *Mask) RestoreDiff(diff []byte) ([]byte, error) {
	for _, line := range bytes.Split(diff, []byte("\n")) {
		if len(line) > 0 && (line[0] == '+' || line[0] == '-') && bytes.Contains(line, []byte(m.prefix)) {
			return nil, refuse(MaskedLine, "the diff changes a line that carries a masked value")
		}
	}
	out := m.Restore(diff)
	if bytes.Contains(out, []byte(m.prefix)) {
		return nil, refuse(MaskedLine, "the diff names a placeholder that was not issued")
	}
	return out, nil
}
