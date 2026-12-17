// Package shape reduces a request value to its shape: what is left of it
// when everything a visitor could have typed about themselves is taken out
// (SPEC.md section 6.11).
//
// A shape keeps the punctuation of a value, and a keyword of a language the
// rules are about where that language has it. Everything else is a class:
// every word is Word, every number Number, and an escape that stands for a
// letter or a digit is the kind of escape and the class.
//
//	x' OR TRUE OR username='y        W' OR TRUE OR W='W
//	/var/../etc/motd                 /var/../etc/W
//	%61%6c%69%63%65                  %L
//	Please delete my order           (nothing: it is not dense)
//
// A shape says how a value was written and not what it said. It is what a
// record of a request the rules let through holds, in place of the request.
//
// The package imports nothing of this module, so a program outside it can
// reduce a value and check a shape the same way a host does.
package shape

import "strings"

const (
	// Word stands for a word: a run of letters and digits that is not a
	// number and not a keyword in its place.
	Word = 'W'
	// Number stands for a run of digits.
	Number = '9'
	// EscapedWord and EscapedNumber stand, after the first bytes of an
	// escape, for a word or a number that was sent with escapes in it:
	// "%L", "\\xN". They are letters no class and no escape is written
	// with, so nothing else in a shape reads as one.
	EscapedWord   = 'L'
	EscapedNumber = 'N'
	// NotText is what a run of bytes that are not text becomes: the escape
	// of the zero byte, whatever the bytes were.
	NotText = "%00"
	// Max is the longest shape, in bytes.
	Max = 256
	// Spaces is how many white space bytes in a row a shape keeps.
	Spaces = 2
)

// Vocabulary is the set of words a shape can keep: the reviewed keywords
// (Keywords), each in its place, and the words of a set of patterns, which
// are kept only as the name of a function that is called. A word is two or
// more ASCII letters; the set holds it in lower case and a shape keeps it
// in the case it was sent in.
type Vocabulary struct {
	words   map[string]bool
	longest int
}

// NewVocabulary is the keywords and the letter runs, of two letters or
// more, of the patterns given. A word of a pattern is public: the pack that
// holds it is published.
func NewVocabulary(patterns [][]byte) *Vocabulary {
	v := &Vocabulary{words: map[string]bool{}, longest: longestKeyword}
	for _, p := range patterns {
		start := -1
		for i := 0; i <= len(p); i++ {
			if i < len(p) && letter(p[i]) {
				if start < 0 {
					start = i
				}
				continue
			}
			// One letter says nothing and is in every value.
			if start >= 0 && i-start >= 2 {
				v.add(strings.ToLower(string(p[start:i])))
			}
			start = -1
		}
	}
	return v
}

func (v *Vocabulary) add(w string) {
	v.words[w] = true
	v.longest = max(v.longest, len(w))
}

// Has reports whether word, in any case, is in the vocabulary: a keyword or
// a word of the patterns. A nil vocabulary holds no word.
func (v *Vocabulary) Has(word string) bool {
	if v == nil || len(word) < 2 || len(word) > v.longest {
		return false
	}
	w := strings.ToLower(word)
	return classes[w] != 0 || v.words[w]
}

// Len is the number of words in the vocabulary.
func (v *Vocabulary) Len() int {
	if v == nil {
		return 0
	}
	n := len(classes)
	for w := range v.words {
		if classes[w] == 0 {
			n++
		}
	}
	return n
}

func letter(b byte) bool { return b|0x20 >= 'a' && b|0x20 <= 'z' }

func digit(b byte) bool { return b >= '0' && b <= '9' }

func hexDigit(b byte) bool {
	return digit(b) || b|0x20 >= 'a' && b|0x20 <= 'f'
}

func space(b byte) bool { return b == ' ' || b == '\t' || b == '\r' || b == '\n' }

// control reports a byte that is not text: below the space and not white
// space, or the delete byte.
func control(b byte) bool { return b < 0x20 && !space(b) || b == 0x7f }

// wordByte reports a byte of a word: a letter, a digit, or a byte of a
// letter of another alphabet.
func wordByte(b byte) bool { return letter(b) || digit(b) || b >= 0x80 }

// ordinary are the marks a value has in normal use: what separates the
// fields of a form, the parts of a name, an address or a sentence.
func ordinary(b byte) bool {
	switch b {
	case '=', '&', '.', ',', '-', '_', '/', ':', '@', '+', '?', '!':
		return true
	}
	return false
}

// The kinds of escape and character reference a value is read for.
const (
	escNone   = iota
	escPct    // %XX
	escHex    // \xXX
	escUni    // \uXXXX
	escDec    // &#NNN;
	escHexRef // &#xHH;
)

func hexValue(b byte) rune {
	if digit(b) {
		return rune(b - '0')
	}
	return rune(b|0x20-'a') + 10
}

// escapeAt reads an escape or a character reference that starts at
// value[i]: its length, its kind and the character it stands for.
func escapeAt(value []byte, i int) (n int, kind uint8, r rune) {
	rest := value[i:]
	hex := func(from, to int) (r rune, ok bool) {
		if len(rest) < to {
			return 0, false
		}
		for _, b := range rest[from:to] {
			if !hexDigit(b) {
				return 0, false
			}
			r = r<<4 | hexValue(b)
		}
		return r, true
	}
	switch {
	case len(rest) < 3:
	case rest[0] == '%':
		if r, ok := hex(1, 3); ok {
			return 3, escPct, r
		}
	case rest[0] == '\\' && rest[1] == 'x':
		if r, ok := hex(2, 4); ok {
			return 4, escHex, r
		}
	case rest[0] == '\\' && rest[1] == 'u':
		if r, ok := hex(2, 6); ok {
			return 6, escUni, r
		}
	case rest[0] == '&' && rest[1] == '#':
		j, base, kind := 2, rune(10), uint8(escDec)
		if rest[j]|0x20 == 'x' {
			j, base, kind = 3, 16, escHexRef
		}
		from := j
		for j < len(rest) && j-from < 7 && (digit(rest[j]) || base == 16 && hexDigit(rest[j])) {
			r = r*base + hexValue(rest[j])
			j++
		}
		if j > from && j < len(rest) && rest[j] == ';' {
			return j + 1, kind, r
		}
	}
	return 0, escNone, 0
}

// placeholderAt reads, at value[i], what a shape writes for an escaped word
// or number: the first bytes of the kind of escape and the class, with no
// letter or digit after it. A shape is read back as it was written, so the
// shape of a shape is that shape.
func placeholderAt(value []byte, i int) (n int, kind uint8, number bool) {
	rest := value[i:]
	class := func(at int) bool {
		return len(rest) > at && (rest[at] == EscapedWord || rest[at] == EscapedNumber) &&
			(len(rest) == at+1 || !wordByte(rest[at+1]))
	}
	switch {
	case len(rest) < 2:
	case rest[0] == '%' && class(1):
		return 2, escPct, rest[1] == EscapedNumber
	case rest[0] == '\\' && rest[1] == 'x' && class(2):
		return 3, escHex, rest[2] == EscapedNumber
	case rest[0] == '\\' && rest[1] == 'u' && class(2):
		return 3, escUni, rest[2] == EscapedNumber
	case len(rest) >= 4 && rest[0] == '&' && rest[1] == '#' && rest[2] == EscapedWord && rest[3] == ';':
		return 4, escDec, false
	case len(rest) >= 5 && rest[0] == '&' && rest[1] == '#' && rest[2] == 'x' && rest[3] == EscapedWord && rest[4] == ';':
		return 5, escHexRef, false
	}
	return 0, escNone, false
}

// The kinds of token a value is made of.
const (
	kSpace   = iota // a run of white space
	kMark           // one byte of printable ASCII punctuation
	kEscape         // an escape of punctuation, of white space or of a control byte: kept as sent
	kWord           // a run of ASCII letters: a keyword where it is in its place, Word otherwise
	kMixed          // a run of letters, digits and bytes of other alphabets: Word
	kNumber         // a run of digits
	kEscaped        // a word or a number with an escape of a letter or a digit in it
)

type token struct {
	a, b  int32  // value[a:b]
	class uint32 // of a kWord: the places it is a keyword in
	why   uint32 // of a kept kWord: the place it was kept for
	kind  uint8
	eff   byte  // of a kMark the byte, of a kEscape the byte it stands for
	raw   bool  // of a kEscape: it is a run of control bytes, written NotText
	esc   uint8 // of a kEscaped: the kind of its first escape
	num   bool  // of a kEscaped: it stands for digits only
	other bool  // of a kWord: it is a word of the patterns
	keep  bool
}

// maxTokens is the most tokens a shape is made of: a token is at least one
// byte of the shape.
const maxTokens = Max + 1

// lex splits value into tokens, at most len(toks). whole is false when the
// value had more.
func lex(value []byte, toks []token, vocab *Vocabulary) (n int, whole bool) {
	var low [32]byte
	for i := 0; i < len(value); {
		if n == len(toks) {
			return n, false
		}
		b := value[i]
		t := token{a: int32(i)}
		switch {
		case space(b):
			for i < len(value) && space(value[i]) {
				i++
			}
			t.kind = kSpace
		case control(b):
			for i < len(value) && control(value[i]) {
				i++
			}
			t.kind, t.raw = kEscape, true
		default:
			// A word: letters, digits, and the escapes that stand for one.
			j, letters, digits := i, true, true
			for j < len(value) {
				c := value[j]
				if wordByte(c) {
					letters, digits = letters && letter(c), digits && digit(c)
					j++
					continue
				}
				m, kind, r := escapeAt(value, j)
				number := r < 0x80 && digit(byte(r))
				if m > 0 && r < 0x80 && !letter(byte(r)) && !number {
					break // it stands for punctuation: kept, below
				}
				if m == 0 {
					if m, kind, number = placeholderAt(value, j); m == 0 {
						break
					}
				}
				if kind == escDec || kind == escHexRef {
					// "&#9;" is a tab: a reference has one class only.
					number = false
				}
				if t.esc == escNone {
					t.esc = kind
				}
				letters, digits = false, digits && number
				j += m
			}
			switch {
			case j == i:
				if m, _, r := escapeAt(value, i); m > 0 {
					t.kind, t.eff = kEscape, byte(r)
					i += m
				} else {
					t.kind, t.eff = kMark, b
					i++
				}
			case t.esc != escNone:
				t.kind, t.num = kEscaped, digits
				i = j
			case digits:
				t.kind = kNumber
				i = j
			case letters:
				t.kind = kWord
				if vocab != nil && j-i >= 2 && j-i <= len(low) && j-i <= vocab.longest {
					w := low[:j-i]
					for k := range w {
						w[k] = value[i+k] | 0x20
					}
					t.class, t.other = classes[string(w)], vocab.words[string(w)]
				}
				i = j
			default:
				t.kind = kMixed
				i = j
			}
		}
		t.b = int32(i)
		toks[n] = t
		n++
	}
	return n, true
}

// reduction is the tokens of one value while their words are decided.
type reduction struct {
	v []byte
	t []token
}

// mark is the punctuation byte token i is, or stands for; 0 for any other
// token and outside the value.
func (r *reduction) mark(i int) byte {
	if i < 0 || i >= len(r.t) {
		return 0
	}
	if t := &r.t[i]; t.kind == kMark || t.kind == kEscape && !space(t.eff) && !control(t.eff) {
		return t.eff
	}
	return 0
}

func (r *reduction) isSpace(i int) bool {
	if i < 0 || i >= len(r.t) {
		return false
	}
	t := &r.t[i]
	return t.kind == kSpace || t.kind == kEscape && space(t.eff)
}

// is reports whether token i is the word w, in any case.
func (r *reduction) is(i int, w string) bool {
	if i < 0 || i >= len(r.t) || r.t[i].kind != kWord {
		return false
	}
	t := &r.t[i]
	return strings.EqualFold(string(r.v[t.a:t.b]), w)
}

// wordLike reports a token that is a word as it was sent: letters, or
// letters and digits.
func (r *reduction) wordLike(i int) bool {
	return i >= 0 && i < len(r.t) && (r.t[i].kind == kWord || r.t[i].kind == kMixed)
}

// before is the punctuation just before token i and the index of its first
// token. A kept entity is the byte it stands for: "&lt;" is "<".
func (r *reduction) before(i int) (b byte, at int) {
	j := i - 1
	if r.mark(j) == ';' && j >= 2 && r.t[j-1].why == cEntity && r.mark(j-2) == '&' {
		switch {
		case r.is(j-1, "lt"):
			return '<', j - 2
		case r.is(j-1, "gt"):
			return '>', j - 2
		case r.is(j-1, "quot"):
			return '"', j - 2
		case r.is(j-1, "apos"):
			return '\'', j - 2
		}
		return 0, j - 2
	}
	return r.mark(j), j
}

// skip returns the first index from i on, going by step, that is not white
// space.
func (r *reduction) skip(i, step int) int {
	for r.isSpace(i) {
		i += step
	}
	return i
}

func (r *reduction) keep(i int, why uint32) {
	r.t[i].keep, r.t[i].why = true, why
}

// eligible reports a word of a query that nothing kept yet and that is not
// where a name is: before "=" or ":", with or without a closing quote.
func (r *reduction) eligible(i int) bool {
	if i < 0 || i >= len(r.t) || r.t[i].kind != kWord || r.t[i].class&cSQL == 0 || r.t[i].keep {
		return false
	}
	j := i + 1
	if m := r.mark(j); m == '"' || m == '\'' {
		j++
	}
	m := r.mark(j)
	return m != '=' && m != ':'
}

// free reports a word that stays Word and stands by itself: two of them
// with only white space between are how a sentence is written.
func (r *reduction) free(i int) bool {
	if i < 0 || i >= len(r.t) {
		return false
	}
	switch t := &r.t[i]; t.kind {
	case kWord:
		return !t.keep && !r.eligible(i)
	case kMixed:
		return true
	case kEscaped:
		return !t.num
	}
	return false
}

// pairs counts the free words that follow another with only white space
// between.
func (r *reduction) pairs() (n int) {
	for i := range r.t {
		if r.free(i) && r.isSpace(i+1) && r.free(r.skip(i+1, 1)) {
			n++
		}
	}
	return n
}

// decide marks the words that are kept (see Of).
func (r *reduction) decide() {
	t := r.t
	for i := range t {
		t[i].keep, t[i].why = false, 0
	}
	// Entities first: what stands before a word may be one.
	for i := range t {
		if t[i].kind == kWord && t[i].class&cEntity != 0 && r.mark(i-1) == '&' && r.mark(i+1) == ';' {
			r.keep(i, cEntity)
		}
	}
	// The places that need nothing but the bytes beside the word.
	for i := range t {
		if t[i].kind != kWord || t[i].keep || t[i].class == 0 && !t[i].other {
			continue
		}
		c := t[i].class
		left, at := r.before(i)
		right := r.mark(i + 1)
		switch {
		case c&cCall != 0 && right == '(' && !(r.wordLike(i+2) && r.mark(i+3) == ')'):
			// A function that is called. "name(s)" is not a call.
			r.keep(i, cCall)
		case t[i].other && right == '(' && !r.wordLike(r.skip(i+2, 1)):
			// A word of the patterns: only as a call with no word first.
			r.keep(i, cCall)
		case c&cTag != 0 && left == '<':
			r.keep(i, cTag)
		case c&cTag != 0 && (left == '/' || left == '!' || left == '?'):
			if b, _ := r.before(at); b == '<' {
				r.keep(i, cTag)
			}
		case c&cEvent != 0 && right == '=':
			r.keep(i, cEvent)
		case c&cScheme != 0 && right == ':' && r.mark(i+2) == '/' && r.mark(i+3) == '/':
			r.keep(i, cScheme)
		case c&cScheme2 != 0 && right == ':' && i+2 < len(t) && !r.isSpace(i+2):
			r.keep(i, cScheme2)
		case c&cDunder != 0 && left == '_' && r.mark(at-1) == '_' && right == '_' && r.mark(i+2) == '_':
			r.keep(i, cDunder)
		case c&cLdap != 0 && left == '(' && right == '=':
			r.keep(i, cLdap)
		case c&cObj != 0 && right == '.' && r.wordLike(i+2) && r.t[i+2].class&cProp != 0:
			r.keep(i, cObj)
			r.keep(i+2, cProp)
		case c&cSSI != 0 && left == '#' && r.mark(at-1) == '-' && r.mark(at-2) == '-' && r.mark(at-3) == '!' && r.mark(at-4) == '<':
			r.keep(i, cSSI)
		case c&cTpl != 0:
			j := r.skip(i-1, -1) + 1
			b, at := r.before(j)
			if b == '{' || b == '%' {
				prev := r.mark(at - 1)
				if b == '{' && (prev == '{' || prev == '$' || prev == '#') || b == '%' && prev == '{' {
					r.keep(i, cTpl)
				}
			}
		}
	}
	// A path from its root, and what is inside a kept tag.
	inTag := false
	for i := range t {
		if m := r.mark(i); m == '>' || t[i].why == cEntity && r.is(i, "gt") {
			inTag = false
		}
		if t[i].kind != kWord {
			continue
		}
		if t[i].keep {
			inTag = inTag || t[i].why == cTag || t[i].why == cSSI
			continue
		}
		c := t[i].class
		if c&cPath != 0 {
			// After a separator that follows nothing, punctuation, or a
			// kept directory: "/etc/passwd", "../etc", not "and/etc".
			if left, at := r.before(i); (left == '/' || left == '\\') &&
				(at == 0 || r.isSpace(at-1) || r.t[at-1].kind == kMark || r.t[at-1].kind == kEscape || r.t[at-1].why == cPath) {
				r.keep(i, cPath)
				continue
			}
		}
		if inTag && c&cAttr != 0 && r.mark(i+1) == '=' {
			r.keep(i, cAttr)
		} else if inTag && c&cBare != 0 && r.isSpace(i-1) {
			r.keep(i, cBare)
		}
	}
	// A command: after what ends one, not where a name is, and not before a
	// word of a sentence.
	for i := range t {
		if t[i].kind != kWord || t[i].keep || t[i].class&cShell == 0 {
			continue
		}
		j := r.skip(i-1, -1)
		b, prev := r.mark(j), r.mark(j-1)
		// "&" ends a command when nothing stands between it and what is
		// before it: "host&whoami", not "this & that".
		if !(b == ';' || b == '|' || b == '`' || b == '(' && prev == '$' || b == '&' && (prev == '&' || !r.isSpace(j-1))) {
			continue
		}
		if m := r.mark(i + 1); m == '=' || m == ':' {
			continue
		}
		next := r.skip(i+1, 1)
		if r.is(i, "net") {
			// A command of two words.
			if !r.isSpace(i+1) || !r.wordLike(next) || !strings.Contains(netCommands, " "+strings.ToLower(string(r.v[t[next].a:t[next].b]))+" ") {
				continue
			}
			r.keep(next, cShell)
		} else if r.wordLike(next) && !t[next].keep {
			// A word follows: kept only before a file with its extension
			// or a drive, which a sentence does not go on with.
			file := r.mark(next+1) == '.' && r.wordLike(next+2)
			drive := r.mark(next+1) == ':' && (r.mark(next+2) == '\\' || r.mark(next+2) == '/')
			if !file && !drive {
				continue
			}
		}
		r.keep(i, cShell)
	}
	// The words of a query: all of them or none.
	if r.pairs() == 0 && r.anchored() {
		for i := range t {
			if r.eligible(i) {
				r.keep(i, cSQL)
			}
		}
	}
}

// anchored reports whether the value is written as a query: one of the
// forms a query has and a sentence does not.
func (r *reduction) anchored() bool {
	t := r.t
	last := r.skip(len(t)-1, -1)
	for i := range t {
		m := r.mark(i)
		// A comment: "/*" anywhere, "--" or "#" at the end.
		if m == '/' && r.mark(i+1) == '*' {
			return r.anyEligible()
		}
		if m == '-' && r.mark(i+1) == '-' && r.comment(i+2, last) || m == '#' && i == last {
			return r.anyEligible()
		}
		// A quote closed, then a joining word, then what a condition or
		// a query starts with: a quote, a bracket, a number or a query
		// word. An apostrophe in a sentence is followed by a word.
		if m == '\'' || m == '"' {
			if k := r.skip(i+1, 1); r.eligible(k) && t[k].class&cConn != 0 {
				after := r.skip(k+1, 1)
				if b := r.mark(after); b == '\'' || b == '"' || b == '(' || after < len(t) && t[after].kind == kNumber || r.eligible(after) {
					return true
				}
			}
		}
		// A second statement.
		if m == ';' {
			if k := r.skip(i+1, 1); r.eligible(k) && t[k].class&cStmt != 0 && r.isSpace(k+1) && r.eligible(r.skip(k+1, 1)) {
				return true
			}
		}
		// A query in brackets.
		if m == '(' {
			if k := r.skip(i+1, 1); r.eligible(k) && r.is(k, "select") {
				return true
			}
		}
		if !r.eligible(i) {
			continue
		}
		// A joining word directly before a bracket that holds more than
		// one word: "or(1=1)", not "and(or)".
		if t[i].class&cConn != 0 && r.mark(i+1) == '(' && !(r.wordLike(i+2) && r.mark(i+3) == ')') {
			return true
		}
		// A query word, a value, and a comparison with "=".
		j, operand := r.skip(i+1, 1), false
		for n := 0; n < 8 && j < len(t); n, j = n+1, j+1 {
			b := r.mark(j)
			if r.wordLike(j) || t[j].kind == kNumber || t[j].kind == kEscaped || b == '\'' || b == '"' || b == '`' {
				operand = true
			} else if !(b == '(' || b == ')' || b == '.' || b == '_' || b == '@' || b == '-' || b == '%') {
				break
			}
		}
		if operand {
			j = r.skip(j, 1)
			if b := r.mark(j); b == '=' || (b == '!' || b == '<' || b == '>') && r.mark(j+1) == '=' {
				return true
			}
		}
		// A run of words no sentence has.
		for _, p := range phrases {
			k := i
			for n, w := range p {
				if !r.eligible(k) || !r.is(k, w) {
					k = -1
					break
				}
				if n < len(p)-1 {
					if !r.isSpace(k + 1) {
						k = -1
						break
					}
					k = r.skip(k+1, 1)
				}
			}
			if k >= 0 {
				return true
			}
		}
	}
	return false
}

func (r *reduction) anyEligible() bool {
	for i := range r.t {
		if r.eligible(i) {
			return true
		}
	}
	return false
}

// comment reports whether the "--" before token i ends the value: nothing
// follows it but white space, or one "-" or "+" as some clients add.
func (r *reduction) comment(i, last int) bool {
	if i > last {
		return true
	}
	i = r.skip(i, 1)
	return i == last && (r.mark(i) == '-' || r.mark(i) == '+')
}

// dense reports whether the value, with its words decided, is written with
// syntax a value does not have in normal use.
func (r *reduction) dense() bool {
	t := r.t
	kept, marks := 0, 0
	last := r.skip(len(t)-1, -1)
	for i := range t {
		switch t[i].kind {
		case kWord:
			switch {
			case !t[i].keep, t[i].why == cEntity:
			case t[i].why == cScheme && (r.is(i, "http") || r.is(i, "https")):
				// An address of the web is ordinary; one of a host that is a
				// number,
				// or one that ends in "?", is not.
				if i+4 < len(t) && t[i+4].kind == kNumber || r.mark(last) == '?' {
					kept++
				}
			default:
				kept++
			}
		case kEscape:
			if control(t[i].eff) {
				marks++
			}
		}
		m := r.mark(i)
		if m != 0 && !ordinary(m) {
			marks++
		}
		if m == '.' && r.mark(i+1) == '.' && r.mark(i-1) != '.' {
			// Two dots are a step up a directory, not the end of a
			// sentence; beside a separator they are nothing else.
			marks++
			if a, b := r.mark(i-1), r.mark(i+2); a == '/' || a == '\\' || b == '/' || b == '\\' {
				marks++
			}
		}
		if m == '-' && r.mark(i+1) == '-' && r.mark(i-1) != '-' && r.comment(i+2, last) {
			marks += 2
		}
		if m == '\\' && r.mark(i-1) == ':' && r.wordLike(i-2) && (i == 2 || !r.wordLike(i-3) && r.mark(i-3) != '.') {
			// The root of a drive.
			marks++
		}
	}
	return kept > 0 || marks >= 3 && marks > 3*r.pairs()
}

// size is how many bytes of a shape token i is.
func (r *reduction) size(i int) int {
	switch t := &r.t[i]; t.kind {
	case kSpace:
		return min(int(t.b-t.a), Spaces)
	case kEscape:
		if t.raw {
			return len(NotText)
		}
		return int(t.b - t.a)
	case kWord:
		if t.keep {
			return int(t.b - t.a)
		}
	case kEscaped:
		return len(escaped[t.esc]) + 1 + len(escapedEnd[t.esc])
	}
	return 1
}

var (
	escaped    = [...]string{escPct: "%", escHex: `\x`, escUni: `\u`, escDec: "&#", escHexRef: "&#x"}
	escapedEnd = [...]string{escDec: ";", escHexRef: ";"}
)

func (r *reduction) emit(dst []byte) []byte {
	for i := range r.t {
		switch t := &r.t[i]; t.kind {
		case kSpace:
			dst = append(dst, r.v[t.a:min(t.b, t.a+Spaces)]...)
		case kMark:
			dst = append(dst, t.eff)
		case kEscape:
			if t.raw {
				dst = append(dst, NotText...)
			} else {
				dst = append(dst, r.v[t.a:t.b]...)
			}
		case kNumber:
			dst = append(dst, Number)
		case kWord, kMixed:
			if t.keep {
				dst = append(dst, r.v[t.a:t.b]...)
			} else {
				dst = append(dst, Word)
			}
		case kEscaped:
			dst = append(dst, escaped[t.esc]...)
			if t.num {
				dst = append(dst, EscapedNumber)
			} else {
				dst = append(dst, EscapedWord)
			}
			dst = append(dst, escapedEnd[t.esc]...)
		}
	}
	return dst
}

// document reports a value that is written as a JSON document: its names
// are the names of fields and its strings are values of their own, so no
// word of it is kept and a string of it is one Word.
func document(value []byte) bool {
	i := 0
	next := func() byte {
		for i < len(value) && space(value[i]) {
			i++
		}
		if i == len(value) {
			return 0
		}
		i++
		return value[i-1]
	}
	switch first, second := next(), next(); first {
	case '{':
		return second == '"' || second == '}'
	case '[':
		return second == '{' || second == '"' || second == '[' || second == ']'
	}
	return false
}

// stringsToWords makes one Word of what each quoted string of a document holds,
// whatever it holds, and returns how many tokens are left. A string that
// does not end runs to the end.
func stringsToWords(toks []token) int {
	n := 0
	for i := 0; i < len(toks); i++ {
		toks[i].class, toks[i].other = 0, false
		toks[n] = toks[i]
		n++
		if toks[i].kind != kMark || toks[i].eff != '"' {
			continue
		}
		j := i + 1
		for j < len(toks) && !(toks[j].kind == kMark && toks[j].eff == '"') {
			if toks[j].kind == kMark && toks[j].eff == '\\' {
				j++ // what a backslash escapes is not the end
			}
			j++
		}
		j = min(j, len(toks))
		if j > i+1 {
			toks[n] = token{kind: kMixed, a: toks[i+1].a, b: toks[j-1].b}
			n++
		}
		if j < len(toks) {
			toks[n] = toks[j]
			toks[n].class, toks[n].other = 0, false
			n++
		}
		i = j
	}
	return n
}

// Of appends the shape of value to dst.
//
// The value is read as tokens. White space is kept, Spaces bytes of a run.
// A byte of punctuation is kept. An escape or a character reference (%XX,
// \xXX, \uXXXX, &#NNN;, &#xHH;) that stands for punctuation, white space or
// a control byte is kept as it was sent; one that stands for a letter, a
// digit or a character outside ASCII is part of the word around it. A run
// of digits is Number. Every other run of letters, digits and bytes outside
// ASCII is Word, and when an escape is part of it, it is the first bytes of
// that kind of escape and a class, EscapedWord or, for digits only,
// EscapedNumber: "%L", "%N", "\xL", "\xN", "\uL", "\uN", "&#L;", "&#xL;". A run
// of control bytes is NotText, whatever the bytes.
//
// A run of ASCII letters is kept, in the case it was sent in, only when it
// is a keyword and stands where its language has it:
//
//   - a function directly before "(", unless the brackets hold one word and
//     nothing else; a word of the patterns that is no keyword only directly
//     before "(" with no word first inside;
//   - a tag directly after "<", "</", "<!" or "<?"; inside such a tag, up
//     to ">", an attribute directly before "=" and a word of a declaration
//     after white space; an event handler directly before "=" anywhere;
//   - a scheme directly before "://", or before ":" and more for the ones
//     that take no "//"; an entity between "&" and ";";
//   - a directory or file of the system directly after "/" or "\" when what
//     is before that separator is nothing, white space, punctuation or a
//     kept directory;
//   - a command after ";", "|", "`", "$(" or "&&" unless a word that is not
//     kept follows it;
//   - a word of a template after "{{", "{%", "${" or "#{"; a word between
//     two "__"; an attribute of a directory filter between "(" and "="; an
//     object of a page directly before "." and one of its properties; a
//     directive directly after "<!--#";
//   - a word of a query, all of them or none: all when the value has one of
//     the forms of a query (a comparison with "=" after a query word and a
//     value; a quote, then a joining word, then a quote, a bracket, a
//     number or a query word; a joining word directly before "(" unless
//     the brackets hold one word and nothing else; "(" and then "select";
//     ";" and then two query words; a comment mark "/*", or "--" or "#" at
//     the end; one of a few runs of words no sentence has, such as "union
//     select") and no two words that stay Word stand side by side with only
//     white space between them, as in a sentence. A query word directly
//     before "=" or ":" is a name and is never kept.
//
// A value that starts as a JSON document ("{" and a quote, "[" and a quote
// or a bracket) keeps no word, and what each of its quoted strings holds is
// one Word: its names are the names of fields. An escape that stands for
// punctuation is that punctuation in all of the above.
//
// dense is true when the shape holds syntax a value does not have in normal
// use: a kept word other than an entity or the scheme of a web address, or
// three marks that are not the ordinary ones of a form, a name, an address
// or a sentence, and more than three of them for each pair of words side by
// side. Only a dense shape is worth keeping.
//
// cut is true when the value had more to give than Max bytes of shape: the
// shape is then the shape of the first tokens that fit. What is appended is
// never longer than Max, and Valid accepts it.
func Of(dst, value []byte, vocab *Vocabulary) (out []byte, dense, cut bool) {
	var toks [maxTokens]token
	n, whole := lex(value, toks[:], vocab)
	if document(value) {
		n = stringsToWords(toks[:n])
	}
	r := reduction{v: value}
	for {
		r.t = toks[:n]
		r.decide()
		size, fits := 0, n
		for i := range r.t {
			if size += r.size(i); size > Max {
				fits = i
				break
			}
		}
		if fits == n {
			break
		}
		// The words are decided again for the tokens that fit: a shape is
		// the shape of what it shows.
		n, whole = fits, false
	}
	return r.emit(dst), r.dense(), !whole
}
