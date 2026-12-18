// Package shape reduces a request value to its shape: what is left of it
// when each of its words and numbers is replaced by a class (SPEC.md
// section 6.11). Of the letters of a value a shape holds only words of a
// fixed list (Keywords and the product's word list), where they stand as
// syntax; a word somebody typed that is on that list stays there.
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
	return Keyword(w) || v.words[w]
}

// Len is the number of words in the vocabulary.
func (v *Vocabulary) Len() int {
	if v == nil {
		return 0
	}
	n := len(reviewed)
	for w := range v.words {
		if !Keyword(w) {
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
	class uint64 // of a kWord: the places it is a keyword in
	why   uint64 // of a kept kWord: the place it was kept for
	kind  uint8
	eff   byte  // of a kMark the byte, of a kEscape the byte it stands for
	raw   bool  // of a kEscape: it is a run of control bytes, written NotText
	esc   uint8 // of a kEscaped: the kind of its first escape
	num   bool  // of a kEscaped: it stands for digits only
	other bool  // of a kWord: it is a word of the patterns
	keep  bool
	lit   bool // it stands inside a quoted string, or is the value of an attribute
	head  bool // of a kWord: a name of the lists starts with it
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
					_, t.head = compounds[string(w)]
					if t.class&cSQL != 0 && titleCase(value[i:j]) {
						// A word of a query written as a name is: a name.
						t.class, t.other = 0, false
					}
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

// titleCase reports a word written as a name is: a capital letter and then
// small letters only.
func titleCase(w []byte) bool {
	if len(w) < 2 || w[0] < 'A' || w[0] > 'Z' {
		return false
	}
	for _, b := range w[1:] {
		if b < 'a' || b > 'z' {
			return false
		}
	}
	return true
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

func (r *reduction) keep(i int, why uint64) {
	r.t[i].keep, r.t[i].why = true, why
}

// codeMark reports punctuation a query is written with and a quoted string
// seldom holds.
func codeMark(b byte) bool {
	return b != 0 && strings.IndexByte("=()<>!;,*|&+#", b) >= 0
}

// literals marks the tokens that are no place for a word of a query: what
// a quoted string holds, between quotes of one kind ("'", '"' or "`"), and
// a word after "=", directly or after white space.
//
// Which side of a quote is the string is not written in a value: one that
// breaks out of a quote starts inside the string the page wrote ("x' or
// 'a'='a"), and one that holds strings of its own starts outside ("name='a'
// or 1=1"). So the pieces between the quotes of one kind are read both
// ways, and the way is taken that leaves the pieces written as a query is
// (with one of the marks of codeMark, set off from its quote by white
// space, or both, which counts twice) outside the strings. When neither
// way has more of that, an even number of quotes is read as strings of the
// value's own, and an odd number as a value that breaks out. A value that
// is one quoted pair and nothing else is a string whatever marks it holds,
// unless white space sets what it holds off from a quote ("' or 9=9 or '").
// Only
// punctuation and white space are looked at, so a value and its shape are
// read the same way.
func (r *reduction) literals() {
	t := r.t
	for i := range t {
		t[i].lit = false
	}
	for _, q := range [...]byte{'\'', '"', '`'} {
		var code [2]int
		n, start := 0, 0
		// around: something stands outside the first pair; off: what the
		// first pair holds is set off from a quote by white space.
		around, off := false, false
		piece := func(a, b, k int, last bool) {
			padded, marked, held := false, false, false
			for i := a; i < b; i++ {
				held = held || !r.isSpace(i)
				marked = marked || codeMark(r.mark(i))
			}
			around = around || held && k != 1
			if a < b && k == 1 {
				off = held && (r.isSpace(a) || r.isSpace(b-1))
			}
			if a < b {
				padded = k > 0 && r.isSpace(a) || !last && r.isSpace(b-1)
			}
			if marked {
				code[k&1]++
			}
			if padded && held {
				code[k&1]++
			}
		}
		for i := range t {
			if r.mark(i) == q {
				piece(start, i, n, false)
				n, start = n+1, i+1
			}
		}
		if n == 0 {
			continue
		}
		piece(start, len(t), n, true)
		// The pieces with this parity are the strings.
		inside := 1
		if (code[1] > code[0] || code[1] == code[0] && n&1 == 1) && (n != 2 || around || off) {
			inside = 0
		}
		k := 0
		for i := range t {
			if r.mark(i) == q {
				k++
			} else if k&1 == inside {
				t[i].lit = true
			}
		}
	}
	for i := range t {
		if j := r.skip(i-1, -1); r.mark(j) == '=' && !r.isSpace(i) {
			t[i].lit = true
		}
	}
}

// lower reports whether token i is written in lower case letters only.
func (r *reduction) lower(i int) bool {
	for _, b := range r.v[r.t[i].a:r.t[i].b] {
		if b < 'a' || b > 'z' {
			return false
		}
	}
	return true
}

// prose reports whether the bracket that opens at token i holds, once the
// words are decided, two word classes side by side with only white space
// between them, as a note in brackets does and the arguments of a call do
// not. It is read from what the shape shows.
func (r *reduction) prose(i int) bool {
	depth := 0
	for j := i; j < len(r.t); j++ {
		switch r.mark(j) {
		case '(':
			depth++
		case ')':
			if depth--; depth == 0 {
				return false
			}
		}
		if r.written(j) && r.isSpace(j+1) && r.written(r.skip(j+1, 1)) {
			return true
		}
	}
	return false
}

// operator reports whether the "$" at token at and the word i after it
// stand as an operator of a document query does: as a key, between two
// quotes of one kind and before ":", or between "[" and "]".
func (r *reduction) operator(at, i int) bool {
	switch q := r.mark(at - 1); q {
	case '[':
		return r.mark(i+1) == ']'
	case '"', '\'':
		return r.mark(i+1) == q && r.mark(r.skip(i+2, 1)) == ':'
	}
	return false
}

// eligible reports a word of a query that nothing kept yet and that is not
// where a name or a value is: before "=" or ":", with or without a closing
// quote, directly after "=", or inside a quoted string (literals).
func (r *reduction) eligible(i int) bool {
	return r.place(i) && !r.t[i].keep
}

// place is eligible for a word whatever was kept: what a word of a query
// that nothing else keeps is asked.
func (r *reduction) place(i int) bool {
	if i < 0 || i >= len(r.t) || r.t[i].kind != kWord || r.t[i].class&cSQL == 0 || r.t[i].lit {
		return false
	}
	j := i + 1
	if m := r.mark(j); m == '"' || m == '\'' {
		j++
	}
	m := r.mark(j)
	return m != '=' && m != ':'
}

// word reports whether token i is the word w of a query standing where one
// is kept: eligible, or kept as one already. The place of a noun is decided
// by such words only, so it is the same in a value and in its shape, where
// every other word is Word.
func (r *reduction) word(i int, w string) bool {
	return r.is(i, w) && r.place(i) && (!r.t[i].keep || r.t[i].why == cSQL)
}

// placed reports whether the noun at token i stands where a statement has
// it: "order by", "group by", "limit 9", "offset 9", "case when", "end"
// after such a case, "set" after "update" and one word, "values" before a
// bracket after "into", "table", "database" or "schema" after "drop",
// "alter" or "create", "delay" after "waitfor".
func (r *reduction) placed(i int) bool {
	next := -1
	if r.isSpace(i + 1) {
		next = r.skip(i+1, 1)
	}
	prev := -1
	if r.isSpace(i - 1) {
		prev = r.skip(i-1, -1)
	}
	number := func(j int) bool { return j >= 0 && j < len(r.t) && r.t[j].kind == kNumber }
	switch {
	case r.is(i, "order"), r.is(i, "group"):
		return r.word(next, "by")
	case r.is(i, "limit"), r.is(i, "offset"):
		return number(next)
	case r.is(i, "case"):
		return r.word(next, "when")
	case r.is(i, "end"):
		for k := 0; k < i; k++ {
			if r.word(k, "case") && r.placed(k) {
				return true
			}
		}
	case r.is(i, "set"):
		if r.wordLike(prev) && r.isSpace(prev-1) {
			return r.word(r.skip(prev-1, -1), "update")
		}
	case r.is(i, "values"):
		if r.mark(r.skip(i+1, 1)) != '(' {
			return false
		}
		for k := 0; k < i; k++ {
			if r.word(k, "into") {
				return true
			}
		}
	case r.is(i, "table"), r.is(i, "database"), r.is(i, "schema"):
		return r.word(prev, "drop") || r.word(prev, "alter") || r.word(prev, "create")
	case r.is(i, "delay"):
		return r.word(prev, "waitfor")
	}
	return false
}

// query reports a word of a query that can be kept as one and can make a
// form of a query: an eligible one that is no ordinary noun, or such a noun
// in its place in a statement.
func (r *reduction) query(i int) bool {
	return r.eligible(i) && (r.t[i].class&cNoun == 0 || r.placed(i))
}

// free reports a word that stays Word and stands by itself: two of them
// with only white space between are how a sentence is written.
func (r *reduction) free(i int) bool {
	if i < 0 || i >= len(r.t) {
		return false
	}
	switch t := &r.t[i]; t.kind {
	case kWord:
		return !t.keep && !r.query(i)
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

// written reports a token that the shape shows as a word class.
func (r *reduction) written(i int) bool {
	if i < 0 || i >= len(r.t) {
		return false
	}
	switch t := &r.t[i]; t.kind {
	case kWord:
		return !t.keep
	case kMixed:
		return true
	case kEscaped:
		return !t.num
	}
	return false
}

// writtenPairs counts the word classes of the shape that follow another
// with only white space between. It is read from what the shape shows, so
// the value and its shape give the same number.
func (r *reduction) writtenPairs() (n int) {
	for i := range r.t {
		if r.written(i) && r.isSpace(i+1) && r.written(r.skip(i+1, 1)) {
			n++
		}
	}
	return n
}

// after reports what follows token i directly: 0 at the end of the value,
// ' ' for white space, the byte of a mark (">" also for the entity "&gt;"),
// and 'W' for anything else.
func (r *reduction) after(i int) byte {
	j := i + 1
	switch {
	case j >= len(r.t):
		return 0
	case r.isSpace(j):
		return ' '
	case r.mark(j) == '&' && r.is(j+1, "gt") && r.mark(j+2) == ';':
		return '>'
	case r.mark(j) != 0:
		return r.mark(j)
	}
	return 'W'
}

// callForm reports whether the bracket after word i is written as a call
// is and as a name with a note in brackets is not: "()" with nothing
// inside, or first inside it a quote, "*", "@", "$" or a kept call. A
// number, a word or any other mark first inside is not such a form:
// "version()", "count(*)", "lower(user())", not "page(2)" or "name(!)".
func (r *reduction) callForm(i int) bool {
	if r.mark(i+1) != '(' {
		return false
	}
	switch r.mark(i + 2) {
	case ')', '\'', '"', '*', '@', '$':
		return true
	}
	return i+2 < len(r.t) && r.t[i+2].keep && r.t[i+2].why == cCall
}

// argument reports whether what follows the command at token i is written
// as the argument of a command is: after white space a flag ("-" or "--"
// and a word), a path ("/", "\", "~", "./", ".."), a quote, "$", a
// redirection, an address with "://", a file with its extension or a drive,
// and for a command that takes one, a number.
func (r *reduction) argument(i int) bool {
	if !r.isSpace(i + 1) {
		return false
	}
	t := r.t
	j := r.skip(i+1, 1)
	if j >= len(t) {
		return false
	}
	switch m := r.mark(j); m {
	case '-':
		return r.wordLike(j+1) || r.mark(j+1) == '-' && r.wordLike(j+2)
	case '/', '\\', '~', '\'', '"', '$', '<', '>':
		return true
	case '.':
		return r.mark(j+1) == '/' || r.mark(j+1) == '\\' || r.mark(j+1) == '.'
	}
	if t[j].kind == kNumber {
		return t[i].class&cShellNum != 0
	}
	if !r.wordLike(j) {
		return false
	}
	file := r.mark(j+1) == '.' && r.wordLike(j+2)
	drive := r.mark(j+1) == ':' && (r.mark(j+2) == '\\' || r.mark(j+2) == '/')
	return file || drive
}

// decide marks the words that are kept (see Of). A function whose bracket
// turns out to hold prose is no call: it becomes a word like any other and
// the words are decided again without it, so that everything that was
// decided beside it is decided as the shape shows it.
func (r *reduction) decide() {
	for {
		r.decideOnce()
		again := false
		for i := range r.t {
			if t := &r.t[i]; t.keep && t.why == cCall && r.prose(i+1) {
				t.class, t.other, again = 0, false, true
			}
		}
		if !again {
			return
		}
	}
}

func (r *reduction) decideOnce() {
	t := r.t
	for i := range t {
		t[i].keep, t[i].why = false, 0
	}
	r.literals()
	// Entities first: what stands before a word may be one.
	for i := range t {
		if t[i].kind == kWord && t[i].class&cEntity != 0 && r.mark(i-1) == '&' && r.mark(i+1) == ';' {
			r.keep(i, cEntity)
		}
	}
	// The names of the lists, each as a whole: what stands beside one is
	// decided with it kept.
	r.names()
	// Calls, from the last to the first: a call may be first inside another.
	for i := len(t) - 1; i >= 0; i-- {
		if t[i].kind != kWord || t[i].keep || r.mark(i+1) != '(' {
			continue
		}
		switch c := t[i].class; {
		case c&cCall != 0 && !(r.wordLike(i+2) && r.mark(i+3) == ')'):
			// A function that is called. "name(s)" is not a call.
			r.keep(i, cCall)
		case (c&cCallStrict != 0 || t[i].other) && r.callForm(i):
			// A function that is also an ordinary word, and a word of the
			// patterns: only in the forms a call has.
			r.keep(i, cCall)
		}
	}
	// The places that need nothing but the bytes beside the word.
	for i := range t {
		if t[i].kind != kWord || t[i].keep || t[i].class == 0 {
			continue
		}
		c := t[i].class
		left, at := r.before(i)
		right := r.mark(i + 1)
		next := r.after(i)
		closed := next == 0 || next == ' ' || next == '/' || next == '>'
		switch {
		case c&cTag != 0 && closed && left == '<':
			r.keep(i, cTag)
		case c&cTag != 0 && closed && (left == '/' || left == '!'):
			if b, _ := r.before(at); b == '<' {
				r.keep(i, cTag)
			}
		case c&cPI != 0 && closed && left == '?':
			if b, _ := r.before(at); b == '<' {
				r.keep(i, cTag)
			}
		case c&cTagAttr != 0 && left == '<' && next == ' ':
			// With an attribute after it: a word, then "=" or "-".
			if j := r.skip(i+1, 1); r.wordLike(j) && (r.mark(j+1) == '=' || r.mark(j+1) == '-') {
				r.keep(i, cTag)
			}
		case c&cEvent != 0 && right == '=':
			r.keep(i, cEvent)
		case c&cScheme != 0 && right == ':' && r.mark(i+2) == '/' && r.mark(i+3) == '/':
			r.keep(i, cScheme)
		case c&cScheme2 != 0 && right == ':' && i+2 < len(t) && !r.isSpace(i+2) &&
			(t[i+2].keep || t[i+2].kind == kMark || t[i+2].kind == kEscape ||
				r.wordLike(i+2) && r.mark(i+3) == ':' && r.mark(i+4) == '/' && r.mark(i+5) == '/'):
			// Before code or punctuation, or another address: not before a
			// word, as in a title.
			r.keep(i, cScheme2)
		case c&cSchemeData != 0 && right == ':' &&
			(r.mark(i+2) == ',' || r.mark(i+2) == ';' || r.wordLike(i+2) && r.mark(i+3) == '/' && r.wordLike(i+4) ||
				r.mark(i+2) == '/' && r.mark(i+3) == '/' && r.wordLike(i+4) && r.mark(i+5) == '/' && r.wordLike(i+6) && (r.mark(i+7) == ',' || r.mark(i+7) == ';')):
			// A media type, "," or ";": also after "//", as a stream
			// wrapper writes it ("data://text/plain,"). No address has it.
			r.keep(i, cScheme2)
		case c&cDunder != 0 && left == '_' && r.mark(at-1) == '_' && right == '_' && r.mark(i+2) == '_':
			r.keep(i, cDunder)
		case c&cLdap != 0 && left == '(' && right == '=' && (r.mark(i+2) == '*' || strings.IndexByte(")(&|!", r.mark(at-1)) >= 0 && r.mark(at-1) != 0):
			// Inside a filter: after another bracket or an operator of
			// one, or before "*".
			r.keep(i, cLdap)
		case c&cObj != 0 && right == '.' && r.wordLike(i+2) && r.t[i+2].class&cProp != 0:
			r.keep(i, cObj)
			r.keep(i+2, cProp)
		case c&cSSI != 0 && left == '#' && r.mark(at-1) == '-' && r.mark(at-2) == '-' && r.mark(at-3) == '!' && r.mark(at-4) == '<':
			r.keep(i, cSSI)
		case c&cVar != 0 && (left == '{' && r.mark(at-1) == '$' && right == '}' || left == '%' && right == '%'):
			r.keep(i, cVar)
		case c&cOp != 0 && left == '$' && r.lower(i) && r.operator(at, i):
			r.keep(i, cOp)
		case c&cExt != 0 && left == '.' && next == 0 && r.stem(i):
			r.keep(i, cExt)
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
		if c&cPath != 0 && r.lower(i) {
			// After a separator that follows nothing, punctuation, or a
			// kept directory, and before another separator: "/etc/passwd",
			// "../etc/", not "and/etc", "/Var" or "/dev" by itself.
			if left, at := r.before(i); (left == '/' || left == '\\') && (r.mark(i+1) == '/' || r.mark(i+1) == '\\') &&
				(at == 0 || r.isSpace(at-1) || r.t[at-1].kind == kMark || r.t[at-1].kind == kEscape || r.t[at-1].why == cPath) {
				r.keep(i, cPath)
				continue
			}
		}
		if c&cPathUnder != 0 && r.lower(i) {
			// Under a kept directory: "/etc/shadow", "/proc/self", not
			// "/shadow" or "/self/".
			if left, at := r.before(i); (left == '/' || left == '\\') && at > 0 && t[at-1].why == cPath {
				r.keep(i, cPath)
				continue
			}
		}
		if c&cPathDrive != 0 {
			// After the root of a drive, after "..", or after a kept
			// directory: "c:\windows", "..\windows", not "/windows".
			if left, at := r.before(i); (left == '/' || left == '\\') && at > 0 {
				drive := r.mark(at-1) == ':' && at >= 2 && t[at-2].kind == kWord && t[at-2].b-t[at-2].a == 1
				up := r.mark(at-1) == '.' && r.mark(at-2) == '.'
				if drive || up || t[at-1].why == cPath {
					r.keep(i, cPath)
					continue
				}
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
		if t[i].kind != kWord || t[i].keep || t[i].class&(cShell|cShellArg) == 0 {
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
		if t[i].class&cShell == 0 {
			// A command that is also an ordinary word: with an argument, or
			// as the whole of a substitution ("`id`", "$(id)").
			// A substitution runs what a shell finds by its name as it is
			// written: in lower case.
			whole := j == i-1 && r.lower(i) && (b == '`' && r.mark(i+1) == '`' || b == '(' && r.mark(i+1) == ')')
			if whole || r.argument(i) {
				r.keep(i, cShell)
			}
			continue
		}
		if seconds := second[strings.ToLower(string(r.v[t[i].a:t[i].b]))]; seconds != "" {
			// A command of two words.
			if !r.isSpace(i+1) || !r.wordLike(next) || !strings.Contains(seconds, " "+strings.ToLower(string(r.v[t[next].a:t[next].b]))+" ") {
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
	// The words of a query: none unless the value is written as one, and an
	// ordinary noun among them only in its place in a statement or when the
	// value has two forms of a query.
	if r.pairs() == 0 {
		if n := r.forms(); n > 0 {
			for i := range t {
				if r.eligible(i) && (t[i].class&cNoun == 0 || n > 1 || r.placed(i)) {
					r.keep(i, cSQL)
				}
			}
		}
	}
}

// forms counts the forms of a query the value has: the ones a query has
// and a sentence does not. A value with one is written as a query.
func (r *reduction) forms() (n int) {
	const (
		fComment = 1 << iota
		fQuote
		fStatement
		fBracket
		fCall
		fCompare
		fPhrase
	)
	t := r.t
	last := r.skip(len(t)-1, -1)
	any := false
	for i := range t {
		if r.query(i) {
			any = true
			break
		}
	}
	if !any {
		return 0
	}
	var f uint
	for i := range t {
		m := r.mark(i)
		// A comment: "/*" anywhere, "--" or "#" at the end.
		if m == '/' && r.mark(i+1) == '*' {
			f |= fComment
		}
		if m == '-' && r.mark(i+1) == '-' && r.comment(i+2, last) || m == '#' && i == last {
			f |= fComment
		}
		// A quote closed, then a joining word, then what a condition or
		// a query starts with: a quote, a bracket, a number or a query
		// word. An apostrophe in a sentence is followed by a word.
		if m == '\'' || m == '"' {
			if k := r.skip(i+1, 1); r.query(k) && t[k].class&cConn != 0 {
				after := r.skip(k+1, 1)
				if b := r.mark(after); b == '\'' || b == '"' || b == '(' || after < len(t) && t[after].kind == kNumber || r.query(after) {
					f |= fQuote
				}
			}
		}
		// A second statement.
		if m == ';' {
			if k := r.skip(i+1, 1); r.query(k) && t[k].class&cStmt != 0 && r.isSpace(k+1) && r.query(r.skip(k+1, 1)) {
				f |= fStatement
			}
		}
		// A query in brackets.
		if m == '(' {
			if k := r.skip(i+1, 1); r.query(k) && r.is(k, "select") {
				f |= fBracket
			}
		}
		if !r.query(i) {
			continue
		}
		// A joining word directly before a bracket that holds more than
		// one piece, and not words alone: "or(1=1)", not "and(or)",
		// "in(3)", "not(!)" or "or(as you like)".
		if t[i].class&cConn != 0 && r.mark(i+1) == '(' && i+3 < len(t) && r.mark(i+2) != ')' && r.mark(i+3) != ')' {
			for j := i + 2; j < len(t) && r.mark(j) != ')'; j++ {
				if !r.isSpace(j) && !r.wordLike(j) {
					f |= fCall
					break
				}
			}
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
				f |= fCompare
			}
		}
		// A run of words no sentence has.
		for _, p := range phrases {
			k := i
			for n, w := range p {
				if !r.query(k) || !r.is(k, w) {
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
				f |= fPhrase
			}
		}
	}
	for ; f != 0; f &= f - 1 {
		n++
	}
	return n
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
	kept, marks := r.density()
	return kept > 0 || marks >= 3 && marks > 3*r.writtenPairs()
}

// density counts what makes a value dense: the kept words that count, and
// the marks a value does not have in normal use.
func (r *reduction) density() (kept, marks int) {
	t := r.t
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
	return kept, marks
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
	plain := func(t token) token {
		t.class, t.other, t.head = 0, false, false
		return t
	}
	for i := 0; i < len(toks); i++ {
		toks[n] = plain(toks[i])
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
		if j == i+3 && j < len(toks) && toks[i+1].kind == kMark && toks[i+1].eff == '$' && toks[i+2].kind == kWord && toks[i+2].class&cOp != 0 {
			// A key that is an operator of a document query is syntax, not
			// the name of a field: it is left to be decided as one.
			k := j + 1
			for k < len(toks) && toks[k].kind == kSpace {
				k++
			}
			if k < len(toks) && toks[k].kind == kMark && toks[k].eff == ':' {
				toks[n], toks[n+1] = toks[i+1], plain(toks[i+2])
				toks[n+1].class = cOp
				n += 2
				toks[n] = plain(toks[j])
				n++
				i = j
				continue
			}
		}
		if j > i+1 {
			toks[n] = token{kind: kMixed, a: toks[i+1].a, b: toks[j-1].b}
			n++
		}
		if j < len(toks) {
			toks[n] = plain(toks[j])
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
//     nothing else, or two word classes side by side with only white space
//     between them, which is prose ("Alert(2 new messages)"); a function that is also an ordinary word ("system",
//     "print", "version") and a word of the patterns that is no keyword
//     only in the forms a call has: "()" with nothing inside, or first
//     inside it a quote, "*", "@", "$" or a kept call, and so never before
//     a number, a word or any other mark;
//   - a tag directly after "<", "</" or "<!" and before white space, "/",
//     ">" or the end ("meta" only before an attribute, "xml" also after
//     "<?" and "php" only there); inside such a tag, up to ">", an attribute directly
//     before "=" and a word of a declaration after white space; an event
//     handler directly before "=" anywhere;
//   - a scheme directly before "://"; "javascript", "vbscript" and "jndi"
//     before ":" and a kept word, punctuation or another address; "data"
//     before ":" and a media type, "," or ";", also with "//" between
//     ("data://text/plain,"); an entity between "&" and ";";
//   - a directory at the root of the system, in lower case, directly after
//     "/" or "\" and directly before another, when what is before the first
//     separator is nothing, white space, punctuation or a kept directory;
//     a file or directory under one ("passwd", "shadow", "self", "environ",
//     "log"), in lower case, only directly after a kept directory; a
//     directory of a drive ("windows") only after the
//     root of a drive, after ".." or after a kept directory;
//   - a command after ";", "|", "`", "$(" or "&&" unless a word that is not
//     kept follows it; a command that is also an ordinary word ("cat",
//     "id", "type", "python") only with an argument written as one (a flag,
//     a path, a quote, "$", an address, a file with its extension) or, in
//     lower case, as the whole of a substitution ("`id`", "$(id)");
//   - a word of a template after "{{", "{%", "${" or "#{"; a word between
//     two "__"; an attribute of a directory filter between "(" and "=" when
//     the bracket follows another bracket or an operator of a filter, or
//     "*" follows the "="; an object of a page directly before "." and one
//     of its properties; a directive directly after "<!--#";
//   - a word of a query, none unless the value has one of
//     the forms of a query (a comparison with "=" after a query word and a
//     value; a quote, then a joining word, then a quote, a bracket, a
//     number or a query word; a joining word directly before "(" with
//     more than one piece inside that are not words alone; "(" and then "select";
//     ";" and then two query words; a comment mark "/*", or "--" or "#" at
//     the end; one of a few runs of words no sentence has, such as "union
//     select") and no two words that stay Word stand side by side with only
//     white space between them, as in a sentence. In such a value a query
//     word is kept unless it stands where a name or a value is, is written
//     as a name is, or is an ordinary noun out of its place. A query word
//     directly before "=" or ":" is a name and is never kept; neither is
//     one after "=", directly or after white space, or inside a quoted
//     string (literals), where only what is syntax by itself stays. A
//     query word written with a capital letter and then small letters only
//     ("Else", "Null") is a name and is kept nowhere, in no class it has.
//     A query word that is an ordinary noun ("order", "table", "group",
//     "limit", "set" and the like) makes no form and is kept only where a
//     statement has it ("order by", "limit 9", "drop table"), which is
//     read from query words that are kept themselves, or in a value with
//     two different forms.
//
// A value that starts as a JSON document ("{" and a quote, "[" and a quote
// or a bracket) keeps no word, and what each of its quoted strings holds is
// one Word: its names are the names of fields. An escape that stands for
// punctuation is that punctuation in all of the above.
//
// dense is true when the shape holds syntax a value does not have in normal
// use: a kept word other than an entity or the scheme of a web address, or
// three marks that are not the ordinary ones of a form, a name, an address
// or a sentence, and more than three of them for each pair of word classes
// side by side. It is read from what the shape shows, so a value is dense
// exactly when its shape is. Only a dense shape is worth keeping.
//
// cut is true when the value had more to give than Max bytes of shape: the
// shape is then the shape of the first tokens that fit. What is appended is
// never longer than Max, and Valid accepts it.
func Of(dst, value []byte, vocab *Vocabulary) (out []byte, dense, cut bool) {
	out, dense, _, cut = reduce(dst, value, vocab)
	return out, dense, cut
}

// OfWorded is Of, and also says whether the shape is dense by a word it
// keeps that says more than where a site keeps its files (see worded): a
// keyword or a word of the lists in its place, other than an entity, the
// scheme and the host of an ordinary web address, the extension of a file,
// and a directory of a system that no ".." leads to and no file of it
// ends. The path and the value of a header are full of marks and of such
// directories in normal use, so of those only a shape with such a word is
// worth keeping.
func OfWorded(dst, value []byte, vocab *Vocabulary) (out []byte, dense, worded, cut bool) {
	return reduce(dst, value, vocab)
}

func reduce(dst, value []byte, vocab *Vocabulary) (out []byte, dense, worded, cut bool) {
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
	return r.emit(dst), r.dense(), r.worded(), !whole
}

// worded reports whether a kept word says more than where a site keeps its
// files, which is what the path of a request and an address in a header are
// full of in normal use. Such a word is any kept word that counts for
// density, other than: a directory of a system that no ".." leads to, unless
// it is a file or a shell a path ends in, with or without a separator after
// it ("/etc/passwd", "/etc/passwd/", "/bin/sh"; not "/lib/", "/private/",
// "/usr/local/" or "/bin/sh/a"); the extension of a file by itself; and the
// scheme and the host of an ordinary address of the web that starts the
// value, whether the host is a name or a number ("http://localhost/",
// "http://192.0.2.7:8080/").
func (r *reduction) worded() bool {
	t := r.t
	last := r.skip(len(t)-1, -1)
	web := len(t) > 4 && t[0].kind == kWord && t[0].keep && t[0].why == cScheme && (r.is(0, "http") || r.is(0, "https"))
	for i := range t {
		if t[i].kind != kWord {
			if m := r.mark(i); web && i > 3 && (m == '/' || m == ':' || m == '?' || m == '#') {
				// The host of the address ended.
				web = false
			}
			continue
		}
		if !t[i].keep {
			continue
		}
		switch t[i].why {
		case cEntity, cExt:
			continue
		case cScheme:
			if r.is(i, "http") || r.is(i, "https") {
				if r.mark(last) == '?' {
					return true
				}
				continue
			}
		case cName:
			if web && i >= 4 {
				continue
			}
		case cPath:
			if !r.stepped(i) && !(t[i].class&cPathFile != 0 && r.ends(i)) {
				continue
			}
		}
		return true
	}
	return false
}

// ends reports whether the path ends with the word i: nothing follows it
// but separators.
func (r *reduction) ends(i int) bool {
	if !r.separator(i + 1) {
		return true
	}
	for i++; i < len(r.t); i++ {
		if !r.separator(i) {
			return false
		}
	}
	return true
}

// stepped reports whether the kept directory i, or a kept directory it
// stands under, directly follows "..": a path that steps up to it.
func (r *reduction) stepped(i int) bool {
	for {
		left, at := r.before(i)
		if left != '/' && left != '\\' || at <= 0 {
			return false
		}
		if r.mark(at-1) == '.' && r.mark(at-2) == '.' {
			return true
		}
		if r.t[at-1].kind != kWord || !r.t[at-1].keep || r.t[at-1].why != cPath {
			return false
		}
		i = at - 1
	}
}
