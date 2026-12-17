// Package shape reduces a request value to its shape: what is left of it
// when everything a visitor could have typed about themselves is taken out
// (SPEC.md section 6.11).
//
// A shape keeps the syntax: punctuation, operators, the escapes and character
// references as they were sent, and the words of a public vocabulary. Every
// other word becomes Word, every number Number, and every run of bytes
// outside printable ASCII Other.
//
//	x' OR TRUE OR username='y        W' OR TRUE OR W='W
//	/var/../etc/hostname             /var/../etc/W
//	Thanks, see you on the 3rd!      (nothing: it is not dense)
//
// A shape says how a value was written and not what it said. It is what a
// record of a request the rules let through holds, in place of the request.
//
// The package imports nothing of this module, so a program outside it can
// reduce a value and check a shape the same way a host does.
package shape

import "strings"

const (
	// Word stands for a word that is not in the vocabulary.
	Word = 'W'
	// Number stands for a run of digits.
	Number = '9'
	// Other stands for a run of bytes outside printable ASCII.
	Other = 'U'
	// Max is the longest shape, in bytes.
	Max = 256
	// Spaces is how many white space bytes in a row a shape keeps.
	Spaces = 2
)

// keywords are words of the languages the rules are about that no pattern
// happens to hold. A word here is kept in a shape, so nothing that could
// name a person, a place or a product belongs in it.
var keywords = strings.Fields(`
select union insert update delete from where and or not like between having group order by limit offset
null true false case when then else end exec execute declare cast convert char concat substring sleep
benchmark waitfor delay into outfile dumpfile load file table database schema drop alter create
script img svg iframe object embed form input body style link meta base onerror onload onclick href src
alert prompt confirm eval function return var let const new this window document cookie location
print if for in set include import extends block endif endfor endblock macro call filter raw
class mro subclasses globals builtins init getattr attr self config request popen system os subprocess
java lang runtime process builder reflect method invoke forname getclass getmethod loadclass
cmd sh bash powershell cat ls id whoami uname echo ping curl wget nc type dir
etc passwd shadow proc windows system32 win ini boot inetpub wwwroot
file http https ftp gopher dict php data jar ldap ldaps
doctype entity xml xi xsl lt gt amp quot apos nbsp
uid cn dc ou objectclass
`)

// Keywords returns a copy of the fixed keyword list: the words every
// vocabulary holds, whatever the patterns.
func Keywords() []string { return append([]string(nil), keywords...) }

// Vocabulary is the set of words a shape keeps. A word is two or more ASCII
// letters; the set holds it in lower case and a shape keeps it in the case it
// was sent in.
type Vocabulary struct {
	words   map[string]bool
	longest int
}

// NewVocabulary is the letter runs, of two letters or more, of the patterns
// given, and the keyword list. A word of a pattern is public: the pack that
// holds it is published.
func NewVocabulary(patterns [][]byte) *Vocabulary {
	v := &Vocabulary{words: map[string]bool{}}
	for _, w := range keywords {
		v.add(w)
	}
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

// Has reports whether word, in any case, is in the vocabulary. A nil
// vocabulary holds no word.
func (v *Vocabulary) Has(word string) bool {
	return v != nil && len(word) >= 2 && len(word) <= v.longest && v.words[strings.ToLower(word)]
}

// has is Has for the bytes of a value, with no copy when the word is not
// in the vocabulary because of its length.
func (v *Vocabulary) has(word []byte) bool {
	return v != nil && len(word) >= 2 && len(word) <= v.longest && v.words[strings.ToLower(string(word))]
}

// Len is the number of words in the vocabulary.
func (v *Vocabulary) Len() int {
	if v == nil {
		return 0
	}
	return len(v.words)
}

func letter(b byte) bool { return b|0x20 >= 'a' && b|0x20 <= 'z' }

func digit(b byte) bool { return b >= '0' && b <= '9' }

func hexDigit(b byte) bool {
	return digit(b) || b|0x20 >= 'a' && b|0x20 <= 'f'
}

func space(b byte) bool { return b == ' ' || b == '\t' || b == '\r' || b == '\n' }

// ordinary are the marks a value has in normal use: what separates the
// fields of a form, the parts of a name, an address or a sentence.
func ordinary(b byte) bool {
	switch b {
	case '=', '&', '.', ',', '-', '_', '/', ':', '@', '+', '?', '!', ' ', '\t', '\r', '\n':
		return true
	}
	return false
}

// escapeAt returns the length of an escape or a character reference that
// starts at value[i]: %XX, \xXX, \uXXXX, &#NNN; and &#xHH;. It is kept as
// it was sent: how a value was encoded is part of how it was written.
func escapeAt(value []byte, i int) int {
	rest := value[i:]
	switch {
	case len(rest) >= 3 && rest[0] == '%' && hexDigit(rest[1]) && hexDigit(rest[2]):
		return 3
	case len(rest) >= 4 && rest[0] == '\\' && rest[1] == 'x' && hexDigit(rest[2]) && hexDigit(rest[3]):
		return 4
	case len(rest) >= 6 && rest[0] == '\\' && rest[1] == 'u' && hexDigit(rest[2]) && hexDigit(rest[3]) && hexDigit(rest[4]) && hexDigit(rest[5]):
		return 6
	case len(rest) >= 4 && rest[0] == '&' && rest[1] == '#':
		j := 2
		if rest[j]|0x20 == 'x' {
			j++
		}
		from := j
		for j < len(rest) && j-from < 7 && hexDigit(rest[j]) {
			j++
		}
		if j > from && j < len(rest) && rest[j] == ';' {
			return j + 1
		}
	}
	return 0
}

// Of appends the shape of value to dst. dense is true when the shape holds
// syntax a value does not have in normal use: only such a shape is worth
// keeping, and a value that is a name, a sentence or an address gives none.
// cut is true when the value had more to give than Max bytes of shape. What
// is appended is never longer than Max, and Valid accepts it.
func Of(dst, value []byte, vocab *Vocabulary) (out []byte, dense, cut bool) {
	base := len(dst)
	marks, words, spaces := 0, 0, 0
	last := byte(0)
	// room reports whether n more bytes fit; when they do not the shape
	// ends where it is, so a cut never leaves half a word or half an
	// escape behind.
	room := func(n int) bool {
		if len(dst)-base+n > Max {
			cut = true
			return false
		}
		return true
	}
scan:
	for i := 0; i < len(value); {
		if len(dst)-base >= Max {
			cut = true
			break
		}
		b := value[i]
		if space(b) {
			if spaces++; spaces <= Spaces {
				dst, last = append(dst, b), b
			}
			i++
			continue
		}
		spaces = 0
		marker := byte(0)
		switch n := escapeAt(value, i); {
		case n > 0:
			if !room(n) {
				break scan
			}
			dst, last = append(dst, value[i:i+n]...), 0
			marks++
			i += n
		case letter(b):
			j := i
			for j < len(value) && letter(value[j]) {
				j++
			}
			if vocab.has(value[i:j]) {
				if !room(j - i) {
					break scan
				}
				dst, last = append(dst, value[i:j]...), 0
				words++
			} else {
				marker = Word
			}
			i = j
		case digit(b):
			for i < len(value) && digit(value[i]) {
				i++
			}
			marker = Number
		case b >= 0x80 || b < 0x20 || b == 0x7f:
			for i < len(value) && (value[i] >= 0x80 || value[i] < 0x20 && !space(value[i]) || value[i] == 0x7f) {
				i++
			}
			marker = Other
		default:
			if !ordinary(b) {
				marks++
			} else if b == '.' && i+1 < len(value) && value[i+1] == '.' {
				// Two dots in a row are a step up a directory, not the
				// end of a sentence.
				marks++
			}
			dst, last = append(dst, b), b
			i++
		}
		// The same marker twice in a row says nothing more than once.
		if marker != 0 && last != marker {
			dst, last = append(dst, marker), marker
		}
	}
	// A quote or a bracket alone is in any sentence. A word of the
	// vocabulary beside one, or several of them, is syntax.
	dense = marks >= 3 || marks >= 1 && words >= 1 || words >= 2
	return dst, dense, cut
}
