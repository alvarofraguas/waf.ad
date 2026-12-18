package shape

import (
	"embed"
	"sort"
	"strings"
)

// The lists of words. Beside the reviewed keywords (keywords.go) a shape
// keeps the words of these lists, one list for each kind of word: a command,
// a directory, a file, a scheme, a host, a class, an operator, a tool. In
// the attacks those words are about, the word is the signal, and a shape
// that wrote each of them as Word said nothing.
//
// Every word of every list is a word of the patterns of the rule part
// published with this version (packs/rules/core.json): a test fails for a
// word that no pattern holds. So the lists hold nothing but what anybody can
// read in the public repository, they are the same on every host of a
// version, and nothing a visitor typed can join one.
//
// A word of a list is kept only where its kind of word stands (see Of): a
// command after what ends a command, a file as a segment of a path, a host
// after "//", an operator after "$" as a key. The same letters anywhere else
// are a word like any other and become Word.
//
//go:embed lists/*.txt
var listFiles embed.FS

// The kinds of name that are kept as a whole: one word, or several with one
// mark or one space between each two.
const (
	nFile  = iota + 1 // a file or a directory, kept as a segment of a path
	nHost             // a host, kept after "//"
	nClass            // a class or a type of a serialized object
	nTool             // a tool, kept as a client names itself
)

// List is one list of words: its name, what kind of word it holds and where
// such a word is kept, and the words, sorted, as they are written in a
// value in lower case.
type List struct {
	Name  string
	Place string
	Words []string
}

// listed says what each list is: the file, the kind of word, the class its
// single words have or the kind of name its entries are, and the place.
var listed = []struct {
	name  string
	class uint64
	kind  uint8
	place string
}{
	{"commands", cShell, 0, "a command: after `;`, `|`, a backquote, `$(`, `&&`, or `&` with no white space before it, unless a word that is not kept follows"},
	{"commands-ordinary", cShellArg, 0, "a command that is also an ordinary word: in the place of a command, only with an argument written as one or as the whole of a substitution"},
	{"commands-two", cShell, 0, "a command of two words: in the place of a command, the first only with the second after it"},
	{"directories", cPath, 0, "a directory at the root of a system: in lower case, directly after a separator that follows nothing, white space, punctuation or a kept directory, and directly before another separator"},
	{"directories-under", cPathUnder, 0, "a directory or a file under one of those: in lower case, only directly after a kept directory and its separator"},
	{"directories-drive", cPathDrive, 0, "a directory of a drive: only after the root of a drive, after `..` or after a kept directory"},
	{"schemes", cScheme, 0, "a scheme: directly before `://`"},
	{"variables", cVar, 0, "a variable of a shell: between `${` and `}`, or between two `%`"},
	{"files", 0, nFile, "a file or a directory: as a segment of a path, which is directly after a separator (for a name that starts with a dot, after a separator and that dot, or at the start of the value), or as the whole value, or at the start of the value before white space and a flag"},
	{"extensions", cExt, 0, "the extension of a file: directly after the `.` of a file name that ends the value, when that name is a segment of a path or the whole value"},
	{"hosts", 0, nHost, "a host: directly after `//` and before `/`, `:`, `?`, `#` or the end"},
	{"classes", 0, nClass, "a class or the type of a serialized object: as a whole name at the start of the value or directly after punctuation other than `.`, `-` and `_`, and directly before punctuation or the end; a name of one word also as the last part of a dotted name; a name with marks in front (`!`, `__`) after those marks"},
	{"operators", cOp, 0, "an operator of a document query: in lower case directly after `$`, as a key (between two quotes and before `:`) or between `[` and `]`"},
	{"tools", 0, nTool, "a tool, as a client names itself: before `/` and a number, when it starts the value or follows white space or `(`; between `(` and `)`; at the start of the value before a version (`-` and a number, or white space and a number or a word with `.` and a number); a name of several words between the start, `(` or `;` and `;`, `)` or the end"},
}

// compound is one name that is kept as a whole.
type compound struct {
	kind  uint8
	lead  string   // the marks before its first word
	words []string // its words, in lower case
	joins []byte   // what stands between two of them: a mark, or ' '
	text  string
}

var (
	// compounds holds the names by their first word, the longest first.
	compounds = map[string][]compound{}
	// second holds, for the first word of a command of two words, its
	// second words, each between two spaces.
	second = map[string]string{"net": netCommands}
	lists  []List
)

// loadLists reads the lists into the classes and the names. It runs once,
// after the keywords are in place.
func loadLists() {
	for _, l := range listed {
		data, err := listFiles.ReadFile("lists/" + l.name + ".txt")
		if err != nil {
			panic(err)
		}
		list := List{Name: l.name, Place: l.place}
		for _, line := range strings.Split(string(data), "\n") {
			line = strings.TrimSpace(line)
			if line == "" || line[0] == '#' {
				continue
			}
			list.Words = append(list.Words, line)
			switch {
			case l.kind != 0:
				c := parseCompound(line, l.kind)
				compounds[c.words[0]] = append(compounds[c.words[0]], c)
				for _, w := range c.words {
					longestKeyword = max(longestKeyword, len(w))
				}
			case l.name == "commands-two":
				first, then, _ := strings.Cut(line, " ")
				classes[first] |= l.class
				if second[first] == "" {
					second[first] = " "
				}
				second[first] += then + " "
				longestKeyword = max(longestKeyword, len(first), len(then))
			default:
				classes[line] |= l.class
				longestKeyword = max(longestKeyword, len(line))
			}
		}
		sort.Strings(list.Words)
		lists = append(lists, list)
	}
	for _, list := range compounds {
		sort.SliceStable(list, func(i, j int) bool { return len(list[i].text) > len(list[j].text) })
	}
}

// parseCompound reads one entry of a list of names: marks, then words with
// one mark or one space between each two.
func parseCompound(line string, kind uint8) compound {
	c := compound{kind: kind, text: line}
	i := 0
	for i < len(line) && !letter(line[i]) {
		i++
	}
	c.lead = line[:i]
	for i < len(line) {
		j := i
		for j < len(line) && letter(line[j]) {
			j++
		}
		if j == i || j < len(line) && j+1 == len(line) {
			panic("shape: the list entry " + line + " is not words with one mark between")
		}
		c.words = append(c.words, line[i:j])
		if j < len(line) {
			c.joins = append(c.joins, line[j])
			j++
		}
		i = j
	}
	if len(c.words) == 0 {
		panic("shape: the list entry " + line + " has no word")
	}
	return c
}

// Lists returns the lists of words, beside the keywords, that a shape of
// this version can keep, each with the place its words are kept in.
func Lists() []List {
	out := make([]List, len(lists))
	for i, l := range lists {
		out[i] = List{l.Name, l.Place, append([]string(nil), l.Words...)}
	}
	return out
}

// number reports a run of digits.
func (r *reduction) number(i int) bool {
	return i >= 0 && i < len(r.t) && r.t[i].kind == kNumber
}

// separator reports "/" or "\" at token i.
func (r *reduction) separator(i int) bool {
	m := r.mark(i)
	return m == '/' || m == '\\'
}

// compoundAt reports whether the name c stands at token i, its first word,
// with its marks in front, and returns the index of its last word.
func (r *reduction) compoundAt(i int, c *compound) (end int, ok bool) {
	for k := range c.lead {
		if r.mark(i-len(c.lead)+k) != c.lead[k] {
			return 0, false
		}
	}
	j := i
	for k := 1; k < len(c.words); k++ {
		if join := c.joins[k-1]; join == ' ' {
			if !r.isSpace(j + 1) {
				return 0, false
			}
		} else if r.mark(j+1) != join {
			return 0, false
		}
		if !r.is(j+2, c.words[k]) {
			return 0, false
		}
		j += 2
	}
	return j, true
}

// flag reports white space at token i and then "/" or "-" and a word, as
// the first argument of a program is written.
func (r *reduction) flag(i int) bool {
	if !r.isSpace(i) {
		return false
	}
	j := r.skip(i, 1)
	return (r.mark(j) == '/' || r.mark(j) == '-') && r.wordLike(j+1)
}

// namePlaced reports whether the name c, whose marks and words are tokens
// start to end, stands where its kind of name is kept.
func (r *reduction) namePlaced(c *compound, start, end int) bool {
	n := len(r.t)
	switch c.kind {
	case nFile:
		first := start == 0
		after := r.separator(start - 1)
		// What follows: further extensions, and then no more of a name.
		e := end + 1
		for r.mark(e) == '.' && (r.wordLike(e+1) || r.number(e+1)) {
			e += 2
		}
		if m := r.mark(e); (m == '-' || m == '_') && (r.wordLike(e+1) || r.number(e+1)) {
			return false
		}
		if len(c.words) == 1 && c.lead == "" && e < n && !r.separator(e) {
			// One word is a name only as a whole segment.
			return false
		}
		switch {
		case after:
			return true
		case first:
			return e == n || c.lead != "" && r.separator(e) || r.flag(e)
		}
	case nHost:
		if r.mark(start-1) != '/' || r.mark(start-2) != '/' {
			return false
		}
		m := r.mark(end + 1)
		return end+1 == n || m == '/' || m == ':' || m == '?' || m == '#'
	case nClass:
		if m := r.mark(end + 1); end+1 < n && (m == 0 || m == '-' || m == '_') {
			return false
		}
		if c.lead != "" || start == 0 {
			return true
		}
		switch m := r.mark(start - 1); m {
		case 0, '-', '_':
			return false
		case '.':
			// The last part of a dotted name.
			return len(c.words) == 1 && r.wordLike(start-2)
		}
		return true
	case nTool:
		if len(c.words) > 1 {
			l, rr := r.skip(start-1, -1), r.skip(end+1, 1)
			return (l < 0 || r.mark(l) == '(' || r.mark(l) == ';') && (rr >= n || r.mark(rr) == ';' || r.mark(rr) == ')')
		}
		left := start == 0 || r.isSpace(start-1) || r.mark(start-1) == '('
		switch {
		case left && r.mark(end+1) == '/' && r.number(end+2):
			return true
		case r.mark(start-1) == '(' && r.mark(end+1) == ')':
			return true
		case start != 0:
		case r.mark(end+1) == '-' && r.number(end+2):
			return true
		case r.isSpace(end + 1):
			j := r.skip(end+1, 1)
			return r.number(j) || r.wordLike(j) && r.mark(j+1) == '.' && r.number(j+2)
		}
	}
	return false
}

// names keeps the names that stand where their kind is kept: every word of
// one, and nothing between them that was not kept before.
func (r *reduction) names() {
	t := r.t
	var low [32]byte
	for i := 0; i < len(t); i++ {
		if t[i].kind != kWord || !t[i].head || t[i].keep {
			continue
		}
		w := low[:t[i].b-t[i].a]
		for k := range w {
			w[k] = r.v[int(t[i].a)+k] | 0x20
		}
		list := compounds[string(w)]
		for k := range list {
			c := &list[k]
			end, ok := r.compoundAt(i, c)
			if !ok || !r.namePlaced(c, i-len(c.lead), end) {
				continue
			}
			for j := i; j <= end; j++ {
				if t[j].kind == kWord {
					r.keep(j, cName)
				}
			}
			i = end
			break
		}
	}
}

// stem reports whether the "." before token i ends a file name that is a
// segment of a path or the whole value: words, numbers and the marks of a
// name (".", "-", "_") back to a separator or to the start.
func (r *reduction) stem(i int) bool {
	j := i - 2
	if j < 0 || !(r.wordLike(j) || r.number(j) || r.t[j].kind == kEscaped) {
		return false
	}
	for j >= 0 {
		t := &r.t[j]
		m := r.mark(j)
		switch {
		case m == '/' || m == '\\':
			return true
		case t.kind == kWord, t.kind == kMixed, t.kind == kNumber, t.kind == kEscaped, m == '.', m == '-', m == '_':
			j--
		default:
			return false
		}
	}
	return true
}

// Operator returns what a value is read with in front of it when the name of
// its field ends in an operator of a document query: "[$ne]=" for the field
// "user[$ne]" of a form and for the key "$ne" of a JSON document. It is the
// operator as the lists have it, between the marks it is kept between, and
// nothing else of the name. ok is false for any other name.
func Operator(name []byte) (prefix string, ok bool) {
	n := len(name)
	if n >= 4 && name[n-1] == ']' {
		open := strings.LastIndexByte(string(name[:n-1]), '[')
		if open < 0 {
			return "", false
		}
		name = name[open+1 : n-1]
	}
	if len(name) < 3 || len(name) > 16 || name[0] != '$' || classes[string(name[1:])]&cOp == 0 {
		return "", false
	}
	return "[" + string(name) + "]=", true
}

// Printed returns the lists as SPEC.md section 6.11 prints them: for each
// list its name, how many words it holds, the place they are kept in, and
// the words.
func Printed() string {
	var b strings.Builder
	n := 0
	for _, l := range lists {
		n += len(l.Words)
	}
	b.WriteString("The words of the published patterns that are kept as what they are, ")
	b.WriteString(itoa(n))
	b.WriteString(" in ")
	b.WriteString(itoa(len(lists)))
	b.WriteString(" lists, one for each kind of word, each word only in the place of its kind:")
	for i, l := range lists {
		if i > 0 {
			b.WriteByte(';')
		}
		b.WriteString(" `" + l.Name + "`, " + itoa(len(l.Words)) + ", " + l.Place + ": `" + strings.Join(l.Words, ", ") + "`")
	}
	b.WriteByte('.')
	return b.String()
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var d []byte
	for ; n > 0; n /= 10 {
		d = append([]byte{byte('0' + n%10)}, d...)
	}
	return string(d)
}
