package pack

import (
	"errors"
	"fmt"
	"strings"
)

// A unit whose pages start a program in their normal work names each such
// start in the pack, as "shells:<unit>". An entry is the shape of one
// command line: the file name of the program, then the words of its
// command line in order. A word is taken literally, or is "{value}", which
// stands for exactly one word made of letters, digits, ".", "_", ":" and
// "-" that does not begin with "-". A command line matches when it has the
// same words and no others, so a line that carries a second command, a
// quote, a redirect or a path in a value's place does not match.
//
//	cmd.exe /c ping -n 1 {value}
//	sh -c ping -c 1 {value}

// ShellValue is the word that stands for one strict value in an entry.
const ShellValue = "{value}"

const (
	maxShellWords = 24
	maxShellWord  = 128
	maxShellValue = 253
)

// ShellShape is one parsed entry of a "shells:<unit>" list.
type ShellShape struct {
	// Program is the file name of the program.
	Program string
	// Words are the words after the program; ShellValue stands for a value.
	Words []string
}

// ParseShellShape reads one entry. It refuses an entry that would stand for
// more than its author meant: a program given by path, a shell with nothing
// after it, and a value in the place of the command a shell is asked to
// run.
func ParseShellShape(entry string) (ShellShape, error) {
	words := strings.Fields(entry)
	if len(words) < 2 {
		return ShellShape{}, errors.New("an entry is a program name and the words of its command line; a program alone would allow every use of it")
	}
	if len(words) > maxShellWords+1 {
		return ShellShape{}, fmt.Errorf("more than %d words", maxShellWords)
	}
	s := ShellShape{Program: words[0], Words: words[1:]}
	if strings.ContainsAny(s.Program, `/\{}"'`) {
		return ShellShape{}, errors.New("the first word is the file name of the program, without a directory")
	}
	literal := false
	for _, w := range s.Words {
		if len(w) > maxShellWord {
			return ShellShape{}, fmt.Errorf("a word is longer than %d bytes", maxShellWord)
		}
		for i := 0; i < len(w); i++ {
			if w[i] < 0x21 || w[i] > 0x7e {
				return ShellShape{}, errors.New("a word holds a byte that is not printable ASCII")
			}
		}
		switch {
		case w == ShellValue:
			if !literal {
				return ShellShape{}, errors.New("a value stands before the first word that is not an option: it would name the command itself")
			}
		case strings.ContainsAny(w, "{}"):
			return ShellShape{}, fmt.Errorf("%q: the only placeholder is %s, as a whole word", w, ShellValue)
		case !optionWord(w):
			literal = true
		}
	}
	if !literal {
		return ShellShape{}, errors.New("the entry names no command: every word after the program is an option")
	}
	return s, nil
}

// optionWord reports a word that is a switch of the program and not the
// command it is given: "-c", "--login", "/c".
func optionWord(w string) bool {
	if strings.HasPrefix(w, "-") {
		return true
	}
	if len(w) < 2 || len(w) > 3 || w[0] != '/' {
		return false
	}
	for i := 1; i < len(w); i++ {
		c := w[i]
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c == '?') {
			return false
		}
	}
	return true
}

// shellValue reports a word a value may be.
func shellValue(w string) bool {
	if w == "" || len(w) > maxShellValue || w[0] == '-' {
		return false
	}
	for i := 0; i < len(w); i++ {
		c := w[i]
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '.' || c == '_' || c == ':' || c == '-') {
			return false
		}
	}
	return true
}

// Match reports whether a program start has this shape. program is the file
// name of the image that ran, and argv its command line: the arguments as
// the system recorded them, or the whole line as one string where the
// system records it so. fold compares without regard to case, as Windows
// does.
//
// Every argument is split at white space before it is compared, so the
// text a shell is handed after "-c" is held to the same words. Nothing is
// unquoted or expanded: a word with a quote, a separator or a variable in
// it is not a literal of the entry and is not a value, and does not match.
func (s ShellShape) Match(program string, argv []string, fold bool) bool {
	if !same(program, s.Program, fold) {
		return false
	}
	words, ok := commandWords(argv)
	if !ok || len(words) != len(s.Words) {
		return false
	}
	for i, want := range s.Words {
		if want == ShellValue {
			if !shellValue(words[i]) {
				return false
			}
			continue
		}
		if !same(words[i], want, fold) {
			return false
		}
	}
	return true
}

// afterProgram drops the program from a whole command line: a quoted
// first word through its closing quote, or else the first word.
func afterProgram(line string) string {
	line = strings.TrimLeft(line, " \t")
	if strings.HasPrefix(line, `"`) {
		if i := strings.IndexByte(line[1:], '"'); i >= 0 {
			rest := line[i+2:]
			if rest != "" && rest[0] != ' ' && rest[0] != '\t' {
				// Text joined to the closing quote is part of no word the
				// entry could name.
				return "\x00"
			}
			return rest
		}
		return "\x00"
	}
	if i := strings.IndexAny(line, " \t"); i >= 0 {
		return line[i:]
	}
	return ""
}

func same(a, b string, fold bool) bool {
	if fold {
		return strings.EqualFold(a, b)
	}
	return a == b
}

// commandWords splits a command line into the words Match compares. ok is
// false for a line with an empty argument: that is an argument all the
// same, and no entry names it.
func commandWords(argv []string) (words []string, ok bool) {
	if len(argv) == 1 {
		return strings.Fields(afterProgram(argv[0])), true
	}
	for _, a := range argv[min(1, len(argv)):] {
		if a == "" {
			return nil, false
		}
		words = append(words, strings.Fields(a)...)
	}
	return words, true
}

// Extended reports a start that is the entry's command with something
// added: the program and every word before the first value are the
// entry's, and what stands in the value's place is not one strict value
// followed by the rest of the entry. A request put text of its own into the
// command the page runs. A line with nothing in the value's place is the
// page run with no value, and is not that; nor is one value in quotes.
func (s ShellShape) Extended(program string, argv []string, fold bool) bool {
	if !same(program, s.Program, fold) || s.Match(program, argv, fold) {
		return false
	}
	at := -1
	for i, w := range s.Words {
		if w == ShellValue {
			at = i
			break
		}
	}
	words, _ := commandWords(argv)
	if at < 0 || len(words) <= at {
		return false
	}
	for i := 0; i < at; i++ {
		if !same(words[i], s.Words[i], fold) {
			return false
		}
	}
	// A page that quotes its one value added nothing to the command. The
	// line still matches no entry, and is judged as any other start.
	if w := words[at]; len(words) == len(s.Words) && len(w) > 2 && w[0] == '"' && w[len(w)-1] == '"' && shellValue(w[1:len(w)-1]) {
		return false
	}
	return true
}
