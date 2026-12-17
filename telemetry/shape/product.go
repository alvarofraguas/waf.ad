package shape

import (
	_ "embed"
	"sort"
	"strings"
	"sync"
)

//go:generate go run ./gen -rules ../../packs/rules/core.json -exclude excluded.txt -o words.txt

// words.txt is the words of the patterns of this version of the product:
// the letter runs of the patterns of the published rule part
// (packs/rules/core.json) that are not reviewed keywords (keywords.go) and
// are not on the reviewed list of exclusions (excluded.txt), in lower case,
// sorted, one to a line. It is written by "go generate" and a test fails
// when it is not what the rule part and the exclusions give. A word of this
// list is kept in a shape in one place only: as the name of a function
// that is called, in the forms a call has. So the list holds names of
// functions and nothing else: a pattern's name of a person, a company, a
// product, a tool, a file or a directory, and its ordinary words, are
// exclusions. The keywords are reviewed by hand and are not generated.
//
//go:embed words.txt
var productWords string

var product = sync.OnceValue(func() *Vocabulary {
	v := &Vocabulary{words: map[string]bool{}, longest: longestKeyword}
	for _, w := range strings.Fields(productWords) {
		if word(w) {
			v.add(w)
		}
	}
	return v
})

// ListWords reads a word list: one word to a line, in lower case. A line
// that starts with "#" and an empty line are not words.
func ListWords(text string) []string {
	var out []string
	for _, line := range strings.Split(text, "\n") {
		if line = strings.TrimSpace(line); word(line) {
			out = append(out, line)
		}
	}
	return out
}

// Without returns the words that are not in the list of exclusions, in the
// order given.
func Without(words, excluded []string) []string {
	drop := make(map[string]bool, len(excluded))
	for _, w := range excluded {
		drop[w] = true
	}
	var out []string
	for _, w := range words {
		if !drop[w] {
			out = append(out, w)
		}
	}
	return out
}

// word reports two or more lower-case ASCII letters and nothing else.
func word(w string) bool {
	if len(w) < 2 {
		return false
	}
	for i := 0; i < len(w); i++ {
		if w[i] < 'a' || w[i] > 'z' {
			return false
		}
	}
	return true
}

// Product is the vocabulary of this version of the product. It is the one a
// host reduces a value with and checks a shape with, whatever pack and
// whatever rules update are in force there: it depends on the version of
// the program and on nothing of the host. So a reader that knows the
// version a message names knows the vocabulary its shapes were made with,
// and a host whose pack has patterns of its own makes the same shapes as
// any other.
//
// The words are the reviewed keywords and, of the patterns of the rule part
// published with this version (packs/rules/core.json), the names of
// functions. A word a later rules update brings is not in it until the next
// version.
func Product() *Vocabulary { return product() }

// Words returns the words of the vocabulary, in lower case, sorted: the
// keywords and the words of the patterns.
func (v *Vocabulary) Words() []string {
	if v == nil {
		return nil
	}
	return append(Keywords(), v.Others()...)
}

// Others returns the words of the patterns that are not keywords, in lower
// case, sorted.
func (v *Vocabulary) Others() []string {
	if v == nil {
		return nil
	}
	out := make([]string, 0, len(v.words))
	for w := range v.words {
		if classes[w] == 0 {
			out = append(out, w)
		}
	}
	sort.Strings(out)
	return out
}
