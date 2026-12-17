package shape

import (
	_ "embed"
	"sort"
	"strings"
	"sync"
)

//go:generate go run ./gen -rules ../../packs/rules/core.json -o words.txt

// words.txt is the words of the patterns of this version of the product:
// the letter runs of the patterns of the published rule part
// (packs/rules/core.json) that are not reviewed keywords (keywords.go), in
// lower case, sorted, one to a line. It is written by "go generate" and a
// test fails when it is not what the rule part gives. A word of this list is
// kept in a shape in one place only: as the name of a function that is
// called. The keywords are reviewed by hand and are not generated.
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
// The words are the reviewed keywords and those of the patterns of the rule
// part published with this version (packs/rules/core.json). A word a later
// rules update brings is not in it until the next version.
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
