// Command gen writes the word list of package shape: the vocabulary of one
// version of the product (shape.Product). It reads the published rule part
// and writes the letter runs of its patterns that are not reviewed keywords
// and are not on the reviewed list of exclusions, in lower case, sorted,
// one to a line. The keywords are in the source of package shape and are
// reviewed by hand.
//
// The exclusions (excluded.txt) are the words of the patterns that are not
// the name of a function of a language: names of people, of companies, of
// products and of tools, names of files and directories, and ordinary
// words. A word of the list that is written is kept in a shape as the name
// of a function that is called, so only such a name belongs in it.
//
//	go generate ./telemetry/shape
//
// It is run when packs/rules/core.json changes; a test of package shape
// fails while the list is not what the rule part and the exclusions give,
// and while a word of it has not been reviewed.
package main

import (
	"flag"
	"fmt"
	"os"
	"strings"

	"web-edge-agent/telemetry/check"
	"web-edge-agent/telemetry/shape"
)

func main() {
	rules := flag.String("rules", "", "the rule part, in the format of packs/rules/core.json")
	exclude := flag.String("exclude", "", "the reviewed list of words that are not written")
	out := flag.String("o", "", "the file to write")
	flag.Parse()
	if *rules == "" || *exclude == "" || *out == "" || flag.NArg() != 0 {
		fmt.Fprintln(os.Stderr, "usage: gen -rules FILE -exclude FILE -o FILE")
		os.Exit(2)
	}
	r, err := check.LoadFile(*rules)
	var list []byte
	if err == nil {
		list, err = os.ReadFile(*exclude)
	}
	if err == nil {
		words := shape.Without(r.Vocabulary().Others(), shape.ListWords(string(list)))
		err = os.WriteFile(*out, []byte(strings.Join(words, "\n")+"\n"), 0o644)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "gen:", err)
		os.Exit(1)
	}
}
