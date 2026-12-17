// Command gen writes the word list of package shape: the vocabulary of one
// version of the product (shape.Product). It reads the published rule part
// and writes the letter runs of its patterns that are not reviewed keywords, in
// lower case, sorted, one to a line. The keywords are in the source of
// package shape and are reviewed by hand.
//
//	go generate ./telemetry/shape
//
// It is run when packs/rules/core.json changes; a test of package shape
// fails while the list is not what the rule part gives.
package main

import (
	"flag"
	"fmt"
	"os"
	"strings"

	"web-edge-agent/telemetry/check"
)

func main() {
	rules := flag.String("rules", "", "the rule part, in the format of packs/rules/core.json")
	out := flag.String("o", "", "the file to write")
	flag.Parse()
	if *rules == "" || *out == "" || flag.NArg() != 0 {
		fmt.Fprintln(os.Stderr, "usage: gen -rules FILE -o FILE")
		os.Exit(2)
	}
	r, err := check.LoadFile(*rules)
	if err == nil {
		err = os.WriteFile(*out, []byte(strings.Join(r.Vocabulary().Others(), "\n")+"\n"), 0o644)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "gen:", err)
		os.Exit(1)
	}
}
