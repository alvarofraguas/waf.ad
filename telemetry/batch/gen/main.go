// Command gen writes the two lists of package batch that say what a message
// may name: the ids of the patterns of the published rule part (rules.txt)
// and their families (families.txt), each sorted, one to a line.
//
//	go generate ./telemetry/batch
//
// It is run when packs/rules/core.json changes; a test of package batch
// fails while a list is not what the rule part gives.
package main

import (
	"flag"
	"fmt"
	"os"
	"sort"
	"strings"

	"web-edge-agent/rulematch"
	"web-edge-agent/telemetry/check"
)

func main() {
	rules := flag.String("rules", "", "the rule part, in the format of packs/rules/core.json")
	ids := flag.String("ids", "", "the file of pattern ids to write")
	families := flag.String("families", "", "the file of families to write")
	flag.Parse()
	if *rules == "" || *ids == "" || *families == "" || flag.NArg() != 0 {
		fmt.Fprintln(os.Stderr, "usage: gen -rules FILE -ids FILE -families FILE")
		os.Exit(2)
	}
	r, err := check.LoadFile(*rules)
	if err != nil {
		fmt.Fprintln(os.Stderr, "gen:", err)
		os.Exit(1)
	}
	seen := map[string]bool{}
	var idList, familyList []string
	for _, p := range r.Patterns() {
		if !seen["i"+p.ID] {
			seen["i"+p.ID] = true
			idList = append(idList, p.ID)
		}
		if f := rulematch.Family(p.ID); !seen["f"+f] {
			seen["f"+f] = true
			familyList = append(familyList, f)
		}
	}
	sort.Strings(idList)
	sort.Strings(familyList)
	for name, list := range map[string][]string{*ids: idList, *families: familyList} {
		if err := os.WriteFile(name, []byte(strings.Join(list, "\n")+"\n"), 0o644); err != nil {
			fmt.Fprintln(os.Stderr, "gen:", err)
			os.Exit(1)
		}
	}
}
