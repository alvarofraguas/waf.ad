package frontdoor

import (
	"strconv"
	"strings"
	"testing"

	"web-edge-agent/internal/pack"
)

// A command that does nothing without an argument is found with one, in
// every spelling and window, and at the end of a value; followed by the "|"
// that ends it, as in a row of a table, it is not.
func TestCommandThatNeedsAnArgument(t *testing.T) {
	m := NewMatcher([]pack.Pattern{
		{ID: "cmdi.pipe-sp-type-arg-query", Where: "query", Match: []byte("| type ")},
		{ID: "cmdi.pipe-type-arg-query", Where: "query", Match: []byte("|type ")},
		{ID: "cmdi.amp-sp-type-arg-query", Where: "query", Match: []byte("& type ")},
		{ID: "cmdi.pipe-sp-type-arg-body", Where: "body", Match: []byte("| type ")},
		{ID: "cmdi.pipe-type-arg-body", Where: "body", Match: []byte("|type ")},
		{ID: "cmdi.amp-sp-type-arg-body", Where: "body", Match: []byte("& type ")},
		{ID: "cmdi.pipe-sp-dir-arg-body", Where: "body", Match: []byte("| dir ")},
	})
	requests := func(value string) map[string][]byte {
		out := ordinaryRequests(value)
		if strings.Contains(value, "\n") {
			delete(out, "query") // a line break in the query is refused before any rule
		}
		out["text"] = []byte("POST /form HTTP/1.1\r\nHost: " + ruleHost + "\r\nContent-Type: text/plain\r\nContent-Length: " +
			strconv.Itoa(len(value)) + "\r\n\r\n" + value)
		return out
	}
	for _, value := range []string{
		"example.org | type notes.txt",
		"example.org |type notes.txt",
		"example.org & type notes.txt",
		"example.org | TYPE\t \tnotes.txt",
		"example.org | type \"notes.txt\"",
		"example.org | type 'notes.txt' | more",
		"example.org | type ^notes.txt",
		"example.org | ty\"\"pe notes.txt",
		"example.org | type /* a */ notes.txt",
		"example.org | type |notes.txt| type b",
		"| type |\n| type a |",
		"example.org | type ",
		"example.org | TYPE\t",
	} {
		for place, raw := range requests(value) {
			for _, w := range []int{1 << 16, 1, 2, 3, 5, 7} {
				if len(contentRules(t, m, raw, w)) == 0 {
					t.Errorf("%q as %s, window %d: not found", value, place, w)
				}
			}
		}
	}
	for _, value := range []string{
		"| type | default | description |",
		"| Setting | Type | Required |",
		"|type |default|",
		"| Name     | Type     | Notes    |",
		"| type\n| notes",
		"| TYPE    | a",
		"| type ^| a",
		"| type | a\n| type | b\n| type |",
		"a prototype of the new type is ready",
		"which type do you mean?",
	} {
		for place, raw := range requests(value) {
			for _, w := range []int{1 << 16, 1, 2, 3, 5, 7} {
				if got := contentRules(t, m, raw, w); len(got) > 0 {
					t.Errorf("%q as %s, window %d: %v", value, place, w, got)
				}
			}
		}
	}
	// A command that lists without an argument is found as before.
	if got := contentRules(t, m, requests("example.org | dir | more")["form"], 1<<16); len(got) != 1 {
		t.Errorf("| dir |: %v", got)
	}
}
