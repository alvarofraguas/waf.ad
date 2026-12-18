package frontdoor

import (
	"testing"

	"web-edge-agent/internal/pack"
)

// A pattern holds in any case wherever its text stands: inside an inline
// comment, at its edges, and when the pattern itself opens one. The query,
// a body whole, and a body cut at every byte agree.
func TestPatternsHoldInsideAnInlineComment(t *testing.T) {
	var patterns []pack.Pattern
	for id, match := range map[string]string{
		"fixture.word": "fixture marker", "fixture.dir": "/fixdir/", "fixture.opens": "fixopen/*", "cmdi.fixture-tool": "fixtool -a",
	} {
		patterns = append(patterns, pack.Pattern{ID: id + "-query", Where: "query", Match: []byte(match)},
			pack.Pattern{ID: id + "-body", Where: "body", Match: []byte(match)})
	}
	// Two sets: in the second no pattern opens a comment, and the copy
	// with comments kept is read only from the first comment on.
	var lazy []pack.Pattern
	for _, p := range patterns {
		if p.ID != "fixture.opens-query" && p.ID != "fixture.opens-body" {
			lazy = append(lazy, p)
		}
	}
	for _, m := range []*Matcher{NewMatcher(patterns), NewMatcher(lazy)} {
		holdInComment(t, m, m.body.same)
	}
}

func holdInComment(t *testing.T, m *Matcher, lazy bool) {
	body := func(data string, cut int) map[string]bool {
		found := map[string]bool{}
		scan := m.NewBodyScan()
		if cut > 0 {
			scan.Write([]byte(data[:cut]))
		}
		scan.Write([]byte(data[cut:]))
		scan.Finish()
		for _, h := range scan.Hits() {
			found[h.ID] = true
		}
		return found
	}
	for value, id := range map[string]string{
		"/*FIXTURE MARKER*/":            "fixture.word",
		"a /* x FIXTURE\tMARKER y */ b": "fixture.word",
		"/**/Fixture Marker/**/":        "fixture.word",
		"/* a */ /* FIXTURE  MARKER */": "fixture.word",
		"a/FIXDIR/*x*/b":                "fixture.dir",
		"a/*x*/FIXDIR/b":                "fixture.dir",
		"/*/FIXDIR/*/":                  "fixture.dir",
		"a FIXOPEN/* b */ c":            "fixture.opens",
		"a FixOpen/*":                   "fixture.opens",
		"/* FIXTOOL -A */":              "cmdi.fixture-tool",
		`/* FIX"TOOL" -A */`:            "cmdi.fixture-tool",
		"x /* y */ FIXTURE MARKER":      "fixture.word",
		"FIXTURE/* a */MARKER":          "fixture.word",
		"FIXTURE MARKER /* a */":        "fixture.word",
	} {
		if lazy && id == "fixture.opens" {
			continue
		}
		found := map[string]bool{}
		for _, h := range m.MatchHead(&Request{Method: "GET", Path: "/a", RawQuery: "v=" + escapeValue(value)}) {
			found[h.ID] = true
		}
		if !found[id+"-query"] {
			t.Errorf("%q in the query: no %s hit, got %v", value, id, found)
		}
		data := "v=" + escapeValue(value) + "&w=1"
		for cut := 0; cut < len(data); cut++ {
			if found := body(data, cut); !found[id+"-body"] {
				t.Errorf("%q in a body cut at %d: no %s hit, got %v", value, cut, id, found)
				break
			}
		}
		// As sent, not percent-encoded, so the windows cut the text itself.
		plain := "v=" + value
		for cut := 0; cut < len(plain); cut++ {
			if found := body(plain, cut); !found[id+"-body"] {
				t.Errorf("%q as sent in a body cut at %d: no %s hit, got %v", value, cut, id, found)
				break
			}
		}
	}
	for _, value := range []string{"/* a note */", "fixture /* marker", "a /* fix */ dir /", "fixtool /* -b */", "fix/**/open", "a/*b*/c fixture"} {
		if found := body("v="+value, 3); len(found) != 0 {
			t.Errorf("%q: hit %v", value, found)
		}
		if hits := m.MatchHead(&Request{Method: "GET", Path: "/a", RawQuery: "v=" + escapeValue(value)}); len(hits) != 0 {
			t.Errorf("%q in the query: hit %v", value, hits)
		}
	}
}
