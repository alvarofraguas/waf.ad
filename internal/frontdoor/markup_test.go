package frontdoor

import (
	"testing"

	"web-edge-agent/internal/pack"
)

func TestMarkupViewReadsATagAsAParserDoes(t *testing.T) {
	again := map[string]bool{"meta": true, "a": true}
	for in, want := range map[string]string{
		// Outside a tag: lower case, one space for a run, nothing else.
		"Some  TEXT\t\nhere": "some text here",
		"a /* b */ c // d":   "a /* b */ c // d",
		"1 < 2 / 3":          "1 < 2 / 3",
		"a </b":              "a </b",
		"<3":                 "<3",
		"x<y/z":              "x<y z",
		"<<q/r":              "<<q r",
		// The name and what follows it.
		"<img/src=1>":         "<img src=1>",
		"<IMG\tSRC=1>":        "<img src=1>",
		"<img\n\f /  /src=1>": "<img src=1>",
		"<img>":               "<img>",
		"<img/>":              "<img ><img>",
		"<b >":                "<b ><b>",
		// Attributes: "/" between them, white space around "=", quotes.
		`<q a="1"/b=2>`:          `<q a="1" b=2>`,
		`<q a='1'b=2>`:           `<q a='1' b=2>`,
		"<q a = 1 b\t=\t'2'>":    "<q a=1 b='2'>",
		"<q a=1/b=2>":            "<q a=1/b=2>",
		"<q a/b>":                "<q a b>",
		"<q a b=1>":              "<q a b=1>",
		`<q a="x > y" b=1>z`:     `<q a="x > y" b=1>z`,
		`<q a="x  Y">Z  z`:       `<q a="x y">z z`,
		"<q a=1>text/more <r/s>": "<q a=1>text/more <r s>",
		// A tag a pattern names with an attribute: the name again before
		// each attribute after the first.
		"<meta/content=1 http-equiv=2>":     "<meta content=1 <meta http-equiv=2>",
		`<META CONTENT="1"/HTTP-EQUIV = 2>`: `<meta content="1" <meta http-equiv=2>`,
		"<meta http-equiv=2 content=1>":     "<meta http-equiv=2 <meta content=1>",
		"<a id=1 href=2>":                   "<a id=1 <a href=2>",
		"<a href=2>":                        "<a href=2>",
		"<metal a=1 b=2>":                   "<metal a=1 b=2>",
		// A tag a pattern names with no attribute, where it ends.
		`<b class="x">`: `<b class="x"> <b>`,
		"<B a b=1 c>d":  "<b a b=1 c> <b>d",
		"<b a c>d":      "<b a c>d",
		"x<<b | y>>c":   "x<<b | y>>c",
		"<bb a=1>":      "<bb a=1>",
	} {
		if got := string(markupBytes(nil, []byte(in), again, map[string]bool{"b": true})); got != want {
			t.Errorf("%q: view %q, want %q", in, got, want)
		}
		// The view does not depend on where the windows are cut.
		for cut := 1; cut < len(in); cut++ {
			r := tagReader{again: again, bare: map[string]bool{"b": true}}
			out, _ := r.read(nil, []byte(in[:cut]), false)
			out, _ = r.read(out, []byte(in[cut:]), true)
			if string(out) != want {
				t.Errorf("%q cut at %d: view %q, want %q", in, cut, out, want)
			}
		}
	}
}

// Tag patterns hold for every way HTML lets the tag be written, in the
// query, in a form body and in a body cut into small windows.
func TestTagPatternsHoldForEverySpelling(t *testing.T) {
	var patterns []pack.Pattern
	for id, match := range map[string]string{
		"xss.fixture-space": "<fixa ", "xss.fixture-attr": "<fixb data-x", "xss.fixture-bare": "<fixc>",
		"xss.fixture-handler": " onfixture=", "other.fixture-tag": "<fixd data-y",
	} {
		patterns = append(patterns, pack.Pattern{ID: id + "-query", Where: "query", Match: []byte(match)},
			pack.Pattern{ID: id + "-body", Where: "body", Match: []byte(match)})
	}
	m := NewMatcher(patterns)
	hit := func(value string) map[string]bool {
		found := map[string]bool{}
		for _, h := range m.MatchHead(&Request{Method: "GET", Path: "/a", RawQuery: "v=" + escapeValue(value)}) {
			found[h.ID] = true
		}
		for _, window := range []int{1 << 16, 3} {
			scan := m.NewBodyScan()
			body := []byte("v=" + escapeValue(value))
			for len(body) > 0 {
				n := min(window, len(body))
				scan.Write(body[:n])
				body = body[n:]
			}
			scan.Finish()
			for _, h := range scan.Hits() {
				found[h.ID] = true
			}
			if window == 3 && len(found)%2 != 0 {
				t.Errorf("%q: the query and the body, whole and in windows, do not agree: %v", value, found)
			}
		}
		return found
	}
	for value, id := range map[string]string{
		"<fixa/x=1>": "xss.fixture-space", "<fixa\tx=1>": "xss.fixture-space", "<FixA\f/\n/x=1>": "xss.fixture-space", "<fixa/>": "xss.fixture-space",
		"<fixb/data-x=1>": "xss.fixture-attr", "<fixb\tdata-x=1>": "xss.fixture-attr", "<fixb z=1 data-x=2>": "xss.fixture-attr",
		`<fixb/z="1"/DATA-X = 2>`: "xss.fixture-attr", "<FIXB\nz='a > b'\ndata-x>": "xss.fixture-attr",
		"/*<FIXB DATA-X=1>*/": "xss.fixture-attr",
		"<fixc/>":             "xss.fixture-bare", "<FIXC >": "xss.fixture-bare", "<fixc\t/>": "xss.fixture-bare",
		"<fixc x=1>": "xss.fixture-bare", `<FIXC class="a b" id=c>`: "xss.fixture-bare", "<fixc/x=1/>": "xss.fixture-bare", "<fixc x='a > b'>": "xss.fixture-bare",
		"<fixc y x = 1 z>": "xss.fixture-bare",
		"<q/onfixture=1>":  "xss.fixture-handler", `<q a="1"/ONFIXTURE = 1>`: "xss.fixture-handler", "<q a=1 onfixture\t=1>": "xss.fixture-handler",
		"<fixd/z=1 data-y=2>": "other.fixture-tag",
	} {
		if found := hit(value); !found[id+"-query"] || !found[id+"-body"] {
			t.Errorf("%q: no %s hit, got %v", value, id, found)
		}
	}
	for _, value := range []string{
		"a </b", "x<y/z", "1 < 2 / 3", "<3", "fixa /x=1", "<fix a data-x>", "<fixbb z=1 data-x=2>", "<fixb z=1>data-x", "<fixb z='data-x'>",
		"<fixcc x=1>", "<fixc x=1", "<fixc x='a > b'", "<fixc x>", "a<<fixc | b>>c", "<fixc WITH WORDS>", "<fixc extends d> = e", "a/onfixture=1", "<q a=1/onfixture=1>", "if a<fixa&&b", "path/onfixture",
	} {
		if found := hit(value); len(found) != 0 {
			t.Errorf("%q: hit %v", value, found)
		}
	}
}

func escapeValue(v string) string {
	const hex = "0123456789ABCDEF"
	out := make([]byte, 0, 3*len(v))
	for i := 0; i < len(v); i++ {
		out = append(out, '%', hex[v[i]>>4], hex[v[i]&15])
	}
	return string(out)
}
