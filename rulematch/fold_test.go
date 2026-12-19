package rulematch

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// maxPattern is the largest pattern a pack holds.
const maxPattern = 1024

// requestSeeds are the front door's recorded requests, as the files hold
// them: seeds for the fuzz targets.
func requestSeeds(f *testing.F) [][]byte {
	names, err := filepath.Glob(filepath.Join("..", "internal", "frontdoor", "testdata", "requests", "*.http"))
	if err != nil || len(names) == 0 {
		f.Fatalf("no request fixtures: %v", err)
	}
	var seeds [][]byte
	for _, name := range names {
		data, err := os.ReadFile(name)
		if err != nil {
			f.Fatal(err)
		}
		seeds = append(seeds, data)
	}
	return seeds
}

func TestFoldBytes(t *testing.T) {
	long := strings.Repeat("x", foldCommentMax)
	for _, c := range []struct{ name, in, want string }{
		{"empty", "", ""},
		{"lower case kept", "union select", "union select"},
		{"upper case", "UNION SELECT", "union select"},
		{"mixed case", "UnIoN SeLeCt", "union select"},
		{"only ASCII letters change", "@[`{\x00\xc3\x89Z", "@[`{\x00\xc3\x89z"},
		{"whitespace run", "a \t\r\n\v\f b", "a b"},
		{"each kind of whitespace", "a\tb\rc\nd\ve\ff", "a b c d e f"},
		{"leading and trailing", "  a  ", " a "},
		{"comment", "union/**/select", "union select"},
		{"comment with text", "union/* x */select", "union select"},
		{"comment joins the run around it", "union \t/*x*/\n /*y*/ select", "union select"},
		{"comment inside a word is a space", "un/**/ion", "un ion"},
		{"shortest closed comment", "a/**/b", "a b"},
		{"star slash shared", "a/*/b", "a/*/b"},
		{"comment at the bound", "a/*" + long[:foldCommentMax-4] + "*/b", "a b"},
		{"comment over the bound", "a/*" + long[:foldCommentMax-3] + "*/B", "a/*" + long[:foldCommentMax-3] + "*/b"},
		{"comment never closed", "A/* B", "a/* b"},
		{"caret dropped", "who^ami", "whoami"},
		{"each caret dropped", "^d^i^r^", "dir"},
		{"caret between spaces", "a ^ b", "a b"},
		{"caret between slashes", "/a/^/b", "/a/b"},
		{"second opener closes", "/*" + long + "/*x*/Y", "/*" + long + " y"},
		{"executable comment kept", "/*!50000UnIoN  SeLeCt*/", "/*!50000union select*/"},
		{"slash alone", "A/B /", "a/b /"},
		{"close without open", "A*/B", "a*/b"},
		{"plus is not whitespace here", "a+b", "a+b"},
		{"doubled slash", "/A//B", "/a/b"},
		{"slash run", "/a////b", "/a/b"},
		{"dot segment", "/a/./b", "/a/b"},
		{"dot segments and slashes", "/a/.//./b", "/a/b"},
		{"leading dot segment kept", "./a", "./a"},
		{"dot file kept", "/a/.b", "/a/.b"},
		{"parent segment kept", "/a/../b", "/a/../b"},
		{"dot at the end kept", "/a/.", "/a/."},
		{"scheme", "HTTP://a", "http:/a"},
		{"slash then comment", "a//**/b", "a/ b"},
		{"space ends the run", "/ /", "/ /"},
		{"overlong utf8 2-byte ascii", ".\xc1\xa7et\xc1\x83lass()", ".getclass()"},
		{"overlong utf8 2-byte slash collapse", "/a\xc0\xaf\xc0\xafb", "/a/b"},
		{"overlong utf8 2-byte space", "union\xc0\xa0select", "union select"},
		{"overlong utf8 3-byte ascii", "\xe0\x81\xa7et", "get"},
		{"overlong utf8 4-byte ascii", "\xf0\x80\x81\xa7et", "get"},
		{"valid utf8 preserved", "\xc3\xa9\xe2\x82\xac\xf0\x9f\x98\x80", "\xc3\xa9\xe2\x82\xac\xf0\x9f\x98\x80"},
	} {
		if got := string(FoldBytes(nil, []byte(c.in))); got != c.want {
			t.Errorf("%s: fold(%q) = %q, want %q", c.name, c.in, got, c.want)
		}
	}
	for _, c := range []struct{ name, in, want string }{
		{"octal escape printable ascii", "__glo\\142als__", "__globals__"},
		{"octal escape uppercase folded", "__\\107LOBALS__", "__globals__"},
		{"octal escape non-printable kept", "a\\000b\\177c", "a\\000b\\177c"},
		{"hex escape printable ascii", "\\x5f\\x5fclass\\x5f\\x5f", "__class__"},
		{"hex escape uppercase X", "\\X5F\\X43lass", "_class"},
		{"hex escape non-printable kept", "a\\x00b\\x1fc\\x7fd", "a\\x00b\\x1fc\\x7fd"},
		{"windows path not an escape", `C:\Users\admin\file.txt`, `c:\users\admin\file.txt`},
	} {
		if got := string(FoldStringBytes(nil, []byte(c.in))); got != c.want {
			t.Errorf("%s: FoldStringBytes(%q) = %q, want %q", c.name, c.in, got, c.want)
		}
	}
}

func TestFoldPattern(t *testing.T) {
	for _, c := range []struct{ in, want string }{
		{"UNION SELECT", "union select"},
		{"union/**/select", "union select"},
		{" onerror=", " onerror="},
		{"WEB-INF/", "web-inf/"},
		{"file://", "file:/"},
		// Nothing but whitespace or a comment: not compiled for the folded
		// pass, where it would be one space and match everywhere.
		{"/**/", ""},
		{" ", ""},
		{"\r\n", ""},
		{"/* x */ \t", ""},
	} {
		if got := string(FoldPattern([]byte(c.in))); got != c.want {
			t.Errorf("FoldPattern(%q) = %q, want %q", c.in, got, c.want)
		}
	}
}

func bodyHits(m *Matcher, body []byte, window int) map[string]Hit {
	scan := m.NewBodyScan()
	for len(body) > 0 {
		n := min(window, len(body))
		scan.Write(body[:n])
		body = body[n:]
	}
	scan.Finish()
	out := map[string]Hit{}
	for _, h := range scan.Hits() {
		out[h.ID] = h
	}
	return out
}

// TestFoldedMatching uses fixture markers, not indicators: the matcher is
// the thing under test, not a pack.
func TestFoldedMatching(t *testing.T) {
	patterns := []Pattern{
		{ID: "two-words", Where: "body", Match: []byte("fixture marker")},
		{ID: "capitals", Where: "body", Match: []byte("Fixture-TOKEN")},
		{ID: "empty-comment", Where: "body", Match: []byte("/**/")},
		{ID: "two-words-query", Where: "query", Match: []byte("fixture marker")},
		{ID: "capitals-path", Where: "path", Match: []byte("/Fixture.Dir/")},
		{ID: "capitals-header", Where: "header", Header: "X-Fixture", Match: []byte("Fixture Agent")},
		{ID: "method", Where: "method", Match: []byte("fixture")},
		{ID: "file-path", Where: "body", Match: []byte("/fixture/dir/file")},
		{ID: "file-path-query", Where: "query", Match: []byte("/fixture/dir/file")},
		{ID: "scheme", Where: "body", Match: []byte("fixture://")},
	}
	m := NewMatcher(patterns)

	for _, c := range []struct {
		name, body string
		id         string
		hit, asIs  bool
	}{
		{"as signed", "a fixture marker b", "two-words", true, true},
		{"mixed case", "a FiXtUrE MaRkEr b", "two-words", true, false},
		{"whitespace run", "a fixture \t\r\n marker b", "two-words", true, false},
		{"plus as space", "a=fixture+++MARKER", "two-words", true, false},
		{"comment between words", "a fixture/* c */marker b", "two-words", true, false},
		{"encoded twice, then folded", "a%2520FIXTURE%252F%252A%252A%252FMARKER", "two-words", true, false},
		{"JSON escapes, then folded", `{"k":"FIXTURE\u0020\n\tMarker"}`, "two-words", true, false},
		{"comment inside a word", "a fix/**/ture marker b", "two-words", false, false},
		{"words joined", "a fixturemarker b", "two-words", false, false},
		{"comment over the bound", "fixture/*" + strings.Repeat("c", foldCommentMax) + "*/marker", "two-words", false, false},
		{"pattern with capitals, lower text", "x fixture-token y", "capitals", true, false},
		{"pattern with capitals, as signed", "x Fixture-TOKEN y", "capitals", true, true},
		{"empty comment as sent", "a/**/b", "empty-comment", true, true},
		{"empty comment is not any space", "a b  c\n", "empty-comment", false, false},
		{"path as signed", "p=/fixture/dir/file", "file-path", true, true},
		{"path with a dot segment", "p=/fixture/./dir/file", "file-path", true, false},
		{"path with doubled slashes", "p=/fixture//dir///file", "file-path", true, false},
		{"path with both, encoded", "p=%2Ffixture%2F.%2F%2Fdir%2F.%2Ffile", "file-path", true, false},
		{"path in JSON", `{"p":"\/fixture\/.\/dir\/\/file"}`, "file-path", true, false},
		{"another directory", "p=/fixture/x/dir/file", "file-path", false, false},
		{"scheme as signed", "u=fixture://host", "scheme", true, true},
		{"scheme with one slash", "u=FIXTURE:/host", "scheme", true, false},
	} {
		for _, window := range []int{1 << 16, 1, 3, 7} {
			h, ok := bodyHits(m, []byte(c.body), window)[c.id]
			if ok != c.hit {
				t.Errorf("%s, window %d: hit %v, want %v", c.name, window, ok, c.hit)
				continue
			}
			if ok && h.Normalized == c.asIs {
				t.Errorf("%s, window %d: Normalized is %v", c.name, window, h.Normalized)
			}
		}
	}

	// A decoded base64 field or a decompressed body goes through View.
	view := m.NewBodyScan()
	view.View([]byte("x FIXTURE/*c*/\tMarker y"))
	if len(view.Hits()) != 1 || view.Hits()[0].ID != "two-words" || !view.Hits()[0].Normalized {
		t.Errorf("View: %+v", view.Hits())
	}

	req := &Head{Method: "FIXTURE", Host: "www.fixture.example", Path: "/a/FIXTURE.dir/b",
		RawQuery: "q=Fixture%09%0b+MARKER&r=1",
		Headers:  []Header{{"x-fixture", "curl FIXTURE   agent/1"}}}
	got := map[string]Hit{}
	for _, h := range m.MatchHead(req) {
		got[h.ID] = h
	}
	for _, id := range []string{"two-words-query", "capitals-path", "capitals-header"} {
		if h, ok := got[id]; !ok || !h.Normalized {
			t.Errorf("head: %s: hit %v, %+v", id, ok, h)
		}
	}
	for _, q := range []string{"f=/fixture/./dir/file", "f=/fixture//dir/file", "f=%2ffixture%2f.%2fdir%2f%2ffile", "a=1&f=/FIXTURE/././dir//./file"} {
		hit := false
		for _, h := range m.MatchHead(&Head{Method: "GET", Host: "www.fixture.example", Path: "/", RawQuery: q}) {
			hit = hit || h.ID == "file-path-query" && h.Normalized
		}
		if !hit {
			t.Errorf("head: query %q: no hit for file-path-query", q)
		}
	}
	// The method and the host are matched as sent only.
	if _, ok := got["method"]; ok {
		t.Error("head: the method was matched folded")
	}

	// Raw matching is unchanged: the bytes as signed, found as sent.
	req = &Head{Method: "GET", Host: "www.fixture.example", Path: "/a/Fixture.Dir/b"}
	if hits := m.MatchHead(req); len(hits) != 1 || hits[0].ID != "capitals-path" || hits[0].Normalized {
		t.Errorf("head, as signed: %+v", hits)
	}
}

// TestFoldCarryIsBounded checks the memory the folder keeps between windows:
// never as much as one comment bound, whatever the body is.
func TestFoldCarryIsBounded(t *testing.T) {
	for _, body := range []string{
		strings.Repeat("/*", 4096),
		strings.Repeat("/*a", 4096),
		strings.Repeat("/", 4096),
		strings.Repeat(" \t", 4096),
		"/*" + strings.Repeat("A ", 4096) + "*/",
	} {
		for _, window := range []int{1, 5, foldCommentMax - 1, foldCommentMax, 1000} {
			var f folder
			tr := Transform{Fn: f.fold}
			var out []byte
			data := []byte(body)
			for len(data) > 0 {
				n := min(window, len(data))
				out = append(out, tr.Feed(data[:n], false)...)
				data = data[n:]
				if len(tr.pend) >= foldCommentMax {
					t.Fatalf("window %d: %d bytes carried", window, len(tr.pend))
				}
			}
			out = append(out, tr.Feed(nil, true)...)
			if want := FoldBytes(nil, []byte(body)); !bytes.Equal(out, want) {
				t.Fatalf("window %d: streamed and whole differ for %.20q", window, body)
			}
		}
	}
}

func asciiUpper(data []byte) []byte {
	out := make([]byte, len(data))
	for i, c := range data {
		if c >= 'a' && c <= 'z' {
			c -= 'a' - 'A'
		}
		out[i] = c
	}
	return out
}

// FuzzFold is the fuzz target for the folder. It must not panic or grow its
// input; its output holds no upper-case ASCII letter, no whitespace but the
// space, and no two spaces in a row; folding window by window gives exactly
// what folding the whole gives, wherever the windows are cut, with less than
// one comment bound carried; the case of the input does not change the
// result; and a pattern is found by the folded pass in any body that holds
// its folded bytes.
func FuzzFold(f *testing.F) {
	for _, seed := range requestSeeds(f) {
		f.Add(seed, uint16(7), uint16(40))
	}
	f.Add([]byte("UnIoN \t\r\n/* c */ SeLeCt"), uint16(3), uint16(9))
	f.Add([]byte("a/**/b/*/c/*"+strings.Repeat("x", foldCommentMax)+"*/d/*e*/f/"), uint16(2), uint16(70))
	f.Add([]byte("/*!50000 Fixture*/ /*/ * / \v\f/"), uint16(1), uint16(1))
	f.Add([]byte(strings.Repeat("/*a", 64)), uint16(63), uint16(64))
	f.Add([]byte("Fixture  MARKER\x00 +Z"), uint16(0), uint16(8))

	f.Fuzz(func(t *testing.T, data []byte, cut1, cut2 uint16) {
		whole := FoldBytes(nil, data)
		if len(whole) > len(data) {
			t.Fatalf("output grew from %d to %d bytes", len(data), len(whole))
		}
		for i, c := range whole {
			if c >= 'A' && c <= 'Z' {
				t.Fatalf("upper case %q left in %q", c, whole)
			}
			if c != ' ' && foldSpace(c) {
				t.Fatalf("whitespace %q left in %q", c, whole)
			}
			if c == ' ' && i > 0 && whole[i-1] == ' ' {
				t.Fatalf("two spaces in a row in %q", whole)
			}
		}

		var st folder
		tr := Transform{Fn: st.fold}
		var got []byte
		last := 0
		for _, cut := range []int{int(cut1), int(cut1) + int(cut2)} {
			cut = min(max(cut, last), len(data))
			got = append(got, tr.Feed(data[last:cut], false)...)
			last = cut
			if len(tr.pend) >= foldCommentMax {
				t.Fatalf("%d bytes carried between windows", len(tr.pend))
			}
		}
		got = append(got, tr.Feed(data[last:], false)...)
		if len(tr.pend) >= foldCommentMax {
			t.Fatalf("%d bytes carried between windows", len(tr.pend))
		}
		got = append(got, tr.Feed(nil, true)...)
		if !bytes.Equal(got, whole) {
			t.Fatalf("cut at %d and %d:\n%q\nwhole:\n%q", cut1, int(cut1)+int(cut2), got, whole)
		}

		if up := FoldBytes(nil, asciiUpper(data)); !bytes.Equal(up, whole) {
			t.Fatalf("case changed the result:\n%q\n%q", up, whole)
		}
		// Folding in place, as View does, is the same.
		if in := append([]byte(nil), data...); !bytes.Equal(FoldBytes(in[:0], in), whole) {
			t.Fatal("folding in place differs")
		}
		plain := true
		for i, c := range data {
			if (c >= 'A' && c <= 'Z') || (foldSpace(c) && (c != ' ' || (i > 0 && data[i-1] == ' '))) ||
				c == '^' || c == '\\' || c == 0xC0 || c == 0xC1 || c == 0xE0 || c == 0xF0 ||
				(c == '/' && i+1 < len(data) && (data[i+1] == '*' || data[i+1] == '/' || data[i+1] == '.')) {
				plain = false
				break
			}
		}
		if plain && !bytes.Equal(whole, data) {
			t.Fatalf("folding changed bytes that hold nothing to fold: %q to %q", data, whole)
		}

		// The data as a pattern: when anything is left of it folded, a body
		// that holds it between two markers is a hit, in any window.
		if len(data) == 0 || len(data) > maxPattern {
			return
		}
		lit := FoldPattern(data)
		m := NewMatcher([]Pattern{{ID: "p", Where: "body", Match: data}})
		if lit == nil {
			m.body.folded.Scan(0, []byte(" a  b "), func(int32) { t.Fatal("a pattern of whitespace only is in the folded pass") })
			return
		}
		// "%" and "+" would be decoded ahead of the folder and "\" would be
		// unescaped, so keep to bodies the decoders pass through; and to
		// patterns whose folded bytes fold to themselves (a comment over
		// the bound can come under it once its whitespace is collapsed).
		if bytes.ContainsAny(lit, "%+\\") || !bytes.Equal(FoldBytes(nil, lit), lit) {
			return
		}
		body := append(append([]byte("<"), asciiUpper(lit)...), '>')
		for _, window := range []int{len(body), int(cut1)%len(body) + 1} {
			if _, ok := bodyHits(m, body, window)["p"]; !ok {
				t.Fatalf("pattern %q, folded %q: no hit in %q, window %d", data, lit, body, window)
			}
		}
	})
}

// The command line view: a command pattern is also matched with quotes and
// backslashes read past, in a query, a body cut into any windows, and at the
// end of a value. No other pattern is, and a command pattern that itself
// holds such a byte matches as written only.
func TestCommandLineView(t *testing.T) {
	m := NewMatcher([]Pattern{
		{ID: "cmdi.fixture-query", Where: "query", Match: []byte("&fixturecmd")},
		{ID: "cmdi.fixture-body", Where: "body", Match: []byte("&fixturecmd")},
		{ID: "cmdi.fixture-end", Where: "query-end", Match: []byte("&fxc")},
		{ID: "cmdi.quoted-body", Where: "body", Match: []byte("fixture 'q' marker")},
		{ID: "other.fixture-query", Where: "query", Match: []byte("fixture marker")},
		{ID: "other.fixture-body", Where: "body", Match: []byte("fixture marker")},
	})
	query := func(q string) []string {
		var out []string
		for _, h := range m.MatchHead(&Head{Method: "GET", Path: "/", RawQuery: q}) {
			out = append(out, h.ID)
		}
		return out
	}
	body := func(b string, window int) []string {
		s := m.NewBodyScan()
		for i := 0; i < len(b); i += window {
			s.Write([]byte(b[i:min(i+window, len(b))]))
		}
		s.Finish()
		s.Ends([]byte(b), nil)
		var out []string
		for _, h := range s.Hits() {
			out = append(out, h.ID)
		}
		return out
	}
	has := func(ids []string, id string) bool {
		for _, i := range ids {
			if i == id {
				return true
			}
		}
		return false
	}
	for _, q := range []string{`h=x&fixturecmd`, `h=x%26fix""turecmd`, `h=x%26f'i'xturecmd`, `h=x%26FIX\TURE"C"MD`, `h=x%26fix^ture''cmd`} {
		if strings.Contains(q, "%26") && !has(query(q), "cmdi.fixture-query") {
			t.Errorf("query %s: no hit", q)
		}
	}
	for _, q := range []string{`h=x%26f"x"c`, `h=x%26fx\c`, `h=x%26fxc`} {
		if !has(query(q), "cmdi.fixture-end") {
			t.Errorf("query end %s: no hit", q)
		}
	}
	if has(query(`h=x%26f"x"c+more`), "cmdi.fixture-end") {
		t.Error("an end pattern matched inside a value")
	}
	if has(query(`q=fixture"+"marker`), "other.fixture-query") || has(query(`q=fix'ture marker`), "other.fixture-query") {
		t.Error("a pattern of another category was matched on the command line view")
	}
	for _, b := range []string{`h=x%26fix""turecmd`, `{"h":"x&f'i'xture\\cmd"}`, `h=x%26fix"tu"re'c'md&k=v`} {
		for _, w := range []int{1, 3, 7, 1 << 16} {
			if !has(body(b, w), "cmdi.fixture-body") {
				t.Errorf("body %s, window %d: no hit", b, w)
			}
		}
	}
	if has(body(`q=fix"ture marker`, 1<<16), "other.fixture-body") {
		t.Error("a body pattern of another category was matched on the command line view")
	}
	if !has(body(`x fixture 'q' marker y`, 5), "cmdi.quoted-body") || has(body(`x fixture q marker y`, 5), "cmdi.quoted-body") {
		t.Error("a command pattern that holds a quote matches as written only")
	}
}

// A pattern an automated rules update brings names its family in its id
// after the prefix, and is matched as its family is: a command pattern on
// the command line view as well, any other as written and folded.
func TestCommandLineViewOfAnAutomatedPattern(t *testing.T) {
	m := NewMatcher([]Pattern{
		{ID: "auto.cmdi-fixture-query", Where: "query", Match: []byte("&fixturecmd")},
		{ID: "auto.cmdi.fixture-two-query", Where: "query", Match: []byte("&fixturetwo")},
		{ID: "auto.other-fixture-query", Where: "query", Match: []byte("&fixtureelse")},
		{ID: "auto.cmdinot-fixture-query", Where: "query", Match: []byte("&fixturenot")},
	})
	hits := func(q string) map[string]bool {
		out := map[string]bool{}
		for _, h := range m.MatchHead(&Head{Method: "GET", Path: "/", RawQuery: q}) {
			out[h.ID] = true
		}
		return out
	}
	got := hits(`a=x%26fix""turecmd&b=x%26fix''turetwo&c=x%26fix""tureelse&d=x%26fix""turenot`)
	if !got["auto.cmdi-fixture-query"] || !got["auto.cmdi.fixture-two-query"] {
		t.Fatalf("the command patterns on the command line view: %v", got)
	}
	if got["auto.other-fixture-query"] || got["auto.cmdinot-fixture-query"] {
		t.Fatalf("a pattern of another family on the command line view: %v", got)
	}
	if got := hits(`c=x%26fixtureelse`); !got["auto.other-fixture-query"] {
		t.Fatalf("the other pattern as written: %v", got)
	}
}
