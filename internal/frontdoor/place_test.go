package frontdoor

import (
	"strings"
	"testing"

	"web-edge-agent/internal/pack"
)

// A script scheme in the query is let through as a word of a sentence and
// nowhere else; a drive path in a held body is let through as the path of a
// chosen file or of a person's document and nowhere else. Both are read
// whole and in small windows.
func TestPatternJudgedByItsPlace(t *testing.T) {
	m := NewMatcher(corePatterns(t))
	rules := func(place string, raw []byte) []string {
		var all []string
		for _, w := range []int{1 << 16, 1, 3, 7} {
			got := contentRules(t, m, raw, w)
			if w == 1<<16 {
				all = got
			} else if (len(got) == 0) != (len(all) == 0) {
				t.Errorf("%s, window %d: %v, read whole: %v\n%q", place, w, got, all, raw)
			}
		}
		return all
	}

	for _, value := range []string{
		"I love JavaScript: it runs everywhere",
		"Java or JavaScript: which one do I need?",
		"We know TypeScript, JavaScript: both are fine",
		"the course covers javascript:",
		"Old pages used VBScript: nobody does now",
	} {
		for place, raw := range ordinaryRequests(value) {
			if got := rules(place, raw); len(got) > 0 {
				t.Errorf("%q as %s: refused by %v", value, place, got)
			}
		}
	}
	for _, value := range []string{
		"javascript:fixture()",
		"JavaScript: fixture()",
		" javascript: fixture()",
		"\tjavascript: fixture()",
		"x javascript:fixture()",
		"x\tjavascript: fixture()",
		"x \"javascript: fixture()",
		"x =javascript: fixture()",
		"x (javascript: fixture()",
		"x /**/javascript: fixture()",
		"x javascript:/**/fixture()",
		"x javascript:\tfixture()",
		"I love JavaScript: it runs&next=javascript:fixture()",
		"x %6aavascript:fixture()",
		"\u00a0 javascript: fixture()",
		"\uff58 javascript: fixture()",
	} {
		raw := ordinaryRequests(value)["query"]
		if strings.ContainsAny(value, "&%") {
			raw = []byte("GET /search?q=" + strings.ReplaceAll(strings.ReplaceAll(value, " ", "+"), "\"", "%22") + " HTTP/1.1\r\nHost: " + ruleHost + "\r\n\r\n")
		}
		if got := rules("query", raw); len(got) == 0 {
			t.Errorf("%q in the query: not refused", value)
		}
	}

	for _, value := range []string{
		`C:\fakepath\letter.docx`,
		`C:\fakepath\site backup (2).zip`,
		`C:\Users\Mary\Documents\letter.docx`,
		`C:\Users\Mary Smith\Documents\Letters\2024\To the bank.pdf`,
		`c:/Users/mary/Pictures/beach.jpg`,
		`C:\Users\José\Desktop\résumé.pdf`,
		`D:\Users\Mary\Music\song.mp3`,
		`C:\Users\tom\Documents\notes\budget\report\final.txt`,
		`C:\Users\Rita\Downloads\beach.jpg`,
	} {
		for place, raw := range ordinaryRequests(value) {
			got := rules(place, raw)
			if place == "query" {
				if len(got) == 0 {
					t.Errorf("%q in the query: not refused", value)
				}
				continue
			}
			if len(got) > 0 {
				t.Errorf("%q as %s: refused by %v", value, place, got)
			}
		}
	}
	for _, value := range []string{
		`C:\Users\Public\notes.txt`,
		`C:\Users\Administrator\Desktop\notes.txt`,
		`C:\Users\Mary\Documents\..\..\notes.txt`,
		`C:\Users\Mary\Documents\.\notes.txt`,
		`C:\Users\Mary\Documents\site.config`,
		`C:\Users\Mary\Documents\server.key`,
		`C:\Users\Mary\Documents\notes`,
		`C:\Users\Mary\Documents\notes.txt.`,
		`C:\Users\Mary\Documents\notes.txt `,
		`C:\Users\Mary\Documents\notes.txt:stream`,
		`C:\Users\Mary\Documents\notes.txt::$DATA`,
		`C:\Users\Mary\Documents\%windir%\notes.txt`,
		`C:\Users\Mary\Documents\`,
		`C:\Users\Mary\Documents`,
		`C:\Users\Mary\AppData\Roaming\notes.txt`,
		`C:\Users\Mary\.ssh\notes.txt`,
		`C:\Users\Mary\notes.txt`,
		`C:\Windows\win.ini`,
		`C:\inetpub\wwwroot\notes.txt`,
		`C:\fakepath\..\notes.txt`,
		`C:\fakepath\a\notes.txt`,
		`C:\fakepath\`,
		`D:\fakepath\notes.txt`,
		`C:\Users\Mary\Documents\notes.txt&v=C:\Windows\win.ini`,
		"C:\\Users\\Mary\\Documents\\\uff0e\uff0e\\notes.txt",
		`C:\Users\Mary\Documents\notes.txt%00.png`,
		`C:\Users\Mary\Documents\%2e%2e\notes.txt`,
		`C:\Users\Mary\Documents\u002e\u002e\u005c\u002e\u002e\u005cnotes.txt`,
		"C:\\Users\\Mary\\Documents\\a\nb.txt",
		"C:\\Users\\Mary\\Documents\\a\tb.txt",
	} {
		for place, raw := range ordinaryRequests(value) {
			if place != "form" && place != "JSON" {
				continue
			}
			if got := rules(place, raw); len(got) == 0 {
				t.Errorf("%q as %s: not refused", value, place)
			}
		}
	}
}

// A drive path found while the body may still be held is reported the
// moment it is known the body will not be.
func TestDrivePatternHeldBackAndReleased(t *testing.T) {
	m := NewMatcher(corePatterns(t))
	scan := m.NewBodyScan()
	scan.Defer()
	scan.Write([]byte(`v=C:\Users\Mary\Documents\letter.docx`))
	if got := scan.New(); len(got) != 0 {
		t.Fatalf("reported while held back: %v", got)
	}
	scan.Release()
	if got := scan.New(); len(got) == 0 {
		t.Fatal("not reported when released")
	}
	scan.Write([]byte(`&w=D:\notes.txt`))
	scan.Finish()
	if got := scan.New(); len(got) == 0 {
		t.Fatal("a pattern found after the release is not reported")
	}
}

// Through the server: a personal drive path is forwarded in a held body,
// and refused in a body that is not held, whole or once the hold is given
// up part of the way; every other drive path is refused in both.
func TestDrivePathThroughTheServer(t *testing.T) {
	drive := func(p *pack.Pack) {
		p.Rule.Patterns = append(p.Rule.Patterns,
			pack.Pattern{ID: "traversal.value-drive-c-backslash-body", Where: "body", Match: []byte(`=c:\`)})
	}
	form := "application/x-www-form-urlencoded"
	personal := `v=C%3A%5CUsers%5CMary%5CDocuments%5Cletter.docx`
	other := `v=C%3A%5CUsers%5CMary%5CDocuments%5C..%5Cletter.docx`

	s := newSite(t, drive)
	want(t, s.do(srcA, post("/form", form, []byte(personal))), 200)
	want(t, s.do(srcA, post("/form", form, []byte(other))), 403)
	want(t, s.do(srcA, post("/form", "application/json", []byte(`{"v":"C:\\Users\\Mary\\Documents\\letter.docx"}`))), 200)
	want(t, s.do(srcA, post("/form", "application/json", []byte(`{"v":"C:\\Windows\\letter.docx"}`))), 403)

	// A body over the hold limit is streamed from its first byte.
	s = newSite(t, func(p *pack.Pack) { drive(p); p.Site.Thresholds["hold-limit-bytes"] = 16 })
	want(t, s.do(srcA, post("/form", form, []byte(personal))), 403)

	// A body larger than its source's share of the hold stops being held
	// after its first windows were scanned: the path they held is judged
	// before the web server is sent a byte.
	s = newSite(t, func(p *pack.Pack) { drive(p); p.Site.Thresholds["hold-source-bytes"] = 20 << 10 })
	pad := "&pad=" + strings.Repeat("a", 60000)
	want(t, s.do(srcA, post("/form", form, []byte("v=letter.docx"+pad))), 200)
	if s.srv.Stats.Streamed.Load() != 1 {
		t.Fatal("a body over its source's share was held")
	}
	want(t, s.do(srcA, post("/form", form, []byte(personal+pad))), 403)
	if s.srv.Stats.Streamed.Load() != 1 {
		t.Fatal("the web server was sent part of a body with a drive path")
	}
}
