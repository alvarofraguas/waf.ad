package frontdoor

import (
	"strings"
	"testing"

	"web-edge-agent/internal/pack"
)

// placed is a site with one pattern of each kind that is judged by its
// place, counting the day's matches.
func placedSite(t *testing.T, more func(*pack.Pack)) *site {
	t.Helper()
	s := newSite(t, func(p *pack.Pack) {
		p.Rule.Patterns = append(p.Rule.Patterns,
			pack.Pattern{ID: "traversal.value-drive-c-backslash-body", Where: "body", Match: []byte(`=c:\`)},
			pack.Pattern{ID: "xss.javascript-scheme-query", Where: "query", Match: []byte("javascript:")})
		if more != nil {
			more(p)
		}
	})
	s.level(TelemetryKeep)
	return s
}

func (s *site) ruleCount(rule string) RuleCount {
	f, _, _ := s.srv.misses.file(s.srv.opt.Now())
	if f != nil {
		for _, c := range f.Rules {
			if c.Rule == rule {
				return c
			}
		}
	}
	return RuleCount{}
}

// A pattern that was let go for the place it stood in refused nothing: the
// request is forwarded and the day's record of the rule counts no match and
// no refusal.
func TestExcusedPatternIsNotCounted(t *testing.T) {
	const drive, scheme = "traversal.value-drive-c-backslash-body", "xss.javascript-scheme-query"
	form := "application/x-www-form-urlencoded"
	s := placedSite(t, nil)

	want(t, s.do(srcA, post("/form", form, []byte(`v=C%3A%5CUsers%5CMary%5CDocuments%5Cletter.docx`))), 200)
	want(t, s.do(srcA, post("/form", "application/json", []byte(`{"v":"C:\\Users\\Mary\\Documents\\letter.docx"}`))), 200)
	if c := s.ruleCount(drive); c != (RuleCount{}) {
		t.Fatalf("a drive path let through was counted: %+v", c)
	}
	want(t, s.do(srcA, get("/search?q=I%20love%20JavaScript%3A%20it%20runs%20everywhere")), 200)
	if c := s.ruleCount(scheme); c != (RuleCount{}) {
		t.Fatalf("a scheme let through as a word was counted: %+v", c)
	}
	if f, _, _ := s.srv.misses.file(s.srv.opt.Now()); f != nil && (len(f.Rules) != 0 || len(f.Likely) != 0) {
		t.Fatalf("requests that were forwarded left %+v, %+v", f.Rules, f.Likely)
	}

	// The same patterns where they are not let go are counted as before.
	want(t, s.do(srcB, get("/search?q=javascript%3Afixture()")), 403)
	if c := s.ruleCount(scheme); c != (RuleCount{scheme, 1, 1}) {
		t.Fatalf("a scheme that refused: %+v", c)
	}
}

// A pattern held back while the body is read is counted once, when it is
// judged, when all of the body is there: in a held body, and in a body too
// large to hold that arrived whole before a byte was passed on. One judged
// while more of the body is still to come is counted when a value that is
// complete and read holds the match.
func TestPatternHeldBackIsCountedOnce(t *testing.T) {
	const drive = "traversal.value-drive-c-backslash-body"
	form := "application/x-www-form-urlencoded"
	personal := `v=C%3A%5CUsers%5CMary%5CDocuments%5Cletter.docx`
	other := `v=C%3A%5CUsers%5CMary%5CDocuments%5C..%5Cletter.docx`

	s := placedSite(t, nil)
	want(t, s.do(srcA, post("/form", form, []byte(other))), 403)
	if c := s.ruleCount(drive); c != (RuleCount{drive, 1, 1}) {
		t.Fatalf("held: %+v", c)
	}
	// Twice in one body is one match of the request.
	want(t, s.do(srcB, post("/form", form, []byte(other+"&w=C%3A%5CWindows%5Cx.txt"))), 403)
	if c := s.ruleCount(drive); c != (RuleCount{drive, 2, 2}) {
		t.Fatalf("held, twice in a body: %+v", c)
	}

	s = placedSite(t, func(p *pack.Pack) { p.Site.Thresholds["hold-limit-bytes"] = 16 })
	want(t, s.do(srcA, post("/form", form, []byte(personal))), 403)
	if c := s.ruleCount(drive); c != (RuleCount{drive, 1, 1}) || s.srv.Stats.Streamed.Load() != 0 {
		t.Fatalf("over the hold limit, judged before a byte is passed on: %+v", c)
	}

	s = placedSite(t, func(p *pack.Pack) { p.Site.Thresholds["hold-source-bytes"] = 20 << 10 })
	pad := "&pad=" + strings.Repeat("a", 60000)
	want(t, s.do(srcA, post("/form", form, []byte(personal+pad))), 403)
	if c := s.ruleCount(drive); c != (RuleCount{drive, 1, 1}) || s.srv.Stats.Streamed.Load() != 0 {
		t.Fatalf("hold given up part of the way, with more of the body to come: %+v", c)
	}
}

// A match found in a body the front door is already passing on is not
// counted: the body is not split into fields, so it is not known whether a
// field that is never read holds the match. The rule acts all the same: the
// request is cut off and answered as refused.
func TestMatchInABodyPassedOnIsNotCounted(t *testing.T) {
	const drive = "traversal.value-drive-c-backslash-body"
	form := "application/x-www-form-urlencoded"
	pad := "pad=" + strings.Repeat("a", 60000)
	for what, more := range map[string]func(p *pack.Pack){
		"over the hold limit":     func(p *pack.Pack) { p.Site.Thresholds["hold-limit-bytes"] = 16 },
		"over its source's share": func(p *pack.Pack) { p.Site.Thresholds["hold-source-bytes"] = 20 << 10 },
	} {
		s := placedSite(t, more)
		want(t, s.do(srcA, post("/form", form, []byte(pad+`&v=C%3A%5CWindows%5Cx.txt`))), 403)
		if s.srv.Stats.Streamed.Load() != 1 || s.srv.Stats.Aborted.Load() != 1 {
			t.Fatalf("%s: the request was not cut off while it was passed on", what)
		}
		if c := s.ruleCount(drive); c != (RuleCount{}) {
			t.Fatalf("%s: a match in a body that was passed on was counted: %+v", what, c)
		}
		if f, _, _ := s.srv.misses.file(s.srv.opt.Now()); f != nil && len(f.Rules) != 0 {
			t.Fatalf("%s: counted %+v", what, f.Rules)
		}
	}
}
