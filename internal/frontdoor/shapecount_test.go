package frontdoor

import (
	"testing"

	"web-edge-agent/internal/pack"
)

// A shape rule of a value is counted where it matched, in the path as in the
// query, and once for a request whatever the places it matched in.
func TestShapeRuleCountedWhereItMatched(t *testing.T) {
	s := missSite(t, TelemetryKeep)
	want(t, s.do(srcA, get("/docs/REPORT~1.DOC")), 403)
	if c := s.ruleCount(RuleShortName); c != (RuleCount{RuleShortName, 1, 1}) {
		t.Fatalf("in the path: %+v", c)
	}
	if d := s.lastDetail(t, RuleShortName); d != "path" {
		t.Fatalf("the place of a match in the path: %q", d)
	}
	want(t, s.do(srcB, get("/search?file=docs/REPORT~1.DOC")), 403)
	if c := s.ruleCount(RuleShortName); c != (RuleCount{RuleShortName, 2, 2}) {
		t.Fatalf("in the query: %+v", c)
	}
	want(t, s.do(srcC, get("/docs/REPORT~1.DOC?file=docs/REPORT~1.DOC")), 403)
	if c := s.ruleCount(RuleShortName); c != (RuleCount{RuleShortName, 3, 3}) {
		t.Fatalf("in the path and the query of one request: %+v", c)
	}

	// A rule that is excepted on a path refuses nothing there and is judged
	// in the head and in the body: one request, one count.
	s = newSite(t, func(p *pack.Pack) {
		p.Site.Allowlists["except:"+RuleShortName] = []string{"/form"}
	})
	s.level(TelemetryKeep)
	want(t, s.do(srcA, post("/form?file=docs/REPORT~1.DOC", "application/x-www-form-urlencoded", []byte("file=docs/REPORT~1.DOC"))), 200)
	if c := s.ruleCount(RuleShortName); c != (RuleCount{RuleShortName, 1, 0}) {
		t.Fatalf("in the query and the body of one request: %+v", c)
	}
}
