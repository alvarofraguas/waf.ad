package frontdoor

import (
	"testing"
	"time"
)

// The rule a refusal is counted for is the rule that refused: a rule that
// only reported the same request, after the one that refused it, changes
// nothing of what is counted.
func TestLikelyWrongNamesTheRuleThatRefused(t *testing.T) {
	// A request a pattern refuses for a value, on a path a shape rule
	// reports and lets through.
	const reported = "/(S(abc))/search"
	s, cookie := likelySite(t, srcA, likelyForwarded, likelyKnownFor)
	want(t, s.do(srcB, get(reported+"?q=1")), 200)
	if len(s.eventsOf(RulePathCookieless)) == 0 {
		t.Fatal("the path is reported by no rule")
	}
	want(t, s.do(srcA, get(reported+"?q=fixture%20marker%3Dquery", cookie)), 403)
	s.advance(5 * time.Second)
	want(t, s.do(srcA, get(reported+"?q=fixture%20marker%3Dquery", cookie)), 403)
	got := s.missFile(t).Likely
	if len(got) != 1 || got[0].Rule != "fixture.query-marker" || got[0].Where != "query" {
		t.Fatalf("likely: %+v", got)
	}
}

// Every refusal that a rule made counts against its session and its source,
// whatever status answers it: a refusal for the character set of a body
// takes back what was counted, as any other rule's does.
func TestLikelyWrongCountsARefusalOfAnyStatus(t *testing.T) {
	s, cookie := likelySite(t, srcA, likelyForwarded, likelyKnownFor)
	want(t, s.do(srcA, get(refusedValueQuery, cookie)), 403)
	s.advance(5 * time.Second)
	want(t, s.do(srcA, get(refusedValueQuery, cookie)), 403)
	if got := s.missFile(t).Likely; len(got) != 1 {
		t.Fatalf("likely: %+v", got)
	}
	want(t, s.do(srcA, post("/form", "text/plain; charset=fixture-unread", []byte("a=1"))), 415)
	if got := s.missFile(t).Likely; len(got) != 0 {
		t.Fatalf("after a rule refused the source with another status: %+v", got)
	}
	// And one that came first lets nothing be counted.
	s, cookie = likelySite(t, srcA, likelyForwarded, likelyKnownFor)
	want(t, s.do(srcA, post("/form", "text/plain; charset=fixture-unread", []byte("a=1"), cookie)), 415)
	want(t, s.do(srcA, get(refusedValueQuery, cookie)), 403)
	s.advance(5 * time.Second)
	want(t, s.do(srcA, get(refusedValueQuery, cookie)), 403)
	if got := s.missFile(t).Likely; len(got) != 0 {
		t.Fatalf("after a refusal of another status before: %+v", got)
	}
}
