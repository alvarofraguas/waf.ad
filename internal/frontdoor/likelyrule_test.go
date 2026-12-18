package frontdoor

import (
	"strings"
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

// A request refused because the front door had no room to hold its body
// says nothing of the visitor: what was counted as likely wrong for the
// session and its source stays counted, and such a refusal before lets one
// be counted after. A body too large for the path is the visitor's own, and
// takes back what was counted as any other rule's refusal does.
func TestLikelyWrongIsNotTakenBackByAFullHold(t *testing.T) {
	const form = "application/x-www-form-urlencoded"
	var login []byte
	for _, first := range []bool{false, true} {
		s, cookie := likelySite(t, srcA, likelyForwarded, likelyKnownFor)
		login = post("/login", form, []byte("username=alice&password=x"), cookie)
		full := func() {
			t.Helper()
			if !s.srv.Hold().Reserve(s.cfg.HoldTotal) {
				t.Fatal("could not fill the hold")
			}
			want(t, s.do(srcA, login), 503)
			s.srv.Hold().Release(s.cfg.HoldTotal)
			if len(s.eventsOf(RuleUnheld)) == 0 {
				t.Fatal("the request was not refused for the hold")
			}
		}
		if first {
			full()
		}
		want(t, s.do(srcA, get(refusedValueQuery, cookie)), 403)
		s.advance(5 * time.Second)
		want(t, s.do(srcA, get(refusedValueQuery, cookie)), 403)
		if !first {
			full()
		}
		if got := s.missFile(t).Likely; len(got) != 1 {
			t.Fatalf("with a full hold first=%v: likely %+v", first, got)
		}
		// A body in a character set that is read decoded, and no room to
		// hold it: that refusal says nothing of the visitor either.
		if !s.srv.Hold().Reserve(s.cfg.HoldTotal) {
			t.Fatal("could not fill the hold")
		}
		want(t, s.do(srcA, post("/form", "text/plain; charset=utf-16", utf16le("a plain note"), cookie)), 415)
		s.srv.Hold().Release(s.cfg.HoldTotal)
		if ev := s.eventsOf(RuleCharset); len(ev) != 1 || ev[0].Detail != "unheld" {
			t.Fatalf("the request was not refused for the hold: %+v", ev)
		}
		if got := s.missFile(t).Likely; len(got) != 1 {
			t.Fatalf("after a body there was no room to read decoded, first=%v: likely %+v", first, got)
		}
		// Too large for a path that refuses a body it cannot hold.
		large := post("/login", form, []byte("username=alice&password="+strings.Repeat("x", int(s.cfg.HoldLimit)+1)), cookie)
		want(t, s.do(srcA, large), 413)
		if got := s.missFile(t).Likely; len(got) != 0 {
			t.Fatalf("after a body too large for the path: %+v", got)
		}
	}
}
