package frontdoor

import (
	"net/netip"
	"testing"
)

// At level 0 nothing is kept of a session or of a source, also by a request
// that began before the level changed.
func TestLevelZeroKeepsNoVisitor(t *testing.T) {
	s, cookie := likelySite(t, srcA, likelyForwarded, likelyKnownFor)
	want(t, s.do(srcA, get(refusedValueQuery, cookie)), 403)
	v := s.srv.misses.visitors
	if v.sessions.len() == 0 || v.sources.len() == 0 {
		t.Fatal("nothing was kept above level 0")
	}
	s.level(TelemetryOff)
	if v.sessions.len() != 0 || v.sources.len() != 0 {
		t.Fatalf("level 0 keeps %d sessions and %d sources", v.sessions.len(), v.sources.len())
	}
	// A request that was read while the level was above 0 ends now.
	var key [32]byte
	key[0] = 1
	v.passed([][32]byte{key}, s.srv.opt.Now())
	s.srv.misses.noteRefused(refusal{src: netip.MustParseAddr(srcA), sessions: [][32]byte{key}, rule: "fixture.query-marker"}, s.srv.opt.Now())
	want(t, s.do(srcA, get("/search?q=1", cookie)), 200)
	want(t, s.do(srcA, get(refusedValueQuery, cookie)), 403)
	if v.sessions.len() != 0 || v.sources.len() != 0 {
		t.Fatalf("level 0 kept %d sessions and %d sources", v.sessions.len(), v.sources.len())
	}
	// Above 0 again, the tables fill again.
	s.level(TelemetryKeep)
	want(t, s.do(srcA, get(refusedValueQuery, cookie)), 403)
	if v.sources.len() != 1 {
		t.Fatalf("back above 0: %d sources", v.sources.len())
	}
}
