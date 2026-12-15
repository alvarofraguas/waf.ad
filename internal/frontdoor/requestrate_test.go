package frontdoor

import (
	"net/netip"
	"testing"
	"time"

	"web-edge-agent/internal/pack"
)

// Section 9: one source may send the site's number of requests in the
// request window. The next ones are answered 429 until the window ends; the
// window is reported once; another source and a trusted network are not
// affected; 0 turns the limit off.
func TestRequestRatePerSource(t *testing.T) {
	s := newSite(t, func(p *pack.Pack) {
		p.Site.Thresholds["source-rate-requests"] = 3
		p.Site.Thresholds["source-rate-seconds"] = 10
		p.Site.TrustedNetworks = []netip.Prefix{netip.MustParsePrefix("198.51.100.0/24")}
	})
	for i := 0; i < 3; i++ {
		want(t, s.do(srcA, get("/")), 200)
	}
	before := len(s.web.got())
	want(t, s.do(srcA, get("/")), 429)
	want(t, s.do(srcA, get("/other")), 429)
	if len(s.web.got()) != before {
		t.Fatal("a request over the limit reached the web server")
	}
	if n := s.count(RuleCapRequests); n != 1 {
		t.Fatalf("%d reports of one window", n)
	}
	want(t, s.do(srcB, get("/")), 200)
	for i := 0; i < 6; i++ {
		want(t, s.do("198.51.100.20", get("/")), 200)
	}
	// A later window starts the count again, and is reported again once the
	// duplicate window of the first report is over.
	s.advance(61 * time.Second)
	for i := 0; i < 3; i++ {
		want(t, s.do(srcA, get("/")), 200)
	}
	want(t, s.do(srcA, get("/")), 429)
	if n := s.count(RuleCapRequests); n != 2 {
		t.Fatalf("%d reports of two windows", n)
	}

	off := newSite(t, func(p *pack.Pack) { p.Site.Thresholds["source-rate-requests"] = 0 })
	for i := 0; i < 20; i++ {
		want(t, off.do(srcA, get("/")), 200)
	}
}

// The count is fixed memory: a source that is counting is kept when the
// table is full, and a source the table cannot hold is not limited.
func TestRequestRateTable(t *testing.T) {
	cfg := &Config{RateRequests: 2, RateSeconds: 10, LongRateSeconds: 600, NewConnsPerSec: 1, ConnsPerSource: 1, ConnsTotal: 1}
	c := NewCaps()
	now := time.Unix(1_800_000_000, 0)
	a := netip.MustParseAddr("203.0.113.7")
	for i := 0; i < 2; i++ {
		if over, _, _ := c.Request(cfg, a, now); over {
			t.Fatal("under the limit")
		}
	}
	if over, first, _ := c.Request(cfg, a, now); !over || !first {
		t.Fatal("the request that crossed the limit")
	}
	if over, first, _ := c.Request(cfg, a, now.Add(time.Second)); !over || first {
		t.Fatal("a later request of the same window")
	}
	// An IPv6 source is counted by its /64.
	for i, addr := range []string{"2001:db8::1", "2001:db8::2", "2001:db8::3"} {
		if over, _, _ := c.Request(cfg, netip.MustParseAddr(addr), now); over != (i == 2) {
			t.Fatalf("%s: over=%v", addr, over)
		}
	}
	for i := 0; len(c.sources) < maxSources; i++ {
		c.Request(cfg, netip.AddrFrom4([4]byte{10, byte(i >> 16), byte(i >> 8), byte(i)}), now)
	}
	if over, _, _ := c.Request(cfg, netip.MustParseAddr("192.0.2.200"), now.Add(2*time.Second)); over {
		t.Fatal("a source the full table does not hold was limited")
	}
	if over, _, _ := c.Request(cfg, a, now.Add(2*time.Second)); !over {
		t.Fatal("a counting source was dropped from the full table")
	}
	if len(c.sources) > maxSources {
		t.Fatalf("%d sources", len(c.sources))
	}
}

// A source that stays under the short limit is still bounded by the long
// window: once its allowance is used up it is held to the steady rate the
// allowance refills at, it is reported once in the window, and 0 turns the
// limit off.
func TestRequestRateLongWindow(t *testing.T) {
	s := newSite(t, func(p *pack.Pack) {
		p.Site.Thresholds["source-rate-requests"] = 3
		p.Site.Thresholds["source-rate-seconds"] = 10
		p.Site.Thresholds["source-long-rate-requests"] = 6
		p.Site.Thresholds["source-long-rate-seconds"] = 600
	})
	// Three short windows of two requests each: never over the short limit.
	for w := 0; w < 3; w++ {
		for i := 0; i < 2; i++ {
			want(t, s.do(srcA, get("/")), 200)
		}
		s.advance(11 * time.Second)
	}
	before := len(s.web.got())
	want(t, s.do(srcA, get("/")), 429)
	s.advance(11 * time.Second)
	want(t, s.do(srcA, get("/")), 429)
	if len(s.web.got()) != before {
		t.Fatal("a request over the long limit reached the web server")
	}
	want(t, s.do(srcB, get("/")), 200)
	// Six in 600 seconds is one in 100: after 100 seconds one request
	// passes and the next does not.
	s.advance(100 * time.Second)
	want(t, s.do(srcA, get("/")), 200)
	want(t, s.do(srcA, get("/")), 429)
	if n := s.count(RuleCapRequests); n != 1 {
		t.Fatalf("%d reports of one long window", n)
	}
	// Left alone for the whole window, the source has its allowance back.
	s.advance(600 * time.Second)
	for i := 0; i < 3; i++ {
		want(t, s.do(srcA, get("/")), 200)
	}

	off := newSite(t, func(p *pack.Pack) {
		p.Site.Thresholds["source-rate-requests"] = 0
		p.Site.Thresholds["source-long-rate-requests"] = 0
	})
	for i := 0; i < 20; i++ {
		want(t, off.do(srcA, get("/")), 200)
	}

	c := NewCaps()
	cfg := &Config{RateRequests: 100, RateSeconds: 10, LongRateRequests: 2, LongRateSeconds: 600}
	now := time.Unix(1_800_000_000, 0)
	a := netip.MustParseAddr("203.0.113.7")
	c.Request(cfg, a, now)
	c.Request(cfg, a, now)
	if over, first, long := c.Request(cfg, a, now.Add(30*time.Second)); !over || !first || !long {
		t.Fatalf("the request that used the allowance up: over=%v first=%v long=%v", over, first, long)
	}
	if over, first, long := c.Request(cfg, a, now.Add(299*time.Second)); !over || first || !long {
		t.Fatal("a request the refill does not cover yet")
	}
	if over, _, _ := c.Request(cfg, a, now.Add(301*time.Second)); over {
		t.Fatal("a request the refill covers")
	}
	if over, first, _ := c.Request(cfg, a, now.Add(301*time.Second)); !over || first {
		t.Fatal("the request after it, in the same second")
	}
	c.Request(cfg, a, now.Add(631*time.Second))
	if over, first, long := c.Request(cfg, a, now.Add(631*time.Second)); !over || !first || !long {
		t.Fatal("still over a window later: reported again")
	}
	// A source left alone until its allowance is whole is dropped from a
	// full table like any idle one.
	if s := c.sources[sourceKey(a)]; s.longFullAt <= now.Add(631*time.Second).Unix() || s.longFullAt > now.Add(1232*time.Second).Unix() {
		t.Fatalf("the allowance is whole at %d", s.longFullAt-now.Unix())
	}
}
