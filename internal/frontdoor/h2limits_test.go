package frontdoor

import (
	"runtime"
	"testing"
	"time"

	"web-edge-agent/internal/pack"
)

// capDetail reports whether a cap.connections event with this detail and
// source was emitted.
func (s *site) capDetail(detail, src string) bool {
	for _, ev := range s.eventsOf(RuleCapConnections) {
		if ev.Detail == detail && ev.Source == mustAddr(src) {
			return true
		}
	}
	return false
}

// S-15: one source's streams are capped across all its connections, not
// only per connection. A stream over the source's cap is refused; another
// source is still served, and a slot comes back when a stream ends.
func TestH2StreamsPerSource(t *testing.T) {
	s := newSite(t, func(p *pack.Pack) { p.Site.Thresholds["h2-streams"] = 2 }, withH2C)
	gate := make(chan struct{})
	s.web.mu.Lock()
	s.web.gate = gate
	s.web.mu.Unlock()
	perSource := h2SourceStreams * 2
	var held []*h2Client
	for len(held)*2 < perSource {
		c := s.h2connect(srcA)
		defer c.close()
		c.write(h2Req(1, true, "GET", "/a"))
		c.write(h2Req(3, true, "GET", "/b"))
		held = append(held, c)
	}
	s.web.wait(perSource)
	over := s.h2connect(srcA)
	defer over.close()
	over.write(h2Req(1, true, "GET", "/c"))
	if r := over.reply(1); r.Reset != h2RefusedStream || r.Status != 0 {
		t.Fatalf("stream over the source's cap = %+v, want REFUSED_STREAM", r)
	}
	if !s.capDetail("h2-streams-per-source", srcA) {
		t.Fatal("no cap event for the source's streams")
	}
	other := s.h2connect(srcB)
	defer other.close()
	other.write(h2Req(1, true, "GET", "/d"))
	s.web.wait(perSource + 1)
	close(gate)
	wantH2(t, other.reply(1), 200)
	for _, c := range held {
		wantH2(t, c.reply(1), 200)
		wantH2(t, c.reply(3), 200)
	}
	over.write(h2Req(3, true, "GET", "/e"))
	wantH2(t, over.reply(3), 200)
}

// S-15: all sources' streams together are capped too.
func TestH2StreamsTotal(t *testing.T) {
	s := newSite(t, func(p *pack.Pack) {
		p.Site.Thresholds["connections-total"] = 4
		p.Site.Thresholds["h2-streams"] = 100
	}, withH2C)
	gate := make(chan struct{})
	s.web.mu.Lock()
	s.web.gate = gate
	s.web.mu.Unlock()
	total := h2TotalStreams * 4
	a := s.h2connect(srcA)
	defer a.close()
	for i := 0; i < total; i++ {
		a.write(h2Req(uint32(2*i+1), true, "GET", "/a"))
	}
	s.web.wait(total)
	b := s.h2connect(srcB)
	defer b.close()
	b.write(h2Req(1, true, "GET", "/b"))
	if r := b.reply(1); r.Reset != h2RefusedStream {
		t.Fatalf("stream over the total = %+v, want REFUSED_STREAM", r)
	}
	if !s.capDetail("h2-streams-total", srcB) {
		t.Fatal("no cap event for the total of streams")
	}
	close(gate)
	for i := 0; i < total; i++ {
		wantH2(t, a.reply(uint32(2*i+1)), 200)
	}
	b.write(h2Req(3, true, "GET", "/b"))
	wantH2(t, b.reply(3), 200)
}

// S-15: a stream whose body has not begun holds no goroutine and no
// buffers. Once its body comes, it is served as before.
func TestH2StreamWaitingForItsBodyIsLazy(t *testing.T) {
	s := newSite(t, nil, withH2C)
	c := s.h2connect(srcA)
	defer c.close()
	const n = 99 // and one more: the h2-streams cap of 100
	before := runtime.NumGoroutine()
	for i := 0; i < n; i++ {
		c.write(h2Req(uint32(2*i+1), false, "POST", "/form", "content-type", "text/plain"))
	}
	// A request after them is answered, so all of them were read.
	c.write(h2Req(2*n+1, true, "GET", "/"))
	wantH2(t, c.reply(2*n+1), 200)
	if grown := runtime.NumGoroutine() - before; grown > n/4 {
		t.Fatalf("%d streams waiting for their bodies took %d goroutines", n, grown)
	}
	for i := 0; i < n; i++ {
		c.write(appendH2Frame(nil, h2Data, h2FlagEndStream, uint32(2*i+1), []byte("a=1")))
	}
	for i := 0; i < n; i++ {
		wantH2(t, c.reply(uint32(2*i+1)), 200)
	}
	// Expect: 100-continue still gets its interim answer before any body.
	c.write(h2Req(2*n+3, false, "POST", "/form", "content-type", "text/plain", "content-length", "5", "expect", "100-continue"))
	if f, _ := c.next(2*n + 3); f.Type != h2Headers {
		t.Fatalf("no interim response: %+v", f)
	}
	c.write(appendH2Frame(nil, h2Data, h2FlagEndStream, 2*n+3, []byte("hello")))
	wantH2(t, c.reply(2*n+3), 200)
}

// S-15: a body that comes slower than the minimum rate, after the grace of
// the header timeout, is refused with 408; a body that never begins is too.
func TestH2BodyMinimumRate(t *testing.T) {
	s := newSite(t, func(p *pack.Pack) { p.Site.Thresholds["header-timeout-seconds"] = 1 }, withH2C)
	c := s.h2connect(srcA)
	defer c.close()
	start := time.Now()
	c.write(h2Req(1, false, "POST", "/form", "content-type", "text/plain"))
	c.write(appendH2Frame(nil, h2Data, 0, 1, []byte("a")))
	c.write(h2Req(3, false, "POST", "/form", "content-type", "text/plain", "content-length", "10"))
	for _, id := range []uint32{1, 3} {
		if r := c.reply(id); r.Status != 408 {
			t.Fatalf("stream %d: reply %+v, want 408", id, r)
		}
	}
	if took := time.Since(start); took > 6*time.Second {
		t.Fatalf("the slow bodies were ended after %v", took)
	}
	// A body at a normal pace is unaffected.
	c.write(h2Req(5, false, "POST", "/form", "content-type", "text/plain", "content-length", "6"))
	for i := 0; i < 3; i++ {
		time.Sleep(300 * time.Millisecond)
		flags := uint8(0)
		if i == 2 {
			flags = h2FlagEndStream
		}
		c.write(appendH2Frame(nil, h2Data, flags, 5, []byte("ab")))
	}
	wantH2(t, c.reply(5), 200)
}

// S-17: WINDOW_UPDATE frames that give credit the front door has not used
// are counted against the frame budget; credit for what it sent is not.
func TestH2WindowUpdateBudget(t *testing.T) {
	s := newSite(t, nil, withH2C)
	c := s.h2connect(srcA)
	go func() {
		for i := 0; i < 2000 && c.write(appendH2Frame(nil, h2WindowUpdate, 0, 0, h2U32(1))); i++ {
		}
	}()
	if code := c.goAway(); code != h2EnhanceYourCalm {
		t.Fatalf("WINDOW_UPDATE flood: GOAWAY code = %d", code)
	}
	c.close()

	// A download whose client gives back every frame it reads, at once,
	// sends far more updates than the budget's burst and is not cut off.
	body := make([]byte, 4<<20)
	for i := range body {
		body[i] = byte('a' + i%26)
	}
	s = newSite(t, nil, withH2C)
	s.web.route("/big", canned("200 OK", string(body)))
	c = s.h2connect(srcA, h2Setting{h2SetInitialWindow, 4096})
	defer c.close()
	c.write(h2Req(1, true, "GET", "/big"))
	got, updates := 0, 0
	for {
		f, ok := c.next(1)
		if !ok {
			t.Fatalf("the connection ended after %d bytes and %d updates", got, updates)
		}
		if f.Type == h2RSTStream {
			t.Fatalf("stream reset after %d bytes", got)
		}
		if f.Type == h2Data && len(f.Data) > 0 {
			got += len(f.Data)
			inc := h2U32(uint32(len(f.Data)))
			c.write(append(appendH2Frame(nil, h2WindowUpdate, 0, 0, inc), appendH2Frame(nil, h2WindowUpdate, 0, 1, inc)...))
			updates += 2
		}
		if f.has(h2FlagEndStream) {
			break
		}
	}
	if got != len(body) || updates <= h2BudgetBurst {
		t.Fatalf("downloaded %d of %d bytes with %d updates", got, len(body), updates)
	}
}

// S-17: a connection WINDOW_UPDATE wakes only the streams waiting for the
// connection's window, not every stream on the connection.
func TestH2WindowUpdateWakesOnlyWaiters(t *testing.T) {
	s := newSite(t, nil, withH2C)
	c := s.h2connect(srcA)
	defer c.close()
	const n = 20
	for i := 0; i < n; i++ {
		id := uint32(2*i + 1)
		c.write(h2Req(id, false, "POST", "/form", "content-type", "text/plain", "content-length", "10"))
		c.write(appendH2Frame(nil, h2Data, 0, id, []byte("abcde")))
	}
	time.Sleep(300 * time.Millisecond) // the streams are waiting for the rest
	before := h2Wakes.Load()
	for i := 0; i < 100; i++ {
		c.write(appendH2Frame(nil, h2WindowUpdate, 0, 0, h2U32(1)))
	}
	c.write(appendH2Frame(nil, h2Ping, 0, 0, []byte("fixture!")))
	for {
		f, ok := c.next(0)
		if !ok || (f.Type == h2Ping && f.has(h2FlagAck)) {
			break
		}
	}
	if woke := h2Wakes.Load() - before; woke > n {
		t.Fatalf("100 connection updates woke streams %d times", woke)
	}
	for i := 0; i < n; i++ {
		id := uint32(2*i + 1)
		c.write(appendH2Frame(nil, h2Data, h2FlagEndStream, id, []byte("fghij")))
		wantH2(t, c.reply(id), 200)
	}
}
