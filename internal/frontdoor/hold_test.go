package frontdoor

import (
	"bytes"
	"io"
	"net/http"
	"strconv"
	"testing"
	"time"

	"web-edge-agent/internal/pack"
)

// postHead is the head of a POST whose body is sent separately.
func postHead(path string, length int) []byte {
	return []byte("POST " + path + " HTTP/1.1\r\nHost: www.fixture.example\r\n" +
		"Content-Type: application/x-www-form-urlencoded\r\nContent-Length: " + strconv.Itoa(length) + "\r\n\r\n")
}

// waitFor polls cond for up to ten seconds.
func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(time.Millisecond)
	}
}

// readReply reads one response on a client connection.
func (c *client) readReply() reply {
	c.conn.SetReadDeadline(time.Now().Add(10 * time.Second))
	resp, err := http.ReadResponse(c.br, nil)
	if err != nil {
		return reply{Err: err}
	}
	body, err := io.ReadAll(resp.Body)
	resp.Body.Close()
	return reply{Status: resp.StatusCode, Header: resp.Header, Body: string(body), Err: err}
}

// Review S-08: a Content-Length is a claim. The hold is taken as the bytes
// arrive, not for the whole claimed length.
func TestHoldTakenAsBytesArrive(t *testing.T) {
	s := newSite(t, nil)
	c := s.connect(srcA)
	defer c.close()
	go c.conn.Write(append(postHead("/form", 60000), bytes.Repeat([]byte("a"), 100)...))
	waitFor(t, "the first bytes to be held", func() bool { return s.srv.Hold().Used() > 0 })
	if used := s.srv.Hold().Used(); used > 16<<10 {
		t.Fatalf("100 bytes of a body claiming 60000 hold %d bytes", used)
	}
}

// Review S-08: one source takes only its share of the hold; another source
// still has its bodies held and read.
func TestHoldSourceShare(t *testing.T) {
	s := newSite(t, func(p *pack.Pack) { p.Site.Thresholds["hold-source-bytes"] = 32 << 10 })
	slow := s.connect(srcA)
	defer slow.close()
	go slow.conn.Write(append(postHead("/form", 60000), bytes.Repeat([]byte("a"), 30000)...))
	waitFor(t, "source A to hold its share", func() bool { return s.srv.Hold().HeldBy(mustAddr(srcA)) >= 30000 })

	body := bytes.Repeat([]byte("b"), 10000)
	want(t, s.do(srcA, post("/form", "application/x-www-form-urlencoded", body)), 200)
	if s.srv.Stats.Streamed.Load() != 1 {
		t.Fatal("a source over its share still had a body held")
	}
	want(t, s.do(srcB, post("/form", "application/x-www-form-urlencoded", body)), 200)
	if s.srv.Stats.Streamed.Load() != 1 {
		t.Fatal("another source's body was not held while one source held its share")
	}
	// On a login path, a source over its share is refused, not streamed.
	want(t, s.do(srcA, post("/login", "application/x-www-form-urlencoded", []byte("username=alice&password=x"))), 503)
}

// Review S-08: a body still arriving after hold-seconds gives its hold back:
// it is streamed, or refused on a path that refuses bodies it cannot hold.
func TestHoldDeadline(t *testing.T) {
	s := newSite(t, nil)
	body := bytes.Repeat([]byte("c"), 20000)

	c := s.connect(srcA)
	go c.conn.Write(append(postHead("/form", len(body)), body[:5000]...))
	waitFor(t, "the first bytes to be held", func() bool { return s.srv.Hold().Used() > 0 })
	s.advance(31 * time.Second)
	go c.conn.Write(body[5000:])
	want(t, c.readReply(), 200)
	c.close()
	if got := s.web.got(); len(got) != 1 || !bytes.Equal(got[0].Body, body) {
		t.Fatal("a slow body was not streamed whole")
	}
	if s.srv.Stats.Streamed.Load() != 1 || s.srv.Hold().Used() != 0 {
		t.Fatalf("streamed=%d held=%d", s.srv.Stats.Streamed.Load(), s.srv.Hold().Used())
	}

	login := s.connect(srcB)
	go login.conn.Write(append(postHead("/login", len(body)), body[:5000]...))
	waitFor(t, "the first bytes to be held", func() bool { return s.srv.Hold().Used() > 0 })
	s.advance(31 * time.Second)
	go login.conn.Write(body[5000:])
	want(t, login.readReply(), 408)
	login.close()
	if len(s.web.got()) != 1 {
		t.Fatal("a login body past its deadline reached the web server")
	}
	if ev, ok := s.event(RuleUnheld); !ok || ev.Detail != "slow" {
		t.Fatalf("body.unheld = %+v, %v", ev, ok)
	}
}

// Review S-08: a path whose body the front door reads for more than patterns
// (login, forbidden fields) refuses a body it cannot hold by default; the
// site may let such bodies stream; a path marked upload always streams.
func TestCheckedPathsRefuseUnheldBodies(t *testing.T) {
	s := newSite(t, func(p *pack.Pack) {
		p.Site.Allowlists["forbidden-fields:/profile"] = []string{"is_admin"}
		p.Site.PathMarks["/import"] = []string{MarkUpload}
		p.Site.Allowlists["forbidden-fields:/import"] = []string{"is_admin"}
	})
	large := bytes.Repeat([]byte("d"), 70000) // over the 64 KiB hold limit
	form := "application/x-www-form-urlencoded"
	want(t, s.do(srcA, post("/login", form, large)), 413)
	want(t, s.do(srcA, post("/profile", form, large)), 413)
	if n := len(s.web.got()); n != 0 {
		t.Fatalf("%d unread bodies reached the web server on checked paths", n)
	}
	want(t, s.do(srcA, post("/import", form, large)), 200)
	want(t, s.do(srcA, post("/other", form, large)), 200)

	if !s.srv.Hold().Reserve(s.cfg.HoldTotal) {
		t.Fatal("could not fill the hold")
	}
	want(t, s.do(srcA, post("/login", form, []byte("username=alice&password=x"))), 503)
	s.srv.Hold().Release(s.cfg.HoldTotal)

	// Room for the body but not for the copy its fields are read into
	// (review S-14): the body goes on unread, or is refused on a checked
	// path, and a pattern found at its end is still refused.
	if !s.srv.Hold().Reserve(s.cfg.HoldTotal - 32<<10) {
		t.Fatal("could not fill the hold")
	}
	body := bytes.Repeat([]byte("e"), 20000)
	streamed := s.srv.Stats.Streamed.Load()
	want(t, s.do(srcA, post("/other", form, body)), 200)
	if s.srv.Stats.Streamed.Load() != streamed+1 {
		t.Fatal("a body whose fields could not be read was not counted as unheld")
	}
	want(t, s.do(srcA, post("/profile", form, body)), 503)
	want(t, s.do(srcA, post("/other", form, append(body, "&a=fixture marker <body%3e"...))), 403)
	s.srv.Hold().Release(s.cfg.HoldTotal - 32<<10)

	relaxed := newSite(t, func(p *pack.Pack) { p.Site.Thresholds["refuse-unheld-checked"] = 0 })
	want(t, relaxed.do(srcA, post("/login", form, large)), 200)
}
