package frontdoor

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	cases "web-edge-agent/internal/case"
	"web-edge-agent/internal/pack"
)

// WEA-040: a streamed response reaches the client as the web server sends
// it, a long response is not cut, a stalled client is still dropped, one
// fault or one failed accept does not end the front door, and the site has a
// total connection limit.

// scripted replaces the fixture web server: script runs once per web server
// connection, after the request head was read from it.
func scripted(script func(c net.Conn)) func(*Options) {
	return func(o *Options) {
		o.Dial = func(netip.AddrPort) (net.Conn, error) {
			front, back := net.Pipe()
			go func() {
				defer back.Close()
				if _, err := http.ReadRequest(bufio.NewReader(back)); err != nil {
					return
				}
				script(back)
			}()
			return front, nil
		}
	}
}

const (
	eventHead = "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nCache-Control: no-cache\r\n\r\n"
	eventOne  = "data: fixture event one\n\n"
)

// The head, and then one event, each reach the client within 500 ms of the
// web server sending it, while the response stays open.
func TestStreamedEventIsFlushed(t *testing.T) {
	// headSeen: the client has the head. release: the response may end.
	events := func(headSeen, release chan struct{}) func(*Options) {
		return scripted(func(c net.Conn) {
			if _, err := io.WriteString(c, eventHead); err != nil {
				return
			}
			<-headSeen
			if _, err := io.WriteString(c, eventOne); err != nil {
				return
			}
			<-release
		})
	}

	t.Run("HTTP/1.1", func(t *testing.T) {
		headSeen, release := make(chan struct{}), make(chan struct{})
		s := newSite(t, nil, events(headSeen, release))
		c := s.connect(srcA)
		defer c.close()
		go c.conn.Write(get("/events"))
		c.conn.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
		resp, err := http.ReadResponse(c.br, nil)
		if err != nil {
			t.Fatalf("the head did not arrive while the response was open: %v", err)
		}
		if resp.StatusCode != 200 || resp.Header.Get("Content-Type") != "text/event-stream" {
			t.Fatalf("head = %d %v", resp.StatusCode, resp.Header)
		}
		close(headSeen)
		c.conn.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
		got := make([]byte, len(eventOne))
		if _, err := io.ReadFull(resp.Body, got); err != nil || string(got) != eventOne {
			t.Fatalf("the event did not arrive while the response was open: %q, %v", got, err)
		}
		// The response was open all along, and ends when the web server
		// ends it.
		close(release)
		c.conn.SetReadDeadline(time.Now().Add(10 * time.Second))
		if rest, err := io.ReadAll(resp.Body); err != nil || len(rest) != 0 {
			t.Fatalf("end of the stream: %q, %v", rest, err)
		}
	})

	t.Run("HTTP/2", func(t *testing.T) {
		headSeen, release := make(chan struct{}), make(chan struct{})
		s := newSite(t, nil, withH2C, events(headSeen, release))
		c := s.h2connect(srcA)
		defer c.close()
		c.write(h2Req(1, true, "GET", "/events"))
		within := func(what string, typ uint8) h2Frame {
			t.Helper()
			select {
			case f := <-c.stream(1):
				if f.Type != typ || f.has(h2FlagEndStream) {
					t.Fatalf("%s: frame %+v", what, f)
				}
				return f
			case <-time.After(500 * time.Millisecond):
				t.Fatalf("%s did not arrive while the response was open", what)
			}
			return h2Frame{}
		}
		within("the head", h2Headers)
		close(headSeen)
		if f := within("the event", h2Data); string(f.Data) != eventOne {
			t.Fatalf("event = %q", f.Data)
		}
		close(release)
		if r := c.reply(1); !r.Ended || r.Body != "" {
			t.Fatalf("end of the stream: %+v", r)
		}
	})
}

// A response that takes longer than the timeout, delivered in pieces that
// each arrive well inside it, arrives whole: the clocks bound one wait, not
// the response.
func TestSlowDownloadNotCut(t *testing.T) {
	const pieces, each, gap = 12, 1 << 10, 60 * time.Millisecond
	var body strings.Builder
	for i := 0; i < pieces; i++ {
		body.WriteString(strings.Repeat(string(rune('a'+i)), each))
	}
	slow := scripted(func(c net.Conn) {
		if _, err := fmt.Fprintf(c, "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: %d\r\n\r\n", pieces*each); err != nil {
			return
		}
		for i := 0; i < pieces; i++ {
			time.Sleep(gap)
			if _, err := io.WriteString(c, body.String()[i*each:(i+1)*each]); err != nil {
				return
			}
		}
		io.Copy(io.Discard, c) // the front door closes when it has finished
	})
	short := func(o *Options) { o.BackendTimeout = 300 * time.Millisecond }

	t.Run("HTTP/1.1", func(t *testing.T) {
		s := newSite(t, nil, slow, short)
		start := time.Now()
		r := s.do(srcA, get("/download"))
		if r.Err != nil || r.Status != 200 || r.Body != body.String() {
			t.Fatalf("after %v: status %d, %d of %d bytes, %v", time.Since(start), r.Status, len(r.Body), body.Len(), r.Err)
		}
		if took := time.Since(start); took < 2*300*time.Millisecond {
			t.Fatalf("the response took %v: it does not outlast the timeout", took)
		}
	})
	t.Run("HTTP/2", func(t *testing.T) {
		s := newSite(t, nil, withH2C, slow, short)
		c := s.h2connect(srcA)
		defer c.close()
		c.write(h2Req(1, true, "GET", "/download"))
		if r := c.reply(1); r.Status != 200 || !r.Ended || r.Body != body.String() {
			t.Fatalf("status %d, ended %v, reset %d, %d of %d bytes", r.Status, r.Ended, r.Reset, len(r.Body), body.Len())
		}
	})
}

// The deadline still protects against a reader that stalls: a client that
// stops reading is dropped one write timeout later, and the web server
// connection that was working for it is closed.
func TestStalledClientIsDropped(t *testing.T) {
	const timeout = 300 * time.Millisecond
	dropped := make(chan struct{})
	s := newSite(t, nil, func(o *Options) { o.WriteTimeout = timeout }, scripted(func(c net.Conn) {
		defer close(dropped)
		if _, err := io.WriteString(c, "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: 67108864\r\n\r\n"); err != nil {
			return
		}
		block := bytes.Repeat([]byte("fixture "), 4<<10)
		for {
			c.SetWriteDeadline(time.Now().Add(10 * time.Second))
			if _, err := c.Write(block); err != nil {
				return
			}
		}
	}))
	c := s.connect(srcA)
	start := time.Now()
	go c.conn.Write(get("/download"))
	// The client reads the head and a little of the body, then nothing.
	c.conn.SetReadDeadline(time.Now().Add(10 * time.Second))
	resp, err := http.ReadResponse(c.br, nil)
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("head: %v", err)
	}
	if _, err := io.ReadFull(resp.Body, make([]byte, 100)); err != nil {
		t.Fatal(err)
	}
	stalled := time.Now()
	for name, ch := range map[string]chan struct{}{"the web server connection": dropped, "the client connection": c.done} {
		select {
		case <-ch:
		case <-time.After(10 * timeout):
			t.Fatalf("%s was still open %v after the client stopped reading", name, time.Since(stalled))
		}
	}
	if waited := time.Since(stalled); waited < timeout-50*time.Millisecond {
		t.Fatalf("dropped after %v, before the write timeout of %v", waited, timeout)
	}
	if time.Since(start) > 10*timeout {
		t.Fatalf("dropped only after %v", time.Since(start))
	}
	c.close()
}

// A fault while one request is served ends that connection only. A request
// in progress on another connection completes; a counter, one hit and one
// log entry record the fault; the connection's cap slot is given back.
func TestPanicInOneConnectionIsContained(t *testing.T) {
	var logMu sync.Mutex
	var log bytes.Buffer
	logged := func() string {
		logMu.Lock()
		defer logMu.Unlock()
		return log.String()
	}
	s := newSite(t, nil, withH2C, func(o *Options) {
		o.FaultLog = writerFunc(func(p []byte) (int, error) {
			logMu.Lock()
			defer logMu.Unlock()
			return log.Write(p)
		})
	})
	s.srv.hookRequest = func(req *Request) {
		if req.Path == "/fault" {
			var list []int
			_ = list[len(req.Path)] // an index out of range, as a parser bug would be
		}
	}
	open := func() int {
		s.srv.caps.mu.Lock()
		defer s.srv.caps.mu.Unlock()
		return s.srv.caps.total
	}

	// The second connection is opened first and its request is waiting at
	// the web server when the fault happens.
	gate := make(chan struct{})
	s.web.mu.Lock()
	s.web.gate = gate
	s.web.mu.Unlock()
	other := s.connect(srcB)
	answer := make(chan reply, 1)
	go func() { answer <- other.send(get("/page")) }()
	if got := s.web.wait(1); len(got) != 1 {
		t.Fatal("the other request did not reach the web server")
	}

	faulty := s.connect(srcA)
	if r := faulty.send(get("/fault")); r.Err == nil {
		t.Fatalf("the faulted request was answered: %d", r.Status)
	}
	select {
	case <-faulty.done:
	case <-time.After(10 * time.Second):
		t.Fatal("the faulted connection was not ended")
	}
	if n := s.srv.Stats.Panics.Load(); n != 1 {
		t.Fatalf("panics counted = %d", n)
	}
	ev, ok := s.event(RulePanic)
	if !ok || s.count(RulePanic) != 1 || ev.Action != cases.AlertOnly || ev.Source != mustAddr(srcA) ||
		!strings.HasPrefix(ev.Detail, "resilience_test.go:") {
		t.Fatalf("events = %v, the fault's = %+v", s.rules(), ev)
	}
	if text := logged(); strings.Count(text, "frontdoor: fault at resilience_test.go:") != 1 ||
		!strings.Contains(text, "index out of range") || !strings.Contains(text, "goroutine ") || strings.Contains(text, "/fault") {
		t.Fatalf("fault log = %q", text)
	}
	if n := open(); n != 1 {
		t.Fatalf("%d connections counted open; only the other one is", n)
	}

	close(gate)
	select {
	case r := <-answer:
		want(t, r, 200)
	case <-time.After(10 * time.Second):
		t.Fatal("the other connection's request did not complete")
	}
	// And the same connection serves another request.
	want(t, other.send(get("/page")), 200)
	other.close()
	faulty.close()

	// HTTP/2: a fault in one stream ends that client connection and no
	// other. A second entry inside the minute is counted and not logged.
	h := s.h2connect(srcA)
	h.write(h2Req(1, true, "GET", "/fault"))
	if r := h.reply(1); r.Status != 0 {
		t.Fatalf("the faulted stream was answered: %+v", r)
	}
	select {
	case <-h.done:
	case <-time.After(10 * time.Second):
		t.Fatal("the faulted HTTP/2 connection was not ended")
	}
	h.close()
	if n := s.srv.Stats.Panics.Load(); n != 2 {
		t.Fatalf("panics counted = %d", n)
	}
	if text := logged(); strings.Count(text, "frontdoor: fault at ") != 1 {
		t.Fatalf("the fault log is not rate limited: %q", text)
	}
	if n := open(); n != 0 {
		t.Fatalf("%d connections counted open after all closed", n)
	}
	want(t, s.do(srcA, get("/page")), 200)
}

type writerFunc func([]byte) (int, error)

func (f writerFunc) Write(p []byte) (int, error) { return f(p) }

// scriptedListener returns its errors, then its connections, then waits for
// Close.
type scriptedListener struct {
	mu     sync.Mutex
	errs   []error
	conns  []net.Conn
	closed chan struct{}
}

func (l *scriptedListener) Accept() (net.Conn, error) {
	l.mu.Lock()
	if len(l.errs) > 0 {
		err := l.errs[0]
		l.errs = l.errs[1:]
		l.mu.Unlock()
		return nil, err
	}
	if len(l.conns) > 0 {
		c := l.conns[0]
		l.conns = l.conns[1:]
		l.mu.Unlock()
		return c, nil
	}
	l.mu.Unlock()
	<-l.closed
	return nil, net.ErrClosed
}

func (l *scriptedListener) Close() error   { close(l.closed); return nil }
func (l *scriptedListener) Addr() net.Addr { return &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 80} }

// An accept that fails for want of a descriptor is tried again: Serve does
// not return, and the connection that follows is served.
func TestAcceptRetriesTemporaryErrors(t *testing.T) {
	s := newSite(t, nil)
	noDescriptor := &net.OpError{Op: "accept", Net: "tcp", Err: os.NewSyscallError("accept", syscall.EMFILE)}
	near, far := net.Pipe()
	l := &scriptedListener{
		errs:   []error{noDescriptor, noDescriptor, noDescriptor},
		conns:  []net.Conn{addrConn{far, &net.TCPAddr{IP: net.ParseIP(srcA), Port: 40000}}},
		closed: make(chan struct{}),
	}
	served := make(chan error, 1)
	go func() { served <- s.srv.Serve(l) }()

	go near.Write(get("/page"))
	near.SetReadDeadline(time.Now().Add(10 * time.Second))
	resp, err := http.ReadResponse(bufio.NewReader(near), nil)
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("the connection after the failed accepts was not served: %v", err)
	}
	near.Close()
	select {
	case err := <-served:
		t.Fatalf("Serve returned: %v", err)
	default:
	}
	if n := s.srv.Stats.AcceptRetries.Load(); n != 3 {
		t.Fatalf("accept retries = %d", n)
	}
	// One hit for the three: the duplicate window makes them one record.
	if ev, ok := s.event(RuleAccept); !ok || s.count(RuleAccept) != 1 || ev.Action != cases.AlertOnly || ev.Source.IsValid() || ev.Detail != syscall.EMFILE.Error() {
		t.Fatalf("events = %v, %+v", s.rules(), ev)
	}
	l.Close()
	select {
	case err := <-served:
		if !errors.Is(err, net.ErrClosed) {
			t.Fatalf("Serve after Close: %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("Serve did not return when the listener closed")
	}

	for _, e := range []syscall.Errno{syscall.EMFILE, syscall.ENFILE, syscall.ECONNABORTED, syscall.ENOBUFS} {
		if !temporaryAccept(&net.OpError{Op: "accept", Err: os.NewSyscallError("accept", e)}) {
			t.Errorf("%v is not tried again", e)
		}
	}
	// Any other error still ends Serve.
	broken := errors.New("fixture: the listener is gone")
	r := newSite(t, nil)
	if err := r.srv.Serve(&scriptedListener{errs: []error{broken}, closed: make(chan struct{})}); err != broken {
		t.Fatalf("Serve = %v", err)
	}
}

// At the total limit the next connection is answered 503, whatever its
// source; a trusted hop is still admitted; a closed connection gives its
// place back.
func TestTotalConnectionLimit(t *testing.T) {
	const limit = 100
	s := newSite(t, func(p *pack.Pack) {
		p.Site.Thresholds["connections-total"] = limit
		p.Site.TrustedHops = mustPrefixes("198.51.100.0/24")
	})
	open := func() int {
		s.srv.caps.mu.Lock()
		defer s.srv.caps.mu.Unlock()
		return s.srv.caps.total
	}
	settle := func(n int) {
		t.Helper()
		for deadline := time.Now().Add(10 * time.Second); open() != n; time.Sleep(time.Millisecond) {
			if time.Now().After(deadline) {
				t.Fatalf("%d connections counted open, want %d", open(), n)
			}
		}
	}
	// 100 idle connections from 100 sources: none is near its own cap.
	idle := make([]*client, limit)
	for i := range idle {
		idle[i] = s.connect(fmt.Sprintf("192.0.2.%d", i+1))
	}
	settle(limit)

	r := s.do(srcA, get("/page"))
	if r.Err != nil || r.Status != 503 || r.Header.Get("Retry-After") == "" {
		t.Fatalf("connection over the total limit: %+v", r)
	}
	if len(s.web.got()) != 0 {
		t.Fatal("a request over the limit reached the web server")
	}
	ev, ok := s.event(RuleCapTotal)
	if !ok || ev.Action != cases.Reject || ev.Source.IsValid() || ev.Detail != "limit=100" || s.srv.Stats.Refused.Load() != 1 {
		t.Fatalf("events = %v, %+v, refused = %d", s.rules(), ev, s.srv.Stats.Refused.Load())
	}
	// A second refusal is the same case, not one per source.
	want(t, s.do(srcB, get("/page")), 503)
	if s.count(RuleCapTotal) != 1 {
		t.Fatalf("events = %v", s.rules())
	}

	// The operator's own proxy is not refused.
	want(t, s.do("198.51.100.7", get("/page")), 200)

	// HTTP/2 over TLS is answered 503 on the stream.
	web, _ := s.httpClient(srcC, fixtureTLS(t))
	resp, err := web.Get("https://www.fixture.example/page")
	if err != nil {
		t.Fatalf("HTTP/2 over the limit: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != 503 || resp.ProtoMajor != 2 {
		t.Fatalf("HTTP/2 over the limit: %s %d", resp.Proto, resp.StatusCode)
	}

	// A place given back is a place for the next connection.
	idle[0].close()
	settle(limit - 1)
	want(t, s.do(srcA, get("/page")), 200)
	for _, c := range idle[1:] {
		c.close()
	}
	settle(0)
}
