package frontdoor

import (
	"bufio"
	"bytes"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"web-edge-agent/internal/pack"
)

// The tests run on fixtures only. The client side and the fixture web server
// are in-memory pipes; no socket is opened and no site is contacted. The
// fixture web server and the test client both use net/http's parser, so the
// front door's own parser and re-writer are checked against a second one.

// fixtureCredential fills the {pw} placeholder of the login fixtures. It is
// not a credential for anything.
const fixtureCredential = "fixture-not-a-credential"

// fixture loads a request or response fixture. Head lines are stored with
// line feeds and sent with CRLF. {len} is the body length.
func fixture(t testing.TB, name string, replace ...string) []byte {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	text := strings.NewReplacer(append(replace, "{pw}", fixtureCredential)...).Replace(string(data))
	head, body, _ := strings.Cut(text, "\n\n")
	body = strings.TrimSuffix(body, "\n")
	head = strings.ReplaceAll(head, "{len}", strconv.Itoa(len(body)))
	var lines []string
	for _, line := range strings.Split(head, "\n") {
		if !strings.HasSuffix(line, ": ") { // a header whose placeholder was left empty
			lines = append(lines, line)
		}
	}
	return []byte(strings.Join(lines, "\r\n") + "\r\n\r\n" + body)
}

// post builds a POST with the given content type and body.
func post(path, contentType string, body []byte, headers ...string) []byte {
	var b bytes.Buffer
	b.WriteString("POST " + path + " HTTP/1.1\r\nHost: www.fixture.example\r\nContent-Type: " + contentType + "\r\n")
	for _, h := range headers {
		b.WriteString(h + "\r\n")
	}
	b.WriteString("Content-Length: " + strconv.Itoa(len(body)) + "\r\n\r\n")
	b.Write(body)
	return b.Bytes()
}

func get(path string, headers ...string) []byte {
	var b bytes.Buffer
	b.WriteString("GET " + path + " HTTP/1.1\r\nHost: www.fixture.example\r\n")
	for _, h := range headers {
		b.WriteString(h + "\r\n")
	}
	b.WriteString("\r\n")
	return b.Bytes()
}

// fixturePack loads the pack parts under testdata.
func fixturePack(t testing.TB) *pack.Pack {
	t.Helper()
	p := &pack.Pack{}
	for name, v := range map[string]any{"rule.json": &p.Rule, "site.json": &p.Site} {
		data, err := os.ReadFile(filepath.Join("testdata", name))
		if err != nil {
			t.Fatal(err)
		}
		if err := json.Unmarshal(data, v); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
	}
	if err := p.Rule.Validate(); err != nil {
		t.Fatal(err)
	}
	if err := p.Site.Validate(); err != nil {
		t.Fatal(err)
	}
	p.Sequence, p.Expires = p.Site.Sequence, p.Site.Expires
	return p
}

// received is one request as the fixture web server parsed it.
type received struct {
	Method, Target string
	Header         http.Header
	Body           []byte
	// Whole is false when the connection ended before the body did.
	Whole bool
}

// webServer is the fixture web server. It answers each path with a recorded
// response and keeps every byte it was sent.
type webServer struct {
	mu       sync.Mutex
	routes   map[string][]byte
	raw      bytes.Buffer
	requests []received
	conns    int
	gate     chan struct{} // when set, a request waits here before its answer
}

func (w *webServer) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.raw.Write(p)
}

func (w *webServer) route(path string, response []byte) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.routes[path] = response
}

func (w *webServer) got() []received {
	w.mu.Lock()
	defer w.mu.Unlock()
	return append([]received(nil), w.requests...)
}

func (w *webServer) connCount() int {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.conns
}

// wait returns the requests once there are n of them: a request whose
// connection the front door aborted is recorded only when the abort is seen.
func (w *webServer) wait(n int) []received {
	deadline := time.Now().Add(10 * time.Second)
	for len(w.got()) < n && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	return w.got()
}

// canned builds a response with a computed length.
func canned(status, body string, headers ...string) []byte {
	head := "HTTP/1.1 " + status + "\r\n"
	for _, h := range headers {
		head += h + "\r\n"
	}
	return []byte(head + "Content-Length: " + strconv.Itoa(len(body)) + "\r\n\r\n" + body)
}

func (w *webServer) bytes() []byte {
	w.mu.Lock()
	defer w.mu.Unlock()
	return append([]byte(nil), w.raw.Bytes()...)
}

func (w *webServer) serve(c net.Conn, ok []byte) {
	defer c.Close()
	w.mu.Lock()
	w.conns++
	w.mu.Unlock()
	br := bufio.NewReader(io.TeeReader(c, w))
	for {
		req, err := http.ReadRequest(br)
		if err != nil {
			return
		}
		body, err := io.ReadAll(req.Body)
		w.mu.Lock()
		w.requests = append(w.requests, received{Method: req.Method, Target: req.RequestURI, Header: req.Header, Body: body, Whole: err == nil})
		response, found := w.routes[req.URL.Path]
		gate := w.gate
		w.mu.Unlock()
		if err != nil {
			return
		}
		if gate != nil {
			<-gate
		}
		if !found {
			response = ok
		}
		if i := bytes.Index(response, []byte("\r\n\r\n")); req.Method == "HEAD" && i >= 0 {
			response = response[:i+4] // a web server sends no body for HEAD
		}
		if _, err := c.Write(response); err != nil {
			return
		}
		if bytes.HasPrefix(response, []byte("HTTP/1.1 101")) {
			io.Copy(c, br) // echo frames back, uninspected
			return
		}
	}
}

type addrConn struct {
	net.Conn
	remote net.Addr
}

func (c addrConn) RemoteAddr() net.Addr { return c.remote }

// site is a front door in front of the fixture web server.
type site struct {
	t      testing.TB
	srv    *Server
	web    *webServer
	cfg    *Config
	mu     sync.Mutex
	now    time.Time
	events []Event
}

// newSite builds a front door from the fixture pack. edit may change the
// pack before it is put in force.
func newSite(t testing.TB, edit func(p *pack.Pack), opts ...func(*Options)) *site {
	t.Helper()
	p := fixturePack(t)
	if edit != nil {
		edit(p)
	}
	cfg, err := FromPack(p)
	if err != nil {
		t.Fatal(err)
	}
	s := &site{t: t, cfg: cfg, now: time.Date(2026, 12, 6, 9, 0, 0, 0, time.UTC), web: &webServer{routes: map[string][]byte{}}}
	ok := fixture(t, "responses/ok.http")
	opt := Options{
		Dial: func(netip.AddrPort) (net.Conn, error) {
			front, back := net.Pipe()
			go s.web.serve(back, ok)
			return front, nil
		},
		Now: func() time.Time {
			s.mu.Lock()
			defer s.mu.Unlock()
			return s.now
		},
		OnEvent: func(ev Event) {
			s.mu.Lock()
			defer s.mu.Unlock()
			s.events = append(s.events, ev)
		},
	}
	for _, o := range opts {
		o(&opt)
	}
	if s.srv, err = New(cfg, opt); err != nil {
		t.Fatal(err)
	}
	return s
}

func (s *site) advance(d time.Duration) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.now = s.now.Add(d)
}

// rules returns the rule ids of the events so far, in order.
func (s *site) rules() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []string
	for _, ev := range s.events {
		out = append(out, ev.Rule)
	}
	return out
}

func (s *site) event(rule string) (Event, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, ev := range s.events {
		if ev.Rule == rule {
			return ev, true
		}
	}
	return Event{}, false
}

func (s *site) count(rule string) int {
	n := 0
	for _, r := range s.rules() {
		if r == rule {
			n++
		}
	}
	return n
}

// reply is what the client got back.
type reply struct {
	Status int
	Header http.Header
	Body   string
	Err    error
}

// client is one client connection to the front door.
type client struct {
	s    *site
	conn net.Conn
	br   *bufio.Reader
	done chan struct{}
}

// connect opens a client connection whose TCP peer is src.
func (s *site) connect(src string) *client {
	near, far := net.Pipe()
	c := &client{s: s, conn: near, br: bufio.NewReader(near), done: make(chan struct{})}
	remote := &net.TCPAddr{IP: net.ParseIP(src), Port: 40000}
	go func() {
		s.srv.Handle(addrConn{far, remote})
		close(c.done)
	}()
	return c
}

// send writes one request and reads the response.
func (c *client) send(raw []byte) reply {
	go c.conn.Write(raw) // a refused request may never be read to its end
	c.conn.SetReadDeadline(time.Now().Add(10 * time.Second))
	resp, err := http.ReadResponse(c.br, nil)
	if err != nil {
		return reply{Err: err}
	}
	body, err := io.ReadAll(resp.Body)
	resp.Body.Close()
	return reply{Status: resp.StatusCode, Header: resp.Header, Body: string(body), Err: err}
}

// close ends the connection and waits until the front door has finished
// with it, so every counter the request moved is settled.
func (c *client) close() {
	c.conn.Close()
	select {
	case <-c.done:
	case <-time.After(10 * time.Second):
		c.s.t.Error("the front door did not finish with a closed connection")
	}
}

// do sends one request on its own connection from src.
func (s *site) do(src string, raw []byte) reply {
	c := s.connect(src)
	defer c.close()
	return c.send(raw)
}

// TestRejectIsLogged: a rejected request writes a JSON line with the rule and
// the request id shown in the 403 body. 1,000 identical rejects in a second
// write at most N lines plus a suppressed count.
func TestRejectIsLogged(t *testing.T) {
	var rejectLog bytes.Buffer
	s := newSite(t, nil, func(o *Options) {
		o.RejectLog = &rejectLog
	})
	f, err := NewEdgeFix(FixDenyPath, "/blocked/*", "")
	if err != nil {
		t.Fatal(err)
	}
	if err := s.srv.AddEdgeFix(f); err != nil {
		t.Fatal(err)
	}

	// One rejected request must produce a JSON line with rule and id.
	r := s.do(srcA, get("/blocked/page"))
	if r.Status != 403 {
		t.Fatalf("want 403, got %d", r.Status)
	}
	// The body must contain [<rid>].
	ridStart := strings.Index(r.Body, "[")
	ridEnd := strings.Index(r.Body, "]")
	if ridStart < 0 || ridEnd < 0 || ridEnd <= ridStart+1 {
		t.Fatalf("403 body has no [rid]: %q", r.Body)
	}
	rid := r.Body[ridStart+1 : ridEnd]
	if len(rid) != 12 {
		t.Fatalf("rid is not 12 hex digits: %q", rid)
	}

	// The reject log must have one JSON line with the rule and that rid.
	lines := strings.Split(strings.TrimRight(rejectLog.String(), "\n"), "\n")
	if len(lines) != 1 {
		t.Fatalf("want 1 log line, got %d", len(lines))
	}
	var entry map[string]any
	if err := json.Unmarshal([]byte(lines[0]), &entry); err != nil {
		t.Fatalf("reject log line is not JSON: %v", err)
	}
	if entry["rule"] != RuleDenyPath {
		t.Fatalf("rule = %v, want %s", entry["rule"], RuleDenyPath)
	}
	if entry["id"] != rid {
		t.Fatalf("id = %v, want %s", entry["id"], rid)
	}

	// Send rejectLogBurst+5 identical rejects in the same second (time is
	// frozen). The rate limiter must cap at rejectLogBurst lines.
	rejectLog.Reset()
	const n = rejectLogBurst + 5
	for i := 0; i < n; i++ {
		r := s.do(srcA, get("/blocked/page"))
		if r.Status != 403 {
			t.Fatalf("iteration %d: want 403, got %d (err %v)", i, r.Status, r.Err)
		}
	}
	logged := strings.Split(strings.TrimRight(rejectLog.String(), "\n"), "\n")
	if len(logged) > rejectLogBurst+1 {
		t.Fatalf("%d rejects produced %d lines, want at most %d", n, len(logged), rejectLogBurst+1)
	}

	// Advance past the rate-limit window and send one more; the suppressed
	// count is flushed.
	s.advance(2 * time.Second)
	rejectLog.Reset()
	s.do(srcA, get("/blocked/page"))
	flushed := rejectLog.String()
	if !strings.Contains(flushed, `"suppressed"`) && !strings.Contains(flushed, `"rule"`) {
		t.Fatalf("after advancing time, expected a suppressed line or a new line; got %q", flushed)
	}
}

// TestStatsVerb: the stats verb returns six counters as JSON.
func TestStatsVerb(t *testing.T) {
	s := newSite(t, nil)
	// Send a few requests to move the counters.
	s.do(srcA, get("/"))
	s.do(srcA, get("/page"))

	js := s.srv.Stats.StatsJSON()
	var m map[string]any
	if err := json.Unmarshal(js, &m); err != nil {
		t.Fatalf("StatsJSON is not valid JSON: %v\n%s", err, js)
	}
	for _, key := range []string{"requests", "rejected", "observed", "streamed", "aborted", "refused"} {
		if _, ok := m[key]; !ok {
			t.Errorf("missing counter %q in %s", key, js)
		}
	}
	if len(m) != 6 {
		t.Errorf("want exactly 6 counters, got %d: %s", len(m), js)
	}
	if m["requests"].(float64) < 2 {
		t.Errorf("requests = %v after two requests", m["requests"])
	}
}
