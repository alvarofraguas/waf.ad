package frontdoor

import (
	"bytes"
	"encoding/base64"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	cases "web-edge-agent/internal/case"
	"web-edge-agent/internal/pack"
)

const (
	srcA = "203.0.113.10"
	srcB = "203.0.113.20"
	srcC = "203.0.113.30"
)

var marker = []byte("fixture marker <body>")

func loginRequest(t testing.TB, user, cookie string) []byte {
	return fixture(t, "requests/login.http", "{user}", user, "{cookie}", cookie)
}

func loginSuccess(t testing.TB, sid string) []byte {
	return fixture(t, "responses/login-success.http", "{sid}", sid)
}

func want(t *testing.T, r reply, status int) {
	t.Helper()
	if r.Err != nil {
		t.Fatalf("no response: %v", r.Err)
	}
	if r.Status != status {
		t.Fatalf("status %d, want %d (body %q)", r.Status, status, r.Body)
	}
}

// SPEC.md section 19: ten failures from one source refuse further logins
// from that source. Another account is not refused. A known source for the
// same account keeps working.
func TestTenFailuresRefuseThatSource(t *testing.T) {
	s := newSite(t, nil)
	s.web.route("/login", loginSuccess(t, "sid-carol-1"))
	want(t, s.do(srcC, loginRequest(t, "alice", "")), 302)
	if !s.srv.Auth().Known(s.cfg, "alice", mustAddr(srcC), s.srv.opt.Now()) {
		t.Fatal("a source that succeeded for the account is not known for it")
	}

	s.web.route("/login", fixture(t, "responses/login-failure.http"))
	for i := 0; i < 10; i++ {
		want(t, s.do(srcA, loginRequest(t, "alice", "")), 200)
	}
	before := len(s.web.got())
	want(t, s.do(srcA, loginRequest(t, "alice", "")), 429)
	if len(s.web.got()) != before {
		t.Fatal("a refused login reached the web server")
	}
	ev, ok := s.event(RuleLoginAbuse)
	if !ok || ev.Action != cases.RejectAuth || ev.Account != "alice" || ev.Source != mustAddr(srcA) {
		t.Fatalf("login.abuse event = %+v, %v", ev, ok)
	}

	// The rest of the port stays open for that source.
	want(t, s.do(srcA, fixture(t, "requests/get.http")), 200)
	// Another account, from another source, is not refused.
	want(t, s.do(srcB, loginRequest(t, "bob", "")), 200)
	// A known source for the same account keeps working.
	s.web.route("/login", loginSuccess(t, "sid-carol-2"))
	want(t, s.do(srcC, loginRequest(t, "alice", "")), 302)
	if n := s.count(RuleLoginNewSource); n != 1 {
		t.Fatalf("login.new-source raised %d times; the second success came from a known source", n)
	}

	// The timed action ends on its own clock.
	s.advance(time.Hour + time.Second)
	want(t, s.do(srcA, loginRequest(t, "alice", "")), 302)

	// Passwords are not written to the ring or the queue.
	for _, mem := range [][]byte{s.srv.Ring().mem, s.srv.Queue().mem} {
		if bytes.Contains(mem, []byte(fixtureCredential)) {
			t.Fatal("the credential from a login body is in a shared buffer")
		}
	}
}

// SPEC.md section 19: an ASPX login failure is counted from the failure
// marker, not from status 401.
func TestASPXFailureCountedFromMarker(t *testing.T) {
	s := newSite(t, nil)
	s.web.route("/Members/Login.aspx", fixture(t, "responses/aspx-failure.http"))
	req := fixture(t, "requests/login-aspx.http", "{user}", "dave")
	for i := 0; i < 10; i++ {
		want(t, s.do(srcA, req), 200) // the failure page is a 200
	}
	want(t, s.do(srcA, req), 429)
	if ev, _ := s.event(RuleLoginAbuse); ev.Account != "dave" {
		t.Fatalf("account in the event = %q", ev.Account)
	}
	// The web server was asked for an unencoded page so the marker shows.
	if enc := s.web.got()[0].Header.Get("Accept-Encoding"); enc != "identity" {
		t.Fatalf("Accept-Encoding sent to the web server = %q", enc)
	}
}

// SPEC.md section 19: a signed pattern in a body under the hold limit is
// rejected and the web server receives nothing.
func TestBodyPatternRejectedWebServerReceivesNothing(t *testing.T) {
	s := newSite(t, nil)
	want(t, s.do(srcA, fixture(t, "requests/plain-pattern.http")), 403)
	if got := s.web.bytes(); len(got) != 0 || s.web.connCount() != 0 {
		t.Fatalf("the web server received %d bytes on %d connections", len(got), s.web.connCount())
	}
	hits := s.srv.Queue().Records()
	if len(hits) != 1 || hits[0].Rule != "fixture.body-marker" || hits[0].Action != "reject" || hits[0].Flags&FlagObserved != 0 {
		t.Fatalf("hit queue = %+v", hits)
	}
	ring := s.srv.Ring().Records()
	if len(ring) != 1 || ring[0].Status != 403 || ring[0].Flags&FlagRejected == 0 || ring[0].Source != mustAddr(srcA) {
		t.Fatalf("ring = %+v", ring)
	}
}

// SPEC.md section 19: the same pattern, percent-encoded twice, is rejected.
// In observe mode it is counted and forwarded.
func TestEncodedPattern(t *testing.T) {
	req := fixture(t, "requests/encoded-pattern.http")
	if bytes.Contains(req, marker) {
		t.Fatal("the fixture must not hold the pattern as written")
	}

	s := newSite(t, nil)
	want(t, s.do(srcA, req), 403)
	if len(s.web.bytes()) != 0 {
		t.Fatal("the web server received a rejected request")
	}

	// A new site is in observe mode until the operator promotes it.
	o := newSite(t, func(p *pack.Pack) { delete(p.Site.Allowlists, "promoted") })
	want(t, o.do(srcA, req), 200)
	got := o.web.got()
	if len(got) != 1 || !bytes.HasSuffix(req, got[0].Body) || bytes.Contains(got[0].Body, marker) {
		t.Fatalf("normalization changed the forwarded body: %+v", got)
	}
	ev, ok := o.event("fixture.body-marker")
	if !ok || !ev.Observed || o.srv.Stats.Observed.Load() != 1 {
		t.Fatalf("observed hit = %+v, %v", ev, ok)
	}
	// The count goes to one daily case.
	o.srv.Tick()
	if o.count(RuleObserveDaily) != 0 {
		t.Fatal("the daily case opened before the day ended")
	}
	o.advance(24 * time.Hour)
	o.srv.Tick()
	o.srv.Tick()
	// One record of the counts, then one line per rule and top path. A
	// second tick adds nothing.
	daily, _ := o.event(RuleObserveDaily)
	if o.count(RuleObserveDaily) != 2 || daily.Detail != "fixture.body-marker=1" || daily.Action != cases.AlertOnly {
		t.Fatalf("daily case = %+v", daily)
	}
	if lines := o.dailyLines(); len(lines) != 1 || lines[0].Path != "/form" || lines[0].Source.IsValid() ||
		lines[0].Detail != "rule=fixture.body-marker would-block=1 path-hits=1" {
		t.Fatalf("daily lines = %+v", lines)
	}
	// After the observe period the rule acts.
	o.advance(7 * 24 * time.Hour)
	want(t, o.do(srcA, req), 403)

	// Framing rejects are not subject to observe mode.
	want(t, o.do(srcA, fixture(t, "requests/framing-two-lengths.http")), 400)
}

// A rule first seen in a later pack starts its own observe period.
func TestNewRuleInLaterPackIsObserved(t *testing.T) {
	s := newSite(t, nil)
	s.advance(30 * 24 * time.Hour)
	p := fixturePack(t)
	p.Rule.Patterns = append(p.Rule.Patterns, pack.Pattern{ID: "fixture.later", Where: "path", Match: []byte("/later-marker")})
	cfg, err := FromPack(p)
	if err != nil {
		t.Fatal(err)
	}
	s.srv.SetConfig(cfg)
	want(t, s.do(srcA, get("/later-marker")), 200)
	want(t, s.do(srcA, get("/fixture-marker-path")), 403)
	p.Site.Allowlists["promoted"] = append(p.Site.Allowlists["promoted"], "fixture.later")
	if cfg, err = FromPack(p); err != nil {
		t.Fatal(err)
	}
	s.srv.SetConfig(cfg)
	want(t, s.do(srcA, get("/later-marker")), 403)
}

// SPEC.md section 19: with the hold full, a body is streamed and served. A
// signed pattern in that body aborts the connection to the web server.
func TestHoldFullStreams(t *testing.T) {
	s := newSite(t, nil)
	total := s.cfg.HoldTotal
	if !s.srv.Hold().Reserve(total) {
		t.Fatal("could not fill the hold")
	}
	benign := bytes.Repeat([]byte("benign fixture text. "), 500)
	want(t, s.do(srcA, post("/form", "text/plain", benign)), 200)
	got := s.web.got()
	if len(got) != 1 || !got[0].Whole || !bytes.Equal(got[0].Body, benign) {
		t.Fatal("a streamed body did not arrive whole")
	}
	if s.srv.Stats.Streamed.Load() != 1 {
		t.Fatal("the body was not streamed")
	}

	body := append(bytes.Repeat([]byte("x"), 9000), marker...)
	body = append(body, bytes.Repeat([]byte("y"), 9000)...)
	want(t, s.do(srcA, post("/form", "text/plain", body)), 403)
	got = s.web.wait(2)
	if len(got) != 2 || got[1].Whole || bytes.Contains(got[1].Body, marker) {
		t.Fatalf("the web server got the pattern, or a whole body: whole=%v", got[1].Whole)
	}
	if s.srv.Stats.Aborted.Load() != 1 {
		t.Fatal("the connection to the web server was not aborted")
	}
	if s.srv.Hold().Used() != total {
		t.Fatalf("hold use changed to %d", s.srv.Hold().Used())
	}
	ring := s.srv.Ring().Records()
	if last := ring[len(ring)-1]; last.Flags&FlagAborted == 0 || last.Flags&FlagStreamed == 0 {
		t.Fatalf("ring flags = %b", last.Flags)
	}
}

// A body over the hold limit is streamed with the hold free, and the hold
// is given back after every request.
func TestLargeBodyStreamsAndHoldIsReleased(t *testing.T) {
	s := newSite(t, nil)
	large := bytes.Repeat([]byte("0123456789abcdef"), 6000) // 96 KiB, over the 64 KiB hold limit
	want(t, s.do(srcA, post("/upload", "application/octet-stream", large)), 200)

	var chunked bytes.Buffer
	chunked.WriteString("POST /upload HTTP/1.1\r\nHost: www.fixture.example\r\nTransfer-Encoding: chunked\r\n\r\n")
	for off := 0; off < len(large); off += 7000 {
		chunked.Write(appendChunk(nil, large[off:min(off+7000, len(large))]))
	}
	chunked.WriteString("0\r\n\r\n")
	want(t, s.do(srcA, chunked.Bytes()), 200)

	small := []byte("a=1&b=2")
	var smallChunked bytes.Buffer
	smallChunked.WriteString("POST /form HTTP/1.1\r\nHost: www.fixture.example\r\nTransfer-Encoding: chunked\r\n\r\n")
	smallChunked.Write(appendChunk(nil, small[:3]))
	smallChunked.Write(appendChunk(nil, small[3:]))
	smallChunked.WriteString("0\r\nX-Trailer: dropped\r\n\r\n")
	want(t, s.do(srcA, smallChunked.Bytes()), 200)

	got := s.web.got()
	if len(got) != 3 || !bytes.Equal(got[0].Body, large) || !bytes.Equal(got[1].Body, large) || !bytes.Equal(got[2].Body, small) {
		t.Fatal("a body did not arrive as sent")
	}
	// The held chunked body was re-framed with a length the front door computed.
	if got[2].Header.Get("Content-Length") != "7" || strings.Contains(string(s.web.bytes()), "X-Trailer") {
		t.Fatalf("held chunked body was not re-framed: %v", got[2].Header)
	}
	if s.srv.Stats.Streamed.Load() != 2 || s.srv.Hold().Used() != 0 {
		t.Fatalf("streamed=%d held=%d", s.srv.Stats.Streamed.Load(), s.srv.Hold().Used())
	}
}

// SPEC.md section 19: a signed pattern placed after the first kilobyte of the
// body is rejected. A body over the site maximum is rejected.
func TestPatternDeepInBodyAndBodyOverMaximum(t *testing.T) {
	// Every connection to the web server is counted when it is opened, in
	// the request's own goroutine, so "nothing was forwarded" is read
	// without a race.
	var dials atomic.Int64
	s := newSite(t, nil, func(o *Options) {
		dial := o.Dial
		o.Dial = func(a netip.AddrPort) (net.Conn, error) {
			dials.Add(1)
			return dial(a)
		}
	})
	for _, offset := range []int{1500, 4096 - 10, 4096*3 - 1, 70000} { // inside, and across window edges
		body := append(bytes.Repeat([]byte("a"), offset), marker...)
		want(t, s.do(srcA, post("/form", "text/plain", body)), 403)
	}
	// Split by an escape that a window edge cuts in two.
	body := append(bytes.Repeat([]byte("a"), 4094), "fixture%20marker%20%3Cbody%3E"...)
	want(t, s.do(srcA, post("/form", "application/x-www-form-urlencoded", body)), 403)
	// JSON string escapes.
	want(t, s.do(srcA, post("/api", "application/json", []byte(`{"note":"fixture marker <body>"}`))), 403)
	// A field the pack names as base64.
	blob := base64.StdEncoding.EncodeToString(marker)
	want(t, s.do(srcA, post("/api", "application/json", []byte(`{"blob":"`+blob+`"}`))), 403)
	want(t, s.do(srcA, post("/api", "application/json", []byte(`{"other":"`+blob+`"}`))), 200)
	// A multipart part.
	multipart := "--fixture-boundary\r\nContent-Disposition: form-data; name=\"blob\"\r\n\r\n" + blob + "\r\n--fixture-boundary--\r\n"
	want(t, s.do(srcA, post("/upload", "multipart/form-data; boundary=fixture-boundary", []byte(multipart))), 403)

	// Two requests reached the web server so far: the body with the
	// pattern at 70000, streamed (it is over the hold limit) and aborted,
	// and the one with a base64 value in a field the pack does not name.
	// The aborted one is recorded only once the fixture web server sees
	// the abort, so it is waited for.
	if got := s.web.wait(2); len(got) != 2 {
		t.Fatalf("%d requests reached the web server, want 2", len(got))
	}

	// A body over the site maximum, by its length or in one chunk whose
	// size is over it: nothing is sent to the web server.
	dialed := dials.Load()
	over := bytes.Repeat([]byte("a"), int(s.cfg.MaxBody)+1)
	want(t, s.do(srcA, post("/upload", "application/octet-stream", over)), 413)
	var chunked bytes.Buffer
	chunked.WriteString("POST /upload HTTP/1.1\r\nHost: www.fixture.example\r\nTransfer-Encoding: chunked\r\n\r\n")
	chunked.Write(appendChunk(nil, over))
	chunked.WriteString("0\r\n\r\n")
	want(t, s.do(srcA, chunked.Bytes()), 413)
	if dials.Load() != dialed || len(s.web.got()) != 2 {
		t.Fatal("a body over the site maximum reached the web server")
	}

	// In chunks each under the maximum, the body streams (it is over the
	// hold limit) and is refused at the chunk that would take it over: the
	// web server never gets a whole body, nor a byte past the maximum.
	chunked.Reset()
	chunked.WriteString("POST /upload HTTP/1.1\r\nHost: www.fixture.example\r\nTransfer-Encoding: chunked\r\n\r\n")
	for off := 0; off < len(over); off += 50000 {
		chunked.Write(appendChunk(nil, over[off:min(off+50000, len(over))]))
	}
	chunked.WriteString("0\r\n\r\n")
	want(t, s.do(srcA, chunked.Bytes()), 413)
	got := s.web.wait(3)
	if len(got) != 3 || got[2].Whole || int64(len(got[2].Body)) > s.cfg.MaxBody {
		t.Fatalf("a chunked body over the maximum reached the web server: %d requests", len(got))
	}
}

// SPEC.md section 19: a request with two content lengths, or with a content
// length and a transfer encoding, is rejected. A Host that is not this site
// is rejected. The bytes the web server receives are never the bytes the
// client sent.
func TestAmbiguousFramingAndRewrite(t *testing.T) {
	s := newSite(t, nil)
	for _, name := range []string{"framing-two-lengths", "framing-length-and-chunked", "framing-not-chunked"} {
		want(t, s.do(srcA, fixture(t, "requests/"+name+".http")), 400)
	}
	want(t, s.do(srcA, []byte("GET / HTTP/1.1\r\nHost: other.example\r\n\r\n")), 421)
	want(t, s.do(srcA, []byte("GET / HTTP/1.1\r\n\r\n")), 400)
	want(t, s.do(srcA, []byte("GET /a%0d%0aSet-Cookie:x HTTP/1.1\r\nHost: www.fixture.example\r\n\r\n")), 400)
	want(t, s.do(srcA, []byte("GET /?next=%250a HTTP/1.1\r\nHost: www.fixture.example\r\n\r\n")), 400)
	want(t, s.do(srcA, []byte("GET / HTTP/1.1\r\nHost: www.fixture.example\r\nX-Note: a%0Ab\r\n\r\n")), 400)
	if len(s.web.bytes()) != 0 {
		t.Fatal("a framing reject reached the web server")
	}
	if n := s.count(RuleFraming); n == 0 {
		t.Fatal("framing rejects were not reported")
	}

	sent := []byte("POST /form?x=1 HTTP/1.1\r\nhost: WWW.Fixture.Example\r\nuser-agent:   fixture-client  \r\n" +
		"Connection: keep-alive, X-Hop\r\nX-Hop: 1\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n")
	want(t, s.do(srcA, sent), 200)
	raw := s.web.bytes()
	wantRaw := "POST /form?x=1 HTTP/1.1\r\nHost: www.fixture.example\r\nUser-Agent: fixture-client\r\nContent-Length: 5\r\n\r\nhello"
	if string(raw) != wantRaw {
		t.Fatalf("the web server received\n%q\nwant\n%q", raw, wantRaw)
	}
}

// SPEC.md section 19: a forwarding header that names a different address
// does not change the source. The TCP peer is the source.
func TestForwardingHeaderDoesNotChangeSource(t *testing.T) {
	s := newSite(t, nil)
	want(t, s.do(srcA, get("/", "X-Forwarded-For: 198.51.100.77")), 200)
	if rec := s.srv.Ring().Records()[0]; rec.Source != mustAddr(srcA) {
		t.Fatalf("source = %v", rec.Source)
	}
	// Unless the operator named that proxy as a trusted hop.
	h := newSite(t, func(p *pack.Pack) { p.Site.TrustedHops = mustPrefixes(srcA + "/32") })
	want(t, h.do(srcA, get("/", "X-Forwarded-For: 192.0.2.99, 198.51.100.77")), 200)
	want(t, h.do(srcB, get("/", "X-Forwarded-For: 198.51.100.77")), 200)
	recs := h.srv.Ring().Records()
	if recs[0].Source != mustAddr("198.51.100.77") || recs[1].Source != mustAddr(srcB) {
		t.Fatalf("sources = %v, %v", recs[0].Source, recs[1].Source)
	}
	// Where the web server cannot be given the client address, one
	// forwarding header is set and any the client sent is removed.
	w := newSite(t, nil)
	w.cfg.ForwardHeader = true
	w.srv.SetConfig(w.cfg)
	want(t, w.do(srcA, get("/", "X-Forwarded-For: 198.51.100.77", "X-Real-IP: 198.51.100.77", "Forwarded: for=198.51.100.77")), 200)
	hdr := w.web.got()[0].Header
	if hdr.Get("X-Forwarded-For") != srcA || len(hdr.Values("X-Forwarded-For")) != 1 || hdr.Get("X-Real-Ip") != "" || hdr.Get("Forwarded") != "" {
		t.Fatalf("forwarding headers sent to the web server: %v", hdr)
	}
}

// Sections 6.8, 8 and 9: sessions, bindings, and the session alerts.
func TestSessions(t *testing.T) {
	s := newSite(t, nil)
	// A cookie the front door never saw issued is not a session.
	for _, path := range []string{"/export", "/EXPORT/", "/%65xport", "/x/../export", "/export;v=1"} {
		want(t, s.do(srcA, get(path, "Cookie: sid=never-issued")), 403)
	}
	if len(s.web.got()) != 0 {
		t.Fatal("a request with no session reached a path that requires one")
	}
	s.web.route("/login", loginSuccess(t, "sid-alice-1"))
	want(t, s.do(srcA, loginRequest(t, "alice", "")), 302)
	cookie := "Cookie: theme=dark; sid=sid-alice-1"
	want(t, s.do(srcA, get("/export", cookie)), 200)

	// A binding to the recorded account, and to the captured value.
	want(t, s.do(srcA, get("/account/alice", cookie)), 200)
	want(t, s.do(srcA, get("/account/Alice/", cookie)), 200)
	want(t, s.do(srcA, get("/account/bob", cookie)), 403)
	want(t, s.do(srcA, get("/account/alice")), 403)
	want(t, s.do(srcA, get("/users/4101/orders", cookie)), 200)
	want(t, s.do(srcA, get("/users/4102/orders", cookie)), 403)
	if s.count(RuleBinding) != 3 {
		t.Fatalf("session.binding raised %d times", s.count(RuleBinding))
	}
	// With no binding, that request is not a case.
	events := len(s.rules())
	want(t, s.do(srcA, get("/profile/bob", cookie)), 200)
	if len(s.rules()) != events {
		t.Fatal("a request on an unbound path raised an event")
	}

	// The same session hash from a second source is alert_only.
	want(t, s.do(srcB, get("/export", cookie)), 200)
	ev, ok := s.event(RuleSessionSource)
	if !ok || ev.Action != cases.AlertOnly || ev.Source != mustAddr(srcB) {
		t.Fatalf("session.second-source = %+v, %v", ev, ok)
	}

	// A session hash unchanged across a successful login is alert_only.
	// The value is one the web server set before the login.
	s.web.route("/welcome", canned("200 OK", "hello", "Content-Type: text/plain", "Set-Cookie: sid=sid-before-login; Path=/"))
	want(t, s.do(srcC, get("/welcome")), 200)
	s.web.route("/login", fixture(t, "responses/login-success-same-cookie.http"))
	want(t, s.do(srcC, loginRequest(t, "erin", "sid=sid-before-login")), 302)
	if ev, ok := s.event(RuleSessionFixed); !ok || ev.Action != cases.AlertOnly {
		t.Fatalf("session.fixation = %+v, %v", ev, ok)
	}
	want(t, s.do(srcC, get("/export", "Cookie: sid=sid-before-login")), 200) // the account is not locked
}

// The session table is saved as hashes only and survives a restart.
func TestSessionTableSurvivesRestart(t *testing.T) {
	dir := t.TempDir()
	state := func(o *Options) { o.StateDir = dir }
	s := newSite(t, nil, state)
	s.web.route("/login", loginSuccess(t, "sid-alice-1"))
	want(t, s.do(srcA, loginRequest(t, "alice", "")), 302)
	if err := s.srv.Close(); err != nil {
		t.Fatal(err)
	}
	saved, err := os.ReadFile(filepath.Join(dir, stateFile))
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{"sid-alice-1", "alice", fixtureCredential} {
		if bytes.Contains(saved, []byte(secret)) {
			t.Fatalf("the state file holds %q", secret)
		}
	}
	if info, _ := os.Stat(filepath.Join(dir, stateFile)); !permIs(info.Mode(), 0o600) {
		t.Fatalf("state file mode %v", info.Mode().Perm())
	}

	r := newSite(t, nil, state)
	want(t, r.do(srcA, get("/export", "Cookie: sid=sid-alice-1")), 200)
	want(t, r.do(srcA, get("/account/alice", "Cookie: sid=sid-alice-1")), 200)
	want(t, r.do(srcA, get("/export", "Cookie: sid=sid-alice-2")), 403)
	// The known source and the observe clock came back too.
	r.web.route("/login", loginSuccess(t, "sid-alice-3"))
	want(t, r.do(srcA, loginRequest(t, "alice", "")), 302)
	if r.count(RuleLoginNewSource) != 0 {
		t.Fatal("a known source was forgotten across the restart")
	}
}

// SPEC.md section 19: a token header that names no signature algorithm is
// rejected.
func TestTokenWithNoAlgorithm(t *testing.T) {
	s := newSite(t, nil)
	enc := func(v string) string { return base64.RawURLEncoding.EncodeToString([]byte(v)) }
	unsigned := enc(`{"alg":"none","typ":"JWT"}`) + "." + enc(`{"sub":"fixture"}`) + "."
	mixed := enc(`{"typ":"JWT","alg":"NoNe"}`) + "." + enc(`{"sub":"fixture"}`) + "."
	absent := enc(`{"typ":"JWT"}`) + "." + enc(`{"sub":"fixture"}`) + ".c2ln"
	signed := enc(`{"alg":"HS256","typ":"JWT"}`) + "." + enc(`{"sub":"fixture"}`) + ".c2lnbmF0dXJl"
	want(t, s.do(srcA, get("/api/me", "Authorization: Bearer "+unsigned)), 403)
	want(t, s.do(srcA, get("/api/me", "Authorization: Bearer "+mixed)), 403)
	want(t, s.do(srcA, get("/api/me", "Cookie: token="+absent)), 403)
	// A quoted cookie whose escapes a parser reads back into the token.
	want(t, s.do(srcA, get("/api/me", `Cookie: token="`+strings.ReplaceAll(absent, ".", `\056`)+`"`)), 403)
	want(t, s.do(srcA, get("/api/me", `Cookie: a=b; token="`+strings.ReplaceAll(unsigned, ".", `\.`)+`"; c=d`)), 403)
	// Spaces and tabs around the name and the value.
	want(t, s.do(srcA, get("/api/me", `Cookie: token = "`+absent+`"`)), 403)
	want(t, s.do(srcA, get("/api/me", "Cookie: a=b; token\t=\t\""+strings.ReplaceAll(unsigned, ".", `\056`)+"\"")), 403)
	want(t, s.do(srcA, get("/api/me?access="+unsigned)), 403)
	want(t, s.do(srcA, post("/api/me", "application/json", []byte(`{"token":"`+unsigned+`"}`))), 403)
	if len(s.web.got()) != 0 {
		t.Fatal("an unsigned token reached the web server")
	}
	want(t, s.do(srcA, get("/api/me", "Authorization: Bearer "+signed)), 200)
	want(t, s.do(srcA, get("/api/me", "Authorization: Basic Zml4dHVyZTpmaXh0dXJl")), 200)
	want(t, s.do(srcA, get("/api/me", `Cookie: token="`+strings.ReplaceAll(signed, ".", `\056`)+`"`)), 200)
	if ev, _ := s.event(RuleTokenNoAlg); ev.Action != cases.Reject {
		t.Fatalf("token.no-alg = %+v", ev)
	}
}

// A sign-in that names an account and leaves the password empty is reported,
// and refused when the pack arms it.
func TestSignInWithEmptyPassword(t *testing.T) {
	form := func(path, body string) []byte {
		return post(path, "application/x-www-form-urlencoded", []byte(body))
	}
	s := newSite(t, nil)
	want(t, s.do(srcA, form("/login", "username=alice&password=")), 200)
	ev, ok := s.event(RuleLoginEmpty)
	if !ok || ev.Action != cases.AlertOnly || ev.Account != "alice" {
		t.Fatalf("login.empty-password = %+v, %v", ev, ok)
	}

	a := newSite(t, func(p *pack.Pack) { p.Site.Arming[RuleLoginEmpty] = cases.Reject })
	for _, body := range []string{
		"username=alice&password=",
		"username=alice&password=+++",
		"username=alice&Password=",
		"ctl00%24Main%24UserName=alice&ctl00%24Main%24Password=",
		"username=alice&user%5Bpasswd%5D=",
		"username=alice&db_pwd=",
		"username=alice&login-secret=",
	} {
		want(t, a.do(srcA, form("/login", body)), 403)
	}
	want(t, a.do(srcA, post("/login", "application/json", []byte(`{"username":"alice","password":""}`))), 403)
	want(t, a.do(srcA, get("/login?username=alice&password=")), 403)
	if len(a.web.got()) != 0 {
		t.Fatal("a sign-in with an empty password reached the web server")
	}
	n := a.count(RuleLoginEmpty)
	for _, body := range []string{
		"username=alice&password=fixture-pass",
		"username=&password=",
		"username=alice",
		"username=alice&password=&new_password=fixture-pass",
		"username=alice&compass=&bypass=",
	} {
		want(t, a.do(srcB, form("/login", body)), 200)
	}
	// Not on a path the pack marks as a login.
	want(t, a.do(srcB, form("/profile", "username=alice&password=")), 200)
	if a.count(RuleLoginEmpty) != n {
		t.Fatal("a request that is not a sign-in with an empty password was reported")
	}
}

// A sign-in whose account is a search pattern and not a name is refused.
func TestSignInWithAPatternForAnAccount(t *testing.T) {
	form := func(path, body string) []byte {
		return post(path, "application/x-www-form-urlencoded", []byte(body))
	}
	s := newSite(t, nil)
	for _, body := range []string{
		"username=*&password=fixture-pass",
		"username=%2A&password=fixture-pass",
		"username=al*&password=fixture-pass",
		"username=alice)(uid=x&password=fixture-pass",
	} {
		want(t, s.do(srcA, form("/login", body)), 403)
	}
	want(t, s.do(srcA, post("/login", "application/json", []byte(`{"username":"*","password":"fixture-pass"}`))), 403)
	want(t, s.do(srcA, get("/login?username=*&password=fixture-pass")), 403)
	if len(s.web.got()) != 0 {
		t.Fatal("a sign-in with a pattern for an account reached the web server")
	}
	if ev, ok := s.event(RuleLoginPattern); !ok || ev.Action != cases.Reject {
		t.Fatalf("login.pattern-account = %+v, %v", ev, ok)
	}
	n := s.count(RuleLoginPattern)
	for _, body := range []string{
		"username=alice&password=fixture-pass",
		"username=alice%40example.com&password=fixture-pass",
		`username=EXAMPLE%5Calice&password=fixture-pass`,
		"username=alice&password=a*b(c)",
	} {
		want(t, s.do(srcB, form("/login", body)), 200)
	}
	// Not on a path the pack marks as a login.
	want(t, s.do(srcB, form("/search", "username=*")), 200)
	if s.count(RuleLoginPattern) != n {
		t.Fatal("a sign-in with a name for an account was reported")
	}
}

// A sign-in that names an account and has no password field is reported, and
// refused when the pack arms it.
func TestSignInWithNoPasswordField(t *testing.T) {
	form := func(path, body string) []byte {
		return post(path, "application/x-www-form-urlencoded", []byte(body))
	}
	s := newSite(t, nil)
	want(t, s.do(srcA, form("/login", "username=alice")), 200)
	ev, ok := s.event(RuleLoginNoPassword)
	if !ok || ev.Action != cases.AlertOnly || ev.Account != "alice" {
		t.Fatalf("login.no-password = %+v, %v", ev, ok)
	}

	a := newSite(t, func(p *pack.Pack) { p.Site.Arming[RuleLoginNoPassword] = cases.Reject })
	for _, body := range []string{
		"username=alice",
		"username=alice&remember=1",
		"ctl00%24Main%24UserName=alice&ctl00%24Main%24Button=Sign+in",
		"username=alice&compass=north",
	} {
		want(t, a.do(srcA, form("/login", body)), 403)
	}
	want(t, a.do(srcA, post("/login", "application/json", []byte(`{"username":"alice"}`))), 403)
	if len(a.web.got()) != 0 {
		t.Fatal("a sign-in with no password field reached the web server")
	}
	n := a.count(RuleLoginNoPassword)
	for _, body := range []string{
		"username=alice&password=fixture-pass",
		"username=alice&password=", // the other rule's
		"username=&remember=1",
		"remember=1",
	} {
		want(t, a.do(srcB, form("/login", body)), 200)
	}
	// The password in the query, a view of the page, and a path that is
	// not a login.
	want(t, a.do(srcB, form("/login?password=fixture-pass", "username=alice")), 200)
	want(t, a.do(srcB, get("/login?username=alice")), 200)
	want(t, a.do(srcB, form("/profile", "username=alice")), 200)
	if a.count(RuleLoginNoPassword) != n {
		t.Fatal("a request that is not a sign-in without a password field was reported")
	}
}

// SPEC.md section 19: a foreign Origin on a state-changing method is
// alert_only.
func TestForeignOrigin(t *testing.T) {
	s := newSite(t, nil)
	want(t, s.do(srcA, fixture(t, "requests/foreign-origin.http")), 200)
	ev, ok := s.event(RuleOrigin)
	if !ok || ev.Action != cases.AlertOnly || ev.Detail != "other.example" || len(s.web.got()) != 1 {
		t.Fatalf("origin.foreign = %+v, %v", ev, ok)
	}
	// Not raised: the site's own Origin, no Origin, or a method that
	// changes nothing.
	body := []byte("display=fixture")
	form := "application/x-www-form-urlencoded"
	want(t, s.do(srcB, post("/profile", form, body, "Origin: https://www.fixture.example")), 200)
	want(t, s.do(srcB, post("/profile", form, body)), 200)
	want(t, s.do(srcB, get("/profile", "Origin: https://other.example")), 200)
	if s.count(RuleOrigin) != 1 {
		t.Fatalf("origin.foreign raised %d times", s.count(RuleOrigin))
	}
	want(t, s.do(srcB, post("/profile", form, body, "Referer: https://other.example/page")), 200)
	if s.count(RuleOrigin) != 2 {
		t.Fatal("a foreign Referer was not reported")
	}

	// The operator can arm reject for a foreign Origin.
	a := newSite(t, func(p *pack.Pack) { p.Site.Arming[RuleOrigin] = cases.Reject })
	want(t, a.do(srcA, fixture(t, "requests/foreign-origin.http")), 403)
	if len(a.web.got()) != 0 {
		t.Fatal("an armed foreign Origin reached the web server")
	}
}

// SPEC.md section 19: a source that exceeds the site's response-byte
// threshold opens one case and does not stop the service.
func TestByteThresholdOpensOneCase(t *testing.T) {
	s := newSite(t, func(p *pack.Pack) { p.Site.Thresholds["source-bytes"] = 25 })
	for i := 0; i < 6; i++ {
		s.advance(2 * time.Minute) // outside the duplicate window: still one case
		want(t, s.do(srcA, get("/report")), 200)
	}
	ev, _ := s.event(RuleVolume)
	if s.count(RuleVolume) != 1 || ev.Action != cases.AlertOnly || ev.Source != mustAddr(srcA) || ev.Detail != "bytes=30 requests=3" {
		t.Fatalf("volume.source raised %d times: %+v", s.count(RuleVolume), ev)
	}
	want(t, s.do(srcB, get("/report")), 200)

	// The operator can select reject for further requests from that
	// source to that path. Other sources and other paths keep working.
	a := newSite(t, func(p *pack.Pack) {
		p.Site.Thresholds["source-requests"] = 2
		p.Site.Arming[RuleVolume] = cases.Reject
	})
	for i := 0; i < 3; i++ {
		want(t, a.do(srcA, get("/report")), 200)
	}
	want(t, a.do(srcA, get("/report")), 403)
	want(t, a.do(srcA, get("/other")), 200)
	want(t, a.do(srcB, get("/report")), 200)
}

// Section 6.1: a WebSocket upgrade is matched on the upgrade request and
// then passed through. Frames are not inspected.
func TestWebSocketUpgrade(t *testing.T) {
	s := newSite(t, func(p *pack.Pack) { p.Site.Thresholds["websockets-per-source"] = 1 })
	s.web.route("/socket", fixture(t, "responses/websocket-101.http"))
	upgrade := fixture(t, "requests/websocket-upgrade.http")

	c := s.connect(srcA)
	r := c.send(upgrade)
	want(t, r, 101)
	if r.Header.Get("Upgrade") != "websocket" || !strings.EqualFold(r.Header.Get("Connection"), "upgrade") || r.Header.Get("Sec-Websocket-Accept") == "" {
		t.Fatalf("upgrade response headers: %v", r.Header)
	}
	got := s.web.got()[0].Header
	if got.Get("Upgrade") != "websocket" || got.Get("Connection") != "Upgrade" || got.Get("Sec-Websocket-Key") == "" {
		t.Fatalf("upgrade request the web server received: %v", got)
	}
	// Frames pass both ways, uninspected: even the pattern is not a hit.
	frame := append([]byte{0x81, 0x15}, marker...)
	go c.conn.Write(frame)
	echo := make([]byte, len(frame))
	c.conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := io.ReadFull(c.br, echo); err != nil || !bytes.Equal(echo, frame) {
		t.Fatalf("frame echo = %q, %v", echo, err)
	}
	if n := len(s.srv.Queue().Records()); n != 0 {
		t.Fatalf("a WebSocket frame raised %d hits", n)
	}

	// Upgraded connections are counted under their own cap.
	want(t, s.do(srcA, upgrade), 429)
	want(t, s.do(srcB, []byte(strings.Replace(string(upgrade), "/socket", "/fixture-marker-path", 1))), 403)
	c.close()
	c2 := s.connect(srcA)
	want(t, c2.send(upgrade), 101)
	c2.close()
}

// Section 9: response header checks, once per change, and the armed changes.
func TestResponseHeaderChecks(t *testing.T) {
	redirect := func(to string) []byte {
		return []byte("HTTP/1.1 302 Found\r\nLocation: " + to + "\r\nContent-Length: 0\r\n\r\n")
	}
	s := newSite(t, nil)
	s.web.route("/out", redirect("https://elsewhere.example/landing"))
	s.web.route("/pay", redirect("https://pay.fixture.example/checkout"))
	s.web.route("/home", redirect("/account"))
	s.web.route("/slash", redirect(`/\elsewhere.example/landing`))
	s.web.route("/cors", []byte("HTTP/1.1 200 OK\r\nAccess-Control-Allow-Origin: *\r\nAccess-Control-Allow-Credentials: true\r\nContent-Length: 0\r\n\r\n"))
	s.web.route("/reflect", []byte("HTTP/1.1 200 OK\r\nAccess-Control-Allow-Origin: https://other.example\r\nContent-Length: 0\r\n\r\n"))
	s.web.route("/page", fixture(t, "responses/html-page.http"))
	for i := 0; i < 3; i++ {
		r := s.do(srcA, get("/out"))
		want(t, r, 302)
		if r.Header.Get("Location") != "https://elsewhere.example/landing" {
			t.Fatal("an unarmed check changed the response")
		}
	}
	want(t, s.do(srcA, get("/pay")), 302)
	want(t, s.do(srcA, get("/home")), 302)
	if ev, _ := s.event(RuleLocation); s.count(RuleLocation) != 1 || ev.Detail != "elsewhere.example" || ev.Action != cases.AlertOnly {
		t.Fatalf("response.location raised %d times: %+v", s.count(RuleLocation), ev)
	}
	want(t, s.do(srcA, get("/slash")), 302)
	want(t, s.do(srcA, get("/cors")), 200)
	want(t, s.do(srcA, get("/reflect", "Origin: https://other.example")), 200)
	if s.count(RuleCORS) != 2 {
		t.Fatalf("response.cors raised %d times", s.count(RuleCORS))
	}
	for i := 0; i < 2; i++ {
		want(t, s.do(srcA, get("/page")), 200)
	}
	if s.count(RuleFrame) != 1 || s.count(RuleHSTS) != 0 {
		t.Fatalf("frame=%d hsts=%d", s.count(RuleFrame), s.count(RuleHSTS))
	}
	// A script host off the site's allowlist, each new host once.
	if ev, _ := s.event(RuleScriptHost); s.count(RuleScriptHost) != 1 || ev.Detail != "cdn.other.example" {
		t.Fatalf("response.script-host raised %d times: %+v", s.count(RuleScriptHost), ev)
	}

	// Armed in the pack: reject, strip, and the added headers.
	a := newSite(t, func(p *pack.Pack) {
		p.Site.Arming[RuleLocation] = cases.Reject
		p.Site.Allowlists["front-door-changes"] = []string{ChangeFrameDeny, ChangeHSTS, ChangeCORSStrip}
		p.Site.Allowlists["script-hosts"] = []string{"cdn.other.example"}
		p.Site.Allowlists["response-patterns"] = []string{"fixture stack trace"}
	})
	a.cfg.HTTPS = true
	a.srv.SetConfig(a.cfg)
	a.web.route("/out", redirect("https://elsewhere.example/landing"))
	a.web.route("/cors", []byte("HTTP/1.1 200 OK\r\nAccess-Control-Allow-Origin: *\r\nAccess-Control-Allow-Credentials: true\r\nContent-Length: 0\r\n\r\n"))
	a.web.route("/page", fixture(t, "responses/html-page.http"))
	a.web.route("/error", canned("500 Internal Server Error", "fixture stack trace at line 1", "Content-Type: text/plain"))
	for i := 0; i < 2; i++ {
		want(t, a.do(srcA, get("/out")), 502)
	}
	r := a.do(srcA, get("/cors"))
	want(t, r, 200)
	if r.Header.Get("Access-Control-Allow-Origin") != "" || r.Header.Get("Access-Control-Allow-Credentials") != "" {
		t.Fatalf("armed strip left the header: %v", r.Header)
	}
	for i := 0; i < 2; i++ {
		r = a.do(srcA, get("/page"))
		want(t, r, 200)
		if r.Header.Get("X-Frame-Options") != "DENY" || r.Header.Get("Strict-Transport-Security") == "" {
			t.Fatalf("armed headers missing: %v", r.Header)
		}
	}
	if r.Header.Get("X-Content-Type-Options") != "" {
		t.Fatalf("nosniff added although the pack does not arm it: %v", r.Header)
	}
	if r.Header.Get("Content-Security-Policy") != "" {
		t.Fatalf("csp added although the pack does not arm it: %v", r.Header)
	}
	if a.count(RuleHSTS) != 1 || a.count(RuleScriptHost) != 0 {
		t.Fatalf("hsts=%d script-host=%d", a.count(RuleHSTS), a.count(RuleScriptHost))
	}
	want(t, a.do(srcA, get("/error")), 500)
	if ev, ok := a.event(RuleDisclosure); !ok || ev.Action != cases.AlertOnly {
		t.Fatalf("response.disclosure = %+v, %v", ev, ok)
	}
}

// Section 6.6: the ring has a fixed number of slots, a hit is copied into the
// reserved queue, identical hits are one record with a count, and a full
// queue never blocks.
func TestRingAndQueue(t *testing.T) {
	s := newSite(t, func(p *pack.Pack) { p.Site.Thresholds["queue-slots"] = 4 })
	for i := 0; i < 20; i++ {
		want(t, s.do(srcA, get("/page/"+string(rune('a'+i))+"?n=1")), 200)
	}
	ring := s.srv.Ring().Records()
	if len(ring) != 8 || ring[0].Path != "/page/m" || ring[7].Path != "/page/t" {
		t.Fatalf("ring holds %d records, first %q", len(ring), ring[0].Path)
	}
	for _, rec := range ring {
		if rec.Status != 200 || rec.Method != "GET" || rec.Source != mustAddr(srcA) || string(rec.Capped) != "n=1\n" || rec.Time.IsZero() {
			t.Fatalf("ring record %+v", rec)
		}
	}
	if len(s.srv.Queue().Records()) != 0 {
		t.Fatal("a benign request was copied into the hit queue")
	}

	// Identical hits inside the duplicate window are one record.
	for i := 0; i < 5; i++ {
		want(t, s.do(srcA, get("/fixture-marker-path")), 403)
	}
	hits := s.srv.Queue().Records()
	if len(hits) != 1 || hits[0].Count != 5 || hits[0].Rule != "fixture.path-marker" {
		t.Fatalf("hit queue = %+v", hits)
	}
	s.advance(61 * time.Second)
	want(t, s.do(srcA, get("/fixture-marker-path")), 403)
	if hits = s.srv.Queue().Records(); len(hits) != 2 {
		t.Fatalf("a hit after the duplicate window was folded into the old record: %+v", hits)
	}

	// Nobody reads the queue. The newest hit replaces the oldest and a
	// counter increments; the front door keeps filtering.
	for i := 0; i < 6; i++ {
		want(t, s.do(srcB, get("/fixture-marker-path/"+string(rune('a'+i)))), 403)
	}
	if hits = s.srv.Queue().Records(); len(hits) != 4 || s.srv.Queue().Dropped() != 4 {
		t.Fatalf("queue holds %d, dropped %d", len(hits), s.srv.Queue().Dropped())
	}
	// A reader that keeps up loses nothing.
	s.srv.Queue().Ack(s.srv.Queue().Next())
	want(t, s.do(srcC, get("/fixture-marker-path")), 403)
	if s.srv.Queue().Dropped() != 4 {
		t.Fatal("a hit was counted as dropped although the reader had caught up")
	}
	// A corrupt word from the agent's side cannot stop the writer.
	s.srv.Queue().Ack(1 << 62)
	want(t, s.do(srcC, get("/fixture-marker-path/x")), 403)
}

// SPEC.md section 19: a source over the connection cap is still rejected
// with no agent anywhere. The caps need nothing but the front door.
func TestConnectionCaps(t *testing.T) {
	s := newSite(t, func(p *pack.Pack) {
		p.Site.Thresholds["connections-per-source"] = 3
		p.Site.TrustedNetworks = mustPrefixes("198.51.100.0/24")
	})
	var open []*client
	for i := 0; i < 3; i++ {
		c := s.connect(srcA)
		want(t, c.send(get("/")), 200)
		open = append(open, c)
	}
	over := s.connect(srcA)
	if r := over.send(get("/")); r.Err == nil {
		t.Fatalf("a connection over the cap was served: %d", r.Status)
	}
	over.close()
	if s.srv.Stats.Refused.Load() != 1 || s.count(RuleCapConnections) != 1 {
		t.Fatalf("refused=%d events=%v", s.srv.Stats.Refused.Load(), s.rules())
	}
	want(t, s.do(srcB, get("/")), 200) // ordinary requests are served
	open[0].close()
	want(t, s.do(srcA, get("/")), 200)
	for _, c := range open[1:] {
		c.close()
	}
	// The trusted network is exempt from the per-source caps.
	for i := 0; i < 5; i++ {
		c := s.connect("198.51.100.7")
		want(t, c.send(get("/")), 200)
		defer c.close()
	}

	// The rate of new connections.
	r := newSite(t, func(p *pack.Pack) { p.Site.Thresholds["new-connections-per-second"] = 2 })
	want(t, r.do(srcA, get("/")), 200)
	want(t, r.do(srcA, get("/")), 200)
	if rep := r.do(srcA, get("/")); rep.Err == nil {
		t.Fatal("a third connection in one second was served")
	}
	if r.count(RuleCapRate) != 1 {
		t.Fatalf("events = %v", r.rules())
	}
	r.advance(time.Second)
	want(t, r.do(srcA, get("/")), 200)
	// An IPv6 source is counted by its /64.
	want(t, r.do("2001:db8:0:1::1", get("/")), 200)
	want(t, r.do("2001:db8:0:1::2", get("/")), 200)
	if rep := r.do("2001:db8:0:1::3", get("/")); rep.Err == nil {
		t.Fatal("addresses in one /64 were counted apart")
	}
	want(t, r.do("2001:db8:0:2::1", get("/")), 200)

	streams := NewStreamCap(2)
	if !streams.Open() || !streams.Open() || streams.Open() {
		t.Fatal("the stream cap did not hold at 2")
	}
	streams.Close()
	if !streams.Open() {
		t.Fatal("a closed stream was not given back")
	}
}

// A connection that does not finish its headers within the timeout is closed.
func TestHeaderTimeout(t *testing.T) {
	s := newSite(t, func(p *pack.Pack) { p.Site.Thresholds["header-timeout-seconds"] = 1 })
	c := s.connect(srcA)
	start := time.Now()
	r := c.send([]byte("GET / HTTP/1.1\r\nHost: www.fixture.example\r\nX-Slow: "))
	c.close()
	if r.Err != nil || r.Status != 408 || time.Since(start) > 5*time.Second {
		t.Fatalf("slow head: %+v after %v", r, time.Since(start))
	}
	if len(s.web.got()) != 0 {
		t.Fatal("an unfinished head reached the web server")
	}
}

// One client connection uses one web server connection, request after
// request, and the response is re-framed for the client.
func TestKeepAliveAndResponseFraming(t *testing.T) {
	s := newSite(t, nil)
	s.web.route("/chunked", []byte("HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nTransfer-Encoding: chunked\r\n\r\n6\r\nfixtur\r\n7\r\ne chunk\r\n0\r\n\r\n"))
	s.web.route("/empty", []byte("HTTP/1.1 204 No Content\r\n\r\n"))
	s.web.route("/early", []byte("HTTP/1.1 103 Early Hints\r\nLink: </app.css>; rel=preload\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"))
	c := s.connect(srcA)
	want(t, c.send(get("/")), 200)
	r := c.send(get("/chunked"))
	if want(t, r, 200); r.Body != "fixture chunk" {
		t.Fatalf("chunked body = %q", r.Body)
	}
	want(t, c.send(get("/empty")), 204)
	want(t, c.send(post("/form", "text/plain", []byte("hello"), "Expect: 100-continue")), 100)
	want(t, c.send(nil), 200)
	want(t, c.send(get("/early")), 103)
	if r = c.send(nil); r.Status != 200 || r.Body != "ok" {
		t.Fatalf("after early hints: %+v", r)
	}
	if r = c.send(get("/")); r.Status != 200 || r.Body != "fixture ok" {
		t.Fatalf("last request on the connection: %+v", r)
	}
	c.close()
	if s.web.connCount() != 1 || len(s.web.got()) != 6 {
		t.Fatalf("web server saw %d connections and %d requests", s.web.connCount(), len(s.web.got()))
	}

	// HTTP/1.0 and HEAD.
	r = s.do(srcA, []byte("GET /chunked HTTP/1.0\r\nHost: www.fixture.example\r\n\r\n"))
	if want(t, r, 200); r.Body != "fixture chunk" || r.Header.Get("Transfer-Encoding") != "" {
		t.Fatalf("HTTP/1.0 response: %+v", r)
	}
	// A request the pack does not serve on the dead web server is a 502,
	// not a hang.
	d := newSite(t, nil, func(o *Options) {
		o.Dial = func(netip.AddrPort) (net.Conn, error) { return nil, os.ErrDeadlineExceeded }
	})
	want(t, d.do(srcA, get("/")), 502)
}

// Section 9: operator path rules.
func TestOperatorPathRules(t *testing.T) {
	gate := make(chan struct{})
	s := newSite(t, func(p *pack.Pack) {
		p.Site.Allowlists["admin:/admin/*"] = []string{"root-operator"}
		p.Site.Allowlists["forbidden-fields:/profile"] = []string{"is_admin", "role"}
		p.Site.PathMarks["/checkout"] = []string{MarkSingle}
		p.Site.Arming[RuleSingleFlight] = cases.Reject
	})
	s.web.route("/login", loginSuccess(t, "sid-alice-1"))
	want(t, s.do(srcA, loginRequest(t, "alice", "")), 302)
	s.web.route("/login", loginSuccess(t, "sid-root-1"))
	want(t, s.do(srcB, loginRequest(t, "Root-Operator", "")), 302)

	// An admin path names the accounts allowed on it.
	want(t, s.do(srcA, get("/admin/users", "Cookie: sid=sid-alice-1")), 403)
	want(t, s.do(srcB, get("/admin/users", "Cookie: sid=sid-root-1")), 200)
	want(t, s.do(srcA, get("/public", "Cookie: sid=sid-alice-1")), 200)

	// Fields that must not appear on a path.
	form := "application/x-www-form-urlencoded"
	want(t, s.do(srcA, post("/profile", form, []byte("display=fixture&is_admin=1"))), 403)
	want(t, s.do(srcA, post("/profile", "application/json", []byte(`{"display":"fixture","role":"admin"}`))), 403)
	want(t, s.do(srcA, post("/profile?role=admin", form, []byte("display=fixture"))), 403)
	want(t, s.do(srcA, post("/profile", form, []byte("display=fixture"))), 200)
	want(t, s.do(srcA, post("/other", form, []byte("is_admin=1"))), 200)

	// One in-flight state-changing request per session on a named path.
	s.web.mu.Lock()
	s.web.gate = gate
	s.web.mu.Unlock()
	first := s.connect(srcA)
	before := len(s.web.got())
	done := make(chan reply)
	go func() { done <- first.send(post("/checkout", form, []byte("cart=1"), "Cookie: sid=sid-alice-1")) }()
	s.web.wait(before + 1)
	want(t, s.do(srcA, post("/checkout", form, []byte("cart=1"), "Cookie: sid=sid-alice-1")), 403)
	close(gate)
	want(t, <-done, 200)
	first.close()
	want(t, s.do(srcA, post("/checkout", form, []byte("cart=1"), "Cookie: sid=sid-alice-1")), 200)
}

func TestConfigFromPack(t *testing.T) {
	// The defaults are the ones in SPEC.md section 16.
	p := fixturePack(t)
	p.Site.Thresholds = nil
	cfg, err := FromPack(p)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Window != 4<<10 || cfg.CappedBytes != 2<<10 || cfg.RingSlots != 4096 || cfg.QueueSlots != 256 ||
		cfg.HoldLimit != 1<<20 || cfg.HoldTotal != 64<<20 || cfg.DuplicateWindow != time.Minute ||
		cfg.ConnsPerSource != 100 || cfg.NewConnsPerSec != 50 || cfg.H2Streams != 100 || cfg.WSPerSource != 200 ||
		cfg.HeaderTimeout != 10*time.Second || cfg.ObservePeriod != 7*24*time.Hour || cfg.KnownSourceFor != 30*24*time.Hour ||
		cfg.LoginFailures != 10 || cfg.LoginWindow != 5*time.Minute || cfg.RejectAuthFor != time.Hour ||
		cfg.AccountSources != 5 || cfg.AccountFailures != 20 || cfg.AccountWindow != 24*time.Hour ||
		cfg.SpraySources != 20 || cfg.SprayAccounts != 10 || cfg.SprayWindow != time.Hour {
		t.Fatalf("defaults differ from section 16: %+v", cfg)
	}
	if !cfg.Hosts["www.fixture.example"] || !cfg.Hosts["web-fixture-01"] {
		t.Fatalf("site hosts = %v", cfg.Hosts)
	}
	// A pattern is at most 1 KiB; the window must hold two.
	p.Site.Thresholds = map[string]uint64{"window-bytes": 16, "ring-slots": 0}
	if cfg, _ = FromPack(p); cfg.Window != 2*pack.MaxPattern || cfg.RingSlots != 1 {
		t.Fatalf("window=%d ring=%d", cfg.Window, cfg.RingSlots)
	}

	// What the front door cannot understand is refused, not guessed.
	for name, edit := range map[string]func(p *pack.Pack){
		"unknown mark":    func(p *pack.Pack) { p.Site.PathMarks["/x"] = []string{"teleport"} },
		"unknown change":  func(p *pack.Pack) { p.Site.Allowlists["front-door-changes"] = []string{"rewrite-body"} },
		"binding target":  func(p *pack.Pack) { p.Site.Bindings["/a/{id}"] = "role" },
		"binding no id":   func(p *pack.Pack) { p.Site.Bindings["/a/b"] = "account" },
		"relative path":   func(p *pack.Pack) { p.Site.PathMarks["export"] = []string{MarkSession} },
		"wildcard inside": func(p *pack.Pack) { p.Site.PathMarks["/a/*/b"] = []string{MarkSession} },
		"capture":         func(p *pack.Pack) { p.Site.Allowlists["login-capture"] = []string{"body:id"} },
		"site host":       func(p *pack.Pack) { p.Site.Allowlists["site-hosts"] = []string{"bad host/"} },
	} {
		p := fixturePack(t)
		edit(p)
		if _, err := FromPack(p); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if _, err := FromPack(nil); err == nil {
		t.Error("no pack: accepted")
	}

	// An armed action this kind of signal may not trigger is not taken:
	// a pack pattern can reject, and nothing more (section 5).
	cfg, _ = FromPack(fixturePack(t))
	cfg.Arming = map[string]cases.Action{"p": cases.HoldService, "q": cases.AlertOnly}
	if cfg.action("p", cases.Reject, cases.SourcePackPattern) != cases.Reject ||
		cfg.action("q", cases.Reject, cases.SourcePackPattern) != cases.AlertOnly ||
		cfg.action("p", cases.AlertOnly, cases.SourceFrontDoor) != cases.AlertOnly {
		t.Fatal("an armed action outside the trust table was taken")
	}
}

func mustAddr(s string) netip.Addr { return netip.MustParseAddr(s) }

func mustPrefixes(list ...string) []netip.Prefix {
	var out []netip.Prefix
	for _, s := range list {
		out = append(out, netip.MustParsePrefix(s))
	}
	return out
}

// The nosniff change adds X-Content-Type-Options to a response that lacks
// it and leaves a response that carries its own value alone.
func TestNoSniffChange(t *testing.T) {
	a := newSite(t, func(p *pack.Pack) {
		p.Site.Allowlists["front-door-changes"] = []string{ChangeNoSniff}
	})
	a.web.route("/page", fixture(t, "responses/html-page.http"))
	a.web.route("/own", canned("200 OK", "x", "Content-Type: text/plain", "X-Content-Type-Options: nosniff"))
	r := a.do(srcA, get("/page"))
	want(t, r, 200)
	if got := r.Header.Values("X-Content-Type-Options"); len(got) != 1 || got[0] != "nosniff" {
		t.Fatalf("nosniff on a page without it: %v", got)
	}
	r = a.do(srcA, get("/own"))
	want(t, r, 200)
	if got := r.Header.Values("X-Content-Type-Options"); len(got) != 1 {
		t.Fatalf("the site's own header was doubled: %v", got)
	}
}

// The banner-prod change cuts Server to its product name and removes the
// framework version headers; without it the web server's banner passes.
func TestBannerProdChange(t *testing.T) {
	page := canned("200 OK", "x", "Content-Type: text/plain", "Server: Apache/2.4.71 (Win64) PHP/8.3.37 OpenSSL/3.5.9",
		"X-Powered-By: PHP/8.3.37", "X-AspNet-Version: 4.0.30319", "X-AspNetMvc-Version: 5.2")
	off := newSite(t, nil)
	off.web.route("/p", page)
	r := off.do(srcA, get("/p"))
	want(t, r, 200)
	if r.Header.Get("Server") != "Apache/2.4.71 (Win64) PHP/8.3.37 OpenSSL/3.5.9" || r.Header.Get("X-Powered-By") == "" {
		t.Fatalf("banner changed although the pack does not arm it: %v", r.Header)
	}

	a := newSite(t, func(p *pack.Pack) {
		p.Site.Allowlists["front-door-changes"] = []string{ChangeBannerProd}
	})
	a.web.route("/p", page)
	a.web.route("/none", canned("200 OK", "x", "Content-Type: text/plain"))
	r = a.do(srcA, get("/p"))
	want(t, r, 200)
	if got := r.Header.Values("Server"); len(got) != 1 || got[0] != "Apache" {
		t.Fatalf("Server = %v, want [Apache]", got)
	}
	for _, h := range []string{"X-Powered-By", "X-AspNet-Version", "X-AspNetMvc-Version"} {
		if r.Header.Get(h) != "" {
			t.Fatalf("%s kept: %v", h, r.Header)
		}
	}
	r = a.do(srcA, get("/none"))
	want(t, r, 200)
	if r.Header.Get("Server") != "" {
		t.Fatalf("a Server header was invented: %v", r.Header)
	}
}

func TestProductToken(t *testing.T) {
	for in, out := range map[string]string{
		"nginx/1.22.1": "nginx", "Apache/2.4.71 (Debian)": "Apache", "Microsoft-IIS/10.0": "Microsoft-IIS",
		"Caddy": "Caddy", " Apache-Coyote/1.1": "Apache-Coyote", "Werkzeug/3.0 Python/3.12": "Werkzeug",
	} {
		if got := productToken(in); got != out {
			t.Errorf("productToken(%q) = %q, want %q", in, got, out)
		}
	}
}

// The csp change adds the default policy to a response without one and
// leaves the site's own policy alone.
func TestCSPChange(t *testing.T) {
	a := newSite(t, func(p *pack.Pack) {
		p.Site.Allowlists["front-door-changes"] = []string{ChangeCSP}
	})
	a.web.route("/page", fixture(t, "responses/html-page.http"))
	a.web.route("/own", canned("200 OK", "x", "Content-Type: text/html", "Content-Security-Policy: default-src 'none'"))
	r := a.do(srcA, get("/page"))
	want(t, r, 200)
	if got := r.Header.Values("Content-Security-Policy"); len(got) != 1 || got[0] != CSPDefault {
		t.Fatalf("csp on a page without one: %v", got)
	}
	r = a.do(srcA, get("/own"))
	want(t, r, 200)
	if got := r.Header.Values("Content-Security-Policy"); len(got) != 1 || got[0] != "default-src 'none'" {
		t.Fatalf("the site's own policy was changed: %v", got)
	}
}

// csp-strict drops inline script from the policy (external test: the csp
// change's 'unsafe-inline' left little of its XSS value) and allows only
// the inline scripts whose hashes the pack lists. It wins over csp.
func TestCSPStrictChange(t *testing.T) {
	const hash = "sha256-47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU="
	a := newSite(t, func(p *pack.Pack) {
		p.Site.Allowlists["front-door-changes"] = []string{ChangeCSP, ChangeCSPStrict}
		p.Site.Allowlists["csp-script-hashes"] = []string{hash, hash}
	})
	a.web.route("/page", fixture(t, "responses/html-page.http"))
	r := a.do(srcA, get("/page"))
	want(t, r, 200)
	got := r.Header.Values("Content-Security-Policy")
	if len(got) != 1 || got[0] != CSPStrict([]string{hash}, nil) {
		t.Fatalf("csp-strict: %v", got)
	}
	if !strings.Contains(got[0], "script-src 'self' '"+hash+"';") || strings.Contains(strings.SplitN(got[0], "style-src", 2)[0], "unsafe-inline") {
		t.Fatalf("script-src of the strict policy: %q", got[0])
	}
	if !strings.Contains(got[0], "style-src 'self' 'unsafe-inline';") {
		t.Fatalf("with no style hashes inline style stays allowed: %q", got[0])
	}
	// Style hashes drop inline style but the listed blocks and attributes.
	const style = "sha256-3ucDme7ogXBV3Rr+XwA97TQdlAGHRh9Y7TAaJyz7azA="
	b := newSite(t, func(p *pack.Pack) {
		p.Site.Allowlists["front-door-changes"] = []string{ChangeCSPStrict}
		p.Site.Allowlists["csp-style-hashes"] = []string{style, style}
	})
	b.web.route("/page", fixture(t, "responses/html-page.http"))
	r = b.do(srcA, get("/page"))
	want(t, r, 200)
	got = r.Header.Values("Content-Security-Policy")
	if len(got) != 1 || !strings.Contains(got[0], "script-src 'self';") ||
		!strings.Contains(got[0], "style-src 'self' 'unsafe-hashes' '"+style+"';") || strings.Contains(got[0], "unsafe-inline") {
		t.Fatalf("csp-strict with style hashes: %v", got)
	}
	// csp alone ignores the hashes: its policy allows inline style anyway.
	c := newSite(t, func(p *pack.Pack) {
		p.Site.Allowlists["front-door-changes"] = []string{ChangeCSP}
		p.Site.Allowlists["csp-style-hashes"] = []string{style}
	})
	c.web.route("/page", fixture(t, "responses/html-page.http"))
	if got := c.do(srcA, get("/page")).Header.Values("Content-Security-Policy"); len(got) != 1 || got[0] != CSPDefault {
		t.Fatalf("csp with style hashes: %v", got)
	}
	// A hash that is not one is refused with the whole pack.
	for _, bad := range []string{"sha256-short", "'sha256-47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU='", "sha1-AAAA", "sha256-47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=; script-src *"} {
		p := fixturePack(t)
		p.Site.Allowlists["front-door-changes"] = []string{ChangeCSPStrict}
		p.Site.Allowlists["csp-script-hashes"] = []string{bad}
		if _, err := FromPack(p); err == nil {
			t.Errorf("hash %q was taken", bad)
		}
		p = fixturePack(t)
		p.Site.Allowlists["front-door-changes"] = []string{ChangeCSPStrict}
		p.Site.Allowlists["csp-style-hashes"] = []string{bad}
		if _, err := FromPack(p); err == nil {
			t.Errorf("style hash %q was taken", bad)
		}
	}
}

// A "query-end" pattern at the end of a held form body is refused before the
// web server is sent anything, with or without a ";" inside the value.
func TestQueryEndPatternInBody(t *testing.T) {
	s := newSite(t, func(p *pack.Pack) {
		p.Rule.Patterns = append(p.Rule.Patterns, pack.Pattern{ID: "fixture.semi-mark-end", Where: "query-end", Match: []byte(";mk")})
		p.Site.Allowlists["promoted"] = append(p.Site.Allowlists["promoted"], "fixture.semi-mark-end")
	})
	form := "application/x-www-form-urlencoded"
	want(t, s.do(srcA, post("/a", form, []byte("c=x;mk"))), 403)
	want(t, s.do(srcA, post("/a", form, []byte("c=x;mk&p=1"))), 403)
	want(t, s.do(srcA, post("/a", "application/json", []byte(`{"c":"x;mk"}`))), 403)
	if n := s.web.connCount(); n != 0 {
		t.Fatalf("the web server was reached on %d connections", n)
	}
	want(t, s.do(srcA, post("/a", form, []byte("c=name;mkdir&p=1"))), 200)
	want(t, s.do(srcA, get("/a?c=x;mk&p=1")), 403)
}

// An armed response rule acts on every response that has the condition, not
// only on the one that was reported.
func TestArmedResponseRulesEveryTime(t *testing.T) {
	a := newSite(t, func(p *pack.Pack) {
		p.Site.Arming[RuleDisclosure] = cases.Reject
		p.Site.Arming[RuleScriptHost] = cases.Reject
		p.Site.Arming[RuleErrorDetail] = cases.Reject
		p.Site.Allowlists["script-hosts"] = []string{"cdn.allowed.example"}
		p.Site.Allowlists["response-patterns"] = []string{"fixture stack trace"}
	})
	a.web.route("/error", canned("500 Internal Server Error", "fixture stack trace at line 1", "Content-Type: text/plain"))
	a.web.route("/script", canned("200 OK", `<html><script src="https://cdn.foreign.example/x.js"></script></html>`, "Content-Type: text/html"))
	iis := string(fixture(t, "errorpages/iis-detailed-404.html"))
	a.web.route("/iis", canned("404 Not Found", iis, "Content-Type: text/html"))
	for _, path := range []string{"/error", "/script", "/iis"} {
		for i := 0; i < 3; i++ {
			r := a.do(srcA, get(path))
			if r.Status == 200 && strings.Contains(r.Body, "cdn.foreign.example") ||
				strings.Contains(r.Body, "fixture stack trace") || strings.Contains(r.Body, "Detailed Error Information") {
				t.Fatalf("%s, response %d: relayed whole (%d %q)", path, i+1, r.Status, r.Body)
			}
		}
	}
	for _, rule := range []string{RuleDisclosure, RuleScriptHost, RuleErrorDetail} {
		if n := a.count(rule); n != 1 {
			t.Errorf("%s reported %d times, want once", rule, n)
		}
	}
}

// A full once-set still reports a new condition.
func TestOnceSetFull(t *testing.T) {
	o := newOnceSet()
	for i := 0; i < maxOnce; i++ {
		o.Changed(strconv.Itoa(i), "x")
	}
	if !o.Changed("new", "x") || len(o.seen) != maxOnce {
		t.Fatalf("a new key on a full set: %d keys", len(o.seen))
	}
}
