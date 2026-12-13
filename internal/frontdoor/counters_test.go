package frontdoor

import (
	"bytes"
	"encoding/base64"
	"net/http"
	"strconv"
	"testing"
	"time"

	cases "web-edge-agent/internal/case"
	"web-edge-agent/internal/pack"
)

// readHeadAndClose reads the status line and headers of one response and
// closes the connection before the body.
func (c *client) readHeadAndClose(raw []byte) int {
	go c.conn.Write(raw)
	c.conn.SetReadDeadline(time.Now().Add(10 * time.Second))
	resp, err := http.ReadResponse(c.br, nil)
	c.close()
	if err != nil {
		return 0
	}
	return resp.StatusCode
}

// longPage is a response whose body is far longer than a pipe takes at once.
func longPage(tail string) []byte {
	return canned("200 OK", string(bytes.Repeat([]byte("<p>fixture filler text</p>\n"), 20000))+tail, "Content-Type: text/html")
}

// Review S-10: a login failure counts even when the client closes the
// connection once it has the status, before the failure marker went by.
func TestLoginCountedWhenClientLeavesEarly(t *testing.T) {
	s := newSite(t, nil)
	s.web.route("/login", longPage("Invalid username or password"))
	for i := 0; i < 10; i++ {
		if st := s.connect(srcA).readHeadAndClose(loginRequest(t, "alice", "")); st != 200 {
			t.Fatalf("attempt %d: status %d", i, st)
		}
	}
	want(t, s.do(srcA, loginRequest(t, "alice", "")), 429)
}

// Review S-10: requests whose response the client did not read to its end
// still count toward the per-source volume.
func TestVolumeCountedWhenClientLeavesEarly(t *testing.T) {
	s := newSite(t, func(p *pack.Pack) {
		p.Site.Thresholds["source-requests"] = 2
		p.Site.Arming[RuleVolume] = cases.Reject
	})
	s.web.route("/report", longPage(""))
	for i := 0; i < 3; i++ {
		if st := s.connect(srcA).readHeadAndClose(get("/report")); st != 200 {
			t.Fatalf("request %d: status %d", i, st)
		}
	}
	want(t, s.do(srcA, get("/report")), 403)
}

// Review S-10: requests to many other paths do not flush the record of a
// source that is over its volume on one path.
func TestVolumeTableNotFlushed(t *testing.T) {
	s := newSite(t, func(p *pack.Pack) {
		p.Site.Thresholds["source-requests"] = 2
		p.Site.Arming[RuleVolume] = cases.Reject
	})
	for i := 0; i < 3; i++ {
		want(t, s.do(srcA, get("/report")), 200)
	}
	now := s.srv.opt.Now()
	for i := 0; i < 100000; i++ {
		s.srv.volume.Add(s.cfg, mustAddr(srcA), "/flood/"+strconv.Itoa(i), 1, true, now)
	}
	want(t, s.do(srcA, get("/report")), 403)
	if n := len(s.srv.volume.entries); n > maxVolumeEntries {
		t.Fatalf("%d volume entries", n)
	}
	// Another source still gets a record of its own.
	s.srv.volume.Add(s.cfg, mustAddr(srcB), "/report", 1, true, now)
	if s.srv.volume.entry(s.cfg, volumeKey{sourceKey(mustAddr(srcB)), "/report"}, now, false) == nil {
		t.Fatal("one source's paths left no room for another source")
	}
}

// Review S-11: a login sent with another method than POST is an attempt too
// when it carries credentials: in the query, or in an Authorization header.
func TestLoginAttemptsWithAnyMethod(t *testing.T) {
	s := newSite(t, nil)
	s.web.route("/login", fixture(t, "responses/login-failure.http"))
	for i := 0; i < 10; i++ {
		want(t, s.do(srcA, get("/login?username=alice&password=x")), 200)
	}
	want(t, s.do(srcA, get("/login?username=alice&password=x")), 429)
	// A view of the login page carries none and is not refused.
	want(t, s.do(srcA, get("/login")), 200)

	b := newSite(t, nil)
	b.web.route("/login", canned("401 Unauthorized", "", "WWW-Authenticate: Basic realm=\"fixture\""))
	auth := "Authorization: Basic " + base64.StdEncoding.EncodeToString([]byte("alice:"+fixtureCredential))
	for i := 0; i < 10; i++ {
		want(t, b.do(srcA, get("/login", auth)), 401)
	}
	want(t, b.do(srcA, get("/login", auth)), 429)
	want(t, b.do(srcA, get("/login")), 401)
}

// Review S-11: only a second step that went through ends the wait for it. A
// view of its page or a wrong code leaves it pending, and a wrong code counts
// as a failed attempt.
func TestSecondStepNeedsSuccess(t *testing.T) {
	s := newSite(t, func(p *pack.Pack) {
		p.Site.PathMarks["/login/code"] = []string{MarkSecondStep}
		p.Site.Thresholds["second-step-seconds"] = 120
	})
	form := "application/x-www-form-urlencoded"
	s.web.route("/login", loginSuccess(t, "sid-bob-1"))
	want(t, s.do(srcB, loginRequest(t, "bob", "")), 302)
	want(t, s.do(srcB, get("/login/code")), 200)
	s.web.route("/login/code", canned("401 Unauthorized", "wrong code", "Content-Type: text/plain"))
	want(t, s.do(srcB, post("/login/code", form, []byte("code=000000"))), 401)
	s.advance(3 * time.Minute)
	s.srv.Tick()
	if s.count(RuleSecondStep) != 1 {
		t.Fatal("a second step that never went through was not reported")
	}

	for i := 0; i < 9; i++ {
		want(t, s.do(srcB, post("/login/code", form, []byte("code=000000"))), 401)
	}
	want(t, s.do(srcB, post("/login/code", form, []byte("code=000000"))), 429)
}

// A refused source stays refused however the path of the login is spelled:
// the counters and reject_auth read the path as the web server resolves it.
func TestRefusedSourceWithAnySpellingOfThePath(t *testing.T) {
	s := newSite(t, nil)
	s.web.route("/login", fixture(t, "responses/login-failure.http"))
	for i := 0; i < 10; i++ {
		want(t, s.do(srcA, loginRequest(t, "alice", "")), 200)
	}
	form := "application/x-www-form-urlencoded"
	body := []byte("username=alice&password=x")
	before := len(s.web.got())
	for _, p := range []string{
		"/login", "/./login", "//login", "/x/../login", "/login/", "/login/.", "/LOGIN",
		"/login%20", "/login.", "/login;x=1", "/%6cogin", "/%252e/login", "/login?x=1",
		"/login.jsp", "/login.php", "/login.JSP;jsessionid=abc", "/login.do/x", "/./login.aspx",
	} {
		if r := s.do(srcA, post(p, form, body)); r.Status != 429 {
			t.Errorf("%s: status %d, want 429", p, r.Status)
		}
	}
	if len(s.web.got()) != before {
		t.Fatal("a refused login reached the web server")
	}

	// A script path, with the extra path a server hands the script.
	a := newSite(t, nil)
	a.web.route("/Members/Login.aspx", fixture(t, "responses/aspx-failure.http"))
	req := fixture(t, "requests/login-aspx.http", "{user}", "dave")
	for i := 0; i < 10; i++ {
		want(t, a.do(srcA, req), 200)
	}
	for _, p := range []string{
		"/Members/Login.aspx/x", "/Members/Login.aspx/x/y", "/Members/Login.aspx%20", "/Members/Login.aspx%20/x",
		"/Members/./Login.aspx", "/Members//Login.aspx", "/members/login.ASPX/x",
	} {
		if r := a.do(srcA, bytes.Replace(req, []byte("/Members/Login.aspx"), []byte(p), 1)); r.Status != 429 {
			t.Errorf("%s: status %d, want 429", p, r.Status)
		}
	}
}
