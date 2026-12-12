package frontdoor

import (
	"bytes"
	"strings"
	"testing"
)

// Review S-13: where the front door sets the forwarding header, every header
// a web server or framework reads as the client address or the original host
// is removed, in any spelling a CGI-style server folds to the same variable.
func TestForwardingHeadersStripped(t *testing.T) {
	w := newSite(t, nil)
	w.cfg.ForwardHeader = true
	w.srv.SetConfig(w.cfg)
	spoofed := []string{
		"X_Forwarded_For: 198.51.100.77", "X-Forwarded_For: 198.51.100.77", "X-Client-IP: 198.51.100.77",
		"Client-IP: 198.51.100.77", "X-Cluster-Client-IP: 198.51.100.77", "True-Client-IP: 198.51.100.77",
		"CF-Connecting-IP: 198.51.100.77", "Fastly-Client-IP: 198.51.100.77", "X-Originating-IP: 198.51.100.77",
		"X-Remote-IP: 198.51.100.77", "X-Remote-Addr: 198.51.100.77", "X-ProxyUser-Ip: 198.51.100.77",
		"X-Real_IP: 198.51.100.77", "X-Forwarded-Server: spoof.example", "X-Host: spoof.example",
		"X-Forwarded-Scheme: https", "X-Forwarded-Ssl: on", "Front-End-Https: on", "X-Url-Scheme: https",
		"X-Forwarded-Prefix: /admin", "X-Forwarded: for=198.51.100.77", "Forwarded-For: 198.51.100.77",
	}
	want(t, w.do(srcA, get("/", spoofed...)), 200)
	raw := strings.ToLower(string(w.web.bytes()))
	for _, v := range []string{"198.51.100.77", "spoof.example", "front-end-https", "x-url-scheme", "/admin"} {
		if strings.Contains(raw, v) {
			t.Errorf("the web server received %q:\n%s", v, raw)
		}
	}
	if got := w.web.got()[0].Header.Get("X-Forwarded-For"); got != srcA {
		t.Fatalf("X-Forwarded-For = %q", got)
	}
}

// Review S-13: a header that tells IIS or a framework to serve another path
// is never forwarded, so it cannot route around the path rules.
func TestRewriteURLHeadersStripped(t *testing.T) {
	s := newSite(t, nil)
	want(t, s.do(srcA, get("/", "X-Original-URL: /export", "X-Rewrite-URL: /export", "X_Original_URL: /export", "X-Original-Url: /export")), 200)
	if bytes.Contains(bytes.ToLower(s.web.bytes()), []byte("/export")) {
		t.Fatalf("a path override reached the web server:\n%s", s.web.bytes())
	}
}

// Review S-13: a method override header is read as the method it names.
func TestMethodOverrideIsJudged(t *testing.T) {
	s := newSite(t, nil)
	want(t, s.do(srcA, get("/page", "X-HTTP-Method-Override: DELETE", "Origin: https://elsewhere.example")), 200)
	if _, ok := s.event(RuleOrigin); !ok {
		t.Fatal("a GET overridden to DELETE from a foreign origin was not judged as state-changing")
	}
	s.web.route("/login", fixture(t, "responses/login-failure.http"))
	for i := 0; i < 10; i++ {
		want(t, s.do(srcB, get("/login", "X-HTTP-Method: POST")), 200)
	}
	want(t, s.do(srcB, get("/login", "X-Method-Override: POST")), 429)
	// The override is still forwarded: the application reads it.
	if got := s.web.got()[0].Header.Get("X-Http-Method-Override"); got != "DELETE" {
		t.Fatalf("X-HTTP-Method-Override forwarded = %q", got)
	}
}

// Review S-13: a header pattern matches the header in its underscore
// spelling, which CGI-style servers read as the same header.
func TestHeaderPatternUnderscoreSpelling(t *testing.T) {
	s := newSite(t, nil)
	want(t, s.do(srcA, get("/", "User_Agent: fixture-marker-agent")), 403)
}
