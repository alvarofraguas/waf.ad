package frontdoor

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"strings"
	"testing"

	cases "web-edge-agent/internal/case"
	"web-edge-agent/internal/pack"
)

// testKeys makes two throwaway keys for one test run: an RSA key in PKCS#1
// form and an EC key in PKCS#8 form. Nothing of them is kept.
func testKeys(t *testing.T) (rsaPEM, ecPEM []byte) {
	t.Helper()
	rk, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	rsaPEM = pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(rk)})
	ek, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(ek)
	if err != nil {
		t.Fatal(err)
	}
	ecPEM = pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
	return rsaPEM, ecPEM
}

// secondLine is a line from the middle of a PEM file: key material with no
// first line near it.
func secondLine(file []byte) string {
	return strings.Split(string(file), "\n")[2]
}

func TestKeyScanner(t *testing.T) {
	rsaPEM, ecPEM := testKeys(t)
	block, _ := pem.Decode(rsaPEM)
	site := newKeyPieces(siteKeyPatterns(rsaPEM))
	escaped := strings.ReplaceAll(string(ecPEM), "\n", `\n`)
	for _, c := range []struct {
		name string
		site *keyPieces
		body string
		want string
	}{
		{"rsa file", nil, string(rsaPEM), RulePrivateKey},
		{"ec file", nil, string(ecPEM), RulePrivateKey},
		{"crlf", nil, strings.ReplaceAll(string(ecPEM), "\n", "\r\n"), RulePrivateKey},
		{"in a page", nil, "<pre>" + string(rsaPEM) + "</pre>", RulePrivateKey},
		{"in a json string", nil, `{"key":"` + escaped + `"}`, RulePrivateKey},
		{"first line only", nil, `var head = "-----BEGIN RSA PRIVATE KEY-----";`, ""},
		{"first line and prose", nil, "-----BEGIN PRIVATE KEY-----\nyour key goes here\n-----END PRIVATE KEY-----\n", ""},
		{"a certificate", nil, "-----BEGIN CERTIFICATE-----\n" + secondLine(rsaPEM) + "\n-----END CERTIFICATE-----\n", ""},
		{"a public key", nil, "-----BEGIN PUBLIC KEY-----\n" + secondLine(rsaPEM) + "\n", ""},
		{"site key, one line", site, "x " + secondLine(rsaPEM) + " y", RuleSiteKey},
		{"site key, encoded bytes", site, string(block.Bytes), RuleSiteKey},
		{"site key, a range of the bytes", site, string(block.Bytes[100:300]), RuleSiteKey},
		{"another key's line", site, secondLine(ecPEM) + strings.Repeat("A", 40), ""},
	} {
		if got := keyIn(c.site, []byte(c.body)); got != c.want {
			t.Errorf("%s: %q, want %q", c.name, got, c.want)
		}
		// One byte at a time: the state carries over windows.
		k := keyScanner{site: c.site}
		got := ""
		for i := 0; i < len(c.body) && got == ""; i++ {
			got = k.scan([]byte{c.body[i]})
		}
		if got != c.want {
			t.Errorf("%s, byte by byte: %q, want %q", c.name, got, c.want)
		}
	}
}

func TestSiteKeyPatterns(t *testing.T) {
	rsaPEM, _ := testKeys(t)
	if n := len(siteKeyPatterns(rsaPEM)); n < 40 {
		t.Fatalf("%d pieces of a 2048-bit key", n)
	}
	cert := "-----BEGIN CERTIFICATE-----\n" + secondLine(rsaPEM) + "\n-----END CERTIFICATE-----\n"
	if n := len(siteKeyPatterns([]byte(cert))); n != 1 {
		// The line is still a line of base64 in the key file; a certificate
		// block adds no encoded piece.
		t.Fatalf("%d pieces of a certificate file", n)
	}
	if siteKeyPatterns(nil) != nil {
		t.Fatal("pieces of no file")
	}
}

// With the rule armed, a response that carries a private key is cut before
// the key is sent, of any content type, encoded or not, every time.
func TestResponseWithPrivateKeyIsCut(t *testing.T) {
	rsaPEM, ecPEM := testKeys(t)
	s := newSite(t, func(p *pack.Pack) { p.Site.Arming[RulePrivateKey] = cases.Reject })
	s.web.route("/text", canned("200 OK", string(rsaPEM), "Content-Type: text/plain"))
	s.web.route("/file", canned("200 OK", string(ecPEM), "Content-Type: application/octet-stream"))
	s.web.route("/page", canned("200 OK", "<html><pre>"+string(rsaPEM)+"</pre></html>", "Content-Type: text/html"))
	s.web.route("/gzip", canned("200 OK", string(gzipped(t, string(rsaPEM))), "Content-Type: text/plain", "Content-Encoding: gzip"))
	s.web.route("/named", canned("200 OK", `var head = "-----BEGIN RSA PRIVATE KEY-----";`, "Content-Type: text/javascript"))
	material := []string{secondLine(rsaPEM), secondLine(ecPEM), string(gzipped(t, string(rsaPEM)))}
	for _, path := range []string{"/text", "/file", "/page", "/gzip"} {
		for i := 0; i < 2; i++ {
			r := s.do(srcA, get(path, "Accept-Encoding: gzip"))
			for _, m := range material {
				if strings.Contains(r.Body, m) {
					t.Fatalf("%s, response %d: key material was relayed (%d)", path, i+1, r.Status)
				}
			}
		}
	}
	if n := s.count(RulePrivateKey); n != 4 {
		t.Errorf("%d reports, want one for each path", n)
	}
	if ev, ok := s.event(RulePrivateKey); !ok || ev.Action != cases.Reject {
		t.Errorf("report: %+v", ev)
	}
	before := s.count(RulePrivateKey)
	if r := s.do(srcA, get("/named")); r.Status != 200 || !strings.Contains(r.Body, "BEGIN RSA PRIVATE KEY") {
		t.Errorf("a script that names the line: %d %q", r.Status, r.Body)
	}
	if s.count(RulePrivateKey) != before {
		t.Error("a script that names the line was reported")
	}
}

// The site's own key is known by its pieces, with no first line near them.
func TestResponseWithSiteKeyIsCut(t *testing.T) {
	rsaPEM, ecPEM := testKeys(t)
	block, _ := pem.Decode(rsaPEM)
	s := newSite(t, nil)
	s.srv.SetSiteKey(rsaPEM)
	s.web.route("/gzip", canned("200 OK", gzipped(t, string(rsaPEM)), "Content-Type: text/plain", "Content-Encoding: gzip"))
	s.web.route("/der", canned("200 OK", string(block.Bytes), "Content-Type: application/octet-stream"))
	s.web.route("/line", canned("200 OK", "a "+secondLine(rsaPEM)+" b", "Content-Type: text/plain"))
	s.web.route("/other", canned("200 OK", "a "+secondLine(ecPEM)+" b", "Content-Type: text/plain"))
	for _, path := range []string{"/der", "/line", "/gzip"} {
		r := s.do(srcA, get(path, "Accept-Encoding: gzip"))
		if strings.Contains(r.Body, secondLine(rsaPEM)) || strings.Contains(r.Body, string(block.Bytes[64:128])) ||
			strings.Contains(r.Body, gzipped(t, string(rsaPEM))) {
			t.Fatalf("%s: the site's key was relayed", path)
		}
	}
	if ev, ok := s.event(RuleSiteKey); !ok || ev.Action != cases.Reject || s.count(RuleSiteKey) != 3 {
		t.Errorf("report: %+v, %d reports", ev, s.count(RuleSiteKey))
	}
	if r := s.do(srcA, get("/other")); r.Status != 200 || !strings.Contains(r.Body, secondLine(ecPEM)) {
		t.Errorf("a line of another key: %d", r.Status)
	}
	s.srv.SetSiteKey(nil)
	if r := s.do(srcA, get("/line")); r.Status != 200 || !strings.Contains(r.Body, secondLine(rsaPEM)) {
		t.Errorf("after the key was cleared: %d", r.Status)
	}
}

// Unarmed, a private key that is not the site's is reported and relayed.
func TestResponsePrivateKeyDefault(t *testing.T) {
	_, ecPEM := testKeys(t)
	a := newSite(t, nil)
	a.web.route("/k", canned("200 OK", string(ecPEM), "Content-Type: text/plain"))
	if r := a.do(srcA, get("/k")); r.Status != 200 || !strings.Contains(r.Body, secondLine(ecPEM)) {
		t.Errorf("unarmed: %d", r.Status)
	}
	if ev, ok := a.event(RulePrivateKey); !ok || ev.Action != cases.AlertOnly {
		t.Errorf("unarmed report: %+v", ev)
	}
}

// The work one encoded response can cost is bounded.
func TestEncodedResponseDecodeIsBounded(t *testing.T) {
	a := newSite(t, nil)
	big := strings.Repeat("a", 8<<20)
	a.web.route("/big", canned("200 OK", gzipped(t, big), "Content-Type: text/plain", "Content-Encoding: gzip"))
	if r := a.do(srcA, get("/big", "Accept-Encoding: gzip")); r.Status != 200 || r.Body != gzipped(t, big) {
		t.Errorf("a large encoded response: %d, %d bytes", r.Status, len(r.Body))
	}
}

func BenchmarkKeyScanner(b *testing.B) {
	rk, _ := rsa.GenerateKey(rand.Reader, 2048)
	file := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(rk)})
	site := newKeyPieces(siteKeyPatterns(file))
	window := make([]byte, 64<<10)
	rand.Read(window)
	b.SetBytes(int64(len(window)))
	k := keyScanner{site: site}
	for i := 0; i < b.N; i++ {
		k.scan(window)
	}
}
