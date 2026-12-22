package frontdoor

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"strings"
	"testing"
	"time"

	cases "web-edge-agent/internal/case"
	"web-edge-agent/internal/pack"
)

func htmlResp(headers, body string) []byte {
	return []byte(fmt.Sprintf("HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\n%sContent-Length: %d\r\n\r\n%s", headers, len(body), body))
}

func TestPaymentPageTamperDetection(t *testing.T) {
	s := newSite(t, func(p *pack.Pack) {
		p.Site.PathMarks["/checkout"] = []string{MarkPayment}
	})
	baseHTML := `<html><head><script src="/static/pay.js" integrity="sha256-abc"></script><script>initPay();</script></head><body>ok</body></html>`
	s.web.route("/checkout", htmlResp("Content-Security-Policy: default-src 'self'\r\n", baseHTML))
	req := []byte("GET /checkout HTTP/1.1\r\nHost: www.fixture.example\r\n\r\n")

	// First two identical loads establish baseline with zero tamper alerts.
	want(t, s.do(srcA, req), 200)
	want(t, s.do(srcA, req), 200)
	if n := s.count(RulePaymentTamper); n != 0 {
		t.Fatalf("unexpected tamper alert on baseline/identical reload: %d", n)
	}

	// Injected inline script triggers response.payment-tamper ("scripts changed").
	tampered := `<html><head><script src="/static/pay.js" integrity="sha256-abc"></script><script>initPay();</script><script>skim()</script></head><body>ok</body></html>`
	s.web.route("/checkout", htmlResp("Content-Security-Policy: default-src 'self'\r\n", tampered))
	want(t, s.do(srcA, req), 200)
	ev, ok := s.event(RulePaymentTamper)
	if !ok || !strings.Contains(ev.Detail, "scripts changed") {
		t.Fatalf("expected %s for injected script, got: %+v (%v)", RulePaymentTamper, ev, ok)
	}

	// Dropped security header triggers response.payment-tamper ("security headers changed").
	s.advance(2 * time.Minute)
	s.web.route("/checkout", htmlResp("", baseHTML))
	want(t, s.do(srcA, req), 200)
	foundHeader := false
	for _, e := range s.events {
		if e.Rule == RulePaymentTamper && strings.Contains(e.Detail, "security headers changed") {
			foundHeader = true
		}
	}
	if !foundHeader {
		t.Fatalf("expected %s for dropped CSP header, got events: %+v", RulePaymentTamper, s.events)
	}
}

func TestPaymentScriptAllowlistRejectsUnauthorizedScript(t *testing.T) {
	goodInline := "initPay();"
	sum := sha256.Sum256([]byte(goodInline))
	goodHash := "sha256-" + base64.StdEncoding.EncodeToString(sum[:])

	s := newSite(t, func(p *pack.Pack) {
		p.Site.PathMarks["/checkout"] = []string{MarkPayment}
		p.Site.Allowlists["payment-script-hashes"] = []string{"/static/pay.js", goodHash}
		p.Site.Arming[RulePaymentTamper] = cases.Reject
	})
	req := []byte("GET /checkout HTTP/1.1\r\nHost: www.fixture.example\r\n\r\n")

	// Authorized scripts pass cleanly.
	s.web.route("/checkout", htmlResp("", `<html><body><script src="/static/pay.js"></script><script>`+goodInline+`</script></body></html>`))
	r := s.do(srcA, req)
	want(t, r, 200)
	if !strings.Contains(r.Body, "initPay();") {
		t.Fatalf("authorized payment page was cut: %q", r.Body)
	}
	if n := s.count(RulePaymentTamper); n != 0 {
		t.Fatalf("authorized payment scripts triggered tamper alert: %d", n)
	}

	// Unauthorized script is immediately detected and cut when armed reject.
	s.web.route("/checkout", htmlResp("", `<html><body><script src="/evil/skim.js"></script><p>after</p></body></html>`))
	r = s.do(srcA, req)
	if strings.Contains(r.Body, "<p>after</p>") {
		t.Fatalf("unauthorized payment script was not aborted: %q", r.Body)
	}
	ev, ok := s.event(RulePaymentTamper)
	if !ok || ev.Action != cases.Reject || !strings.Contains(ev.Detail, "/evil/skim.js") {
		t.Fatalf("expected reject event for unauthorized script, got: %+v (%v)", ev, ok)
	}
}

func TestRingPayloadZeroStoresNoRequestBytes(t *testing.T) {
	s := newSite(t, func(p *pack.Pack) {
		p.Site.Thresholds["ring-payload"] = 0
	})
	if s.cfg.CappedBytes != 0 {
		t.Fatalf("CappedBytes = %d, want 0 when ring-payload=0", s.cfg.CappedBytes)
	}
	s.web.route("/submit", []byte("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"))
	req := []byte("POST /submit?note=sensitive-query HTTP/1.1\r\nHost: www.fixture.example\r\nContent-Length: 19\r\n\r\npayload=secret-body")
	want(t, s.do(srcA, req), 200)
	if bytes.Contains(s.srv.Ring().mem, []byte("sensitive-query")) || bytes.Contains(s.srv.Ring().mem, []byte("secret-body")) {
		t.Fatal("ring stored request payload bytes with ring-payload=0")
	}
}

func TestExtractPaymentScriptsMatchesRuntimeAllowlist(t *testing.T) {
	page := `<!doctype html><html><head>
<script src="/static/pay.js"></script>
<script src="https://js.pay.example/v3/sdk.js" integrity="sha384-abc123"></script>
<script>initPay();</script>
<script>initPay();</script>
</head><body>ok</body></html>`

	entries := ExtractPaymentScripts([]byte(page))
	if len(entries) != 3 {
		t.Fatalf("ExtractPaymentScripts returned %d entries (%v), want 3", len(entries), entries)
	}
	allow := make(map[string]bool, len(entries))
	for _, e := range entries {
		allow[e] = true
	}
	var sc paymentScriptScanner
	var unauth []string
	sc.Write([]byte(page), allow, func(item string) {
		unauth = append(unauth, item)
	})
	if len(unauth) != 0 {
		t.Fatalf("extracted allowlist rejected original page scripts: %v (allow=%v)", unauth, entries)
	}

	// Tampered SRI integrity on external script must be rejected.
	tampered := strings.Replace(page, "sha384-abc123", "sha384-EVIL", 1)
	var sc2 paymentScriptScanner
	sc2.Write([]byte(tampered), allow, func(item string) {
		unauth = append(unauth, item)
	})
	if len(unauth) != 1 || unauth[0] != "https://js.pay.example/v3/sdk.js" {
		t.Fatalf("expected tampered SRI script to be rejected, got: %v", unauth)
	}
}
