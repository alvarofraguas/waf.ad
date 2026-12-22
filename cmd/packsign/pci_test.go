package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"web-edge-agent/internal/frontdoor"
	"web-edge-agent/internal/pack"
)

func TestPCIFreshHTMLAndSignRoundTrip(t *testing.T) {
	dir := t.TempDir()
	htmlPath := filepath.Join(dir, "checkout.html")
	html := `<!doctype html><html><head>
<script src="/static/pay.js"></script>
<script src="https://js.pay.example/v3/checkout.js" integrity="sha384-sri123"></script>
<script>initCheckout();</script>
</head><body>pay</body></html>`
	if err := os.WriteFile(htmlPath, []byte(html), 0o600); err != nil {
		t.Fatal(err)
	}

	siteOut := filepath.Join(dir, "site-pci.json")
	var stdout, stderr bytes.Buffer
	rc := run([]string{
		"pci",
		"-host", "bank-web-01",
		"-site-hosts", "pay.bank.example,checkout.bank.example",
		"-payment-path", "/checkout",
		"-payment-path", "/pay/confirm",
		"-scan-html", htmlPath,
		"-out", siteOut,
	}, &stdout, &stderr)
	if rc != 0 {
		t.Fatalf("packsign pci failed (rc=%d): stderr=%s", rc, stderr.String())
	}

	raw, err := os.ReadFile(siteOut)
	if err != nil {
		t.Fatal(err)
	}
	var sp pack.SitePart
	if err := json.Unmarshal(raw, &sp); err != nil {
		t.Fatalf("decode emitted site.json: %v", err)
	}
	if sp.Host != "bank-web-01" {
		t.Fatalf("host = %q, want bank-web-01", sp.Host)
	}
	if sp.Thresholds["tls-min"] != 13 || sp.Thresholds["ring-payload"] != 0 || sp.Thresholds["page-hold"] != 0 || sp.Thresholds["host-settings"] != 0 || sp.Thresholds["event-log"] != 1 {
		t.Fatalf("unexpected thresholds: %+v", sp.Thresholds)
	}
	if sp.Arming[frontdoor.RulePaymentTamper] != "reject" {
		t.Fatalf("arming[%s] = %q, want reject", frontdoor.RulePaymentTamper, sp.Arming[frontdoor.RulePaymentTamper])
	}
	if len(sp.PathMarks["/checkout"]) != 1 || sp.PathMarks["/checkout"][0] != "payment" {
		t.Fatalf("unexpected /checkout marks: %+v", sp.PathMarks)
	}
	hashes := sp.Allowlists["payment-script-hashes"]
	if len(hashes) != 3 {
		t.Fatalf("payment-script-hashes = %v, want 3 entries", hashes)
	}

	// Sign and verify the generated site-pci.json with a real key + rule file.
	keyFile := filepath.Join(dir, "op.key")
	pubFile := filepath.Join(dir, "op.pub")
	packFile := filepath.Join(dir, "bank-web-01.pack")
	ruleFile := filepath.Join(dir, "rule.json")
	if err := os.WriteFile(ruleFile, []byte(`{"patterns":[]}`), 0o600); err != nil {
		t.Fatal(err)
	}

	origAsk := askPassphrase
	askPassphrase = func(string) ([]byte, error) { return []byte("test-passphrase-1234"), nil }
	defer func() { askPassphrase = origAsk }()

	stdout.Reset()
	stderr.Reset()
	if rc := run([]string{"keygen", "-key", keyFile, "-pub", pubFile}, &stdout, &stderr); rc != 0 {
		t.Fatalf("keygen failed: %s", stderr.String())
	}
	stdout.Reset()
	stderr.Reset()
	if rc := run([]string{
		"sign", "-key", keyFile, "-rule", ruleFile, "-site", siteOut,
		"-sequence", "1", "-expires", "2099-01-01T00:00:00Z", "-out", packFile,
	}, &stdout, &stderr); rc != 0 {
		t.Fatalf("sign failed: %s", stderr.String())
	}
	stdout.Reset()
	stderr.Reset()
	if rc := run([]string{"verify", "-pub", pubFile, "-host", "bank-web-01", "-pack", packFile}, &stdout, &stderr); rc != 0 {
		t.Fatalf("verify failed: %s", stderr.String())
	}

	// Verify frontdoor loads the signed PCI pack cleanly and enforces all controls.
	pub, err := readPublicKey(pubFile)
	if err != nil {
		t.Fatal(err)
	}
	kr, err := pack.NewKeyring(pub)
	if err != nil {
		t.Fatal(err)
	}
	signedRaw, err := os.ReadFile(packFile)
	if err != nil {
		t.Fatal(err)
	}
	p, err := pack.Open(signedRaw, kr, "bank-web-01")
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := frontdoor.FromPack(p)
	if err != nil {
		t.Fatalf("frontdoor.FromPack rejected PCI pack: %v", err)
	}
	if cfg.TLSMin != 13 || cfg.RingPayload {
		t.Fatalf("frontdoor config mismatch: TLSMin=%d RingPayload=%v", cfg.TLSMin, cfg.RingPayload)
	}
	if len(cfg.PaymentScriptHashes) != 3 {
		t.Fatalf("frontdoor PaymentScriptHashes = %+v, want 3", cfg.PaymentScriptHashes)
	}
}

func TestPCIScanURLAndHardenExistingPack(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Write([]byte(`<html><body><script src="/assets/checkout.js"></script><script>payNow();</script></body></html>`))
	}))
	defer srv.Close()

	dir := t.TempDir()
	// Create an existing site.json with event-log=2 and an existing path mark.
	existing := `{
  "host": "bank-web-02",
  "thresholds": {"event-log": 2, "source-requests": 15000},
  "path_marks": {"/checkout": ["requires_session"]},
  "allowlists": {"site-hosts": ["pay.bank.example"]},
  "unit_map": {"web": ["caddy.service"]}
}`
	inSite := filepath.Join(dir, "existing-site.json")
	if err := os.WriteFile(inSite, []byte(existing), 0o600); err != nil {
		t.Fatal(err)
	}

	// Sign existing site into a host.pack to also test -in host.pack decoding!
	keyFile := filepath.Join(dir, "op.key")
	pubFile := filepath.Join(dir, "op.pub")
	inPack := filepath.Join(dir, "existing.pack")
	ruleFile := filepath.Join(dir, "rule.json")
	if err := os.WriteFile(ruleFile, []byte(`{"patterns":[]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	origAsk := askPassphrase
	askPassphrase = func(string) ([]byte, error) { return []byte("test-passphrase-1234"), nil }
	defer func() { askPassphrase = origAsk }()

	var stdout, stderr bytes.Buffer
	if rc := run([]string{"keygen", "-key", keyFile, "-pub", pubFile}, &stdout, &stderr); rc != 0 {
		t.Fatalf("keygen failed: %s", stderr.String())
	}
	if rc := run([]string{"sign", "-key", keyFile, "-rule", ruleFile, "-site", inSite, "-sequence", "5", "-expires", "2099-01-01T00:00:00Z", "-out", inPack}, &stdout, &stderr); rc != 0 {
		t.Fatalf("sign failed: %s", stderr.String())
	}

	stdout.Reset()
	stderr.Reset()
	outSite := filepath.Join(dir, "hardened-site.json")
	rc := run([]string{
		"pci",
		"-in", inPack,
		"-scan-url", srv.URL + "/checkout",
		"-insecure",
		"-tls-min", "12",
		"-observe",
		"-out", outSite,
	}, &stdout, &stderr)
	if rc != 0 {
		t.Fatalf("packsign pci -in host.pack failed (rc=%d): %s", rc, stderr.String())
	}

	raw, err := os.ReadFile(outSite)
	if err != nil {
		t.Fatal(err)
	}
	var sp pack.SitePart
	if err := json.Unmarshal(raw, &sp); err != nil {
		t.Fatal(err)
	}
	if sp.Host != "bank-web-02" {
		t.Fatalf("host = %q, want bank-web-02", sp.Host)
	}
	if sp.Sequence != 0 || !sp.Expires.IsZero() || sp.RuleSHA256 != "" {
		t.Fatalf("envelope fields must be stripped for packsign sign: seq=%d exp=%v hash=%q", sp.Sequence, sp.Expires, sp.RuleSHA256)
	}
	// Stricter existing event-log=2 and source-requests=15000 must be preserved.
	if sp.Thresholds["event-log"] != 2 || sp.Thresholds["source-requests"] != 15000 || sp.Thresholds["tls-min"] != 12 {
		t.Fatalf("thresholds = %+v", sp.Thresholds)
	}
	if sp.Arming[frontdoor.RulePaymentTamper] != "alert_only" {
		t.Fatalf("expected alert_only with -observe, got %q", sp.Arming[frontdoor.RulePaymentTamper])
	}
	// Existing requires_session mark on /checkout must be preserved alongside payment.
	marks := strings.Join(sp.PathMarks["/checkout"], ",")
	if marks != "payment,requires_session" {
		t.Fatalf("marks = %q, want payment,requires_session", marks)
	}
	if len(sp.Allowlists["payment-script-hashes"]) != 2 {
		t.Fatalf("expected 2 scanned scripts from URL, got %v", sp.Allowlists["payment-script-hashes"])
	}
	if len(sp.UnitMap["web"]) != 1 || sp.UnitMap["web"][0] != "caddy.service" {
		t.Fatalf("unit_map not preserved: %+v", sp.UnitMap)
	}
}

func TestPCIValidationErrors(t *testing.T) {
	var stdout, stderr bytes.Buffer
	if rc := run([]string{"pci", "-host", "web-01", "-tls-min", "11"}, &stdout, &stderr); rc == 0 {
		t.Fatal("expected failure for -tls-min 11")
	}
	stderr.Reset()
	if rc := run([]string{"pci"}, &stdout, &stderr); rc == 0 {
		t.Fatal("expected failure without -host or -in")
	}
	stderr.Reset()
	if rc := run([]string{"pci", "-host", "web-01", "-payment-path", "checkout"}, &stdout, &stderr); rc == 0 {
		t.Fatal("expected failure for payment-path without leading /")
	}
}
