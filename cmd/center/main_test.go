package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	cases "web-edge-agent/internal/case"
	"web-edge-agent/internal/center"
	"web-edge-agent/internal/pack"
	"web-edge-agent/internal/pack/signer"
)

const host = "web-fixture-01"

func center1(t *testing.T, want int, args ...string) (string, string) {
	t.Helper()
	var out, errOut bytes.Buffer
	if got := run(args, &out, &errOut); got != want {
		t.Fatalf("center %s: exit %d, want %d\nstdout: %s\nstderr: %s", strings.Join(args, " "), got, want, &out, &errOut)
	}
	return out.String(), errOut.String()
}

// sealedPack is what packsign writes on the workstation. The key is made
// for this test and is never given to the center.
func sealedPack(t *testing.T, seq uint64) (ed25519.PublicKey, string) {
	t.Helper()
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	var rule pack.RulePart
	var site pack.SitePart
	for name, v := range map[string]any{"rule.json": &rule, "site.json": &site} {
		data, err := os.ReadFile(filepath.Join("..", "..", "internal", "pack", "testdata", name))
		if err != nil {
			t.Fatal(err)
		}
		if err := json.Unmarshal(data, v); err != nil {
			t.Fatal(err)
		}
	}
	raw, err := signer.Seal(key, rule, site, seq, time.Now().Add(24*time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "host.pack")
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	return pub, path
}

func TestOperatorCommandsAndServe(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "center")
	center1(t, 0, "init", "-dir", dir, "-name", "127.0.0.1, center.fixture.example")
	// A second init never replaces an authority hosts already pin.
	center1(t, 1, "init", "-dir", dir, "-name", "127.0.0.1")

	token, _ := center1(t, 0, "token", "-dir", dir, "-host", host)
	token = strings.TrimSpace(token)
	if len(token) < 40 {
		t.Fatalf("token %q is too short", token)
	}
	center1(t, 1, "token", "-dir", dir, "-host", "../etc")

	pub, packPath := sealedPack(t, 4)
	out, _ := center1(t, 0, "addpack", "-dir", dir, "-file", packPath)
	if !strings.Contains(out, "sequence 4") || !strings.Contains(out, pack.KeyID(pub)) {
		t.Fatalf("addpack output %q", out)
	}
	center1(t, 1, "addpack", "-dir", dir, "-file", packPath) // not newer
	notPack := filepath.Join(t.TempDir(), "x.pack")
	os.WriteFile(notPack, []byte(`{"format":"wea-pack/1"}`), 0o600)
	center1(t, 1, "addpack", "-dir", dir, "-file", notPack)

	// serve, on a loopback listener.
	store, err := center.OpenStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- serve(ctx, ln, dir, store) }()
	defer func() {
		cancel()
		if err := <-done; err != nil {
			t.Errorf("serve: %v", err)
		}
	}()
	base := "https://" + ln.Addr().String()

	caPEM, err := os.ReadFile(filepath.Join(dir, "ca.crt"))
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(caPEM) {
		t.Fatal("ca.crt is not a certificate")
	}
	client := func(cert *tls.Certificate) *http.Client {
		cfg := &tls.Config{RootCAs: pool}
		if cert != nil {
			cfg.Certificates = []tls.Certificate{*cert}
		}
		tr := &http.Transport{TLSClientConfig: cfg}
		t.Cleanup(tr.CloseIdleConnections)
		return &http.Client{Transport: tr, Timeout: 10 * time.Second}
	}
	post := func(c *http.Client, path string, v any) (int, []byte) {
		t.Helper()
		data, _ := json.Marshal(v)
		resp, err := c.Post(base+path, "application/json", bytes.NewReader(data))
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		body, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, body
	}

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	csr, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{}, key)
	if err != nil {
		t.Fatal(err)
	}
	info := center.HostInfo{OS: "Debian 12", Services: []string{"nginx.service"}}
	status, body := post(client(nil), "/v1/enroll", center.EnrollRequest{Token: token, CSR: csr, HostInfo: info})
	if status != http.StatusOK {
		t.Fatalf("enroll: status %d: %s", status, body)
	}
	var enrolled center.EnrollResponse
	json.Unmarshal(body, &enrolled)
	block, _ := pem.Decode([]byte(enrolled.Certificate))
	if block == nil {
		t.Fatal("no certificate issued")
	}
	agent := client(&tls.Certificate{Certificate: [][]byte{block.Bytes}, PrivateKey: key})

	now := time.Now()
	status, body = post(agent, "/v1/cases", center.CaseRecord{
		ID: 1, Rule: "fixture.body-marker", Unit: "fixture.service", Action: cases.AlertOnly,
		State: cases.Open, Reason: "pattern matched <b>&\"quoted\"", OpenedAt: now, UpdatedAt: now,
	})
	if status != http.StatusNoContent {
		t.Fatalf("case: status %d: %s", status, body)
	}
	resp, err := agent.Get(base + "/v1/pack?after=0")
	if err != nil {
		t.Fatal(err)
	}
	served, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	signed, _ := os.ReadFile(packPath)
	if resp.StatusCode != http.StatusOK || !bytes.Equal(served, signed) || resp.Header.Get("X-Pack-Sequence") != "4" {
		t.Fatalf("pack: status %d, identical=%v", resp.StatusCode, bytes.Equal(served, signed))
	}

	out, _ = center1(t, 0, "hosts", "-dir", dir)
	if !strings.Contains(out, host+"\tok\tenrolled") {
		t.Errorf("hosts output %q", out)
	}
	out, _ = center1(t, 0, "cases", "-dir", dir, "-host", host)
	if !strings.Contains(out, "1\topen\t") || !strings.Contains(out, `reason="pattern matched <b>&\"quoted\""`) {
		t.Errorf("cases output %q", out)
	}
	center1(t, 1, "cases", "-dir", dir, "-host", "web-unknown")

	center1(t, 0, "return", "-dir", dir, "-host", host)
	center1(t, 0, "revoke", "-dir", dir, "-host", host)
	if status, _ := post(agent, "/v1/checkin", info); status != http.StatusForbidden {
		t.Errorf("checkin after revoke: status %d", status)
	}
	out, _ = center1(t, 0, "hosts", "-dir", dir)
	if !strings.Contains(out, "revoked") {
		t.Errorf("hosts output after revoke %q", out)
	}
}

func TestUsageAndNoSigningCommand(t *testing.T) {
	center1(t, 2)
	// The center has no command that makes a key or signs a pack.
	for _, cmd := range []string{"sign", "keygen", "seal", "pack"} {
		_, errOut := center1(t, 2, cmd, "-dir", t.TempDir())
		if !strings.Contains(errOut, "usage: center") {
			t.Errorf("%s: %q", cmd, errOut)
		}
	}
	if strings.Contains(usage, "\n  sign") || strings.Contains(usage, "keygen") {
		t.Error("usage offers a signing command")
	}
	for _, args := range [][]string{
		{"init"}, {"init", "-dir", t.TempDir()}, {"token", "-dir", t.TempDir()},
		{"addpack", "-dir", t.TempDir()}, {"serve", "-dir", t.TempDir()},
		{"hosts", "-dir", t.TempDir(), "extra"}, {"serve", "-dir", t.TempDir(), "-listen", "127.0.0.1:0"},
	} {
		center1(t, 1, args...)
	}
	center1(t, 1, "hosts", "-nope")
	center1(t, 2, "hosts", "-h")
}
