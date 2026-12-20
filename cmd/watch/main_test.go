package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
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

	"web-edge-agent/internal/agent/wire/wiretest"
	"web-edge-agent/internal/center"
	"web-edge-agent/internal/watch"
)

const host = "web-fixture-01"

func noEnv(string) string { return "" }

func watch1(t *testing.T, want int, args ...string) (string, string) {
	t.Helper()
	var out, errOut bytes.Buffer
	if got := run(context.Background(), args, &out, &errOut, noEnv); got != want {
		t.Fatalf("watch %s: exit %d, want %d\nstdout: %s\nstderr: %s", strings.Join(args, " "), got, want, &out, &errOut)
	}
	return out.String(), errOut.String()
}

func TestUsageAndFlags(t *testing.T) {
	if _, errOut := watch1(t, 2); !strings.Contains(errOut, "usage: watch") {
		t.Fatalf("usage: %s", errOut)
	}
	watch1(t, 2, "sign")
	watch1(t, 2, "addpack", "-dir", t.TempDir())
	watch1(t, 1, "hosts")
	watch1(t, 1, "token", "-dir", t.TempDir())
	watch1(t, 1, "init", "-dir", t.TempDir())
	watch1(t, 1, "serve", "-dir", t.TempDir())
	if _, errOut := watch1(t, 1, "token", "-dir", t.TempDir(), "-host", "Not A Host"); !strings.Contains(errOut, "host name") {
		t.Fatalf("a bad host name: %s", errOut)
	}
	// A bot token with no chat id is a mistake, not a quiet state.
	var out, errOut bytes.Buffer
	env := func(k string) string { return map[string]string{watch.EnvToken: "fixture-watch-bot-value"}[k] }
	if got := run(context.Background(), []string{"serve", "-dir", t.TempDir(), "-listen", "127.0.0.1:0"}, &out, &errOut, env); got != 1 ||
		!strings.Contains(errOut.String(), watch.EnvChat) || strings.Contains(errOut.String(), "fixture-watch-bot-value") {
		t.Fatalf("exit %d: %s", got, &errOut)
	}
}

// The whole path on a loopback listener: init, token, serve, an enrollment
// and a heartbeat as a notifier makes them, and the roster "watch hosts"
// prints. No bot token is set, so alerts are logged and nothing is sent.
func TestServeAndRoster(t *testing.T) {
	dir := t.TempDir()
	if out, _ := watch1(t, 0, "init", "-dir", dir, "-name", "127.0.0.1"); !strings.Contains(out, "ca.crt") {
		t.Fatalf("init: %s", out)
	}
	watch1(t, 1, "init", "-dir", dir, "-name", "127.0.0.1") // never over an authority hosts pin
	token, _ := watch1(t, 0, "token", "-dir", dir, "-host", host)
	token = strings.TrimSpace(token)
	watch1(t, 0, "token", "-dir", dir, "-host", "web-fixture-02")

	store, err := center.OpenStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	var log bytes.Buffer
	done := make(chan error, 1)
	go func() { done <- serve(ctx, ln, dir, store, nil, &log) }()
	stopped := false
	stop := func() {
		if !stopped {
			stopped = true
			cancel()
			if err := <-done; err != nil {
				t.Errorf("serve: %v", err)
			}
		}
	}
	defer stop()

	caPEM, err := os.ReadFile(filepath.Join(dir, "ca.crt"))
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AppendCertsFromPEM(caPEM)
	base := "https://" + ln.Addr().String()
	client := func(cert *tls.Certificate) *http.Client {
		cfg := &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS13}
		if cert != nil {
			cfg.Certificates = []tls.Certificate{*cert}
		}
		tr := &http.Transport{TLSClientConfig: cfg}
		t.Cleanup(tr.CloseIdleConnections)
		return &http.Client{Transport: tr, Timeout: 10 * time.Second}
	}
	post := func(c *http.Client, path string, body []byte) (int, []byte) {
		t.Helper()
		resp, err := c.Post(base+path, "application/json", bytes.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		data, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, data
	}

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	csr, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{}, key)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := json.Marshal(center.EnrollRequest{Token: token, CSR: csr, HostInfo: center.HostInfo{OS: "linux"}})
	status, reply := post(client(nil), "/v1/enroll", body)
	if status != http.StatusOK {
		t.Fatalf("enroll: status %d: %s", status, reply)
	}
	var enrolled center.EnrollResponse
	if err := json.Unmarshal(reply, &enrolled); err != nil {
		t.Fatal(err)
	}
	block, _ := pem.Decode([]byte(enrolled.Certificate))
	if block == nil {
		t.Fatal("no certificate in the enroll response")
	}
	notifier := client(&tls.Certificate{Certificate: [][]byte{block.Bytes}, PrivateKey: key})

	hb := wiretest.Heartbeat(host)
	if status, reply := post(notifier, "/v1/checkin", wiretest.Report(t, &hb, false)); status != http.StatusNoContent || len(reply) != 0 {
		t.Fatalf("heartbeat: status %d, body %q", status, reply)
	}
	if status, _ := post(client(nil), "/v1/checkin", wiretest.Report(t, &hb, false)); status != http.StatusUnauthorized {
		t.Fatalf("a heartbeat with no client certificate: status %d", status)
	}
	// Stopping the server saves the roster.
	stop()

	out, _ := watch1(t, 0, "hosts", "-dir", dir)
	lines := strings.Split(strings.TrimSpace(out), "\n")
	// A host with a token that never enrolled is not on the roster.
	if len(lines) != 1 || !strings.HasPrefix(lines[0], host+"\tok\tlast_seen=20") || !strings.Contains(lines[0], "pack=7") {
		t.Fatalf("watch hosts:\n%s", out)
	}
	if !strings.Contains(log.String(), watch.EnvToken+" is not set") {
		t.Fatalf("log:\n%s", &log)
	}

	if out, _ := watch1(t, 0, "revoke", "-dir", dir, "-host", host); !strings.Contains(out, "revoked") {
		t.Fatalf("revoke: %s", out)
	}
	if out, _ := watch1(t, 0, "hosts", "-dir", dir); !strings.HasPrefix(out, host+"\trevoked\t") {
		t.Fatalf("watch hosts after the revoke:\n%s", out)
	}
}

func TestBanCLICommands(t *testing.T) {
	dir := t.TempDir()
	out, _ := watch1(t, 0, "bans", "-dir", dir)
	if !strings.Contains(out, "no active perimeter bans") {
		t.Fatalf("empty bans: %s", out)
	}
	// Protected loopback IP is refused.
	watch1(t, 1, "ban", "-dir", dir, "-ip", "127.0.0.1")

	out, _ = watch1(t, 0, "ban", "-dir", dir, "-ip", "203.0.113.44", "-ttl", "30m", "-reason", "probe")
	if !strings.Contains(out, "banned 203.0.113.44") {
		t.Fatalf("ban: %s", out)
	}
	out, _ = watch1(t, 0, "bans", "-dir", dir)
	if !strings.Contains(out, "203.0.113.44") || !strings.Contains(out, "probe") {
		t.Fatalf("bans list:\n%s", out)
	}
	out, _ = watch1(t, 0, "unban", "-dir", dir, "-ip", "203.0.113.44")
	if !strings.Contains(out, "unbanned 203.0.113.44") {
		t.Fatalf("unban: %s", out)
	}
	out, _ = watch1(t, 0, "bans", "-dir", dir)
	if !strings.Contains(out, "no active perimeter bans") {
		t.Fatalf("bans after unban:\n%s", out)
	}
}
