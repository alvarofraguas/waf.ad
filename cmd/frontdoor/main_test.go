package main

import (
	"bufio"
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"web-edge-agent/internal/frontdoor"
	"web-edge-agent/internal/pack"
	"web-edge-agent/internal/pack/signer"
)

// The test signs its own packs with a key made for the test. The front door
// program itself holds no signing key and does not import the signer.

func writeKey(t *testing.T, dir, name string) ed25519.PrivateKey {
	t.Helper()
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, name), pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}), 0o644); err != nil {
		t.Fatal(err)
	}
	return key
}

func sealed(t *testing.T, key ed25519.PrivateKey, sequence uint64, edit func(*pack.SitePart)) []byte {
	t.Helper()
	var rule pack.RulePart
	var site pack.SitePart
	for name, v := range map[string]any{"rule.json": &rule, "site.json": &site} {
		data, err := os.ReadFile(filepath.Join("..", "..", "internal", "frontdoor", "testdata", name))
		if err != nil {
			t.Fatal(err)
		}
		if err := json.Unmarshal(data, v); err != nil {
			t.Fatal(err)
		}
	}
	if edit != nil {
		edit(&site)
	}
	raw, err := signer.Seal(key, rule, site, sequence, time.Date(2031, 1, 1, 0, 0, 0, 0, time.UTC))
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func TestLoadConfig(t *testing.T) {
	dir := t.TempDir()
	key := writeKey(t, dir, "signing.pub")
	other := writeKey(t, dir, "other.pub")
	o := &options{host: "web-fixture-01", packPath: filepath.Join(dir, "host.pack"), pubPath: filepath.Join(dir, "signing.pub"), forwardHeader: true}
	put := func(raw []byte) {
		t.Helper()
		if err := os.WriteFile(o.packPath, raw, 0o644); err != nil {
			t.Fatal(err)
		}
	}

	put(sealed(t, key, 3, nil))
	cfg, seq, err := loadConfig(o, 0)
	if err != nil {
		t.Fatal(err)
	}
	if seq != 3 || !cfg.Hosts["www.fixture.example"] || len(cfg.Patterns) != 4 || cfg.HTTPS || !cfg.ForwardHeader {
		t.Fatalf("config from the signed pack: seq=%d %+v", seq, cfg)
	}

	// A pack whose sequence number is not higher is refused.
	if _, _, err := loadConfig(o, 3); !errors.Is(err, pack.ErrSequence) {
		t.Fatalf("same sequence: %v", err)
	}
	// A pack signed by a key the operator has not accepted is refused.
	put(sealed(t, other, 4, nil))
	if _, _, err := loadConfig(o, 3); !errors.Is(err, pack.ErrUnknownKey) {
		t.Fatalf("unknown key: %v", err)
	}
	// An unsigned pack is refused.
	var env pack.Envelope
	if err := json.Unmarshal(sealed(t, key, 4, nil), &env); err != nil {
		t.Fatal(err)
	}
	env.Site.Sig = nil
	unsigned, _ := json.Marshal(env)
	put(unsigned)
	if _, _, err := loadConfig(o, 3); !errors.Is(err, pack.ErrUnsigned) {
		t.Fatalf("unsigned: %v", err)
	}
	// A pack for another host is refused.
	put(sealed(t, key, 4, func(s *pack.SitePart) { s.Host = "web-fixture-02" }))
	if _, _, err := loadConfig(o, 3); !errors.Is(err, pack.ErrWrongHost) {
		t.Fatalf("wrong host: %v", err)
	}
	// A signed pack the front door cannot understand is refused too.
	put(sealed(t, key, 4, func(s *pack.SitePart) { s.PathMarks["/x"] = []string{"teleport"} }))
	if _, _, err := loadConfig(o, 3); err == nil {
		t.Fatal("a pack with an unknown path mark was put in force")
	}
	put(sealed(t, key, 4, nil))
	if _, seq, err := loadConfig(o, 3); err != nil || seq != 4 {
		t.Fatalf("next pack: seq=%d, %v", seq, err)
	}
}

func TestFlags(t *testing.T) {
	var stderr bytes.Buffer
	if _, err := parse([]string{"-listen", ":0"}, &stderr); err == nil {
		t.Fatal("missing flags were accepted")
	}
	full := []string{"-listen", ":0", "-backend", "127.0.0.1:1", "-host", "h", "-pack", "p", "-pub", "k", "-state", "s"}
	o, err := parse(full, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	// HTTP/2 is offered in the TLS handshake unless the operator turns it
	// off; prior knowledge without TLS is off unless it is turned on.
	if !o.h2 || o.h2c || strings.Join(nextProtos(o.h2), ",") != "h2,http/1.1" {
		t.Fatalf("defaults: h2=%v h2c=%v", o.h2, o.h2c)
	}
	if o, err = parse(append(full, "-h2=false", "-h2c"), io.Discard); err != nil || o.h2 || !o.h2c || strings.Join(nextProtos(o.h2), ",") != "http/1.1" {
		t.Fatalf("-h2=false -h2c: %+v, %v", o, err)
	}
	if _, err := parse(append(full, "-cert", "c"), io.Discard); err == nil {
		t.Fatal("-cert without -certkey was accepted")
	}
	if _, err := parse(append(full, "-backend-tls"), io.Discard); err == nil {
		t.Fatal("-backend-tls without the site certificate was accepted")
	}
	// The program cannot start without a pack that verifies.
	dir := t.TempDir()
	writeKey(t, dir, "signing.pub")
	args := []string{"-listen", "127.0.0.1:0", "-backend", "127.0.0.1:1", "-host", "web-fixture-01",
		"-pack", filepath.Join(dir, "missing.pack"), "-pub", filepath.Join(dir, "signing.pub"), "-state", dir}
	if err := run(args, io.Discard); err == nil {
		t.Fatal("the front door started with no pack")
	}
}

func withGOOS(t *testing.T, name string) {
	t.Helper()
	old := goos
	goos = name
	t.Cleanup(func() { goos = old })
}

func TestTransparentFlags(t *testing.T) {
	base := []string{"-host", "h", "-pack", "p", "-pub", "k", "-state", "s"}
	args := func(listen, backend string, more ...string) []string {
		return append(append(append([]string{}, base...), "-listen", listen, "-backend", backend), more...)
	}

	// Off Linux the mode is refused, and the error says what to use instead.
	for _, name := range []string{"windows", "darwin", "freebsd"} {
		withGOOS(t, name)
		_, err := parse(args("127.0.0.1:8080", "127.0.0.1:80", "-transparent"), io.Discard)
		if err == nil || !strings.Contains(err.Error(), "-transparent needs Linux") || !strings.Contains(err.Error(), name) {
			t.Fatalf("%s: -transparent: %v", name, err)
		}
		// Without the flag nothing changes on that platform.
		if _, err := parse(args(":80", "127.0.0.1:8080", "-forward-header"), io.Discard); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
	}

	withGOOS(t, "linux")
	o, err := parse(args("127.0.0.1:8080", "127.0.0.1:80", "-transparent"), io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	if o.listenAddr.String() != "127.0.0.1:8080" || o.upstream.V4.String() != "127.0.0.1:80" || o.upstream.V6.IsValid() {
		t.Fatalf("transparent options: %+v", o)
	}
	o, err = parse(args("[::1]:8080", "[::1]:80", "-transparent"), io.Discard)
	if err != nil || o.upstream.V6.String() != "[::1]:80" || o.upstream.V4.IsValid() {
		t.Fatalf("IPv6 loopback: %+v, %v", o, err)
	}
	for name, a := range map[string][]string{
		"public listener":  args("0.0.0.0:8080", "127.0.0.1:80", "-transparent"),
		"no listener host": args(":8080", "127.0.0.1:80", "-transparent"),
		"public backend":   args("127.0.0.1:8080", "192.0.2.1:80", "-transparent"),
		"backend name":     args("127.0.0.1:8080", "localhost:80", "-transparent"),
		"mixed families":   args("127.0.0.1:8080", "[::1]:80", "-transparent"),
	} {
		if _, err := parse(a, io.Discard); err == nil {
			t.Errorf("%s was accepted", name)
		}
	}

	// The health listener is loopback only.
	if _, err := parse(args(":80", "127.0.0.1:8080", "-health", "127.0.0.1:47100", "-wait-for-port"), io.Discard); err != nil {
		t.Fatal(err)
	}
	for _, h := range []string{"0.0.0.0:47100", ":47100", "192.0.2.1:47100", "127.0.0.1:0", "localhost:47100"} {
		if _, err := parse(args(":80", "127.0.0.1:8080", "-health", h), io.Discard); err == nil {
			t.Errorf("-health %s was accepted", h)
		}
	}
}

// Off Linux the whole program refuses -transparent before it opens anything.
func TestRunRefusesTransparentOffLinux(t *testing.T) {
	withGOOS(t, "windows")
	dir := t.TempDir()
	err := run([]string{"-transparent", "-listen", "127.0.0.1:8080", "-backend", "127.0.0.1:80", "-host", "h",
		"-pack", filepath.Join(dir, "host.pack"), "-pub", filepath.Join(dir, "signing.pub"), "-state", dir}, io.Discard)
	if err == nil || !strings.Contains(err.Error(), "-transparent needs Linux") {
		t.Fatalf("run: %v", err)
	}
	if entries, _ := os.ReadDir(dir); len(entries) != 0 {
		t.Fatalf("files were created: %v", entries)
	}
}

func TestListenPort(t *testing.T) {
	busy := errors.New("address in use")
	// Without -wait-for-port the first failure is the answer.
	if _, err := listenPort(func() (net.Listener, error) { return nil, busy }, false, time.Millisecond, io.Discard); !errors.Is(err, busy) {
		t.Fatalf("no wait: %v", err)
	}
	// With it the front door keeps trying until the port is free.
	tries := 0
	var log bytes.Buffer
	l, err := listenPort(func() (net.Listener, error) {
		if tries++; tries < 4 {
			return nil, busy
		}
		return net.Listen("tcp", "127.0.0.1:0")
	}, true, time.Millisecond, &log)
	if err != nil || tries != 4 {
		t.Fatalf("wait: tries=%d, %v", tries, err)
	}
	defer l.Close()
	if !strings.Contains(log.String(), "waiting for the port") {
		t.Fatalf("log: %q", log.String())
	}
}

func TestServeHealth(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() { serveHealth(l, nil, nil); close(done) }()
	for i := 0; i < 3; i++ {
		c, err := net.DialTimeout("tcp", l.Addr().String(), time.Second)
		if err != nil {
			t.Fatal(err)
		}
		c.SetReadDeadline(time.Now().Add(time.Second))
		if n, err := c.Read(make([]byte, 1)); n != 0 || err == nil {
			t.Fatalf("health connection carried data: n=%d err=%v", n, err)
		}
		c.Close()
	}
	// Closed with the program: the probe then fails.
	l.Close()
	<-done
	if c, err := net.DialTimeout("tcp", l.Addr().String(), time.Second); err == nil {
		c.Close()
		t.Fatal("the health listener still accepts")
	}
}

type peerConn struct {
	net.Conn
	remote net.Addr
}

func (c peerConn) RemoteAddr() net.Addr { return c.remote }

// WEA-040: a web server that accepts the connection and then says nothing
// does not hold the request. The TLS handshake has a deadline, the dial
// fails inside it, and the client is answered 502.
func TestBackendHandshakeTimesOut(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	stop := make(chan struct{})
	defer close(stop)
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() { <-stop; c.Close() }() // accepted, and never written to
		}
	}()
	const limit = 300 * time.Millisecond
	dial := backendTLSDialer(func(netip.AddrPort) (net.Conn, error) {
		return net.DialTimeout("tcp", l.Addr().String(), 5*time.Second)
	}, &siteCert{}, limit)

	start := time.Now()
	c, err := dial(netip.AddrPort{})
	took := time.Since(start)
	if err == nil {
		c.Close()
		t.Fatal("the dial succeeded against a web server that never answered the handshake")
	}
	var ne net.Error
	if !errors.As(err, &ne) || !ne.Timeout() || took < limit-50*time.Millisecond || took > limit+3*time.Second {
		t.Fatalf("dial returned %v after %v; the limit is %v", err, took, limit)
	}

	dir := t.TempDir()
	key := writeKey(t, dir, "signing.pub")
	o := &options{host: "web-fixture-01", packPath: filepath.Join(dir, "host.pack"), pubPath: filepath.Join(dir, "signing.pub")}
	if err := os.WriteFile(o.packPath, sealed(t, key, 1, nil), 0o644); err != nil {
		t.Fatal(err)
	}
	cfg, _, err := loadConfig(o, 0)
	if err != nil {
		t.Fatal(err)
	}
	srv, err := frontdoor.New(cfg, frontdoor.Options{Dial: dial})
	if err != nil {
		t.Fatal(err)
	}
	near, far := net.Pipe()
	defer near.Close()
	go srv.Handle(peerConn{far, &net.TCPAddr{IP: net.IPv4(203, 0, 113, 10), Port: 40000}})
	start = time.Now()
	go near.Write([]byte("GET / HTTP/1.1\r\nHost: www.fixture.example\r\n\r\n"))
	near.SetReadDeadline(time.Now().Add(limit + 5*time.Second))
	resp, err := http.ReadResponse(bufio.NewReader(near), nil)
	if err != nil {
		t.Fatalf("no answer after %v: %v", time.Since(start), err)
	}
	if resp.StatusCode != 502 || time.Since(start) > limit+3*time.Second {
		t.Fatalf("answer %d after %v", resp.StatusCode, time.Since(start))
	}
}

// The fault log is one file that does not grow over its bound, and the first
// line of each entry also goes to stderr.
func TestFaultLogIsBounded(t *testing.T) {
	var stderr bytes.Buffer
	l := &faultLog{path: filepath.Join(t.TempDir(), faultLogName), max: 1000, stderr: &stderr}
	entry := []byte("2026-12-06T00:00:00Z frontdoor: fault at fixture.go:1: fixture\n" + strings.Repeat("stack line\n", 30))
	for i := 0; i < 10; i++ {
		if _, err := l.Write(entry); err != nil {
			t.Fatal(err)
		}
		fi, err := os.Stat(l.path)
		if err != nil || fi.Size() > l.max || fi.Size() < int64(len(entry)) {
			t.Fatalf("after %d entries: size %v, %v", i+1, fi, err)
		}
	}
	data, _ := os.ReadFile(l.path)
	if !bytes.HasSuffix(data, entry) {
		t.Fatal("the last entry is not in the file")
	}
	if n := strings.Count(stderr.String(), "frontdoor: fault at fixture.go:1: fixture; the stack is in "); n != 10 || strings.Contains(stderr.String(), "stack line") {
		t.Fatalf("stderr = %q", stderr.String())
	}
	// An entry larger than the bound is cut to it.
	if _, err := l.Write(bytes.Repeat([]byte("x"), 5000)); err != nil {
		t.Fatal(err)
	}
	if fi, _ := os.Stat(l.path); fi.Size() != l.max {
		t.Fatalf("size %d", fi.Size())
	}
}
