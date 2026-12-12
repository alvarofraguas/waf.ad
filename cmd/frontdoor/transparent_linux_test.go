//go:build linux

package main

import (
	"bufio"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

func freePort(t *testing.T) int {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	return l.Addr().(*net.TCPAddr).Port
}

// The whole program in transparent mode, on loopback only: a client that
// connects from 127.0.0.2 is seen by the fixture web server as 127.0.0.2,
// not as the front door. Marking a socket transparent needs CAP_NET_ADMIN,
// so the test is skipped without it (WEA_NETNS=require makes that a
// failure, as in internal/attach). No address off the host is used.
func TestTransparentLoopback(t *testing.T) {
	lc := net.ListenConfig{Control: func(_, _ string, c syscall.RawConn) error {
		var serr error
		if err := c.Control(func(fd uintptr) { serr = syscall.SetsockoptInt(int(fd), syscall.SOL_IP, syscall.IP_TRANSPARENT, 1) }); err != nil {
			return err
		}
		return serr
	}}
	probe, err := lc.Listen(t.Context(), "tcp4", "127.0.0.1:0")
	if err != nil {
		if os.Getenv("WEA_NETNS") == "require" {
			t.Fatalf("CAP_NET_ADMIN is required: %v", err)
		}
		t.Skipf("no CAP_NET_ADMIN: %v", err)
	}
	probe.Close()

	seen := make(chan string, 4)
	web, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer web.Close()
	go http.Serve(web, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen <- r.RemoteAddr
		io.WriteString(w, "fixture page\n")
	}))

	dir := t.TempDir()
	key := writeKey(t, dir, "signing.pub")
	if err := os.WriteFile(filepath.Join(dir, "host.pack"), sealed(t, key, 1, nil), 0o644); err != nil {
		t.Fatal(err)
	}
	listen := fmt.Sprintf("127.0.0.1:%d", freePort(t))
	done := make(chan error, 1)
	var log strings.Builder
	go func() {
		done <- run([]string{"-transparent", "-listen", listen, "-backend", web.Addr().String(), "-host", "web-fixture-01",
			"-pack", filepath.Join(dir, "host.pack"), "-pub", filepath.Join(dir, "signing.pub"), "-state", dir}, &log)
	}()

	// The health signal on Linux: the listener accepts.
	var c net.Conn
	d := net.Dialer{Timeout: time.Second, LocalAddr: &net.TCPAddr{IP: net.IPv4(127, 0, 0, 2)}}
	for deadline := time.Now().Add(5 * time.Second); ; time.Sleep(20 * time.Millisecond) {
		if c, err = d.Dial("tcp", listen); err == nil {
			break
		}
		select {
		case rerr := <-done:
			t.Fatalf("the front door ended: %v\n%s", rerr, log.String())
		default:
		}
		if time.Now().After(deadline) {
			t.Fatalf("the front door does not accept: %v", err)
		}
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(5 * time.Second))
	io.WriteString(c, "GET / HTTP/1.1\r\nHost: www.fixture.example\r\nConnection: close\r\n\r\n")
	resp, err := http.ReadResponse(bufio.NewReader(c), nil)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != 200 || string(body) != "fixture page\n" {
		t.Fatalf("through the front door: %d %q", resp.StatusCode, body)
	}
	select {
	case remote := <-seen:
		if !strings.HasPrefix(remote, "127.0.0.2:") {
			t.Fatalf("the web server saw %s, not the client 127.0.0.2", remote)
		}
	case <-time.After(time.Second):
		t.Fatal("the web server saw no request")
	}

	// SIGTERM closes the listener; the probe then fails.
	syscall.Kill(os.Getpid(), syscall.SIGTERM)
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("run: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the front door did not stop")
	}
	if c2, err := net.DialTimeout("tcp", listen, time.Second); err == nil {
		c2.Close()
		t.Fatal("the listener still accepts after the front door stopped")
	}
}
