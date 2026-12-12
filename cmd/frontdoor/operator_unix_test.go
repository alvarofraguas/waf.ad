//go:build unix

package main

import (
	"bytes"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"web-edge-agent/cmd/frontdoor/operator"
	"web-edge-agent/internal/frontdoor"
)

// shortDir is a state directory whose socket path fits a unix address.
func shortDir(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("/tmp", "wea")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	return dir
}

type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

// send writes raw to the entry and returns everything it answered.
func send(t *testing.T, dir, raw string) string {
	t.Helper()
	c, err := net.Dial("unix", filepath.Join(dir, operator.SocketName))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(10 * time.Second))
	// A peer the entry refuses may be cut off before it has written.
	if _, err := io.WriteString(c, raw); err == nil {
		c.(*net.UnixConn).CloseWrite()
	}
	reply, _ := io.ReadAll(c)
	return string(reply)
}

// The entry over its real socket, wired to the front door's own counter:
// the socket is 0600, the one request removes a reject_auth, and every
// other request is dropped and removes nothing.
func TestOperatorEntry(t *testing.T) {
	dir := shortDir(t)
	l, err := listenOperator(dir)
	if err != nil {
		t.Fatal(err)
	}
	// The test does not run as root: serve the account it runs as.
	ul := l.(unixOperator)
	ul.uid = uint32(os.Getuid())
	info, err := os.Stat(filepath.Join(dir, operator.SocketName))
	if err != nil || info.Mode().Perm() != 0o600 || info.Mode()&os.ModeSocket == 0 {
		t.Fatalf("socket mode %v, %v", info.Mode(), err)
	}

	cfg := &frontdoor.Config{LoginFailures: 1, LoginWindow: time.Hour, RejectAuthFor: time.Hour, AccountWindow: time.Hour}
	auth := frontdoor.NewAuth([]byte("fixture key"))
	now := time.Now()
	one, two := netip.MustParseAddr("203.0.113.9"), netip.MustParseAddr("203.0.113.10")
	for _, src := range []netip.Addr{one, two} {
		for i := 0; i < 3 && !auth.Blocked(cfg, src, now); i++ {
			auth.Failure(cfg, "fixture-account", src, now, true)
		}
		if !auth.Blocked(cfg, src, now) {
			t.Fatalf("the fixture did not arm reject_auth for %s", src)
		}
	}
	var log syncBuffer
	done := make(chan struct{})
	go func() { serveOperator(ul, auth.Unblock, &log); close(done) }()

	for _, raw := range []string{
		"", "status\n", "block 203.0.113.9\n", "unblock\n", "unblock *\n", "unblock 203.0.113.0/24\n",
		"unblock 203.0.113.9 203.0.113.10\n", "unblock 203.0.113.9\nunblock 203.0.113.10\n",
		"UNBLOCK 203.0.113.9\n", "unblock 203.0.113.9", strings.Repeat("unblock 203.0.113.9 ", 64) + "\n",
	} {
		if reply := send(t, dir, raw); reply != "" {
			t.Errorf("request %.40q was answered %q", raw, reply)
		}
	}
	if !auth.Blocked(cfg, one, now) || !auth.Blocked(cfg, two, now) {
		t.Fatal("a dropped request removed a reject_auth")
	}

	if reply := send(t, dir, "unblock 203.0.113.9\n"); reply != operator.Reply {
		t.Fatalf("the unblock request was answered %q", reply)
	}
	if auth.Blocked(cfg, one, now) {
		t.Fatal("the source is still rejected")
	}
	if !auth.Blocked(cfg, two, now) {
		t.Fatal("another source was unblocked with it")
	}
	if !strings.Contains(log.String(), "reject_auth removed for 203.0.113.9") || !strings.Contains(log.String(), "a request was dropped") {
		t.Fatalf("log: %s", log.String())
	}

	// A peer that sends nothing is cut off and the entry keeps serving.
	idle, err := net.Dial("unix", filepath.Join(dir, operator.SocketName))
	if err != nil {
		t.Fatal(err)
	}
	defer idle.Close()
	if reply := send(t, dir, "unblock 203.0.113.10\n"); reply != operator.Reply || auth.Blocked(cfg, two, now) {
		t.Fatalf("after an idle peer: %q", reply)
	}

	l.Close()
	<-done
	if _, err := os.Lstat(filepath.Join(dir, operator.SocketName)); !os.IsNotExist(err) {
		t.Fatalf("the socket was left behind: %v", err)
	}
}

// The entry serves root only. This test does not run as root, so the entry
// as the front door opens it refuses the test's own connection.
func TestOperatorEntryRefusesOtherAccounts(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("the peer's account is checked on Linux")
	}
	if os.Getuid() == 0 {
		t.Skip("running as root")
	}
	dir := shortDir(t)
	l, err := listenOperator(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	called := 0
	var log syncBuffer
	go serveOperator(l, func(netip.Addr) { called++ }, &log)
	if reply := send(t, dir, "unblock 203.0.113.9\n"); reply != "" || called != 0 {
		t.Fatalf("a peer that is not root was served: %q, %d", reply, called)
	}
	if !strings.Contains(log.String(), "not root") {
		t.Fatalf("log: %s", log.String())
	}
}

// A file that is not a socket is never replaced.
func TestOperatorEntryKeepsOtherFiles(t *testing.T) {
	dir := shortDir(t)
	path := filepath.Join(dir, operator.SocketName)
	if err := os.WriteFile(path, []byte("kept"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := listenOperator(dir); err == nil {
		t.Fatal("a regular file was replaced by the socket")
	}
	if data, _ := os.ReadFile(path); string(data) != "kept" {
		t.Fatal("the file was changed")
	}
}
