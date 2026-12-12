//go:build unix

package main

import (
	"context"
	"io"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"web-edge-agent/internal/attach"
)

func socketDir(t *testing.T) string {
	t.Helper()
	// A short path: a unix socket path is limited to about 100 bytes.
	dir, err := os.MkdirTemp("", "wea-h")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	return dir
}

// S-16: the health listener as a unix socket. Its mode lets only the front
// door's account and group connect, and on Linux a connection of any other
// account than the supervisor's is closed at once: however many such
// connections are held open, they take none of the listener's slots, and
// the supervisor's probe is answered.
func TestHealthSocketServesOnlyTheSupervisor(t *testing.T) {
	path := filepath.Join(socketDir(t), "health.sock")
	me := uint32(os.Getuid())

	l, admit, err := listenHealthFor(path, me+1) // serves another account
	if err != nil {
		t.Fatal(err)
	}
	info, err := os.Lstat(path)
	if err != nil || info.Mode()&os.ModeSocket == 0 || info.Mode().Perm() != 0o660 {
		t.Fatalf("health socket: %v, %v; want a socket of mode 0660", info.Mode(), err)
	}
	go serveHealth(l, nil, admit)
	if runtime.GOOS == "linux" {
		var held []net.Conn
		for i := 0; i < 4*healthConns; i++ {
			c, err := net.DialTimeout("unix", path, time.Second)
			if err != nil {
				t.Fatal(err)
			}
			defer c.Close()
			held = append(held, c)
		}
		for _, c := range held {
			c.SetReadDeadline(time.Now().Add(time.Second))
			if _, err := c.Read(make([]byte, 1)); err != io.EOF {
				t.Fatalf("a connection of another account was kept open: %v", err)
			}
		}
		if attach.ProbeHealthAt(context.Background(), attach.HealthAddr(path), 500*time.Millisecond) {
			t.Fatal("an account other than the supervisor's was answered")
		}
	}
	l.Close()

	// The supervisor's account is served.
	l, admit, err = listenHealthFor(path, me)
	if err != nil {
		t.Fatalf("a socket left by a stopped front door is not replaced: %v", err)
	}
	defer l.Close()
	go serveHealth(l, nil, admit)
	for i := 0; i < 3; i++ {
		if !attach.ProbeHealthAt(context.Background(), attach.HealthAddr(path), time.Second) {
			t.Fatal("the supervisor's probe on the socket was not answered")
		}
	}
}

// A path that is not a socket is not removed to make room.
func TestHealthSocketDoesNotReplaceAFile(t *testing.T) {
	path := filepath.Join(socketDir(t), "health.sock")
	if err := os.WriteFile(path, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if l, _, err := listenHealth(path); err == nil {
		l.Close()
		t.Fatal("a regular file at the socket path was replaced")
	}
}
