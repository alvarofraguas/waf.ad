//go:build unix

package agent

import (
	"net"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

// S-43: who may talk to the agent on its socket is decided by the peer's
// credentials as the kernel reports them, not by the file mode alone: root,
// the agent's own account, or a member of the socket's group.
func TestPeerAllowed(t *testing.T) {
	const self, group = 501, 990
	for _, tc := range []struct {
		name string
		peer peerCred
		want bool
	}{
		{"root", peerCred{uid: 0, gids: []uint32{0}}, true},
		{"the agent's account", peerCred{uid: self, gids: []uint32{20}}, true},
		{"the notifier's group", peerCred{uid: 777, gids: []uint32{group}}, true},
		{"a supplementary group", peerCred{uid: 777, gids: []uint32{20, group}}, true},
		{"another account", peerCred{uid: 777, gids: []uint32{20}}, false},
		{"no groups", peerCred{uid: 777}, false},
	} {
		if got := peerAllowed(tc.peer, self, group); got != tc.want {
			t.Errorf("%s: allowed = %v, want %v", tc.name, got, tc.want)
		}
	}
}

// The listener reads the peer of a real connection, admits this process's
// own account, and records the socket's group.
func TestListenerChecksThePeer(t *testing.T) {
	dir := t.TempDir()
	l, err := listenNotifier(dir, &Config{})
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	info, err := os.Stat(filepath.Join(dir, FileSocket))
	if err != nil {
		t.Fatal(err)
	}
	ul := l.(*unixListener)
	if want := info.Sys().(*syscall.Stat_t).Gid; ul.gid != want {
		t.Fatalf("listener group %d, socket group %d", ul.gid, want)
	}
	go func() {
		c, err := net.Dial("unix", filepath.Join(dir, FileSocket))
		if err == nil {
			time.Sleep(100 * time.Millisecond)
			c.Close()
		}
	}()
	c, err := l.Accept()
	if err != nil {
		t.Fatalf("this process's own connection was refused: %v", err)
	}
	defer c.Close()
	cred, err := peerCredOf(c.(*net.UnixConn))
	if err != nil || cred.uid != uint32(os.Getuid()) {
		t.Fatalf("peer uid %d (%v), want %d", cred.uid, err, os.Getuid())
	}
}

// S-43: lines from the notifier are metered. A burst is taken at once;
// past it the reader waits, the longer the lines the longer the wait.
func TestLineMeter(t *testing.T) {
	now := time.Unix(1000, 0)
	m := newLineMeter(now)
	for i := 0; i < meterBurst; i++ {
		if d := m.wait(10, now); d != 0 {
			t.Fatalf("line %d of the burst waits %s", i, d)
		}
	}
	short := m.wait(10, now)
	if short <= 0 {
		t.Fatal("a line past the burst does not wait")
	}
	m2 := newLineMeter(now)
	for i := 0; i < meterBurst; i++ {
		m2.wait(10, now)
	}
	if long := m2.wait(512<<10, now); long <= short {
		t.Fatalf("a long line waits %s, a short one %s", long, short)
	}
	// Time refills the meter.
	later := now.Add(time.Minute)
	if d := m.wait(10, later); d != 0 {
		t.Fatalf("after a quiet minute a line waits %s", d)
	}
}
