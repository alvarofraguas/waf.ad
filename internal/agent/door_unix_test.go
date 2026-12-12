//go:build unix

package agent

import (
	"context"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"web-edge-agent/cmd/frontdoor/operator"
	"web-edge-agent/internal/agent/wire"
	cases "web-edge-agent/internal/case"
)

// doorFixture stands in for a front door: its state directory holds the hit
// queue and the operator entry's socket, served with the front door's own
// request handling. It records what was unblocked.
type doorFixture struct {
	dir    string
	l      net.Listener
	lifted chan netip.Addr
}

func newDoor(t *testing.T) *doorFixture {
	t.Helper()
	// A short path: a unix socket address is limited to about 100 bytes.
	dir, err := os.MkdirTemp("/tmp", "wea")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	return &doorFixture{dir: dir, lifted: make(chan netip.Addr, 8)}
}

func (d *doorFixture) serve(t *testing.T) {
	t.Helper()
	l, err := net.Listen("unix", filepath.Join(d.dir, operator.SocketName))
	if err != nil {
		t.Fatal(err)
	}
	d.l = l
	t.Cleanup(func() { l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			c.SetDeadline(time.Now().Add(5 * time.Second))
			operator.Serve(c, func(src netip.Addr) { d.lifted <- src })
			c.Close()
		}
	}()
}

// On a real host the remove button is offered and applied: HostEnv's
// Unblock sends the one request to the operator entry beside the site's hit
// queue, with the source the case already holds.
func TestRemoveRejectAuthOnARealHost(t *testing.T) {
	if HostEnv().Unblock == nil {
		t.Fatal("the real host has no unblock channel, so the button would never be offered")
	}
	door := newDoor(t)
	f := newFixture(t)
	f.cfg.Sites[0].HitQueue = filepath.Join(door.dir, "hits")
	f.addPack(5, nil)
	writeQueue(t, f.cfg.Sites[0].HitQueue, 64, recordedHits(t)[:1])
	a := f.open()
	a.env.Unblock = HostEnv().Unblock
	a.PollHits(t0)
	c := a.Book().List()[0]
	if c.Action != cases.RejectAuth || c.State != cases.Contained {
		t.Fatalf("the fixture's first hit is %s/%s", c.Action, c.State)
	}
	if got := a.pending(c); len(got) != 2 || got[0] != "remove_reject_auth" {
		t.Fatalf("the case offers %v", got)
	}
	tap := wire.Tap{CaseID: c.ID, Button: "remove_reject_auth"}

	// The front door is not running: the tap fails and the case stays.
	err := a.HandleTap(context.Background(), tap, t0.Add(time.Minute))
	if err == nil || !strings.Contains(err.Error(), "operator entry") {
		t.Fatalf("with no front door: %v", err)
	}
	if got, _ := a.Book().Get(c.ID); got.State != cases.Contained {
		t.Fatalf("the case moved to %s without an unblock", got.State)
	}

	door.serve(t)
	if err := a.HandleTap(context.Background(), tap, t0.Add(2*time.Minute)); err != nil {
		t.Fatal(err)
	}
	select {
	case src := <-door.lifted:
		if src != netip.MustParseAddr("203.0.113.9") {
			t.Fatalf("unblocked %s", src)
		}
	default:
		t.Fatal("the front door was not asked")
	}
	if got, _ := a.Book().Get(c.ID); got.State != cases.Resolved {
		t.Fatalf("after the remove button the case is %s", got.State)
	}
	// The button is gone with the case; a second tap asks nothing.
	if err := a.HandleTap(context.Background(), tap, t0.Add(3*time.Minute)); err == nil || len(door.lifted) != 0 {
		t.Fatalf("a second tap: %v, %d requests", err, len(door.lifted))
	}
}

// A front door that drops the request, or does not answer, is not success.
func TestUnblockNeedsTheAnswer(t *testing.T) {
	door := newDoor(t)
	l, err := net.Listen("unix", filepath.Join(door.dir, operator.SocketName))
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			c.Close() // dropped: no answer
		}
	}()
	site := Site{Name: "fixture-site", HitQueue: filepath.Join(door.dir, "hits")}
	if err := HostEnv().Unblock(context.Background(), site, "203.0.113.9"); err == nil {
		t.Fatal("a closed connection was taken for success")
	}
	for _, source := range []string{"", "not an address", "203.0.113.0/24", "fe80::1%eth0"} {
		if err := HostEnv().Unblock(context.Background(), site, source); err == nil {
			t.Errorf("source %q was sent", source)
		}
	}
}
