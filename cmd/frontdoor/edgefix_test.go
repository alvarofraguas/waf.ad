package main

import (
	"bytes"
	"errors"
	"io"
	"net"
	"net/netip"
	"strings"
	"testing"

	"web-edge-agent/cmd/frontdoor/operator"
	"web-edge-agent/internal/frontdoor"
	"web-edge-agent/internal/pack"
)

// The edge-fix requests reach the front door through the same entry as the
// address requests, and what they put in force is saved in its state file.
func TestOperatorEdgeFixes(t *testing.T) {
	dir := t.TempDir()
	newDoor := func() *frontdoor.Server {
		cfg, err := frontdoor.FromPack(&pack.Pack{Site: pack.SitePart{Host: "web-fixture-01"}})
		if err != nil {
			t.Fatal(err)
		}
		srv, err := frontdoor.New(cfg, frontdoor.Options{
			Dial:     func(netip.AddrPort) (net.Conn, error) { return nil, errors.New("no web server in this test") },
			StateDir: dir,
		})
		if err != nil {
			t.Fatal(err)
		}
		return srv
	}
	srv := newDoor()
	ask := func(raw string) string {
		c := &entryConn{Reader: strings.NewReader(raw)}
		operator.ServeAny(c, func(r *operator.Request) ([]frontdoor.EdgeFix, bool) {
			switch r.Verb {
			case operator.Unblock, operator.Refuse, operator.Admit:
				return nil, true
			}
			return applyEdgeFix(srv, *r)
		})
		return c.out.String()
	}
	for _, raw := range []string{
		"deny-path /server-status\n",
		"strip-header x-powered-by\n",
		"add-header X-Frame-Options DENY\n",
		"add-header X-Frame-Options SAMEORIGIN\n",
		"deny-path /.git/*\n",
	} {
		if got := ask(raw); got != operator.Reply {
			t.Fatalf("%q answered %q", raw, got)
		}
	}
	list := "add-header X-Frame-Options SAMEORIGIN\ndeny-path /.git/*\ndeny-path /server-status\nstrip-header x-powered-by\nok\n"
	if got := ask("list\n"); got != list {
		t.Fatalf("list answered %q", got)
	}
	// Removal, and nothing answered for a removal of what is not there or
	// for a request off the list.
	if got := ask("remove-deny-path /server-status\n"); got != operator.Reply {
		t.Fatalf("removal answered %q", got)
	}
	for _, raw := range []string{"remove-deny-path /server-status\n", "remove-add-header Referrer-Policy\n",
		"add-header Set-Cookie a=b\n", "deny-path /*\n", "reload\n"} {
		if got := ask(raw); got != "" {
			t.Fatalf("%q answered %q", raw, got)
		}
	}
	// The fixes are in force after a restart.
	srv = newDoor()
	list = "add-header X-Frame-Options SAMEORIGIN\ndeny-path /.git/*\nstrip-header x-powered-by\nok\n"
	if got := ask("list\n"); got != list {
		t.Fatalf("list after a restart answered %q", got)
	}
	// The client end reads the same list.
	near, far := net.Pipe()
	defer near.Close()
	go func() {
		operator.ServeAny(far, func(r *operator.Request) ([]frontdoor.EdgeFix, bool) { return applyEdgeFix(srv, *r) })
		far.Close()
	}()
	fixes, err := operator.AskList(near)
	if err != nil || len(fixes) != 3 || fixes[1].Arg != "/.git/*" {
		t.Fatalf("AskList = %+v, %v", fixes, err)
	}
}

// serveOperatorRequests, the address-only form, still drops everything else.
func TestAddressEntryDropsEdgeFixes(t *testing.T) {
	l := &oneShot{conns: []*shotConn{
		{Reader: strings.NewReader("deny-path /admin\n")},
		{Reader: strings.NewReader("list\n")},
		{Reader: strings.NewReader("unblock 203.0.113.9\n")},
	}}
	var applied []string
	var log bytes.Buffer
	serveOperatorRequests(l, func(v operator.Verb, a netip.Addr) bool {
		applied = append(applied, string(v)+" "+a.String())
		return true
	}, &log)
	if len(applied) != 1 || applied[0] != "unblock 203.0.113.9" {
		t.Fatalf("applied %v", applied)
	}
	if l.conns[0].out.Len() != 0 || l.conns[1].out.Len() != 0 || l.conns[2].out.String() != operator.Reply {
		t.Fatal("an edge-fix request was answered by the address-only entry")
	}
	if strings.Count(log.String(), "a request was dropped") != 2 {
		t.Fatalf("log: %s", log.String())
	}
}

type shotConn struct {
	io.Reader
	out bytes.Buffer
}

func (c *shotConn) Write(p []byte) (int, error) { return c.out.Write(p) }
func (c *shotConn) Close() error                { return nil }

// oneShot is an operator listener that hands out fixed connections.
type oneShot struct {
	conns []*shotConn
	next  int
}

func (l *oneShot) Accept() (io.ReadWriteCloser, error) {
	if l.next >= len(l.conns) {
		return nil, io.EOF
	}
	l.next++
	return l.conns[l.next-1], nil
}
func (l *oneShot) Close() error                       { return nil }
func (l *oneShot) Authorized(io.ReadWriteCloser) bool { return true }
