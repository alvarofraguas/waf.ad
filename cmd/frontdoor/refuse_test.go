package main

import (
	"bytes"
	"io"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"

	"web-edge-agent/cmd/frontdoor/operator"
)

// The refusal list: one hour per source, ended by the agent's request, and
// never a trusted, loopback or unspecified source.
func TestRefusals(t *testing.T) {
	now := time.Date(2026, 12, 6, 10, 0, 0, 0, time.UTC)
	trusted := netip.MustParsePrefix("198.51.100.0/24")
	r := newRefusals(trusted.Contains)
	r.now = func() time.Time { return now }
	src := netip.MustParseAddr("203.0.113.9")
	if r.Refused(src) || !r.Refuse(src) || !r.Refused(src) || !r.Refused(netip.MustParseAddr("::ffff:203.0.113.9")) {
		t.Fatal("a refused source is not refused")
	}
	if r.Refused(netip.MustParseAddr("203.0.113.10")) {
		t.Fatal("another source is refused")
	}
	for _, never := range []string{"198.51.100.7", "127.0.0.1", "::1", "0.0.0.0"} {
		if a := netip.MustParseAddr(never); r.Refuse(a) || r.Refused(a) {
			t.Errorf("%s was refused", never)
		}
	}
	now = now.Add(59 * time.Minute)
	if !r.Refused(src) {
		t.Fatal("the refusal ended before its hour")
	}
	now = now.Add(2 * time.Minute)
	if r.Refused(src) || len(r.until) != 0 {
		t.Fatal("the refusal did not end on its own clock")
	}
	r.Refuse(src)
	r.Admit(src)
	if r.Refused(src) {
		t.Fatal("an admitted source is still refused")
	}
	// A full list takes no new source, and makes room once entries ended.
	base := netip.MustParseAddr("203.0.113.0").As4()
	for i := 0; i < maxRefused; i++ {
		a := base
		a[1], a[2], a[3] = byte(i>>16), byte(i>>8), byte(i)
		if !r.Refuse(netip.AddrFrom4(a)) {
			t.Fatalf("source %d was not taken", i)
		}
	}
	if r.Refuse(src) || len(r.until) != maxRefused {
		t.Fatalf("a full list grew to %d", len(r.until))
	}
	now = now.Add(2 * time.Hour)
	if !r.Refuse(src) || len(r.until) != 1 {
		t.Fatalf("ended entries were kept: %d", len(r.until))
	}
}

// A connection from a refused source is closed as it is accepted; every
// other connection is served.
func TestRefusingListener(t *testing.T) {
	inner, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Skip("no loopback listener here")
	}
	defer inner.Close()
	list := newRefusals(nil)
	l := refusingListener{Listener: inner, list: list}
	served := make(chan string, 4)
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			io.WriteString(c, "served")
			served <- c.RemoteAddr().String()
			c.Close()
		}
	}()
	dial := func() string {
		c, err := net.Dial("tcp", inner.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		c.SetDeadline(time.Now().Add(5 * time.Second))
		got, _ := io.ReadAll(c)
		return string(got)
	}
	if got := dial(); got != "served" {
		t.Fatalf("before any refusal: %q", got)
	}
	// Loopback is never taken through Refuse; the entry is set directly to
	// exercise the listener on the only address a test can connect from.
	list.mu.Lock()
	list.until[netip.MustParseAddr("127.0.0.1")] = time.Now().Add(time.Hour)
	list.mu.Unlock()
	if got := dial(); got != "" {
		t.Fatalf("a refused source was served %q", got)
	}
	list.Admit(netip.MustParseAddr("127.0.0.1"))
	if got := dial(); got != "served" {
		t.Fatalf("after the refusal ended: %q", got)
	}
}

type entryConn struct {
	io.Reader
	out bytes.Buffer
}

func (c *entryConn) Write(p []byte) (int, error) { return c.out.Write(p) }

// The entry's requests: the closed list, each applied by its own verb, and
// everything else dropped without an answer.
func TestOperatorRequests(t *testing.T) {
	src := netip.MustParseAddr("203.0.113.9")
	for _, v := range []operator.Verb{operator.Unblock, operator.Refuse, operator.Admit} {
		req, err := operator.EncodeRequest(v, src)
		if err != nil || string(req) != string(v)+" 203.0.113.9\n" {
			t.Fatalf("%s: %q, %v", v, req, err)
		}
		c := &entryConn{Reader: bytes.NewReader(req)}
		var got []string
		gv, ga, ok := operator.ServeRequest(c, func(v operator.Verb, a netip.Addr) bool {
			got = append(got, string(v)+" "+a.String())
			return true
		})
		if !ok || gv != v || ga != src || len(got) != 1 || c.out.String() != operator.Reply {
			t.Fatalf("%s: applied %v, %v, answered %q", v, ok, got, c.out.String())
		}
		// A request that was not applied is not answered.
		c = &entryConn{Reader: bytes.NewReader(req)}
		if _, _, ok := operator.ServeRequest(c, func(operator.Verb, netip.Addr) bool { return false }); ok || c.out.Len() != 0 {
			t.Fatalf("%s: a request that was not applied was answered %q", v, c.out.String())
		}
	}
	if _, err := operator.EncodeRequest("restart", src); err == nil {
		t.Fatal("a verb outside the list was encoded")
	}
	for name, req := range map[string]string{
		"another verb":    "block 203.0.113.9\n",
		"a duration":      "refuse 203.0.113.9 86400\n",
		"a prefix":        "refuse 203.0.113.0/24\n",
		"everything":      "refuse *\n",
		"a host name":     "refuse example.test\n",
		"upper case":      "REFUSE 203.0.113.9\n",
		"two requests":    "refuse 203.0.113.9\nrefuse 203.0.113.10\n",
		"no newline":      "admit 203.0.113.9",
		"a zone":          "refuse fe80::1%eth0\n",
		"leading zeros":   "refuse 203.0.113.09\n",
		"carriage return": "admit 203.0.113.9\r\n",
		"a command":       "refuse 203.0.113.9; reboot\n",
		"oversize":        "refuse " + strings.Repeat("1", operator.MaxRequest) + "\n",
	} {
		called := 0
		c := &entryConn{Reader: strings.NewReader(req)}
		if _, _, ok := operator.ServeRequest(c, func(operator.Verb, netip.Addr) bool { called++; return true }); ok || called != 0 || c.out.Len() != 0 {
			t.Errorf("%s: applied %v, called %d times, answered %q", name, ok, called, c.out.String())
		}
	}
}
