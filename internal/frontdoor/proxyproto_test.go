package frontdoor

import (
	"bufio"
	"encoding/binary"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"testing"
	"time"

	"web-edge-agent/internal/pack"
)

func proxyV2(command byte, src, dst string, sport, dport uint16, extra []byte) []byte {
	out := append([]byte{}, proxySig...)
	out = append(out, 0x20|command)
	var body []byte
	if src == "" {
		out = append(out, 0x00)
	} else {
		a, b := netip.MustParseAddr(src), netip.MustParseAddr(dst)
		if a.Is4() {
			out = append(out, 0x11)
		} else {
			out = append(out, 0x21)
		}
		body = append(body, a.AsSlice()...)
		body = append(body, b.AsSlice()...)
		body = binary.BigEndian.AppendUint16(body, sport)
		body = binary.BigEndian.AppendUint16(body, dport)
	}
	body = append(body, extra...)
	out = binary.BigEndian.AppendUint16(out, uint16(len(body)))
	return append(out, body...)
}

func TestReadProxyHeader(t *testing.T) {
	tlv := []byte{0xEA, 0x00, 0x03, 1, 2, 3}
	for _, c := range []struct {
		name  string
		in    []byte
		want  string
		named bool
		bad   bool
	}{
		{"v1 tcp4", []byte("PROXY TCP4 203.0.113.5 192.0.2.1 51000 443\r\nGET"), "203.0.113.5:51000", true, false},
		{"v1 tcp6", []byte("PROXY TCP6 2001:db8::5 2001:db8::1 51000 443\r\n"), "[2001:db8::5]:51000", true, false},
		{"v1 unknown", []byte("PROXY UNKNOWN\r\nGET / HTTP/1.1"), "", false, false},
		{"v1 family and address differ", []byte("PROXY TCP4 2001:db8::5 2001:db8::1 51000 443\r\n"), "", false, true},
		{"v1 bad port", []byte("PROXY TCP4 203.0.113.5 192.0.2.1 70000 443\r\n"), "", false, true},
		{"v1 no carriage return", []byte("PROXY TCP4 203.0.113.5 192.0.2.1 51000 443\nGET / HTTP/1.1\r\n"), "", false, true},
		{"v1 too long", []byte("PROXY TCP4 203.0.113.5 192.0.2.1 51000 443" + strings.Repeat(" ", 100) + "\r\n"), "", false, true},
		{"v1 extra field", []byte("PROXY TCP4 203.0.113.5 192.0.2.1 51000 443 x\r\n"), "", false, true},
		{"no header", []byte("GET / HTTP/1.1\r\nHost: a\r\n\r\n"), "", false, true},
		{"v2 tcp4", proxyV2(1, "203.0.113.5", "192.0.2.1", 51000, 443, nil), "203.0.113.5:51000", true, false},
		{"v2 tcp4 with an extension", proxyV2(1, "203.0.113.5", "192.0.2.1", 51000, 443, tlv), "203.0.113.5:51000", true, false},
		{"v2 tcp6", proxyV2(1, "2001:db8::5", "2001:db8::1", 51000, 443, nil), "[2001:db8::5]:51000", true, false},
		{"v2 local", proxyV2(0, "", "", 0, 0, nil), "", false, false},
		{"v2 short block", append(append(append([]byte{}, proxySig...), 0x21, 0x11, 0, 4), 1, 2, 3, 4), "", false, true},
		{"v2 other version", append(append([]byte{}, proxySig...), 0x31, 0x11, 0, 0), "", false, true},
		{"v2 over the bound", append(append([]byte{}, proxySig...), 0x21, 0x11, 0xff, 0xff), "", false, true},
		{"v2 datagram", append(append(append([]byte{}, proxySig...), 0x21, 0x12, 0, 12), make([]byte, 12)...), "", false, true},
	} {
		src, named, err := readProxyHeader(bufio.NewReader(strings.NewReader(string(c.in))))
		if (err != nil) != c.bad || named != c.named || named && src.String() != c.want {
			t.Errorf("%s: %v %v %v", c.name, src, named, err)
		}
	}
}

// proxied is a front door behind a listener that reads the PROXY header.
type proxied struct {
	*site
	addr    string
	dropped chan error
}

func newProxied(t *testing.T, hops string, refused string) *proxied {
	t.Helper()
	s := newSite(t, func(p *pack.Pack) { p.Site.TrustedHops = mustPrefixes(hops) })
	s.cfg.ForwardHeader = true
	tcp, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	p := &proxied{site: s, addr: tcp.Addr().String(), dropped: make(chan error, 8)}
	l := &ProxyListener{Listener: tcp, Hops: func() []netip.Prefix { return s.cfg.TrustedHops }, Timeout: 2 * time.Second,
		Refused: func(a netip.Addr) bool { return refused != "" && a.String() == refused },
		Dropped: func(_ netip.Addr, err error) { p.dropped <- err }}
	t.Cleanup(func() { l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go s.srv.Handle(c)
		}
	}()
	return p
}

// ask sends a header and one request, and returns the status, or 0 when the
// connection was closed with no answer.
func (p *proxied) ask(header []byte) int {
	c, err := net.Dial("tcp", p.addr)
	if err != nil {
		p.t.Fatal(err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(5 * time.Second))
	c.Write(append(append([]byte{}, header...), get("/")...))
	resp, err := http.ReadResponse(bufio.NewReader(c), nil)
	if err != nil {
		return 0
	}
	io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	return resp.StatusCode
}

func TestProxyListener(t *testing.T) {
	p := newProxied(t, "127.0.0.0/8", "203.0.113.66")
	seen := func() string {
		got := p.web.got()
		return got[len(got)-1].Header.Get("X-Forwarded-For")
	}
	if st := p.ask([]byte("PROXY TCP4 203.0.113.5 192.0.2.1 51000 443\r\n")); st != 200 || seen() != "203.0.113.5" {
		t.Fatalf("version 1: %d, source %q", st, seen())
	}
	if st := p.ask(proxyV2(1, "2001:db8::5", "2001:db8::1", 51000, 443, nil)); st != 200 || seen() != "2001:db8::5" {
		t.Fatalf("version 2: %d, source %q", st, seen())
	}
	// The balancer's own connection is counted as the balancer.
	if st := p.ask(proxyV2(0, "", "", 0, 0, nil)); st != 200 || seen() != "127.0.0.1" {
		t.Fatalf("local: %d, source %q", st, seen())
	}
	n := len(p.web.got())
	if st := p.ask(nil); st != 0 || (<-p.dropped) != errProxyHeader {
		t.Fatalf("no header: %d", st)
	}
	if st := p.ask([]byte("PROXY TCP4 203.0.113.66 192.0.2.1 51000 443\r\n")); st != 0 || (<-p.dropped) != errProxyRefused {
		t.Fatalf("a refused source: %d", st)
	}
	if len(p.web.got()) != n {
		t.Fatal("a closed connection reached the web server")
	}

	// A peer that is not a trusted hop is believed nothing.
	q := newProxied(t, "198.51.100.0/24", "")
	if st := q.ask([]byte("PROXY TCP4 203.0.113.5 192.0.2.1 51000 443\r\n")); st != 0 || (<-q.dropped) != errProxyPeer || len(q.web.got()) != 0 {
		t.Fatalf("an untrusted peer: %d", st)
	}
}

// Behind a trusted hop and with the forwarding header set, the hop's scheme
// and port reach the site; every other forwarding header is removed, and a
// peer that is no hop has all of them removed.
func TestHopSchemeHeaders(t *testing.T) {
	s := newSite(t, func(p *pack.Pack) { p.Site.TrustedHops = mustPrefixes(srcA + "/32") })
	s.cfg.ForwardHeader = true
	last := func() http.Header {
		got := s.web.got()
		return got[len(got)-1].Header
	}
	want(t, s.do(srcA, get("/", "X-Forwarded-For: 203.0.113.5", "X-Forwarded-Proto: https", "X-Forwarded-Port: 443",
		"X-Forwarded-Host: other.example.test", "CF-Connecting-IP: 198.51.100.9")), 200)
	h := last()
	if h.Get("X-Forwarded-For") != "203.0.113.5" || h.Get("X-Forwarded-Proto") != "https" || h.Get("X-Forwarded-Port") != "443" ||
		h.Get("X-Forwarded-Host") != "" || h.Get("Cf-Connecting-Ip") != "" {
		t.Fatalf("from the hop: %v", h)
	}
	for _, bad := range [][]string{
		{"X-Forwarded-Proto: https", "X-Forwarded-Proto: http"},
		{"X-Forwarded-Proto: javascript"},
		{"X-Forwarded-Proto: https, http"},
		{"X-Forwarded-Port: 443x"},
		{"X_Forwarded_Proto: https", "X-Forwarded-Proto: http"},
	} {
		want(t, s.do(srcA, get("/", bad...)), 200)
		if h := last(); h.Get("X-Forwarded-Proto") != "" || h.Get("X-Forwarded-Port") != "" || h.Get("X_Forwarded_Proto") != "" {
			t.Fatalf("%v reached the site: %v", bad, h)
		}
	}
	want(t, s.do(srcB, get("/", "X-Forwarded-Proto: https", "X-Forwarded-Port: 443")), 200)
	if h := last(); h.Get("X-Forwarded-Proto") != "" || h.Get("X-Forwarded-Port") != "" || h.Get("X-Forwarded-For") != srcB {
		t.Fatalf("from a peer that is no hop: %v", h)
	}
}

// A refused source that comes through a trusted hop is answered 403; the
// hop's other clients are served.
func TestRefusedSourceBehindAHop(t *testing.T) {
	asked := []string{}
	s := newSite(t, func(p *pack.Pack) { p.Site.TrustedHops = mustPrefixes(srcA + "/32") }, func(o *Options) {
		o.Refused = func(a netip.Addr) bool {
			asked = append(asked, a.String())
			return a.String() == "203.0.113.66"
		}
	})
	want(t, s.do(srcA, get("/", "X-Forwarded-For: 203.0.113.66")), 403)
	want(t, s.do(srcA, get("/", "X-Forwarded-For: 203.0.113.5")), 200)
	want(t, s.do(srcB, get("/", "X-Forwarded-For: 203.0.113.66")), 200)
	if len(asked) != 2 || len(s.web.got()) != 2 {
		t.Fatalf("asked %v, %d requests reached the site", asked, len(s.web.got()))
	}
}

func TestHopIdle(t *testing.T) {
	s := newSite(t, func(p *pack.Pack) { p.Site.TrustedHops = mustPrefixes(srcA + "/32") })
	if got := s.srv.idleFor(s.cfg, netip.MustParseAddr(srcA)); got != 120*time.Second {
		t.Fatalf("a hop: %v", got)
	}
	if got := s.srv.idleFor(s.cfg, netip.MustParseAddr(srcB)); got != s.srv.opt.IdleTimeout {
		t.Fatalf("a client: %v", got)
	}
}
