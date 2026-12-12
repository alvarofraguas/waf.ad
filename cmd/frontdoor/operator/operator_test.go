package operator

import (
	"bytes"
	"io"
	"net/netip"
	"strings"
	"testing"
	"testing/iotest"
)

type conn struct {
	io.Reader
	out bytes.Buffer
}

func (c *conn) Write(p []byte) (int, error) { return c.out.Write(p) }

func TestTheOneRequest(t *testing.T) {
	for _, text := range []string{"203.0.113.9", "2001:db8::1", "::ffff:203.0.113.9"} {
		src := netip.MustParseAddr(text)
		req, err := Encode(src)
		if err != nil || string(req) != "unblock "+text+"\n" || len(req) > MaxRequest {
			t.Fatalf("encode %s: %q, %v", text, req, err)
		}
		var lifted []netip.Addr
		// The request arrives a byte at a time.
		c := &conn{Reader: iotest.OneByteReader(bytes.NewReader(req))}
		got, ok := Serve(c, func(a netip.Addr) { lifted = append(lifted, a) })
		if !ok || got != src || len(lifted) != 1 || lifted[0] != src || c.out.String() != Reply {
			t.Fatalf("%s: applied %v, lifted %v, answered %q", text, ok, lifted, c.out.String())
		}
	}
	longest := netip.MustParseAddr("ffff:ffff:ffff:ffff:ffff:ffff:255.255.255.255")
	if req, err := Encode(longest); err != nil || len(req) > MaxRequest {
		t.Fatalf("the longest address does not fit: %d bytes, %v", len(req), err)
	}
}

// Everything that is not exactly the request is dropped: unblock is not
// called and nothing is answered.
func TestOtherRequestsAreDropped(t *testing.T) {
	for name, req := range map[string]string{
		"empty":               "",
		"newline only":        "\n",
		"no newline":          "unblock 203.0.113.9",
		"another verb":        "block 203.0.113.9\n",
		"status":              "status\n",
		"reload":              "reload\n",
		"upper case":          "UNBLOCK 203.0.113.9\n",
		"no address":          "unblock \n",
		"two addresses":       "unblock 203.0.113.9 203.0.113.10\n",
		"a prefix":            "unblock 203.0.113.0/24\n",
		"everything":          "unblock *\n",
		"a host name":         "unblock example.test\n",
		"a zone":              "unblock fe80::1%eth0\n",
		"another spelling":    "unblock 2001:DB8::1\n",
		"leading zeros":       "unblock 203.0.113.09\n",
		"two spaces":          "unblock  203.0.113.9\n",
		"leading space":       " unblock 203.0.113.9\n",
		"trailing space":      "unblock 203.0.113.9 \n",
		"carriage return":     "unblock 203.0.113.9\r\n",
		"second request":      "unblock 203.0.113.9\nunblock 203.0.113.10\n",
		"trailing bytes":      "unblock 203.0.113.9\nx",
		"a NUL":               "unblock 203.0.113.9\x00\n",
		"json":                `{"unblock":"203.0.113.9"}` + "\n",
		"oversize":            "unblock " + strings.Repeat("1", MaxRequest) + "\n",
		"oversize, no line":   strings.Repeat("u", 4*MaxRequest),
		"padded to the limit": "unblock 203.0.113.9" + strings.Repeat(" ", MaxRequest) + "\n",
	} {
		called := 0
		c := &conn{Reader: strings.NewReader(req)}
		if _, ok := Serve(c, func(netip.Addr) { called++ }); ok || called != 0 || c.out.Len() != 0 {
			t.Errorf("%s: applied %v, unblock called %d times, answered %q", name, ok, called, c.out.String())
		}
	}
}

// The entry never reads past its limit, whatever is sent.
func TestReadIsBounded(t *testing.T) {
	r := &counting{r: strings.NewReader(strings.Repeat("a", 1<<20))}
	if _, err := Read(r); err == nil {
		t.Fatal("an endless request was accepted")
	}
	if r.n > MaxRequest {
		t.Fatalf("%d bytes were read, the limit is %d", r.n, MaxRequest)
	}
}

type counting struct {
	r io.Reader
	n int
}

func (c *counting) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	c.n += n
	return n, err
}

func TestAsk(t *testing.T) {
	src := netip.MustParseAddr("203.0.113.9")
	c := &conn{Reader: strings.NewReader(Reply)}
	if err := Ask(c, src); err != nil || c.out.String() != "unblock 203.0.113.9\n" {
		t.Fatalf("ask: %v, sent %q", err, c.out.String())
	}
	// A front door that dropped the request closes without an answer.
	for _, reply := range []string{"", "o", "no\n", "error\n"} {
		if err := Ask(&conn{Reader: strings.NewReader(reply)}, src); err == nil {
			t.Errorf("reply %q was taken for success", reply)
		}
	}
	if err := Ask(&conn{Reader: strings.NewReader(Reply)}, netip.Addr{}); err == nil {
		t.Error("an invalid address was sent")
	}
}

func TestPipeName(t *testing.T) {
	a := PipeName(`C:\ProgramData\wea\state\443`)
	if !strings.HasPrefix(a, `\\.\pipe\wea-frontdoor-`) || a != PipeName(`c:/programdata/WEA/state/443/`) {
		t.Fatalf("one directory, two names: %s", a)
	}
	if a == PipeName(`C:\ProgramData\wea\state\80`) {
		t.Fatal("two front doors share a pipe")
	}
}
