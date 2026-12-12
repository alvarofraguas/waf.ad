package frontdoor

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/netip"
	"reflect"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	cases "web-edge-agent/internal/case"
	"web-edge-agent/internal/pack"
)

// ---- HPACK ----

func h2hex(t testing.TB, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(strings.ReplaceAll(s, " ", ""))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func decodeBlock(d *hpackDecoder, block []byte) ([]Header, error) {
	var out []Header
	err := d.decode(block, func(n, v string) { out = append(out, Header{n, v}) })
	return out, err
}

// The request examples of RFC 7541, appendices C.3 (plain) and C.4
// (Huffman coded), each a series of three blocks on one connection.
func TestHpackRFCExamples(t *testing.T) {
	first := []Header{{":method", "GET"}, {":scheme", "http"}, {":path", "/"}, {":authority", "www.example.com"}}
	second := append(append([]Header(nil), first...), Header{"cache-control", "no-cache"})
	third := []Header{{":method", "GET"}, {":scheme", "https"}, {":path", "/index.html"}, {":authority", "www.example.com"}, {"custom-key", "custom-value"}}
	for name, blocks := range map[string][]string{
		"plain": {
			"8286 8441 0f77 7777 2e65 7861 6d70 6c65 2e63 6f6d",
			"8286 84be 5808 6e6f 2d63 6163 6865",
			"8287 85bf 400a 6375 7374 6f6d 2d6b 6579 0c63 7573 746f 6d2d 7661 6c75 65",
		},
		"huffman": {
			"8286 8441 8cf1 e3c2 e5f2 3a6b a0ab 90f4 ff",
			"8286 84be 5886 a8eb 1064 9cbf",
			"8287 85bf 4088 25a8 49e9 5ba9 7d7f 8925 a849 e95b b8e8 b4bf",
		},
	} {
		d := newHpackDecoder(hpackTableSize)
		for i, want := range [][]Header{first, second, third} {
			got, err := decodeBlock(d, h2hex(t, blocks[i]))
			if err != nil || !reflect.DeepEqual(got, want) {
				t.Fatalf("%s block %d = %v, %v", name, i+1, got, err)
			}
		}
		if len(d.dyn) != 3 || d.size != 164 {
			t.Fatalf("%s: table has %d entries, %d bytes; the RFC says 3 and 164", name, len(d.dyn), d.size)
		}
	}
}

func TestHpackLimitsAndErrors(t *testing.T) {
	// The table never grows over the size the front door allows.
	d := newHpackDecoder(100)
	var block []byte
	for i := 0; i < 50; i++ {
		block = append(block, 0x40)
		block = appendHpackString(block, "x-fixture-"+strconv.Itoa(i))
		block = appendHpackString(block, "value")
	}
	if _, err := decodeBlock(d, block); err != nil || d.size > 100 || len(d.dyn) > 2 {
		t.Fatalf("table = %d entries, %d bytes, %v", len(d.dyn), d.size, err)
	}
	// An entry larger than the table empties it.
	big := appendHpackString(appendHpackString([]byte{0x40}, "x-big"), strings.Repeat("v", 200))
	if got, err := decodeBlock(d, big); err != nil || len(got) != 1 || len(d.dyn) != 0 || d.size != 0 {
		t.Fatalf("after an oversized entry: %d entries, %d bytes, %v", len(d.dyn), d.size, err)
	}
	// A smaller table is the client's choice; a larger one is not.
	if _, err := decodeBlock(d, []byte{0x20}); err != nil || d.max != 0 {
		t.Fatalf("size update to 0: max=%d %v", d.max, err)
	}
	for name, bad := range map[string][]byte{
		"size update over the limit":   appendHpackInt(nil, 5, 0x20, 101),
		"size update after a field":    {0x82, 0x20},
		"index 0":                      {0x80},
		"index past the table":         {0xff, 0x00},
		"string longer than the block": {0x00, 0x05, 'a'},
		"unfinished integer":           {0x7f, 0x80},
		"integer too long":             {0x7f, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x01},
		"huffman end of string symbol": {0x00, 0x84, 0xff, 0xff, 0xff, 0xff, 0x00},
		"huffman padding of zeros":     {0x00, 0x81, 0x00, 0x00},
		"huffman padding of a byte":    {0x00, 0x82, 0x07, 0xff, 0x00},
	} {
		if _, err := decodeBlock(newHpackDecoder(100), bad); err == nil {
			t.Errorf("%s: decoded", name)
		}
	}
}

// ---- the framer ----

func TestH2FramerChecks(t *testing.T) {
	u32 := func(v uint32) []byte { return binary.BigEndian.AppendUint32(nil, v) }
	for _, c := range []struct {
		name    string
		frame   []byte
		code    int64 // -1: accepted
		onConn  bool
		payload string
	}{
		{"data", appendH2Frame(nil, h2Data, 0, 1, []byte("abc")), -1, false, "abc"},
		{"padded data", appendH2Frame(nil, h2Data, h2FlagPadded, 1, []byte("\x02abcXX")), -1, false, "abc"},
		{"padding over the frame", appendH2Frame(nil, h2Data, h2FlagPadded, 1, []byte("\x09abc")), h2ProtocolError, true, ""},
		{"padded and empty", appendH2Frame(nil, h2Data, h2FlagPadded, 1, nil), h2FrameSizeError, true, ""},
		{"data on stream 0", appendH2Frame(nil, h2Data, 0, 0, []byte("abc")), h2ProtocolError, true, ""},
		{"headers with priority", appendH2Frame(nil, h2Headers, h2FlagPriority, 1, []byte("\x00\x00\x00\x00\x10\x82")), -1, false, "\x82"},
		{"headers shorter than priority", appendH2Frame(nil, h2Headers, h2FlagPriority, 1, []byte("\x00\x00")), h2FrameSizeError, true, ""},
		{"priority size", appendH2Frame(nil, h2Priority, 0, 1, []byte("\x00")), h2FrameSizeError, false, ""},
		{"rst size", appendH2Frame(nil, h2RSTStream, 0, 1, []byte("\x00")), h2FrameSizeError, true, ""},
		{"rst on stream 0", appendH2Frame(nil, h2RSTStream, 0, 0, u32(0)), h2ProtocolError, true, ""},
		{"settings size", appendH2Frame(nil, h2Settings, 0, 0, []byte("\x00\x01\x00")), h2FrameSizeError, true, ""},
		{"settings ack with payload", appendH2Frame(nil, h2Settings, h2FlagAck, 0, appendH2Setting(nil, 1, 1)), h2FrameSizeError, true, ""},
		{"settings on a stream", appendH2Frame(nil, h2Settings, 0, 1, nil), h2ProtocolError, true, ""},
		{"push promise", appendH2Frame(nil, h2PushPromise, 0, 1, u32(2)), h2ProtocolError, true, ""},
		{"ping size", appendH2Frame(nil, h2Ping, 0, 0, []byte("1234")), h2FrameSizeError, true, ""},
		{"goaway size", appendH2Frame(nil, h2GoAway, 0, 0, u32(0)), h2FrameSizeError, true, ""},
		{"window update of zero", appendH2Frame(nil, h2WindowUpdate, 0, 0, u32(0)), h2ProtocolError, true, ""},
		{"window update of zero on a stream", appendH2Frame(nil, h2WindowUpdate, 0, 3, u32(0)), h2ProtocolError, false, ""},
		{"window update size", appendH2Frame(nil, h2WindowUpdate, 0, 0, []byte("\x00")), h2FrameSizeError, true, ""},
		{"continuation on stream 0", appendH2Frame(nil, h2Continuation, 0, 0, nil), h2ProtocolError, true, ""},
		{"unknown type", appendH2Frame(nil, 0xee, 0xff, 9, []byte("anything")), -1, false, ""},
	} {
		f, payload, err := peekH2Frame(bufio.NewReaderSize(bytes.NewReader(c.frame), h2ReadBuffer))
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		he := f.parse(payload)
		switch {
		case c.code < 0 && he != nil:
			t.Errorf("%s: refused: %v", c.name, he)
		case c.code < 0 && string(f.Data) != c.payload:
			t.Errorf("%s: data %q, want %q", c.name, f.Data, c.payload)
		case c.code >= 0 && (he == nil || int64(he.Code) != c.code || (he.Stream == 0) != c.onConn):
			t.Errorf("%s: error %+v, want code %d (connection: %v)", c.name, he, c.code, c.onConn)
		}
	}
	over := appendH2Header(nil, h2MaxFrame+1, h2Data, 0, 1)
	var he *h2Error
	if _, _, err := peekH2Frame(bufio.NewReaderSize(bytes.NewReader(over), h2ReadBuffer)); !errors.As(err, &he) || he.Code != h2FrameSizeError {
		t.Fatalf("frame over the maximum size: %v", err)
	}
	// A header block longer than a frame is continued.
	block := bytes.Repeat([]byte{0x82}, h2MaxFrame*2+10)
	br := bufio.NewReaderSize(bytes.NewReader(appendH2Block(nil, 5, block, true)), h2ReadBuffer)
	var got []byte
	for i, want := range []struct{ typ, flags uint8 }{{h2Headers, h2FlagEndStream}, {h2Continuation, 0}, {h2Continuation, h2FlagEndHeaders}} {
		f, payload, err := peekH2Frame(br)
		if err != nil || f.Type != want.typ || f.Flags != want.flags || f.Stream != 5 {
			t.Fatalf("block frame %d = %+v, %v", i, f, err)
		}
		got = append(got, payload...)
		br.Discard(h2FrameHeader + int(f.Length))
	}
	if !bytes.Equal(got, block) {
		t.Fatal("a continued header block did not come back whole")
	}
}

// ---- one stream's fields to one request ----

func pairs(kv ...string) []Header {
	var out []Header
	for i := 0; i+1 < len(kv); i += 2 {
		out = append(out, Header{kv[i], kv[i+1]})
	}
	return out
}

func h2Head(method, path string, extra ...string) []Header {
	return pairs(append([]string{":method", method, ":scheme", "https", ":authority", "www.fixture.example", ":path", path}, extra...)...)
}

func TestH2RequestChecks(t *testing.T) {
	req, err := h2Request(h2Head("POST", "/form?a=1", "cookie", "sid=1", "content-type", "text/plain", "cookie", "theme=dark", "te", "trailers"), false, fuzzLimits)
	if err != nil {
		t.Fatal(err)
	}
	if req.Method != "POST" || req.Path != "/form" || req.RawQuery != "a=1" || req.Host != "www.fixture.example" ||
		!req.Chunked || !req.HasBody || req.ContentLength != -1 || !req.KeepAlive || req.WebSocket {
		t.Fatalf("request = %+v", req)
	}
	if got := req.Values("Cookie"); len(got) != 1 || got[0] != "sid=1; theme=dark" {
		t.Fatalf("cookie pairs were not joined: %q", got)
	}
	// What the web server is sent is an HTTP/1.1 request with one Host
	// and the one framing header the front door computed.
	out := string(AppendRequestHead(nil, req, RewriteOptions{ContentLength: 5}))
	parsed, perr := http.ReadRequest(bufio.NewReader(strings.NewReader(out + "hello")))
	if perr != nil || parsed.Host != "www.fixture.example" || parsed.RequestURI != "/form?a=1" || parsed.ContentLength != 5 ||
		parsed.ProtoMinor != 1 || len(parsed.TransferEncoding) != 0 || strings.Contains(strings.ToLower(out), "\r\nte:") {
		t.Fatalf("rewritten request = %q, %v", out, perr)
	}

	if req, err = h2Request(h2Head("GET", "/"), true, fuzzLimits); err != nil || req.HasBody || req.Chunked {
		t.Fatalf("GET = %+v, %v", req, err)
	}
	if req, err = h2Request(h2Head("POST", "/", "content-length", "5"), false, fuzzLimits); err != nil || req.Chunked || req.ContentLength != 5 {
		t.Fatalf("POST with a length = %+v, %v", req, err)
	}
	if req, err = h2Request(pairs(":method", "GET", ":scheme", "http", ":path", "/", "host", "www.fixture.example"), true, fuzzLimits); err != nil || req.Host != "www.fixture.example" {
		t.Fatalf("Host with no authority = %+v, %v", req, err)
	}

	many := h2Head("GET", "/")
	for i := 0; i < maxHeaders; i++ {
		many = append(many, Header{"x-fixture-" + strconv.Itoa(i), "1"})
	}
	for _, c := range []struct {
		name   string
		fields []Header
		end    bool
		status int
	}{
		{"upper case name", h2Head("GET", "/", "X-Upper", "1"), true, 400},
		{"connection", h2Head("GET", "/", "connection", "close"), true, 400},
		{"transfer-encoding", h2Head("POST", "/", "transfer-encoding", "chunked"), false, 400},
		{"upgrade", h2Head("GET", "/", "upgrade", "websocket"), true, 400},
		{"te other than trailers", h2Head("GET", "/", "te", "gzip"), true, 400},
		{"control byte in a value", h2Head("GET", "/", "x-a", "a\x00b"), true, 400},
		{"line break in a value", h2Head("GET", "/", "x-a", "a\r\nx-b: c"), true, 400},
		{"encoded line break in the path", h2Head("GET", "/a%0d%0ab"), true, 400},
		{"space in the path", h2Head("GET", "/a b"), true, 400},
		{"absolute path", h2Head("GET", "http://www.fixture.example/"), true, 400},
		{"empty path", h2Head("GET", ""), true, 400},
		{"no method", pairs(":scheme", "https", ":authority", "www.fixture.example", ":path", "/"), true, 400},
		{"no scheme", pairs(":method", "GET", ":authority", "www.fixture.example", ":path", "/"), true, 400},
		{"other scheme", pairs(":method", "GET", ":scheme", "ftp", ":authority", "www.fixture.example", ":path", "/"), true, 400},
		{"method with a space", h2Head("GET /x HTTP/1.1\r\nX:", "/"), true, 400},
		{"CONNECT", h2Head("CONNECT", "/"), true, 405},
		{"repeated pseudo-header", append(h2Head("GET", "/"), Header{":path", "/other"}), true, 400},
		{"pseudo-header after a field", append(pairs("x-a", "1"), h2Head("GET", "/")...), true, 400},
		{"unknown pseudo-header", h2Head("GET", "/", ":protocol", "websocket"), true, 400},
		{"response pseudo-header", append(pairs(":status", "200"), h2Head("GET", "/")...), true, 400},
		{"no authority and no Host", pairs(":method", "GET", ":scheme", "https", ":path", "/"), true, 400},
		{"authority and Host disagree", h2Head("GET", "/", "host", "other.example"), true, 400},
		{"two Hosts", pairs(":method", "GET", ":scheme", "https", ":path", "/", "host", "www.fixture.example", "host", "www.fixture.example"), true, 400},
		{"authority with user", pairs(":method", "GET", ":scheme", "https", ":authority", "u@www.fixture.example", ":path", "/"), true, 400},
		{"not this site", pairs(":method", "GET", ":scheme", "https", ":authority", "other.example", ":path", "/"), true, 421},
		{"two content lengths", h2Head("POST", "/", "content-length", "1", "content-length", "1"), false, 400},
		{"malformed content length", h2Head("POST", "/", "content-length", "+1"), false, 400},
		{"content length over the maximum", h2Head("POST", "/", "content-length", strconv.Itoa(int(fuzzLimits.MaxBody)+1)), false, 413},
		{"content length and no body", h2Head("POST", "/", "content-length", "3"), true, 400},
		{"too many fields", many, true, 431},
		{"unsupported expectation", h2Head("POST", "/", "expect", "200-ok"), false, 417},
	} {
		req, err := h2Request(c.fields, c.end, fuzzLimits)
		var rej *RejectError
		if !errors.As(err, &rej) || rej.Status != c.status {
			t.Errorf("%s: %+v, %v; want status %d", c.name, req, err, c.status)
		}
	}
}

// ---- a raw HTTP/2 client, for what a well-behaved one never sends ----

type h2Client struct {
	t       testing.TB
	conn    net.Conn
	done    chan struct{}
	eof     chan struct{}
	mu      sync.Mutex
	streams map[uint32]chan h2Frame
}

func withH2C(o *Options) { o.H2C = true }

// h2connect opens a prior-knowledge connection and sends the preface and
// the client's settings.
func (s *site) h2connect(src string, settings ...h2Setting) *h2Client {
	near, far := net.Pipe()
	c := &h2Client{t: s.t, conn: near, done: make(chan struct{}), eof: make(chan struct{}), streams: map[uint32]chan h2Frame{}}
	remote := &net.TCPAddr{IP: net.ParseIP(src), Port: 40000}
	go func() {
		s.srv.Handle(addrConn{far, remote})
		close(c.done)
	}()
	go c.read()
	var set []byte
	for _, v := range settings {
		set = appendH2Setting(set, v.ID, v.Value)
	}
	c.write(append([]byte(h2Preface), appendH2Frame(nil, h2Settings, 0, 0, set)...))
	return c
}

func (c *h2Client) stream(id uint32) chan h2Frame {
	c.mu.Lock()
	defer c.mu.Unlock()
	ch := c.streams[id]
	if ch == nil {
		ch = make(chan h2Frame, 1<<14)
		c.streams[id] = ch
	}
	return ch
}

func (c *h2Client) read() {
	defer close(c.eof)
	br := bufio.NewReaderSize(c.conn, h2ReadBuffer)
	for {
		f, payload, err := peekH2Frame(br)
		if err != nil {
			return
		}
		if he := f.parse(payload); he != nil {
			c.t.Errorf("the front door sent a malformed frame: %v", he)
			return
		}
		f.Data = bytes.Clone(f.Data)
		c.stream(f.Stream) <- f
		br.Discard(h2FrameHeader + int(f.Length))
	}
}

// write sends bytes. A connection the front door already ended takes none.
func (c *h2Client) write(b []byte) bool {
	c.conn.SetWriteDeadline(time.Now().Add(10 * time.Second))
	_, err := c.conn.Write(b)
	return err == nil
}

// next returns the next frame on a stream, or false when the connection
// ended first.
func (c *h2Client) next(id uint32) (h2Frame, bool) {
	ch := c.stream(id)
	select {
	case f := <-ch:
		return f, true
	default:
	}
	select {
	case f := <-ch:
		return f, true
	case <-c.eof:
		select {
		case f := <-ch:
			return f, true
		default:
			return h2Frame{}, false
		}
	case <-time.After(10 * time.Second):
		c.t.Errorf("no frame on stream %d", id)
		return h2Frame{}, false
	}
}

type h2Reply struct {
	Status int
	Header map[string]string
	Body   string
	Reset  int64 // the code of a RST_STREAM, or -1
	Ended  bool  // END_STREAM arrived
}

// reply collects the response on one stream. A RST_STREAM(NO_ERROR) that
// follows a whole response is noted and is not an error.
func (c *h2Client) reply(id uint32) h2Reply {
	r := h2Reply{Reset: -1, Header: map[string]string{}}
	for {
		f, ok := c.next(id)
		if !ok {
			return r
		}
		switch f.Type {
		case h2Headers:
			if !f.has(h2FlagEndHeaders) {
				c.t.Errorf("stream %d: a short head was continued", id)
			}
			fields, err := decodeBlock(newHpackDecoder(hpackTableSize), f.Data)
			if err != nil || len(fields) == 0 || fields[0].Name != ":status" {
				c.t.Errorf("stream %d: head %v, %v", id, fields, err)
				return r
			}
			status, _ := strconv.Atoi(fields[0].Value)
			if status < 200 {
				continue
			}
			r.Status = status
			for _, h := range fields[1:] {
				if h.Name != strings.ToLower(h.Name) {
					c.t.Errorf("stream %d: field name %q is not lower case", id, h.Name)
				}
				r.Header[h.Name] = h.Value
			}
		case h2Data:
			r.Body += string(f.Data)
		case h2RSTStream:
			r.Reset = int64(f.Value)
			return r
		}
		if f.has(h2FlagEndStream) && (f.Type == h2Data || f.Type == h2Headers) {
			r.Ended = true
			return r
		}
	}
}

// goAway waits for the front door to end the connection and returns the
// error code it gave.
func (c *h2Client) goAway() int64 {
	for {
		f, ok := c.next(0)
		if !ok {
			return -1
		}
		if f.Type == h2GoAway {
			return int64(f.Value)
		}
	}
}

func (c *h2Client) close() {
	c.conn.Close()
	select {
	case <-c.done:
	case <-time.After(10 * time.Second):
		c.t.Error("the front door did not finish with a closed HTTP/2 connection")
	}
}

func h2Fields(kv ...string) []byte {
	var block []byte
	for i := 0; i+1 < len(kv); i += 2 {
		block = appendHpackField(block, kv[i], kv[i+1])
	}
	return block
}

func h2Req(id uint32, end bool, method, path string, extra ...string) []byte {
	kv := append([]string{":method", method, ":scheme", "http", ":authority", "www.fixture.example", ":path", path}, extra...)
	return appendH2Block(nil, id, h2Fields(kv...), end)
}

func h2U32(v uint32) []byte { return binary.BigEndian.AppendUint32(nil, v) }

func wantH2(t *testing.T, r h2Reply, status int) {
	t.Helper()
	if r.Status != status || !r.Ended {
		t.Fatalf("reply = %+v, want a whole %d", r, status)
	}
}

func TestH2CIsOffByDefault(t *testing.T) {
	s := newSite(t, nil)
	r := s.do(srcA, []byte(h2Preface))
	if want(t, r, 505); len(s.web.got()) != 0 {
		t.Fatal("the web server was sent something")
	}
	// With it on, HTTP/1 on the same listener is unchanged, also for a
	// method that starts like the preface.
	on := newSite(t, nil, withH2C)
	want(t, on.do(srcA, get("/")), 200)
	want(t, on.do(srcA, post("/form", "text/plain", []byte("hello"))), 200)
	want(t, on.do(srcA, []byte("PUT /form HTTP/1.1\r\nHost: www.fixture.example\r\nContent-Length: 2\r\n\r\nhi")), 200)
	want(t, on.do(srcA, []byte("PRI * HTTP/1.1\r\nHost: www.fixture.example\r\n\r\n")), 400)
}

// A request on a stream is matched, rebuilt and forwarded as HTTP/1.1 like
// any other; the response comes back in HTTP/2 framing.
func TestH2RawRequests(t *testing.T) {
	s := newSite(t, nil, withH2C)
	s.web.route("/chunked", []byte("HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nConnection: keep-alive\r\nKeep-Alive: timeout=5\r\nTransfer-Encoding: chunked\r\n\r\n6\r\nfixtur\r\n7\r\ne chunk\r\n0\r\n\r\n"))
	s.web.route("/early", []byte("HTTP/1.1 103 Early Hints\r\nLink: </app.css>; rel=preload\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"))
	c := s.h2connect(srcA)
	defer c.close()

	c.write(h2Req(1, true, "GET", "/?q=1", "cookie", "a=1", "cookie", "b=2", "x-fixture", "kept"))
	r := c.reply(1)
	if wantH2(t, r, 200); r.Body != "fixture ok" || r.Header["content-length"] != "10" || r.Reset != -1 {
		t.Fatalf("GET reply = %+v", r)
	}
	got := s.web.wait(1)[0]
	if got.Target != "/?q=1" || got.Header.Get("Cookie") != "a=1; b=2" || got.Header.Get("X-Fixture") != "kept" {
		t.Fatalf("web server received %+v", got)
	}
	if raw := string(s.web.bytes()); !strings.HasPrefix(raw, "GET /?q=1 HTTP/1.1\r\nHost: www.fixture.example\r\n") {
		t.Fatalf("web server was sent %q", raw)
	}

	// A body with a declared length, in two frames, one padded; then
	// trailers, which end the body and are not forwarded.
	c.write(h2Req(3, false, "POST", "/form", "content-type", "text/plain", "content-length", "10"))
	c.write(appendH2Frame(nil, h2Data, 0, 3, []byte("hello")))
	c.write(appendH2Frame(nil, h2Data, h2FlagPadded, 3, []byte("\x03 bodyPAD")))
	c.write(appendH2Block(nil, 3, h2Fields("x-trailer", "dropped"), true))
	wantH2(t, c.reply(3), 200)
	if got = s.web.wait(2)[1]; string(got.Body) != "hello body" || got.Header.Get("Content-Length") != "10" || strings.Contains(string(s.web.bytes()), "dropped") {
		t.Fatalf("web server received %+v", got)
	}

	// A body with no declared length is held and sent with the length
	// the front door computed.
	c.write(h2Req(5, false, "POST", "/form", "content-type", "text/plain"))
	c.write(appendH2Frame(nil, h2Data, h2FlagEndStream, 5, []byte("a=1&b=2")))
	wantH2(t, c.reply(5), 200)
	if got = s.web.wait(3)[2]; string(got.Body) != "a=1&b=2" || got.Header.Get("Content-Length") != "7" {
		t.Fatalf("web server received %+v", got)
	}

	// The web server's framing and connection headers are its own.
	c.write(h2Req(7, true, "GET", "/chunked"))
	r = c.reply(7)
	if wantH2(t, r, 200); r.Body != "fixture chunk" || len(r.Header) != 1 || r.Header["content-type"] != "text/plain" {
		t.Fatalf("chunked reply = %+v", r)
	}
	c.write(h2Req(9, true, "GET", "/early"))
	if f, _ := c.next(9); f.Type != h2Headers || f.has(h2FlagEndStream) {
		t.Fatalf("early hints frame = %+v", f)
	}
	if r = c.reply(9); r.Status != 200 || r.Body != "ok" {
		t.Fatalf("after early hints: %+v", r)
	}
	c.write(h2Req(11, false, "POST", "/form", "content-type", "text/plain", "content-length", "5", "expect", "100-continue"))
	if f, _ := c.next(11); f.Type != h2Headers {
		t.Fatalf("no interim response: %+v", f)
	}
	c.write(appendH2Frame(nil, h2Data, h2FlagEndStream, 11, []byte("hello")))
	wantH2(t, c.reply(11), 200)

	// A signed pattern in the body: refused, and the web server is not
	// sent the request. The connection goes on.
	before := len(s.web.got())
	c.write(h2Req(13, false, "POST", "/form", "content-type", "text/plain"))
	c.write(appendH2Frame(nil, h2Data, h2FlagEndStream, 13, marker))
	wantH2(t, c.reply(13), 403)
	c.write(h2Req(15, true, "GET", "/"))
	wantH2(t, c.reply(15), 200)
	if n := len(s.web.got()); n != before+1 {
		t.Fatalf("web server received %d requests after the refusal, want 1", n-before)
	}
	if ev, ok := s.event("fixture.body-marker"); !ok || ev.Action != cases.Reject || ev.Source != mustAddr(srcA) || ev.Method != "POST" {
		t.Fatalf("pattern event = %+v, %v", ev, ok)
	}
	// One web server connection served the streams that came one at a time.
	if n := s.web.connCount(); n != 1 {
		t.Fatalf("web server saw %d connections", n)
	}
	// PING is answered.
	c.write(appendH2Frame(nil, h2Ping, 0, 0, []byte("fixture!")))
	for {
		f, ok := c.next(0)
		if !ok {
			t.Fatal("no PING answer")
		}
		if f.Type == h2Ping {
			if !f.has(h2FlagAck) || string(f.Data) != "fixture!" {
				t.Fatalf("PING answer = %+v", f)
			}
			break
		}
	}
}

// Requests the HTTP/2 layer refuses by its own observation are answered,
// reported as framing rejects, and never reach the web server.
func TestH2MalformedRequests(t *testing.T) {
	// The maximum is under the stream window, so a client that keeps to
	// flow control can send a body over it.
	s := newSite(t, func(p *pack.Pack) { p.Site.Thresholds["max-body-bytes"] = 100000 }, withH2C)
	c := s.h2connect(srcA)
	defer c.close()
	id := uint32(1)
	for _, m := range []struct {
		name   string
		frames []byte
		status int
	}{
		{"upper case", h2Req(0, true, "GET", "/", "X-Upper", "1"), 400},
		{"transfer-encoding", h2Req(0, false, "POST", "/form", "transfer-encoding", "chunked"), 400},
		{"host disagrees", h2Req(0, true, "GET", "/", "host", "other.example"), 400},
		{"not this site", appendH2Block(nil, 0, h2Fields(":method", "GET", ":scheme", "http", ":authority", "other.example", ":path", "/"), true), 421},
		{"body longer than its length", append(h2Req(0, false, "POST", "/form", "content-length", "3"),
			appendH2Frame(nil, h2Data, h2FlagEndStream, 0, []byte("hello"))...), 400},
		{"body shorter than its length", append(h2Req(0, false, "POST", "/form", "content-length", "9"),
			appendH2Frame(nil, h2Data, h2FlagEndStream, 0, []byte("hello"))...), 400},
		{"body over the maximum", append(h2Req(0, false, "POST", "/upload"),
			bodyFrames(0, bytes.Repeat([]byte("a"), int(s.cfg.MaxBody)+1))...), 413},
		{"declared length over the maximum", h2Req(0, false, "POST", "/upload", "content-length", strconv.Itoa(int(s.cfg.MaxBody)+1)), 413},
	} {
		// The frames were built for stream 0; number them.
		frames := append([]byte(nil), m.frames...)
		for off := 0; off < len(frames); {
			n := int(frames[off])<<16 | int(frames[off+1])<<8 | int(frames[off+2])
			binary.BigEndian.PutUint32(frames[off+5:], id)
			off += h2FrameHeader + n
		}
		go c.write(frames) // a refused body may never be read to its end
		r := c.reply(id)
		if r.Status != m.status {
			t.Fatalf("%s: reply = %+v, want %d", m.name, r, m.status)
		}
		id += 2
	}
	c.write(h2Req(id, true, "GET", "/"))
	wantH2(t, c.reply(id), 200)
	// A body of no declared length is streamed once it is over the hold
	// limit; the web server has the start of that one and never its end.
	whole := 0
	for _, r := range s.web.got() {
		if r.Whole {
			whole++
		}
	}
	if whole != 1 {
		t.Fatalf("the web server received %d whole requests, want only the last", whole)
	}
	// Like rejects from one source are one record with a count.
	if n, rejected := s.count(RuleFraming), s.srv.Stats.Rejected.Load(); n == 0 || rejected != 8 {
		t.Fatalf("framing rejects: %d events, %d requests counted", n, rejected)
	}
	if s.srv.Hold().Used() != 0 {
		t.Fatalf("held bytes not given back: %d", s.srv.Hold().Used())
	}
}

func bodyFrames(id uint32, body []byte) []byte {
	var out []byte
	for len(body) > 0 {
		n := min(len(body), h2MaxFrame)
		flags := uint8(0)
		if n == len(body) {
			flags = h2FlagEndStream
		}
		out = appendH2Frame(out, h2Data, flags, id, body[:n])
		body = body[n:]
	}
	return out
}

// The h2-streams cap: a stream over it is refused, and a slot comes back
// only when the request's work has ended.
func TestH2StreamCap(t *testing.T) {
	s := newSite(t, func(p *pack.Pack) { p.Site.Thresholds["h2-streams"] = 2 }, withH2C)
	gate := make(chan struct{})
	s.web.mu.Lock()
	s.web.gate = gate
	s.web.mu.Unlock()
	c := s.h2connect(srcA)
	defer c.close()
	// The cap is announced.
	f, _ := c.next(0)
	announced := false
	for _, set := range f.Settings {
		announced = announced || (set.ID == h2SetMaxStreams && set.Value == 2)
	}
	if f.Type != h2Settings || !announced {
		t.Fatalf("first frame = %+v", f)
	}
	c.write(h2Req(1, true, "GET", "/a"))
	c.write(h2Req(3, true, "GET", "/b"))
	s.web.wait(2)
	c.write(h2Req(5, true, "GET", "/c"))
	if r := c.reply(5); r.Reset != h2RefusedStream || r.Status != 0 {
		t.Fatalf("third stream = %+v, want REFUSED_STREAM", r)
	}
	if ev, ok := s.event(RuleCapConnections); !ok || ev.Detail != "h2-streams" || ev.Source != mustAddr(srcA) {
		t.Fatalf("cap event = %+v, %v", ev, ok)
	}
	close(gate)
	wantH2(t, c.reply(1), 200)
	wantH2(t, c.reply(3), 200)
	// A stream that ended gave its slot back before the client could know.
	for id := uint32(7); id < 47; id += 2 {
		c.write(h2Req(id, true, "GET", "/d"))
		wantH2(t, c.reply(id), 200)
	}
	if n := len(s.web.got()); n != 22 {
		t.Fatalf("web server received %d requests; the refused stream must not be one", n)
	}
}

// A client that opens streams and resets them at once gets no more work
// done than the cap and the frame budget allow, and is disconnected.
func TestH2RapidReset(t *testing.T) {
	s := newSite(t, func(p *pack.Pack) { p.Site.Thresholds["h2-streams"] = 4 }, withH2C)
	c := s.h2connect(srcA)
	defer c.close()
	go func() {
		for id := uint32(1); id < 4001; id += 2 {
			frames := append(h2Req(id, true, "GET", "/"), appendH2Frame(nil, h2RSTStream, 0, id, h2U32(h2Cancel))...)
			if !c.write(frames) {
				return
			}
		}
	}()
	if code := c.goAway(); code != h2EnhanceYourCalm {
		t.Fatalf("GOAWAY code = %d, want ENHANCE_YOUR_CALM", code)
	}
	if n := len(s.web.got()); n > h2BudgetBurst+50 {
		t.Fatalf("%d requests reached the web server", n)
	}
	ev, ok := s.event(RuleFraming)
	if !ok || !strings.Contains(ev.Detail, "flood") || ev.Source != mustAddr(srcA) {
		t.Fatalf("framing event = %+v, %v", ev, ok)
	}
}

func TestH2Floods(t *testing.T) {
	for name, frame := range map[string][]byte{
		"ping":       appendH2Frame(nil, h2Ping, 0, 0, []byte("12345678")),
		"settings":   appendH2Frame(nil, h2Settings, 0, 0, nil),
		"priority":   appendH2Frame(nil, h2Priority, 0, 1, []byte("\x00\x00\x00\x00\x10")),
		"empty data": append(h2Req(1, false, "POST", "/upload"), bytes.Repeat(appendH2Frame(nil, h2Data, 0, 1, nil), 2000)...),
		"unknown":    appendH2Frame(nil, 0xee, 0, 0, []byte("x")),
	} {
		s := newSite(t, nil, withH2C)
		c := s.h2connect(srcA)
		go func() {
			for i := 0; i < 2000 && c.write(frame); i++ {
			}
		}()
		if code := c.goAway(); code != h2EnhanceYourCalm {
			t.Errorf("%s flood: GOAWAY code = %d", name, code)
		}
		c.close()
	}
}

// The header limits: a block of many CONTINUATION frames, a block that
// decodes to far more than it weighs, a compression table over the size
// allowed, and a head that is never finished.
func TestH2HeaderLimits(t *testing.T) {
	s := newSite(t, func(p *pack.Pack) { p.Site.Thresholds["header-timeout-seconds"] = 1 }, withH2C)

	c := s.h2connect(srcA)
	block := h2Fields(":method", "GET", ":scheme", "http", ":authority", "www.fixture.example", ":path", "/")
	frames := appendH2Frame(nil, h2Headers, h2FlagEndStream, 1, block)
	filler := appendHpackField(nil, "x-filler", strings.Repeat("a", 8000))
	for i := 0; i < 20; i++ {
		frames = appendH2Frame(frames, h2Continuation, 0, 1, filler)
	}
	go c.write(frames)
	if code := c.goAway(); code != h2EnhanceYourCalm {
		t.Fatalf("header block over the limit: GOAWAY code = %d", code)
	}
	c.close()

	// 3 KiB put in the table once and named a hundred times: 300 KiB of
	// fields from under 4 KiB on the wire. The stream is refused; the
	// table is still right for the next one.
	c = s.h2connect(srcA)
	block = append(block, 0x40)
	block = appendHpackString(block, "x-big")
	block = appendHpackString(block, strings.Repeat("b", 3000))
	block = append(block, bytes.Repeat([]byte{0xbe}, 100)...) // index 62: the newest entry
	c.write(appendH2Block(nil, 1, block, true))
	if r := c.reply(1); r.Status != 431 {
		t.Fatalf("header block that decodes too large = %+v", r)
	}
	c.write(appendH2Block(nil, 3, append(h2Fields(":method", "GET", ":scheme", "http", ":authority", "www.fixture.example", ":path", "/"), 0xbe), true))
	wantH2(t, c.reply(3), 200)
	if got := s.web.wait(1); len(got) != 1 || len(got[0].Header.Get("X-Big")) != 3000 {
		t.Fatal("the compression table was lost with the refused stream")
	}
	c.close()

	for name, bad := range map[string][]byte{
		"table size over the limit": appendHpackInt(nil, 5, 0x20, hpackTableSize+1),
		"index past the table":      {0xff, 0x7f},
	} {
		c = s.h2connect(srcA)
		c.write(appendH2Block(nil, 1, bad, true))
		if code := c.goAway(); code != h2CompressionError {
			t.Errorf("%s: GOAWAY code = %d", name, code)
		}
		c.close()
	}

	// A head that is started and not finished has the header timeout.
	c = s.h2connect(srcA)
	start := time.Now()
	c.write(appendH2Frame(nil, h2Headers, 0, 1, block[:10]))
	c.goAway()
	select {
	case <-c.eof:
	case <-time.After(5 * time.Second):
		t.Fatal("a connection with an unfinished header block was kept")
	}
	if d := time.Since(start); d < 900*time.Millisecond || d > 4*time.Second {
		t.Fatalf("closed after %v, want the 1 s header timeout", d)
	}
	c.close()
	if len(s.web.got()) != 1 {
		t.Fatalf("web server received %d requests", len(s.web.got()))
	}
}

func TestH2ProtocolErrors(t *testing.T) {
	get1 := h2Req(1, true, "GET", "/")
	for _, c := range []struct {
		name   string
		frames []byte
		code   int64
	}{
		{"even stream", h2Req(2, true, "GET", "/"), h2ProtocolError},
		{"data on an idle stream", appendH2Frame(nil, h2Data, 0, 1, []byte("x")), h2ProtocolError},
		{"reset of an idle stream", appendH2Frame(nil, h2RSTStream, 0, 1, h2U32(0)), h2ProtocolError},
		{"window update on an idle stream", appendH2Frame(nil, h2WindowUpdate, 0, 1, h2U32(1)), h2ProtocolError},
		{"continuation with no block", appendH2Frame(nil, h2Continuation, h2FlagEndHeaders, 1, nil), h2ProtocolError},
		{"block interrupted", append(appendH2Frame(nil, h2Headers, 0, 1, nil), appendH2Frame(nil, h2Ping, 0, 0, []byte("12345678"))...), h2ProtocolError},
		{"connection window overflow", appendH2Frame(nil, h2WindowUpdate, 0, 0, h2U32(h2MaxWindow)), h2FlowControlError},
		{"initial window over the maximum", appendH2Frame(nil, h2Settings, 0, 0, appendH2Setting(nil, h2SetInitialWindow, 1<<31)), h2FlowControlError},
		{"enable push of 2", appendH2Frame(nil, h2Settings, 0, 0, appendH2Setting(nil, h2SetEnablePush, 2)), h2ProtocolError},
		{"max frame size too small", appendH2Frame(nil, h2Settings, 0, 0, appendH2Setting(nil, h2SetMaxFrame, 100)), h2ProtocolError},
		{"frame over the maximum size", appendH2Header(nil, h2MaxFrame+1, h2Data, 0, 1), h2FrameSizeError},
		{"push promise", appendH2Frame(nil, h2PushPromise, 0, 1, h2U32(2)), h2ProtocolError},
	} {
		s := newSite(t, nil, withH2C)
		cl := s.h2connect(srcA)
		go cl.write(c.frames)
		if code := cl.goAway(); code != c.code {
			t.Errorf("%s: GOAWAY code = %d, want %d", c.name, code, c.code)
		}
		cl.close()
		if _, ok := s.event(RuleFraming); !ok {
			t.Errorf("%s: no framing event", c.name)
		}
	}

	// Bodies nothing reads fill the stream windows and then the
	// connection's; a client that sends past that is disconnected.
	release := make(chan struct{})
	stuck := newSite(t, nil, withH2C, func(o *Options) {
		o.Dial = func(netip.AddrPort) (net.Conn, error) {
			<-release
			return nil, errors.New("fixture web server is down")
		}
	})
	cl0 := stuck.h2connect(srcA)
	go func() {
		for id := uint32(1); id < 41; id += 2 {
			frames := h2Req(id, false, "POST", "/upload")
			for i := 0; i < 15; i++ { // 240 KiB: inside the stream window
				frames = appendH2Frame(frames, h2Data, 0, id, make([]byte, h2MaxFrame))
			}
			if !cl0.write(frames) {
				return
			}
		}
	}()
	if code := cl0.goAway(); code != h2FlowControlError {
		t.Errorf("data over the connection window: GOAWAY code = %d", code)
	}
	close(release)
	cl0.close()

	// One stream's window: the stream is reset, the connection stays.
	stuck = newSite(t, nil, withH2C)
	cl0 = stuck.h2connect(srcA)
	frames := h2Req(1, false, "POST", "/upload", "content-length", "1")
	for i := 0; i < h2StreamWindow/h2MaxFrame+1; i++ {
		frames = appendH2Frame(frames, h2Data, 0, 1, make([]byte, h2MaxFrame))
	}
	go cl0.write(frames)
	for {
		f, ok := cl0.next(1)
		if !ok {
			t.Fatal("data over the stream window: connection ended")
		}
		if f.Type == h2RSTStream {
			break
		}
	}
	cl0.close()

	// The first frame must be SETTINGS.
	s := newSite(t, nil, withH2C)
	near, far := net.Pipe()
	go s.srv.Handle(addrConn{far, &net.TCPAddr{IP: net.ParseIP(srcA), Port: 40000}})
	go near.Write(append([]byte(h2Preface), get1...))
	near.SetReadDeadline(time.Now().Add(10 * time.Second))
	all, _ := io.ReadAll(near)
	near.Close()
	if !bytes.Contains(all, appendH2Frame(nil, h2GoAway, 0, 0, append(h2U32(0), h2U32(h2ProtocolError)...))) || len(s.web.got()) != 0 {
		t.Fatalf("a connection with no SETTINGS was served: %x", all)
	}

	// Errors of one stream reset that stream and leave the connection.
	s = newSite(t, nil, withH2C)
	gate := make(chan struct{})
	s.web.mu.Lock()
	s.web.gate = gate
	s.web.mu.Unlock()
	cl := s.h2connect(srcA)
	defer cl.close()
	cl.write(h2Req(1, true, "GET", "/"))
	s.web.wait(1)
	cl.write(appendH2Frame(nil, h2Data, 0, 1, []byte("after the end")))
	if r := cl.reply(1); r.Reset != h2StreamClosed {
		t.Fatalf("DATA after END_STREAM: %+v", r)
	}
	cl.write(h2Req(3, false, "POST", "/upload"))
	cl.write(appendH2Block(nil, 3, h2Fields("x-trailer", "1"), false)) // trailers that do not end the stream
	if r := cl.reply(3); r.Reset != h2ProtocolError {
		t.Fatalf("trailers without END_STREAM: %+v", r)
	}
	cl.write(h2Req(5, true, "GET", "/"))
	cl.write(appendH2Frame(nil, h2WindowUpdate, 0, 5, h2U32(h2MaxWindow)))
	if r := cl.reply(5); r.Reset != h2FlowControlError {
		t.Fatalf("stream window overflow: %+v", r)
	}
	// Frames for streams that are over are dropped, not errors.
	cl.write(appendH2Frame(nil, h2Data, h2FlagEndStream, 3, []byte("late")))
	cl.write(appendH2Block(nil, 3, h2Fields("x-late", "1"), true))
	cl.write(appendH2Frame(nil, h2WindowUpdate, 0, 1, h2U32(10)))
	cl.write(appendH2Frame(nil, h2RSTStream, 0, 1, h2U32(h2Cancel)))
	close(gate)
	cl.write(h2Req(7, true, "GET", "/"))
	wantH2(t, cl.reply(7), 200)
}

// Response bodies wait for the client's windows; a client that never opens
// one does not hold the stream past the write timeout.
func TestH2FlowControl(t *testing.T) {
	s := newSite(t, nil, withH2C, func(o *Options) { o.BackendTimeout = 2 * time.Second })
	body := strings.Repeat("0123456789", 10)
	s.web.route("/hundred", canned("200 OK", body))
	c := s.h2connect(srcA, h2Setting{h2SetInitialWindow, 30})
	defer c.close()
	c.write(h2Req(1, true, "GET", "/hundred"))
	var got string
	data := func(upTo int) {
		t.Helper()
		for len(got) < upTo {
			f, ok := c.next(1)
			if !ok {
				t.Fatal("connection ended")
			}
			if f.Type == h2Data {
				got += string(f.Data)
			}
		}
	}
	data(30)
	select {
	case f := <-c.stream(1):
		t.Fatalf("frame sent past the stream window: %+v", f)
	case <-time.After(200 * time.Millisecond):
	}
	// A larger initial window applies to the stream already open.
	c.write(appendH2Frame(nil, h2Settings, 0, 0, appendH2Setting(nil, h2SetInitialWindow, 60)))
	data(60)
	c.write(appendH2Frame(nil, h2WindowUpdate, 0, 1, h2U32(1000)))
	r := c.reply(1)
	if got += r.Body; got != body || !r.Ended {
		t.Fatalf("body = %q, reply %+v", got, r)
	}

	// The window is never opened: the stream is reset when the write
	// times out, and its slot and web server connection are given back.
	c.write(appendH2Frame(nil, h2Settings, 0, 0, appendH2Setting(nil, h2SetInitialWindow, 0)))
	c.write(h2Req(3, true, "GET", "/hundred"))
	if r = c.reply(3); r.Reset != h2InternalError || r.Body != "" {
		t.Fatalf("stalled stream = %+v", r)
	}
}

// ---- net/http as the client: an independent HTTP/2 implementation ----

func fixtureTLS(t testing.TB) *tls.Config {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "www.fixture.example"},
		DNSNames: []string{"www.fixture.example"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return &tls.Config{
		Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}},
		NextProtos:   []string{"h2", "http/1.1"}, SessionTicketsDisabled: true,
	}
}

// httpClient returns a net/http client whose connections end at the front
// door: over TLS with ALPN, or as HTTP/2 with prior knowledge.
func (s *site) httpClient(src string, server *tls.Config) (*http.Client, *int) {
	dials := new(int)
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		s.t.Fatal(err)
	}
	s.t.Cleanup(func() { l.Close() })
	tr := &http.Transport{
		// A real loopback connection: both ends write at once, as on
		// the network, which a synchronous pipe does not allow.
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			near, err := (&net.Dialer{}).DialContext(ctx, "tcp", l.Addr().String())
			if err != nil {
				return nil, err
			}
			far, err := l.Accept()
			if err != nil {
				near.Close()
				return nil, err
			}
			*dials++
			var c net.Conn = addrConn{far, &net.TCPAddr{IP: net.ParseIP(src), Port: 40000}}
			if server != nil {
				c = tls.Server(c, server)
			}
			go s.srv.Handle(c)
			return near, nil
		},
	}
	if server != nil {
		pool := x509.NewCertPool()
		leaf, _ := x509.ParseCertificate(server.Certificates[0].Certificate[0])
		pool.AddCert(leaf)
		tr.TLSClientConfig = &tls.Config{RootCAs: pool}
		tr.ForceAttemptHTTP2 = true
	} else {
		tr.Protocols = new(http.Protocols)
		tr.Protocols.SetUnencryptedHTTP2(true)
	}
	s.t.Cleanup(tr.CloseIdleConnections)
	return &http.Client{Transport: tr, Timeout: 30 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}, dials
}

// slowReader hides the length of a body, so the client sends it with none.
type slowReader struct{ r io.Reader }

func (s slowReader) Read(p []byte) (int, error) { return s.r.Read(p) }

func TestHTTP2WithNetHTTPClient(t *testing.T) {
	for _, mode := range []string{"tls", "h2c"} {
		t.Run(mode, func(t *testing.T) {
			s := newSite(t, func(p *pack.Pack) { p.Site.Thresholds["max-body-bytes"] = 2 << 20 }, withH2C)
			var server *tls.Config
			base := "http://www.fixture.example"
			if mode == "tls" {
				server, base = fixtureTLS(t), "https://www.fixture.example"
			}
			client, dials := s.httpClient(srcA, server)
			big := strings.Repeat("fixture response body ", 40000) // 880 KiB: many windows
			s.web.route("/big", canned("200 OK", big))
			s.web.route("/empty", []byte("HTTP/1.1 204 No Content\r\n\r\n"))
			s.web.route("/login", loginSuccess(t, "sid-h2-1"))

			do := func(method, path string, body io.Reader, headers ...string) (*http.Response, string) {
				t.Helper()
				req, err := http.NewRequest(method, base+path, body)
				if err != nil {
					t.Fatal(err)
				}
				for i := 0; i+1 < len(headers); i += 2 {
					req.Header.Set(headers[i], headers[i+1])
				}
				resp, err := client.Do(req)
				if err != nil {
					t.Fatalf("%s %s: %v", method, path, err)
				}
				defer resp.Body.Close()
				data, err := io.ReadAll(resp.Body)
				if err != nil {
					t.Fatalf("%s %s: body: %v", method, path, err)
				}
				if resp.ProtoMajor != 2 {
					t.Fatalf("%s %s was answered as %s", method, path, resp.Proto)
				}
				return resp, string(data)
			}

			resp, body := do("GET", "/?q=1", nil, "Cookie", "theme=dark")
			if resp.StatusCode != 200 || body != "fixture ok" {
				t.Fatalf("GET = %d %q", resp.StatusCode, body)
			}
			if resp, body = do("GET", "/big", nil); resp.StatusCode != 200 || body != big {
				t.Fatalf("large response: %d, %d bytes", resp.StatusCode, len(body))
			}
			if resp, body = do("GET", "/empty", nil); resp.StatusCode != 204 || body != "" {
				t.Fatalf("204 = %d %q", resp.StatusCode, body)
			}
			if resp, body = do("HEAD", "/", nil); resp.StatusCode != 200 || body != "" || resp.ContentLength != 10 {
				t.Fatalf("HEAD = %d %q length %d", resp.StatusCode, body, resp.ContentLength)
			}
			if resp, _ = do("POST", "/form", strings.NewReader("a=1&b=2"), "Content-Type", "application/x-www-form-urlencoded"); resp.StatusCode != 200 {
				t.Fatalf("POST = %d", resp.StatusCode)
			}
			// A login is counted and its session recorded, as on HTTP/1.
			form := "username=alice&password=" + fixtureCredential
			if resp, _ = do("POST", "/login", strings.NewReader(form), "Content-Type", "application/x-www-form-urlencoded"); resp.StatusCode != 302 {
				t.Fatalf("login = %d", resp.StatusCode)
			}
			if !s.srv.Auth().Known(s.cfg, "alice", mustAddr(srcA), s.srv.opt.Now()) {
				t.Fatal("the login over HTTP/2 was not counted")
			}
			// Bodies over the hold limit and over the stream window are
			// streamed, with and without a declared length.
			large := strings.Repeat("0123456789abcdef", 50000) // 800 KiB
			if resp, _ = do("POST", "/upload", strings.NewReader(large), "Content-Type", "application/octet-stream"); resp.StatusCode != 200 {
				t.Fatalf("large POST = %d", resp.StatusCode)
			}
			if resp, _ = do("POST", "/upload", slowReader{strings.NewReader(large)}, "Content-Type", "application/octet-stream"); resp.StatusCode != 200 {
				t.Fatalf("large POST with no length = %d", resp.StatusCode)
			}
			got := s.web.got()
			if len(got) != 8 {
				t.Fatalf("web server received %d requests", len(got))
			}
			first := got[0]
			if first.Target != "/?q=1" || first.Header.Get("Cookie") != "theme=dark" || first.Header.Get("User-Agent") == "" {
				t.Fatalf("web server received %+v", first)
			}
			if string(got[4].Body) != "a=1&b=2" || got[4].Header.Get("Content-Length") != "7" {
				t.Fatalf("held body arrived as %+v", got[4])
			}
			if string(got[6].Body) != large || got[6].Header.Get("Content-Length") != strconv.Itoa(len(large)) {
				t.Fatal("the large body did not arrive as sent")
			}
			if string(got[7].Body) != large || got[7].Header.Get("Content-Length") != "" ||
				bytes.Count(s.web.bytes(), []byte("\r\nTransfer-Encoding: chunked\r\n")) != 1 {
				t.Fatalf("the large body with no length did not arrive chunked: %v", got[7].Header)
			}
			if s.srv.Stats.Streamed.Load() != 2 || s.srv.Hold().Used() != 0 {
				t.Fatalf("streamed=%d held=%d", s.srv.Stats.Streamed.Load(), s.srv.Hold().Used())
			}
			// Every byte the web server was sent is an HTTP/1.1 request.
			raw := s.web.bytes()
			if n := bytes.Count(raw, []byte(" HTTP/1.1\r\nHost: www.fixture.example\r\n")); n != 8 || bytes.Contains(raw, []byte("HTTP/2")) || bytes.Contains(raw, []byte(":path")) {
				t.Fatalf("%d HTTP/1.1 request lines in what the web server was sent", n)
			}
			// The credential is not in a shared buffer.
			for _, mem := range [][]byte{s.srv.Ring().mem, s.srv.Queue().mem} {
				if bytes.Contains(mem, []byte(fixtureCredential)) {
					t.Fatal("the credential from a login body is in a shared buffer")
				}
			}

			// Patterns: in a held body, and deep in a streamed one, where
			// the web server connection is cut.
			before := len(s.web.got())
			if resp, _ = do("POST", "/form", bytes.NewReader(marker), "Content-Type", "text/plain"); resp.StatusCode != 403 {
				t.Fatalf("pattern in a held body = %d", resp.StatusCode)
			}
			if len(s.web.got()) != before {
				t.Fatal("a refused request reached the web server")
			}
			deep := strings.Repeat("a", 300000) + string(marker) + strings.Repeat("a", 300000)
			if resp, _ = do("POST", "/upload", strings.NewReader(deep), "Content-Type", "text/plain"); resp.StatusCode != 403 {
				t.Fatalf("pattern deep in a streamed body = %d", resp.StatusCode)
			}
			for _, r := range s.web.got()[before:] {
				if r.Whole {
					t.Fatal("the web server received a whole request with the pattern in it")
				}
			}

			// Many requests at once on the one connection.
			var wg sync.WaitGroup
			errs := make(chan string, 64)
			for i := 0; i < 40; i++ {
				wg.Add(1)
				go func(i int) {
					defer wg.Done()
					req, _ := http.NewRequest("POST", base+"/form?i="+strconv.Itoa(i), strings.NewReader("n="+strconv.Itoa(i)))
					resp, err := client.Do(req)
					if err != nil {
						errs <- err.Error()
						return
					}
					data, _ := io.ReadAll(resp.Body)
					resp.Body.Close()
					if resp.StatusCode != 200 || string(data) != "fixture ok" {
						errs <- resp.Status
					}
				}(i)
			}
			wg.Wait()
			close(errs)
			for e := range errs {
				t.Fatalf("concurrent request: %s", e)
			}
			if *dials != 1 {
				t.Fatalf("the client opened %d connections", *dials)
			}
			if n := s.web.connCount(); n > 4+40 {
				t.Fatalf("web server saw %d connections", n)
			}
		})
	}
}

// A handshake that did not negotiate h2 is HTTP/1 as before.
func TestTLSWithoutH2IsHTTP1(t *testing.T) {
	s := newSite(t, nil)
	server := fixtureTLS(t)
	client, _ := s.httpClient(srcA, server)
	client.Transport.(*http.Transport).ForceAttemptHTTP2 = false
	resp, err := client.Get("https://www.fixture.example/")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.ProtoMajor != 1 || resp.StatusCode != 200 {
		t.Fatalf("answered as %s %d", resp.Proto, resp.StatusCode)
	}
}

// Live finding: an HTTP/1.0 client that asks to keep the connection is told
// it is kept, with a length, and the connection is.
func TestHTTP10KeepAlive(t *testing.T) {
	s := newSite(t, nil)
	s.web.route("/chunked", []byte("HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nTransfer-Encoding: chunked\r\n\r\n6\r\nfixtur\r\n7\r\ne chunk\r\n0\r\n\r\n"))
	s.web.route("/empty", []byte("HTTP/1.1 204 No Content\r\n\r\n"))
	keep := func(path string) []byte {
		return []byte("GET " + path + " HTTP/1.0\r\nHost: www.fixture.example\r\nConnection: Keep-Alive\r\n\r\n")
	}
	c := s.connect(srcA)
	for i := 0; i < 3; i++ {
		r := c.send(keep("/"))
		if want(t, r, 200); r.Body != "fixture ok" || !strings.EqualFold(r.Header.Get("Connection"), "keep-alive") || r.Header.Get("Content-Length") != "10" {
			t.Fatalf("request %d: %+v", i, r)
		}
	}
	if r := c.send(keep("/empty")); r.Status != 204 || !strings.EqualFold(r.Header.Get("Connection"), "keep-alive") {
		t.Fatalf("204: %+v", r)
	}
	// A body with no length can only end with the connection, and the
	// client is told that.
	r := c.send(keep("/chunked"))
	if want(t, r, 200); r.Body != "fixture chunk" || r.Header.Get("Connection") != "" || r.Header.Get("Transfer-Encoding") != "" {
		t.Fatalf("response with no length: %+v", r)
	}
	if r = c.send(keep("/")); r.Err == nil {
		t.Fatal("the connection was kept after a response with no length")
	}
	c.close()
	if s.web.connCount() != 1 || len(s.web.got()) != 5 {
		t.Fatalf("web server saw %d connections and %d requests", s.web.connCount(), len(s.web.got()))
	}

	// HTTP/1.0 that does not ask is closed; HTTP/1.1 is kept and not told.
	c = s.connect(srcA)
	if r = c.send([]byte("GET / HTTP/1.0\r\nHost: www.fixture.example\r\n\r\n")); r.Status != 200 || r.Header.Get("Connection") != "" {
		t.Fatalf("HTTP/1.0 with no keep-alive: %+v", r)
	}
	if r = c.send(keep("/")); r.Err == nil {
		t.Fatal("an HTTP/1.0 connection that did not ask was kept")
	}
	c.close()
	c = s.connect(srcA)
	if r = c.send(get("/")); r.Status != 200 || r.Header.Get("Connection") != "" {
		t.Fatalf("HTTP/1.1: %+v", r)
	}
	want(t, c.send(get("/")), 200)
	c.close()
}

// ---- fuzz targets (SPEC.md section 17) ----

// FuzzH2Frame is the fuzz target for the HTTP/2 framer: any bytes are read
// as frames without a fault, a frame it accepts is within the bounds of its
// payload, and writing an accepted frame gives the bytes that were read.
func FuzzH2Frame(f *testing.F) {
	f.Add(appendH2Frame(nil, h2Data, h2FlagPadded|h2FlagEndStream, 1, []byte("\x02abcXX")))
	f.Add(appendH2Frame(nil, h2Headers, h2FlagPriority|h2FlagPadded|h2FlagEndHeaders, 3, []byte("\x01\x00\x00\x00\x00\x10\x82\x00")))
	f.Add(appendH2Frame(nil, h2Settings, 0, 0, appendH2Setting(appendH2Setting(nil, h2SetInitialWindow, 65535), h2SetMaxFrame, 16384)))
	f.Add(appendH2Frame(nil, h2WindowUpdate, 0, 0, h2U32(1)))
	f.Add(appendH2Frame(nil, h2RSTStream, 0, 1, h2U32(h2Cancel)))
	f.Add(appendH2Frame(nil, h2GoAway, 0, 0, []byte("\x00\x00\x00\x01\x00\x00\x00\x00debug")))
	f.Add(appendH2Frame(nil, h2Ping, h2FlagAck, 0, []byte("12345678")))
	f.Add(appendH2Frame(nil, h2Priority, 0, 1, []byte("\x80\x00\x00\x00\xff")))
	f.Add(append(h2Req(1, false, "POST", "/form"), appendH2Frame(nil, h2Continuation, h2FlagEndHeaders, 1, nil)...))
	f.Add([]byte(h2Preface))
	f.Fuzz(func(t *testing.T, data []byte) {
		br := bufio.NewReaderSize(bytes.NewReader(data), h2ReadBuffer)
		rest := data
		for {
			fr, payload, err := peekH2Frame(br)
			if err != nil {
				var he *h2Error
				if errors.As(err, &he) && fr.Length <= h2MaxFrame {
					t.Fatalf("frame of %d bytes refused for its size", fr.Length)
				}
				return
			}
			total := h2FrameHeader + int(fr.Length)
			if len(payload) != int(fr.Length) || !bytes.Equal(payload, rest[h2FrameHeader:total]) {
				t.Fatal("payload is not the frame's bytes")
			}
			if he := fr.parse(payload); he == nil {
				if len(fr.Data) > len(payload) || len(fr.Settings)*6 > len(payload) || fr.Value > 1<<32-1 {
					t.Fatalf("frame %+v is larger than its payload", fr)
				}
				if fr.Type == h2WindowUpdate && (fr.Value == 0 || fr.Value > h2MaxWindow) {
					t.Fatalf("window increment %d accepted", fr.Value)
				}
				if (fr.Type == h2Data || fr.Type == h2Headers || fr.Type == h2Continuation || fr.Type == h2RSTStream) && fr.Stream == 0 {
					t.Fatalf("stream frame accepted on stream 0: %+v", fr)
				}
				again := appendH2Frame(nil, fr.Type, fr.Flags, fr.Stream, payload)
				again[5] |= rest[5] & 0x80 // the reserved bit is read and dropped
				if !bytes.Equal(again, rest[:total]) {
					t.Fatal("an accepted frame is not written back as it was read")
				}
			} else if he.Code == h2NoError {
				t.Fatalf("frame refused with no error code: %+v", he)
			}
			br.Discard(total)
			rest = rest[total:]
		}
	})
}

// FuzzHpack is the fuzz target for the header decoder: any block decodes or
// is refused without a fault, the table stays within its size, and the
// fields of a block it accepts are the fields of the block the front door
// would write for them.
func FuzzHpack(f *testing.F) {
	for _, seed := range []string{
		"8286 8441 0f77 7777 2e65 7861 6d70 6c65 2e63 6f6d",
		"8286 8441 8cf1 e3c2 e5f2 3a6b a0ab 90f4 ff",
		"8287 85bf 4088 25a8 49e9 5ba9 7d7f 8925 a849 e95b b8e8 b4bf",
		"3f e1 1f 82 be be",
		"20 40 01 61 01 62 be be be",
	} {
		f.Add(h2hex(f, seed), h2hex(f, "82 be 10 01 61 01 62"))
	}
	f.Fuzz(func(t *testing.T, first, second []byte) {
		d := newHpackDecoder(256)
		for _, block := range [][]byte{first, second} {
			fields, err := decodeBlock(d, block)
			size := 0
			for _, h := range d.dyn {
				size += len(h.Name) + len(h.Value) + 32
			}
			if size != d.size || d.size > d.max || d.max > d.limit {
				t.Fatalf("table: %d bytes counted as %d, max %d, limit %d", size, d.size, d.max, d.limit)
			}
			if err != nil {
				return
			}
			var plain []byte
			for _, h := range fields {
				plain = appendHpackField(plain, h.Name, h.Value)
			}
			again, err := decodeBlock(newHpackDecoder(256), plain)
			if err != nil || !reflect.DeepEqual(again, fields) {
				t.Fatalf("fields %q were written and read back as %q, %v", fields, again, err)
			}
		}
	})
}

// FuzzH2Request is the fuzz target for the step from a stream's fields to
// the request the web server is sent. For any fields, the request is
// refused or it is one this package's HTTP/1 parser and net/http's read the
// same way, with one Host and one framing header.
func FuzzH2Request(f *testing.F) {
	f.Add(h2Fields(":method", "GET", ":scheme", "https", ":authority", "www.fixture.example", ":path", "/a?b=c", "cookie", "a=1", "cookie", "b=2"), true)
	f.Add(h2Fields(":method", "POST", ":scheme", "http", ":path", "/form", "host", "www.fixture.example", "content-length", "5"), false)
	f.Add(h2Fields(":method", "POST", ":scheme", "http", ":authority", "www.fixture.example", ":path", "/form", "transfer-encoding", "chunked"), false)
	f.Add(h2Fields(":method", "GET", ":scheme", "http", ":authority", "www.fixture.example", ":path", "/", "x-a", "1\r\nHost: other.example"), true)
	f.Add(h2Fields(":method", "GET / HTTP/1.1\r\nHost: other.example\r\n\r\nGET", ":scheme", "http", ":authority", "www.fixture.example", ":path", "/"), true)
	f.Add(h2Fields(":method", "OPTIONS", ":scheme", "http", ":authority", "www.fixture.example:8080", ":path", "*", "content-length", "0"), true)
	f.Add(h2Fields(":method", "GET", ":scheme", "http", ":authority", "www.fixture.example", ":path", "/a%X0"), true)
	f.Fuzz(func(t *testing.T, block []byte, end bool) {
		fields, err := decodeBlock(newHpackDecoder(hpackTableSize), block)
		if err != nil {
			return
		}
		req, err := h2Request(fields, end, fuzzLimits)
		if err != nil {
			var rej *RejectError
			if !errors.As(err, &rej) {
				t.Fatalf("refused with %v, which is not a reject", err)
			}
			return
		}
		body := []byte("fixture")
		opt := RewriteOptions{ContentLength: int64(len(body))}
		if !req.HasBody {
			body, opt.ContentLength = nil, 0
		}
		out := append(AppendRequestHead(nil, req, opt), body...)
		// One request, whole, and nothing after it, for both parsers.
		mine, mineBody, err := parseAll(out)
		if err != nil {
			t.Fatalf("the rewritten request is refused: %v\n%q", err, out)
		}
		br := bufio.NewReader(bytes.NewReader(out))
		theirs, err := http.ReadRequest(br)
		if err != nil {
			t.Fatalf("net/http does not read the rewritten request: %v\n%q", err, out)
		}
		theirBody, _ := io.ReadAll(theirs.Body)
		if br.Buffered() != 0 || !bytes.Equal(theirBody, body) || !bytes.Equal(mineBody, body) {
			t.Fatalf("the rewritten request does not end where its body does\n%q", out)
		}
		if theirs.Method != req.Method || mine.Method != req.Method || theirs.RequestURI != req.Path+query(req) ||
			!strings.EqualFold(theirs.Host, req.Host) || !fuzzLimits.Hosts[hostOnly(req.Host)] {
			t.Fatalf("the rewritten request means something else: %s %s Host %s\n%q", theirs.Method, theirs.RequestURI, theirs.Host, out)
		}
		lower := bytes.ToLower(out[:len(out)-len(body)])
		if bytes.Count(lower, []byte("\r\nhost:")) != 1 || bytes.Count(lower, []byte("\r\ncontent-length:"))+bytes.Count(lower, []byte("\r\ntransfer-encoding:")) > 1 ||
			bytes.Contains(lower, []byte("\r\nconnection:")) || bytes.Contains(lower, []byte("\r\nupgrade:")) {
			t.Fatalf("framing or connection headers in the rewritten request\n%q", out)
		}
	})
}

func query(req *Request) string {
	if req.HasQuery {
		return "?" + req.RawQuery
	}
	return ""
}

func hostOnly(host string) string {
	name, _ := hostName(host)
	return name
}

// FuzzH2Conn is the fuzz target for the whole HTTP/2 connection: any bytes
// after the preface end with the connection finished, every held byte given
// back, and the web server sent nothing but whole HTTP/1.1 requests for
// this site (or the start of one, when the stream was cut).
func FuzzH2Conn(f *testing.F) {
	settings := appendH2Frame(nil, h2Settings, 0, 0, nil)
	f.Add(append(append([]byte(nil), settings...), h2Req(1, true, "GET", "/")...))
	f.Add(append(append(append([]byte(nil), settings...), h2Req(1, false, "POST", "/form", "content-length", "5")...), appendH2Frame(nil, h2Data, h2FlagEndStream, 1, []byte("hello"))...))
	f.Add(append(append(append([]byte(nil), settings...), h2Req(1, false, "POST", "/upload")...), bodyFrames(1, bytes.Repeat([]byte("a"), 70000))...))
	f.Add(append(append(append([]byte(nil), settings...), h2Req(1, true, "GET", "/")...), appendH2Frame(nil, h2RSTStream, 0, 1, h2U32(h2Cancel))...))
	f.Add(append(append([]byte(nil), settings...), appendH2Frame(nil, h2Headers, h2FlagEndStream, 1, []byte{0x82})...))
	f.Add(append(append(append([]byte(nil), settings...), appendH2Frame(nil, h2WindowUpdate, 0, 0, h2U32(h2MaxWindow))...), appendH2Frame(nil, h2Ping, 0, 0, []byte("12345678"))...))
	f.Add(h2Req(1, true, "GET", "/"))
	f.Add([]byte("garbage that is not a frame at all"))
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > 256<<10 {
			return
		}
		s := newSite(t, nil, withH2C)
		near, far := net.Pipe()
		done := make(chan struct{})
		go func() {
			s.srv.Handle(addrConn{far, &net.TCPAddr{IP: net.ParseIP(srcA), Port: 40000}})
			close(done)
		}()
		go io.Copy(io.Discard, near)
		near.SetWriteDeadline(time.Now().Add(20 * time.Second))
		near.Write(append([]byte(h2Preface), data...))
		near.Close()
		select {
		case <-done:
		case <-time.After(30 * time.Second):
			t.Fatal("the connection did not finish")
		}
		if used := s.srv.Hold().Used(); used != 0 {
			t.Fatalf("%d held bytes were not given back", used)
		}
		for _, r := range s.web.got() {
			if !fuzzLimits.Hosts[hostOnly(r.Header.Get("Host"))] && r.Header.Get("Host") != "" {
				t.Fatalf("the web server was sent a request for %q", r.Header.Get("Host"))
			}
			if r.Header.Get("Connection") != "" || r.Header.Get("Upgrade") != "" {
				t.Fatalf("the web server was sent connection headers: %v", r.Header)
			}
		}
	})
}
