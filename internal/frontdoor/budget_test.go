package frontdoor

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"io"
	"net"
	"net/http"
	"net/netip"
	"runtime"
	"sync"
	"testing"
	"time"

	"web-edge-agent/internal/pack"
)

// allocated returns the heap bytes fn allocates.
func allocated(fn func()) uint64 {
	var before, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	fn()
	runtime.ReadMemStats(&after)
	return after.TotalAlloc - before.TotalAlloc
}

// Review S-14: matching a decoded or decompressed copy of a body takes a few
// windows of memory, not copies of the whole; splitting a multipart body
// copies nothing of a part's head. The copies here are 4 MiB; the bound is
// what the windows take, whatever the size.
func TestAnalysisMemoryIsBounded(t *testing.T) {
	m := NewMatcher(fixturePack(t).Rule.Patterns)
	data := bytes.Repeat([]byte("%41benign fixture text \\u0041 "), (4<<20)/30)

	scan := m.NewBodyScan()
	if n := allocated(func() { scan.View(data) }); n > 1536<<10 {
		t.Errorf("matching a 4 MiB view allocated %d bytes", n)
	}

	var zipped bytes.Buffer
	zw := gzip.NewWriter(&zipped)
	zw.Write(make([]byte, 4<<20))
	zw.Close()
	scan = m.NewBodyScan()
	if n := allocated(func() {
		v := scan.NewView()
		inflateEach(zipped.Bytes(), "gzip", 4<<20, v.Write)
		v.Finish()
	}); n > 1536<<10 {
		t.Errorf("matching a %d-byte gzip body of 4 MiB allocated %d bytes", zipped.Len(), n)
	}

	part := append([]byte("--b\r\nContent-Disposition: form-data; name=\"a\"\r\n"), bytes.Repeat([]byte("a\n"), 2<<20)...) // no blank line: all head
	part = append(part, "\r\n--b--\r\n"...)
	if n := allocated(func() { multipartFields(part, "b") }); n > 256<<10 {
		t.Errorf("splitting a 4 MiB multipart head allocated %d bytes", n)
	}
	// A decompressed body is still matched.
	var bomb bytes.Buffer
	zw = gzip.NewWriter(&bomb)
	zw.Write(bytes.Repeat([]byte("x"), 100<<10))
	zw.Write(marker)
	zw.Close()
	scan = m.NewBodyScan()
	v := scan.NewView()
	inflateEach(bomb.Bytes(), "gzip", 1<<20, v.Write)
	v.Finish()
	if len(scan.Hits()) != 1 || !scan.Hits()[0].Normalized {
		t.Fatalf("hits in a decompressed body = %+v", scan.Hits())
	}
}

// scriptedBackend is a web server whose first connection answers one request
// and then either closes at once (idleClose) or reads the next request and
// closes without an answer. Later connections answer every request.
type scriptedBackend struct {
	mu        sync.Mutex
	conns     int
	got       []string
	idleClose bool
	closed    chan struct{}
}

func (b *scriptedBackend) dial(netip.AddrPort) (net.Conn, error) {
	front, back := net.Pipe()
	b.mu.Lock()
	n := b.conns
	b.conns++
	b.mu.Unlock()
	go b.serve(back, n)
	return front, nil
}

func (b *scriptedBackend) serve(c net.Conn, n int) {
	defer c.Close()
	br := bufio.NewReader(c)
	for i := 0; ; i++ {
		if n == 0 && i == 1 && b.idleClose {
			c.Close()
			close(b.closed)
			return
		}
		req, err := http.ReadRequest(br)
		if err != nil {
			return
		}
		io.Copy(io.Discard, req.Body)
		b.mu.Lock()
		b.got = append(b.got, req.Method)
		b.mu.Unlock()
		if n == 0 && i == 1 {
			return // read, then closed with no answer
		}
		c.Write([]byte("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"))
	}
}

func (b *scriptedBackend) methods() []string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return append([]string(nil), b.got...)
}

// Review S-14: a request that is not idempotent is never sent to the web
// server twice. An idempotent one still is, once, when a kept connection
// turns out closed; and a kept connection the web server already closed is
// not used for a POST.
func TestNonIdempotentNotResent(t *testing.T) {
	form := "application/x-www-form-urlencoded"
	for _, tc := range []struct {
		name      string
		idleClose bool
		second    []byte
		status    int
		methods   int
	}{
		{"post on a connection closed after reading it", false, post("/form", form, []byte("a=1")), 502, 2},
		{"get on a connection closed after reading it", false, get("/page"), 200, 3},
		{"post on a connection closed while idle", true, post("/form", form, []byte("a=1")), 200, 2},
	} {
		b := &scriptedBackend{idleClose: tc.idleClose, closed: make(chan struct{})}
		s := newSite(t, nil, func(o *Options) { o.Dial = b.dial })
		c := s.connect(srcA)
		want(t, c.send(get("/first")), 200)
		if tc.idleClose {
			<-b.closed
		}
		r := c.send(tc.second)
		c.close()
		if r.Err != nil || r.Status != tc.status {
			t.Errorf("%s: status %d (%v), want %d", tc.name, r.Status, r.Err, tc.status)
		}
		if got := b.methods(); len(got) != tc.methods {
			t.Errorf("%s: the web server got %v", tc.name, got)
		}
	}
}

// Review S-14: a WebSocket tunnel on which neither side sends anything for
// websocket-idle-seconds is closed; one with traffic in either direction
// stays.
func TestWebSocketIdleDeadline(t *testing.T) {
	s := newSite(t, func(p *pack.Pack) { p.Site.Thresholds["websocket-idle-seconds"] = 1 })
	s.web.route("/socket", fixture(t, "responses/websocket-101.http"))
	upgrade := fixture(t, "requests/websocket-upgrade.http")

	busy := s.connect(srcA)
	want(t, busy.send(upgrade), 101)
	frame := []byte{0x81, 0x02, 'h', 'i'}
	echo := make([]byte, len(frame))
	for i := 0; i < 8; i++ { // 2 seconds of traffic, over the 1 second idle
		time.Sleep(250 * time.Millisecond)
		go busy.conn.Write(frame)
		busy.conn.SetReadDeadline(time.Now().Add(5 * time.Second))
		if _, err := io.ReadFull(busy.br, echo); err != nil {
			t.Fatalf("a tunnel with traffic was closed after %d frames: %v", i, err)
		}
	}
	busy.close()

	quiet := s.connect(srcA)
	want(t, quiet.send(upgrade), 101)
	quiet.conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	start := time.Now()
	_, err := quiet.br.ReadByte()
	if err != io.EOF {
		t.Fatalf("a quiet tunnel was not closed: %v", err)
	}
	if d := time.Since(start); d < 900*time.Millisecond {
		t.Fatalf("closed after %v, before the idle time", d)
	}
	quiet.close()
}
