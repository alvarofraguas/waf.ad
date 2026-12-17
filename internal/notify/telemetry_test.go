package notify

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"encoding/base64"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"web-edge-agent/internal/agent/wire"
)

// sealedFixture is bytes with the first bytes and a size of a sealed
// message. The notifier holds no key and nothing here is a real message.
func sealedFixture(class int) []byte {
	b := make([]byte, wire.TelemetrySizes[class])
	for i := range b {
		b[i] = byte(0x80 + i%97)
	}
	copy(b, wire.TelemetryMagic)
	return b
}

// intake stands in for the address telemetry is posted to. Nothing in these
// tests leaves the machine.
type intake struct {
	srv *httptest.Server
	mu  sync.Mutex
	// status is what the next requests are answered with, and reply the
	// body of the answer.
	status int
	reply  []byte
	// got holds each request that arrived.
	got []received
}

type received struct {
	method, target string
	header         http.Header
	body           []byte
}

func newIntake(t *testing.T) *intake {
	t.Helper()
	in := &intake{status: http.StatusNoContent}
	in.srv = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(io.LimitReader(r.Body, 1<<20))
		in.mu.Lock()
		in.got = append(in.got, received{r.Method, r.URL.RequestURI(), r.Header.Clone(), body})
		status, reply := in.status, in.reply
		in.mu.Unlock()
		switch r.URL.Path {
		case "/elsewhere":
			return
		case "/redirect":
			http.Redirect(w, r, "/elsewhere", http.StatusTemporaryRedirect)
			return
		}
		// A reply that tries to leave something behind.
		w.Header().Set("Set-Cookie", "fixture=kept; Path=/")
		w.WriteHeader(status)
		w.Write(reply)
	}))
	t.Cleanup(in.srv.Close)
	return in
}

func (in *intake) answer(status int, reply string) {
	in.mu.Lock()
	defer in.mu.Unlock()
	in.status, in.reply = status, []byte(reply)
}

func (in *intake) taken() []received {
	in.mu.Lock()
	defer in.mu.Unlock()
	out := in.got
	in.got = nil
	return out
}

func telemetryNotifier(t *testing.T, in *intake) (*Notifier, *bytes.Buffer) {
	t.Helper()
	log := &bytes.Buffer{}
	n, err := New(Config{HTTP: in.srv.Client(), Log: log, Now: func() time.Time { return t0 }})
	if err != nil {
		t.Fatal(err)
	}
	n.advice.telemetry, n.advice.rulesOwn, n.advice.rules = in.srv.URL+"/v1/batch", "", ""
	n.advice.rulesAutoOwn, n.advice.rulesAuto = "", ""
	return n, log
}

// send hands one message to the notifier as the agent does and returns the
// result of the answer.
func send(t *testing.T, n *Notifier, id uint64, sealed []byte) string {
	t.Helper()
	line, err := wire.EncodeTelemetry(id, sealed)
	if err != nil {
		t.Fatal(err)
	}
	m, err := wire.DecodeFromAgent(bytes.TrimSpace(line))
	if err != nil {
		t.Fatal(err)
	}
	got, err := wire.DecodeFromNotifier(bytes.TrimSpace(n.telemetrySent(context.Background(), m.(wire.Telemetry))))
	r, ok := got.(wire.TelemetryResult)
	if err != nil || !ok || r.ID != id {
		t.Fatalf("answer: %+v, %v", got, err)
	}
	return r.Result
}

func TestTelemetryAddressIsFixed(t *testing.T) {
	n, err := New(Config{})
	if err != nil || telemetryAddress != "https://in.waf.ad/v1/batch" || n.advice.telemetry != telemetryAddress {
		t.Fatalf("a notifier posts to %q", n.advice.telemetry)
	}
}

// Each of the three sizes of a sealed message is posted as it is: the body
// the intake reads is the bytes the agent handed over. The log says which
// of the three sizes a message had and never a byte of it.
func TestTelemetryPostsTheThreeSizes(t *testing.T) {
	in := newIntake(t)
	n, log := telemetryNotifier(t, in)
	for class, name := range []string{"1 KiB", "4 KiB", "16 KiB"} {
		sealed := sealedFixture(class)
		if got := send(t, n, uint64(class+1), sealed); got != wire.TelemetrySent {
			t.Fatalf("%s: %s", name, got)
		}
		got := in.taken()
		if len(got) != 1 || !bytes.Equal(got[0].body, sealed) || len(got[0].body) != wire.TelemetrySizes[class] {
			t.Fatalf("%s: %d requests, a body of %d bytes", name, len(got), len(got[0].body))
		}
		if !strings.Contains(log.String(), "a sealed message ("+name+") was posted") {
			t.Fatalf("%s: the log says:\n%s", name, log.String())
		}
	}
	text := log.String()
	for class := range wire.TelemetrySizes {
		sealed := sealedFixture(class)
		for _, word := range []string{strconv.Itoa(len(sealed)), base64.StdEncoding.EncodeToString(sealed[:24]), string(sealed[4:28]), wire.TelemetryMagic, in.srv.URL} {
			if strings.Contains(text, word) {
				t.Fatalf("the log holds %q:\n%s", word, text)
			}
		}
	}
}

// What the reply means: any 2xx took the message; 429, 5xx, a redirect and
// no reply leave it for later; any other 4xx refuses it for good. The body
// of a reply is not read and changes nothing.
func TestTelemetryReplies(t *testing.T) {
	in := newIntake(t)
	n, log := telemetryNotifier(t, in)
	sealed := sealedFixture(0)
	id := uint64(0)
	for status, want := range map[int]string{
		200: wire.TelemetrySent, 201: wire.TelemetrySent, 202: wire.TelemetrySent, 204: wire.TelemetrySent,
		429: wire.TelemetryLater, 500: wire.TelemetryLater, 502: wire.TelemetryLater, 503: wire.TelemetryLater, 504: wire.TelemetryLater,
		400: wire.TelemetryDropped, 401: wire.TelemetryDropped, 403: wire.TelemetryDropped, 404: wire.TelemetryDropped,
		410: wire.TelemetryDropped, 413: wire.TelemetryDropped, 415: wire.TelemetryDropped,
	} {
		reply := `{"result":"sent","again":"https://example.org/v1/batch"}`
		if status == 204 {
			reply = ""
		}
		in.answer(status, reply)
		id++
		if got := send(t, n, id, sealed); got != want {
			t.Errorf("status %d: %s, want %s", status, got, want)
		}
		if got := in.taken(); len(got) != 1 {
			t.Errorf("status %d: %d requests", status, len(got))
		}
	}
	// A reply far larger than anything read: the answer does not wait for
	// it and nothing of it is kept.
	in.answer(200, strings.Repeat("fixture-reply ", 1<<16))
	if got := send(t, n, 90, sealed); got != wire.TelemetrySent {
		t.Fatalf("a large reply: %s", got)
	}
	in.taken()
	// A redirect is not followed: the message goes nowhere else.
	n.advice.telemetry = in.srv.URL + "/redirect"
	if got := send(t, n, 91, sealed); got != wire.TelemetryLater {
		t.Fatalf("a redirect: %s", got)
	}
	if got := in.taken(); len(got) != 1 || got[0].target != "/redirect" {
		t.Fatalf("a redirect was followed: %+v", got)
	}
	// Not over https, and an intake that is not there.
	for _, address := range []string{"http://example.org/v1/batch", "https://user@example.org/v1/batch", "https://127.0.0.1:1/v1/batch"} {
		n.advice.telemetry = address
		if got := send(t, n, 92, sealed); got != wire.TelemetryLater {
			t.Fatalf("%s: %s", address, got)
		}
	}
	if got := in.taken(); len(got) != 0 {
		t.Fatalf("%d requests reached the intake", len(got))
	}
	if text := log.String(); strings.Contains(text, "fixture-reply") || strings.Contains(text, "example.org") {
		t.Fatalf("the log quotes a reply or an address:\n%s", text)
	}
}

// The notifier keeps nothing between two posts: a cookie a reply sets is
// not sent back.
func TestTelemetryKeepsNoCookie(t *testing.T) {
	in := newIntake(t)
	n, _ := telemetryNotifier(t, in)
	for id := uint64(1); id <= 3; id++ {
		if got := send(t, n, id, sealedFixture(0)); got != wire.TelemetrySent {
			t.Fatal(got)
		}
	}
	for i, r := range in.taken() {
		if len(r.header.Values("Cookie")) != 0 {
			t.Fatalf("request %d carries a cookie", i)
		}
	}
}

// Everything the notifier puts on the network for one message, read off the
// connection byte by byte: one connection, one request, the method and the
// path, the two headers of the contract, what HTTP itself needs (the host
// of the address and the length of the body), and the sealed bytes. Nothing
// else: no cookie, no accepted encoding, no query, no second request.
func TestTelemetryRequestOnTheWire(t *testing.T) {
	// The certificate and the client of a test server, on a listener of
	// this test's own that speaks HTTP/1.1 by hand.
	lender := httptest.NewTLSServer(http.NotFoundHandler())
	defer lender.Close()
	l, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: lender.TLS.Certificates, NextProtos: []string{"http/1.1"}})
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	type seen struct {
		head []string
		body []byte
		rest int
		err  error
	}
	conns := make(chan seen, 4)
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				c.SetDeadline(time.Now().Add(20 * time.Second))
				r := bufio.NewReader(c)
				var s seen
				length := 0
				for {
					line, err := r.ReadString('\n')
					if err != nil {
						s.err = err
						conns <- s
						return
					}
					line = strings.TrimRight(line, "\r\n")
					if line == "" {
						break
					}
					s.head = append(s.head, line)
					if v, ok := strings.CutPrefix(line, "Content-Length: "); ok {
						length, _ = strconv.Atoi(v)
					}
				}
				s.body = make([]byte, length)
				if _, s.err = io.ReadFull(r, s.body); s.err != nil {
					conns <- s
					return
				}
				io.WriteString(c, "HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n")
				// Anything the client sends after its one request.
				c.SetReadDeadline(time.Now().Add(300 * time.Millisecond))
				extra, _ := io.ReadAll(r)
				s.rest = len(extra)
				conns <- s
			}(c)
		}
	}()

	log := &bytes.Buffer{}
	n, err := New(Config{HTTP: lender.Client(), Log: log, Now: func() time.Time { return t0 }})
	if err != nil {
		t.Fatal(err)
	}
	address := "https://" + l.Addr().String() + "/v1/batch"
	n.advice.telemetry = address
	sealed := sealedFixture(1)
	if got := send(t, n, 5, sealed); got != wire.TelemetrySent {
		t.Fatalf("the post: %s\n%s", got, log.String())
	}
	var s seen
	select {
	case s = <-conns:
	case <-time.After(10 * time.Second):
		t.Fatal("no request arrived")
	}
	if s.err != nil {
		t.Fatal(s.err)
	}
	want := []string{
		"POST /v1/batch HTTP/1.1",
		"Host: " + l.Addr().String(),
		"User-Agent: waf.ad",
		"Content-Length: " + strconv.Itoa(len(sealed)),
		"Content-Type: application/octet-stream",
	}
	if strings.Join(s.head, "\n") != strings.Join(want, "\n") {
		t.Fatalf("the request was:\n%s\nwant:\n%s", strings.Join(s.head, "\n"), strings.Join(want, "\n"))
	}
	if !bytes.Equal(s.body, sealed) {
		t.Fatalf("the body is %d bytes and not the sealed message", len(s.body))
	}
	if s.rest != 0 {
		t.Fatalf("%d more bytes followed the request", s.rest)
	}
	select {
	case more := <-conns:
		t.Fatalf("a second connection was made: %+v", more.head)
	case <-time.After(200 * time.Millisecond):
	}
}

// Over the connection to the agent: a telemetry message is posted and
// answered beside the other messages, with or without a bot token.
func TestTelemetryOverTheAgentConnection(t *testing.T) {
	in := newIntake(t)
	n, _ := telemetryNotifier(t, in)
	a := runNotifier(t, n)
	if _, ok := a.next().(wire.Hello); !ok {
		t.Fatal("no hello")
	}
	sealed := sealedFixture(2)
	line, err := wire.EncodeTelemetry(77, sealed)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := a.to.Write(line); err != nil {
		t.Fatal(err)
	}
	if r, ok := a.next().(wire.TelemetryResult); !ok || r.ID != 77 || r.Result != wire.TelemetrySent {
		t.Fatalf("answer %+v", r)
	}
	if got := in.taken(); len(got) != 1 || !bytes.Equal(got[0].body, sealed) || got[0].method != http.MethodPost || got[0].target != "/v1/batch" {
		t.Fatalf("the intake got %d requests", len(got))
	}
	// Bytes that are not a sealed message are not posted.
	bad := `{"type":"telemetry","v":1,"id":78,"data":"` + base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{7}, wire.TelemetrySizes[0])) + `"}` + "\n"
	if _, err := a.to.Write([]byte(bad)); err != nil {
		t.Fatal(err)
	}
	if r, ok := a.next().(wire.TelemetryResult); !ok || r.ID != 78 || r.Result != wire.TelemetryDropped {
		t.Fatalf("answer %+v", r)
	}
	if got := in.taken(); len(got) != 0 {
		t.Fatalf("bytes that are no sealed message were posted")
	}
}
