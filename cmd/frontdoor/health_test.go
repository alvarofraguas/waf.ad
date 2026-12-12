package main

import (
	"context"
	"io"
	"net"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"web-edge-agent/internal/attach"
)

func healthListener(t *testing.T) (net.Listener, netip.AddrPort) {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	return l, netip.MustParseAddrPort(l.Addr().String())
}

// The fixed request gets the fixed response and the connection closes.
func TestHealthRequestResponse(t *testing.T) {
	l, addr := healthListener(t)
	go serveHealth(l, nil, nil)

	c, err := net.DialTimeout("tcp", addr.String(), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(2 * time.Second))
	if _, err := io.WriteString(c, attach.HealthRequest); err != nil {
		t.Fatal(err)
	}
	got, err := io.ReadAll(c)
	if err != nil || string(got) != attach.HealthResponse {
		t.Fatalf("response %q, %v", got, err)
	}

	for i := 0; i < 3; i++ {
		if !attach.ProbeHealth(context.Background(), addr, time.Second) {
			t.Fatal("the supervisor's probe was not answered")
		}
	}
	l.Close()
	if attach.ProbeHealth(context.Background(), addr, 300*time.Millisecond) {
		t.Fatal("a closed health listener passed the probe")
	}
}

// Anything but the fixed request gets no answer.
func TestHealthOtherRequestsGetNothing(t *testing.T) {
	l, addr := healthListener(t)
	go serveHealth(l, nil, nil)
	for _, req := range []string{"GET / HTTP/1.1\r\nHost: x\r\n\r\n", "WEA-HEALTH 2\n", "WEA-HEALTH 1", "\n"} {
		c, err := net.DialTimeout("tcp", addr.String(), time.Second)
		if err != nil {
			t.Fatal(err)
		}
		c.SetDeadline(time.Now().Add(healthTime + time.Second))
		io.WriteString(c, req)
		if tc, ok := c.(*net.TCPConn); ok {
			tc.CloseWrite()
		}
		if got, _ := io.ReadAll(c); len(got) != 0 {
			t.Errorf("request %q was answered with %q", req, got)
		}
		c.Close()
	}
}

// The review finding: a listener that only accepts is not up. The probe
// needs the completed response.
func TestProbeNeedsTheResponse(t *testing.T) {
	answers := map[string]string{
		"accepts and closes":     "",
		"half a response":        attach.HealthResponse[:5],
		"another response":       "HTTP/1.1 200 OK\r\n\r\n",
		"more than the response": attach.HealthResponse + "x",
	}
	for name, answer := range answers {
		l, addr := healthListener(t)
		go func() {
			for {
				c, err := l.Accept()
				if err != nil {
					return
				}
				io.WriteString(c, answer)
				c.Close()
			}
		}()
		if attach.ProbeHealth(context.Background(), addr, 500*time.Millisecond) {
			t.Errorf("%s: taken as up", name)
		}
	}

	// Accepts and then stalls: the probe ends at its limit.
	l, addr := healthListener(t)
	hold := make(chan net.Conn, 4)
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			hold <- c
		}
	}()
	start := time.Now()
	if attach.ProbeHealth(context.Background(), addr, 200*time.Millisecond) {
		t.Fatal("a stalled listener was taken as up")
	}
	if took := time.Since(start); took > 2*time.Second {
		t.Fatalf("the probe took %v, past its limit", took)
	}
}

// TestHealthBeforeListen: with a readiness flag that is false, the health
// listener accepts the connection and reads the request but does not answer.
// Once the flag is set, the same listener answers.
func TestHealthBeforeListen(t *testing.T) {
	l, addr := healthListener(t)
	var ready atomic.Bool
	go serveHealth(l, &ready, nil)

	// Ready is false: the probe must fail.
	if attach.ProbeHealth(context.Background(), addr, 500*time.Millisecond) {
		t.Fatal("health answered before the listener was ready")
	}

	// Set ready and try again.
	ready.Store(true)
	if !attach.ProbeHealth(context.Background(), addr, time.Second) {
		t.Fatal("health did not answer after the listener became ready")
	}

	// And it keeps answering.
	if !attach.ProbeHealth(context.Background(), addr, time.Second) {
		t.Fatal("health stopped answering while ready")
	}
}
