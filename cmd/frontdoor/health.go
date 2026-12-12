package main

import (
	"io"
	"net"
	"sync/atomic"
	"time"

	"web-edge-agent/internal/attach"
)

const (
	// healthTime bounds one health connection.
	healthTime = 2 * time.Second
	// healthConns bounds the health connections served at once. The
	// listener is loopback only; the bound keeps a stuck prober from
	// holding goroutines.
	healthConns = 16
)

// serveHealth answers the supervisor's probe (SPEC.md section 6.4): it reads
// the fixed health request and writes the fixed response, then closes. A
// connection that sends anything else, or nothing in time, gets no answer.
// The supervisor requires the completed response; an accepted connection
// alone is not the signal. When ready is not nil, the response is withheld
// until it is true: a front door that is waiting for the port is not healthy.
// When admit is not nil, a connection it refuses is closed at once and
// takes no slot (S-16): on the unix socket only root, the supervisor, is
// served.
func serveHealth(l net.Listener, ready *atomic.Bool, admit func(net.Conn) bool) {
	slots := make(chan struct{}, healthConns)
	for {
		c, err := l.Accept()
		if err != nil {
			return
		}
		if admit != nil && !admit(c) {
			c.Close()
			continue
		}
		select {
		case slots <- struct{}{}:
			go func() {
				defer func() { <-slots }()
				answerHealth(c, ready)
			}()
		default:
			c.Close()
		}
	}
}

func answerHealth(c net.Conn, ready *atomic.Bool) {
	defer c.Close()
	c.SetDeadline(time.Now().Add(healthTime))
	buf := make([]byte, len(attach.HealthRequest))
	if _, err := io.ReadFull(c, buf); err != nil || string(buf) != attach.HealthRequest {
		return
	}
	if ready != nil && !ready.Load() {
		return
	}
	io.WriteString(c, attach.HealthResponse)
}
