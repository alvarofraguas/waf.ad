package attach

import (
	"context"
	"io"
	"net"
	"net/netip"
	"path/filepath"
	"time"
)

// The health exchange between the supervisor and the front door's health
// listener (SPEC.md section 6.4). The supervisor sends the fixed request and
// the front door answers with the fixed response and closes. A listener that
// accepts and says nothing, or says anything else, is a missed probe: a TCP
// accept alone comes from the kernel and proves nothing about the program.
//
// The listener is a loopback address and port, or (Linux) a unix socket in
// the front door's runtime directory. Any local account can connect to a
// loopback port and hold the listener's few connection slots, so that the
// supervisor's probes are missed and the host is bypassed (S-16); the unix
// socket is reachable only by the front door's group, and the front door
// serves only root on it.
const (
	HealthRequest  = "WEA-HEALTH 1\n"
	HealthResponse = "WEA-HEALTH-OK 1\n"
	// ProbeTime bounds one probe: connect, request and response together.
	ProbeTime = 800 * time.Millisecond
)

// HealthAddr is where a front door's health listener is: a loopback
// address and port, or the absolute path of a unix socket.
type HealthAddr string

// IsSocket reports whether the address is a unix socket path.
func (a HealthAddr) IsSocket() bool { return IsHealthSocket(string(a)) }

// IsHealthSocket reports whether text names a unix socket: an absolute,
// clean slash path.
func IsHealthSocket(text string) bool {
	return len(text) > 1 && text[0] == '/' && filepath.ToSlash(filepath.Clean(text)) == text
}

// ParseHealthAddr reads a health address: a loopback address and a port
// that is not 0, or a unix socket path.
func ParseHealthAddr(text string) (HealthAddr, bool) {
	if IsHealthSocket(text) {
		return HealthAddr(text), true
	}
	ap, err := netip.ParseAddrPort(text)
	if err != nil || !ap.Addr().IsLoopback() || ap.Port() == 0 {
		return "", false
	}
	return HealthAddr(ap.String()), true
}

// ProbeHealth makes one health request to addr and reports whether the
// complete response arrived within limit (zero means ProbeTime).
func ProbeHealth(ctx context.Context, addr netip.AddrPort, limit time.Duration) bool {
	return ProbeHealthAt(ctx, HealthAddr(addr.String()), limit)
}

// ProbeHealthAt is ProbeHealth for a loopback port or a unix socket.
func ProbeHealthAt(ctx context.Context, addr HealthAddr, limit time.Duration) bool {
	if limit <= 0 {
		limit = ProbeTime
	}
	deadline := time.Now().Add(limit)
	ctx, cancel := context.WithDeadline(ctx, deadline)
	defer cancel()
	network := "tcp"
	if addr.IsSocket() {
		network = "unix"
	}
	var d net.Dialer
	c, err := d.DialContext(ctx, network, string(addr))
	if err != nil {
		return false
	}
	defer c.Close()
	c.SetDeadline(deadline)
	if _, err := io.WriteString(c, HealthRequest); err != nil {
		return false
	}
	// One byte more than the response is read, so a longer answer is not
	// taken for the fixed one.
	buf := make([]byte, len(HealthResponse)+1)
	n, err := io.ReadFull(c, buf)
	return err == io.ErrUnexpectedEOF && string(buf[:n]) == HealthResponse
}
