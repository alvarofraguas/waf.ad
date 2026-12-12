//go:build linux

package attach

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"syscall"
	"time"
)

const (
	solIPv6         = 41
	ipv6Transparent = 75
)

// transparent marks a socket so it may accept a redirected connection, or
// bind an address that is not this host's. It needs CAP_NET_ADMIN, which is
// the one network capability the front door's account holds.
func transparent(network string, c syscall.RawConn) error {
	var serr error
	err := c.Control(func(fd uintptr) {
		serr = syscall.SetsockoptInt(int(fd), syscall.SOL_IP, syscall.IP_TRANSPARENT, 1)
		if serr == nil && (network == "tcp6" || network == "tcp") {
			// A dual-stack or IPv6 socket needs the IPv6 option as well.
			if e := syscall.SetsockoptInt(int(fd), solIPv6, ipv6Transparent, 1); e != nil && network == "tcp6" {
				serr = e
			}
		}
	})
	if err != nil {
		return err
	}
	return serr
}

// Listen opens the front door's loopback listener for redirected
// connections. An accepted connection's local address is the address and
// port the client asked for, and its remote address is the client.
func Listen(ctx context.Context, addr netip.AddrPort) (net.Listener, error) {
	if !addr.Addr().IsLoopback() {
		return nil, fmt.Errorf("%w: the front door listens on loopback, not %s", ErrNotAttachable, addr)
	}
	network := "tcp4"
	if addr.Addr().Is6() {
		network = "tcp6"
	}
	lc := net.ListenConfig{Control: func(_, _ string, c syscall.RawConn) error { return transparent(network, c) }}
	return lc.Listen(ctx, network, addr.String())
}

// Dialer opens the loopback connection to the web server with the client's
// address as the source (section 6.3), so the web server's own logs and bans
// name the client and not loopback. It has the shape of the front door's
// Dial option.
func (u Upstream) Dialer(timeout time.Duration) func(client netip.AddrPort) (net.Conn, error) {
	return func(client netip.AddrPort) (net.Conn, error) {
		src := client.Addr().Unmap()
		to, err := u.For(src)
		if err != nil {
			return nil, err
		}
		network := "tcp4"
		if src.Is6() {
			network = "tcp6"
		}
		d := net.Dialer{
			Timeout: timeout,
			// Port 0: the kernel picks the source port. Only the address
			// is the client's.
			LocalAddr: net.TCPAddrFromAddrPort(netip.AddrPortFrom(src, 0)),
			Control:   func(_, _ string, c syscall.RawConn) error { return transparent(network, c) },
		}
		return d.Dial(network, to.String())
	}
}
