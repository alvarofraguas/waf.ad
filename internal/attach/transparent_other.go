//go:build !linux

package attach

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"time"
)

// Listen exists only on Linux. On Windows the front door takes the public
// port itself after the binding move.
func Listen(context.Context, netip.AddrPort) (net.Listener, error) {
	return nil, fmt.Errorf("%w: transparent listener needs Linux", ErrNotAttachable)
}

// Dialer exists only on Linux. On Windows the front door sets one forwarding
// header instead (section 6.3).
func (u Upstream) Dialer(time.Duration) func(netip.AddrPort) (net.Conn, error) {
	return func(netip.AddrPort) (net.Conn, error) {
		return nil, fmt.Errorf("%w: client source address needs Linux", ErrNotAttachable)
	}
}
