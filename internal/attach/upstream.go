package attach

import (
	"fmt"
	"net/netip"
)

// Upstream is where the web server answers on loopback: its existing port.
// V6 is set only when the web server also answers on ::1.
type Upstream struct {
	V4 netip.AddrPort
	V6 netip.AddrPort
}

// Check refuses an upstream that is not loopback. The return path of the
// Linux rule depends on the web server answering from loopback; a web server
// bound only to a public address is not attachable by this rule.
func (u Upstream) Check() error {
	if !u.V4.IsValid() && !u.V6.IsValid() {
		return fmt.Errorf("%w: no upstream address", ErrNotAttachable)
	}
	if u.V4.IsValid() && !(u.V4.Addr().Is4() && u.V4.Addr().IsLoopback() && u.V4.Port() != 0) {
		return fmt.Errorf("%w: upstream %s is not IPv4 loopback", ErrNotAttachable, u.V4)
	}
	if u.V6.IsValid() && !(u.V6.Addr().Is6() && !u.V6.Addr().Is4In6() && u.V6.Addr().IsLoopback() && u.V6.Port() != 0) {
		return fmt.Errorf("%w: upstream %s is not IPv6 loopback", ErrNotAttachable, u.V6)
	}
	return nil
}

// For picks the upstream of the client's address family. A connection cannot
// carry an IPv6 source to an IPv4 loopback address, so a client whose family
// has no upstream is refused, not relabelled as loopback.
func (u Upstream) For(client netip.Addr) (netip.AddrPort, error) {
	if err := u.Check(); err != nil {
		return netip.AddrPort{}, err
	}
	client = client.Unmap()
	switch {
	case client.Is4() && u.V4.IsValid():
		return u.V4, nil
	case client.Is6() && u.V6.IsValid():
		return u.V6, nil
	}
	return netip.AddrPort{}, fmt.Errorf("%w: no upstream for the address family of %s", ErrNotAttachable, client)
}
