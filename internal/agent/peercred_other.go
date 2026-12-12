//go:build unix && !linux && !darwin && !freebsd

package agent

import (
	"errors"
	"net"
)

// peerCredOf has no way to read the peer on this system. The connection is
// refused: the agent does not take a notifier it cannot identify.
func peerCredOf(*net.UnixConn) (peerCred, error) {
	return peerCred{}, errors.New("the peer's credentials cannot be read on this system")
}
