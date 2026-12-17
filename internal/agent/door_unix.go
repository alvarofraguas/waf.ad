//go:build unix

package agent

import (
	"context"
	"io"
	"net"
	"path/filepath"

	"web-edge-agent/cmd/frontdoor/operator"
)

var (
	hostUnblock  = unblockThrough(dialDoor)
	hostRefuse   = refuseThrough(dialDoor)
	hostEdgeFix  = fixThrough(dialDoor)
	hostMissPath = missPathThrough(dialDoor)
)

// dialDoor connects to the unix socket of the front door's operator entry.
func dialDoor(ctx context.Context, stateDir string) (io.ReadWriteCloser, error) {
	var d net.Dialer
	return d.DialContext(ctx, "unix", filepath.Join(stateDir, operator.SocketName))
}
