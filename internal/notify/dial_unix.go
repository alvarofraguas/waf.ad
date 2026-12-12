//go:build unix

package notify

import (
	"io"
	"net"
)

// dial connects to the agent's unix socket.
func dial(socket string) (io.ReadWriteCloser, error) {
	return net.Dial("unix", socket)
}
