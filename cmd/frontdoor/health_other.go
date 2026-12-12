//go:build !unix

package main

import (
	"errors"
	"net"

	"web-edge-agent/internal/attach"
)

// listenHealth opens the -health listener: a loopback address and port.
// The unix socket form is for Linux.
func listenHealth(addr string) (net.Listener, func(net.Conn) bool, error) {
	if attach.IsHealthSocket(addr) {
		return nil, nil, errors.New("-health as a socket path needs Linux")
	}
	l, err := net.Listen("tcp", addr)
	return l, nil, err
}
