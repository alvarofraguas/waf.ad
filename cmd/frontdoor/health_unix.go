//go:build unix

package main

import (
	"errors"
	"net"
	"os"
	"syscall"

	"web-edge-agent/internal/attach"
)

// listenHealth opens the -health listener. A unix socket path gets a socket
// of mode 0660, created under a umask that never leaves it wider: the unit
// puts it in the front door's runtime directory (mode 0750), so only the
// front door's account and group reach it, and the supervisor joins that
// group. On Linux each connection's account is also asked of the kernel and
// only root, the supervisor, is served; any other is closed before it takes
// one of the listener's slots (S-16). A loopback address is the listener of
// earlier installs and of Windows: any local account can reach it.
func listenHealth(addr string) (net.Listener, func(net.Conn) bool, error) {
	return listenHealthFor(addr, 0)
}

// listenHealthFor is listenHealth serving the account uid.
func listenHealthFor(addr string, uid uint32) (net.Listener, func(net.Conn) bool, error) {
	if !attach.IsHealthSocket(addr) {
		l, err := net.Listen("tcp", addr)
		return l, nil, err
	}
	if info, err := os.Lstat(addr); err == nil {
		if info.Mode()&os.ModeSocket == 0 {
			return nil, nil, errors.New(addr + " exists and is not a socket")
		}
		os.Remove(addr) // left by a front door that stopped
	}
	old := syscall.Umask(0o117)
	l, err := net.Listen("unix", addr)
	syscall.Umask(old)
	if err != nil {
		return nil, nil, err
	}
	if err := os.Chmod(addr, 0o660); err != nil {
		l.Close()
		return nil, nil, err
	}
	admit := func(c net.Conn) bool {
		uc, ok := c.(*net.UnixConn)
		if !ok {
			return false
		}
		peer, known := peerUID(uc)
		return !known || peer == uid
	}
	return l, admit, nil
}
