//go:build linux

package agent

import (
	"net"

	"golang.org/x/sys/unix"
)

// peerCredOf reads SO_PEERCRED: the user and the effective group of the
// process that connected.
func peerCredOf(c *net.UnixConn) (peerCred, error) {
	raw, err := c.SyscallConn()
	if err != nil {
		return peerCred{}, err
	}
	var cred *unix.Ucred
	var gerr error
	if err := raw.Control(func(fd uintptr) {
		cred, gerr = unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED)
	}); err != nil {
		return peerCred{}, err
	}
	if gerr != nil {
		return peerCred{}, gerr
	}
	return peerCred{uid: cred.Uid, gids: []uint32{cred.Gid}}, nil
}
