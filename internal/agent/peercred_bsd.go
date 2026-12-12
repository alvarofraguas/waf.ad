//go:build darwin || freebsd

package agent

import (
	"net"

	"golang.org/x/sys/unix"
)

// peerCredOf reads LOCAL_PEERCRED: the user and the groups of the process
// that connected.
func peerCredOf(c *net.UnixConn) (peerCred, error) {
	raw, err := c.SyscallConn()
	if err != nil {
		return peerCred{}, err
	}
	var cred *unix.Xucred
	var gerr error
	if err := raw.Control(func(fd uintptr) {
		cred, gerr = unix.GetsockoptXucred(int(fd), unix.SOL_LOCAL, unix.LOCAL_PEERCRED)
	}); err != nil {
		return peerCred{}, err
	}
	if gerr != nil {
		return peerCred{}, gerr
	}
	p := peerCred{uid: cred.Uid}
	for i := 0; i < int(cred.Ngroups) && i < len(cred.Groups); i++ {
		p.gids = append(p.gids, cred.Groups[i])
	}
	return p, nil
}
