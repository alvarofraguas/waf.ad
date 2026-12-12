package main

import (
	"net"
	"syscall"
)

// peerUID asks the kernel which account opened the connection.
func peerUID(c *net.UnixConn) (uid uint32, known bool) {
	raw, err := c.SyscallConn()
	if err != nil {
		return ^uint32(0), true // nobody: the connection is refused
	}
	var cred *syscall.Ucred
	var cerr error
	if err := raw.Control(func(fd uintptr) {
		cred, cerr = syscall.GetsockoptUcred(int(fd), syscall.SOL_SOCKET, syscall.SO_PEERCRED)
	}); err != nil || cerr != nil || cred == nil {
		return ^uint32(0), true
	}
	return cred.Uid, true
}
