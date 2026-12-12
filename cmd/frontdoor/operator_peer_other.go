//go:build unix && !linux

package main

import "net"

// peerUID is not known here. The product runs on Linux and Windows; on
// another unix the socket's mode is the check.
func peerUID(*net.UnixConn) (uid uint32, known bool) { return 0, false }
