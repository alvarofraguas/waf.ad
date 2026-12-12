//go:build unix

package main

import (
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"syscall"

	"web-edge-agent/cmd/frontdoor/operator"
)

type unixOperator struct {
	l net.Listener
	// uid is the only account whose connections are served: root.
	uid uint32
}

func (u unixOperator) Accept() (io.ReadWriteCloser, error) { return u.l.Accept() }
func (u unixOperator) Close() error                        { return u.l.Close() }

func (u unixOperator) Authorized(c io.ReadWriteCloser) bool {
	uc, ok := c.(*net.UnixConn)
	if !ok {
		return false
	}
	uid, known := peerUID(uc)
	// Where the platform does not tell the peer's account, the socket's
	// mode is the whole check.
	return !known || uid == u.uid
}

// listenOperator opens the operator entry in the state directory: a unix
// socket of mode 0600. It is created under a umask that already denies
// everyone else, so there is no moment at which it is open wider. It is
// owned by root when the front door runs as root; a front door that runs as
// its own service account cannot give the file away, so on Linux the entry
// also asks the kernel for the peer's account on every connection and
// serves root only. The service account itself is refused.
func listenOperator(stateDir string) (operatorListener, error) {
	path := filepath.Join(stateDir, operator.SocketName)
	if info, err := os.Lstat(path); err == nil {
		if info.Mode()&os.ModeSocket == 0 {
			return nil, errors.New(path + " exists and is not a socket")
		}
		os.Remove(path) // left by a front door that stopped
	}
	old := syscall.Umask(0o177)
	l, err := net.Listen("unix", path)
	syscall.Umask(old)
	if err != nil {
		return nil, err
	}
	if err := os.Chmod(path, 0o600); err != nil {
		l.Close()
		return nil, err
	}
	return unixOperator{l: l, uid: 0}, nil
}
