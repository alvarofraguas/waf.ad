//go:build unix

package agent

import (
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"syscall"
)

// peerCred is what the kernel says of the process at the other end of a
// unix socket: its user id and its group ids (the effective group first;
// on Linux only that one).
type peerCred struct {
	uid  uint32
	gids []uint32
}

// peerAllowed reports whether a peer may talk to the agent: root, the
// agent's own account, or a process whose group is the socket's group (the
// notifier's service runs with it as its group). The file mode of the
// socket says the same; this is checked on the connection itself, so a
// descriptor passed on to another process, or a mode changed by hand, does
// not let anyone else in (S-43).
func peerAllowed(p peerCred, self, group uint32) bool {
	if p.uid == 0 || p.uid == self {
		return true
	}
	for _, g := range p.gids {
		if g == group {
			return true
		}
	}
	return false
}

type unixListener struct {
	l *net.UnixListener
	// self is the agent's account and gid the socket's group.
	self, gid uint32
}

// Accept returns the next connection whose peer is allowed. A connection
// from anyone else, or one whose peer cannot be read, is closed and
// reported as errPeerRefused.
func (u *unixListener) Accept() (io.ReadWriteCloser, error) {
	c, err := u.l.AcceptUnix()
	if err != nil {
		return nil, err
	}
	p, err := peerCredOf(c)
	if err != nil {
		c.Close()
		return nil, fmt.Errorf("%w: the peer's credentials could not be read: %v", errPeerRefused, err)
	}
	if !peerAllowed(p, u.self, u.gid) {
		c.Close()
		return nil, fmt.Errorf("%w: uid %d is not root, the agent, or in the socket's group %d", errPeerRefused, p.uid, u.gid)
	}
	return c, nil
}

func (u *unixListener) Close() error { return u.l.Close() }

// listenNotifier opens the notifier's socket in the agent's directory: mode
// 0660, owned by root and the notifier's group. No other account can
// connect, and each connection's peer is checked as well. The socket is
// created under a umask that already denies everyone else, so there is no
// moment at which it is open wider.
func listenNotifier(dir string, cfg *Config) (notifierListener, error) {
	path := filepath.Join(dir, FileSocket)
	if info, err := os.Lstat(path); err == nil {
		if info.Mode()&os.ModeSocket == 0 {
			return nil, errors.New(path + " exists and is not a socket")
		}
		os.Remove(path) // left by an agent that stopped
	}
	old := syscall.Umask(0o117)
	l, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	syscall.Umask(old)
	if err != nil {
		return nil, err
	}
	if err := os.Chmod(path, 0o660); err != nil {
		l.Close()
		return nil, err
	}
	if cfg.NotifierGroup != "" {
		if err := chgrp(path, cfg.NotifierGroup); err != nil {
			l.Close()
			return nil, err
		}
	}
	info, err := os.Stat(path)
	if err != nil {
		l.Close()
		return nil, err
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		l.Close()
		return nil, errors.New("the socket's group cannot be read")
	}
	return &unixListener{l: l, self: uint32(os.Geteuid()), gid: st.Gid}, nil
}
