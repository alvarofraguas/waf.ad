//go:build linux || darwin || freebsd || netbsd || openbsd || dragonfly

package main

import (
	"os"

	"golang.org/x/sys/unix"
)

// noEcho turns off the echo of a terminal and returns what puts it back.
// terminal is false, and nothing changes, when f is not a terminal.
func noEcho(f *os.File) (restore func(), terminal bool, err error) {
	fd := int(f.Fd())
	old, err := unix.IoctlGetTermios(fd, ioctlGetTermios)
	if err != nil {
		return func() {}, false, nil
	}
	quiet := *old
	quiet.Lflag &^= unix.ECHO
	quiet.Lflag |= unix.ICANON | unix.ISIG
	quiet.Iflag |= unix.ICRNL
	if err := unix.IoctlSetTermios(fd, ioctlSetTermios, &quiet); err != nil {
		return func() {}, true, err
	}
	return func() { unix.IoctlSetTermios(fd, ioctlSetTermios, old) }, true, nil
}
