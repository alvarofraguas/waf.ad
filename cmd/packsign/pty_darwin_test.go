package main

import (
	"syscall"
	"unsafe"

	"golang.org/x/sys/unix"
)

// ptyName grants and unlocks the terminal side of an open /dev/ptmx and
// names it.
func ptyName(fd int) (string, error) {
	for _, req := range []uintptr{unix.TIOCPTYGRANT, unix.TIOCPTYUNLK} {
		if _, _, e := syscall.Syscall(syscall.SYS_IOCTL, uintptr(fd), req, 0); e != 0 {
			return "", e
		}
	}
	var buf [128]byte
	if _, _, e := syscall.Syscall(syscall.SYS_IOCTL, uintptr(fd), unix.TIOCPTYGNAME, uintptr(unsafe.Pointer(&buf[0]))); e != 0 {
		return "", e
	}
	for i, b := range buf {
		if b == 0 {
			return string(buf[:i]), nil
		}
	}
	return string(buf[:]), nil
}
