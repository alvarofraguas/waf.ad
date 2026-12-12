//go:build !linux && !darwin && !freebsd && !netbsd && !openbsd && !dragonfly && !windows

package main

import (
	"errors"
	"os"
)

// noEcho cannot turn off a terminal's echo on this platform. A passphrase
// is then read only from a file or a pipe, never typed where it shows.
func noEcho(f *os.File) (restore func(), terminal bool, err error) {
	if info, serr := f.Stat(); serr == nil && info.Mode()&os.ModeCharDevice != 0 {
		return func() {}, true, errors.New("cannot turn off the terminal's echo on this platform; give the passphrase on standard input from a file or a pipe")
	}
	return func() {}, false, nil
}
