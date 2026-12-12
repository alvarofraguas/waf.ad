//go:build windows

package main

import (
	"os"

	"golang.org/x/sys/windows"
)

// noEcho turns off the echo of a console and returns what puts it back.
// terminal is false, and nothing changes, when f is not a console.
func noEcho(f *os.File) (restore func(), terminal bool, err error) {
	h := windows.Handle(f.Fd())
	var old uint32
	if err := windows.GetConsoleMode(h, &old); err != nil {
		return func() {}, false, nil
	}
	quiet := old&^windows.ENABLE_ECHO_INPUT | windows.ENABLE_LINE_INPUT | windows.ENABLE_PROCESSED_INPUT
	if err := windows.SetConsoleMode(h, quiet); err != nil {
		return func() {}, true, err
	}
	return func() { windows.SetConsoleMode(h, old) }, true, nil
}
