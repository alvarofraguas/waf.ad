//go:build !windows

package service

import (
	"context"
	"io"
)

// Only Windows starts these programs through a service control manager that
// the program must answer. systemd starts them as plain processes.
func isService() bool { return false }

func keepCrash(string, io.Writer) {}

func runService(_ string, args []string, stderr io.Writer, body Body) int {
	return body(context.Background(), args, stderr, nil)
}
