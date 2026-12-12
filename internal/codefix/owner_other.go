//go:build !unix && !windows

package codefix

import "os"

func createTemp(d *os.Root, name string) (*os.File, error) {
	return d.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
}

func keepOwner(*os.Root, string, *os.File, os.FileInfo) error { return nil }
