//go:build unix

package codefix

import (
	"os"
	"syscall"
)

// createTemp makes the file for the new content in the directory d. It must
// not exist: a name put there first is not opened.
func createTemp(d *os.Root, name string) (*os.File, error) {
	return d.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
}

// keepOwner gives the new file the owner and group of the file it replaces,
// on the new file's descriptor.
func keepOwner(_ *os.Root, _ string, tmp *os.File, fi os.FileInfo) error {
	want, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return nil
	}
	if cur, err := tmp.Stat(); err == nil {
		if have, ok := cur.Sys().(*syscall.Stat_t); ok && have.Uid == want.Uid && have.Gid == want.Gid {
			return nil
		}
	}
	return tmp.Chown(int(want.Uid), int(want.Gid))
}
