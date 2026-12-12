//go:build unix

package agent

import (
	"os"
	"path/filepath"
	"runtime"

	"golang.org/x/sys/unix"
)

// renameAt moves the entry named from in one open directory to the name to
// in another. Both names are single elements and are looked up in the
// directories the descriptors hold, wherever a path by name leads now: a
// directory of the site swapped for a link does not move the rename. An
// entry already at to is never replaced: the move fails, so a file the
// site's account put at the name in the meantime is not overwritten.
func renameAt(fromDir *os.File, from string, toDir *os.File, to string) error {
	if filepath.Base(from) != from || filepath.Base(to) != to {
		return os.ErrInvalid
	}
	for {
		err := renameNoReplace(int(fromDir.Fd()), from, int(toDir.Fd()), to)
		runtime.KeepAlive(fromDir)
		runtime.KeepAlive(toDir)
		if err != unix.EINTR {
			if err != nil {
				return &os.LinkError{Op: "renameat", Old: from, New: to, Err: err}
			}
			return nil
		}
	}
}

// linkMove is a move that does not replace, where the system has no rename
// for it: the new name is linked, which fails when it exists, and the old
// one removed.
func linkMove(fromFd int, from string, toFd int, to string) error {
	if err := unix.Linkat(fromFd, from, toFd, to, 0); err != nil {
		return err
	}
	return unix.Unlinkat(fromFd, from, 0)
}

// ownHandle gives the file behind a descriptor an owner. Negative ids mean
// the owner was not recorded.
func ownHandle(f *os.File, uid, gid int) error {
	if uid < 0 || gid < 0 {
		return nil
	}
	return f.Chown(uid, gid)
}
