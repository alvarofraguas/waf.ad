//go:build darwin

package agent

import "golang.org/x/sys/unix"

// renameNoReplace renames without replacing an entry at the new name. A
// file system without RENAME_EXCL gets the link and unlink move.
func renameNoReplace(fromFd int, from string, toFd int, to string) error {
	err := unix.RenameatxNp(fromFd, from, toFd, to, unix.RENAME_EXCL)
	if err == unix.EINVAL || err == unix.ENOTSUP {
		return linkMove(fromFd, from, toFd, to)
	}
	return err
}
