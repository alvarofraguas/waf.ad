//go:build linux

package agent

import "golang.org/x/sys/unix"

// renameNoReplace renames without replacing an entry at the new name. A
// file system without RENAME_NOREPLACE gets the link and unlink move.
func renameNoReplace(fromFd int, from string, toFd int, to string) error {
	err := unix.Renameat2(fromFd, from, toFd, to, unix.RENAME_NOREPLACE)
	if err == unix.EINVAL || err == unix.ENOSYS {
		return linkMove(fromFd, from, toFd, to)
	}
	return err
}
