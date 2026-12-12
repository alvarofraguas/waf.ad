//go:build unix

package agent

import (
	"os"
	"syscall"
)

// fileOwner returns the owner of a file as the operating system records it.
func fileOwner(info os.FileInfo) (uid, gid int) {
	if st, ok := info.Sys().(*syscall.Stat_t); ok {
		return int(st.Uid), int(st.Gid)
	}
	return -1, -1
}

// holdFile makes a quarantined file the agent's: the site's account keeps
// no owner's rights over it. The owner it had is in the record (UID, GID).
// The file is named in the quarantine directory, which only root enters.
func holdFile(path string) (string, error) {
	return "", os.Lchown(path, os.Geteuid(), os.Getegid())
}

// releaseHeld gives a held file the owner it had before quarantine.
func releaseHeld(path string, k *containment) error {
	return restoreOwner(path, k.UID, k.GID)
}

// restoreOwner gives a restored file the owner it had. A file that was
// moved inside one file system still has it.
func restoreOwner(path string, uid, gid int) error {
	info, err := os.Lstat(path)
	if err != nil || uid < 0 || gid < 0 {
		return err
	}
	if u, g := fileOwner(info); u == uid && g == gid {
		return nil
	}
	return os.Lchown(path, uid, gid)
}
