//go:build unix

package frontdoor

import (
	"os"
	"syscall"
)

// openStateFile opens a file of a state directory for reading. It does not
// follow a link in the file's place and does not wait: a FIFO there is
// opened at once and then refused as not a regular file, instead of holding
// the reader until a writer comes. The agent reads the front door's files
// as root, and the front door's account can write that directory.
func openStateFile(path string) (*os.File, error) {
	fd, err := syscall.Open(path, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil, &os.PathError{Op: "open", Path: path, Err: err}
	}
	return os.NewFile(uintptr(fd), path), nil
}

// createStateFile creates a file of a state directory for writing. It fails
// when anything stands at path, a link included, and follows no link: the
// file it returns is one this call made.
func createStateFile(path string, mode os.FileMode) (*os.File, error) {
	fd, err := syscall.Open(path, syscall.O_WRONLY|syscall.O_CREAT|syscall.O_EXCL|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, uint32(mode.Perm()))
	if err != nil {
		return nil, &os.PathError{Op: "open", Path: path, Err: err}
	}
	return os.NewFile(uintptr(fd), path), nil
}

// ownLike gives the open file f the owner and group of the file info
// describes, so that a file the agent writes as root in place of one of a
// front door stays that front door's.
func ownLike(f *os.File, info os.FileInfo) error {
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok || int(st.Uid) == os.Geteuid() && int(st.Gid) == os.Getegid() {
		return nil
	}
	return f.Chown(int(st.Uid), int(st.Gid))
}
