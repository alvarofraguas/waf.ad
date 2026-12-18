//go:build windows

package frontdoor

import (
	"errors"
	"os"
	"syscall"
)

// errNotPlain is the error for what stands in the place of a file of a
// state directory and is not that file by itself.
var errNotPlain = errors.New("a link, a directory or a file with a second name, not a plain file")

// openStateFile opens a file of a state directory for reading, as itself:
// a symbolic link, a junction or any other reparse point at the path is
// opened and not followed, and is then refused by the attributes of the
// open handle, with a directory and with a file that has a second name (a
// hard link). The agent reads the front door's files as SYSTEM, and the
// front door's account can write that directory. Nothing is asked of the
// name again after the open, so what is read is what was judged.
func openStateFile(path string) (*os.File, error) {
	name, err := syscall.UTF16PtrFromString(path)
	if err != nil {
		return nil, &os.PathError{Op: "open", Path: path, Err: err}
	}
	h, err := syscall.CreateFile(name, syscall.GENERIC_READ,
		syscall.FILE_SHARE_READ|syscall.FILE_SHARE_WRITE|syscall.FILE_SHARE_DELETE, nil, syscall.OPEN_EXISTING,
		syscall.FILE_FLAG_OPEN_REPARSE_POINT|syscall.FILE_FLAG_BACKUP_SEMANTICS, 0)
	if err != nil {
		return nil, &os.PathError{Op: "open", Path: path, Err: err}
	}
	var info syscall.ByHandleFileInformation
	if err := syscall.GetFileInformationByHandle(h, &info); err != nil {
		syscall.CloseHandle(h)
		return nil, &os.PathError{Op: "open", Path: path, Err: err}
	}
	if info.FileAttributes&(syscall.FILE_ATTRIBUTE_REPARSE_POINT|syscall.FILE_ATTRIBUTE_DIRECTORY) != 0 || info.NumberOfLinks != 1 {
		syscall.CloseHandle(h)
		return nil, &os.PathError{Op: "open", Path: path, Err: errNotPlain}
	}
	return os.NewFile(uintptr(h), path), nil
}

// createStateFile creates a file of a state directory for writing. It fails
// when anything stands at path, a link included: the file it returns is one
// this call made.
func createStateFile(path string, mode os.FileMode) (*os.File, error) {
	return os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode.Perm())
}

// ownLike is nothing here: a file made in a state directory has the access
// list the directory gives its files, as the one it replaces had.
func ownLike(f *os.File, info os.FileInfo) error { return nil }
