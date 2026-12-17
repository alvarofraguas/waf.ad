package frontdoor

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"io/fs"
	"os"
	"runtime"
	"syscall"
	"time"
)

// On Windows a file that one process renames into place while another opens
// it is refused to one of them for a moment: the open fails with a sharing
// violation, or the rename with access denied. The front door rewrites its
// pack-in-force record while the agent reads it, so both retry briefly.

const (
	errSharingViolation = syscall.Errno(32) // ERROR_SHARING_VIOLATION
	errAccessDenied     = syscall.Errno(5)  // ERROR_ACCESS_DENIED
	winRetries          = 20
	winRetryWait        = 10 * time.Millisecond
)

// transientWin reports whether err is the momentary refusal above.
func transientWin(err error) bool {
	return runtime.GOOS == "windows" && err != nil &&
		(errors.Is(err, errSharingViolation) || errors.Is(err, errAccessDenied))
}

// OpenState opens a file of a front door's state directory for reading, as
// openStateFile does, and waits out a moment's sharing violation. The caller
// checks that the file is a regular one before it reads.
func OpenState(path string) (*os.File, error) {
	f, err := openStateFile(path)
	for i := 0; i < winRetries && transientWin(err); i++ {
		time.Sleep(winRetryWait)
		f, err = openStateFile(path)
	}
	return f, err
}

// ReadState reads a small file of a state directory: a regular file of at
// most limit bytes, opened without following a link in its place and
// without waiting on a FIFO there. ok is false when there is no file.
func ReadState(path string, limit int64) (data []byte, ok bool, err error) {
	return readStateFile(path, limit)
}

// PlaceState writes a file into a directory that another account can write,
// as the agent, which runs as root, writes into a front door's state
// directory: whole or not at all, and left alone when it already holds
// those bytes. Nothing is read or written through a link or a FIFO that
// was put in the file's place or in the place of the temporary file: the
// file is read with ReadState, the bytes are written to a new file of a
// name nobody can know before, opened so that it fails if anything is
// there, the mode is set on the open file, and the file is renamed over
// path, which replaces whatever stands there and follows nothing.
func PlaceState(path string, data []byte, mode os.FileMode) error {
	if old, ok, err := readStateFile(path, int64(len(data))); err == nil && ok && bytes.Equal(old, data) {
		return nil
	}
	var f *os.File
	var tmp string
	var err error
	for try := 0; ; try++ {
		var name [8]byte
		if _, err = rand.Read(name[:]); err != nil {
			return err
		}
		tmp = path + "." + hex.EncodeToString(name[:]) + ".tmp"
		if f, err = createStateFile(tmp, mode); err == nil {
			break
		}
		if try == 3 || !errors.Is(err, fs.ErrExist) {
			return err
		}
	}
	defer os.Remove(tmp)
	if err = f.Chmod(mode.Perm()); err == nil {
		_, err = f.Write(data)
	}
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return err
	}
	return renameRetry(tmp, path)
}

// RenameState is os.Rename for a file another process reads while it is
// replaced: on Windows it waits out the moment the reader holds it open.
func RenameState(from, to string) error { return renameRetry(from, to) }

// renameRetry is os.Rename that waits out a reader holding the target open.
func renameRetry(from, to string) error {
	err := os.Rename(from, to)
	for i := 0; i < winRetries && transientWin(err); i++ {
		time.Sleep(winRetryWait)
		err = os.Rename(from, to)
	}
	return err
}
