package frontdoor

import (
	"errors"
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

// renameRetry is os.Rename that waits out a reader holding the target open.
func renameRetry(from, to string) error {
	err := os.Rename(from, to)
	for i := 0; i < winRetries && transientWin(err); i++ {
		time.Sleep(winRetryWait)
		err = os.Rename(from, to)
	}
	return err
}
