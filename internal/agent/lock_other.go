//go:build !unix && !windows

package agent

import (
	"errors"
	"os"
)

func tryLock(*os.File) (bool, error) {
	return false, errors.New("no file lock on this platform")
}

func unlockFile(*os.File) {}
