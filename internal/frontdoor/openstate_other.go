//go:build !unix && !windows

package frontdoor

import "os"

// openStateFile opens a file of a state directory for reading. The caller
// checks that what it opened is a regular file.
func openStateFile(path string) (*os.File, error) { return os.Open(path) }

// createStateFile creates a file of a state directory for writing. It fails
// when anything stands at path.
func createStateFile(path string, mode os.FileMode) (*os.File, error) {
	return os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode.Perm())
}

// ownLike is nothing here.
func ownLike(f *os.File, info os.FileInfo) error { return nil }
