//go:build !unix

package frontdoor

import "os"

// openStateFile opens a file of a state directory for reading. Windows has no
// FIFO in a directory, and the caller checks that what it opened is a
// regular file.
func openStateFile(path string) (*os.File, error) { return os.Open(path) }
