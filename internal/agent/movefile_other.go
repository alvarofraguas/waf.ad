//go:build !unix && !windows

package agent

import (
	"errors"
	"os"
)

// moveNoReplace is not available here: no move is made rather than one
// that could replace a file.
func moveNoReplace(from, to string) error {
	return &os.LinkError{Op: "rename", Old: from, New: to, Err: errors.ErrUnsupported}
}
