//go:build !unix

package agent

import (
	"os"
	"path/filepath"
)

// renameAt moves the entry named from in one directory to the name to in
// another. There is no rename by directory handle here, so it goes by the
// names the directories were opened with; the caller looks at what arrived
// and puts back anything that is not the file it checked. An entry already
// at to is never replaced (moveNoReplace).
func renameAt(fromDir *os.File, from string, toDir *os.File, to string) error {
	if filepath.Base(from) != from || filepath.Base(to) != to {
		return os.ErrInvalid
	}
	return moveNoReplace(filepath.Join(fromDir.Name(), from), filepath.Join(toDir.Name(), to))
}

// ownHandle does nothing here: a new file takes the security descriptor
// its directory gives it.
func ownHandle(*os.File, int, int) error { return nil }
