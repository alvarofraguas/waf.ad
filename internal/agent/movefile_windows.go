//go:build windows

package agent

import (
	"os"

	"golang.org/x/sys/windows"
)

// moveNoReplace moves a file without replacing one at the new name:
// MoveFileEx without MOVEFILE_REPLACE_EXISTING fails when to exists. Nor
// does it copy to another volume; the caller copies.
func moveNoReplace(from, to string) error {
	f, err := windows.UTF16PtrFromString(from)
	if err != nil {
		return err
	}
	t, err := windows.UTF16PtrFromString(to)
	if err != nil {
		return err
	}
	if err := windows.MoveFileEx(f, t, 0); err != nil {
		return &os.LinkError{Op: "rename", Old: from, New: to, Err: err}
	}
	return nil
}
