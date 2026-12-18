//go:build !windows

package frontdoor

import (
	"os"
	"testing"
)

// privateFile fails the test unless the file at path is as private as its
// directory makes it: here, a file of its own account only (mode 0600) and
// no link.
func privateFile(t *testing.T, path string) {
	t.Helper()
	if info, err := os.Lstat(path); err != nil || !info.Mode().IsRegular() || info.Mode().Perm() != 0o600 {
		t.Fatalf("%s: %v, %v", path, info, err)
	}
}
