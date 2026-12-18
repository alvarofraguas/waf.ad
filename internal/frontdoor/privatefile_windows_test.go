//go:build windows

package frontdoor

import (
	"testing"

	"golang.org/x/sys/windows"
)

// privateFile fails the test unless the file at path is as private as its
// directory makes it. On Windows that is its access list: every entry is
// one the directory gave it, so the file is open to the accounts the
// installer gave the directory to and to no other. A file with an entry of
// its own, or with a list cut off from the directory's, is not.
func privateFile(t *testing.T, path string) {
	t.Helper()
	sd, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		t.Fatalf("%s: %v", path, err)
	}
	control, _, err := sd.Control()
	if err != nil || control&windows.SE_DACL_PROTECTED != 0 {
		t.Fatalf("%s: its access list is cut off from the directory's (%#x, %v)", path, control, err)
	}
	acl, _, err := sd.DACL()
	if err != nil || acl == nil || acl.AceCount == 0 {
		t.Fatalf("%s: no access list (%v)", path, err)
	}
	for i := uint32(0); i < uint32(acl.AceCount); i++ {
		var ace *windows.ACCESS_ALLOWED_ACE
		if err := windows.GetAce(acl, i, &ace); err != nil {
			t.Fatalf("%s: entry %d: %v", path, i, err)
		}
		if ace.Header.AceFlags&windows.INHERITED_ACE == 0 {
			t.Fatalf("%s: entry %d of its access list is its own, not the directory's", path, i)
		}
	}
}
