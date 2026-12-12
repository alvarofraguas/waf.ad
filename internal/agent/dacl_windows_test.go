//go:build windows

package agent

import (
	"errors"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/windows"
)

// These tests run on Windows only, on directories of the test's own
// temporary directory. The SID in the entries is made up.

const testSID = "S-1-5-80-1-2-3-4-5"

// realTemp is a new temporary directory by the name the system itself
// gives it: no short name and no link in it.
func realTemp(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	name, err := windows.UTF16PtrFromString(dir)
	if err != nil {
		t.Fatal(err)
	}
	h, err := windows.CreateFile(name, windows.FILE_READ_ATTRIBUTES,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE, nil, windows.OPEN_EXISTING,
		windows.FILE_FLAG_BACKUP_SEMANTICS, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer windows.CloseHandle(h)
	final, err := finalPath(h)
	if err != nil {
		t.Fatal(err)
	}
	return strings.TrimPrefix(final, `\\?\`)
}

func mkdir(t *testing.T, parts ...string) string {
	t.Helper()
	dir := filepath.Join(parts...)
	if err := os.Mkdir(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	return dir
}

// junction makes link a junction to target.
func junction(t *testing.T, link, target string) {
	t.Helper()
	if out, err := exec.Command("cmd.exe", "/c", "mklink", "/J", link, target).CombinedOutput(); err != nil {
		t.Fatalf("mklink /J %s %s: %v: %s", link, target, err, out)
	}
}

// listOf reads the access list of a directory by name: what the test
// compares, not what the agent uses.
func listOf(t *testing.T, dir string) winDACL {
	t.Helper()
	sd, err := windows.GetNamedSecurityInfo(dir, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		t.Fatal(err)
	}
	sddl, err := daclSDDL(sd)
	if err != nil {
		t.Fatal(err)
	}
	d, err := parseWinDACL(sddl)
	if err != nil {
		t.Fatalf("%s: %v", sddl, err)
	}
	return d
}

func profileEntries() []winACE {
	return []winACE{
		profileACE("D", "OIIO", maskExecute, testSID),
		profileACE("A", "OICI", maskModify, testSID),
		profileACE("A", "OICI", maskReadControl, sidOwnerRights),
	}
}

// addEntries writes the profile's entries on an open directory.
func addEntries(t *testing.T, h ACLHandle) {
	t.Helper()
	sddl, err := h.DACL()
	if err != nil {
		t.Fatal(err)
	}
	d, err := parseWinDACL(sddl)
	if err != nil {
		t.Fatal(err)
	}
	next, added := d.with(profileEntries())
	if len(added) != 3 {
		t.Fatalf("added %d entries to %s", len(added), sddl)
	}
	if err := h.SetDACL(next.explicit(), next.protected()); err != nil {
		t.Fatal(err)
	}
}

func holds(d winDACL) bool {
	for _, e := range profileEntries() {
		if !d.has(e) {
			return false
		}
	}
	return true
}

// touched reports whether a list names the test's SID at all, in an entry
// of its own or an inherited one.
func touched(d winDACL) bool {
	for _, e := range d.aces {
		if strings.EqualFold(e.sid, testSID) {
			return true
		}
	}
	return false
}

// A plain directory is opened, its list is read and written on the handle,
// and the entries read back as the ones that were written, the
// owner-rights entry included. Taking them off leaves the list as it was.
func TestHostOpenACLDirectory(t *testing.T) {
	dir := mkdir(t, realTemp(t), "uploads")
	before := listOf(t, dir).explicit()
	h, err := hostOpenACL(dir, true)
	if err != nil {
		t.Fatal(err)
	}
	addEntries(t, h)
	sddl, err := h.DACL()
	if err != nil {
		t.Fatal(err)
	}
	onHandle, err := parseWinDACL(sddl)
	if err != nil || !holds(onHandle) || !holds(listOf(t, dir)) {
		t.Fatalf("after the write: %s, %v", sddl, err)
	}
	back, n := onHandle.without(profileEntries())
	if n != 3 {
		t.Fatalf("%d entries found to take off", n)
	}
	if err := h.SetDACL(back.explicit(), back.protected()); err != nil {
		t.Fatal(err)
	}
	if err := h.Close(); err != nil {
		t.Fatal(err)
	}
	if after := listOf(t, dir); after.explicit() != before || touched(after) {
		t.Fatalf("after the removal: %s, before %s", after.explicit(), before)
	}
	// A handle that was not opened for writing cannot write.
	r, err := hostOpenACL(dir, false)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	if _, err := r.DACL(); err != nil {
		t.Fatal(err)
	}
	if err := r.SetDACL("D:"+profileEntries()[1].text, false); err == nil {
		t.Fatal("a list was written on a handle opened for reading")
	}
	// The same directory in another case is the same directory.
	u, err := hostOpenACL(strings.ToUpper(dir), false)
	if err != nil {
		t.Fatalf("upper case: %v", err)
	}
	u.Close()
}

// A junction at the path, and a junction in a part above it, are refused,
// and the directory they lead to is not written.
func TestHostOpenACLRefusesJunctions(t *testing.T) {
	base := realTemp(t)
	target := mkdir(t, base, "target")
	mkdir(t, target, "uploads")
	site := mkdir(t, base, "site")
	junction(t, filepath.Join(site, "uploads"), target)
	junction(t, filepath.Join(base, "linked"), target)
	for _, path := range []string{filepath.Join(site, "uploads"), filepath.Join(base, "linked", "uploads")} {
		for _, write := range []bool{false, true} {
			h, err := hostOpenACL(path, write)
			if err == nil {
				h.Close()
			}
			if !errors.Is(err, errLinkedPath) {
				t.Errorf("%s (write %v): %v", path, write, err)
			}
		}
	}
	if touched(listOf(t, target)) || touched(listOf(t, filepath.Join(target, "uploads"))) {
		t.Fatal("the directory behind a junction was written")
	}
	// What is not there, and what is not a directory.
	if _, err := hostOpenACL(filepath.Join(base, "gone"), true); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("a missing directory: %v", err)
	}
	file := filepath.Join(base, "file.txt")
	if err := os.WriteFile(file, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	if h, err := hostOpenACL(file, true); err == nil {
		h.Close()
		t.Error("a file was opened as a directory")
	}
}

// A directory that is swapped for a junction after it was opened: the list
// is written on the directory that was opened, not on what its name leads
// to by then.
func TestHostOpenACLHandleOutlivesTheName(t *testing.T) {
	base := realTemp(t)
	target := mkdir(t, base, "target")
	dir := mkdir(t, base, "uploads")
	h, err := hostOpenACL(dir, true)
	if err != nil {
		t.Fatal(err)
	}
	defer h.Close()
	moved := filepath.Join(base, "moved")
	if err := os.Rename(dir, moved); err != nil {
		t.Fatal(err)
	}
	junction(t, dir, target)
	addEntries(t, h)
	if !holds(listOf(t, moved)) {
		t.Fatal("the opened directory does not hold the entries")
	}
	if touched(listOf(t, target)) {
		t.Fatal("the directory behind the junction was written")
	}
}

// The entries a directory hands down do not pass through a junction below
// it to the directory the junction leads to.
func TestHostOpenACLInheritanceStopsAtJunction(t *testing.T) {
	base := realTemp(t)
	target := mkdir(t, base, "target")
	dir := mkdir(t, base, "uploads")
	mkdir(t, dir, "plain")
	junction(t, filepath.Join(dir, "linked"), target)
	h, err := hostOpenACL(dir, true)
	if err != nil {
		t.Fatal(err)
	}
	defer h.Close()
	addEntries(t, h)
	if !touched(listOf(t, filepath.Join(dir, "plain"))) {
		t.Fatal("a plain directory below did not inherit the entries")
	}
	if touched(listOf(t, target)) {
		t.Fatal("the entries were handed down through a junction")
	}
}

// A file Microsoft signed passes; a file with no signature does not; and a
// file with a valid signature of another publisher, when the host has one,
// passes the plain check and not the Microsoft one.
func TestHostSignedIsPinnedToMicrosoft(t *testing.T) {
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	if err := hostSigned(self); err == nil {
		t.Fatal("the unsigned test program was accepted")
	}
	root := os.Getenv("SystemRoot")
	checked := false
	for _, name := range []string{`System32\ntdll.dll`, `System32\kernel32.dll`, `System32\wusa.exe`, `System32\cmd.exe`, `explorer.exe`} {
		file := filepath.Join(root, name)
		if verifySignature(file, false) != nil {
			continue // signed through a catalogue, not in the file
		}
		checked = true
		if err := hostSigned(file); err != nil {
			t.Errorf("%s is signed by Microsoft and was refused: %v", file, err)
		}
	}
	if !checked {
		t.Log("no file of Windows with a signature of its own was found; the Microsoft root was not checked on a real file")
	}
	for _, name := range []string{"git.exe", "go.exe", "node.exe"} {
		file, err := exec.LookPath(name)
		if err != nil || verifySignature(file, false) != nil {
			continue
		}
		if err := hostSigned(file); !errors.Is(err, errNotMicrosoft) {
			t.Errorf("%s has a valid signature of another publisher: %v", file, err)
		}
	}
}
