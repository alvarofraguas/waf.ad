//go:build windows

package frontdoor

import (
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

// A file of a state directory is read as itself. A symbolic link, a
// junction and a second name of a file elsewhere in its place are not
// read, whatever they lead to; the file itself is.
func TestStateFileIsReadWithoutFollowingALinkOnWindows(t *testing.T) {
	elsewhere := t.TempDir()
	target := filepath.Join(elsewhere, "elsewhere.json")
	if err := os.WriteFile(target, []byte("{\"fixture\":1}"), 0o600); err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	path := filepath.Join(dir, FileMisses)
	refused := func(what string) {
		t.Helper()
		data, ok, err := ReadState(path, 1<<20)
		if err == nil || ok || data != nil {
			t.Fatalf("%s was read: %q, %v, %v", what, data, ok, err)
		}
		if f, err := OpenState(path); err == nil {
			f.Close()
			t.Fatalf("%s was opened", what)
		}
		if err := os.Remove(path); err != nil {
			t.Fatal(err)
		}
	}
	made := 0
	// A symbolic link needs a right not every account has.
	if err := os.Symlink(target, path); err == nil {
		made++
		refused("a symbolic link to a file")
	} else {
		t.Logf("no symbolic link could be made here: %v", err)
	}
	if err := os.Symlink(elsewhere, path); err == nil {
		made++
		refused("a symbolic link to a directory")
	}
	if out, err := exec.Command("cmd.exe", "/c", "mklink", "/J", path, elsewhere).CombinedOutput(); err != nil {
		t.Fatalf("mklink /J: %v: %s", err, out)
	}
	made++
	refused("a junction")
	if err := os.Link(target, path); err != nil {
		t.Fatalf("a second name: %v", err)
	}
	made++
	refused("a second name of a file elsewhere")
	if err := os.Mkdir(path, 0o700); err != nil {
		t.Fatal(err)
	}
	refused("a directory")
	if made < 2 {
		t.Fatalf("%d kinds of link were made", made)
	}
	// The file itself is read, and a file that is not there is no error.
	if err := os.WriteFile(path, []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	if data, ok, err := ReadState(path, 1<<20); err != nil || !ok || string(data) != "{}" {
		t.Fatalf("the file itself: %q, %v, %v", data, ok, err)
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if data, ok, err := ReadState(path, 1<<20); err != nil || ok || data != nil {
		t.Fatalf("no file: %q, %v, %v", data, ok, err)
	}
}
