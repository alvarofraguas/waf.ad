//go:build unix

package frontdoor

import (
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

// A file is placed in a directory another account can write without reading
// or writing through what that account put there.
func TestPlaceStateFollowsNothing(t *testing.T) {
	dir, elsewhere := t.TempDir(), t.TempDir()
	victim := filepath.Join(elsewhere, "victim")
	const kept = "not to be touched\n"
	if err := os.WriteFile(victim, []byte(kept), 0o600); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, FileTelemetry)
	check := func(what string) {
		t.Helper()
		info, err := os.Lstat(path)
		if err != nil || !info.Mode().IsRegular() || info.Mode().Perm() != 0o644 {
			t.Fatalf("%s: %v, %v", what, info, err)
		}
		if data, _ := os.ReadFile(path); string(data) != string(TelemetryFile(TelemetryKeep)) {
			t.Fatalf("%s: the file holds %q", what, data)
		}
		if data, _ := os.ReadFile(victim); string(data) != kept {
			t.Fatalf("%s: the file the link named now holds %q", what, data)
		}
		left, _ := filepath.Glob(filepath.Join(dir, "*.tmp"))
		for _, name := range left {
			if info, err := os.Lstat(name); err == nil && info.Mode().IsRegular() {
				t.Fatalf("%s: a temporary file is left: %s", what, name)
			}
		}
	}
	place := func(what string) {
		t.Helper()
		done := make(chan error, 1)
		go func() { done <- PlaceState(path, TelemetryFile(TelemetryKeep), 0o644) }()
		select {
		case err := <-done:
			if err != nil {
				t.Fatalf("%s: %v", what, err)
			}
		case <-time.After(10 * time.Second):
			t.Fatalf("%s: the write waits", what)
		}
		check(what)
	}
	place("an empty directory")
	// A link in the file's place: it is replaced, not followed.
	os.Remove(path)
	if err := os.Symlink(victim, path); err != nil {
		t.Fatal(err)
	}
	place("a link in the file's place")
	// A link where a temporary file of a fixed name would be.
	if err := os.Symlink(victim, path+".tmp"); err != nil {
		t.Fatal(err)
	}
	os.Remove(path)
	place("a link in the place of a temporary file")
	// A FIFO in the file's place: nothing waits on it.
	os.Remove(path)
	if err := syscall.Mkfifo(path, 0o644); err != nil {
		t.Skipf("no FIFO here: %v", err)
	}
	place("a FIFO in the file's place")
	// The same bytes again write nothing.
	before, _ := os.Lstat(path)
	place("the same bytes")
	if after, _ := os.Lstat(path); !os.SameFile(before, after) {
		t.Fatal("the file was written again with the bytes it held")
	}
	// A link to a file with the same bytes is still not taken for the file.
	same := filepath.Join(elsewhere, "same")
	os.WriteFile(same, TelemetryFile(TelemetryKeep), 0o644)
	os.Remove(path)
	os.Symlink(same, path)
	place("a link to the same bytes")
	// The mode is the one asked for, whatever the umask.
	old := syscall.Umask(0o077)
	defer syscall.Umask(old)
	os.Remove(path)
	place("a tight umask")
}

// The new file is opened so that it fails when something is there.
func TestCreateStateFileIsExclusive(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "target")
	link := filepath.Join(dir, "link")
	os.WriteFile(target, []byte("x"), 0o600)
	os.Symlink(target, link)
	for _, path := range []string{target, link, filepath.Join(dir, "dangling")} {
		if path == filepath.Join(dir, "dangling") {
			os.Symlink(filepath.Join(dir, "nowhere"), path)
		}
		if f, err := createStateFile(path, 0o644); err == nil {
			f.Close()
			t.Fatalf("%s: created over what was there", strings.TrimPrefix(path, dir))
		}
	}
	if _, err := os.Lstat(filepath.Join(dir, "nowhere")); err == nil {
		t.Fatal("a file was created through a dangling link")
	}
}
