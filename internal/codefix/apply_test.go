package codefix

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"testing"
)

// site is a temporary web root with the fixture page in it, and a keep
// directory beside it.
func site(t *testing.T, mode os.FileMode) (path, keep string, original, patched []byte) {
	t.Helper()
	root := t.TempDir()
	webroot := filepath.Join(root, "www")
	if err := os.Mkdir(webroot, 0o755); err != nil {
		t.Fatal(err)
	}
	path = filepath.Join(webroot, "orders.php")
	original = fixture(t, "orders.php")
	if err := os.WriteFile(path, original, mode); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, mode); err != nil {
		t.Fatal(err)
	}
	// param.diff is the diff the recorded reply reply_param.json carries, with
	// the masked values restored (internal/codefix/draft tests the call).
	p, err := Validate(ordersFile(t), fixture(t, "param.diff"), Limits{MaxChangedLines: 6})
	if err != nil {
		t.Fatal(err)
	}
	return path, filepath.Join(root, "state", "codefix"), original, p.Result
}

func names(t *testing.T, dir string) []string {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, e := range entries {
		out = append(out, e.Name())
	}
	return out
}

func mode(t *testing.T, path string) os.FileMode {
	t.Helper()
	fi, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	return fi.Mode().Perm()
}

func TestApplyThenRollbackIsByteIdentical(t *testing.T) {
	want := os.FileMode(0o640)
	if runtime.GOOS == "windows" {
		want = 0o666
	}
	path, keep, original, patched := site(t, want)

	a, err := Apply(filepath.Dir(path), path, original, patched, keep)
	if err != nil {
		t.Fatal(err)
	}
	got, _ := os.ReadFile(path)
	if !bytes.Equal(got, patched) {
		t.Fatal("file is not the patched content")
	}
	if m := mode(t, path); m != want {
		t.Fatalf("mode %v after apply, want %v", m, want)
	}
	// The site holds the one file: no backup beside it, no temporary file.
	if n := names(t, filepath.Dir(path)); !reflect.DeepEqual(n, []string{"orders.php"}) {
		t.Fatalf("site directory holds %v", n)
	}
	kept, err := os.ReadFile(a.Kept)
	if err != nil || !bytes.Equal(kept, original) {
		t.Fatalf("kept original: %v", err)
	}
	if filepath.Dir(a.Kept) != keep || a.Path != path {
		t.Fatalf("record %+v", a)
	}

	// The record survives a restart as plain JSON.
	raw, err := json.Marshal(a)
	if err != nil {
		t.Fatal(err)
	}
	var again Applied
	if err := json.Unmarshal(raw, &again); err != nil || again != a {
		t.Fatalf("record does not round-trip: %v", err)
	}

	for i := 0; i < 2; i++ { // the second call finds the original and does nothing
		if err := Rollback(again); err != nil {
			t.Fatal(err)
		}
		got, _ = os.ReadFile(path)
		if !bytes.Equal(got, original) {
			t.Fatal("rollback is not byte-identical")
		}
	}
	if m := mode(t, path); m != want {
		t.Fatalf("mode %v after rollback, want %v", m, want)
	}
	if n := names(t, filepath.Dir(path)); !reflect.DeepEqual(n, []string{"orders.php"}) {
		t.Fatalf("site directory holds %v", n)
	}
}

func TestApplyRefusesAFileThatChanged(t *testing.T) {
	path, keep, original, patched := site(t, 0o644)
	edited := append(append([]byte(nil), original...), "// edited by hand\n"...)
	if err := os.WriteFile(path, edited, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := Apply(filepath.Dir(path), path, original, patched, keep); !errors.Is(err, ErrChanged) {
		t.Fatalf("err %v", err)
	}
	if got, _ := os.ReadFile(path); !bytes.Equal(got, edited) {
		t.Fatal("file was written")
	}
}

func TestRollbackRefusesToOverwriteALaterChange(t *testing.T) {
	path, keep, original, patched := site(t, 0o644)
	a, err := Apply(filepath.Dir(path), path, original, patched, keep)
	if err != nil {
		t.Fatal(err)
	}
	edited := append(append([]byte(nil), patched...), "// edited by hand\n"...)
	if err := os.WriteFile(path, edited, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := Rollback(a); !errors.Is(err, ErrChanged) {
		t.Fatalf("err %v", err)
	}
	if got, _ := os.ReadFile(path); !bytes.Equal(got, edited) {
		t.Fatal("file was written")
	}
}

func TestRollbackNeedsTheKeptOriginal(t *testing.T) {
	path, keep, original, patched := site(t, 0o644)
	a, err := Apply(filepath.Dir(path), path, original, patched, keep)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(a.Kept, []byte("<?php // not the original\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := Rollback(a); !errors.Is(err, ErrKept) {
		t.Fatalf("tampered copy: %v", err)
	}
	if err := os.Remove(a.Kept); err != nil {
		t.Fatal(err)
	}
	if err := Rollback(a); !errors.Is(err, ErrKept) {
		t.Fatalf("missing copy: %v", err)
	}
	if got, _ := os.ReadFile(path); !bytes.Equal(got, patched) {
		t.Fatal("file was written")
	}
}

func TestApplyRefusesLinksAndRelativePaths(t *testing.T) {
	path, keep, original, patched := site(t, 0o644)
	if _, err := Apply(filepath.Dir(path), "orders.php", original, patched, keep); !errors.Is(err, ErrFile) {
		t.Fatalf("relative path: %v", err)
	}
	if _, err := Apply(filepath.Dir(path), path, original, patched, "state"); !errors.Is(err, ErrFile) {
		t.Fatalf("relative keep directory: %v", err)
	}
	if _, err := Apply(filepath.Dir(path), filepath.Dir(path), original, patched, keep); !errors.Is(err, ErrFile) {
		t.Fatalf("directory: %v", err)
	}
	link := filepath.Join(filepath.Dir(path), "link.php")
	if err := os.Symlink(path, link); err != nil {
		t.Skip("no symbolic links here")
	}
	if _, err := Apply(filepath.Dir(path), link, original, patched, keep); !errors.Is(err, ErrFile) {
		t.Fatalf("symbolic link: %v", err)
	}
	if got, _ := os.ReadFile(path); !bytes.Equal(got, original) {
		t.Fatal("file was written")
	}
}

// A directory of the site swapped for a link out of the site is not
// followed: the fix reads, writes and rolls back through the site root,
// never by the file's whole name (S-21).
func TestApplyStaysUnderTheRoot(t *testing.T) {
	path, keep, original, patched := site(t, 0o644)
	root := filepath.Dir(path)
	outside := filepath.Join(t.TempDir(), "outside")
	if err := os.Mkdir(outside, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(outside, "orders.php"), original, 0o644); err != nil {
		t.Fatal(err)
	}
	app := filepath.Join(root, "app")
	if err := os.Symlink(outside, app); err != nil {
		t.Skip("no symbolic links here")
	}
	target := filepath.Join(app, "orders.php")
	if _, err := Apply(root, target, original, patched, keep); err == nil {
		t.Fatal("a fix was applied through a directory link out of the site")
	}
	if err := Replace(root, target, patched); err == nil {
		t.Fatal("Replace wrote through a directory link out of the site")
	}
	if got, _ := os.ReadFile(filepath.Join(outside, "orders.php")); !bytes.Equal(got, original) {
		t.Fatal("a file outside the site was written")
	}

	// The link appears after the fix was applied: Rollback does not follow
	// it either.
	real := filepath.Join(root, "real")
	if err := os.Mkdir(real, 0o755); err != nil {
		t.Fatal(err)
	}
	page := filepath.Join(real, "orders.php")
	if err := os.WriteFile(page, original, 0o644); err != nil {
		t.Fatal(err)
	}
	a, err := Apply(root, page, original, patched, keep)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(outside, "orders.php"), patched, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(real, real+".moved"); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, real); err != nil {
		t.Fatal(err)
	}
	if err := Rollback(a); err == nil {
		t.Fatal("Rollback wrote through a directory link out of the site")
	}
	if got, _ := os.ReadFile(filepath.Join(outside, "orders.php")); !bytes.Equal(got, patched) {
		t.Fatal("Rollback wrote a file outside the site")
	}
}

// A write that fails part way leaves the original in place: the original
// is kept before the first byte is written, and put back when the write
// does not finish (S-35).
func TestFailedWriteIsRestored(t *testing.T) {
	path, keep, original, patched := site(t, 0o644)
	root := filepath.Dir(path)
	calls := 0
	half := func(root, path string, data []byte) error {
		calls++
		if calls == 1 {
			// The in-place write truncated the file and stopped.
			if err := os.WriteFile(path, data[:len(data)/2], 0o644); err != nil {
				return err
			}
			return errors.New("no space left on device")
		}
		return Replace(root, path, data)
	}
	if _, err := ApplyWith(root, path, original, patched, keep, half); err == nil || errors.Is(err, ErrNotRestored) {
		t.Fatalf("err %v", err)
	}
	if got, _ := os.ReadFile(path); !bytes.Equal(got, original) {
		t.Fatal("a failed write left the page changed")
	}

	// The restore fails too: the record comes back with ErrNotRestored, and
	// Restore puts the original back later.
	broken := func(root, path string, data []byte) error {
		os.WriteFile(path, data[:len(data)/2], 0o644)
		return errors.New("i/o error")
	}
	a, err := ApplyWith(root, path, original, patched, keep, broken)
	if !errors.Is(err, ErrNotRestored) || a.Kept == "" || a.Root != root {
		t.Fatalf("err %v, record %+v", err, a)
	}
	if err := Restore(a, Replace); err != nil {
		t.Fatal(err)
	}
	if got, _ := os.ReadFile(path); !bytes.Equal(got, original) {
		t.Fatal("Restore did not put the original back")
	}
	if err := Restore(a, broken); err != nil {
		t.Fatalf("Restore of a file that holds the original wrote: %v", err)
	}
}
