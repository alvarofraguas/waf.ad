package sitefs

import (
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func write(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func within(t *testing.T, d time.Duration, f func()) {
	t.Helper()
	done := make(chan struct{})
	go func() { f(); close(done) }()
	select {
	case <-done:
	case <-time.After(d):
		t.Fatalf("did not return within %v", d)
	}
}

func TestRel(t *testing.T) {
	root := filepath.Join(t.TempDir(), "site")
	for path, want := range map[string]string{
		root:                                ".",
		filepath.Join(root, "a", "b.php"):   filepath.Join("a", "b.php"),
		filepath.Join(root, "a", "..", "c"): "c",
	} {
		if got, err := Rel(root, path); err != nil || got != want {
			t.Errorf("Rel(%q) = %q, %v; want %q", path, got, err, want)
		}
	}
	for _, path := range []string{filepath.Dir(root), root + "2", filepath.Join(root, "..", "x"), "relative"} {
		if got, err := Rel(root, path); !errors.Is(err, ErrOutside) {
			t.Errorf("Rel(%q) = %q, %v; want ErrOutside", path, got, err)
		}
	}
}

func TestOpenReadsPlainFiles(t *testing.T) {
	root := t.TempDir()
	write(t, filepath.Join(root, "a", "page.php"), "content")
	data, info, err := ReadFile(root, filepath.Join(root, "a", "page.php"), 64)
	if err != nil || string(data) != "content" || !info.Mode().IsRegular() {
		t.Fatalf("ReadFile: %q, %v", data, err)
	}
	if _, _, err := ReadFile(root, filepath.Join(root, "a", "page.php"), 3); err == nil {
		t.Fatal("a file longer than the limit was read")
	}
	if _, _, err := ReadFile(root, filepath.Join(root, "a"), 64); !errors.Is(err, ErrNotPlain) {
		t.Fatalf("a directory was read: %v", err)
	}
	if _, _, err := ReadFile(root, filepath.Join(root, "none"), 64); !errors.Is(err, fs.ErrNotExist) || !Gone(err) {
		t.Fatalf("a missing file: %v", err)
	}
	if data, _, err := ReadFile("", filepath.Join(root, "a", "page.php"), 64); err != nil || string(data) != "content" {
		t.Fatalf("ReadFile by name: %q, %v", data, err)
	}
	f, info, err := Open(root, filepath.Join(root, "a"), os.O_RDONLY)
	if err != nil || !info.IsDir() {
		t.Fatalf("a directory: %v", err)
	}
	f.Close()
}

// A link out of the root is refused wherever it is in the path, and a link
// in the last element is refused even when it stays inside.
func TestLinkOutOfRoot(t *testing.T) {
	root, out := t.TempDir(), t.TempDir()
	write(t, filepath.Join(out, "canary"), "outside")
	write(t, filepath.Join(root, "real.php"), "inside")
	if err := os.Symlink(out, filepath.Join(root, "away")); err != nil {
		t.Skip("no symbolic links here")
	}
	os.Symlink(filepath.Join(out, "canary"), filepath.Join(root, "link.php"))
	os.Symlink("real.php", filepath.Join(root, "inner.php"))

	if _, _, err := ReadFile(root, filepath.Join(root, "away", "canary"), 64); !errors.Is(err, ErrOutside) || !Gone(err) {
		t.Fatalf("through a directory linked out of the root: %v", err)
	}
	for _, name := range []string{"link.php", "inner.php"} {
		if _, _, err := ReadFile(root, filepath.Join(root, name), 64); !errors.Is(err, ErrNotPlain) {
			t.Fatalf("%s: %v", name, err)
		}
		if _, _, err := ReadFile("", filepath.Join(root, name), 64); !errors.Is(err, ErrNotPlain) {
			t.Fatalf("%s by name: %v", name, err)
		}
	}
}

// The entry is swapped after it was looked at and before it is opened.
func TestSwapBetweenLookAndOpen(t *testing.T) {
	root, out := t.TempDir(), t.TempDir()
	write(t, filepath.Join(out, "canary"), "outside")
	write(t, filepath.Join(root, "other.php"), "another file of the site")
	page := filepath.Join(root, "page.php")
	t.Cleanup(func() { beforeOpen = nil })

	for name, target := range map[string]string{"out of the root": filepath.Join(out, "canary"), "inside the root": "other.php"} {
		for _, byName := range []bool{false, true} {
			os.Remove(page)
			write(t, page, "the page")
			beforeOpen = func(string) {
				beforeOpen = nil
				os.Remove(page)
				if err := os.Symlink(target, page); err != nil {
					t.Skip("no symbolic links here")
				}
			}
			from := root
			if byName {
				from = ""
			}
			if data, _, err := ReadFile(from, page, 64); err == nil || !Gone(err) {
				t.Fatalf("a link %s put in place before the open (by name %v) was read: %q, %v", name, byName, data, err)
			}
		}
	}
}

func TestFIFODoesNotBlock(t *testing.T) {
	root := t.TempDir()
	write(t, filepath.Join(root, "page.php"), "the page")
	fifo := filepath.Join(root, "pipe.php")
	if err := mkfifo(fifo); err != nil {
		t.Skip("no FIFO here")
	}
	t.Cleanup(func() { beforeOpen = nil })
	within(t, 2*time.Second, func() {
		if _, _, err := ReadFile(root, fifo, 64); !errors.Is(err, ErrNotPlain) {
			t.Errorf("a FIFO: %v", err)
		}
		// The page becomes a FIFO after it was seen to be a regular file.
		page := filepath.Join(root, "page.php")
		for _, from := range []string{root, ""} {
			os.Remove(page)
			write(t, page, "the page")
			beforeOpen = func(string) {
				beforeOpen = nil
				os.Remove(page)
				mkfifo(page)
			}
			if _, _, err := ReadFile(from, page, 64); !errors.Is(err, ErrNotPlain) {
				t.Errorf("a FIFO put in place before the open (root %q): %v", from, err)
			}
		}
	})
}

func TestTreeWalk(t *testing.T) {
	root, out := t.TempDir(), t.TempDir()
	write(t, filepath.Join(out, "canary"), "outside")
	write(t, filepath.Join(root, "a", "one.php"), "1")
	write(t, filepath.Join(root, "b.php"), "2")
	os.Symlink(out, filepath.Join(root, "away"))
	for _, fsys := range []fs.FS{Dir(root), func() fs.FS {
		r, err := os.OpenRoot(root)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { r.Close() })
		return FS(r)
	}()} {
		var seen []string
		err := fs.WalkDir(fsys, ".", func(p string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if d.Type().IsRegular() {
				seen = append(seen, p)
			}
			return nil
		})
		if err != nil || len(seen) != 2 || seen[0] != "a/one.php" || seen[1] != "b.php" {
			t.Fatalf("walk: %v, %v", seen, err)
		}
		f, err := fsys.Open("a/one.php")
		if err != nil {
			t.Fatal(err)
		}
		if got, _ := io.ReadAll(f); string(got) != "1" {
			t.Fatalf("read %q", got)
		}
		f.Close()
		if _, err := fsys.Open("away/canary"); !Gone(err) {
			t.Fatalf("a file out of the root was opened: %v", err)
		}
		if _, err := fsys.Open("../x"); !errors.Is(err, fs.ErrInvalid) {
			t.Fatalf("an invalid name: %v", err)
		}
	}
}
