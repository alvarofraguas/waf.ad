//go:build unix

package checks

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"web-edge-agent/internal/sitefs"
)

// A FIFO named key.pem and one named index.php are under the root: two
// that were regular files when their directory was listed and are swapped
// before the open, and two that are there from the start. One pass of the
// script-hash check and of the secret check returns, without them.
func TestWalkersSkipFIFO(t *testing.T) {
	root := t.TempDir()
	put := func(rel, content string) {
		t.Helper()
		p := filepath.Join(root, rel)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	put("index.php", "<?php echo 1;\n")
	put("key.pem", "a certificate, not a key\n")
	put("kept/page.php", "<?php echo 2;\n")
	put("kept/notes.txt", "nothing\n")
	for _, rel := range []string{"early/index.php", "early/key.pem"} {
		if err := os.MkdirAll(filepath.Join(root, "early"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := syscall.Mkfifo(filepath.Join(root, rel), 0o644); err != nil {
			t.Skipf("no FIFO here: %v", err)
		}
	}
	swap := func() map[string]bool {
		swapped := map[string]bool{}
		beforeOpen = func(name string) {
			if name != "index.php" && name != "key.pem" {
				return
			}
			swapped[name] = true
			p := filepath.Join(root, name)
			os.Remove(p)
			if err := syscall.Mkfifo(p, 0o644); err != nil {
				t.Error(err)
			}
		}
		return swapped
	}
	t.Cleanup(func() { beforeOpen = nil })
	within := func(what string, f func()) {
		t.Helper()
		done := make(chan struct{})
		go func() { f(); close(done) }()
		select {
		case <-done:
		case <-time.After(2 * time.Second):
			t.Fatalf("%s did not return within 2 s", what)
		}
	}
	tree := sitefs.Dir(root)

	swapped := swap()
	within("the script-hash pass", func() {
		b, err := Record("shop", tree)
		if err != nil {
			t.Error(err)
			return
		}
		if len(b.Files) != 1 || b.Files["kept/page.php"] == "" {
			t.Errorf("recorded %v", b.Files)
		}
	})
	if !swapped["index.php"] {
		t.Fatal("index.php was not opened; the test does not cover the swap")
	}

	// Regular files again for the secret pass.
	for _, name := range []string{"index.php", "key.pem"} {
		os.Remove(filepath.Join(root, name))
		put(name, "regular again\n")
	}
	swapped = swap()
	within("the secret pass", func() {
		f, err := Secrets{Site: "shop", Root: tree}.Run()
		if err != nil || len(f) != 0 {
			t.Errorf("findings %v, %v", f, err)
		}
	})
	if !swapped["index.php"] || !swapped["key.pem"] {
		t.Fatalf("swapped %v; the test does not cover the swap", swapped)
	}

	beforeOpen = nil
	within("a pass over FIFOs that stay", func() {
		c := Scripts{Site: "shop", Root: tree, Baseline: Baseline{Site: "shop", Files: map[string]string{"index.php": "0", "kept/page.php": "0"}}}
		f, err := c.Run()
		if err != nil || len(f) != 1 || f[0].Path != "kept/page.php" {
			t.Errorf("findings %v, %v", f, err)
		}
	})
}
