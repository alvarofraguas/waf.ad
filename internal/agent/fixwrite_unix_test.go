//go:build unix

package agent

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	cases "web-edge-agent/internal/case"
	"web-edge-agent/internal/codefix"
)

// The writer of a fix reads the owner of the file, and writes it, through
// the site root. A directory of the site swapped for a link out of the site
// is not followed: the owner of a file elsewhere is never read, and nothing
// is written there (S-21).
func TestFixWriterStaysUnderTheSiteRoot(t *testing.T) {
	w := newWired(t, "linux", ordersSite, fixSites())
	outside := filepath.Join(t.TempDir(), "outside")
	put(t, filepath.Join(outside, "orders.php"), "<?php echo 1;\n", 0o644)
	if err := os.Symlink(outside, filepath.Join(w.root, "app")); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(w.root, "app", "orders.php")
	if err := w.a.writer(context.Background())(w.root, target, []byte("<?php echo 2;\n")); err == nil {
		t.Fatal("the writer followed a directory link out of the site")
	}
	if len(w.writes) != 0 {
		t.Fatalf("the writer asked for a write as %+v", w.writes)
	}
	if read(t, filepath.Join(outside, "orders.php")) != "<?php echo 1;\n" {
		t.Fatal("a file outside the site was written")
	}
	// The host's writer and "agent writefix" refuse the same path.
	if err := hostWriteAs(context.Background(), w.root, target, os.Getuid(), os.Getgid(), []byte("x")); err == nil {
		t.Fatal("hostWriteAs followed a directory link out of the site")
	}
	if os.Getuid() != 0 {
		if err := WriteFix(w.root, target, []byte("x")); err == nil {
			t.Fatal("writefix followed a directory link out of the site")
		}
	}
	if read(t, filepath.Join(outside, "orders.php")) != "<?php echo 1;\n" {
		t.Fatal("a file outside the site was written")
	}
}

// The rollback record of a fix is saved before the first byte is written,
// and a write that fails part way leaves the original in place (S-35).
func TestFailedFixWriteIsRestored(t *testing.T) {
	w := newWired(t, "linux", ordersSite, fixSites())
	path := filepath.Join(w.root, "orders.php")
	original := read(t, path)
	w.hit(t, "/orders.php", 1)
	d := w.draft(t, t0.Add(2*time.Second))
	w.answer(t, d.ID, "param.masked.diff", t0.Add(3*time.Second))
	c := w.one(t, RuleFix)

	saved := false
	fails := 1
	w.writeFail = func(_, path string, data []byte) error {
		if b, err := os.ReadFile(filepath.Join(w.dir, FileCases)); err == nil && strings.Contains(string(b), `"fix_writes"`) {
			saved = true
		}
		if fails == 0 {
			return nil
		}
		fails--
		// Half the new content is on disk when the write stops.
		os.WriteFile(path, data[:len(data)/2], 0o644)
		return errors.New("no space left on device")
	}
	if err := w.tap(c.ID, "apply_fix", t0.Add(4*time.Second)); err == nil {
		t.Fatal("a failed write was reported as applied")
	}
	if !saved {
		t.Fatal("the rollback record was not saved before the write")
	}
	if read(t, path) != original {
		t.Fatal("a failed write left the page changed")
	}
	if len(w.a.st.FixWrites) != 0 || w.a.extras[c.ID].Fix.Applied != nil {
		t.Fatal("a restored write left a record behind")
	}

	// The write fails and the original cannot be put back at once: the
	// record stays, is saved, and the rollback watch puts it back.
	fails = 3
	if err := w.tap(c.ID, "apply_fix", t0.Add(5*time.Second)); !errors.Is(err, codefix.ErrNotRestored) {
		t.Fatalf("err %v", err)
	}
	if read(t, path) == original || len(w.a.st.FixWrites) != 1 {
		t.Fatalf("records %d", len(w.a.st.FixWrites))
	}
	if err := w.a.Save(); err != nil {
		t.Fatal(err)
	}
	if err := w.a.Close(); err != nil {
		t.Fatal(err)
	}
	again := w.open()
	again.env.WriteAs = w.a.env.WriteAs
	fails = 0
	again.watchFixes(context.Background(), t0.Add(time.Minute))
	if read(t, path) != original || len(again.st.FixWrites) != 0 {
		t.Fatal("the rollback watch did not put the original back after a restart")
	}
	if got, _ := again.book.Get(c.ID); got.State != cases.NeedsHelp {
		t.Fatalf("the fix case is %s", got.State)
	}
}
