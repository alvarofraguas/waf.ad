//go:build unix

package agent

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"web-edge-agent/internal/agent/wire"
	cases "web-edge-agent/internal/case"
)

// onSwap runs do once, at the named point between a check and the use of
// the path, as the site's account would in that window.
func onSwap(t *testing.T, stage string, do func()) {
	t.Helper()
	swapHook = func(s, _ string) {
		if s == stage {
			swapHook = nil
			do()
		}
	}
	t.Cleanup(func() { swapHook = nil })
}

// canaryFile is a file outside every site. same reports that nothing about
// it changed.
type canaryFile struct {
	path, content string
	info          os.FileInfo
}

func newCanary(t *testing.T, name, content string, mode os.FileMode) *canaryFile {
	t.Helper()
	path := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(path, []byte(content), mode); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, mode); err != nil {
		t.Fatal(err)
	}
	info, err := os.Lstat(path)
	if err != nil {
		t.Fatal(err)
	}
	return &canaryFile{path: path, content: content, info: info}
}

func (c *canaryFile) same(t *testing.T) {
	t.Helper()
	now, err := os.Lstat(c.path)
	if err != nil {
		t.Fatalf("the file outside the site is gone: %v", err)
	}
	got, _ := os.ReadFile(c.path)
	u, g := fileOwner(c.info)
	nu, ng := fileOwner(now)
	if string(got) != c.content || now.Mode() != c.info.Mode() || u != nu || g != ng || !os.SameFile(c.info, now) {
		t.Fatalf("the file outside the site was touched: mode %v (was %v), owner %d:%d (was %d:%d), content %q",
			now.Mode(), c.info.Mode(), nu, ng, u, g, got)
	}
}

func quarantined(t *testing.T, c *containFixture) []string {
	t.Helper()
	entries, err := os.ReadDir(filepath.Join(c.dir, DirQuarantine))
	if err != nil && !os.IsNotExist(err) {
		t.Fatal(err)
	}
	var names []string
	for _, e := range entries {
		names = append(names, e.Name())
	}
	return names
}

// The directory of the file becomes a link to a directory outside the site
// after the path was checked by name. Nothing outside the site is moved.
func TestQuarantineParentSwap(t *testing.T) {
	ctx := context.Background()
	const content = "<?php /* fixture: a new script under the site */ ?>\n"

	c := newContain(t, "linux", arm(RuleNewScript, cases.Quarantine))
	path := c.script(t, "uploads/new.php", content, 0o644)
	canary := newCanary(t, "new.php", "outside the site", 0o640)
	uploads := filepath.Dir(path)
	onSwap(t, "quarantine", func() {
		if err := os.Rename(uploads, uploads+".real"); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(filepath.Dir(canary.path), uploads); err != nil {
			t.Fatal(err)
		}
	})
	c.a.Signal(ctx, newScript(path), t0)
	canary.same(t)
	if got := quarantined(t, c); len(got) != 0 {
		t.Fatalf("something was moved into quarantine: %v", got)
	}
	list := c.byAction(cases.Quarantine)
	if len(list) != 1 || list[0].State != cases.NeedsHelp {
		t.Fatalf("the quarantine did not fail: %+v", list)
	}
	if got, err := os.ReadFile(filepath.Join(uploads+".real", "new.php")); err != nil || string(got) != content {
		t.Fatalf("the site's own file: %q, %v", got, err)
	}

	// The same swap after the directory was opened: the rename names the
	// directory by its descriptor, so the site's file is the one that is
	// moved, and the file outside stays.
	c = newContain(t, "linux", arm(RuleNewScript, cases.Quarantine))
	path = c.script(t, "uploads/new.php", content, 0o644)
	uploads = filepath.Dir(path)
	onSwap(t, "quarantine-move", func() {
		if err := os.Rename(uploads, uploads+".real"); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(filepath.Dir(canary.path), uploads); err != nil {
			t.Fatal(err)
		}
	})
	c.a.Signal(ctx, newScript(path), t0)
	canary.same(t)
	list = c.byAction(cases.Quarantine)
	if len(list) != 1 || list[0].State != cases.Contained {
		t.Fatalf("quarantine by descriptor: %+v", list)
	}
	k := c.a.extras[list[0].ID].Contain
	if k == nil || k.SHA256 != hashOf(content) {
		t.Fatalf("what was quarantined is not the site's file: %+v", k)
	}
	if _, err := os.Lstat(filepath.Join(uploads+".real", "new.php")); !os.IsNotExist(err) {
		t.Fatalf("the site's file was not moved: %v", err)
	}

	// The file itself becomes a link out of the site, or a FIFO, between
	// the check by name and the open.
	for name, put := range map[string]func(string){
		"link": func(p string) { os.Symlink(canary.path, p) },
		"fifo": func(p string) { mkfifo(t, p) },
	} {
		c = newContain(t, "linux", arm(RuleNewScript, cases.Quarantine))
		path = c.script(t, "uploads/new.php", content, 0o644)
		onSwap(t, "quarantine", func() {
			os.Remove(path)
			put(path)
		})
		done := make(chan struct{})
		go func() { c.a.Signal(ctx, newScript(path), t0); close(done) }()
		select {
		case <-done:
		case <-time.After(2 * time.Second):
			t.Fatalf("%s: the quarantine did not return", name)
		}
		canary.same(t)
		if got := quarantined(t, c); len(got) != 0 {
			t.Fatalf("%s: something was moved into quarantine: %v", name, got)
		}
		if list := c.byAction(cases.Quarantine); len(list) != 1 || list[0].State != cases.NeedsHelp {
			t.Fatalf("%s: the quarantine did not fail: %+v", name, list)
		}
	}
}

// The restored path becomes a link to a file outside the site right after
// the move back, where the mode and the owner used to be set by name.
func TestRestoreChmodDoesNotFollow(t *testing.T) {
	ctx := context.Background()
	const content = "<?php /* fixture: a new script under the site */ ?>\n"
	// The mode the site's account chose for its file is not the canary's.
	canary := newCanary(t, "shadow", "outside the site", 0o600)

	c := newContain(t, "linux", arm(RuleNewScript, cases.Quarantine))
	path := c.script(t, "uploads/new.php", content, 0o666)
	c.a.Signal(ctx, newScript(path), t0)
	list := c.byAction(cases.Quarantine)
	if len(list) != 1 || list[0].State != cases.Contained {
		t.Fatalf("quarantine: %+v", list)
	}
	id := list[0].ID
	if k := c.a.extras[id].Contain; k.Mode != 0o666 {
		t.Fatalf("recorded mode %o", k.Mode)
	}
	onSwap(t, "restored", func() {
		if err := os.Remove(path); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(canary.path, path); err != nil {
			t.Fatal(err)
		}
	})
	if err := c.tap(id, "restore_file", t0.Add(time.Minute)); err == nil {
		t.Fatal("restore reported a link as the restored file")
	}
	canary.same(t)
	if kept, _ := c.a.Book().Get(id); kept.State != cases.Contained {
		t.Fatalf("a failed restore moved the case to %s", kept.State)
	}

	// A link at the original path before the move is an entry that is
	// there: it is not replaced and not followed.
	c = newContain(t, "linux", arm(RuleNewScript, cases.Quarantine))
	path = c.script(t, "uploads/new.php", content, 0o666)
	c.a.Signal(ctx, newScript(path), t0)
	id = c.byAction(cases.Quarantine)[0].ID
	onSwap(t, "restore", func() {
		if err := os.Symlink(canary.path, path); err != nil {
			t.Fatal(err)
		}
	})
	if err := c.tap(id, "restore_file", t0.Add(time.Minute)); err == nil {
		t.Fatal("restore went through a link at the original path")
	}
	canary.same(t)
	if got := quarantined(t, c); len(got) != 1 {
		t.Fatalf("the quarantined file after a refused restore: %v", got)
	}
	if info, err := os.Stat(filepath.Join(c.dir, DirQuarantine, got0(quarantined(t, c)))); err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("the quarantined file after a refused restore: %v, %v", info, err)
	}

	// The directory becomes a link out of the site before the move back.
	c = newContain(t, "linux", arm(RuleNewScript, cases.Quarantine))
	path = c.script(t, "uploads/new.php", content, 0o666)
	c.a.Signal(ctx, newScript(path), t0)
	id = c.byAction(cases.Quarantine)[0].ID
	uploads, away := filepath.Dir(path), t.TempDir()
	onSwap(t, "restore", func() {
		if err := os.Rename(uploads, uploads+".real"); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(away, uploads); err != nil {
			t.Fatal(err)
		}
	})
	if err := c.tap(id, "restore_file", t0.Add(time.Minute)); err == nil {
		t.Fatal("restore wrote through a directory linked out of the site")
	}
	if entries, _ := os.ReadDir(away); len(entries) != 0 {
		t.Fatalf("a file was put outside the site: %v", entries)
	}
	if got := quarantined(t, c); len(got) != 1 {
		t.Fatalf("the quarantined file after a refused restore: %v", got)
	}
}

func got0(names []string) string {
	if len(names) == 0 {
		return ""
	}
	return names[0]
}

// The page a case points at becomes a link to a file outside the site
// after the path was checked. No draft is made and no byte of that file
// reaches the notifier.
func TestFixCandidateDoesNotFollow(t *testing.T) {
	orders, err := os.ReadFile(filepath.Join("testdata", "codefix", "orders.php"))
	if err != nil {
		t.Fatal(err)
	}
	const marker = "canary-7f3a9c51-outside-the-site"
	for name, content := range map[string]string{
		// The approved content itself: the hash gate would let it through.
		"approved content": string(orders),
		"other content":    "<?php $k = '" + marker + "';\n",
	} {
		w := newWired(t, "linux", ordersSite, fixSites())
		path := filepath.Join(w.root, "orders.php")
		canary := newCanary(t, "outside.php", content, 0o600)
		swapped := false
		onSwap(t, "fix-candidate", func() {
			swapped = true
			if err := os.Remove(path); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(canary.path, path); err != nil {
				t.Fatal(err)
			}
		})
		w.hit(t, "/orders.php?id=1%20or%201", 1)
		w.a.Flush(t0.Add(2 * time.Second))
		if !swapped {
			t.Fatalf("%s: the page was never a candidate", name)
		}
		if len(w.a.st.Drafts) != 0 || len(sentOf[wire.Draft](t, w)) != 0 {
			t.Fatalf("%s: a draft was made from a file outside the site", name)
		}
		for _, line := range w.link.lines {
			if bytes.Contains(line, []byte(marker)) {
				t.Fatalf("%s: bytes of a file outside the site reached the wire", name)
			}
		}
		if len(w.rule(RuleFix)) != 0 || len(w.rule(RuleFixRefused)) != 0 {
			t.Fatalf("%s: a case was opened for a file outside the site", name)
		}
		canary.same(t)
	}

	// A FIFO in the page's place does not hold the agent.
	w := newWired(t, "linux", ordersSite, fixSites())
	path := filepath.Join(w.root, "orders.php")
	onSwap(t, "fix-candidate", func() {
		os.Remove(path)
		mkfifo(t, path)
	})
	done := make(chan struct{})
	go func() {
		w.hit(t, "/orders.php?id=1%20or%201", 1)
		w.a.Flush(t0.Add(2 * time.Second))
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("a FIFO in the page's place held the agent")
	}
	if len(w.a.st.Drafts) != 0 {
		t.Fatal("a draft was made from a FIFO")
	}
}

// The quarantine directory is on another file system: the rename fails and
// the file is copied, there and back, with its bytes, mode and owner.
func TestQuarantineAcrossFileSystems(t *testing.T) {
	moveEntry = func(*os.File, string, *os.File, string) error { return syscall.EXDEV }
	t.Cleanup(func() { moveEntry = renameAt })
	ctx := context.Background()
	const content = "<?php /* fixture: a new script under the site */ ?>\n"
	c := newContain(t, "linux", arm(RuleNewScript, cases.Quarantine))
	path := c.script(t, "uploads/new.php", content, 0o755)
	before, _ := os.Lstat(path)
	c.a.Signal(ctx, newScript(path), t0)
	list := c.byAction(cases.Quarantine)
	if len(list) != 1 || list[0].State != cases.Contained {
		t.Fatalf("quarantine by copy: %+v", list)
	}
	if _, err := os.Lstat(path); !os.IsNotExist(err) {
		t.Fatalf("the file is still under the site: %v", err)
	}
	id := list[0].ID
	k := c.a.extras[id].Contain
	stored, err := os.Stat(filepath.Join(c.dir, DirQuarantine, k.Stored))
	if err != nil || stored.Mode().Perm() != 0o600 || k.SHA256 != hashOf(content) || k.Mode != 0o755 {
		t.Fatalf("the quarantined copy: %v, %v, %+v", stored, err, k)
	}

	// A link put at the original path is an entry that is there.
	canary := newCanary(t, "shadow", "outside the site", 0o600)
	if err := os.Symlink(canary.path, path); err != nil {
		t.Fatal(err)
	}
	if err := c.tap(id, "restore_file", t0.Add(time.Minute)); err == nil {
		t.Fatal("restore by copy went through a link")
	}
	canary.same(t)
	os.Remove(path)

	if err := c.tap(id, "restore_file", t0.Add(2*time.Minute)); err != nil {
		t.Fatal(err)
	}
	after, err := os.Lstat(path)
	if err != nil || read(t, path) != content || after.Mode().Perm() != 0o755 {
		t.Fatalf("restored by copy: %v, %v", after, err)
	}
	bu, bg := fileOwner(before)
	if u, g := fileOwner(after); u != bu || g != bg {
		t.Fatalf("restored owner %d:%d, was %d:%d", u, g, bu, bg)
	}
	if got := quarantined(t, c); len(got) != 0 {
		t.Fatalf("the quarantined copy was left behind: %v", got)
	}

	// The file is swapped while it is copied aside: the name is not
	// removed, and nothing stays in quarantine.
	c = newContain(t, "linux", arm(RuleNewScript, cases.Quarantine))
	path = c.script(t, "uploads/new.php", content, 0o644)
	onSwap(t, "quarantine-move", func() {
		os.Remove(path)
		if err := os.WriteFile(path, []byte("another file"), 0o644); err != nil {
			t.Fatal(err)
		}
	})
	c.a.Signal(ctx, newScript(path), t0)
	if got := quarantined(t, c); len(got) != 0 || read(t, path) != "another file" {
		t.Fatalf("after a swap during the copy: quarantine %v, file %q", got, read(t, path))
	}
}
