//go:build unix

package agent

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	cases "web-edge-agent/internal/case"
)

// A quarantined file is made the agent's while it is held, so the site's
// account keeps no owner's rights over it; the owner it had comes back on
// restore (S-27). The test does not run as root, so the hold is seen by
// its call and the owner by the record.
func TestQuarantineHoldsTheFileAsTheAgent(t *testing.T) {
	var held []string
	holdQuarantined = func(path string) (string, error) {
		held = append(held, path)
		return holdFile(path)
	}
	t.Cleanup(func() { holdQuarantined = holdFile })
	ctx := context.Background()
	const content = "<?php /* fixture: a new script under the site */ ?>\n"
	c := newContain(t, "linux", arm(RuleNewScript, cases.Quarantine))
	path := c.script(t, "uploads/new.php", content, 0o644)
	before, _ := os.Lstat(path)
	c.a.Signal(ctx, newScript(path), t0)
	list := c.byAction(cases.Quarantine)
	if len(list) != 1 || list[0].State != cases.Contained {
		t.Fatalf("quarantine: %+v", list)
	}
	k := c.a.extras[list[0].ID].Contain
	stored := filepath.Join(c.dir, DirQuarantine, k.Stored)
	if len(held) != 1 || held[0] != stored {
		t.Fatalf("the held file was not made the agent's: %v", held)
	}
	if u, g := fileOwner(before); k.UID != u || k.GID != g {
		t.Fatalf("the record holds owner %d:%d, the file had %d:%d", k.UID, k.GID, u, g)
	}
	if err := c.tap(list[0].ID, "restore_file", t0.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	after, err := os.Lstat(path)
	if err != nil || read(t, path) != content {
		t.Fatalf("restored: %v", err)
	}
	if u, g := fileOwner(after); u != k.UID || g != k.GID {
		t.Fatalf("restored owner %d:%d, want %d:%d", u, g, k.UID, k.GID)
	}
}

// Restore never replaces a file put at the original path after it looked:
// the move does not overwrite, and the quarantined file stays held (S-27).
func TestRestoreDoesNotOverwrite(t *testing.T) {
	ctx := context.Background()
	const content = "<?php /* fixture: a new script under the site */ ?>\n"
	c := newContain(t, "linux", arm(RuleNewScript, cases.Quarantine))
	path := c.script(t, "uploads/new.php", content, 0o644)
	c.a.Signal(ctx, newScript(path), t0)
	list := c.byAction(cases.Quarantine)
	if len(list) != 1 || list[0].State != cases.Contained {
		t.Fatalf("quarantine: %+v", list)
	}
	k := c.a.extras[list[0].ID].Contain
	stored := filepath.Join(c.dir, DirQuarantine, k.Stored)
	const other = "a file put there after the look"
	onSwap(t, "restore-move", func() {
		if err := os.WriteFile(path, []byte(other), 0o644); err != nil {
			t.Fatal(err)
		}
	})
	if err := c.tap(list[0].ID, "restore_file", t0.Add(time.Minute)); err == nil {
		t.Fatal("restore replaced a file at the original path")
	}
	if read(t, path) != other {
		t.Fatal("the file at the original path was overwritten")
	}
	info, err := os.Lstat(stored)
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("the quarantined file did not stay held: %v %v", info, err)
	}
	// The path is free again: restore goes through.
	os.Remove(path)
	if err := c.tap(list[0].ID, "restore_file", t0.Add(2*time.Minute)); err != nil {
		t.Fatal(err)
	}
	if read(t, path) != content {
		t.Fatal("the restored file is not the original")
	}
}
