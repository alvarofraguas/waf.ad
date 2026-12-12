//go:build unix

package agent

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	cases "web-edge-agent/internal/case"
	"web-edge-agent/internal/pack"
)

// code_fixed hashes the files the pack names. The site's account can put a
// FIFO in a named file's place; the release check must not wait on it, and
// must say false rather than hash it (S-22).
func TestCodeFixedSkipsFIFO(t *testing.T) {
	const fixed = "the page, fixed"
	for _, named := range []string{"relative", "absolute"} {
		var page string
		c := newContainAt(t, "linux", func(root string) func(*pack.RulePart, *pack.SitePart) {
			page = filepath.Join(root, "app", "page.php")
			key := "app/page.php"
			if named == "absolute" {
				key = page
			}
			return arm(RuleShell, cases.HoldService, func(s *pack.SitePart) {
				s.Releases = []cases.Release{cases.CodeFixed}
				s.FileHashes = map[string]string{key: hashOf(fixed)}
			})
		})
		if err := os.MkdirAll(filepath.Dir(page), 0o755); err != nil {
			t.Fatal(err)
		}
		mkfifo(t, page)
		p := c.a.store.Current()
		done := make(chan bool, 1)
		go func() { done <- c.a.releaseTrue(context.Background(), p, cases.CodeFixed, "fixture.service") }()
		select {
		case got := <-done:
			if got {
				t.Fatalf("%s: code_fixed is true for a FIFO", named)
			}
		case <-time.After(3 * time.Second):
			t.Fatalf("%s: a FIFO in a named file's place held the release check", named)
		}
	}
}

// The read behind code_fixed is bounded: a file longer than the bound is
// not hashed and does not satisfy the release (S-22).
func TestCodeFixedBoundedRead(t *testing.T) {
	old := maxHashed
	maxHashed = 8
	t.Cleanup(func() { maxHashed = old })
	const fixed = "the page, fixed"
	c := newContain(t, "linux", arm(RuleShell, cases.HoldService, func(s *pack.SitePart) {
		s.Releases = []cases.Release{cases.CodeFixed}
		s.FileHashes = map[string]string{"app/page.php": hashOf(fixed)}
	}))
	c.script(t, "app/page.php", fixed, 0o644)
	if c.a.releaseTrue(context.Background(), c.a.store.Current(), cases.CodeFixed, "fixture.service") {
		t.Fatal("code_fixed is true for a file longer than the bound")
	}
	maxHashed = old
	if !c.a.releaseTrue(context.Background(), c.a.store.Current(), cases.CodeFixed, "fixture.service") {
		t.Fatal("code_fixed is false for the fixed file inside the bound")
	}
}
