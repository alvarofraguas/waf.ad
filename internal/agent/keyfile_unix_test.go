//go:build unix

package agent

import (
	"context"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	cases "web-edge-agent/internal/case"
	"web-edge-agent/internal/checks"
)

// A user of the host puts a FIFO, and a link to a device that never ends,
// where an authorized-keys file is. The scheduled pass returns, the check
// stays on, and each such file is one case.
func TestPersistenceCheckAndAUsersKeyFile(t *testing.T) {
	c := newContain(t, "linux", nil)
	ctx := context.Background()
	for _, user := range []string{"web", "app"} {
		if err := os.MkdirAll(filepath.Join(c.cfg.HostRoot, "home", user, ".ssh"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := syscall.Mkfifo(filepath.Join(c.cfg.HostRoot, "home/web/.ssh/authorized_keys"), 0o644); err != nil {
		t.Skipf("no FIFO here: %v", err)
	}
	if err := os.Symlink("/dev/zero", filepath.Join(c.cfg.HostRoot, "home/app/.ssh/authorized_keys")); err != nil {
		t.Skipf("no link here: %v", err)
	}
	returned := make(chan struct{})
	go func() { defer close(returned); c.a.runChecks(ctx, t0.Add(time.Minute)) }()
	select {
	case <-returned:
	case <-time.After(20 * time.Second):
		t.Fatal("the pass waits on a user's file")
	}
	list := casesByRule(c.a)[checks.RulePersistence]
	if len(list) != 2 || list[0].State != cases.Open || len(casesByRule(c.a)[RuleCheckFailed]) != 0 {
		t.Fatalf("cases %+v", c.a.Book().List())
	}
	// "agent baseline -accept" returns too, and records them.
	n, err := AcceptBaseline(c.dir, c.cfg, c.a.env)
	if err != nil || n != 2 {
		t.Fatalf("accept: %d items, %v", n, err)
	}
}
