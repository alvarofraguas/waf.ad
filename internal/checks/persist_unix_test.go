//go:build unix

package checks

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

// The owner of a home directory puts a FIFO, and a link to a device that
// never ends, where the authorized-keys file is. The check returns, reads
// the other files, and names each such file as an item.
func TestKeyFileThatIsNotAFile(t *testing.T) {
	root := t.TempDir()
	writeFile(t, root, "home/ops/.ssh/authorized_keys", "ssh-ed25519 "+wireKey(7)+" ops\n")
	for _, d := range []string{"home/web/.ssh", "home/app/.ssh"} {
		if err := os.MkdirAll(filepath.Join(root, d), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := syscall.Mkfifo(filepath.Join(root, "home/web/.ssh/authorized_keys"), 0o644); err != nil {
		t.Skipf("no FIFO here: %v", err)
	}
	if err := os.Symlink("/dev/zero", filepath.Join(root, "home/app/.ssh/authorized_keys")); err != nil {
		t.Skipf("no link here: %v", err)
	}
	var inv Inventory
	done(t, "the persistence items", func() {
		var err error
		if inv, err = Collect(os.DirFS(root), LinuxLayout); err != nil {
			t.Error(err)
		}
	})
	got := map[string]string{}
	for _, i := range inv {
		got[i.Path] = i.ID
	}
	if len(inv) != 3 || got["home/web/.ssh/authorized_keys"] != IDNotRegular || got["home/app/.ssh/authorized_keys"] != IDNotRegular ||
		got["home/ops/.ssh/authorized_keys"] == "" {
		t.Fatalf("items %+v", inv)
	}
	// Recorded, they are quiet; appearing later, each is one finding.
	if f := run(t, Persistence{Root: os.DirFS(root), Layout: LinuxLayout, Baseline: inv}); len(f) != 0 {
		t.Fatalf("recorded items raised %v", f)
	}
	var one Inventory
	for _, i := range inv {
		if i.ID != IDNotRegular {
			one = append(one, i)
		}
	}
	if f := run(t, Persistence{Root: os.DirFS(root), Layout: LinuxLayout, Baseline: one}); len(f) != 2 {
		t.Fatalf("want two findings, got %v", f)
	}
}
