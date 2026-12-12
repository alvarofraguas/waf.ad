//go:build unix

package attach

import (
	"context"
	"os"
	"path/filepath"
	"testing"
)

// S-56: the supervisor runs nft and ip as root. A program of that name in a
// directory of PATH is not what runs: only the system directories are
// searched.
func TestExecDoesNotSearchPath(t *testing.T) {
	dir := t.TempDir()
	marker := filepath.Join(dir, "ran")
	tool := "wea-fixture-tool"
	script := "#!/bin/sh\n: > " + marker + "\n"
	if err := os.WriteFile(filepath.Join(dir, tool), []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir)
	err := Exec{}.Run(context.Background(), Command{Argv: []string{tool}})
	if _, serr := os.Stat(marker); serr == nil {
		t.Fatal("a program found through PATH was run")
	}
	if err == nil {
		t.Fatal("a program that is in no system directory did not fail")
	}

	// The lookup itself: the first system directory that holds it.
	sys1, sys2 := filepath.Join(dir, "usr-sbin"), filepath.Join(dir, "sbin")
	for _, d := range []string{sys1, sys2} {
		if err := os.Mkdir(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(sys2, "nft"), []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(sys1, "ip"), []byte("not executable"), 0o644); err != nil {
		t.Fatal(err)
	}
	dirs := []string{sys1, sys2}
	if got, err := lookSystem("nft", dirs); err != nil || got != filepath.Join(sys2, "nft") {
		t.Fatalf("nft: %q, %v", got, err)
	}
	if got, err := lookSystem("ip", dirs); err == nil {
		t.Fatalf("a file that is not executable was taken: %q", got)
	}
	if got, err := lookSystem("/usr/sbin/nft", dirs); err != nil || got != "/usr/sbin/nft" {
		t.Fatalf("an absolute path: %q, %v", got, err)
	}
	if _, err := lookSystem("../nft", dirs); err == nil {
		t.Fatal("a relative path was taken")
	}
}
