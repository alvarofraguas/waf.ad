//go:build unix

package posture

import (
	"errors"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

func stateOf(t *testing.T, path string) PermState {
	t.Helper()
	info, err := os.Lstat(path)
	if err != nil {
		t.Fatal(err)
	}
	return statFacts(path, info).state()
}

func mkdirMode(t *testing.T, path string, mode os.FileMode) {
	t.Helper()
	if err := os.MkdirAll(path, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, mode); err != nil {
		t.Fatal(err)
	}
}

func writeMode(t *testing.T, path, content string, mode os.FileMode) {
	t.Helper()
	if err := os.WriteFile(path, []byte(content), mode); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, mode); err != nil {
		t.Fatal(err)
	}
}

// The path of a permission plan becomes a link to something outside the
// site between the check and the change. The canary has the very state the
// plan recorded, so a change that followed the link would pass every
// check; it keeps its mode and owner.
func TestPostureChmodDoesNotFollow(t *testing.T) {
	for _, rooted := range []bool{true, false} {
		for _, stage := range []string{"open", "opened"} {
			root, out := filepath.Join(t.TempDir(), "site"), t.TempDir()
			storage, canary := filepath.Join(root, "storage"), filepath.Join(out, "canary")
			mkdirMode(t, storage, 0o777)
			mkdirMode(t, canary, 0o777)
			prior := stateOf(t, storage)
			if prior != stateOf(t, canary) {
				t.Fatal("fixture: the canary does not have the recorded state")
			}
			next := prior
			next.Mode &^= 0o002
			p := Plan{Type: PlanPerm, Risk: RiskAuto, Perm: &PermChange{Path: storage, Prior: prior, New: next}}

			a := Applier{swap: func(s, path string) {
				if s != stage || path != storage {
					return
				}
				if err := os.Rename(storage, storage+".real"); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink(canary, storage); err != nil {
					t.Fatal(err)
				}
			}}
			if rooted {
				a.Root = root
			}
			err := a.Apply(p)
			if got := stateOf(t, canary); got != prior {
				t.Fatalf("rooted %v, swap at %s: the directory outside the site was changed to %+v", rooted, stage, got)
			}
			real := stateOf(t, storage+".real")
			switch stage {
			case "open":
				// The link is what the open finds: refused, nothing changed.
				if !errors.Is(err, ErrChanged) || real != prior {
					t.Fatalf("rooted %v: apply through a link: %v, the site's directory is %+v", rooted, err, real)
				}
			case "opened":
				// The descriptor is the directory that was checked.
				if err != nil || real != next {
					t.Fatalf("rooted %v: apply on the descriptor: %v, the site's directory is %+v", rooted, err, real)
				}
			}
		}
	}

	// The directory of the path becomes a link out of the site. With the
	// site root set, the open does not leave it.
	root, out := filepath.Join(t.TempDir(), "site"), t.TempDir()
	mkdirMode(t, filepath.Join(root, "app"), 0o755)
	page, canary := filepath.Join(root, "app", "index.php"), filepath.Join(out, "index.php")
	writeMode(t, page, "<?php\n", 0o666)
	writeMode(t, canary, "outside the site\n", 0o666)
	prior := stateOf(t, page)
	next := prior
	next.Mode &^= 0o002
	p := Plan{Type: PlanPerm, Risk: RiskAuto, Perm: &PermChange{Path: page, Prior: prior, New: next}}
	a := Applier{Root: root, swap: func(s, _ string) {
		if s != "open" {
			return
		}
		os.Rename(filepath.Join(root, "app"), filepath.Join(root, "app.real"))
		if err := os.Symlink(out, filepath.Join(root, "app")); err != nil {
			t.Fatal(err)
		}
	}}
	if err := a.Apply(p); !errors.Is(err, ErrChanged) {
		t.Fatalf("apply through a directory linked out of the site: %v", err)
	}
	if got := stateOf(t, canary); got != prior {
		t.Fatalf("the file outside the site was changed to %+v", got)
	}
}

// An edit plan for a file under the site: the file becomes a link to a
// file outside it that holds the very bytes the plan recorded. The file
// outside is not written.
func TestPostureEditDoesNotFollow(t *testing.T) {
	const before, after = "display_errors = On\n", "display_errors = Off\n"
	for _, rooted := range []bool{true, false} {
		root, out := filepath.Join(t.TempDir(), "site"), t.TempDir()
		mkdirMode(t, root, 0o755)
		ini, canary := filepath.Join(root, ".user.ini"), filepath.Join(out, "canary.ini")
		writeMode(t, ini, before, 0o644)
		writeMode(t, canary, before, 0o644)
		p := Plan{Type: PlanEdit, Risk: RiskApprove, Edit: &ConfigEdit{File: ini, LineNo: 1, Line: "display_errors = On",
			Replacement: "display_errors = Off", SHA256: sum([]byte(before)), AfterSHA256: sum([]byte(after))}}
		a := Applier{swap: func(s, _ string) {
			if s != "open" {
				return
			}
			os.Remove(ini)
			if err := os.Symlink(canary, ini); err != nil {
				t.Fatal(err)
			}
		}}
		if rooted {
			a.Root = root
		}
		if err := a.Apply(p); !errors.Is(err, ErrChanged) {
			t.Fatalf("rooted %v: edit through a link: %v", rooted, err)
		}
		if got, _ := os.ReadFile(canary); string(got) != before {
			t.Fatalf("rooted %v: the file outside the site was written: %q", rooted, got)
		}
		// A FIFO in the file's place does not hold the caller.
		os.Remove(ini)
		if err := syscall.Mkfifo(ini, 0o644); err != nil {
			t.Skip("no FIFO here")
		}
		done := make(chan error, 1)
		go func() { done <- (Applier{Root: a.Root}).Apply(p) }()
		select {
		case err := <-done:
			if !errors.Is(err, ErrChanged) {
				t.Fatalf("rooted %v: edit of a FIFO: %v", rooted, err)
			}
		case <-time.After(2 * time.Second):
			t.Fatalf("rooted %v: a FIFO held the edit", rooted)
		}
	}
}

// Files the scanner opens become FIFOs after the walk saw regular files,
// and FIFOs with those names are there from the start. One scan returns.
func TestWalkersSkipFIFO(t *testing.T) {
	root := filepath.Join(t.TempDir(), "site")
	mkdirMode(t, filepath.Join(root, "static"), 0o755)
	mkdirMode(t, filepath.Join(root, "early"), 0o755)
	opened := []string{"key.pem", "config.php", ".env", ".htaccess"}
	for _, name := range opened {
		writeMode(t, filepath.Join(root, name), "setting = 1\n", 0o644)
		if err := syscall.Mkfifo(filepath.Join(root, "early", name), 0o644); err != nil {
			t.Skip("no FIFO here")
		}
	}
	if err := syscall.Mkfifo(filepath.Join(root, "early", "index.php"), 0o644); err != nil {
		t.Fatal(err)
	}
	writeMode(t, filepath.Join(root, "static", "index.php"), "<?php\n", 0o644)
	swapped := map[string]bool{}
	beforeOpen = func(path string) {
		if filepath.Dir(path) != root || swapped[path] {
			return
		}
		swapped[path] = true
		os.Remove(path)
		if err := syscall.Mkfifo(path, 0o644); err != nil {
			t.Error(err)
		}
	}
	t.Cleanup(func() { beforeOpen = nil })
	done := make(chan error, 1)
	go func() {
		_, err := Scan(Target{Site: "shop", Root: root})
		done <- err
	}()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("a FIFO held the scan")
	}
	for _, name := range opened {
		if !swapped[filepath.Join(root, name)] {
			t.Errorf("%s was never opened by the scan; the test does not cover it", name)
		}
	}
}

// A directory of the site becomes a link out of it while the scan runs:
// nothing outside the site is read into the report.
func TestScanStaysUnderTheRoot(t *testing.T) {
	root, out := filepath.Join(t.TempDir(), "site"), t.TempDir()
	mkdirMode(t, filepath.Join(root, "conf"), 0o755)
	writeMode(t, filepath.Join(out, "id_rsa"), "outside\n", 0o666)
	writeMode(t, filepath.Join(out, "key.pem"), "outside\n", 0o666)
	if err := os.Symlink(out, filepath.Join(root, "away")); err != nil {
		t.Skip("no symbolic links here")
	}
	r, err := Scan(Target{Site: "shop", Root: root})
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range r.Findings {
		if filepath.Dir(f.Path) == filepath.Join(root, "away") {
			t.Fatalf("a finding for a file outside the site: %+v", f)
		}
	}
	if sniffPEMIn(root, filepath.Join(root, "away", "key.pem")) != "" {
		t.Fatal("a file outside the site was opened")
	}
}
