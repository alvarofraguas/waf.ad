//go:build unix

package posture

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

// An ACL plan reaches its path as every plan does: through the site root,
// on a handle. A directory of the site swapped for a link out of it stops
// the plan before any list is read or written, and the list is never read
// or written by name (S-28). Lists exist on Windows only; here the plan
// stops at the open, where by name it went on to the list.
func TestPostureACLDoesNotFollow(t *testing.T) {
	root, out := t.TempDir(), t.TempDir()
	mkdirMode(t, filepath.Join(root, "app"), 0o755)
	page := filepath.Join(root, "app", "web.config")
	writeMode(t, page, "<configuration/>\n", 0o644)
	writeMode(t, filepath.Join(out, "web.config"), "outside the site\n", 0o644)
	p := Plan{Type: PlanACL, Risk: RiskAuto, ACL: &ACLChange{Path: page, Prior: "D:(A;;FA;;;WD)", New: "D:(A;;0x1200a9;;;WD)"}}
	var stages []string
	a := Applier{Root: root, swap: func(s, _ string) {
		stages = append(stages, s)
		if s != "open" {
			return
		}
		os.Rename(filepath.Join(root, "app"), filepath.Join(root, "app.real"))
		if err := os.Symlink(out, filepath.Join(root, "app")); err != nil {
			t.Fatal(err)
		}
	}}
	err := a.Apply(p)
	if err == nil || errors.Is(err, ErrUnsupported) {
		t.Fatalf("an ACL plan through a directory linked out of the site: %v", err)
	}
	if len(stages) == 0 || stages[0] != "open" {
		t.Fatalf("the ACL plan did not open its path through the site root: %v", stages)
	}
}
