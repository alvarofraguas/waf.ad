package posture

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func TestDACLWithoutWrite(t *testing.T) {
	for _, c := range []struct {
		name, in, want string
		sids           map[string]bool
		changed        bool
	}{
		{"everyone full control", "O:BAG:SYD:(A;;FA;;;SY)(A;;FA;;;WD)", "D:(A;;FA;;;SY)(A;;0x1200a9;;;WD)", broadSIDs, true},
		{"users modify by number", "D:PAI(A;OICI;FA;;;BA)(A;OICI;0x1301bf;;;BU)", "D:PAI(A;OICI;FA;;;BA)(A;OICI;0x1200a9;;;BU)", broadSIDs, true},
		{"write only is dropped", "D:(A;;FA;;;BA)(A;;0x116;;;S-1-1-0)", "D:(A;;FA;;;BA)", broadSIDs, true},
		{"generic all", "D:(A;;GA;;;AU)", "D:(A;;0x1200a9;;;AU)", broadSIDs, true},
		{"inherited entry protects the acl", "D:AI(A;ID;FA;;;SY)(A;OICIID;0x1301bf;;;BU)", "D:PAI(A;;FA;;;SY)(A;OICI;0x1200a9;;;BU)", broadSIDs, true},
		{"read and execute stays", "D:(A;;FA;;;BA)(A;;0x1200a9;;;BU)", "", broadSIDs, false},
		{"inherit-only does not apply here", "D:(A;OICIIO;GA;;;WD)", "", broadSIDs, false},
		{"deny entry is kept", "D:(D;;FA;;;WD)(A;;FR;;;WD)", "", broadSIDs, false},
		{"web account", "D:(A;;FA;;;BA)(A;;0x1301bf;;;IS)(A;;FA;;;WD)", "D:(A;;FA;;;BA)(A;;0x1200a9;;;IS)(A;;FA;;;WD)", map[string]bool{"IS": true}, true},
		{"sacl after", "D:(A;;FA;;;WD)S:(AU;SA;FA;;;WD)", "D:(A;;0x1200a9;;;WD)", broadSIDs, true},
	} {
		d, ok := parseDACL(c.in)
		if !ok {
			t.Errorf("%s: not parsed", c.name)
			continue
		}
		nd, changed := d.withoutWrite(c.sids)
		if changed != c.changed {
			t.Errorf("%s: changed %v", c.name, changed)
			continue
		}
		if changed && nd.String() != c.want {
			t.Errorf("%s: %s, want %s", c.name, nd, c.want)
		}
		if changed {
			if _, again := nd.withoutWrite(c.sids); again {
				t.Errorf("%s: the result still grants write", c.name)
			}
		}
	}
	for _, bad := range []string{"O:BAG:SY", "D:(A;;FA;;;WD", "D:(A;;FA)"} {
		if _, ok := parseDACL(bad); ok {
			t.Errorf("%q was parsed", bad)
		}
	}
}

func TestDACLNormAndExplicit(t *testing.T) {
	a, _ := parseDACL("O:BAG:SYD:AI(A;;FA;;;ba)(A;ID;0x1200a9;;;BU)")
	b, _ := parseDACL("D:(A;;0x1f01ff;;;BA)(A;ID;FRFX;;;BU)")
	if a.norm() != b.norm() {
		t.Errorf("same access compares different:\n%s\n%s", a.norm(), b.norm())
	}
	c, _ := parseDACL("D:P(A;;FA;;;BA)(A;ID;FRFX;;;BU)")
	if a.norm() == c.norm() {
		t.Error("a protected ACL compares equal to an unprotected one")
	}
	if got := a.explicit().String(); got != "D:AI(A;;FA;;;ba)" {
		t.Errorf("explicit entries: %s", got)
	}
}

func TestACLPlanUndoAndHost(t *testing.T) {
	x := filepath.Join(t.TempDir(), "x")
	if err := os.WriteFile(x, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	p := Plan{Type: PlanACL, Risk: RiskAuto, ACL: &ACLChange{Path: x, Prior: "D:(A;;FA;;;WD)", New: "D:(A;;0x1200a9;;;WD)"}}.sealed()
	if p.Risk != RiskAuto || p.Undo().ACL.New != p.ACL.Prior || p.Undo().ACL.Prior != p.ACL.New {
		t.Errorf("plan %+v", p)
	}
	if runtime.GOOS != "windows" {
		if err := (Applier{}).Apply(p); !errors.Is(err, ErrUnsupported) {
			t.Errorf("acl plan off Windows: %v", err)
		}
	}
	if err := (Applier{}).Apply(Plan{Type: PlanACL, ACL: &ACLChange{Path: "x", Prior: "nonsense", New: "D:"}}); err == nil {
		t.Error("a plan that is not SDDL was applied")
	}
}
