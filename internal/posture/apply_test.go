package posture

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

// edgeSet is a stand-in front door: the set of rules in force.
type edgeSet map[string]bool

func (s edgeSet) apply(e EdgeFix) error {
	remove := e.Remove
	e.Remove = false
	k := fmt.Sprint(e)
	if remove {
		if !s[k] {
			return errors.New("rule not in force")
		}
		delete(s, k)
		return nil
	}
	s[k] = true
	return nil
}

// ownGroup returns a group of this process other than not, so a test can
// really change a file's group. ok is false when there is none.
func ownGroup(not uint32) (uint32, bool) {
	gs, _ := os.Getgroups()
	for _, g := range gs {
		if uint32(g) != not && g > 0 {
			return uint32(g), true
		}
	}
	return 0, false
}

// TestApplyThenUndoRestores applies every plan of every fixture and then
// its undo. After the undo the tree is byte- and mode-identical, the owner
// and group are back, the front door holds no rule, and every edit reloaded
// its service once each way.
func TestApplyThenUndoRestores(t *testing.T) {
	probe := fixture(t, "node")
	info, err := os.Stat(probe)
	if err != nil {
		t.Fatal(err)
	}
	fileGID := statFacts("", info).gid
	realGroup := false
	if g, ok := ownGroup(fileGID); ok {
		old := webGID
		webGID, realGroup = g, true
		defer func() { webGID = old }()
	}
	types := map[PlanType]int{}
	groupChanges := 0
	for _, st := range stacks {
		root, r := scan(t, st)
		for _, f := range r.Findings {
			for _, p := range f.Plans {
				if p.Perm != nil && p.Perm.Prior.GID != p.Perm.New.GID {
					if !realGroup {
						continue
					}
					groupChanges++
				}
				edge := edgeSet{}
				var reloads []string
				a := Applier{Edge: edge.apply, Reload: func(s string) error { reloads = append(reloads, s); return nil }}
				before := snapshot(t, root)
				owners := ownersOf(t, root)
				if err := a.Apply(p); err != nil {
					t.Fatalf("%s: apply: %v", f.Key, err)
				}
				switch {
				case p.Edge != nil:
					if len(edge) != 1 {
						t.Errorf("%s: front door holds %d rules", f.Key, len(edge))
					}
				case p.Perm != nil:
					info, _ := os.Lstat(p.Perm.Path)
					if got := statFacts("", info).state(); got != p.Perm.New {
						t.Errorf("%s: state %+v, want %+v", f.Key, got, p.Perm.New)
					}
				case p.Edit != nil:
					data, _ := os.ReadFile(p.Edit.File)
					lines := strings.Split(string(data), "\n")
					if lines[p.Edit.LineNo-1] != p.Edit.Replacement || sum(data) != p.Edit.AfterSHA256 {
						t.Errorf("%s: the line was not replaced", f.Key)
					}
					if snapshot(t, root) == before && strings.HasPrefix(p.Edit.File, root) {
						t.Errorf("%s: apply changed nothing", f.Key)
					}
					// A second apply finds a different file and stops.
					if err := a.Apply(p); !errors.Is(err, ErrChanged) {
						t.Errorf("%s: second apply: %v", f.Key, err)
					}
				}
				if err := a.Apply(p.Undo()); err != nil {
					t.Fatalf("%s: undo: %v", f.Key, err)
				}
				if snapshot(t, root) != before {
					t.Errorf("%s: undo did not restore bytes and modes", f.Key)
				}
				if !reflect.DeepEqual(owners, ownersOf(t, root)) {
					t.Errorf("%s: undo did not restore owners", f.Key)
				}
				if len(edge) != 0 {
					t.Errorf("%s: undo left a front-door rule", f.Key)
				}
				// An .htaccess names no service: Apache reads it per request.
				if p.Edit != nil {
					want := []string{p.Edit.Service, p.Edit.Service}
					if p.Edit.Service == "" {
						want = nil
						if filepath.Base(p.Edit.File) != ".htaccess" {
							t.Errorf("%s: edit names no service", f.Key)
						}
					}
					if !reflect.DeepEqual(reloads, want) {
						t.Errorf("%s: reloads %v, want %v", f.Key, reloads, want)
					}
				}
				if !reflect.DeepEqual(p.Undo().Undo(), p) {
					t.Errorf("%s: undo of undo is not the plan", f.Key)
				}
				types[p.Type]++
			}
		}
	}
	if types[PlanEdge] < 30 || types[PlanPerm] < 8 || types[PlanEdit] < 14 {
		t.Fatalf("plans applied: %v", types)
	}
	if realGroup && groupChanges == 0 {
		t.Fatal("no group change was applied")
	}
	t.Logf("plans applied and undone: %v, of them %d real group changes", types, groupChanges)
}

func ownersOf(t *testing.T, root string) map[string][2]uint32 {
	t.Helper()
	out := map[string][2]uint32{}
	filepath.Walk(root, func(p string, info os.FileInfo, err error) error {
		if err == nil {
			ff := statFacts("", info)
			out[p] = [2]uint32{ff.uid, ff.gid}
		}
		return nil
	})
	return out
}

func editPlan(t *testing.T, r Report, what string) Plan {
	t.Helper()
	for _, f := range r.Findings {
		for _, p := range f.Plans {
			if f.What == what && p.Edit != nil {
				return p
			}
		}
	}
	t.Fatalf("no edit plan for %s", what)
	return Plan{}
}

func TestEditRecord(t *testing.T) {
	root, r := scan(t, stacks[0])
	p := editPlan(t, r, "server_tokens")
	e := p.Edit
	conf := filepath.Join(root, "conf", "nginx.conf")
	data, _ := os.ReadFile(conf)
	if e.File != conf || e.SHA256 != sum(data) || e.LineNo != 3 || e.Service != "nginx" ||
		e.Line != "    server_tokens on;  # banner" || e.Replacement != "    server_tokens off;  # banner" {
		t.Fatalf("record %+v", e)
	}
	for what, repl := range map[string]string{
		"autoindex":         "            autoindex off;",
		"ServerTokens":      "ServerTokens Prod",
		"ServerSignature":   "ServerSignature Off",
		"Indexes":           "    Options FollowSymLinks",
		"customErrors":      `    <customErrors mode="RemoteOnly" />`,
		"compilation_debug": `    <compilation debug="false" targetFramework="4.8" />`,
		"directoryBrowse":   `    <directoryBrowse enabled="false" />`,
		"X-Powered-By":      `               xpoweredBy="false" />`,
		"listings":          "      <param-value>false</param-value>",
		"display_errors":    "display_errors = Off",
		"expose_php":        "expose_php = Off",
		"APP_DEBUG":         "APP_DEBUG=false",
		"DEBUG":             "DEBUG = False",
		"NODE_ENV":          "NODE_ENV=production",
	} {
		found := false
		for _, st := range stacks {
			_, r := scan(t, st)
			for _, f := range r.Findings {
				for _, p := range f.Plans {
					if f.What == what && p.Edit != nil && p.Edit.Replacement == repl {
						found = true
						if f.Line != p.Edit.LineNo {
							t.Errorf("%s: finding line %d, edit line %d", what, f.Line, p.Edit.LineNo)
						}
					}
				}
			}
		}
		if !found {
			t.Errorf("no edit to %q for %s", repl, what)
		}
	}
	// The tomcat listing line is on line 11; the same text is on line 15.
	_, tr := scan(t, stacks[3])
	if e := editPlan(t, tr, "listings").Edit; e.LineNo != 11 {
		t.Errorf("listings edit on line %d", e.LineNo)
	}
}

// TestEditRefusesDrift: a file that changed since the record is not edited,
// and an undo on a file that changed since the edit writes nothing.
func TestEditRefusesDrift(t *testing.T) {
	root, r := scan(t, stacks[0])
	p := editPlan(t, r, "server_tokens")
	conf := filepath.Join(root, "conf", "nginx.conf")
	orig, _ := os.ReadFile(conf)
	reloads := 0
	a := Applier{Reload: func(string) error { reloads++; return nil }}

	drift := append(append([]byte{}, orig...), "# touched\n"...)
	os.WriteFile(conf, drift, 0o644)
	if err := a.Apply(p); !errors.Is(err, ErrChanged) {
		t.Fatalf("apply on a changed file: %v", err)
	}
	if got, _ := os.ReadFile(conf); string(got) != string(drift) || reloads != 0 {
		t.Fatal("a changed file was edited or its service reloaded")
	}
	os.WriteFile(conf, orig, 0o644)
	if err := a.Apply(p); err != nil {
		t.Fatal(err)
	}
	edited, _ := os.ReadFile(conf)
	os.WriteFile(conf, append(append([]byte{}, edited...), "# touched\n"...), 0o644)
	if err := a.Apply(p.Undo()); !errors.Is(err, ErrChanged) {
		t.Fatalf("undo on a changed file: %v", err)
	}
	os.WriteFile(conf, edited, 0o644)
	if err := a.Apply(p.Undo()); err != nil {
		t.Fatal(err)
	}
	if got, _ := os.ReadFile(conf); string(got) != string(orig) {
		t.Fatal("undo did not restore the bytes")
	}

	// The right hash with the wrong line number is refused as well.
	bad := p
	e := *p.Edit
	e.LineNo = 4
	bad.Edit = &e
	if err := a.Apply(bad); !errors.Is(err, ErrChanged) {
		t.Fatalf("wrong line: %v", err)
	}
	// No reloader: nothing is written.
	if err := (Applier{}).Apply(p); !errors.Is(err, ErrUnsupported) {
		t.Fatalf("no reloader: %v", err)
	}
	// A failed reload is reported, and the undo still works.
	fail := Applier{Reload: func(string) error { return errors.New("unit failed") }}
	if err := fail.Apply(p); err == nil || !strings.Contains(err.Error(), "was edited") {
		t.Fatalf("failed reload: %v", err)
	}
	if err := a.Apply(p.Undo()); err != nil {
		t.Fatal(err)
	}
	if got, _ := os.ReadFile(conf); string(got) != string(orig) {
		t.Fatal("undo after a failed reload did not restore the bytes")
	}
}

func TestEditKeepsCRLF(t *testing.T) {
	dir := t.TempDir()
	ini := filepath.Join(dir, "php.ini")
	orig := "; x\r\ndisplay_errors = On\r\nlog_errors = On\r\n"
	os.WriteFile(ini, []byte(orig), 0o640)
	r, err := Scan(Target{Root: dir, Configs: []Config{{Kind: ConfigPHP, Path: ini}}})
	if err != nil {
		t.Fatal(err)
	}
	p := editPlan(t, r, "display_errors")
	if err := (Applier{}).Apply(p); err != nil {
		t.Fatal(err)
	}
	if got, _ := os.ReadFile(ini); string(got) != "; x\r\ndisplay_errors = Off\r\nlog_errors = On\r\n" {
		t.Fatalf("edited to %q", got)
	}
	if err := (Applier{}).Apply(p.Undo()); err != nil {
		t.Fatal(err)
	}
	info, _ := os.Stat(ini)
	if got, _ := os.ReadFile(ini); string(got) != orig || !permIs(info.Mode(), 0o640) {
		t.Fatal("undo did not restore bytes and mode")
	}
}

func TestPermRefusesDrift(t *testing.T) {
	root, r := scan(t, stacks[5])
	var p Plan
	for _, f := range r.Findings {
		if f.Kind == KindWorldWritable {
			p = f.Plans[0]
		}
	}
	storage := filepath.Join(root, "storage")
	if p.Perm == nil || p.Perm.Path != storage || p.Perm.Prior.Mode != 0o777 || p.Perm.New.Mode != 0o775 {
		t.Fatalf("plan %+v", p.Perm)
	}
	os.Chmod(storage, 0o757)
	if err := (Applier{}).Apply(p); !errors.Is(err, ErrChanged) {
		t.Fatalf("apply on a changed mode: %v", err)
	}
	if info, _ := os.Stat(storage); !permIs(info.Mode(), 0o757) {
		t.Fatal("a changed path was modified")
	}
	// A symlink put in the path's place is not followed.
	os.Chmod(storage, 0o777)
	os.Rename(storage, storage+".real")
	os.Symlink(storage+".real", storage)
	if err := (Applier{}).Apply(p); !errors.Is(err, ErrChanged) {
		t.Fatalf("apply through a symlink: %v", err)
	}
	if info, _ := os.Stat(storage + ".real"); !permIs(info.Mode(), 0o777) {
		t.Fatal("the link target was modified")
	}
}

func TestApplyRejectsMalformedPlans(t *testing.T) {
	for _, p := range []Plan{
		{},
		{Type: PlanEdge, Perm: &PermChange{}},
		{Type: PlanEdge, Edge: &EdgeFix{}, Perm: &PermChange{}},
		{Type: PlanEdit, Edit: &ConfigEdit{File: "x", LineNo: 0}},
		{Type: PlanEdit, Edit: &ConfigEdit{File: "x", LineNo: 1, Replacement: "a\nb"}},
	} {
		if err := (Applier{Edge: func(EdgeFix) error { return nil }}).Apply(p); err == nil {
			t.Errorf("%+v was applied", p)
		}
	}
	if err := (Applier{}).Apply(Plan{Type: PlanEdge, Edge: &EdgeFix{Op: EdgeDenyPath}}); !errors.Is(err, ErrUnsupported) {
		t.Errorf("edge plan with no front door: %v", err)
	}
}

// TestPlanSurvivesJSON: a plan is recorded as JSON and undone later from the
// record.
func TestPlanSurvivesJSON(t *testing.T) {
	for _, st := range stacks {
		_, r := scan(t, st)
		js, err := json.Marshal(r)
		if err != nil {
			t.Fatal(err)
		}
		var back Report
		if err := json.Unmarshal(js, &back); err != nil {
			t.Fatal(err)
		}
		if !reflect.DeepEqual(r, back) {
			t.Errorf("%s: report changed through JSON", st.name)
		}
	}
	if b, _ := json.Marshal(PermState{Mode: 0o1777}); string(b) != `{"mode":"1777","uid":0,"gid":0}` {
		t.Errorf("mode written as %s", b)
	}
	var m Mode
	if err := json.Unmarshal([]byte(`"99"`), &m); err == nil {
		t.Error("a non-octal mode was read")
	}
}
