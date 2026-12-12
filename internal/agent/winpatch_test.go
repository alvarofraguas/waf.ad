package agent

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"web-edge-agent/internal/agent/wire"
	"web-edge-agent/internal/attach"
	cases "web-edge-agent/internal/case"
	"web-edge-agent/internal/pack"
	"web-edge-agent/internal/telegram"
)

// The fixtures under testdata/windows were written by hand from the layout
// the programs print (winget, systeminfo.exe, expand.exe, sc.exe). The
// package, the publisher and the KB numbers are made up. None was captured
// from a host.

const (
	winPkg     = "Fixture.Tomcat.10"
	winVersion = "10.1.24"
	winKB      = "KB9900010"
)

func winFixture(t testing.TB, name string) string {
	t.Helper()
	return string(fixtureFile(t, filepath.Join("windows", name)))
}

// exitErr is the exit of a program, as the runner reports it.
type exitErr uint32

func (e exitErr) Error() string { return "exit status" }
func (e exitErr) ExitCode() int { return int(e) }

// winHost is an agent on a Windows fixture host. Installs run in place, so
// their result is there for the next pass.
type winHost struct {
	*fixture
	a *Agent
	// exit is what a program's run answers, by program name.
	exit map[string]error
	// after runs when a program was started and did not fail.
	after  func(c attach.Command)
	signed error
}

func (w *winHost) Run(_ context.Context, c attach.Command) error {
	w.host.ran = append(w.host.ran, c)
	err := w.exit[programName(c.Argv[0])]
	if (err == nil || err == exitErr(wusaRebootRequired)) && w.after != nil {
		w.after(c)
	}
	return err
}

// programName is the file name of a program given with a Windows or a
// native path.
func programName(path string) string {
	return path[strings.LastIndexAny(path, `\/`)+1:]
}

// wingetHost makes a Program Files directory that holds the App Installer
// package in the given versions, each with a winget client, and returns the
// environment of a host that has it.
func wingetHost(t testing.TB, versions ...string) func(string) string {
	t.Helper()
	pf := t.TempDir()
	for _, v := range versions {
		dir := filepath.Join(pf, "WindowsApps", appInstallerPrefix+v+appInstallerSuffix)
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "winget.exe"), nil, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	return func(name string) string {
		if name == "ProgramFiles" {
			return pf
		}
		return ""
	}
}

func newWin(t *testing.T, change func(*pack.RulePart, *pack.SitePart)) *winHost {
	t.Helper()
	w := &winHost{fixture: newFixture(t), exit: map[string]error{}}
	w.addPack(5, change)
	env := w.host.env()
	env.GOOS, env.Runner = "windows", w
	env.Getenv = wingetHost(t, "1.24.25200.0")
	env.Background = func(job func()) { job() }
	env.Signed = func(string) error { return w.signed }
	a, err := Open(w.dir, w.cfg, env)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { a.Close() })
	w.a = a
	return w
}

func (w *winHost) ask(argv []string) string { return strings.Join(argv, " ") }

func (w *winHost) patchCases() (patching, help []cases.Case) {
	for _, c := range w.a.Book().List() {
		switch {
		case c.Rule != RulePatch:
		case c.State == cases.Patching:
			patching = append(patching, c)
		case c.State == cases.NeedsHelp:
			help = append(help, c)
		}
	}
	return patching, help
}

func wingetLine(more ...func(*pack.SitePart)) func(*pack.RulePart, *pack.SitePart) {
	return func(r *pack.RulePart, s *pack.SitePart) {
		r.Snapshot = []pack.SnapshotLine{{Product: "fixture-tomcat", FixedVersion: winVersion, Package: winPkg, Installer: pack.InstallerWinget}}
		delete(s.Allowlists, "restart:fixture-runtime")
		for _, m := range more {
			m(s)
		}
	}
}

func msuLine(r *pack.RulePart, s *pack.SitePart) {
	r.Snapshot = []pack.SnapshotLine{{Product: "fixture-framework", FixedVersion: "4.8.9999", Package: winKB, Installer: pack.InstallerMSU}}
	delete(s.Allowlists, "restart:fixture-runtime")
}

func (w *winHost) wingetOld(show string) {
	w.host.outputs[w.ask(wingetListArgv(w.a.env, winPkg))] = winFixture(w.t, "winget-list-old.txt")
	w.host.outputs[w.ask(wingetShowArgv(w.a.env, winPkg, winVersion))] = winFixture(w.t, show)
}

func TestWingetOutputIsRead(t *testing.T) {
	if v, ok := wingetListed(winFixture(t, "winget-list-old.txt"), winPkg); !ok || v != "10.1.18" {
		t.Fatalf("old list: %q %v", v, ok)
	}
	// A progress indicator in front of the table, and CR LF line ends.
	if v, ok := wingetListed(winFixture(t, "winget-list-fixed.txt"), winPkg); !ok || v != winVersion {
		t.Fatalf("fixed list: %q %v", v, ok)
	}
	for _, out := range []string{winFixture(t, "winget-list-none.txt"), "", "Name Id Version\n---\nOther Fixture.Tomcat.10.Extra 1.0 winget\n",
		"Name Id Version\n---\nTomcat Fixture.Tomcat.10 < 10.1 winget\n", "Name Id Version\n---\nTomcat Fixture.Tomcat.10 Unknown winget\n"} {
		if v, ok := wingetListed(out, winPkg); ok {
			t.Errorf("a version %q was read from %q", v, out)
		}
	}
	if found, second := wingetManifest(winFixture(t, "winget-show-clean.txt"), winPkg, winVersion); !found || len(second) != 0 {
		t.Fatalf("clean manifest: %v %v", found, second)
	}
	if found, second := wingetManifest(winFixture(t, "winget-show-dependency.txt"), winPkg, winVersion); !found || !reflect.DeepEqual(second, []string{"Fixture.Runtime.17 [>= 17.0.9]"}) {
		t.Fatalf("manifest with a dependency: %v %v", found, second)
	}
	// Another version, another id, or no package at all is not found.
	if found, _ := wingetManifest(winFixture(t, "winget-show-clean.txt"), winPkg, "10.1.25"); found {
		t.Fatal("another version was found")
	}
	if found, _ := wingetManifest(winFixture(t, "winget-show-clean.txt"), "Fixture.Tomcat.9", winVersion); found {
		t.Fatal("another id was found")
	}
	if found, _ := wingetManifest(winFixture(t, "winget-show-missing.txt"), winPkg, winVersion); found {
		t.Fatal("a missing package was found")
	}
	for _, c := range []struct {
		a, b string
		less bool
	}{{"10.1.18", "10.1.24", true}, {"10.1.24", "10.1.24", false}, {"10.1.24", "10.1.18", false}, {"9.9", "10.0", true},
		{"10.1", "10.1.0", false}, {"10.1", "10.1.1", true}, {"1.2.3-rc1", "1.2.3-rc2", true}, {"2.0", "1.99.99", false}} {
		if got := versionLess(c.a, c.b); got != c.less {
			t.Errorf("versionLess(%q, %q) = %v", c.a, c.b, got)
		}
	}
}

// A winget package older than the snapshot opens a patch case. The approved
// install is one upgrade of that id to that version; the case resolves when
// the package list shows the fixed version.
func TestWingetInstall(t *testing.T) {
	w := newWin(t, wingetLine())
	w.wingetOld("winget-show-clean.txt")
	ctx := context.Background()
	w.a.scanVersions(ctx, t0)
	w.a.scanVersions(ctx, t0.Add(time.Minute))
	patching, help := w.patchCases()
	if len(patching) != 1 || len(help) != 0 || len(w.host.ran) != 0 {
		t.Fatalf("cases %+v, ran %v", w.a.Book().List(), w.host.argvs())
	}
	id := patching[0].ID
	if x := w.a.extras[id]; x.Item != winPkg || x.Version != winVersion || x.Installer != pack.InstallerWinget {
		t.Fatalf("case names %+v", x)
	}
	w.after = func(c attach.Command) {
		w.host.outputs[w.ask(wingetListArgv(w.a.env, winPkg))] = winFixture(t, "winget-list-fixed.txt")
	}
	if err := w.a.HandleTap(ctx, wire.Tap{CaseID: id, Button: "approve_install"}, t0.Add(2*time.Minute)); err != nil {
		t.Fatal(err)
	}
	winget, _ := wingetProgram(w.a.env)
	want := winget + " upgrade --id Fixture.Tomcat.10 --version 10.1.24 --exact --source winget --accept-source-agreements --disable-interactivity --silent --skip-dependencies --accept-package-agreements"
	if got := w.host.argvs(); len(got) != 1 || got[0] != want {
		t.Fatalf("install ran %v", got)
	}
	// The install runs beside the pass: until its result is read the case
	// offers nothing, and a second tap is refused.
	c, _ := w.a.Book().Get(id)
	if got := w.a.pending(c); c.State != cases.Patching || len(got) != 0 {
		t.Fatalf("while the install runs: %s, pending %v", c.State, got)
	}
	if err := w.a.HandleTap(ctx, wire.Tap{CaseID: id, Button: "approve_install"}, t0.Add(3*time.Minute)); !errors.Is(err, ErrNotPending) {
		t.Fatalf("a second install tap: %v", err)
	}
	w.a.collectInstalls(ctx, t0.Add(4*time.Minute))
	c, _ = w.a.Book().Get(id)
	if got := w.a.pending(c); c.State != cases.Patching || len(got) != 2 || got[0] != telegram.UndoInstall || got[1] != telegram.Acknowledge {
		t.Fatalf("after the install: %s, pending %v", c.State, got)
	}
	if err := w.a.HandleTap(ctx, wire.Tap{CaseID: id, Button: string(telegram.Acknowledge)}, t0.Add(5*time.Minute)); err != nil {
		t.Fatal(err)
	}
	if c, _ := w.a.Book().Get(id); c.State != cases.Resolved || len(w.host.ran) != 1 {
		t.Fatalf("after acknowledge: %s, ran %v", c.State, w.host.argvs())
	}
	for _, argv := range w.host.argvs() {
		if strings.Contains(argv, "reboot") || strings.Contains(argv, "shutdown") {
			t.Fatalf("a command names a restart of Windows: %s", argv)
		}
	}
}

// The one-package rule for winget: a manifest that names a dependency, a
// version the source does not have, a package that is not installed and one
// that is already newer install nothing.
func TestWingetInstallsOnlyTheNamedPackage(t *testing.T) {
	ctx := context.Background()
	for show, wantKey := range map[string]string{
		"winget-show-dependency.txt": "patch-simulation",
		"winget-show-missing.txt":    "patch-not-applicable",
	} {
		w := newWin(t, wingetLine(func(s *pack.SitePart) { s.Releases = []cases.Release{cases.VendorPatch} }))
		w.wingetOld(show)
		w.a.scanVersions(ctx, t0)
		patching, help := w.patchCases()
		if len(patching) != 0 || len(help) != 1 || len(w.host.ran) != 0 {
			t.Fatalf("%s: cases %+v, ran %v", show, w.a.Book().List(), w.host.argvs())
		}
		if _, found := w.a.Book().ByKey(wantKey + ":" + winPkg + ":" + winVersion); !found {
			t.Fatalf("%s: no %s case in %+v", show, wantKey, help)
		}
	}
	for _, list := range []string{"winget-list-none.txt", "winget-list-fixed.txt"} {
		w := newWin(t, wingetLine())
		w.host.outputs[w.ask(wingetListArgv(w.a.env, winPkg))] = winFixture(t, list)
		w.a.scanVersions(ctx, t0)
		if patching, help := w.patchCases(); len(patching)+len(help) != 0 || len(w.host.ran) != 0 {
			t.Fatalf("%s: cases %+v", list, w.a.Book().List())
		}
	}
	// A newer version is installed: the agent never takes a package back.
	w := newWin(t, wingetLine())
	w.host.outputs[w.ask(wingetListArgv(w.a.env, winPkg))] = strings.Replace(winFixture(t, "winget-list-old.txt"), "10.1.18", "10.1.30", 1)
	w.host.outputs[w.ask(wingetShowArgv(w.a.env, winPkg, winVersion))] = winFixture(t, "winget-show-clean.txt")
	w.a.scanVersions(ctx, t0)
	if patching, help := w.patchCases(); len(patching)+len(help) != 0 {
		t.Fatalf("a newer package: cases %+v", w.a.Book().List())
	}
	if _, err := windowsInstall(ctx, w.a.env, w.dir, pack.InstallerWinget, winPkg, winVersion); !errors.Is(err, errNotApplicable) || len(w.host.ran) != 0 {
		t.Fatalf("an install over a newer package: %v, ran %v", err, w.host.argvs())
	}
	// The manifest changes between the scan and the approved install.
	v := newWin(t, wingetLine())
	v.wingetOld("winget-show-clean.txt")
	v.a.scanVersions(ctx, t0)
	patching, _ := v.patchCases()
	v.wingetOld("winget-show-dependency.txt")
	if err := v.a.HandleTap(ctx, wire.Tap{CaseID: patching[0].ID, Button: "approve_install"}, t0); err != nil {
		t.Fatal(err)
	}
	v.a.collectInstalls(ctx, t0.Add(time.Minute))
	patching, help := v.patchCases()
	if len(v.host.ran) != 0 || len(patching) != 1 || len(help) != 1 {
		t.Fatalf("a dependency at install time: ran %v, cases %+v", v.host.argvs(), v.a.Book().List())
	}
	if got := v.a.pending(patching[0]); len(got) != 1 || got[0] != "approve_install" {
		t.Fatalf("after a refused install the button is %v", got)
	}
}

// With vendor_patch armed the winget upgrade is pre-authorized. A failed
// upgrade is needs_help and the button comes back.
func TestWingetVendorPatch(t *testing.T) {
	armed := wingetLine(func(s *pack.SitePart) { s.Releases = []cases.Release{cases.VendorPatch} })
	ctx := context.Background()
	w := newWin(t, armed)
	w.wingetOld("winget-show-clean.txt")
	w.after = func(attach.Command) {
		w.host.outputs[w.ask(wingetListArgv(w.a.env, winPkg))] = winFixture(t, "winget-list-fixed.txt")
	}
	w.a.scanVersions(ctx, t0)
	w.a.scanVersions(ctx, t0.Add(time.Minute))
	patching, help := w.patchCases()
	if len(w.host.ran) != 1 || len(patching) != 1 || len(help) != 0 {
		t.Fatalf("pre-authorized: ran %v, cases %+v", w.host.argvs(), w.a.Book().List())
	}
	if got := w.a.pending(patching[0]); len(got) != 2 || got[0] != telegram.UndoInstall || got[1] != telegram.Acknowledge {
		t.Fatalf("pending after vendor_patch %v", got)
	}
	f := newWin(t, armed)
	f.wingetOld("winget-show-clean.txt")
	f.exit["winget.exe"] = exitErr(1)
	f.a.scanVersions(ctx, t0)
	f.a.scanVersions(ctx, t0.Add(time.Minute))
	patching, help = f.patchCases()
	if len(f.host.ran) != 1 || len(patching) != 1 || len(help) != 1 {
		t.Fatalf("a failed upgrade: ran %v, cases %+v", f.host.argvs(), f.a.Book().List())
	}
	if got := f.a.pending(patching[0]); len(got) != 1 || got[0] != "approve_install" {
		t.Fatalf("after a failed upgrade the button is %v", got)
	}
}

// After the install, the restart of the unit the pack names is the stop and
// start of that application pool or service. Windows is not restarted.
func TestWindowsRestartAfterInstall(t *testing.T) {
	w := newWin(t, wingetLine(func(s *pack.SitePart) {
		s.Allowlists[KeyRestart+winPkg] = []string{"fixture.service"}
		s.Allowlists[KeyHoldKind+"fixture.service"] = []string{"service"}
	}))
	w.wingetOld("winget-show-clean.txt")
	w.after = func(attach.Command) {
		w.host.outputs[w.ask(wingetListArgv(w.a.env, winPkg))] = winFixture(t, "winget-list-fixed.txt")
	}
	ctx := context.Background()
	w.a.scanVersions(ctx, t0)
	patching, _ := w.patchCases()
	if len(patching) != 1 {
		t.Fatalf("cases %+v", w.a.Book().List())
	}
	id := patching[0].ID
	if err := w.a.HandleTap(ctx, wire.Tap{CaseID: id, Button: "approve_install"}, t0); err != nil {
		t.Fatal(err)
	}
	w.a.collectInstalls(ctx, t0.Add(time.Minute))
	c, _ := w.a.Book().Get(id)
	if got := w.a.pending(c); c.State != cases.Patching || len(got) != 1 || got[0] != "approve_restart" {
		t.Fatalf("after the install: %s, pending %v", c.State, got)
	}
	if err := w.a.HandleTap(ctx, wire.Tap{CaseID: id, Button: "approve_restart"}, t0.Add(2*time.Minute)); err != nil {
		t.Fatal(err)
	}
	got := w.host.argvs()
	if len(got) != 3 || got[1] != sysDir+"sc.exe stop fixture" || got[2] != sysDir+"sc.exe start fixture" {
		t.Fatalf("restart ran %v", got)
	}
	c, _ = w.a.Book().Get(id)
	if p := w.a.pending(c); c.State != cases.Patching || len(p) != 2 || p[0] != telegram.UndoInstall || p[1] != telegram.Acknowledge {
		t.Fatalf("after restart: %s, pending %v", c.State, p)
	}
	if err := w.a.HandleTap(ctx, wire.Tap{CaseID: id, Button: string(telegram.Acknowledge)}, t0.Add(3*time.Minute)); err != nil {
		t.Fatal(err)
	}
	if c, _ := w.a.Book().Get(id); c.State != cases.Resolved {
		t.Fatalf("case is %s", c.State)
	}
}

func TestUpdateOutputIsRead(t *testing.T) {
	list := hotfixList(winFixture(t, "systeminfo.txt"))
	if len(list) != 3 || !list["KB9900001"] || list[winKB] {
		t.Fatalf("installed updates %v", list)
	}
	if list := hotfixList(winFixture(t, "systeminfo-patched.txt")); len(list) != 4 || !list[winKB] {
		t.Fatalf("installed updates after the install %v", list)
	}
	names := packageNames(winFixture(t, "expand-one.txt"))
	if len(names) != 4 || names[1] != "Windows10.0-KB9900010-x64-NDP48.cab" {
		t.Fatalf("package holds %v", names)
	}
	if err := onePackage(names, winKB); err != nil {
		t.Fatal(err)
	}
	if err := onePackage(names, "KB9900011"); !errors.Is(err, errSimulation) {
		t.Fatalf("a package of another KB: %v", err)
	}
	if err := onePackage(packageNames(winFixture(t, "expand-two.txt")), winKB); !errors.Is(err, errSimulation) {
		t.Fatalf("a package with a servicing stack: %v", err)
	}
	// Two updates in one package, the named one first.
	if err := onePackage([]string{"WSUSSCAN.cab", "Windows10.0-KB9900010-x64.cab", "Windows10.0-KB9900011-x64.cab"}, winKB); !errors.Is(err, errSimulation) {
		t.Fatalf("a package with two updates: %v", err)
	}
	if err := onePackage([]string{"WSUSSCAN.cab", "Windows10.0-KB9900010-x64.wim"}, winKB); !errors.Is(err, errSimulation) {
		t.Fatalf("a package that is not one cabinet: %v", err)
	}
	if err := onePackage(packageNames("expand.exe could not open the file\n"), winKB); !errors.Is(err, errNotApplicable) {
		t.Fatalf("a package that could not be listed: %v", err)
	}
	for err, want := range map[error][2]bool{
		nil:                          {false, true},
		exitErr(wusaRebootRequired):  {true, true},
		exitErr(wusaRestartRequired): {true, true},
		exitErr(wusaAlreadyThere):    {false, true},
		exitErr(wusaNotApplicable):   {false, false},
		exitErr(1):                   {false, false},
		errors.New("not started"):    {false, false},
	} {
		reboot, got := wusaResult(err)
		if reboot != want[0] || (got == nil) != want[1] {
			t.Errorf("wusaResult(%v) = %v, %v", err, reboot, got)
		}
	}
	if _, err := wusaResult(exitErr(wusaNotApplicable)); !errors.Is(err, errNotApplicable) {
		t.Fatalf("not applicable: %v", err)
	}
}

func (w *winHost) placeUpdate(expand string) string {
	w.t.Helper()
	file := msuFile(w.dir, winKB)
	if err := os.MkdirAll(filepath.Dir(file), 0o755); err != nil {
		w.t.Fatal(err)
	}
	if err := os.WriteFile(file, []byte("fixture package, not an update"), 0o600); err != nil {
		w.t.Fatal(err)
	}
	w.host.outputs[w.ask(expandListArgv(w.a.env, file))] = winFixture(w.t, expand)
	return file
}

// A KB the snapshot names and the host lacks: with the signed package in the
// updates directory the approved install is one wusa.exe run with /quiet and
// /norestart. When Windows asks for a restart the agent says so and restarts
// nothing; the case resolves when the update shows as installed.
func TestUpdateInstallNeverRestartsWindows(t *testing.T) {
	w := newWin(t, msuLine)
	ctx := context.Background()
	w.host.outputs[sysDir+"systeminfo.exe"] = winFixture(t, "systeminfo.txt")
	// No package yet: one needs_help case, no patch case.
	w.a.scanVersions(ctx, t0)
	patching, help := w.patchCases()
	if _, found := w.a.Book().ByKey("patch-package:" + winKB + ":4.8.9999"); !found || len(patching) != 0 || len(help) != 1 {
		t.Fatalf("no package: cases %+v", w.a.Book().List())
	}
	file := w.placeUpdate("expand-one.txt")
	w.host.now = t0.Add(10 * time.Minute)
	w.a.scanVersions(ctx, w.host.now)
	patching, _ = w.patchCases()
	if len(patching) != 1 || len(w.host.ran) != 0 {
		t.Fatalf("with the package: cases %+v, ran %v", w.a.Book().List(), w.host.argvs())
	}
	id := patching[0].ID
	w.exit["wusa.exe"] = exitErr(wusaRebootRequired)
	if err := w.a.HandleTap(ctx, wire.Tap{CaseID: id, Button: "approve_install"}, w.host.now); err != nil {
		t.Fatal(err)
	}
	if got := w.host.argvs(); len(got) != 1 || got[0] != sysDir+"wusa.exe "+file+" /quiet /norestart" {
		t.Fatalf("install ran %v", got)
	}
	w.a.collectInstalls(ctx, w.host.now)
	c, _ := w.a.Book().Get(id)
	if _, found := w.a.Book().ByKey("patch-reboot:" + winKB + ":4.8.9999"); !found || c.State != cases.Patching || len(w.a.pending(c)) != 0 {
		t.Fatalf("a pending restart: %s, pending %v, cases %+v", c.State, w.a.pending(c), w.a.Book().List())
	}
	// Passes go by; nothing restarts the host and nothing installs again.
	for i := 1; i <= 3; i++ {
		w.host.now = w.host.now.Add(10 * time.Minute)
		w.a.scanVersions(ctx, w.host.now)
	}
	if got := w.host.argvs(); len(got) != 1 {
		t.Fatalf("while Windows waits for its restart the agent ran %v", got)
	}
	// The operator restarted Windows: the update is in the list.
	w.host.outputs[sysDir+"systeminfo.exe"] = winFixture(t, "systeminfo-patched.txt")
	w.host.now = w.host.now.Add(10 * time.Minute)
	w.a.scanVersions(ctx, w.host.now)
	c, _ = w.a.Book().Get(id)
	if c.State != cases.Patching || len(w.host.ran) != 1 {
		t.Fatalf("after the restart: %s, ran %v", c.State, w.host.argvs())
	}
	if got := w.a.pending(c); len(got) != 2 || got[0] != telegram.UndoInstall || got[1] != telegram.Acknowledge {
		t.Fatalf("pending after restart %v", got)
	}
}

// The checks before an update install: a signature that is not valid, a
// package that holds a second update, and an update wusa.exe says does not
// apply are needs_help; only in the last was wusa.exe started at all.
func TestUpdateChecksBeforeInstall(t *testing.T) {
	ctx := context.Background()
	open := func(expand string, signed error) *winHost {
		w := newWin(t, msuLine)
		w.host.outputs[sysDir+"systeminfo.exe"] = winFixture(t, "systeminfo.txt")
		w.placeUpdate(expand)
		w.signed = signed
		w.a.scanVersions(ctx, t0)
		return w
	}
	w := open("expand-one.txt", errors.New("the file is not signed"))
	if _, found := w.a.Book().ByKey("patch-package:" + winKB + ":4.8.9999"); !found || len(w.host.ran) != 0 {
		t.Fatalf("a bad signature: cases %+v", w.a.Book().List())
	}
	w = open("expand-two.txt", nil)
	if _, found := w.a.Book().ByKey("patch-simulation:" + winKB + ":4.8.9999"); !found || len(w.host.ran) != 0 {
		t.Fatalf("a second update in the package: cases %+v", w.a.Book().List())
	}
	if patching, _ := w.patchCases(); len(patching) != 0 {
		t.Fatalf("a patch case was opened for a refused package: %+v", patching)
	}
	w = open("expand-one.txt", nil)
	patching, _ := w.patchCases()
	if len(patching) != 1 {
		t.Fatalf("cases %+v", w.a.Book().List())
	}
	w.exit["wusa.exe"] = exitErr(wusaNotApplicable)
	if err := w.a.HandleTap(ctx, wire.Tap{CaseID: patching[0].ID, Button: "approve_install"}, t0); err != nil {
		t.Fatal(err)
	}
	w.a.collectInstalls(ctx, t0.Add(time.Minute))
	c, _ := w.a.Book().Get(patching[0].ID)
	if _, found := w.a.Book().ByKey("patch-not-applicable:" + winKB + ":4.8.9999"); !found || c.State != cases.Patching || len(w.host.ran) != 1 {
		t.Fatalf("not applicable: %s, cases %+v", c.State, w.a.Book().List())
	}
	// The package is replaced between the scan and the approved install.
	w = open("expand-one.txt", nil)
	patching, _ = w.patchCases()
	w.placeUpdate("expand-two.txt")
	if err := w.a.HandleTap(ctx, wire.Tap{CaseID: patching[0].ID, Button: "approve_install"}, t0); err != nil {
		t.Fatal(err)
	}
	w.a.collectInstalls(ctx, t0.Add(time.Minute))
	if _, found := w.a.Book().ByKey("patch-simulation:" + winKB + ":4.8.9999"); !found || len(w.host.ran) != 0 {
		t.Fatalf("a replaced package: ran %v, cases %+v", w.host.argvs(), w.a.Book().List())
	}
}

// A Windows line is read only on Windows and a Linux line only on Linux; a
// line the installer cannot be asked for is needs_help.
func TestInstallerKindsStayOnTheirPlatform(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t)
	f.addPack(5, wingetLine())
	a := f.open() // a Linux host
	a.scanVersions(ctx, t0)
	if len(f.host.asked) != 0 || len(a.Book().List()) != 0 {
		t.Fatalf("a Linux host asked %v for a winget line", f.host.asked)
	}
	w := newWin(t, nil) // the apt line of the fixture pack
	w.a.scanVersions(ctx, t0)
	if len(w.host.asked) != 0 {
		t.Fatalf("a Windows host asked %v for an apt line", w.host.asked)
	}
	bad := newWin(t, func(r *pack.RulePart, s *pack.SitePart) {
		r.Snapshot = []pack.SnapshotLine{
			{Product: "fixture", FixedVersion: "1", Package: "not-a-kb", Installer: pack.InstallerMSU},
			{Product: "fixture", FixedVersion: "1.0", Package: "nodot", Installer: pack.InstallerWinget}}
	})
	bad.a.scanVersions(ctx, t0)
	patching, help := bad.patchCases()
	if len(bad.host.asked) != 0 || len(patching) != 0 || len(help) != 2 {
		t.Fatalf("malformed lines: asked %v, cases %+v", bad.host.asked, bad.a.Book().List())
	}
	for _, s := range []pack.SnapshotLine{
		{Product: "p", FixedVersion: "1.0", Package: "Fixture.Tomcat.10", Installer: pack.InstallerWinget},
		{Product: "p", FixedVersion: "anything", Package: "KB9900010", Installer: pack.InstallerMSU},
		{Product: "p", FixedVersion: "1.0", Package: "anything", Installer: "apt"},
	} {
		if err := pack.WindowsLine(s); err != nil {
			t.Errorf("%+v: %v", s, err)
		}
	}
	for _, s := range []pack.SnapshotLine{
		{Product: "p", FixedVersion: "v1.0", Package: "Fixture.Tomcat.10", Installer: pack.InstallerWinget},
		{Product: "p", FixedVersion: "1.0", Package: "Fixture..Tomcat", Installer: pack.InstallerWinget},
		{Product: "p", FixedVersion: "1.0", Package: "kb9900010", Installer: pack.InstallerMSU},
		{Product: "p", FixedVersion: "1.0", Package: "KB99", Installer: pack.InstallerMSU},
	} {
		if err := pack.WindowsLine(s); !errors.Is(err, pack.ErrInvalid) {
			t.Errorf("%+v was accepted: %v", s, err)
		}
	}
}

// hold_service with vendor_patch armed on Windows: the pre-authorized
// upgrade starts with the hold, and the unit starts again when the package
// list shows the fixed version.
func TestHoldReleaseVendorPatchWindows(t *testing.T) {
	c := newContain(t, "windows", func(r *pack.RulePart, s *pack.SitePart) {
		arm(RuleShell, cases.HoldService)(r, s)
		wingetLine()(r, s)
		s.Releases = []cases.Release{cases.VendorPatch}
		s.Allowlists[KeyHoldKind+"fixture.service"] = []string{"service"}
	})
	c.a.env.Getenv = wingetHost(t, "1.24.25200.0")
	c.a.env.Background = func(job func()) { job() }
	winget, _ := wingetProgram(c.a.env)
	list := strings.Join(wingetListArgv(c.a.env, winPkg), " ")
	c.host.outputs[list] = winFixture(t, "winget-list-old.txt")
	c.host.outputs[strings.Join(wingetShowArgv(c.a.env, winPkg, winVersion), " ")] = winFixture(t, "winget-show-clean.txt")
	ctx := context.Background()
	c.a.Signal(ctx, child(120, t0), t0)
	got := c.host.argvs()
	if len(got) != 2 || got[0] != sysDir+"sc.exe stop fixture" || !strings.HasPrefix(got[1], winget+" upgrade --id "+winPkg+" --version "+winVersion+" ") {
		t.Fatalf("hold with vendor_patch ran %v", got)
	}
	// The installer has exited but the package list still shows the old
	// version: the unit stays held.
	c.a.collectInstalls(ctx, t0.Add(time.Minute))
	c.a.checkReleases(ctx, t0.Add(time.Minute))
	if len(c.byState(cases.Held)) != 1 || len(c.host.ran) != 2 {
		t.Fatalf("released on the installer's exit alone: %v", c.host.argvs())
	}
	c.host.outputs[list] = winFixture(t, "winget-list-fixed.txt")
	c.a.checkReleases(ctx, t0.Add(time.Hour))
	if got := c.host.argvs(); len(got) != 3 || got[2] != sysDir+"sc.exe start fixture" || len(c.byState(cases.Held)) != 0 {
		t.Fatalf("vendor_patch ran %v", got)
	}
}

// The winget client is taken from the App Installer package and from
// nowhere else. Of several installed versions the highest wins, compared as
// versions and not as text.
func TestWingetProgramIsAFullPath(t *testing.T) {
	env := &Env{Getenv: wingetHost(t, "1.9.25200.0", "1.24.25200.0", "1.4.3161.0")}
	program, ok := wingetProgram(env)
	if !ok || !filepath.IsAbs(program) || appInstallerVersion(program) != "1.24.25200.0" {
		t.Fatalf("wingetProgram = %q, %v", program, ok)
	}
	if argv := wingetUpgradeArgv(env, winPkg, winVersion); len(argv) == 0 || argv[0] != program {
		t.Fatalf("upgrade argv %v", argv)
	}
	// No App Installer, no Program Files, or a Program Files that is not a
	// full path: there is no client, and no command line.
	relative := func(name string) string {
		if name == "ProgramFiles" {
			return "."
		}
		return ""
	}
	for name, getenv := range map[string]func(string) string{
		"no package":       wingetHost(t),
		"no Program Files": func(string) string { return "" },
		"relative":         relative,
	} {
		e := &Env{Getenv: getenv}
		if program, ok := wingetProgram(e); ok || program != "" {
			t.Errorf("%s: wingetProgram = %q", name, program)
		}
		if wingetListArgv(e, winPkg) != nil || wingetShowArgv(e, winPkg, winVersion) != nil || wingetUpgradeArgv(e, winPkg, winVersion) != nil {
			t.Errorf("%s: a winget command line without a client", name)
		}
	}
}

// A host without the winget client starts no program for a winget line:
// neither on the scan nor for an install. It has one needs_help case that
// says so.
func TestWingetMissingIsNeedsHelp(t *testing.T) {
	ctx := context.Background()
	w := newWin(t, wingetLine())
	w.a.env.Getenv = wingetHost(t)
	w.a.scanVersions(ctx, t0)
	w.a.scanVersions(ctx, t0.Add(time.Minute))
	patching, help := w.patchCases()
	if len(w.host.asked) != 0 || len(w.host.ran) != 0 || len(patching) != 0 {
		t.Fatalf("asked %v, ran %v, patching %+v", w.host.asked, w.host.argvs(), patching)
	}
	if len(help) != 1 || help[0].Key != keyNoWinget || help[0].Reason != reasonNoWinget {
		t.Fatalf("needs_help cases %+v", help)
	}
	if _, err := windowsInstall(ctx, w.a.env, w.dir, pack.InstallerWinget, winPkg, winVersion); !errors.Is(err, errNoWinget) || len(w.host.ran) != 0 {
		t.Fatalf("install without a client: %v, ran %v", err, w.host.argvs())
	}
	if err := wingetSimulate(ctx, w.a.env, winPkg, winVersion); !errors.Is(err, errNoWinget) {
		t.Fatalf("simulate without a client: %v", err)
	}
}

// The programs of Windows are started by their full path in System32.
func TestWindowsProgramsHaveFullPaths(t *testing.T) {
	plain := &Env{Getenv: func(string) string { return "" }}
	moved := &Env{Getenv: func(name string) string {
		if name == "SystemRoot" {
			return `D:\WinNT\`
		}
		return ""
	}}
	odd := &Env{Getenv: func(string) string { return `..\elsewhere` }}
	for _, c := range []struct {
		env  *Env
		want string
	}{{plain, `C:\Windows\System32\`}, {moved, `D:\WinNT\System32\`}, {odd, `C:\Windows\System32\`}} {
		for program, argv := range map[string][]string{
			"sc.exe":         serviceArgv(c.env, "qsidtype", "fixture"),
			"systeminfo.exe": systeminfoArgv(c.env),
			"expand.exe":     expandListArgv(c.env, `C:\data\updates\KB9900010.msu`),
			"wusa.exe":       wusaArgv(c.env, `C:\data\updates\KB9900010.msu`),
			"reg.exe":        undoCommands(c.env, "appcmd.exe", &winProfileRecord{Kind: holdService, Name: "fixture", PrivilegesSet: true})[0].Argv,
		} {
			if argv[0] != c.want+program {
				t.Errorf("%s is started as %q, want %q", program, argv[0], c.want+program)
			}
		}
	}
}

// A manifest in another language of Windows: the heading of the
// dependencies is not the English one, and they are found by their place.
func TestWingetManifestInAnotherLanguage(t *testing.T) {
	translated := strings.NewReplacer(
		"Installer:", "Instalador:", "Installer Type:", "Tipo de instalador:", "Installer Url:", "URL del instalador:",
		"Installer SHA256:", "SHA256 del instalador:", "Package Dependencies:", "Dependencias de paquete:",
		"Dependencies:", "Dependencias:", "Release Date:", "Fecha de lanzamiento:", "Publisher:", "Editor:",
		"License:", "Licencia:", "Found ", "Encontrado ")
	found, second := wingetManifest(translated.Replace(winFixture(t, "winget-show-dependency.txt")), winPkg, winVersion)
	if !found || !reflect.DeepEqual(second, []string{"Fixture.Runtime.17 [>= 17.0.9]"}) {
		t.Fatalf("translated manifest with a dependency: %v %v", found, second)
	}
	if found, second := wingetManifest(translated.Replace(winFixture(t, "winget-show-clean.txt")), winPkg, winVersion); !found || len(second) != 0 {
		t.Fatalf("translated clean manifest: %v %v", found, second)
	}
	// In English a block below a heading of free text is not a dependency.
	notes := "Found Fixture Tomcat 10 [" + winPkg + "]\nVersion: " + winVersion + "\nRelease Notes:\n  Changes:\n    - a fix\nInstaller:\n  Installer Type: nullsoft\n"
	if found, second := wingetManifest(notes, winPkg, winVersion); !found || len(second) != 0 {
		t.Fatalf("English release notes: %v %v", found, second)
	}
}
