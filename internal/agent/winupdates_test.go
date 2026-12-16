package agent

import (
	"context"
	"encoding/json"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"time"

	"web-edge-agent/internal/attach"
	cases "web-edge-agent/internal/case"
	"web-edge-agent/internal/pack"
	"web-edge-agent/internal/telegram"
	"web-edge-agent/internal/updates"
	"web-edge-agent/internal/updates/wua"
)

// The Windows Update of the fixture host. What it prints is written by this
// file in the shape the agent's scripts print, which follows the
// documentation of the Windows Update Agent interface. The update ids and
// the KB numbers are made up. Nothing was captured from a host, and no
// script is run: the fixture answers by the command line it is given.

const (
	wuOS     = "a1b2c3d4-0001-4000-8000-00000000a001" // the update of Windows itself
	wuDotNet = "a1b2c3d4-0002-4000-8000-00000000a002"
	wuBuild  = "10.0.20348.2801"
)

// wuUpdate is one update Windows Update knows on the fixture host.
type wuUpdate struct {
	id       string
	revision int
	kb       string
	// state is "pending", "installed" or "waits" (installed, waits for the
	// restart of the host).
	state         string
	uninstallable bool
	reboot        bool
}

// wuHost is an agent on a Windows fixture host with Windows Update. An
// install the agent runs changes what the host answers afterwards.
type wuHost struct {
	*updHost
	list []*wuUpdate
	// history is the update history, newest first.
	history []map[string]any
	// restart is what Windows says of a pending restart, and boot the
	// number of the boot.
	restart bool
	boot    string
	// exit is what an install or uninstall exits with instead of doing its
	// work, idle makes it exit as done without doing it, and silent leaves
	// no record of an install.
	exit   error
	idle   bool
	silent bool
}

func (w *wuHost) find(id string) *wuUpdate {
	for _, u := range w.list {
		if u.id == id {
			return u
		}
	}
	return nil
}

// wanted reads the ids and revisions a script names.
func wanted(t *testing.T, script string) map[string]int {
	t.Helper()
	_, rest, ok := strings.Cut(script, "$want = @{ ")
	body, _, ok2 := strings.Cut(rest, " };")
	if !ok || !ok2 {
		t.Fatalf("the script names no updates: %s", script)
	}
	want := map[string]int{}
	for _, part := range strings.Split(body, ";") {
		if part = strings.TrimSpace(part); part == "" {
			continue
		}
		id, rev, _ := strings.Cut(part, " = ")
		n, err := strconv.Atoi(rev)
		if err != nil || len(id) != 38 {
			t.Fatalf("the script names %q", part)
		}
		want[strings.Trim(id, "'")] = n
	}
	return want
}

func (w *wuHost) record(id string, revision, operation, result int) {
	w.history = append([]map[string]any{{"id": id, "revision": revision, "operation": operation, "result": result}}, w.history...)
}

func (w *wuHost) Run(ctx context.Context, cmd attach.Command) error {
	w.host.ran = append(w.host.ran, cmd)
	script := cmd.Argv[len(cmd.Argv)-1]
	install, uninstall := strings.Contains(script, ".Install()"), strings.Contains(script, ".Uninstall()")
	if !install && !uninstall {
		return nil
	}
	if w.exit != nil || w.idle {
		return w.exit
	}
	want := wanted(w.t, script)
	if install {
		for id, rev := range want {
			if u := w.find(id); u == nil || u.state != "pending" || u.revision != rev {
				return exitErr(wua.ExitNotOffered)
			}
		}
		for id, rev := range want {
			u := w.find(id)
			u.state = "installed"
			if u.reboot {
				u.state, w.restart = "waits", true
			}
			if !w.silent {
				w.record(id, rev, updates.WindowsInstall, 2)
			}
		}
	} else {
		removed := 0
		for id, rev := range want {
			if u := w.find(id); u != nil && u.state == "installed" && u.uninstallable {
				u.state = "pending"
				w.record(id, rev, updates.WindowsUninstall, 2)
				removed++
			}
		}
		if removed == 0 {
			return exitErr(wua.ExitNone)
		}
	}
	if w.restart {
		return exitErr(wua.ExitReboot)
	}
	return nil
}

func (w *wuHost) output(plain func(context.Context, []string) (string, error)) func(context.Context, []string) (string, error) {
	ps := winPowerShell(w.a.env)
	print := func(v any) (string, error) {
		data, err := json.Marshal(v)
		return string(data), err
	}
	return func(ctx context.Context, argv []string) (string, error) {
		script := argv[len(argv)-1]
		switch {
		case reflect.DeepEqual(argv, wua.BootArgv(ps)):
			return w.boot + "\r\n", nil
		case reflect.DeepEqual(argv, wua.RestartArgv(ps)):
			if w.restart {
				return "restart-required\r\n", nil
			}
			return "no-restart\r\n", nil
		case reflect.DeepEqual(argv, wua.ScanArgv(ps)):
			list := []map[string]any{}
			for _, u := range w.list {
				if u.state == "installed" {
					continue
				}
				list = append(list, map[string]any{"id": strings.ToUpper(u.id), "revision": u.revision, "title": "Fixture security update (" + u.kb + ")",
					"kbs": []string{strings.TrimPrefix(u.kb, "KB")}, "severity": "Important", "classes": []string{"0fa1201d-4330-4fa8-8ae9-b877473b6441"},
					"products": []string{"Fixture Server"}, "type": 1, "hidden": false, "browse_only": false, "action": 1, "reboot": 1,
					"user_input": false, "pending_reboot": u.state == "waits", "uninstallable": u.uninstallable})
			}
			return print(map[string]any{"v": 1, "build": wuBuild, "reboot_required": w.restart, "updates": list})
		case strings.Contains(script, ".QueryHistory("):
			want := wanted(w.t, script)
			pending, history := []string{}, []map[string]any{}
			for _, u := range w.list {
				if _, ok := want[u.id]; ok && u.state == "pending" {
					pending = append(pending, u.id)
				}
			}
			seen := map[string]bool{}
			for _, h := range w.history {
				id := h["id"].(string)
				if _, ok := want[id]; ok && !seen[id] {
					seen[id] = true
					history = append(history, h)
				}
			}
			return print(map[string]any{"v": 1, "reboot_required": w.restart, "pending": pending, "history": history})
		}
		return plain(ctx, argv)
	}
}

// newWU is a Windows fixture host on which Windows Update offers two
// security updates, with one site that has a health probe.
func newWU(t *testing.T, change func(*pack.RulePart, *pack.SitePart)) *wuHost {
	t.Helper()
	w := &wuHost{updHost: &updHost{versions: map[string]string{}}, boot: "134000000000000001", list: []*wuUpdate{
		{id: wuOS, revision: 201, kb: "KB9900101", state: "pending", uninstallable: true},
		{id: wuDotNet, revision: 3, kb: "KB9900102", state: "pending", uninstallable: true},
	}}
	w.wired = newWired(t, "windows", func(_ string, site *Site) { site.Probes = []string{probeHealth} }, change)
	w.a.env.Runner, w.a.env.Local = w, time.UTC
	w.a.env.Output = w.output(w.a.env.Output)
	return w
}

// scripts returns what the agent ran, each script named by what it does.
func (w *wuHost) scripts() []string {
	var out []string
	for _, c := range w.host.ran {
		script := c.Argv[len(c.Argv)-1]
		switch {
		case strings.Contains(script, ".Install()"):
			out = append(out, "install")
		case strings.Contains(script, ".Uninstall()"):
			out = append(out, "uninstall")
		case strings.HasSuffix(c.Argv[0], `\shutdown.exe`):
			out = append(out, "shutdown")
		default:
			out = append(out, strings.Join(c.Argv, " "))
		}
	}
	return out
}

// newBoot is the host after its restart: the agent starts again on another
// boot, and Windows has finished the updates that waited unless still is
// set.
func (w *wuHost) newBoot(still bool) {
	w.boot, w.a.env.boot = "134000000990000002", ""
	if !still {
		w.restart = false
		for _, u := range w.list {
			if u.state == "waits" {
				u.state = "installed"
			}
		}
	}
}

// Windows Update lists two security updates: one case, named by their KB
// articles. Nothing is installed, and the notifier is asked about the KB
// articles with the build of Windows. The tap installs exactly the two
// update ids at their revisions.
func TestWindowsUpdatesInstallByTap(t *testing.T) {
	w := newWU(t, nil)
	w.scan(t0)
	c, rec := w.theCase(t)
	x := w.a.extras[c.ID]
	if c.Action != cases.UpgradePackage || rec.Manager != updates.WUA || rec.Distro != updates.Windows || len(rec.Packages) != 2 {
		t.Fatalf("case %+v, record %+v", c, rec)
	}
	if x.Detail != "2 security updates pending: KB9900101, KB9900102." || !strings.HasPrefix(c.Reason, "Windows Update lists security updates") {
		t.Fatalf("detail %q, reason %q", x.Detail, c.Reason)
	}
	if len(w.ran()) != 0 {
		t.Fatalf("a scan ran %v", w.ran())
	}
	q := w.asked(t)
	if q.Distro != "windows" || q.Release != "" || len(q.Packages) != 2 || q.Packages[0].Name != "KB9900101" || q.Packages[0].Installed != wuBuild || q.Packages[0].Candidate != "201" || q.Packages[1].Name != "KB9900102" {
		t.Fatalf("question: %+v", q)
	}
	w.advised(t, t0.Add(time.Second), true)
	if got := w.a.pending(c); !reflect.DeepEqual(got, []telegram.Kind{telegram.ApproveInstall}) || len(w.ran()) != 0 {
		t.Fatalf("pending %v, ran %v", got, w.ran())
	}

	w.approve(t, c.ID, t0.Add(time.Minute))
	if got := w.scripts(); !reflect.DeepEqual(got, []string{"install"}) {
		t.Fatalf("ran %v", got)
	}
	// The install names the two updates of the case and nothing else, in a
	// script that is one argument with no double quote in it.
	argv := w.host.ran[0].Argv
	script := argv[len(argv)-1]
	if want := wanted(t, script); !reflect.DeepEqual(want, map[string]int{wuOS: 201, wuDotNet: 3}) {
		t.Fatalf("the install names %v", want)
	}
	if len(argv) != 5 || !strings.HasSuffix(argv[0], `\System32\WindowsPowerShell\v1.0\powershell.exe`) || strings.ContainsAny(script, "\"\n\r") {
		t.Fatalf("argv: %q", argv)
	}
	if rec.Stage != updProbing || !reflect.DeepEqual(rec.Prev, map[string]string{wuOS: "201", wuDotNet: "3"}) {
		t.Fatalf("after the install: %+v", rec)
	}
	w.answerProbe(t, t0.Add(2*time.Minute), 200)
	got, _ := w.a.Book().Get(c.ID)
	if got.State != cases.Resolved || x.Detail != "Installed 2 security updates: KB9900101, KB9900102." || len(w.help()) != 0 {
		t.Fatalf("case %s, detail %q, help %+v", got.State, x.Detail, w.help())
	}
	// The next scan finds nothing pending and opens nothing.
	w.scan(t0.Add(7 * time.Hour))
	for _, c := range w.a.Book().List() {
		if c.Rule == RuleUpdates && c.State == cases.Patching {
			t.Fatalf("a case with nothing pending: %+v", c)
		}
	}
}

// The threshold turns the scan off on Windows as elsewhere.
func TestWindowsUpdatesOff(t *testing.T) {
	w := newWU(t, thresholds(map[string]uint64{ThresholdSecurityUpdates: 0}))
	w.a.scanUpdates(ctxb, t0)
	w.a.scanUpdates(ctxb, t0.Add(time.Hour))
	w.pass(t0.Add(time.Hour))
	if len(w.host.asked) != 0 || len(w.a.Book().List()) != 0 {
		t.Fatalf("asked %v, cases %+v", w.host.asked, w.a.Book().List())
	}
}

// A set with a known exploited CVE installs without a tap when the
// threshold says so. Windows asks for a restart: the case offers the
// button, the tap restarts the host with shutdown.exe, and on the next
// boot the probes answer and the case is resolved.
func TestWindowsUpdatesExploitedAndReboot(t *testing.T) {
	w := newWU(t, thresholds(map[string]uint64{ThresholdSecurityUpdates: 2}))
	w.find(wuOS).reboot = true
	w.scan(t0)
	w.advised(t, t0.Add(time.Second), true, "CVE-2026-1111")
	c, rec := w.theCase(t)
	x := w.a.extras[c.ID]
	if got := w.scripts(); !reflect.DeepEqual(got, []string{"install"}) || !rec.Auto || rec.Stage != updProbing {
		t.Fatalf("ran %v, record %+v", got, rec)
	}
	w.answerProbe(t, t0.Add(time.Minute), 200)
	if rec.Stage != updReboot || !rec.NeedsReboot || rec.Boot != "134000000000000001" {
		t.Fatalf("after the probes: %+v", rec)
	}
	if !strings.HasSuffix(x.Detail, "Fixes known exploited CVE-2026-1111. The host needs a restart to finish.") {
		t.Fatalf("detail: %q", x.Detail)
	}
	if got := w.a.pending(c); !reflect.DeepEqual(got, []telegram.Kind{telegram.RebootHost, telegram.PreapproveReboot}) {
		t.Fatalf("pending %v", got)
	}
	// A scan while the restart waits does not take the update that waits
	// for it as pending again, and nothing restarts the host by itself.
	for h := 1; h < 30; h++ {
		w.a.scanUpdates(ctxb, t0.Add(time.Duration(h)*time.Hour))
		w.pass(t0.Add(time.Duration(h) * time.Hour))
	}
	if got := w.scripts(); len(got) != 1 || rec.Stage != updReboot {
		t.Fatalf("while the restart waits: ran %v, %+v", got, rec)
	}

	at := t0.Add(31 * time.Hour)
	if err := w.tap(c.ID, "reboot_host", at); err != nil {
		t.Fatal(err)
	}
	w.pass(at.Add(rebootNoticeWait))
	if got := w.scripts(); !reflect.DeepEqual(got, []string{"install", "shutdown"}) {
		t.Fatalf("ran %v", got)
	}
	shutdown := w.host.ran[1].Argv
	if want := []string{`C:\Windows\System32\shutdown.exe`, "/r", "/t", "30", "/d", "p:2:18", "/c", "Restart to finish security updates"}; !reflect.DeepEqual(shutdown, want) {
		t.Fatalf("shutdown: %q", shutdown)
	}
	w.pass(at.Add(2 * time.Minute))
	if len(w.scripts()) != 2 || rec.Stage != updRebooting {
		t.Fatalf("a second restart: %v, %+v", w.scripts(), rec)
	}

	w.newBoot(false)
	w.pass(at.Add(5 * time.Minute))
	w.pass(at.Add(5*time.Minute + 10*time.Second))
	if rec.Stage != updBooted {
		t.Fatalf("after the boot: %+v", rec)
	}
	w.answerProbe(t, at.Add(6*time.Minute), 200)
	got, _ := w.a.Book().Get(c.ID)
	if got.State != cases.Resolved || !strings.HasSuffix(x.Detail, "The host restarted.") || len(w.help()) != 0 {
		t.Fatalf("case %s, detail %q, help %+v", got.State, x.Detail, w.help())
	}
}

// With the restart pre-approved, a set that fixed an exploited CVE restarts
// the host at once and any other inside the window; a host that still says
// it needs a restart afterwards is needs_help.
func TestWindowsUpdatesRebootPreapproved(t *testing.T) {
	pre := map[string]uint64{ThresholdRebootPreapproved: 1, ThresholdRebootWindowStart: 3, ThresholdRebootWindowHours: 2, ThresholdSecurityUpdates: 2}
	w := newWU(t, thresholds(pre))
	w.find(wuOS).reboot = true
	w.scan(t0)
	w.advised(t, t0.Add(time.Second), true, "CVE-2026-1111")
	w.answerProbe(t, t0.Add(time.Minute), 200)
	_, rec := w.theCase(t)
	w.pass(t0.Add(2 * time.Minute))
	w.pass(t0.Add(2*time.Minute + rebootNoticeWait))
	if got := w.scripts(); !reflect.DeepEqual(got, []string{"install", "shutdown"}) || !rec.RebootRun {
		t.Fatalf("an exploited set: ran %v, %+v", got, rec)
	}
	w.newBoot(true)
	w.pass(t0.Add(10 * time.Minute))
	if rec.Stage != updAttention || len(w.help()) != 1 || !strings.Contains(w.help()[0].Reason, "still says it needs a restart") {
		t.Fatalf("a host that still needs a restart: %+v, help %+v", rec, w.help())
	}

	// No exploited CVE: the tap installs, and the restart waits for 03:00.
	v := newWU(t, thresholds(pre))
	v.find(wuOS).reboot = true
	v.scan(t0)
	v.advised(t, t0.Add(time.Second), true)
	c, rec := v.theCase(t)
	v.approve(t, c.ID, t0.Add(2*time.Second))
	v.answerProbe(t, t0.Add(time.Minute), 200)
	for at := t0.Add(2 * time.Minute); at.Before(t0.Add(17 * time.Hour)); at = at.Add(20 * time.Minute) {
		v.pass(at)
	}
	if got := v.scripts(); len(got) != 1 || rec.Stage != updReboot {
		t.Fatalf("outside the window: ran %v, %+v", got, rec)
	}
	in := t0.Add(17*time.Hour + 5*time.Minute)
	v.pass(in)
	v.pass(in.Add(rebootNoticeWait))
	if got := v.scripts(); !reflect.DeepEqual(got, []string{"install", "shutdown"}) {
		t.Fatalf("inside the window: ran %v", got)
	}
}

// A failing probe after the install uninstalls exactly the updates that
// were installed, and the case says what Windows recorded: all of them
// uninstalled, some of them, or none.
func TestWindowsUpdatesRollBack(t *testing.T) {
	w := newWU(t, thresholds(nil, autoMode))
	w.scan(t0)
	w.advised(t, t0.Add(time.Second), true)
	c, rec := w.theCase(t)
	if rec.Stage != updProbing {
		t.Fatalf("auto mode: %+v", rec)
	}
	w.answerProbe(t, t0.Add(time.Minute), 503)
	w.pass(t0.Add(time.Minute))
	if got := w.scripts(); !reflect.DeepEqual(got, []string{"install", "uninstall"}) {
		t.Fatalf("ran %v", got)
	}
	if want := wanted(t, w.host.ran[1].Argv[4]); !reflect.DeepEqual(want, map[string]int{wuOS: 201, wuDotNet: 3}) {
		t.Fatalf("the uninstall names %v", want)
	}
	if w.find(wuOS).state != "pending" || rec.Stage != updAttention || len(w.help()) != 1 || !strings.Contains(w.help()[0].Reason, "The updates were uninstalled through Windows Update") {
		t.Fatalf("after the uninstall: %+v, help %+v", rec, w.help())
	}
	if d := w.a.extras[c.ID].Detail; !strings.HasSuffix(d, "the updates were uninstalled.") {
		t.Fatalf("detail: %q", d)
	}
	if got := w.a.pending(c); !reflect.DeepEqual(got, []telegram.Kind{telegram.Acknowledge}) {
		t.Fatalf("pending %v", got)
	}
	// Acknowledged: the same set is listed again and waits for a tap even
	// in auto mode.
	if err := w.tap(c.ID, "acknowledge", t0.Add(2*time.Hour)); err != nil {
		t.Fatal(err)
	}
	w.scan(t0.Add(3 * time.Hour))
	w.advised(t, t0.Add(3*time.Hour), true)
	w.pass(t0.Add(4 * time.Hour))
	next, rec := w.theCase(t)
	if next.ID == c.ID || len(w.scripts()) != 2 || !rec.Failed {
		t.Fatalf("the set that was uninstalled: case %d, ran %v, %+v", next.ID, w.scripts(), rec)
	}

	// One of the two cannot be uninstalled: the case says so and claims
	// one.
	v := newWU(t, thresholds(nil, autoMode))
	v.find(wuOS).uninstallable = false
	v.scan(t0)
	v.advised(t, t0.Add(time.Second), true)
	v.answerProbe(t, t0.Add(time.Minute), 503)
	v.pass(t0.Add(time.Minute))
	c, rec = v.theCase(t)
	if v.find(wuOS).state != "installed" || v.find(wuDotNet).state != "pending" || rec.Stage != updAttention {
		t.Fatalf("a part uninstall: %+v", rec)
	}
	if help := v.help(); len(help) != 1 || !strings.Contains(help[0].Reason, "Windows uninstalled 1 of the 2 updates") || !strings.Contains(help[0].Reason, "they stay installed") {
		t.Fatalf("help: %+v", help)
	}
	if d := v.a.extras[c.ID].Detail; !strings.Contains(d, "1 of the 2 updates were uninstalled and the others stay installed") {
		t.Fatalf("detail: %q", d)
	}

	// None can be uninstalled: nothing is claimed.
	u := newWU(t, thresholds(nil, autoMode))
	u.find(wuOS).uninstallable, u.find(wuDotNet).uninstallable = false, false
	u.scan(t0)
	u.advised(t, t0.Add(time.Second), true)
	u.answerProbe(t, t0.Add(time.Minute), 503)
	u.pass(t0.Add(time.Minute))
	c, rec = u.theCase(t)
	help := u.help()
	if u.find(wuOS).state != "installed" || rec.Stage != updAttention || len(help) != 1 || !strings.Contains(help[0].Reason, "Nothing was rolled back and the updates stay installed") {
		t.Fatalf("no uninstall: %+v, help %+v", rec, help)
	}
	if d := u.a.extras[c.ID].Detail; strings.Contains(d, "were uninstalled") || !strings.HasSuffix(d, "They stay installed.") {
		t.Fatalf("detail: %q", d)
	}

	// The uninstall exits as done, but Windows recorded none: nothing is
	// claimed either.
	s := newWU(t, thresholds(nil, autoMode))
	s.scan(t0)
	s.advised(t, t0.Add(time.Second), true)
	s.idle = true
	s.answerProbe(t, t0.Add(time.Minute), 503)
	s.pass(t0.Add(time.Minute))
	if help := s.help(); len(help) != 1 || !strings.Contains(help[0].Reason, "Nothing was rolled back") {
		t.Fatalf("an uninstall Windows did not record: %+v", help)
	}
}

// An install Windows refuses, fails, or does not record is not taken as
// done: needs_help, and the set waits for a tap.
func TestWindowsUpdatesInstallNotDone(t *testing.T) {
	for name, prepare := range map[string]func(*wuHost){
		// Windows offers another revision by the time of the install.
		"another revision":   func(w *wuHost) { w.find(wuOS).revision = 202 },
		"the install fails":  func(w *wuHost) { w.exit = exitErr(wua.ExitFailed) },
		"the download fails": func(w *wuHost) { w.exit = exitErr(wua.ExitDownload) },
		// The script exits as done, and Windows still offers the updates.
		"nothing recorded": func(w *wuHost) { w.idle = true },
	} {
		w := newWU(t, nil)
		w.scan(t0)
		w.advised(t, t0.Add(time.Second), true)
		c, rec := w.theCase(t)
		prepare(w)
		w.approve(t, c.ID, t0.Add(time.Minute))
		if rec.Stage != updPending || !rec.Failed || len(w.help()) != 1 || rec.ProbeID != 0 {
			t.Fatalf("%s: %+v, help %+v", name, rec, w.help())
		}
		if got := w.scripts(); !reflect.DeepEqual(got, []string{"install"}) {
			t.Fatalf("%s: ran %v", name, got)
		}
		for _, u := range w.list {
			if u.state != "pending" {
				t.Fatalf("%s: %+v", name, u)
			}
		}
	}

	// An install that left no entry in the history counts when Windows no
	// longer offers the updates.
	w := newWU(t, nil)
	w.silent = true
	w.scan(t0)
	w.advised(t, t0.Add(time.Second), true)
	c, rec := w.theCase(t)
	w.approve(t, c.ID, t0.Add(time.Minute))
	if rec.Stage != updProbing || rec.Failed {
		t.Fatalf("an install with no entry: %+v", rec)
	}
}

// Windows Update did not answer, or answered something that is not the
// document of the script: no case, and the scan is tried again later.
func TestWindowsUpdatesScanNotRead(t *testing.T) {
	w := newWU(t, nil)
	w.a.env.Output = func(_ context.Context, argv []string) (string, error) {
		return `{"v":1,"build":"","reboot_required":false,"updates":[],"then":"more"}`, nil
	}
	w.scan(t0)
	if len(w.a.Book().List()) != 0 || !w.a.updNext.Equal(t0.Add(updatesRetry)) {
		t.Fatalf("cases %+v, next scan %v", w.a.Book().List(), w.a.updNext)
	}
	if !strings.Contains(w.host.log.String(), "Windows Update") {
		t.Fatalf("log: %s", w.host.log.String())
	}
}

// A job with an id that is not a GUID or a revision that is not digits
// runs nothing.
func TestWindowsTargetsAreChecked(t *testing.T) {
	for _, versions := range []map[string]string{
		{},
		{"a1b2c3d4-0001-4000-8000-00000000a001'; exit": "1"},
		{"A1B2C3D4-0001-4000-8000-00000000A001": "1"},
		{wuOS: "1; exit"},
		{wuOS: "$x"},
		{"KB9900101": "1"},
	} {
		host := newFakeHost()
		for _, rollback := range []bool{false, true} {
			d := changeWindows(ctxb, &Env{GOOS: "windows", Runner: host, Output: host.Output}, updateJob{manager: updates.WUA, versions: versions, rollback: rollback})
			if d.err == nil || d.ran || len(host.ran) != 0 || len(host.asked) != 0 {
				t.Errorf("%v: a job ran: %+v, %v", versions, d, host.argvs())
			}
		}
		if _, err := updateTargets(updates.WUA, versions); err == nil {
			t.Errorf("%v: taken as the targets of an install", versions)
		}
	}
}
