package agent

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"web-edge-agent/internal/agent/wire"
	"web-edge-agent/internal/attach"
	"web-edge-agent/internal/build"
	cases "web-edge-agent/internal/case"
	"web-edge-agent/internal/frontdoor"
	packsnap "web-edge-agent/internal/snapshot"
)

func mustWrite(t testing.TB, path, text string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(text), 0o755); err != nil {
		t.Fatal(err)
	}
}

// installed lays out a fixture host: the three programs, two unit files, a
// drop-in and the audit rules file. Nothing of the real host is read.
func (f *fixture) installed() (env *Env, root, bin string) {
	f.t.Helper()
	root, bin = f.t.TempDir(), f.t.TempDir()
	mustWrite(f.t, filepath.Join(bin, "wea-agent"), "agent build 1")
	mustWrite(f.t, filepath.Join(bin, "wea-frontdoor"), "front door build 1")
	mustWrite(f.t, filepath.Join(bin, "wea-attach"), "attach build 1")
	units := filepath.Join(root, "etc", "systemd", "system")
	mustWrite(f.t, filepath.Join(units, "wea-agent.service"), "[Service]\nExecStart=/usr/local/bin/wea-agent run\n")
	mustWrite(f.t, filepath.Join(units, "wea-notify.service"), "[Service]\nUser=wea-notify\n")
	mustWrite(f.t, filepath.Join(units, "wea-agent.service.d", "10-site.conf"), "[Service]\nReadWritePaths=/var/www\n")
	mustWrite(f.t, filepath.Join(units, "nginx.service"), "[Service]\n")
	mustWrite(f.t, filepath.Join(root, "etc", "audit", "rules.d", "wea.rules"), "-a always,exit -S execve -k wea_exec\n")
	env = f.host.env()
	env.Root, env.Executable, env.PID = root, filepath.Join(bin, "wea-agent"), 4242
	env.Sleep = func(time.Duration) {}
	return env, root, bin
}

func (f *fixture) openWith(env *Env) *Agent {
	f.t.Helper()
	a, err := Open(f.dir, f.cfg, env)
	if err != nil {
		f.t.Fatal(err)
	}
	f.t.Cleanup(func() { a.Close() })
	return a
}

func (f *fixture) pass(a *Agent, after time.Duration) {
	f.host.now = f.host.now.Add(after)
	a.Tick(context.Background(), f.host.now, true)
}

func integrityCases(a *Agent) []cases.Case { return casesByRule(a)[RuleIntegrity] }

// Review D2: the scheduled check covers the agent's own programs, unit
// files, key and audit rules file. Drift is one needs_help case that names
// what differs; it ends by itself when the host matches the record again,
// and "integrity -accept" is how the operator records a change of their own.
func TestIntegrityDriftIsOneCase(t *testing.T) {
	f := newFixture(t)
	f.addPack(5, nil)
	env, root, bin := f.installed()
	a := f.openWith(env)
	if got := a.Heartbeat(t0).Integrity; got != wire.IntegrityUnknown {
		t.Fatalf("integrity before the first check: %s", got)
	}
	f.pass(a, 0)
	rec, ok, err := loadIntegrity(f.dir)
	if err != nil || !ok {
		t.Fatalf("no integrity record after the first pass: %v", err)
	}
	for _, want := range []string{"binary:agent", "binary:frontdoor", "binary:attach", "key:signing.pub",
		"unit:wea-agent.service", "unit:wea-notify.service", "unit:wea-agent.service.d/10-site.conf", "audit:wea.rules"} {
		if len(rec.Items[want]) != 64 {
			t.Errorf("the record lacks %s: %v", want, rec.Items)
		}
	}
	if _, other := rec.Items["unit:nginx.service"]; other || len(rec.Items) != 8 {
		t.Fatalf("the record holds something that is not the product's: %v", rec.Items)
	}
	if len(integrityCases(a)) != 0 || a.Heartbeat(f.host.now).Integrity != wire.IntegrityOK {
		t.Fatalf("a clean host: %+v", integrityCases(a))
	}
	f.pass(a, time.Hour)
	if len(integrityCases(a)) != 0 {
		t.Fatal("an unchanged host drifted")
	}

	// A program replaced, a drop-in added, the rules file removed.
	units := filepath.Join(root, "etc", "systemd", "system")
	mustWrite(t, filepath.Join(bin, "wea-frontdoor"), "not the front door")
	mustWrite(t, filepath.Join(units, "wea-agent.service.d", "99-extra.conf"), "[Service]\nExecStartPre=/tmp/x\n")
	os.Remove(filepath.Join(root, "etc", "audit", "rules.d", "wea.rules"))
	f.pass(a, time.Hour)
	f.pass(a, time.Hour)
	got := integrityCases(a)
	if len(got) != 1 || got[0].State != cases.NeedsHelp || got[0].Action != cases.AlertOnly {
		t.Fatalf("drift is one needs_help case: %+v", got)
	}
	detail := a.extras[got[0].ID].Detail
	for _, want := range []string{"binary:frontdoor changed", "unit:wea-agent.service.d/99-extra.conf is new", "audit:wea.rules is gone", "integrity -accept"} {
		if !strings.Contains(detail, want) {
			t.Errorf("the case does not say %q: %s", want, detail)
		}
	}
	if len(detail) > 253 {
		t.Fatalf("the detail does not fit a notice: %d bytes", len(detail))
	}
	if a.Heartbeat(f.host.now).Integrity != wire.IntegrityFailed {
		t.Fatal("the heartbeat does not report the drift")
	}
	if pending := a.pending(got[0]); len(pending) != 1 || pending[0] != "acknowledge" {
		t.Fatalf("buttons of the case: %v", pending)
	}
	// Nothing was repaired.
	if data, _ := os.ReadFile(filepath.Join(bin, "wea-frontdoor")); string(data) != "not the front door" {
		t.Fatal("the agent changed a program")
	}

	// The operator says the host is as they left it.
	var out bytes.Buffer
	if drift, err := PrintIntegrity(context.Background(), f.dir, f.cfg, env, &out); err != nil || !drift || !strings.Contains(out.String(), "drift: binary:frontdoor changed") {
		t.Fatalf("integrity listing: %v\n%s", err, out.String())
	}
	if _, err := AcceptIntegrity(context.Background(), f.dir, f.cfg, env); err != nil {
		t.Fatal(err)
	}
	f.pass(a, time.Hour)
	if c := integrityCases(a); len(c) != 1 || c[0].State != cases.Resolved || a.Heartbeat(f.host.now).Integrity != wire.IntegrityOK {
		t.Fatalf("the case did not end after -accept: %+v", c)
	}
	// The next drift is a new case.
	mustWrite(t, filepath.Join(units, "wea-notify.service"), "[Service]\nUser=root\n")
	f.pass(a, time.Hour)
	if c := integrityCases(a); len(c) != 2 || c[1].State != cases.NeedsHelp || !strings.Contains(a.extras[c[1].ID].Detail, "unit:wea-notify.service changed") {
		t.Fatalf("second drift: %+v", c)
	}
}

// The egress table is compared with how the host listed it right after the
// agent loaded it. Packet counters are not a difference.
func TestEgressTableDrift(t *testing.T) {
	f := newFixture(t)
	f.addPack(5, nil)
	env, _, _ := f.installed()
	const list = "nft list table inet wea_egress"
	f.host.outputs[list] = "table inet wea_egress {\n\tchain output {\n\t\tip daddr 169.254.169.254 counter packets 0 bytes 0 drop\n\t}\n}\n"
	a := f.openWith(env)
	f.pass(a, 0)
	if !a.egressTracked {
		t.Fatal("the loaded table was not listed")
	}
	f.host.outputs[list] = strings.Replace(f.host.outputs[list], "packets 0 bytes 0", "packets 7 bytes 420", 1)
	f.pass(a, time.Hour)
	if len(integrityCases(a)) != 0 {
		t.Fatal("a packet counter is not drift")
	}
	// Someone takes the drop out between two passes.
	f.host.outputs[list] = "table inet wea_egress {\n\tchain output {\n\t}\n}\n"
	f.pass(a, time.Hour)
	c := integrityCases(a)
	if len(c) != 1 || !strings.Contains(a.extras[c[0].ID].Detail, "table:egress changed") {
		t.Fatalf("a changed table: %+v", c)
	}
	// The table is gone altogether.
	a2 := f.openWith(env)
	f.host.outputs[list] = "table inet wea_egress {\n\tchain output {\n\t\tdrop\n\t}\n}\n"
	f.pass(a2, time.Hour)
	delete(f.host.outputs, list)
	a2.checkIntegrity(context.Background(), f.host.now)
	if !strings.Contains(strings.Join(a2.drift, ";"), "table:egress is gone") {
		t.Fatalf("a removed table: %v", a2.drift)
	}
}

// An agent that is stopping does not judge its own state: the commands it
// would run are cancelled, and an upgrade writes the record just before it
// stops the agent.
func TestIntegrityIsNotCheckedWhileStopping(t *testing.T) {
	f := newFixture(t)
	f.addPack(5, nil)
	env, _, _ := f.installed()
	const list = "nft list table inet wea_egress"
	f.host.outputs[list] = "table inet wea_egress {\n\tchain output {\n\t\tdrop\n\t}\n}\n"
	a := f.openWith(env)
	f.pass(a, 0)
	if !a.egressTracked {
		t.Fatal("the loaded table was not listed")
	}
	stopping, cancel := context.WithCancel(context.Background())
	cancel()
	delete(f.host.outputs, list)
	a.checkIntegrity(stopping, f.host.now)
	if len(a.drift) != 0 || len(integrityCases(a)) != 0 {
		t.Fatalf("a stopping agent reported %v", a.drift)
	}
	a.checkIntegrity(context.Background(), f.host.now)
	if !strings.Contains(strings.Join(a.drift, ";"), "table:egress is gone") {
		t.Fatalf("a running agent did not report the removed table: %v", a.drift)
	}
}

func heartbeats(t *testing.T, link *captured) []wire.Heartbeat {
	t.Helper()
	var out []wire.Heartbeat
	for _, m := range link.messages(t) {
		if hb, ok := m.(wire.Heartbeat); ok {
			out = append(out, hb)
		}
	}
	return out
}

// The WEA-030 heartbeat is filled once a minute: pack sequence, feeds,
// database audit, bypass state, case counts, version, program hash and
// integrity.
func TestHeartbeatEveryMinute(t *testing.T) {
	f := newFixture(t)
	f.addPack(5, nil)
	env, _, bin := f.installed()
	writeQueue(t, f.cfg.Sites[0].HitQueue, 64, recordedHits(t))
	a := f.openWith(env)
	link := &captured{}
	a.SetLink(link)
	f.pass(a, 0)
	if len(link.lines) != 0 {
		t.Fatal("a heartbeat before the notifier's hello")
	}
	connect(t, a, link, f.host.now)
	f.pass(a, 2*time.Second)
	f.pass(a, 30*time.Second)
	beats := heartbeats(t, link)
	if len(beats) != 1 {
		t.Fatalf("%d heartbeats in the first minute, want 1", len(beats))
	}
	hb := beats[0]
	sum, _ := build.HashFile(filepath.Join(bin, "wea-agent"))
	if hb.Host != fixtureHost || hb.Version != "dev" || hb.BinaryHash != sum || hb.PackSequence != 5 ||
		hb.ExecFeed != wire.FeedOK || hb.AuditRules != wire.FeedOK || hb.DBAudit != wire.FeedOff ||
		hb.Bypass != wire.BypassOff || hb.Integrity != wire.IntegrityOK || hb.At != f.host.now.Add(-30*time.Second).Unix() {
		t.Fatalf("heartbeat of a healthy host: %+v", hb)
	}
	counts := map[string]uint64{}
	var total uint64
	for _, c := range hb.Cases {
		counts[c.Name] += c.N
		total += c.N
	}
	if total != uint64(len(a.Book().List())) || total == 0 || counts["contained"] == 0 {
		t.Fatalf("case counts %v for %d cases", hb.Cases, len(a.Book().List()))
	}

	// The audit daemon stops, the host is bypassed, a program changes.
	delete(f.host.outputs, "auditctl -s")
	mustWrite(t, filepath.Join(bin, "wea-attach"), "changed")
	a.host.State = HostBypassed
	f.pass(a, time.Hour)
	beats = heartbeats(t, link)
	hb = beats[len(beats)-1]
	if len(beats) != 2 || hb.ExecFeed != wire.FeedMissing || hb.AuditRules != wire.FeedMissing || hb.Bypass != wire.BypassOn || hb.Integrity != wire.IntegrityFailed {
		t.Fatalf("heartbeat of a host in trouble: %+v", hb)
	}
	// The daemon runs again but a rule is not loaded.
	f.host.outputs["auditctl -s"] = "enabled 1\nfailure 1\npid 512\n"
	f.host.outputs["auditctl -l"] = "-a always,exit -S execve -F key=wea_exec\n"
	f.pass(a, time.Hour)
	beats = heartbeats(t, link)
	if hb = beats[len(beats)-1]; hb.ExecFeed != wire.FeedOK || hb.AuditRules != wire.FeedMissing {
		t.Fatalf("heartbeat with a rule missing: %+v", hb)
	}
	// A new connection gets one after its hello, not before.
	link2 := &captured{}
	a.SetLink(link2)
	f.pass(a, time.Second)
	if len(link2.lines) != 0 {
		t.Fatal("a heartbeat before the new notifier's hello")
	}
	connect(t, a, link2, f.host.now)
	f.pass(a, time.Second)
	if len(heartbeats(t, link2)) != 1 {
		t.Fatal("no heartbeat on the new connection")
	}
	// The heartbeat names no path, no command and no case text.
	for _, l := range link2.lines {
		if bytes.Contains(l, []byte(`"type":"heartbeat"`)) && (bytes.Contains(l, []byte(bin)) || bytes.Contains(l, []byte("wea-attach"))) {
			t.Fatalf("the heartbeat carries more than status: %s", l)
		}
	}
}

// ringMem lays out a ring the way the front door does and fills it with n
// requests, one every step.
func ringMem(t testing.TB, slots, n int, step time.Duration) []byte {
	t.Helper()
	mem := make([]byte, frontdoor.RingSize(slots, 64))
	ring, err := frontdoor.NewRing(mem, slots, 64)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < n; i++ {
		ring.Put(&frontdoor.Record{Time: t0.Add(time.Duration(i) * step), Method: "GET", Path: "/a/path/that/is/not/read"})
	}
	return mem
}

func TestMeasureRing(t *testing.T) {
	window := cases.AttributionWindow
	// 20 requests a second into 64 slots: the ring holds 3.15 s.
	r, ok := MeasureRing(ringMem(t, 64, 100, 50*time.Millisecond), window)
	if !ok || !r.Full || r.Slots != 64 || r.HoldsSeconds < 3.1 || r.HoldsSeconds > 3.2 || r.PerSecond < 19.9 || r.PerSecond > 20.1 {
		t.Fatalf("a busy ring: %+v %v", r, ok)
	}
	// 20/s for 10 s with room to spare is 400 entries: the next power of two.
	if r.Suggested != 512 {
		t.Fatalf("suggested %d, want 512", r.Suggested)
	}
	if r, ok := MeasureRing(ringMem(t, 64, 100, time.Second), window); !ok || !r.Full || r.Suggested != 0 || r.HoldsSeconds != 63 {
		t.Fatalf("a ring that holds a minute: %+v %v", r, ok)
	}
	// A ring that is not full yet holds everything since the start.
	if r, ok := MeasureRing(ringMem(t, 64, 30, time.Millisecond), window); !ok || r.Full || r.Suggested != 0 {
		t.Fatalf("a ring that is not full: %+v %v", r, ok)
	}
	// Faster than the largest ring can hold.
	if r, ok := MeasureRing(ringMem(t, 64, 200, 10*time.Microsecond), window); !ok || r.Suggested != maxRingSlots {
		t.Fatalf("a very fast site: %+v %v", r, ok)
	}
	for name, mem := range map[string][]byte{"empty": nil, "short": []byte("WEARING1"), "other": make([]byte, 4096),
		"no entries": ringMem(t, 64, 0, time.Second), "one entry": ringMem(t, 64, 1, time.Second)} {
		if _, ok := MeasureRing(mem, window); ok {
			t.Errorf("%s: measured", name)
		}
	}
	// A header that lies about its size is not read past the memory.
	mem := ringMem(t, 64, 100, time.Millisecond)
	if _, ok := MeasureRing(mem[:len(mem)/2], window); ok {
		t.Error("a truncated ring was measured")
	}
}

// Review B5: a ring that holds less than the attribution window is one
// needs_help case that suggests ring-slots, and status shows the rate.
func TestRingTooSmallIsOneCase(t *testing.T) {
	f := newFixture(t)
	f.addPack(5, nil)
	env, _, _ := f.installed()
	ring := filepath.Join(filepath.Dir(f.cfg.Sites[0].HitQueue), "ring")
	if err := os.WriteFile(ring, ringMem(t, 64, 30, 50*time.Millisecond), 0o640); err != nil {
		t.Fatal(err)
	}
	a := f.openWith(env)
	f.pass(a, 0)
	if len(casesByRule(a)[RuleRingSmall]) != 0 {
		t.Fatal("a ring that is not full opened a case")
	}
	if err := os.WriteFile(ring, ringMem(t, 64, 100, 50*time.Millisecond), 0o640); err != nil {
		t.Fatal(err)
	}
	f.pass(a, 10*time.Second)
	f.pass(a, 10*time.Second)
	got := casesByRule(a)[RuleRingSmall]
	if len(got) != 1 || got[0].State != cases.NeedsHelp || got[0].Unit != "fixture-site" {
		t.Fatalf("ring cases: %+v", got)
	}
	detail := a.extras[got[0].ID].Detail
	if !strings.Contains(detail, "ring-slots") || !strings.Contains(detail, "512") || !strings.Contains(detail, "64 slots") || len(detail) > 253 {
		t.Fatalf("the case does not suggest a size: %s", detail)
	}
	// A quiet hour later the ring still shows the same burst: no new case,
	// and the operator's acknowledgement stands.
	if err := a.HandleTap(context.Background(), wire.Tap{CaseID: got[0].ID, Button: "acknowledge"}, f.host.now); err != nil {
		t.Fatal(err)
	}
	f.pass(a, time.Hour)
	if got := casesByRule(a)[RuleRingSmall]; len(got) != 1 || got[0].State != cases.Resolved {
		t.Fatalf("after the acknowledgement: %+v", got)
	}
	writeJSON(filepath.Join(f.dir, FileRun), a.runStatus(f.host.now))
	var out bytes.Buffer
	if err := Status(f.dir, &out, f.host.now); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"version: dev", "running version: dev", "running binary sha256: " + a.binaryHash, "integrity: ok",
		"ring fixture-site: 64 slots, holds 3.1 s at 20 requests/s, suggested ring-slots 512"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("status lacks %q:\n%s", want, out.String())
		}
	}
	// A larger ring that is still too small is a case of its own.
	if err := os.WriteFile(ring, ringMem(t, 128, 400, 50*time.Millisecond), 0o640); err != nil {
		t.Fatal(err)
	}
	f.pass(a, 10*time.Second)
	if got := casesByRule(a)[RuleRingSmall]; len(got) != 2 {
		t.Fatalf("after the ring grew: %+v", got)
	}
}

// Review A5: "agent inventory" prints what packsnap reads.
func TestInventoryIsWhatPacksnapReads(t *testing.T) {
	// The commands are the ones packsnap's usage names.
	if got, want := strings.Join(dpkgInventory, " "), strings.ReplaceAll(packsnap.DpkgInventoryFormat, "'", ""); got != want {
		t.Fatalf("dpkg command %q, packsnap names %q", got, want)
	}
	if got, want := strings.Join(rpmInventory, " "), strings.ReplaceAll(packsnap.RPMInventoryFormat, "'", ""); got != want {
		t.Fatalf("rpm command %q, packsnap names %q", got, want)
	}
	host := newFakeHost()
	env := host.env()
	var out bytes.Buffer
	if err := Inventory(context.Background(), env, "web-01", "", &out); err == nil {
		t.Fatal("an inventory without a package database")
	}
	host.outputs[strings.Join(dpkgInventory, " ")] = "nginx\t1.22.1-9\tnginx\t1.22.1-9\nnginx-common\t1.22.1-9\tnginx\t1.22.1-9\nlibssl3\t3.0.11-1~deb12u2\topenssl\t3.0.11-1~deb12u2\nold-config-only\t\told\t\n"
	if err := Inventory(context.Background(), env, "web-01", "", &out); err != nil {
		t.Fatal(err)
	}
	inv, err := packsnap.ParseInventory(bytes.NewReader(out.Bytes()), packsnap.Apt, "")
	if err != nil || inv.Host != "web-01" || len(inv.Packages) != 3 || !inv.HasSource {
		t.Fatalf("packsnap reads %+v, %v from:\n%s", inv, err, out.String())
	}
	if p := inv.Packages[2]; p.Package != "libssl3" || p.Version != "3.0.11-1~deb12u2" || p.Source != "openssl" {
		t.Fatalf("a package line: %+v", p)
	}

	delete(host.outputs, strings.Join(dpkgInventory, " "))
	host.outputs[strings.Join(rpmInventory, " ")] = "nginx\t1:1.20.1-14.el9\tx86_64\nopenssl-libs\t1:3.0.7-25.el9\tx86_64\n"
	out.Reset()
	if err := Inventory(context.Background(), env, "web-02", "", &out); err != nil {
		t.Fatal(err)
	}
	inv, err = packsnap.ParseInventory(bytes.NewReader(out.Bytes()), packsnap.Dnf, "")
	if err != nil || inv.Host != "web-02" || len(inv.Packages) != 2 || inv.Packages[0].Package != "nginx" || inv.Packages[0].Version != "1:1.20.1-14.el9" {
		t.Fatalf("packsnap reads %+v, %v from:\n%s", inv, err, out.String())
	}
	if err := Inventory(context.Background(), env, "not a host", "", &out); err == nil {
		t.Fatal("a host name with a space")
	}
	if err := Inventory(context.Background(), env, "web-02", "apt", &out); err == nil {
		t.Fatal("-installer apt on a host without dpkg")
	}
	// The host name comes from the agent's record when none is given.
	f := newFixture(t)
	f.addPack(5, nil)
	if name, err := InventoryHost(f.dir, ""); err != nil || name != fixtureHost {
		t.Fatalf("host from the record: %q, %v", name, err)
	}
}

// upgradeHost stands in for the service manager and for the programs
// "agent upgrade" starts. A restart "starts" whatever file is installed: a
// program whose content is in broken does not come up.
type upgradeHost struct {
	t        *testing.T
	f        *fixture
	target   string
	broken   map[string]bool // content of a program that does not stay up
	wontRun  map[string]bool // content of a program that cannot start at all
	flapping bool            // the agent restarts by itself during the settle time
	pid      int
	ran      []string
	version  string // version stamp "-version" reports; empty keeps old behavior
	arch     string // OS/ARCH "-version" reports; empty keeps old behavior
}

func (h *upgradeHost) Run(_ context.Context, c attach.Command) error {
	line := strings.Join(c.Argv, " ")
	h.ran = append(h.ran, line)
	if line != "systemctl restart "+agentUnit {
		return nil
	}
	data, err := os.ReadFile(h.target)
	if err != nil {
		return err
	}
	run := filepath.Join(h.f.dir, FileRun)
	if h.broken[string(data)] {
		os.Remove(run)
		return nil
	}
	h.pid++
	return writeJSON(run, runStatus{PID: h.pid, At: h.f.host.now, BinaryHash: build.HashText(string(data)), Version: "dev"})
}

func (h *upgradeHost) Output(_ context.Context, argv []string) (string, error) {
	if len(argv) == 2 && argv[1] == "-version" && h.version != "" {
		return filepath.Base(argv[0]) + " " + h.version + " " + h.arch + "\n", nil
	}
	if len(argv) == 4 && argv[1] == "status" {
		data, err := os.ReadFile(argv[0])
		if err != nil || h.wontRun[string(data)] {
			return "", errors.New("exec format error")
		}
		if h.flapping {
			var run runStatus
			if ok, _ := readJSON(filepath.Join(h.f.dir, FileRun), &run); ok {
				run.PID++
				writeJSON(filepath.Join(h.f.dir, FileRun), run)
			}
		}
		var out bytes.Buffer
		err = Status(h.f.dir, &out, h.f.host.now)
		return out.String(), err
	}
	if argv[0] == "systemctl" && argv[1] == "is-active" {
		return "", nil
	}
	return "", errors.New("not in the fixture")
}

func newUpgrade(t *testing.T) (*upgradeHost, *Upgrader, string) {
	f := newFixture(t)
	f.addPack(5, nil)
	env, _, bin := f.installed()
	h := &upgradeHost{t: t, f: f, target: filepath.Join(bin, "wea-agent"), broken: map[string]bool{}, wontRun: map[string]bool{}, pid: 100}
	env.Runner, env.Output = h, h.Output
	// The agent ran once: its integrity record names the installed program.
	if _, err := AcceptIntegrity(context.Background(), f.dir, f.cfg, env); err != nil {
		t.Fatal(err)
	}
	return h, &Upgrader{Env: env, Dir: f.dir, Settle: time.Second, Out: &bytes.Buffer{}}, bin
}

func content(t *testing.T, path string) string {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	return string(data)
}

func recordedBinary(t *testing.T, dir string) string {
	t.Helper()
	rec, ok, err := loadIntegrity(dir)
	if err != nil || !ok {
		t.Fatalf("integrity record: %v", err)
	}
	return rec.Items[itemAgentBinary]
}

// Review C3: the upgrade checks the hash first, keeps the previous program,
// restarts through the service manager and rolls back when status fails.
func TestUpgrade(t *testing.T) {
	ctx := context.Background()
	const oldText, newText = "agent build 1", "agent build 2"
	want := build.HashText(newText)

	t.Run("a file with another hash changes nothing", func(t *testing.T) {
		h, up, bin := newUpgrade(t)
		file := filepath.Join(t.TempDir(), "agent")
		mustWrite(t, file, "something else")
		for _, sum := range []string{want, "", "abc", strings.Repeat("g", 64)} {
			if err := up.Upgrade(ctx, sum, file); err == nil || errors.As(err, new(*UpgradeError)) {
				t.Fatalf("hash %q: %v", sum, err)
			}
		}
		if err := up.Upgrade(ctx, want, file+".missing"); err == nil {
			t.Fatal("a missing file")
		}
		entries, _ := os.ReadDir(bin)
		if content(t, h.target) != oldText || len(h.ran) != 0 || len(entries) != 3 {
			t.Fatalf("something changed: ran %v, %d files", h.ran, len(entries))
		}
	})

	t.Run("a program that does not start here changes nothing", func(t *testing.T) {
		h, up, bin := newUpgrade(t)
		file := filepath.Join(t.TempDir(), "agent")
		mustWrite(t, file, newText)
		h.wontRun[newText] = true
		if err := up.Upgrade(ctx, want, file); err == nil || !strings.Contains(err.Error(), "Nothing was changed") {
			t.Fatalf("upgrade: %v", err)
		}
		entries, _ := os.ReadDir(bin)
		if content(t, h.target) != oldText || len(h.ran) != 0 || len(entries) != 3 {
			t.Fatalf("something changed: ran %v, %d files", h.ran, len(entries))
		}
	})

	t.Run("upgrade, then rollback", func(t *testing.T) {
		h, up, _ := newUpgrade(t)
		file := filepath.Join(t.TempDir(), "agent")
		mustWrite(t, file, newText)
		// Upper case digits are the same hash.
		if err := up.Upgrade(ctx, strings.ToUpper(want), file); err != nil {
			t.Fatalf("upgrade: %v\n%s", err, up.Out)
		}
		if content(t, h.target) != newText || content(t, h.target+".prev") != oldText || content(t, h.target+".new") != "" {
			t.Fatalf("after the upgrade: %q, prev %q", content(t, h.target), content(t, h.target+".prev"))
		}
		if info, err := os.Stat(h.target); err != nil || !permIs(info.Mode(), 0o755) {
			t.Fatalf("mode of the new program: %v, %v", info.Mode(), err)
		}
		if got := strings.Join(h.ran, "; "); got != "systemctl restart wea-agent.service; systemctl restart wea-notify.service; augenrules --load" {
			t.Fatalf("commands: %s", got)
		}
		// The operator's own upgrade is not drift.
		if recordedBinary(t, up.Dir) != want {
			t.Fatal("the integrity record still names the old program")
		}
		// The same file again is nothing to do.
		h.ran = nil
		if err := up.Upgrade(ctx, want, file); err != nil || len(h.ran) != 0 {
			t.Fatalf("the same program again: %v, ran %v", err, h.ran)
		}
		if err := up.Rollback(ctx); err != nil {
			t.Fatalf("rollback: %v\n%s", err, up.Out)
		}
		if content(t, h.target) != oldText || content(t, h.target+".prev") != newText || recordedBinary(t, up.Dir) != build.HashText(oldText) {
			t.Fatalf("after the rollback: %q, prev %q", content(t, h.target), content(t, h.target+".prev"))
		}
	})

	for name, breakIt := range map[string]func(h *upgradeHost){
		"the new program does not stay up": func(h *upgradeHost) { h.broken[newText] = true },
	} {
		t.Run(name, func(t *testing.T) {
			h, up, _ := newUpgrade(t)
			// An earlier upgrade kept a program; it must survive this one.
			mustWrite(t, h.target+".prev", "agent build 0")
			file := filepath.Join(t.TempDir(), "agent")
			mustWrite(t, file, newText)
			breakIt(h)
			err := up.Upgrade(ctx, want, file)
			var failed *UpgradeError
			if !errors.As(err, &failed) || failed.Code != 3 {
				t.Fatalf("upgrade: %v\n%s", err, up.Out)
			}
			if content(t, h.target) != oldText || content(t, h.target+".prev") != "agent build 0" {
				t.Fatalf("after the failed upgrade: %q, prev %q", content(t, h.target), content(t, h.target+".prev"))
			}
			if recordedBinary(t, up.Dir) != build.HashText(oldText) {
				t.Fatal("the integrity record names the program that was taken out")
			}
			restarts := 0
			for _, c := range h.ran {
				if c == "systemctl restart "+agentUnit {
					restarts++
				}
			}
			if restarts != 2 {
				t.Fatalf("restarts: %v", h.ran)
			}
			// The previous program is the one that answers status now.
			if _, err := up.running(ctx, h.target, build.HashText(oldText), false); err != nil {
				t.Fatalf("the previous program is not running: %v", err)
			}
		})
	}

	t.Run("neither program stays up", func(t *testing.T) {
		h, up, _ := newUpgrade(t)
		file := filepath.Join(t.TempDir(), "agent")
		mustWrite(t, file, newText)
		h.broken[newText], h.broken[oldText] = true, true
		var failed *UpgradeError
		if err := up.Upgrade(ctx, want, file); !errors.As(err, &failed) || failed.Code != 4 {
			t.Fatalf("upgrade: %v", err)
		}
		if content(t, h.target) != oldText {
			t.Fatal("the previous program was not put back")
		}
	})

	t.Run("an agent that restarts during the settle time fails the check", func(t *testing.T) {
		h, up, _ := newUpgrade(t)
		file := filepath.Join(t.TempDir(), "agent")
		mustWrite(t, file, newText)
		h.flapping = true
		var failed *UpgradeError
		if err := up.Upgrade(ctx, want, file); !errors.As(err, &failed) {
			t.Fatalf("upgrade: %v", err)
		}
		if content(t, h.target) != oldText {
			t.Fatal("the previous program was not put back")
		}
	})

	t.Run("windows restarts the services", func(t *testing.T) {
		h, up, _ := newUpgrade(t)
		up.Env.GOOS = "windows"
		if err := up.restart(ctx); err != nil {
			t.Fatal(err)
		}
		if got := strings.Join(h.ran, "; "); got != "net.exe stop wea-notify; net.exe stop wea-agent /y; net.exe start wea-agent; net.exe start wea-notify" {
			t.Fatalf("commands: %s", got)
		}
		up.Env.GOOS = "plan9"
		if err := up.restart(ctx); err == nil {
			t.Fatal("a restart without a service manager")
		}
	})

	t.Run("rollback needs a kept program", func(t *testing.T) {
		h, up, _ := newUpgrade(t)
		if err := up.Rollback(ctx); err == nil || len(h.ran) != 0 {
			t.Fatalf("rollback with nothing kept: %v", err)
		}
	})
}

// Finding P-O7: on Windows the product is four services, and the integrity
// record holds each one's configuration and recovery actions. A changed
// program path, account or restart action is drift.
func TestSelfItemsRecordWindowsServices(t *testing.T) {
	answers := map[string]string{
		"sc.exe qc wea-agent 8192":               "BINARY_PATH_NAME : agent.exe run\nSERVICE_START_NAME : LocalSystem\n",
		"sc.exe qfailure wea-agent 8192":         "FAILURE_ACTIONS : RESTART -- Delay = 1000 milliseconds.\n",
		"sc.exe qc wea-notify 8192":              "BINARY_PATH_NAME : agent.exe notify\nSERVICE_START_NAME : NT SERVICE\\wea-notify\n",
		"sc.exe qc wea-frontdoor-443 8192":       "BINARY_PATH_NAME : frontdoor.exe -listen :443\nSERVICE_START_NAME : NT SERVICE\\wea-frontdoor-443\n",
		"sc.exe qfailure wea-frontdoor-443 8192": "FAILURE_ACTIONS : RESTART -- Delay = 1000 milliseconds.\n",
	}
	var asked []string
	env := &Env{GOOS: "windows", Executable: filepath.Join(t.TempDir(), "agent.exe"),
		Output: func(_ context.Context, argv []string) (string, error) {
			line := strings.Join(argv, " ")
			asked = append(asked, line)
			if out, ok := answers[line]; ok {
				return out, nil
			}
			return "", errors.New("[SC] OpenService FAILED 1060")
		}}
	cfg := &Config{Sites: []Site{{Name: "site", Port: 443}}, SysmonConfigSHA256: strings.Repeat("0", 64)}
	items := selfItems(context.Background(), env, cfg, t.TempDir())
	for _, name := range []string{"service:wea-agent", "service:wea-notify", "service:wea-frontdoor-443"} {
		if items[name] == "" {
			t.Errorf("%s is not recorded (items: %v)", name, items)
		}
	}
	// A service that is not installed is not an item, and no scheduled
	// task is asked for.
	if _, ok := items["service:wea-attach-supervise"]; ok {
		t.Error("a service the host does not have was recorded")
	}
	for _, line := range asked {
		if strings.Contains(line, "schtasks") {
			t.Errorf("a scheduled task was queried: %s", line)
		}
	}
	before := items["service:wea-frontdoor-443"]
	answers["sc.exe qfailure wea-frontdoor-443 8192"] = "FAILURE_ACTIONS : (none)\n"
	if after := selfItems(context.Background(), env, cfg, t.TempDir())["service:wea-frontdoor-443"]; after == before {
		t.Error("removed recovery actions did not change the item")
	}
	before = items["service:wea-notify"]
	answers["sc.exe qc wea-notify 8192"] = "BINARY_PATH_NAME : agent.exe notify\nSERVICE_START_NAME : NT AUTHORITY\\LocalService\n"
	if after := selfItems(context.Background(), env, cfg, t.TempDir())["service:wea-notify"]; after == before {
		t.Error("a changed account did not change the item")
	}
}

// Finding P-O7: the front door is a service. A new pack is one control
// request to it, not a stop and a start: the site keeps its front door
// while the pack changes.
func TestReloadCommandsWindows(t *testing.T) {
	cmds := ReloadCommands("windows", 443)
	if len(cmds) != 1 || strings.Join(cmds[0].Argv, " ") != "sc.exe control wea-frontdoor-443 paramchange" || cmds[0].MayFail {
		t.Fatalf("reload: %+v", cmds)
	}
	if cmds := ReloadCommands("linux", 443); len(cmds) != 1 || strings.Join(cmds[0].Argv, " ") != "systemctl reload wea-frontdoor@443.service" {
		t.Fatalf("linux reload: %+v", cmds)
	}
}

func TestWindowsInventoryIsWhatPacksnapReads(t *testing.T) {
	for got, want := range map[string]string{
		winInventoryMark: packsnap.WindowsInventoryMark, winKeyBuild: packsnap.WinKeyBuild, winKeyUBR: packsnap.WinKeyUBR,
		winKeyType: packsnap.WinKeyType, winKeyArch: packsnap.WinKeyArch, winKeyNet4: packsnap.WinKeyNet4,
		winKeyNet35: packsnap.WinKeyNet35, winKeyKB: packsnap.WinKeyKB,
	} {
		if got != want {
			t.Fatalf("the agent writes %q, packsnap reads %q", got, want)
		}
	}
	host := newFakeHost()
	env := host.env()
	env.GOOS = "windows"
	var out bytes.Buffer
	if err := Inventory(context.Background(), env, "iis-01", "", &out); err == nil {
		t.Fatal("an inventory without the registry")
	}
	reg := func(key, name, kind, value string) {
		host.outputs[strings.Join(regQueryArgv(key, name), " ")] = "\r\n" + strings.Replace(key, "HKLM", "HKEY_LOCAL_MACHINE", 1) +
			"\r\n    " + name + "    " + kind + "    " + value + "\r\n\r\n"
	}
	reg(regWindows, "CurrentBuild", "REG_SZ", "20348")
	reg(regWindows, "UBR", "REG_DWORD", "0x139c")
	reg(regWindows, "InstallationType", "REG_SZ", "Server Core")
	reg(regEnv, "PROCESSOR_ARCHITECTURE", "REG_SZ", "AMD64")
	reg(regNet4, "Release", "REG_DWORD", "0x80ff1")
	if err := Inventory(context.Background(), env, "iis-01", "", &out); err == nil {
		t.Fatal("an inventory without the list of updates")
	}
	host.outputs[strings.Join(systeminfoArgv(env), " ")] = "Host Name:  IIS-01\r\nHotfix(s):  2 Hotfix(s) Installed.\r\n            [01]: KB5133464\r\n            [02]: KB5031988\r\nNetwork Card(s): 1 NIC(s) Installed.\r\n            [01]: Intel\r\n"
	if err := Inventory(context.Background(), env, "iis-01", "", &out); err != nil {
		t.Fatal(err)
	}
	h, err := packsnap.ParseWindowsInventory(bytes.NewReader(out.Bytes()), "")
	if err != nil || h.Host != "iis-01" || h.Build != 20348 || h.UBR != 5020 || h.Type != "Server Core" || h.Arch != "AMD64" ||
		h.Net4Release != 528369 || h.Net35 || len(h.KBs) != 2 || !h.KBs["KB5133464"] {
		t.Fatalf("packsnap reads %+v, %v from:\n%s", h, err, out.String())
	}
	// On another system the Windows inventory is asked for by name.
	env.GOOS = "linux"
	out.Reset()
	if err := Inventory(context.Background(), env, "iis-01", "msu", &out); err != nil || !strings.Contains(out.String(), "os-build\t20348") {
		t.Fatalf("-installer msu: %v\n%s", err, out.String())
	}
}
