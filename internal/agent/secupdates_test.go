package agent

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"testing"
	"time"

	"web-edge-agent/internal/agent/wire"
	"web-edge-agent/internal/attach"
	cases "web-edge-agent/internal/case"
	"web-edge-agent/internal/pack"
	"web-edge-agent/internal/telegram"
	"web-edge-agent/internal/updates"
)

// The package manager of the fixture host: what it prints for a pending set
// of two security updates, and the command lines the agent may run for it.
const (
	osDebian = "PRETTY_NAME=\"Debian GNU/Linux 12 (bookworm)\"\nID=debian\nVERSION_ID=\"12\"\nVERSION_CODENAME=bookworm\n"
	osAlma   = "NAME=\"AlmaLinux\"\nID=\"almalinux\"\nID_LIKE=\"rhel centos fedora\"\nVERSION_ID=\"9.4\"\n"

	aptTwo = "Reading package lists...\nBuilding dependency tree...\n" +
		"Inst apache2 [2.4.71-1~deb12u1] (2.4.72-1~deb12u1 Debian-Security:12/oldstable-security [amd64])\n" +
		"Inst libc6 [2.36-9+deb12u14] (2.36-9+deb12u15 Debian-Security:12/oldstable-security [amd64])\n" +
		"Inst fixture-tool [1.0-1] (1.0-2 Debian:12.12/oldstable [amd64])\n" +
		"Conf apache2 (2.4.72-1~deb12u1 Debian-Security:12/oldstable-security [amd64])\n" +
		"Conf libc6 (2.36-9+deb12u15 Debian-Security:12/oldstable-security [amd64])\n"
	aptOne = "Inst apache2 [2.4.71-1~deb12u1] (2.4.72-1~deb12u1 Debian-Security:12/oldstable-security [amd64])\n"

	askRefresh = "apt-get -q update"
	askUpgrade = "env LC_ALL=C apt-get -s upgrade"
	askSources = "dpkg-query -W -f=${Package} ${source:Package} ${Version}\n"
	twoTargets = " apache2=2.4.72-1~deb12u1 libc6=2.36-9+deb12u15"
	twoBefore  = " apache2=2.4.71-1~deb12u1 libc6=2.36-9+deb12u14"
	aptFlags   = " --no-install-recommends -o Dpkg::Options::=--force-confold"
	askSimTwo  = "env LC_ALL=C apt-get install --only-upgrade" + aptFlags + " -s" + twoTargets
	runTwo     = "env DEBIAN_FRONTEND=noninteractive NEEDRESTART_SUSPEND=1 apt-get install --only-upgrade" + aptFlags + " -y" + twoTargets
	askSimBack = "env LC_ALL=C apt-get install --allow-downgrades" + aptFlags + " -s" + twoBefore
	runBack    = "env DEBIAN_FRONTEND=noninteractive NEEDRESTART_SUSPEND=1 apt-get install --allow-downgrades" + aptFlags + " -y" + twoBefore
	simTwo     = "Inst apache2 [2.4.71-1~deb12u1] (2.4.72-1~deb12u1 Debian-Security:12/oldstable-security [amd64])\n" +
		"Inst libc6 [2.36-9+deb12u14] (2.36-9+deb12u15 Debian-Security:12/oldstable-security [amd64])\n"
	simBack = "Inst apache2 [2.4.72-1~deb12u1] (2.4.71-1~deb12u1 Debian-Security:12/oldstable-security [amd64])\n" +
		"Inst libc6 [2.36-9+deb12u15] (2.36-9+deb12u14 Debian-Security:12/oldstable-security [amd64])\n"
	restartSite = "systemctl try-restart fixture.service"
	restartDB   = "systemctl try-restart fixture-db.service"
	bootFirst   = "11111111-1111-4111-8111-111111111111\n"
	bootSecond  = "22222222-2222-4222-8222-222222222222\n"
)

// updHost is the fixture host with a package manager. The package database
// answers from versions, and an install the agent runs changes it.
type updHost struct {
	*wired
	versions map[string]string
	// stale leaves the package database as it was after an install.
	stale bool
}

func (u *updHost) Run(ctx context.Context, cmd attach.Command) error {
	err := u.wired.containFixture.Run(ctx, cmd)
	if err == nil && !u.stale && len(cmd.Argv) > 4 && cmd.Argv[0] == "env" && cmd.Argv[3] == "apt-get" {
		for _, arg := range cmd.Argv {
			if name, version, ok := strings.Cut(arg, "="); ok && updates.ValidName(updates.Apt, name) {
				u.versions[name] = version
			}
		}
	}
	return err
}

func (u *updHost) hostFile(name, content string) {
	put(u.t, filepath.Join(u.a.env.Root, filepath.FromSlash(name)), content, 0o644)
}

func thresholds(values map[string]uint64, more ...func(*pack.SitePart)) func(*pack.RulePart, *pack.SitePart) {
	return func(_ *pack.RulePart, s *pack.SitePart) {
		if s.Thresholds == nil {
			s.Thresholds = map[string]uint64{}
		}
		for name, v := range values {
			s.Thresholds[name] = v
		}
		for _, m := range more {
			m(s)
		}
	}
}

// newUpdates is a Debian 12 fixture host with two pending security updates
// and one site that has a health probe.
func newUpdates(t *testing.T, change func(*pack.RulePart, *pack.SitePart)) *updHost {
	t.Helper()
	u := &updHost{versions: map[string]string{"apache2": "2.4.71-1~deb12u1", "libc6": "2.36-9+deb12u14"}}
	u.wired = newWired(t, "linux", func(_ string, site *Site) { site.Probes = []string{probeHealth} }, change)
	u.a.env.Runner, u.a.env.Local = u, time.UTC
	plain := u.a.env.Output
	u.a.env.Output = func(ctx context.Context, argv []string) (string, error) {
		if len(argv) > 3 && argv[0] == "dpkg-query" && strings.HasPrefix(argv[2], "-f=${binary:Package}") {
			var b strings.Builder
			for _, name := range argv[3:] {
				if v, ok := u.versions[name]; ok {
					b.WriteString(name + " " + v + "\n")
				}
			}
			return b.String(), nil
		}
		return plain(ctx, argv)
	}
	u.hostFile("etc/os-release", osDebian)
	u.hostFile("proc/sys/kernel/random/boot_id", bootFirst)
	u.host.outputs[askRefresh] = ""
	u.host.outputs[askUpgrade] = aptTwo
	u.host.outputs[askSources] = "apache2 apache2 2.4.71-1~deb12u1\nlibc6 glibc 2.36-9+deb12u14\n"
	u.host.outputs[askSimTwo] = simTwo
	u.host.outputs[askSimBack] = simBack
	return u
}

var ctxb = context.Background()

// scan runs one scan and the pass that collects it.
func (u *updHost) scan(now time.Time) {
	u.a.startUpdateScan(ctxb, now)
	u.a.collectUpdates(ctxb, now)
}

func (u *updHost) pass(now time.Time) { u.a.collectUpdates(ctxb, now) }

func (u *updHost) theCase(t *testing.T) (cases.Case, *updateRecord) {
	t.Helper()
	var found []cases.Case
	for _, c := range u.a.Book().List() {
		if c.Rule == RuleUpdates && c.State == cases.Patching {
			found = append(found, c)
		}
	}
	if len(found) != 1 {
		t.Fatalf("security-updates cases: %+v", found)
	}
	x := u.a.extras[found[0].ID]
	if x == nil || x.Updates == nil {
		t.Fatalf("case %d has no record", found[0].ID)
	}
	return found[0], x.Updates
}

func (u *updHost) help() []cases.Case {
	var out []cases.Case
	for _, c := range u.a.Book().List() {
		if c.Rule == RuleUpdates && c.State == cases.NeedsHelp {
			out = append(out, c)
		}
	}
	return out
}

// asked returns the last advise request on the link.
func (u *updHost) asked(t *testing.T) wire.Advise {
	t.Helper()
	var last *wire.Advise
	for _, m := range u.link.messages(t) {
		if a, ok := m.(wire.Advise); ok {
			last = &a
		}
	}
	if last == nil {
		t.Fatal("no advise request was sent")
	}
	return *last
}

// advised answers the last advise request: every package looked up, and
// the named ids of the first package exploited. The pass after it collects
// an install the answer started.
func (u *updHost) advised(t *testing.T, now time.Time, kev bool, exploited ...string) {
	t.Helper()
	q := u.asked(t)
	reply := wire.Advised{ID: q.ID, KEV: kev, Packages: make([]wire.AdvisedPackage, len(q.Packages))}
	if kev {
		reply.KEVAt = now.Unix()
	}
	for i := range reply.Packages {
		reply.Packages[i].Looked = true
	}
	reply.Packages[0].CVEs = append([]string{"CVE-2026-2222"}, exploited...)
	reply.Packages[0].Exploited = exploited
	u.line(t, now)(wire.EncodeAdvised(reply))
	u.pass(now)
}

// approve taps the install button and runs the pass that collects the
// install.
func (u *updHost) approve(t *testing.T, id uint64, now time.Time) {
	t.Helper()
	if err := u.tap(id, "approve_install", now); err != nil {
		t.Fatal(err)
	}
	u.pass(now)
}

func (u *updHost) line(t *testing.T, now time.Time) func([]byte, error) {
	return func(line []byte, err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
		u.a.HandleLine(ctxb, bytes.TrimSpace(line), now)
	}
}

// probeAsked returns the id of the last probe on the link.
func (u *updHost) probeAsked(t *testing.T) wire.Probe {
	t.Helper()
	var last *wire.Probe
	for _, m := range u.link.messages(t) {
		if p, ok := m.(wire.Probe); ok {
			last = &p
		}
	}
	if last == nil {
		t.Fatal("no probe was sent")
	}
	return *last
}

func (u *updHost) answerProbe(t *testing.T, now time.Time, status ...int) {
	t.Helper()
	u.line(t, now)(wire.EncodeProbed(u.probeAsked(t).ID, status))
}

func (u *updHost) ran() []string { return u.host.argvs() }

// The simulation of an upgrade as a Debian 12 host printed it opens one
// case for the 28 pending security updates. Nothing is installed, and the
// notifier is asked about them by source package.
func TestSecurityUpdatesOneCaseForTheSet(t *testing.T) {
	u := newUpdates(t, nil)
	full, err := os.ReadFile(filepath.Join("..", "updates", "testdata", "apt-simulate-upgrade-debian12.txt"))
	if err != nil {
		t.Fatal(err)
	}
	u.host.outputs[askUpgrade] = string(full)
	u.scan(t0)
	c, rec := u.theCase(t)
	x := u.a.extras[c.ID]
	if c.State != cases.Patching || len(rec.Packages) != 28 || rec.KeptBack != 1 || rec.Stage != updPending || rec.Distro != "debian" || rec.Release != "bookworm" {
		t.Fatalf("case %+v, record %+v", c, rec)
	}
	if !strings.HasPrefix(x.Detail, "28 security updates pending: apache2, apache2-bin, ") || !strings.Contains(x.Detail, " more") ||
		!strings.Contains(x.Detail, "1 more need a new package") || len(x.Detail) > telegram.MaxField {
		t.Fatalf("detail: %q", x.Detail)
	}
	if got := u.a.pending(c); !reflect.DeepEqual(got, []telegram.Kind{telegram.ApproveInstall}) || x.Item == "" {
		t.Fatalf("pending %v, item %q", got, x.Item)
	}
	if len(u.ran()) != 0 {
		t.Fatalf("the scan ran %v", u.ran())
	}
	q := u.asked(t)
	if q.Distro != "debian" || q.Release != "bookworm" || len(q.Packages) != 28 {
		t.Fatalf("question: %+v", q)
	}
	sent := map[string]wire.AdvisePackage{}
	for _, p := range q.Packages {
		sent[p.Name] = p
	}
	// libc6 is asked about as its source package; apache2 is its own.
	if p := sent["glibc"]; p.Installed != "2.36-9+deb12u14" || p.Candidate != "2.36-9+deb12u15" {
		t.Fatalf("glibc: %+v", sent)
	}
	if _, ok := sent["apache2"]; !ok {
		t.Fatalf("apache2: %+v", sent)
	}
	// Nothing of the host is in the question but package names, versions
	// and the release.
	for _, line := range u.link.lines {
		if bytes.Contains(line, []byte(`"type":"advise"`)) && (bytes.Contains(line, []byte(fixtureHost)) || bytes.Contains(line, []byte("fixture-site")) || bytes.Contains(line, []byte(u.root))) {
			t.Fatalf("the question names the host or a site: %s", line)
		}
	}

	// The same set again: the same case. Another set: still the same case,
	// with the new set.
	u.scan(t0.Add(6 * time.Hour))
	u.host.outputs[askUpgrade] = aptTwo
	u.scan(t0.Add(12 * time.Hour))
	c2, rec := u.theCase(t)
	if c2.ID != c.ID || len(rec.Packages) != 2 || x.Detail != "2 security updates pending: apache2, libc6." {
		t.Fatalf("case %d, detail %q", c2.ID, x.Detail)
	}
	// Nothing pending any more: the case ends, and a later set opens a new
	// one.
	u.host.outputs[askUpgrade] = "Reading package lists...\n0 upgraded, 0 newly installed, 0 to remove and 0 not upgraded.\n"
	u.scan(t0.Add(18 * time.Hour))
	if got, _ := u.a.Book().Get(c.ID); got.State != cases.Resolved {
		t.Fatalf("the case is %s", got.State)
	}
	u.host.outputs[askUpgrade] = aptOne
	u.scan(t0.Add(24 * time.Hour))
	open := 0
	for _, k := range u.a.Book().List() {
		if k.Rule == RuleUpdates && k.State == cases.Patching && k.ID != c.ID {
			open++
		}
	}
	if open != 1 {
		t.Fatalf("cases after a new set: %+v", u.a.Book().List())
	}
}

// Without auto mode the install waits for the operator's button. The tap
// installs exactly the listed packages at the listed versions, restarts the
// site's own units, asks the health probe, and the case is resolved.
func TestSecurityUpdatesInstallByTap(t *testing.T) {
	u := newUpdates(t, nil)
	u.scan(t0)
	u.advised(t, t0.Add(time.Second), true)
	u.pass(t0.Add(10 * time.Second))
	c, rec := u.theCase(t)
	if len(u.ran()) != 0 || !rec.Advised || !rec.Checked || rec.Stage != updPending {
		t.Fatalf("before the tap: ran %v, record %+v", u.ran(), rec)
	}
	if offer := u.offer(t, c.ID, t0.Add(11*time.Second)); !reflect.DeepEqual(offer, []string{"approve_install"}) {
		t.Fatalf("offer: %v", offer)
	}
	if err := u.tap(c.ID, "reboot_host", t0.Add(20*time.Second)); !errors.Is(err, ErrNotPending) {
		t.Fatalf("a restart before the install: %v", err)
	}
	if err := u.tap(c.ID, "approve_install", t0.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	u.pass(t0.Add(time.Minute))
	if got := u.ran(); !reflect.DeepEqual(got, []string{runTwo, restartDB, restartSite}) {
		t.Fatalf("the install ran %v", got)
	}
	if rec.Stage != updProbing || !reflect.DeepEqual(rec.Prev, map[string]string{"apache2": "2.4.71-1~deb12u1", "libc6": "2.36-9+deb12u14"}) {
		t.Fatalf("after the install: %+v", rec)
	}
	if p := u.probeAsked(t); !reflect.DeepEqual(p.URLs, []string{probeHealth}) {
		t.Fatalf("probe: %+v", p)
	}
	if got := u.a.pending(c); got != nil {
		t.Fatalf("buttons while the probe is asked: %v", got)
	}
	u.answerProbe(t, t0.Add(2*time.Minute), 200)
	got, _ := u.a.Book().Get(c.ID)
	if got.State != cases.Resolved || u.a.extras[c.ID].Detail != "Installed 2 security updates: apache2, libc6. Restarted 2 services." {
		t.Fatalf("case %s, detail %q", got.State, u.a.extras[c.ID].Detail)
	}
	if len(u.help()) != 0 || len(u.ran()) != 3 {
		t.Fatalf("help %+v, ran %v", u.help(), u.ran())
	}
}

// With every site of the pack in auto mode the install starts by itself,
// once the notifier answered or was waited for long enough.
func TestSecurityUpdatesAutoMode(t *testing.T) {
	u := newUpdates(t, thresholds(nil, autoMode))
	u.scan(t0)
	u.pass(t0.Add(time.Minute))
	c, rec := u.theCase(t)
	if len(u.ran()) != 0 || u.a.pending(c) != nil {
		t.Fatalf("before the answer: ran %v, pending %v", u.ran(), u.a.pending(c))
	}
	u.advised(t, t0.Add(2*time.Minute), true)
	u.pass(t0.Add(2 * time.Minute))
	if got := u.ran(); len(got) != 3 || got[0] != runTwo || !rec.Auto {
		t.Fatalf("auto install ran %v", got)
	}
	if !u.a.isAutoApplied(u.a.extras[c.ID]) {
		t.Fatal("the notice does not say the install started by itself")
	}

	// No answer: after the wait the set is installed as not checked, and
	// the case says the check did not run.
	v := newUpdates(t, thresholds(nil, autoMode))
	v.scan(t0)
	v.pass(t0.Add(adviseWait - time.Second))
	if len(v.ran()) != 0 {
		t.Fatalf("inside the wait: ran %v", v.ran())
	}
	v.stale = true // the install is not seen: the case keeps its pending text
	v.pass(t0.Add(adviseWait))
	v.pass(t0.Add(adviseWait + 10*time.Second))
	c, rec = v.theCase(t)
	if !rec.Advised || rec.Checked || len(rec.Exploited) != 0 || len(v.ran()) != 1 {
		t.Fatalf("after the wait: %+v, ran %v", rec, v.ran())
	}
	if d := v.a.extras[c.ID].Detail; !strings.Contains(d, "The exploited check did not run.") {
		t.Fatalf("detail: %q", d)
	}
}

// Threshold 2: a set that holds an exploited CVE installs without a tap,
// whatever the sites' mode. Threshold 1 waits for the button, and so does a
// set the catalogue could not be read for.
func TestSecurityUpdatesExploited(t *testing.T) {
	u := newUpdates(t, thresholds(map[string]uint64{ThresholdSecurityUpdates: 2}))
	u.scan(t0)
	u.advised(t, t0.Add(time.Second), true, "CVE-2026-1111")
	c, rec := u.theCase(t)
	if got := u.ran(); len(got) != 3 || got[0] != runTwo || !rec.Auto || !reflect.DeepEqual(rec.Exploited, []string{"CVE-2026-1111"}) {
		t.Fatalf("an exploited set: ran %v, record %+v", got, rec)
	}
	if d := u.a.extras[c.ID].Detail; !strings.Contains(d, "Fixes known exploited CVE-2026-1111.") {
		t.Fatalf("detail: %q", d)
	}

	v := newUpdates(t, thresholds(map[string]uint64{ThresholdSecurityUpdates: 2}))
	v.scan(t0)
	v.advised(t, t0.Add(time.Second), true)
	v.pass(t0.Add(time.Minute))
	if len(v.ran()) != 0 {
		t.Fatalf("a set with no exploited id ran %v", v.ran())
	}

	w := newUpdates(t, nil)
	w.scan(t0)
	w.advised(t, t0.Add(time.Second), true, "CVE-2026-1111")
	w.pass(t0.Add(time.Minute))
	c, _ = w.theCase(t)
	if d := w.a.extras[c.ID].Detail; len(w.ran()) != 0 || d != "2 security updates pending: apache2, libc6. Known exploited: CVE-2026-1111." {
		t.Fatalf("threshold 1: ran %v, detail %q", w.ran(), d)
	}

	// The catalogue was not read: nothing counts as exploited.
	z := newUpdates(t, thresholds(map[string]uint64{ThresholdSecurityUpdates: 2}))
	z.scan(t0)
	z.advised(t, t0.Add(time.Second), false)
	z.pass(t0.Add(time.Minute))
	c, rec = z.theCase(t)
	if d := z.a.extras[c.ID].Detail; len(z.ran()) != 0 || rec.Checked || !strings.HasSuffix(d, "The exploited check did not run.") {
		t.Fatalf("without the catalogue: ran %v, detail %q", z.ran(), d)
	}
}

// An answer is taken only for the agent's own question and only with one
// entry for each package asked about.
func TestSecurityUpdatesAnswerMustFit(t *testing.T) {
	u := newUpdates(t, thresholds(map[string]uint64{ThresholdSecurityUpdates: 2}))
	u.scan(t0)
	q := u.asked(t)
	entry := wire.AdvisedPackage{Looked: true, CVEs: []string{"CVE-2026-1111"}, Exploited: []string{"CVE-2026-1111"}}
	dropped := u.a.Dropped
	u.line(t, t0)(wire.EncodeAdvised(wire.Advised{ID: q.ID + 100, KEV: true, KEVAt: 1, Packages: []wire.AdvisedPackage{entry, entry}}))
	_, rec := u.theCase(t)
	if rec.Advised || len(rec.Exploited) != 0 || u.a.Dropped != dropped+1 {
		t.Fatalf("an answer with another id was taken: %+v", rec)
	}
	u.line(t, t0)(wire.EncodeAdvised(wire.Advised{ID: q.ID, KEV: true, KEVAt: 1, Packages: []wire.AdvisedPackage{entry, entry, entry}}))
	if !rec.Advised || rec.Checked || len(rec.Exploited) != 0 || len(u.ran()) != 0 {
		t.Fatalf("an answer with one entry too many: %+v, ran %v", rec, u.ran())
	}
}

// A simulation that would remove a package, install a new one or change a
// package outside the set installs nothing and is needs_help.
func TestSecurityUpdatesSimulationRefuses(t *testing.T) {
	for name, sim := range map[string]string{
		"a removal":             simTwo + "Remv fixture-old [1.0-1]\n",
		"a new package":         simTwo + "Inst fixture-extra (1.1-1 Debian:12.12/oldstable [amd64])\n",
		"a package outside":     simTwo + "Inst fixture-tool [1.0-1] (1.0-2 Debian:12.12/oldstable [amd64])\n",
		"another version":       strings.Replace(simTwo, "(2.36-9+deb12u15", "(2.36-9+deb12u16", 1),
		"nothing":               "Reading package lists...\n",
		"no output of the tool": "",
	} {
		u := newUpdates(t, thresholds(nil, autoMode))
		u.host.outputs[askSimTwo] = sim
		u.scan(t0)
		u.advised(t, t0.Add(time.Second), true)
		u.pass(t0.Add(time.Minute))
		u.pass(t0.Add(2 * time.Minute))
		c, rec := u.theCase(t)
		help := u.help()
		if len(u.ran()) != 0 || len(help) != 1 || rec.Stage != updPending || !rec.Failed {
			t.Fatalf("%s: ran %v, help %+v, record %+v", name, u.ran(), help, rec)
		}
		if !strings.Contains(help[0].Reason, "Nothing was installed") {
			t.Fatalf("%s: reason %q", name, help[0].Reason)
		}
		// The set is not tried again by itself; the button is offered.
		if got := u.a.pending(c); !reflect.DeepEqual(got, []telegram.Kind{telegram.ApproveInstall}) {
			t.Fatalf("%s: pending %v", name, got)
		}
		// A simulation that passes later installs, and the condition ends.
		u.host.outputs[askSimTwo] = simTwo
		u.approve(t, c.ID, t0.Add(3*time.Minute))
		if got := u.ran(); len(got) != 3 || got[0] != runTwo || len(u.help()) != 0 {
			t.Fatalf("%s: after the tap ran %v, help %+v", name, got, u.help())
		}
	}
}

// A name or a version that is not a package's never reaches a command.
func TestSecurityUpdatesNamesAreChecked(t *testing.T) {
	for _, versions := range []map[string]string{
		{"apache2": "2.4.72-1~deb12u1", "-o": "1.0"},
		{"apache2": "2.4.72 -y"},
		{"apache2 libc6": "1.0"},
		{"apache2": ""},
		{},
	} {
		if targets, err := updateTargets(updates.Apt, versions); err == nil {
			t.Errorf("%v made the arguments %v", versions, targets)
		}
	}
	if _, err := updateTargets(updates.Dnf, map[string]string{"fixture": "1.0-1.el9"}); err == nil {
		t.Error("a dnf name without an architecture made an argument")
	}
	if _, err := updateTargets("zypper", map[string]string{"fixture": "1.0"}); err == nil {
		t.Error("an unknown package manager made an argument")
	}
	targets, err := updateTargets(updates.Dnf, map[string]string{"fixture-tls.x86_64": "1:3.0.7-28.el9_4", "fixture-httpd.x86_64": "2.4.57-11.el9_4.1"})
	if err != nil || !reflect.DeepEqual(targets, []string{"fixture-httpd-2.4.57-11.el9_4.1.x86_64", "fixture-tls-1:3.0.7-28.el9_4.x86_64"}) {
		t.Fatalf("dnf targets %v: %v", targets, err)
	}
	if got := strings.Join(updateArgv(updates.Dnf, targets, false, false, false), " "); got != "env LC_ALL=C dnf upgrade --security --setopt=install_weak_deps=False -y" {
		t.Fatalf("dnf install: %s", got)
	}
	if got := strings.Join(updateArgv(updates.Dnf, targets, true, true, false), " "); got != "dnf downgrade --assumeno fixture-httpd-2.4.57-11.el9_4.1.x86_64 fixture-tls-1:3.0.7-28.el9_4.x86_64" {
		t.Fatalf("dnf rollback simulation: %s", got)
	}
}

// An install that fails, or after which a listed version is not installed,
// is needs_help and is not started again without a tap.
func TestSecurityUpdatesInstallFails(t *testing.T) {
	u := newUpdates(t, thresholds(nil, autoMode))
	u.stale = true
	u.scan(t0)
	u.advised(t, t0.Add(time.Second), true)
	u.pass(t0.Add(time.Minute))
	_, rec := u.theCase(t)
	if got := u.ran(); len(got) != 1 || len(u.help()) != 1 || !rec.Failed || rec.Stage != updPending {
		t.Fatalf("ran %v, help %+v, record %+v", got, u.help(), rec)
	}
	// The next scan lists the same set: it waits for a tap.
	u.scan(t0.Add(time.Hour))
	u.advised(t, t0.Add(time.Hour), true)
	u.pass(t0.Add(2 * time.Hour))
	if len(u.ran()) != 1 {
		t.Fatalf("the failed set was installed again: %v", u.ran())
	}

	v := newUpdates(t, thresholds(nil, autoMode))
	v.refuse = "apt-get install"
	v.scan(t0)
	v.advised(t, t0.Add(time.Second), true)
	if got := v.ran(); len(got) != 1 || len(v.help()) != 1 {
		t.Fatalf("a failing installer: ran %v, help %+v", got, v.help())
	}
}

// A failing health probe after the install puts the previous versions back,
// under the same simulation rule, and the set is not installed again by
// itself.
func TestSecurityUpdatesRollBack(t *testing.T) {
	u := newUpdates(t, thresholds(nil, autoMode))
	u.scan(t0)
	u.advised(t, t0.Add(time.Second), true)
	u.answerProbe(t, t0.Add(time.Minute), 503)
	u.pass(t0.Add(time.Minute))
	c, rec := u.theCase(t)
	want := []string{runTwo, restartDB, restartSite, runBack, restartDB, restartSite}
	if got := u.ran(); !reflect.DeepEqual(got, want) {
		t.Fatalf("ran %v", got)
	}
	if u.versions["libc6"] != "2.36-9+deb12u14" || rec.Stage != updAttention || len(u.help()) != 1 || !strings.Contains(u.help()[0].Reason, "previous versions were installed again") {
		t.Fatalf("after the rollback: %v, %+v, help %+v", u.versions, rec, u.help())
	}
	if got := u.a.pending(c); !reflect.DeepEqual(got, []telegram.Kind{telegram.Acknowledge}) {
		t.Fatalf("pending %v", got)
	}
	// While the case waits, a scan changes nothing.
	u.scan(t0.Add(time.Hour))
	if len(u.ran()) != len(want) {
		t.Fatalf("ran %v", u.ran())
	}
	// Acknowledged: the next scan opens a new case for the same set, which
	// waits for a tap even in auto mode.
	if err := u.tap(c.ID, "acknowledge", t0.Add(2*time.Hour)); err != nil {
		t.Fatal(err)
	}
	u.scan(t0.Add(3 * time.Hour))
	u.advised(t, t0.Add(3*time.Hour), true)
	u.pass(t0.Add(4 * time.Hour))
	next, rec := u.theCase(t)
	if next.ID == c.ID || len(u.ran()) != len(want) || !rec.Failed {
		t.Fatalf("the set that was rolled back: case %d, ran %v, record %+v", next.ID, u.ran(), rec)
	}
	if got := u.a.pending(next); !reflect.DeepEqual(got, []telegram.Kind{telegram.ApproveInstall}) {
		t.Fatalf("pending %v", got)
	}

	// A rollback whose simulation would change another package is not run.
	v := newUpdates(t, thresholds(nil, autoMode))
	v.host.outputs[askSimBack] = simBack + "Remv fixture-old [1.0-1]\n"
	v.scan(t0)
	v.advised(t, t0.Add(time.Second), true)
	v.answerProbe(t, t0.Add(time.Minute), 0)
	v.pass(t0.Add(time.Minute))
	if got := v.ran(); len(got) != 3 || v.versions["libc6"] != "2.36-9+deb12u15" || len(v.help()) != 1 || !strings.Contains(v.help()[0].Reason, "could not be installed again") {
		t.Fatalf("a refused rollback: ran %v, help %+v", got, v.help())
	}
}

// What is restarted after an install: the services needrestart names, never
// a protected unit, a unit that carries logins or the network, or a unit a
// hold keeps stopped.
func TestSecurityUpdatesRestarts(t *testing.T) {
	for unit, want := range map[string]bool{
		"apache2.service": true, "fixture.service": true, "cron.service": true, "php8.2-fpm.service": true,
		"ssh.service": false, "sshd.service": false, "wea-agent.service": false, "wea-frontdoor@443.service": false,
		"systemd-logind.service": false, "dbus.service": false, "dbus-broker.service": false, "init.scope": false,
		"user@1000.service": false, "getty@tty1.service": false, "serial-getty@ttyS0.service": false,
		"networking.service": false, "NetworkManager.service": false, "held.service": false,
		"apache2.service; reboot": false, "-f.service": false, "": false, "apache2.socket": false,
	} {
		if got := restartable(unit, map[string]bool{"held.service": true}); got != want {
			t.Errorf("restartable(%q) = %v", unit, got)
		}
	}
	u := newUpdates(t, nil)
	u.host.outputs["needrestart -b"] = "NEEDRESTART-VER: 3.6\nNEEDRESTART-KSTA: 1\nNEEDRESTART-SVC: apache2.service\nNEEDRESTART-SVC: ssh.service\n" +
		"NEEDRESTART-SVC: dbus.service\nNEEDRESTART-SVC: systemd-logind.service\nNEEDRESTART-SVC: user@1000.service\nNEEDRESTART-SVC: fixture.service\nNEEDRESTART-SVC: apache2.service\n"
	job := updateJob{caseID: 1, manager: updates.Apt, versions: map[string]string{"apache2": "2.4.72-1~deb12u1", "libc6": "2.36-9+deb12u15"},
		siteUnits: []string{"fixture-db.service", "fixture.service"}, held: map[string]bool{"fixture.service": true}}
	d := changePackages(ctxb, u.a.env, job)
	if d.err != nil || !reflect.DeepEqual(d.restarted, []string{"apache2.service"}) || d.skipped != 5 || d.reboot {
		t.Fatalf("done: %+v", d)
	}
	if got := u.ran(); !reflect.DeepEqual(got, []string{runTwo, "systemctl try-restart apache2.service"}) {
		t.Fatalf("ran %v", got)
	}
	// A kernel that waits for a restart is a restart of the host.
	u.host.outputs["needrestart -b"] = "NEEDRESTART-KSTA: 3\n"
	u.versions = map[string]string{"apache2": "2.4.71-1~deb12u1", "libc6": "2.36-9+deb12u14"}
	if d := changePackages(ctxb, u.a.env, job); d.err != nil || !d.reboot || len(d.restarted) != 0 {
		t.Fatalf("a pending kernel: %+v", d)
	}
}

// A unit a hold_service keeps stopped is not started by an install.
func TestSecurityUpdatesLeaveAHeldUnit(t *testing.T) {
	u := newUpdates(t, func(r *pack.RulePart, s *pack.SitePart) {
		arm(RuleShell, cases.HoldService)(r, s)
	})
	u.host.outputs[askPS] = fixturePS
	u.host.outputs[askMainPID] = "100\n"
	u.a.Signal(ctxb, child(120, t0), t0)
	if len(u.byState(cases.Held)) != 1 || !u.a.heldUnits()["fixture.service"] {
		t.Fatalf("the unit is not held: %+v", u.a.Book().List())
	}
	u.host.ran = nil
	u.scan(t0.Add(time.Minute))
	u.advised(t, t0.Add(time.Minute), true)
	c, _ := u.theCase(t)
	u.approve(t, c.ID, t0.Add(2*time.Minute))
	if got := u.ran(); !reflect.DeepEqual(got, []string{runTwo, restartDB}) {
		t.Fatalf("ran %v", got)
	}
}

func (u *updHost) installed(t *testing.T) (cases.Case, *updateRecord) {
	t.Helper()
	u.hostFile("run/reboot-required", "*** System restart required ***\n")
	u.scan(t0)
	u.advised(t, t0.Add(time.Second), true)
	c, rec := u.theCase(t)
	if rec.Stage == updPending {
		u.approve(t, c.ID, t0.Add(2*time.Second))
	}
	u.answerProbe(t, t0.Add(time.Minute), 200)
	if rec.Stage != updReboot || !rec.NeedsReboot || c.State != cases.Patching {
		t.Fatalf("after the install: %+v", rec)
	}
	return c, rec
}

func (u *updHost) reboots() int {
	n := 0
	for _, argv := range u.ran() {
		if argv == "systemctl reboot" {
			n++
		}
	}
	return n
}

// newBoot is the host after its restart: another boot id, and the marker
// gone unless still is set.
func (u *updHost) newBoot(still bool) {
	u.hostFile("proc/sys/kernel/random/boot_id", bootSecond)
	if !still {
		os.Remove(filepath.Join(u.a.env.Root, "run", "reboot-required"))
	}
}

// The host needs a restart and none is pre-approved: the case offers the
// restart button. The tap tells the operator, saves the state and restarts
// the host; on the next boot the marker is gone, the probes answer, and the
// case is resolved.
func TestSecurityUpdatesRebootByTap(t *testing.T) {
	u := newUpdates(t, nil)
	c, rec := u.installed(t)
	x := u.a.extras[c.ID]
	if offer := u.offer(t, c.ID, t0.Add(2*time.Minute)); !reflect.DeepEqual(offer, []string{"reboot_host", "preapprove_reboot"}) {
		t.Fatalf("offer: %v", offer)
	}
	if u.a.isAutoApplied(x) {
		t.Fatal("a restart that waits for its button is told as one that needs nobody")
	}
	if !strings.HasSuffix(x.Detail, "The host needs a restart to finish.") {
		t.Fatalf("detail: %q", x.Detail)
	}
	// Nothing restarts the host by itself, at any hour.
	for h := 0; h < 30; h++ {
		u.pass(t0.Add(time.Duration(h) * time.Hour))
	}
	if u.reboots() != 0 {
		t.Fatalf("ran %v", u.ran())
	}
	at := t0.Add(31 * time.Hour)
	if err := u.tap(c.ID, "reboot_host", at); err != nil {
		t.Fatal(err)
	}
	if u.reboots() != 0 || x.Detail != "The host is restarting to finish security updates." || u.a.pending(c) != nil {
		t.Fatalf("right after the tap: ran %v, detail %q", u.ran(), x.Detail)
	}
	// The notice goes out first; once the notifier took it the host is
	// restarted.
	u.a.Flush(at)
	u.pass(at.Add(time.Second))
	if u.reboots() != 0 {
		t.Fatal("the host was restarted before its notice was taken")
	}
	var notice wire.Notice
	for _, n := range u.link.notices(t) {
		if n.CaseID == c.ID {
			notice = n
		}
	}
	if notice.Detail != x.Detail || notice.ID == 0 {
		t.Fatalf("notice: %+v", notice)
	}
	u.line(t, at.Add(2*time.Second))(wire.EncodeAck(notice.ID))
	u.pass(at.Add(3 * time.Second))
	if u.reboots() != 1 || !rec.RebootRun || u.a.st.Updates.RebootAt.IsZero() {
		t.Fatalf("after the notice: ran %v, record %+v", u.ran(), rec)
	}
	// The state on disk says the restart ran, so the next start does not
	// run it again.
	if _, extras, _, err := loadCases(filepath.Join(u.dir, FileCases)); err != nil || extras[c.ID].Updates == nil || !extras[c.ID].Updates.RebootRun {
		t.Fatalf("saved state: %v", err)
	}
	u.pass(at.Add(time.Minute))
	if u.reboots() != 1 {
		t.Fatalf("a second restart: %v", u.ran())
	}

	u.newBoot(false)
	u.pass(at.Add(3 * time.Minute))
	u.pass(at.Add(3*time.Minute + 10*time.Second))
	if rec.Stage != updBooted {
		t.Fatalf("after the boot: %+v", rec)
	}
	u.answerProbe(t, at.Add(4*time.Minute), 200)
	got, _ := u.a.Book().Get(c.ID)
	if got.State != cases.Resolved || !strings.HasSuffix(x.Detail, "The host restarted.") || len(u.help()) != 0 {
		t.Fatalf("case %s, detail %q, help %+v", got.State, x.Detail, u.help())
	}
}

// After the restart the host still says it needs one, or a probe fails:
// needs_help.
func TestSecurityUpdatesRebootDidNotFinish(t *testing.T) {
	for name, still := range map[string]bool{"the marker is still there": true, "a probe fails": false} {
		u := newUpdates(t, nil)
		c, rec := u.installed(t)
		if err := u.tap(c.ID, "reboot_host", t0.Add(time.Hour)); err != nil {
			t.Fatal(err)
		}
		// No notifier takes the notice: the restart runs after a minute.
		u.pass(t0.Add(time.Hour + 30*time.Second))
		if u.reboots() != 0 {
			t.Fatalf("%s: restarted inside the wait", name)
		}
		u.pass(t0.Add(time.Hour + rebootNoticeWait))
		if u.reboots() != 1 {
			t.Fatalf("%s: ran %v", name, u.ran())
		}
		u.newBoot(still)
		u.pass(t0.Add(2 * time.Hour))
		if !still {
			u.pass(t0.Add(2*time.Hour + 10*time.Second))
			u.answerProbe(t, t0.Add(2*time.Hour+time.Minute), 502)
		}
		got, _ := u.a.Book().Get(c.ID)
		if got.State != cases.Patching || rec.Stage != updAttention || len(u.help()) != 1 || u.reboots() != 1 {
			t.Fatalf("%s: case %s, record %+v, help %+v", name, got.State, rec, u.help())
		}
		if got := u.a.pending(c); !reflect.DeepEqual(got, []telegram.Kind{telegram.Acknowledge}) {
			t.Fatalf("%s: pending %v", name, got)
		}
	}

	// The host was told to restart and stays on the same boot.
	u := newUpdates(t, nil)
	c, rec := u.installed(t)
	if err := u.tap(c.ID, "reboot_host", t0.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	u.pass(t0.Add(time.Hour + rebootNoticeWait))
	u.pass(t0.Add(time.Hour + rebootNoticeWait + rebootGrace))
	if rec.Stage != updAttention || len(u.help()) != 1 || u.reboots() != 1 {
		t.Fatalf("no restart happened: %+v, help %+v", rec, u.help())
	}
	// A restart command that fails.
	v := newUpdates(t, nil)
	c, rec = v.installed(t)
	v.refuse = "systemctl reboot"
	if err := v.tap(c.ID, "reboot_host", t0.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	v.pass(t0.Add(time.Hour + rebootNoticeWait))
	if rec.Stage != updAttention || len(v.help()) != 1 {
		t.Fatalf("a failing restart command: %+v, help %+v", rec, v.help())
	}
}

// With the restart pre-approved: a set with no exploited CVE restarts the
// host inside the window only, a set with one at once, and never twice in
// 20 hours.
func TestSecurityUpdatesRebootPreapproved(t *testing.T) {
	pre := map[string]uint64{ThresholdRebootPreapproved: 1, ThresholdRebootWindowStart: 3, ThresholdRebootWindowHours: 2}
	u := newUpdates(t, thresholds(pre))
	c, rec := u.installed(t)
	if d := u.a.extras[c.ID].Detail; !u.a.isAutoApplied(u.a.extras[c.ID]) || !strings.HasSuffix(d, "It restarts by itself inside the window the pack names.") {
		t.Fatalf("detail: %q", d)
	}
	// t0 is 10:00. Until 03:00 of the next day nothing happens.
	for at := t0.Add(2 * time.Minute); at.Before(t0.Add(17 * time.Hour)); at = at.Add(20 * time.Minute) {
		u.pass(at)
	}
	if u.reboots() != 0 || rec.Stage != updReboot {
		t.Fatalf("outside the window: ran %v, %+v", u.ran(), rec)
	}
	in := t0.Add(17*time.Hour + 5*time.Minute)
	u.pass(in)
	if rec.Stage != updRebooting || u.reboots() != 0 {
		t.Fatalf("inside the window: %+v", rec)
	}
	u.pass(in.Add(rebootNoticeWait))
	if u.reboots() != 1 {
		t.Fatalf("ran %v", u.ran())
	}

	// An exploited set does not wait for the window.
	pre[ThresholdSecurityUpdates] = 2
	v := newUpdates(t, thresholds(pre))
	v.hostFile("run/reboot-required", "")
	v.scan(t0)
	v.advised(t, t0.Add(time.Second), true, "CVE-2026-1111")
	v.answerProbe(t, t0.Add(time.Minute), 200)
	c, rec = v.theCase(t)
	if d := v.a.extras[c.ID].Detail; rec.Stage != updReboot || !strings.HasSuffix(d, "It restarts by itself.") {
		t.Fatalf("an exploited set: %+v, detail %q", rec, d)
	}
	v.pass(t0.Add(2 * time.Minute))
	v.pass(t0.Add(2*time.Minute + rebootNoticeWait))
	if v.reboots() != 1 {
		t.Fatalf("ran %v", v.ran())
	}

	// A restart the agent started less than 20 hours ago: not again yet.
	w := newUpdates(t, thresholds(pre))
	w.a.st.Updates.RebootAt = t0.Add(-time.Hour)
	w.hostFile("run/reboot-required", "")
	w.scan(t0)
	w.advised(t, t0.Add(time.Second), true, "CVE-2026-1111")
	w.answerProbe(t, t0.Add(time.Minute), 200)
	w.pass(t0.Add(18 * time.Hour))
	_, rec = w.theCase(t)
	if rec.Stage != updReboot || w.reboots() != 0 {
		t.Fatalf("inside 20 hours: %+v, ran %v", rec, w.ran())
	}
	w.pass(t0.Add(19*time.Hour + time.Minute))
	if rec.Stage != updRebooting {
		t.Fatalf("after 20 hours: %+v", rec)
	}
}

// A host that already needs a restart when the scan runs, with nothing
// pending: the case says so. An operator who restarts the host by hand ends
// it.
func TestSecurityUpdatesRebootAlreadyNeeded(t *testing.T) {
	u := newUpdates(t, nil)
	u.host.outputs[askUpgrade] = "0 upgraded, 0 newly installed, 0 to remove and 0 not upgraded.\n"
	u.hostFile("run/reboot-required", "")
	u.scan(t0)
	c, rec := u.theCase(t)
	if rec.Stage != updReboot || len(rec.Packages) != 0 || !reflect.DeepEqual(u.a.pending(c), []telegram.Kind{telegram.RebootHost, telegram.PreapproveReboot}) {
		t.Fatalf("record %+v, pending %v", rec, u.a.pending(c))
	}
	if d := u.a.extras[c.ID].Detail; d != "The host needs a restart to finish. Updates installed earlier wait for a restart of the host." {
		t.Fatalf("detail: %q", d)
	}
	u.newBoot(false)
	u.pass(t0.Add(time.Hour))
	u.pass(t0.Add(time.Hour + 10*time.Second))
	u.answerProbe(t, t0.Add(time.Hour+time.Minute), 200)
	if got, _ := u.a.Book().Get(c.ID); got.State != cases.Resolved || u.reboots() != 0 {
		t.Fatalf("case %s, ran %v", got.State, u.ran())
	}
}

// On dnf the set is what dnf's own simulation of "upgrade --security" would
// do: the builds the repositories hold now, with a kernel as a new build
// beside the installed ones. The advisory list gives the CVE ids.
func TestSecurityUpdatesDnf(t *testing.T) {
	read := func(name string) string {
		data, err := os.ReadFile(filepath.Join("..", "updates", "testdata", name))
		if err != nil {
			t.Fatal(err)
		}
		return string(data)
	}
	const simulate = "env LC_ALL=C dnf upgrade --security --setopt=install_weak_deps=False --assumeno"
	const install = "env LC_ALL=C dnf upgrade --security --setopt=install_weak_deps=False -y"
	const kernel = "kernel-core-5.14.0-427.42.1.el9_4.x86_64"
	plan := strings.Replace(read("dnf-upgrade-assumeno.txt"), "Upgrading:\n",
		"Installing:\n kernel-core  x86_64  5.14.0-427.42.1.el9_4  baseos  17 M\nUpgrading:\n", 1)
	rpmAsk := "rpm -q --qf %{NAME}.%{ARCH} %{EPOCHNUM}:%{VERSION}-%{RELEASE}\n "
	before := "fixture-httpd.x86_64 0:2.4.57-8.el9\nfixture-tls-libs.x86_64 1:3.0.7-25.el9_3\nfixture-tls.x86_64 1:3.0.7-25.el9_3\n"
	after := "fixture-httpd.x86_64 0:2.4.57-11.el9_4.1\nfixture-tls-libs.x86_64 1:3.0.7-28.el9_4\nfixture-tls.x86_64 1:3.0.7-28.el9_4\n"
	// The names as the plan lists them, and as the set orders them.
	planned := "fixture-httpd.x86_64 fixture-tls.x86_64 fixture-tls-libs.x86_64"
	listed := "fixture-httpd.x86_64 fixture-tls-libs.x86_64 fixture-tls.x86_64 kernel-core.x86_64"
	start := func() *updHost {
		u := newUpdates(t, thresholds(map[string]uint64{ThresholdSecurityUpdates: 2}))
		u.hostFile("etc/os-release", osAlma)
		u.host.outputs[simulate] = plan
		u.host.outputs["dnf -q updateinfo list --updates --security --with-cve"] = read("dnf-updateinfo-cves.txt")
		u.host.outputs[rpmAsk+planned] = before
		u.host.outputs[rpmAsk+listed] = before
		u.host.outputs["rpm -q "+kernel] = kernel + "\n"
		u.host.outputs["needs-restarting -r"] = "Reboot should not be necessary.\n"
		u.wired.containFixture.host.fail = map[string]bool{}
		return u
	}
	answer := func(u *updHost, q wire.Advise) {
		reply := wire.Advised{ID: q.ID, KEV: true, KEVAt: t0.Unix(), Packages: []wire.AdvisedPackage{
			{Looked: true, CVEs: []string{"CVE-2026-10140"}}, {},
			{Looked: true, CVEs: []string{"CVE-2026-10001", "CVE-2026-10002"}, Exploited: []string{"CVE-2026-10001"}}, {Looked: true},
		}}
		u.line(t, t0.Add(time.Second))(wire.EncodeAdvised(reply))
	}

	u := start()
	u.scan(t0)
	c, rec := u.theCase(t)
	if rec.Manager != updates.Dnf || len(rec.Packages) != 4 || rec.KeptBack != 0 || !rec.OwnCVEs || rec.Distro != "" ||
		rec.Packages[3].Name != "kernel-core.x86_64" || rec.Packages[3].Installed != "" || rec.Packages[3].Candidate != "5.14.0-427.42.1.el9_4" {
		t.Fatalf("record %+v", rec)
	}
	q := u.asked(t)
	if q.Distro != "" || q.Release != "" || len(q.Packages) != 4 || q.Packages[2].Name != "fixture-tls.x86_64" ||
		q.Packages[3].Installed != q.Packages[3].Candidate ||
		!reflect.DeepEqual(q.Packages[2].CVEs, []string{"CVE-2026-10001", "CVE-2026-10002"}) || q.Packages[2].Installed != "1:3.0.7-25.el9_3" {
		t.Fatalf("question: %+v", q)
	}
	run := u.a.env.Runner
	u.a.env.Runner = runnerFunc(func(ctx context.Context, cmd attach.Command) error {
		if strings.Join(cmd.Argv, " ") == install {
			u.host.outputs[rpmAsk+listed] = after
		}
		return run.Run(ctx, cmd)
	})
	answer(u, q)
	u.pass(t0.Add(time.Second))
	if !rec.Checked || !reflect.DeepEqual(rec.Exploited, []string{"CVE-2026-10001"}) {
		t.Fatalf("after the answer: %+v", rec)
	}
	want := []string{install, restartDB, restartSite}
	if got := u.ran(); !reflect.DeepEqual(got, want) {
		t.Fatalf("ran %v, help %+v, log %s", got, u.help(), u.host.log.String())
	}
	if !reflect.DeepEqual(rec.Prev, map[string]string{"fixture-httpd.x86_64": "2.4.57-8.el9", "fixture-tls-libs.x86_64": "1:3.0.7-25.el9_3", "fixture-tls.x86_64": "1:3.0.7-25.el9_3"}) {
		t.Fatalf("previous versions: %v", rec.Prev)
	}
	u.answerProbe(t, t0.Add(time.Minute), 200)
	if got, _ := u.a.Book().Get(c.ID); got.State != cases.Resolved {
		t.Fatalf("case %s", got.State)
	}

	// The repositories moved between the listing and the install: dnf would
	// now take another build. Nothing is installed, no help is asked, and
	// the set is listed again at once.
	v := start()
	v.scan(t0)
	_, rec = v.theCase(t)
	q = v.asked(t)
	v.host.outputs[simulate] = strings.Replace(plan, "2.4.57-11.el9_4.1", "2.4.57-12.el9_4.1", 1)
	answer(v, q)
	v.pass(t0.Add(time.Second))
	v.pass(t0.Add(2 * time.Second))
	if got := v.ran(); len(got) != 0 || len(v.help()) != 0 || (rec.Stage != updPending && rec.Stage != "") || v.a.updNext.After(t0.Add(updatesEvery)) || v.a.updRelisted.IsZero() {
		t.Fatalf("a set that moved: ran %v, help %+v, stage %s, next %v", got, v.help(), rec.Stage, v.a.updNext)
	}
}

type runnerFunc func(context.Context, attach.Command) error

func (f runnerFunc) Run(ctx context.Context, cmd attach.Command) error { return f(ctx, cmd) }

// The scan runs once shortly after the agent started and then at most every
// 6 hours; never on Windows, and never when the pack turns it off.
func TestSecurityUpdatesSchedule(t *testing.T) {
	scans := func(u *updHost) int {
		n := 0
		for _, ask := range u.host.asked {
			if ask == askUpgrade {
				n++
			}
		}
		return n
	}
	u := newUpdates(t, nil)
	u.a.Tick(ctxb, t0, true)
	u.a.Tick(ctxb, t0.Add(time.Minute), true)
	if scans(u) != 0 {
		t.Fatal("scanned at once")
	}
	u.a.Tick(ctxb, t0.Add(updatesFirst), true)
	if scans(u) != 1 {
		t.Fatalf("%d scans shortly after the start", scans(u))
	}
	u.theCase(t)
	for at := t0.Add(10 * time.Minute); at.Before(t0.Add(updatesFirst + updatesEvery)); at = at.Add(29 * time.Minute) {
		u.a.Tick(ctxb, at, true)
	}
	if scans(u) != 1 {
		t.Fatalf("%d scans inside 6 hours", scans(u))
	}
	u.a.Tick(ctxb, t0.Add(updatesFirst+updatesEvery), true)
	if scans(u) != 2 {
		t.Fatalf("%d scans after 6 hours", scans(u))
	}
	// A package manager that does not answer opens no case; the scan is
	// tried again after an hour.
	v := newUpdates(t, nil)
	delete(v.host.outputs, askUpgrade)
	v.a.Tick(ctxb, t0, true)
	v.a.Tick(ctxb, t0.Add(updatesFirst), true)
	v.host.outputs[askUpgrade] = aptTwo
	v.a.Tick(ctxb, t0.Add(updatesFirst+updatesRetry-time.Minute), true)
	if scans(v) != 1 || len(casesByRule(v.a)[RuleUpdates]) != 0 {
		t.Fatalf("%d scans, cases %+v", scans(v), casesByRule(v.a)[RuleUpdates])
	}
	v.a.Tick(ctxb, t0.Add(updatesFirst+updatesRetry), true)
	if scans(v) != 2 {
		t.Fatalf("%d scans after the retry wait", scans(v))
	}

	off := newUpdates(t, thresholds(map[string]uint64{ThresholdSecurityUpdates: 0}))
	win := newUpdates(t, nil)
	win.a.env.GOOS = "windows"
	for _, h := range []*updHost{off, win} {
		before := len(h.host.asked)
		h.a.scanUpdates(ctxb, t0)
		h.a.scanUpdates(ctxb, t0.Add(time.Hour))
		h.a.collectUpdates(ctxb, t0.Add(time.Hour))
		var asked []string
		for _, ask := range h.host.asked[before:] {
			if strings.Contains(ask, "apt-get") || strings.Contains(ask, "dnf") {
				asked = append(asked, ask)
			}
		}
		if len(asked) != 0 || len(casesByRule(h.a)[RuleUpdates]) != 0 {
			t.Fatalf("asked %v, cases %+v", asked, casesByRule(h.a)[RuleUpdates])
		}
	}
}

// The agent stopped while an install ran: the case says so and nothing is
// installed again by itself.
func TestSecurityUpdatesAgentStoppedMidInstall(t *testing.T) {
	u := newUpdates(t, thresholds(nil, autoMode))
	u.scan(t0)
	c, rec := u.theCase(t)
	rec.Stage, rec.Advised = updInstalling, true
	u.pass(t0.Add(time.Minute))
	if rec.Stage != updPending || !rec.Failed || len(u.help()) != 1 || len(u.ran()) != 0 {
		t.Fatalf("record %+v, help %+v, ran %v", rec, u.help(), u.ran())
	}
	if got := u.a.pending(c); !reflect.DeepEqual(got, []telegram.Kind{telegram.ApproveInstall}) {
		t.Fatalf("pending %v", got)
	}
}

// The thresholds the agent reads are the ones the pack check knows, with
// their ranges.
func TestSecurityUpdatesThresholdsAreValid(t *testing.T) {
	names := []string{ThresholdSecurityUpdates, ThresholdRebootPreapproved, ThresholdRebootWindowStart, ThresholdRebootWindowHours}
	sort.Strings(names)
	for _, name := range names {
		site := pack.SitePart{Host: fixtureHost, Thresholds: map[string]uint64{name: 1}}
		for _, p := range pack.Validate(site, pack.RulePart{}) {
			if strings.HasPrefix(p.Key, "thresholds.") {
				t.Errorf("%s = 1: %s", name, p.Reason)
			}
		}
		site.Thresholds[name] = 25
		found := false
		for _, p := range pack.Validate(site, pack.RulePart{}) {
			found = found || strings.HasPrefix(p.Key, "thresholds.")
		}
		if !found {
			t.Errorf("%s = 25 is taken", name)
		}
	}
}

// With a package that comes new in the set, apt is not held to upgrades
// only: the names, the versions and the simulation bound the install.
func TestUpdateArgvWithANewPackage(t *testing.T) {
	targets := []string{"fixture-image-6.1.0-28=6.1.119-1", "fixture-image=6.1.119-1"}
	plain := strings.Join(updateArgv(updates.Apt, targets, false, true, false), " ")
	fresh := strings.Join(updateArgv(updates.Apt, targets, false, true, true), " ")
	if !strings.Contains(plain, "--only-upgrade") || strings.Contains(fresh, "--only-upgrade") ||
		strings.Replace(plain, " --only-upgrade", "", 1) != fresh {
		t.Fatalf("plain %q, fresh %q", plain, fresh)
	}
}

// A kernel under /boot that is newer than the one that runs is a restart
// that is needed, with or without the file a host tool writes for it.
func TestNewerKernelNeedsARestart(t *testing.T) {
	u := newUpdates(t, nil)
	e := u.a.env
	if rebootRequired(context.Background(), e, updates.Apt) {
		t.Fatal("no kernel, no file")
	}
	u.hostFile("proc/sys/kernel/osrelease", "6.1.0-27-fixture-amd64\n")
	u.hostFile("boot/vmlinuz-6.1.0-27-fixture-amd64", "")
	u.hostFile("boot/vmlinuz-6.1.0-9-fixture-amd64", "")
	u.hostFile("boot/initrd.img-6.1.0-28-fixture-amd64", "")
	if rebootRequired(context.Background(), e, updates.Apt) {
		t.Fatal("the running kernel is the newest")
	}
	u.hostFile("boot/vmlinuz-6.1.0-28-fixture-amd64", "")
	if !rebootRequired(context.Background(), e, updates.Apt) {
		t.Fatal("a newer kernel is installed")
	}
}

// The tests give the command lines as they are, wherever the tests run. The
// test below sets the answer itself.
func init() { underSystemd = func() bool { return false } }

// The install runs in a unit of its own when the agent is a systemd service,
// and as it is otherwise.
func TestInstallRunsInItsOwnUnit(t *testing.T) {
	was := underSystemd
	defer func() { underSystemd = was }()
	argv := []string{"env", "DEBIAN_FRONTEND=noninteractive", "apt-get", "install", "-y", "fixture=1.0-2"}
	underSystemd = func() bool { return false }
	if got := ownUnit(argv); !reflect.DeepEqual(got, argv) {
		t.Fatalf("outside systemd: %q", got)
	}
	underSystemd = func() bool { return true }
	got := ownUnit(argv)
	want := append([]string{"systemd-run", "--quiet", "--wait", "--collect", "--pipe", "--service-type=exec", "--"}, argv...)
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("under systemd: %q", got)
	}
}
