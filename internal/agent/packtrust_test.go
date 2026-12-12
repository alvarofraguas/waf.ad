package agent

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"web-edge-agent/internal/agent/wire"
	cases "web-edge-agent/internal/case"
	"web-edge-agent/internal/pack"
	"web-edge-agent/internal/pack/signer"
	"web-edge-agent/internal/telegram"
)

// writePublicKeys installs several operator public keys in one signing.pub.
func writePublicKeys(t testing.TB, dir string, pubs ...ed25519.PublicKey) {
	t.Helper()
	var out []byte
	for _, pub := range pubs {
		der, err := x509.MarshalPKIXPublicKey(pub)
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})...)
	}
	if err := os.WriteFile(filepath.Join(dir, FilePublicKey), out, 0o644); err != nil {
		t.Fatal(err)
	}
}

func offer(t *testing.T, raw []byte) string {
	t.Helper()
	file := filepath.Join(t.TempDir(), "offered.pack")
	if err := os.WriteFile(file, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	return file
}

// S-30: the host's own configuration says how many operators must sign a
// pack (both parts). The default of 1 changes nothing.
func TestPackSignaturesSettingRequiresCosign(t *testing.T) {
	f := newFixture(t)
	pubB, keyB, _ := ed25519.GenerateKey(rand.Reader)
	writePublicKeys(t, f.dir, f.key.Public().(ed25519.PublicKey), pubB)
	f.cfg.PackSignatures = 2
	a := f.open()
	if got := a.store.Keys().RuleThreshold(); got != 2 {
		t.Fatalf("threshold after start with pack_signatures 2: %d", got)
	}
	single := seal(t, f.key, 5, nil)
	if _, err := AddPack(f.dir, fixtureHost, offer(t, single), t0); !errors.Is(err, pack.ErrThreshold) {
		t.Fatalf("one signature where the host requires two: %v", err)
	}
	both, err := signer.Cosign(keyB, single)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := AddPack(f.dir, fixtureHost, offer(t, both), t0); err != nil {
		t.Fatalf("pack signed by both operators: %v", err)
	}
	if got := sequenceInForce(t, f.dir); got != 5 {
		t.Fatalf("sequence in force %d", got)
	}
	// Lowering the setting back to the default is the operator's choice.
	f.cfg.PackSignatures = 0
	b := f.open()
	if got := b.store.Keys().RuleThreshold(); got != 1 {
		t.Fatalf("threshold after the setting went back to the default: %d", got)
	}
}

// "agent addpack -config" applies the setting before the agent ever ran.
func TestRequirePackSignaturesBeforeFirstRun(t *testing.T) {
	f := newFixture(t)
	if _, err := RequirePackSignatures(f.dir, fixtureHost, 2); err != nil {
		t.Fatal(err)
	}
	if _, err := AddPack(f.dir, fixtureHost, offer(t, seal(t, f.key, 5, nil)), t0); !errors.Is(err, pack.ErrThreshold) {
		t.Fatalf("one signature after pack_signatures 2: %v", err)
	}
}

// A setting above the accepted keys is kept (new packs are refused) and
// one needs_help case says so; it ends once the setting can be met.
func TestPackSignaturesAboveAcceptedKeysSaysSo(t *testing.T) {
	f := newFixture(t)
	f.addPack(5, nil)
	f.cfg.PackSignatures = 2
	a := f.open()
	var open []cases.Case
	for _, c := range a.Book().List() {
		if c.Rule == RulePackSignatures && c.State == cases.NeedsHelp {
			open = append(open, c)
		}
	}
	if len(open) != 1 {
		t.Fatalf("needs_help cases for an unmet signature setting: %+v", open)
	}
	if _, err := AddPack(f.dir, fixtureHost, offer(t, seal(t, f.key, 6, nil)), t0); !errors.Is(err, pack.ErrThreshold) {
		t.Fatalf("a one-key pack with pack_signatures 2 and one key: %v", err)
	}
	if got := sequenceInForce(t, f.dir); got != 5 {
		t.Fatalf("the pack in force changed: %d", got)
	}
	f.cfg.PackSignatures = 1
	a.cfg = f.cfg
	if err := a.loadPack(); err != nil {
		t.Fatal(err)
	}
	if c, _ := a.Book().Get(open[0].ID); c.State != cases.Resolved {
		t.Fatalf("the case stayed %s after the setting was met", c.State)
	}
}

// S-31: "agent restore" of an older backup does not bring back a key the
// operator retired since, does not lower the sequence floor, and does not
// lower the number of signatures a new pack needs.
func TestRestoreKeepsRetirementsAndFloor(t *testing.T) {
	f := newFixture(t)
	pubB, keyB, _ := ed25519.GenerateKey(rand.Reader)
	writePublicKeys(t, f.dir, f.key.Public().(ed25519.PublicKey), pubB)
	f.addPack(5, nil)
	backup := filepath.Join(t.TempDir(), "backup")
	if err := Backup(f.dir, backup, t0, io.Discard); err != nil {
		t.Fatal(err)
	}

	// After the backup: key B is retired, pack 6 takes force, and the host
	// starts to require two signatures.
	store, err := openStore(f.dir, fixtureHost, cases.NewBook())
	if err != nil {
		t.Fatal(err)
	}
	if err := store.RetireKey(pack.KeyID(pubB), t0); err != nil {
		t.Fatal(err)
	}
	six := f.addPack(6, nil)
	if _, err := RequirePackSignatures(f.dir, fixtureHost, 2); err != nil {
		t.Fatal(err)
	}

	var out bytes.Buffer
	if err := Restore(backup, f.dir, &out); err != nil {
		t.Fatal(err)
	}
	if got := sequenceInForce(t, f.dir); got != 6 {
		t.Fatalf("sequence in force after restore %d, want 6", got)
	}
	if stored := fixtureFileAt(t, filepath.Join(f.dir, FilePack)); !bytes.Equal(stored, six) {
		t.Fatal("restore put back an older host.pack than the pack in force")
	}
	if _, err := AddPack(f.dir, fixtureHost, offer(t, seal(t, keyB, 7, nil)), t0); !errors.Is(err, pack.ErrRetiredKey) {
		t.Fatalf("a pack signed by the key retired after the backup: %v", err)
	}
	if _, err := AddPack(f.dir, fixtureHost, offer(t, seal(t, f.key, 7, nil)), t0); !errors.Is(err, pack.ErrThreshold) {
		t.Fatalf("one signature after restore of a one-signature backup: %v", err)
	}
	if !strings.Contains(out.String(), "pack 6") {
		t.Errorf("restore does not say it kept pack 6: %q", out.String())
	}
}

// A restore onto a directory with no pack state takes the backup as it is.
func TestRestoreOntoEmptyDirectory(t *testing.T) {
	f := newFixture(t)
	f.addPack(5, nil)
	backup := filepath.Join(t.TempDir(), "backup")
	if err := Backup(f.dir, backup, t0, io.Discard); err != nil {
		t.Fatal(err)
	}
	fresh := t.TempDir()
	if err := Restore(backup, fresh, io.Discard); err != nil {
		t.Fatal(err)
	}
	if got := sequenceInForce(t, fresh); got != 5 {
		t.Fatalf("sequence in force after restore onto an empty directory %d", got)
	}
}

// S-37: the pack lock is held by the operating system for as long as its
// holder lives. An old lock file does not let a second writer in while the
// first still holds it, and a file left by a writer that died is no lock.
func TestPackLockAdmitsOneWriter(t *testing.T) {
	dir := t.TempDir()
	defer func(d time.Duration) { lockWait = d }(lockWait)
	lockWait = 200 * time.Millisecond

	unlock, err := lockDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	// The first writer has held the lock for long: its file looks stale.
	old := time.Now().Add(-time.Hour)
	if err := os.Chtimes(filepath.Join(dir, fileLock), old, old); err != nil {
		t.Fatal(err)
	}
	if second, err := lockDir(dir); err == nil {
		second()
		t.Fatal("a second writer took the pack lock while the first held it")
	}
	unlock()
	again, err := lockDir(dir)
	if err != nil {
		t.Fatalf("the lock was not free after its holder let go: %v", err)
	}
	again()
	// A lock file a writer that died left behind does not hold anyone off.
	if err := os.WriteFile(filepath.Join(dir, fileLock), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(filepath.Join(dir, fileLock), time.Now(), time.Now()); err != nil {
		t.Fatal(err)
	}
	left, err := lockDir(dir)
	if err != nil {
		t.Fatalf("a lock file nobody holds kept a writer out: %v", err)
	}
	left()
}

// S-32: nft resolves a unit's cgroup when the table loads. A unit that is
// not running has no cgroup, and the whole load used to fail for it; a unit
// that restarted has a new cgroup, and the deny no longer matched it until
// the next scheduled pass. A unit with no cgroup is now left out of the
// table, and the table is loaded again on the next pass of the agent after
// a unit's cgroup appears or is made again.
func TestEgressFollowsUnitCgroups(t *testing.T) {
	f := newFixture(t)
	mount := filepath.Join(t.TempDir(), "cgroup")
	cgroups := filepath.Join(mount, "system.slice")
	// The web unit, which the pack gives an allowlist, is not running yet.
	web := filepath.Join(cgroups, "fixture.service")
	if err := os.MkdirAll(filepath.Join(cgroups, "fixture-db.service"), 0o755); err != nil {
		t.Fatal(err)
	}
	f.addPack(5, nil)
	env := f.host.env()
	env.Cgroups = mount
	a, err := Open(f.dir, f.cfg, env)
	if err != nil {
		t.Fatal(err)
	}
	defer a.Close()
	ctx := context.Background()
	lastNft := func() (string, int) {
		n := 0
		text := ""
		for _, c := range f.host.ran {
			if len(c.Argv) > 0 && c.Argv[0] == "nft" {
				n++
				text = c.Stdin
			}
		}
		return text, n
	}

	a.SyncPack(ctx, t0, false)
	text, loads := lastNft()
	if loads != 1 || !strings.Contains(text, `"system.slice/fixture-db.service"`) || strings.Contains(text, `"system.slice/fixture.service"`) {
		t.Fatalf("first load (%d loads):\n%s", loads, text)
	}
	if c, ok := a.Book().ByKey("egress-failed:5"); ok {
		t.Fatalf("a unit that is not running failed the table: %+v", c)
	}

	// Nothing changed: the next pass loads nothing. (The scheduled pass,
	// which loads the table whatever happened, is not due.)
	a.lastPass = t0
	a.Tick(ctx, t0.Add(time.Second), false)
	if _, n := lastNft(); n != loads {
		t.Fatalf("a pass with no cgroup change loaded the table again")
	}

	// The web unit starts.
	if err := os.MkdirAll(web, 0o755); err != nil {
		t.Fatal(err)
	}
	a.Tick(ctx, t0.Add(2*time.Second), false)
	text, n := lastNft()
	if n != loads+1 || !strings.Contains(text, `"system.slice/fixture.service"`) {
		t.Fatalf("after the unit started (%d loads):\n%s", n, text)
	}
	loads = n

	// The web unit restarts: its cgroup is made again.
	if err := os.Remove(web); err != nil {
		t.Fatal(err)
	}
	os.MkdirAll(filepath.Join(cgroups, "spacer"), 0o755)
	if err := os.MkdirAll(web, 0o755); err != nil {
		t.Fatal(err)
	}
	a.Tick(ctx, t0.Add(3*time.Second), false)
	if _, n := lastNft(); n != loads+1 {
		t.Fatalf("a restarted unit's cgroup did not load the table again (%d loads)", n)
	}
}

const (
	askDowngrade = "apt-get install --no-install-recommends --allow-downgrades -o Dpkg::Options::=--force-confold --simulate fixture-runtime=1.2.0-1"
	runDowngrade = "apt-get install --no-install-recommends --allow-downgrades -o Dpkg::Options::=--force-confold -y fixture-runtime=1.2.0-1"
)

const downgradeClean = "Inst fixture-runtime [1.2.3-1] (1.2.0-1 Fixture:12/stable [amd64])\nConf fixture-runtime (1.2.0-1 Fixture:12/stable [amd64])\n"
const downgradeSecond = "Remv fixture-plugins [3.0-1]\nInst fixture-runtime [1.2.3-1] (1.2.0-1 Fixture:12/stable [amd64])\n"

// autoInstalled is an agent that installed fixture-runtime 1.2.3-1 on its
// own (auto site), restarted its unit, with a notifier connected, so a
// health probe went out.
func autoInstalled(t *testing.T) (*fixture, *Agent, cases.Case) {
	t.Helper()
	f := newFixture(t)
	f.cfg.Sites[0].Probes = []string{"http://127.0.0.1:8080/health"}
	f.addPack(5, func(_ *pack.RulePart, s *pack.SitePart) {
		s.Allowlists[KeyAutoSites] = []string{"fixture-site"}
	})
	f.oldPackage("apt-simulate-clean.txt")
	a := f.open()
	connect(t, a, &captured{}, t0)
	a.scanVersions(context.Background(), t0)
	list := a.Book().List()
	if len(list) != 1 || list[0].State != cases.Patching || a.extras[list[0].ID].InstallProbeID == 0 {
		t.Fatalf("auto install: cases %+v", list)
	}
	f.host.ran = nil
	return f, a, list[0]
}

func probed(t *testing.T, a *Agent, id uint64, status ...int) {
	t.Helper()
	line, err := json.Marshal(wire.Probed{Type: "probed", V: 1, ID: id, Status: status})
	if err != nil {
		t.Fatal(err)
	}
	a.HandleLine(context.Background(), line, t0.Add(time.Minute))
}

// S-24: a package rollback runs the installer's simulation first, like an
// install, and downgrades nothing when it would change another package.
func TestUndoInstallSimulatesFirst(t *testing.T) {
	f, a, c := autoInstalled(t)
	f.host.outputs[askDowngrade] = downgradeSecond
	err := a.HandleTap(context.Background(), wire.Tap{CaseID: c.ID, Button: string(telegram.UndoInstall)}, t0.Add(time.Minute))
	if err == nil {
		t.Fatal("a rollback whose simulation removes another package ran")
	}
	for _, argv := range f.host.argvs() {
		if argv == runDowngrade {
			t.Fatalf("the downgrade ran: %v", f.host.argvs())
		}
	}
	if got, _ := a.Book().Get(c.ID); got.State != cases.Patching {
		t.Fatalf("case is %s", got.State)
	}
	f.host.outputs[askDowngrade] = downgradeClean
	f.host.outputs["dpkg-query -W -f=${Version} fixture-runtime"] = "1.2.3-1"
	if err := a.HandleTap(context.Background(), wire.Tap{CaseID: c.ID, Button: string(telegram.UndoInstall)}, t0.Add(2*time.Minute)); err != nil {
		t.Fatal(err)
	}
	if got := f.host.argvs(); len(got) == 0 || got[len(got)-1] != runDowngrade {
		t.Fatalf("undo ran %v", got)
	}
}

// S-24: the automatic rollback is triggered by the notifier's answer to the
// agent's probe. An answer that does not hold one status per address the
// agent probed is not taken; a well-formed failing answer rolls back, after
// the simulation.
func TestInstallProbeRollbackIsBounded(t *testing.T) {
	f, a, c := autoInstalled(t)
	id := a.extras[c.ID].InstallProbeID
	f.host.outputs[askDowngrade] = downgradeClean
	probed(t, a, id, 500, 500, 500)
	if len(f.host.ran) != 0 {
		t.Fatalf("an answer with three statuses for one address rolled back: %v", f.host.argvs())
	}
	if got, _ := a.Book().Get(c.ID); got.State != cases.Patching {
		t.Fatalf("case is %s", got.State)
	}

	g, b, d := autoInstalled(t)
	g.host.outputs[askDowngrade] = downgradeSecond
	probed(t, b, b.extras[d.ID].InstallProbeID, 503)
	for _, argv := range g.host.argvs() {
		if argv == runDowngrade {
			t.Fatalf("the automatic rollback ran without a clean simulation: %v", g.host.argvs())
		}
	}

	h, e, k := autoInstalled(t)
	h.host.outputs[askDowngrade] = downgradeClean
	h.host.outputs["dpkg-query -W -f=${Version} fixture-runtime"] = "1.2.3-1"
	probed(t, e, e.extras[k.ID].InstallProbeID, 503)
	if got := h.host.argvs(); len(got) == 0 || got[len(got)-1] != runDowngrade {
		t.Fatalf("a failing probe did not roll back: %v", got)
	}
}

// The persistence baseline is recorded on first start. A service the
// operator added since stays a finding until "agent baseline -accept"
// records the host as it is now; the running agent reads the new record on
// its next scheduled pass, the case of that item ends, and a later item is
// still found.
func TestAcceptBaseline(t *testing.T) {
	f := newFixture(t)
	cron := filepath.Join(f.cfg.HostRoot, "etc", "cron.d")
	os.MkdirAll(cron, 0o755)
	f.addPack(5, nil)
	a := f.open()
	ctx := context.Background()
	a.Tick(ctx, t0, true)
	os.WriteFile(filepath.Join(cron, "backup"), []byte("0 3 * * * root /usr/local/bin/backup\n"), 0o644)
	f.host.now = t0.Add(time.Hour)
	a.Tick(ctx, f.host.now, true)
	found := casesByRule(a)["new_persistence"]
	if len(found) != 1 || found[0].State != cases.Open {
		t.Fatalf("the new cron file: %+v", found)
	}

	n, err := AcceptBaseline(f.dir, f.cfg, f.host.env())
	if err != nil || n != 1 {
		t.Fatalf("accept: %d items, %v", n, err)
	}
	f.host.now = t0.Add(2 * time.Hour)
	a.Tick(ctx, f.host.now, true)
	if c, _ := a.Book().Get(found[0].ID); c.State != cases.Resolved {
		t.Fatalf("the accepted item's case is %s", c.State)
	}
	os.WriteFile(filepath.Join(cron, "other"), []byte("* * * * * root /tmp/x\n"), 0o644)
	f.host.now = t0.Add(3 * time.Hour)
	a.Tick(ctx, f.host.now, true)
	var open []cases.Case
	for _, c := range casesByRule(a)["new_persistence"] {
		if c.State == cases.Open {
			open = append(open, c)
		}
	}
	if len(open) != 1 {
		t.Fatalf("an item after the accept: %+v", open)
	}
	// The record survives a restart.
	a.Close()
	b := f.open()
	b.Tick(ctx, f.host.now.Add(time.Hour), true)
	if got := casesByRule(b)["new_persistence"]; len(got) != 2 {
		t.Fatalf("after restart: %+v", got)
	}
}

func TestConfigRefusesBadPackSignatures(t *testing.T) {
	for _, n := range []int{-1, pack.MaxRuleThreshold + 1} {
		c := Config{Host: fixtureHost, PackSignatures: n}
		if err := c.check(); err == nil {
			t.Errorf("pack_signatures %d was accepted", n)
		}
	}
}
