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
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"web-edge-agent/internal/agent/wire"
	"web-edge-agent/internal/attach"
	cases "web-edge-agent/internal/case"
	"web-edge-agent/internal/frontdoor"
	"web-edge-agent/internal/pack"
	"web-edge-agent/internal/pack/signer"
	"web-edge-agent/internal/telegram"
)

const fixtureHost = "web-fixture-01"

var t0 = time.Date(2026, 12, 6, 10, 0, 0, 0, time.UTC)

// fakeHost records every command and answers read-only commands from a
// table. Nothing is run.
type fakeHost struct {
	ran     []attach.Command
	asked   []string
	outputs map[string]string
	fail    map[string]bool
	now     time.Time
	log     bytes.Buffer
	// reload stands in for the front door when it is signalled to read the
	// pack again: it puts the pack file in force, or refuses it, and writes
	// its pack-in-force record as the real one does.
	reload func()
}

func (f *fakeHost) Run(_ context.Context, c attach.Command) error {
	f.ran = append(f.ran, c)
	if f.fail[c.Argv[0]] {
		return errors.New("failed")
	}
	if f.reload != nil && len(c.Argv) == 3 && c.Argv[1] == "reload" && strings.HasPrefix(c.Argv[2], "wea-frontdoor@") {
		f.reload()
	}
	// A successful install is visible in the package database afterwards.
	if c.Argv[0] == "apt-get" {
		last := c.Argv[len(c.Argv)-1]
		if i := strings.Index(last, "="); i >= 0 {
			pkg, ver := last[:i], last[i+1:]
			f.outputs["dpkg-query -W -f=${Version} "+pkg] = ver
		}
	}
	return nil
}

func (f *fakeHost) Output(_ context.Context, argv []string) (string, error) {
	key := strings.Join(argv, " ")
	f.asked = append(f.asked, key)
	if out, ok := f.outputs[key]; ok {
		return out, nil
	}
	return "", errors.New("no such program in the fixture")
}

func (f *fakeHost) argvs() []string {
	var out []string
	for _, c := range f.ran {
		out = append(out, strings.Join(c.Argv, " "))
	}
	return out
}

func (f *fakeHost) env() *Env {
	return &Env{GOOS: "linux", Now: func() time.Time { return f.now }, Runner: f, Output: f.Output, Log: &f.log,
		Scan: func(job func()) { job() }, Background: func(job func()) { job() }}
}

func newFakeHost() *fakeHost {
	return &fakeHost{now: t0, fail: map[string]bool{}, outputs: map[string]string{
		"auditctl -s": "enabled 1\nfailure 1\npid 512\n",
		// The rules the installer loads, as "auditctl -l" lists them.
		"auditctl -l": "-a always,exit -F arch=b64 -S execve,execveat -F key=wea_exec\n-a always,exit -F arch=b64 -S connect -F key=wea_net\n-w /var/www/site -p wa -k wea_site\n-w /etc/shadow -p r -k wea_read\n",
	}}
}

type fixture struct {
	t    *testing.T
	dir  string
	key  ed25519.PrivateKey
	host *fakeHost
	cfg  *Config
	// doorRefuses makes the stand-in front door refuse every reload.
	doorRefuses bool
}

func fixtureFile(t testing.TB, name string) []byte {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func writePublicKey(t testing.TB, dir string, pub ed25519.PublicKey) {
	t.Helper()
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, FilePublicKey), pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}), 0o644); err != nil {
		t.Fatal(err)
	}
}

// newFixture is an agent directory with the operator public key installed
// and a host wiring whose every path is inside the test's own directory.
func newFixture(t *testing.T) *fixture {
	t.Helper()
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	f := &fixture{t: t, dir: t.TempDir(), key: key, host: newFakeHost()}
	writePublicKey(t, f.dir, pub)
	other := t.TempDir()
	f.cfg = &Config{Host: fixtureHost, HostRoot: filepath.Join(other, "root"),
		FrontDoorPack: filepath.Join(other, "frontdoor", "host.pack"),
		SupervisorLog: filepath.Join(other, "supervisor.jsonl"),
		Sites:         []Site{{Name: "fixture-site", Port: 443, HitQueue: filepath.Join(other, "hits")}}}
	for _, d := range []string{f.cfg.HostRoot, filepath.Dir(f.cfg.FrontDoorPack)} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	f.host.reload = f.frontDoorReload
	return f
}

// frontDoorReload is what the front door does on a reload signal, as
// cmd/frontdoor does it: verify the pack file with the operator key, refuse
// one that is not newer or that it cannot load, and record the pack it put
// in force in its state directory (the one that holds the hit queue).
func (f *fixture) frontDoorReload() {
	state := filepath.Dir(f.cfg.Sites[0].HitQueue)
	raw, err := os.ReadFile(f.cfg.FrontDoorPack)
	if err != nil {
		return
	}
	keys, err := pack.NewKeyring(f.key.Public().(ed25519.PublicKey))
	if err != nil {
		f.t.Fatal(err)
	}
	p, err := pack.Open(raw, keys, fixtureHost)
	if err != nil {
		return
	}
	if rec, ok, _ := frontdoor.ReadInForce(state); ok && p.Sequence < rec.Sequence {
		return
	}
	if _, err := frontdoor.FromPack(p); err != nil || f.doorRefuses {
		return
	}
	if err := frontdoor.WriteInForce(state, p.Sequence, raw, f.host.now); err != nil {
		f.t.Fatal(err)
	}
}

// seal signs the fixture pack with key. change edits the parts first.
func seal(t testing.TB, key ed25519.PrivateKey, seq uint64, change func(*pack.RulePart, *pack.SitePart)) []byte {
	t.Helper()
	var rule pack.RulePart
	var site pack.SitePart
	if err := json.Unmarshal(fixtureFile(t, "rule.json"), &rule); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(fixtureFile(t, "site.json"), &site); err != nil {
		t.Fatal(err)
	}
	if change != nil {
		change(&rule, &site)
	}
	raw, err := signer.Seal(key, rule, site, seq, t0.Add(365*24*time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func (f *fixture) addPack(seq uint64, change func(*pack.RulePart, *pack.SitePart)) []byte {
	f.t.Helper()
	raw := seal(f.t, f.key, seq, change)
	file := filepath.Join(f.t.TempDir(), "offered.pack")
	if err := os.WriteFile(file, raw, 0o600); err != nil {
		f.t.Fatal(err)
	}
	if _, err := AddPack(f.dir, fixtureHost, file, f.host.now); err != nil {
		f.t.Fatal(err)
	}
	return raw
}

func (f *fixture) open() *Agent {
	f.t.Helper()
	a, err := Open(f.dir, f.cfg, f.host.env())
	if err != nil {
		f.t.Fatal(err)
	}
	f.t.Cleanup(func() { a.Close() })
	return a
}

func sequenceInForce(t *testing.T, dir string) uint64 {
	t.Helper()
	store, err := openStore(dir, fixtureHost, cases.NewBook())
	if err != nil {
		t.Fatal(err)
	}
	if p := store.Current(); p != nil {
		return p.Sequence
	}
	return 0
}

// A good pack takes force. A forged pack and a pack with a lower sequence
// number are refused and leave the one in force.
func TestAddPack(t *testing.T) {
	f := newFixture(t)
	good := f.addPack(5, nil)
	if got := sequenceInForce(t, f.dir); got != 5 {
		t.Fatalf("sequence in force %d, want 5", got)
	}
	if stored := fixtureFileAt(t, filepath.Join(f.dir, FilePack)); !bytes.Equal(stored, good) {
		t.Fatal("the stored pack is not the bytes that were signed")
	}

	offer := func(raw []byte) error {
		file := filepath.Join(t.TempDir(), "offered.pack")
		if err := os.WriteFile(file, raw, 0o600); err != nil {
			t.Fatal(err)
		}
		_, err := AddPack(f.dir, "", file, t0)
		return err
	}
	_, stranger, _ := ed25519.GenerateKey(rand.Reader)
	tampered := bytes.Replace(seal(t, f.key, 9, nil), []byte(`"sig":"`), []byte(`"sig":"A`), 1)
	for name, c := range map[string]struct {
		raw  []byte
		want error
	}{
		"signed by an unknown key": {seal(t, stranger, 9, nil), pack.ErrUnknownKey},
		"signature changed":        {tampered, nil},
		"not a pack":               {[]byte("approve pack 9"), pack.ErrMalformed},
		"lower sequence":           {seal(t, f.key, 4, nil), pack.ErrSequence},
		"same sequence, other content": {seal(t, f.key, 5, func(_ *pack.RulePart, s *pack.SitePart) {
			s.Arming = map[string]cases.Action{"login.abuse": cases.AlertOnly}
		}), pack.ErrSequence},
	} {
		err := offer(c.raw)
		if err == nil || c.want != nil && !errors.Is(err, c.want) {
			t.Errorf("%s: got %v, want %v", name, err, c.want)
		}
		if got := sequenceInForce(t, f.dir); got != 5 {
			t.Fatalf("%s: sequence in force is now %d", name, got)
		}
		if stored := fixtureFileAt(t, filepath.Join(f.dir, FilePack)); !bytes.Equal(stored, good) {
			t.Fatalf("%s: the stored pack changed", name)
		}
	}
	// The pack in force offered again is not an error and changes nothing.
	if err := offer(good); err != nil {
		t.Fatalf("the pack in force offered again: %v", err)
	}
	if err := offer(seal(t, f.key, 6, nil)); err != nil || sequenceInForce(t, f.dir) != 6 {
		t.Fatalf("higher sequence: %v, in force %d", err, sequenceInForce(t, f.dir))
	}
	// The lock file stays; the lock on it was let go.
	lockWait = 0
	t.Cleanup(func() { lockWait = 10 * time.Second })
	unlock, err := lockDir(f.dir)
	if err != nil {
		t.Fatalf("the pack lock was left held: %v", err)
	}
	unlock()
}

func fixtureFileAt(t *testing.T, path string) []byte {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

// A pack signed by a new key is refused by addpack; "agent run" then holds
// one needs_help case for that key, and only the accept button changes it.
func TestNewSigningKeyWaitsForItsButton(t *testing.T) {
	f := newFixture(t)
	f.addPack(5, nil)
	pub, stranger, _ := ed25519.GenerateKey(rand.Reader)
	file := filepath.Join(t.TempDir(), "offered.pack")
	os.WriteFile(file, seal(t, stranger, 6, nil), 0o600)
	if _, err := AddPack(f.dir, "", file, t0); !errors.Is(err, pack.ErrUnknownKey) {
		t.Fatalf("got %v", err)
	}
	a := f.open()
	c, ok := a.Book().ByKey("pack-key:" + pack.KeyID(pub))
	if !ok || c.State != cases.NeedsHelp {
		t.Fatalf("no needs_help case for the new key: %+v", c)
	}
	if err := a.HandleTap(context.Background(), wire.Tap{CaseID: c.ID, Button: "acknowledge"}, t0); !errors.Is(err, ErrNotPending) {
		t.Fatalf("acknowledge on a key case: %v", err)
	}
	if err := a.HandleTap(context.Background(), wire.Tap{CaseID: c.ID, Button: "accept_signing_key"}, t0); err != nil {
		t.Fatal(err)
	}
	if got, _ := a.Book().Get(c.ID); got.State != cases.Resolved {
		t.Fatalf("case is %s after the accept button", got.State)
	}
	if _, err := AddPack(f.dir, "", file, t0); err != nil || sequenceInForce(t, f.dir) != 6 {
		t.Fatalf("pack from the accepted key: %v", err)
	}
}

func TestRetireSigningKeyRefusesPack(t *testing.T) {
	f := newFixture(t)
	f.addPack(5, nil)
	pub, stranger, _ := ed25519.GenerateKey(rand.Reader)
	file := filepath.Join(t.TempDir(), "offered.pack")
	os.WriteFile(file, seal(t, stranger, 6, nil), 0o600)
	AddPack(f.dir, "", file, t0)
	a := f.open()
	c, ok := a.Book().ByKey("pack-key:" + pack.KeyID(pub))
	if !ok || c.State != cases.NeedsHelp {
		t.Fatalf("no needs_help case for the new key: %+v", c)
	}
	if err := a.HandleTap(context.Background(), wire.Tap{CaseID: c.ID, Button: "retire_signing_key"}, t0); err != nil {
		t.Fatal(err)
	}

	file2 := filepath.Join(t.TempDir(), "retired.pack")
	os.WriteFile(file2, seal(t, stranger, 7, nil), 0o600)
	if _, err := AddPack(f.dir, "", file2, t0); !errors.Is(err, pack.ErrRetiredKey) {
		t.Fatalf("pack from retired key: got %v, want ErrRetiredKey", err)
	}
	_ = pub
}

type hitLine struct {
	At     int    `json:"at"`
	Source string `json:"source"`
	Rule   string `json:"rule"`
	Action string `json:"action"`
	Flags  uint16 `json:"flags"`
	Path   string `json:"path"`
	Count  uint32 `json:"count"`
}

// writeQueue appends records to a hit queue file the way the front door
// lays it out, continuing a queue that is already there.
func writeQueue(t testing.TB, path string, slots int, lines []hitLine) {
	t.Helper()
	mem := make([]byte, frontdoor.RingSize(slots, 0))
	if old, err := os.ReadFile(path); err == nil {
		copy(mem, old)
	}
	ring, err := frontdoor.NewRing(mem, slots, 0)
	if err != nil {
		t.Fatal(err)
	}
	for _, l := range lines {
		ring.Put(&frontdoor.Record{Time: t0.Add(time.Duration(l.At) * time.Second), Source: netip.MustParseAddr(l.Source),
			Flags: l.Flags, Count: max(l.Count, 1), Method: "POST", Path: l.Path, Rule: l.Rule, Action: l.Action,
			Account: "alice", Detail: "evidence that stays on the host"})
	}
	// Written in place, as the front door does through its mapping: on
	// Windows a file the agent has mapped cannot be truncated, so
	// os.WriteFile (which truncates) is refused there.
	f, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE, 0o640)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if _, err := f.WriteAt(mem, 0); err != nil {
		t.Fatal(err)
	}
}

func recordedHits(t testing.TB) []hitLine {
	t.Helper()
	var lines []hitLine
	if err := json.Unmarshal(fixtureFile(t, "hits.json"), &lines); err != nil {
		t.Fatal(err)
	}
	return lines
}

func casesByRule(a *Agent) map[string][]cases.Case {
	out := map[string][]cases.Case{}
	for _, c := range a.Book().List() {
		out[c.Rule] = append(out[c.Rule], c)
	}
	return out
}

// The recorded hit queue opens exactly one case per site, rule, action and
// source while that case is not resolved (a hit after the duplicate
// window raises the count of the case, it opens no second one), and a
// restart keeps the cases, the position in the queue and the windows.
func TestHitQueueOneCasePerWindowAndRestart(t *testing.T) {
	f := newFixture(t)
	f.addPack(5, nil)
	queue := f.cfg.Sites[0].HitQueue
	writeQueue(t, queue, 64, recordedHits(t))
	before := fixtureFileAt(t, queue)

	a := f.open()
	a.PollHits(t0.Add(70 * time.Second))
	got := casesByRule(a)
	// login.abuse from 203.0.113.9: hits at 0, 10 and 59 seconds are one
	// case, and the hit at 61 seconds, outside the 60 second window, is the
	// same case again: it starts the next window and has the operator told
	// again. The hit from 198.51.100.7 is another source.
	if n := len(got["login.abuse"]); n != 2 {
		t.Fatalf("login.abuse cases: %d, want 2", n)
	}
	first := got["login.abuse"][0]
	if x := a.extras[first.ID]; x.Count != 7 || x.Source != "203.0.113.9" || x.Site != "fixture-site" || !x.LastAt.Equal(t0.Add(61*time.Second)) {
		t.Fatalf("first case stands for %+v", x)
	}
	if w := a.st.Windows[hitKey("fixture-site", "login.abuse", cases.RejectAuth, "203.0.113.9")]; w.CaseID != first.ID || !w.Until.Equal(t0.Add(121*time.Second)) {
		t.Fatalf("the hit after the window did not start the next window of its case: %+v", w)
	}
	if first.State != cases.Contained || first.Action != cases.RejectAuth || first.Unit != "fixture-site" {
		t.Fatalf("first case: %+v", first)
	}
	if n := len(got["origin.foreign"]); n != 1 || got["origin.foreign"][0].State != cases.Open {
		t.Fatalf("origin.foreign cases: %+v", got["origin.foreign"])
	}
	if n := len(got["fixture.path-marker"]); n != 1 || got["fixture.path-marker"][0].State != cases.Contained {
		t.Fatalf("pattern cases: %+v", got["fixture.path-marker"])
	}
	if total := len(a.Book().List()); total != 4 {
		t.Fatalf("%d cases, want 4: a record that is not a hit, or whose rule is not an id, opens none", total)
	}
	for _, c := range a.Book().List() {
		if strings.Contains(c.Reason+c.Unit+c.Rule, "evidence") || strings.Contains(c.Reason, "/login") {
			t.Fatalf("evidence reached a case field: %+v", c)
		}
	}
	a.PollHits(t0.Add(71 * time.Second))
	if total := len(a.Book().List()); total != 4 {
		t.Fatalf("a second pass over the same queue opened cases: %d", total)
	}
	if !bytes.Equal(before, fixtureFileAt(t, queue)) {
		t.Fatal("the agent wrote to the hit queue")
	}
	if err := a.HandleTap(context.Background(), wire.Tap{CaseID: got["origin.foreign"][0].ID, Button: "acknowledge"}, t0.Add(72*time.Second)); err != nil {
		t.Fatal(err)
	}
	want := a.Book().List()
	if err := a.Close(); err != nil {
		t.Fatal(err)
	}

	// Restart. The front door wrote two more hits meanwhile: one inside the
	// window of the last login.abuse case, one new.
	writeQueue(t, queue, 64, []hitLine{
		{At: 80, Source: "198.51.100.7", Rule: "login.abuse", Action: "reject_auth", Flags: 1},
		{At: 81, Source: "192.0.2.44", Rule: "origin.foreign", Action: "alert_only", Flags: 1},
	})
	b := f.open()
	restored := b.Book().List()
	if len(restored) != len(want) {
		t.Fatalf("%d cases after restart, want %d", len(restored), len(want))
	}
	for i := range want {
		w, g := want[i], restored[i]
		if w.ID != g.ID || w.Rule != g.Rule || w.State != g.State || w.Action != g.Action || !w.OpenedAt.Equal(g.OpenedAt) ||
			!w.UpdatedAt.Equal(g.UpdatedAt) || len(w.History) != len(g.History) {
			t.Fatalf("case %d changed across the restart:\n was %+v\n now %+v", w.ID, w, g)
		}
	}
	b.PollHits(t0.Add(90 * time.Second))
	after := b.Book().List()
	if len(after) != 5 {
		t.Fatalf("%d cases after the restart read the queue, want 5", len(after))
	}
	if last := after[4]; last.ID != 5 || last.Rule != "origin.foreign" {
		t.Fatalf("the new case is %+v, want id 5", last)
	}
	if x := b.extras[got["login.abuse"][1].ID]; x.Count != 2 {
		t.Fatalf("the hit inside the saved window was not added to its case: %+v", x)
	}
}

// A case id that closed silently before the restart is not handed out again.
func TestRestoreKeepsIDsAcrossAGap(t *testing.T) {
	st := &savedState{Version: 1, Next: 4, Cases: []savedCase{
		{ID: 2, Rule: "origin.foreign", Action: cases.AlertOnly, State: cases.Resolved, OpenedAt: t0, UpdatedAt: t0.Add(time.Minute),
			History: []savedStep{{From: cases.Open, To: cases.Resolved, Cause: cases.CauseOperatorAcknowledged, At: t0.Add(time.Minute)}}},
		{ID: 4, Key: "k", Rule: "pack.expired", Action: cases.AlertOnly, State: cases.NeedsHelp, OpenedAt: t0, UpdatedAt: t0},
	}}
	book, _, err := restoreBook(st)
	if err != nil {
		t.Fatal(err)
	}
	if list := book.List(); len(list) != 2 || list[0].ID != 2 || list[1].ID != 4 || list[0].State != cases.Resolved {
		t.Fatalf("restored %+v", list)
	}
	if c, _ := book.Open(cases.Spec{Rule: "r", Action: cases.AlertOnly, State: cases.Open}, t0); c.ID != 5 {
		t.Fatalf("next id %d, want 5", c.ID)
	}
	if _, ok := book.ByKey("k"); !ok {
		t.Fatal("the keyed case lost its key")
	}
	// A history the transition table does not admit is refused, not loaded.
	st.Cases[0].History[0].Cause = cases.CauseTimedActionEnded
	if _, _, err := restoreBook(st); err == nil {
		t.Fatal("a case file with a transition that is not in the table was loaded")
	}
}

// The egress commands for the fixture pack: one nft load, as separate
// arguments, with the metadata deny for every site unit.
func TestEgressCommandsForFixturePack(t *testing.T) {
	f := newFixture(t)
	f.addPack(5, nil)
	store, _ := openStore(f.dir, fixtureHost, cases.NewBook())
	set, err := EgressCommands("linux", store.Current())
	if err != nil {
		t.Fatal(err)
	}
	var printed strings.Builder
	for _, c := range set.Commands {
		printed.WriteString(strings.Join(c.Argv, " ") + "\n" + c.Stdin)
	}
	golden := filepath.Join("testdata", "egress.golden")
	if os.Getenv("WEA_UPDATE_GOLDEN") != "" {
		os.WriteFile(golden, []byte(printed.String()), 0o644)
	}
	if want := string(fixtureFile(t, "egress.golden")); printed.String() != want {
		t.Fatalf("egress commands differ from %s:\n%s", golden, printed.String())
	}
	text := printed.String()
	for _, want := range []string{"nft -f -", "table inet wea_egress", "169.254.169.254", "fixture.service", "fixture-db.service", "8500"} {
		if !strings.Contains(text, want) {
			t.Errorf("egress commands do not hold %q", want)
		}
	}
	if len(set.Commands) != 1 || len(set.Commands[0].Argv) != 3 {
		t.Fatalf("want one command with separate arguments, got %v", set.Commands)
	}
	remove := EgressRemoveCommands("linux")
	if len(remove) != 1 || strings.Join(remove[0].Argv, " ") != "nft -f -" || !strings.Contains(remove[0].Stdin, "delete table inet wea_egress") {
		t.Fatalf("remove commands: %v", remove)
	}
}

// A new pack is copied to the front door's path, each front door is told to
// reload, and the egress plan is applied again.
func TestNewPackReachesFrontDoorAndEgress(t *testing.T) {
	f := newFixture(t)
	raw5 := f.addPack(5, nil)
	a := f.open()
	ctx := context.Background()
	a.SyncPack(ctx, t0, false)
	want := []string{"systemctl reload wea-frontdoor@443.service", "nft -f -"}
	if got := f.host.argvs(); strings.Join(got, "|") != strings.Join(want, "|") {
		t.Fatalf("commands %v, want %v", got, want)
	}
	if !bytes.Equal(fixtureFileAt(t, f.cfg.FrontDoorPack), raw5) {
		t.Fatal("the front door's pack is not the pack in force")
	}
	a.SyncPack(ctx, t0, false)
	if len(f.host.ran) != 2 {
		t.Fatalf("an unchanged pack ran commands again: %v", f.host.argvs())
	}

	raw6 := f.addPack(6, func(_ *pack.RulePart, s *pack.SitePart) {
		s.Allowlists["egress-admin-ports"] = []string{"8500", "9000"}
	})
	a.SyncPack(ctx, t0.Add(time.Minute), false)
	if got := f.host.argvs(); len(got) != 4 || got[2] != want[0] || got[3] != want[1] {
		t.Fatalf("commands after the new pack: %v", got)
	}
	if !strings.Contains(f.host.ran[3].Stdin, "9000") {
		t.Fatal("the egress plan loaded is not the new pack's")
	}
	if !bytes.Equal(fixtureFileAt(t, f.cfg.FrontDoorPack), raw6) || a.Host().PackSequence != 6 || a.Host().FrontDoorSequence != 6 {
		t.Fatalf("host record after the new pack: %+v", a.Host())
	}
	for _, c := range f.host.ran {
		for _, arg := range c.Argv {
			if strings.ContainsAny(arg, " ;|&$`") {
				t.Fatalf("argument %q looks like a shell line", arg)
			}
		}
	}
	// A failing nft is one needs_help case, not a silent pass.
	f.host.fail["nft"] = true
	a.SyncPack(ctx, t0.Add(2*time.Minute), true)
	if c, ok := a.Book().ByKey("egress-failed:6"); !ok || c.State != cases.NeedsHelp {
		t.Fatal("a failed egress load opened no needs_help case")
	}
	// The next load succeeds (the failure was a restart that cut nft
	// short): the case ends by itself.
	delete(f.host.fail, "nft")
	a.SyncPack(ctx, t0.Add(3*time.Minute), true)
	if c, ok := a.Book().ByKey("egress-failed:6"); !ok || c.State != cases.Resolved {
		t.Fatalf("the egress-failed case after a load that worked: %+v", c)
	}
}

type captured struct{ lines [][]byte }

func (c *captured) Write(p []byte) (int, error) {
	c.lines = append(c.lines, append([]byte(nil), p...))
	return len(p), nil
}

// messages decodes every line as the notifier would.
func (c *captured) messages(t *testing.T) []any {
	t.Helper()
	return c.messagesFrom(t, 0)
}

// messagesFrom decodes the lines from the one numbered first on. A reader
// that follows the connection asks for what is new, and decodes each line
// once.
func (c *captured) messagesFrom(t *testing.T, first int) []any {
	t.Helper()
	var out []any
	for _, l := range c.lines[min(first, len(c.lines)):] {
		m, err := wire.DecodeFromAgent(bytes.TrimSpace(l))
		if err != nil {
			t.Fatalf("the agent sent a line the notifier drops: %v: %s", err, l)
		}
		out = append(out, m)
	}
	return out
}

func (c *captured) notices(t *testing.T) []wire.Notice {
	t.Helper()
	var out []wire.Notice
	for _, m := range c.messages(t) {
		if n, ok := m.(wire.Notice); ok {
			out = append(out, n)
		}
	}
	return out
}

// connect makes link the notifier connection and says the notifier's hello:
// it has a bot token.
func connect(t *testing.T, a *Agent, link *captured, now time.Time) {
	t.Helper()
	a.SetLink(link)
	hello, err := wire.EncodeHello(true)
	if err != nil {
		t.Fatal(err)
	}
	a.HandleLine(context.Background(), bytes.TrimSpace(hello), now)
}

// One notice per new or changed case; a tap applies only to the exact
// pending action of its case, once.
func TestNoticesAndTaps(t *testing.T) {
	f := newFixture(t)
	f.addPack(5, nil)
	writeQueue(t, f.cfg.Sites[0].HitQueue, 64, recordedHits(t)[5:6]) // one origin.foreign hit
	a := f.open()
	ctx := context.Background()
	link := &captured{}
	connect(t, a, link, t0)
	a.PollHits(t0)
	a.Flush(t0)
	a.Flush(t0.Add(time.Second))
	sent := link.notices(t)
	if len(sent) != 1 {
		t.Fatalf("%d notices for one new case, want 1", len(sent))
	}
	n := sent[0]
	if n.Host != fixtureHost || n.Rule != "origin.foreign" || n.Unit != "fixture-site" || n.Status != "open" || n.Action != "alert_only" ||
		n.Source != "198.51.100.7" || len(n.Offer) != 1 || n.Offer[0] != "acknowledge" {
		t.Fatalf("notice %+v", n)
	}
	if text := string(link.lines[0]); strings.Contains(text, "/transfer") || strings.Contains(text, "alice") || strings.Contains(text, "evidence") {
		t.Fatalf("evidence left the agent: %s", text)
	}

	id := n.CaseID
	state := func() cases.State { c, _ := a.Book().Get(id); return c.State }
	for name, line := range map[string]string{
		"typed word":          `approve`,
		"unknown message":     `{"type":"command","v":1,"case_id":1,"button":"acknowledge"}`,
		"unknown button":      `{"type":"tap","v":1,"case_id":1,"button":"hold_service"}`,
		"another case":        `{"type":"tap","v":1,"case_id":99,"button":"acknowledge"}`,
		"not the pending":     `{"type":"tap","v":1,"case_id":1,"button":"approve_install"}`,
		"return on no bypass": `{"type":"tap","v":1,"case_id":1,"button":"return_host"}`,
		"oversize":            `{"type":"tap","v":1,"case_id":1,"button":"acknowledge","pad":"` + strings.Repeat("x", wire.MaxLine) + `"}`,
	} {
		a.HandleLine(ctx, []byte(line), t0.Add(2*time.Second))
		if state() != cases.Open {
			t.Fatalf("%s changed the case to %s", name, state())
		}
	}
	if a.Dropped != 7 || len(f.host.ran) != 0 {
		t.Fatalf("dropped %d of 7 lines, ran %v", a.Dropped, f.host.argvs())
	}
	tap, _ := wire.EncodeTap(id, "acknowledge")
	a.HandleLine(ctx, bytes.TrimSpace(tap), t0.Add(3*time.Second))
	if state() != cases.Resolved {
		t.Fatalf("case is %s after its acknowledge button", state())
	}
	a.HandleLine(ctx, bytes.TrimSpace(tap), t0.Add(4*time.Second)) // the same tap again
	c, _ := a.Book().Get(id)
	if len(c.History) != 1 || a.Dropped != 8 {
		t.Fatalf("the second tap was applied: %+v, dropped %d", c.History, a.Dropped)
	}
	a.Flush(t0.Add(5 * time.Second))
	sent = link.notices(t)
	if len(sent) != 2 || sent[1].Status != "resolved" || len(sent[1].Offer) != 0 {
		t.Fatalf("notices after the tap: %+v", sent)
	}
}

// A reject_auth case ends on its own clock. Its remove button is offered
// only when the host has a way to lift it, and then acts on the source the
// case already holds.
func TestRejectAuthCase(t *testing.T) {
	f := newFixture(t)
	f.addPack(5, nil)
	writeQueue(t, f.cfg.Sites[0].HitQueue, 64, recordedHits(t)[:1])
	a := f.open()
	a.PollHits(t0)
	c := a.Book().List()[0]
	if got := a.pending(c); len(got) != 1 || got[0] != "acknowledge" {
		t.Fatalf("with no unblock channel the case offers %v", got)
	}
	var lifted []string
	a.env.Unblock = func(_ context.Context, site Site, source string) error {
		lifted = append(lifted, site.Name+" "+source)
		return nil
	}
	if err := a.HandleTap(context.Background(), wire.Tap{CaseID: c.ID, Button: "remove_reject_auth"}, t0.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	if got, _ := a.Book().Get(c.ID); got.State != cases.Resolved || len(lifted) != 1 || lifted[0] != "fixture-site 203.0.113.9" {
		t.Fatalf("after the remove button: %s, lifted %v", got.State, lifted)
	}

	writeQueue(t, f.cfg.Sites[0].HitQueue, 64, recordedHits(t)[3:4])
	a.PollHits(t0.Add(2 * time.Minute))
	timed := a.Book().List()[1]
	a.endTimed(timed.UpdatedAt.Add(59 * time.Minute))
	if got, _ := a.Book().Get(timed.ID); got.State != cases.Contained {
		t.Fatalf("reject_auth ended early: %s", got.State)
	}
	a.endTimed(timed.UpdatedAt.Add(time.Hour))
	if got, _ := a.Book().Get(timed.ID); got.State != cases.Resolved || got.History[len(got.History)-1].Cause != cases.CauseTimedActionEnded {
		t.Fatalf("reject_auth did not end on its clock: %+v", got)
	}
}

// The supervisor's notices mark the host bypassed and open one needs_help
// case. A bypass the front door returned from by itself ends that case with
// a history entry. After a second failure only the return button ends it,
// through the supervisor's operator path.
func TestBypassAndReturn(t *testing.T) {
	f := newFixture(t)
	f.addPack(5, nil)
	if err := os.WriteFile(f.cfg.SupervisorLog, fixtureFile(t, "supervisor.jsonl"), 0o640); err != nil {
		t.Fatal(err)
	}
	a := f.open()
	ctx := context.Background()
	a.readSupervisor(ctx)
	a.readSupervisor(ctx) // the same lines again
	list := a.Book().List()
	if len(list) != 2 || list[0].Rule != RuleBypassed || list[1].Rule != RuleBypassed || list[1].State != cases.NeedsHelp {
		t.Fatalf("cases after the recorded notices: %+v", list)
	}
	// The first bypass ended when the supervisor said "ok": resolved by the
	// agent's own observation, recorded as such, with no operator named.
	if h := list[0].History; list[0].State != cases.Resolved || len(h) != 1 || h[0].Cause != cases.CauseConditionCleared ||
		!h[0].At.Equal(time.Date(2026, 12, 6, 10, 0, 12, 0, time.UTC)) {
		t.Fatalf("the bypass that returned: %+v", list[0])
	}
	if a.Host().State != HostBypassed {
		t.Fatalf("host state %q", a.Host().State)
	}
	id := list[1].ID
	if err := a.HandleTap(ctx, wire.Tap{CaseID: id, Button: "acknowledge"}, t0); !errors.Is(err, ErrNotPending) {
		t.Fatalf("acknowledge on a held bypass: %v", err)
	}
	if err := a.HandleTap(ctx, wire.Tap{CaseID: id, Button: "return_host"}, t0.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	if got := f.host.argvs(); len(got) != 1 || got[0] != "systemctl restart wea-attach.service" {
		t.Fatalf("return ran %v", got)
	}
	if c, _ := a.Book().Get(id); c.State != cases.Resolved || a.Host().State != HostOK {
		t.Fatalf("after the return button: case %s, host %s", c.State, a.Host().State)
	}
	if err := a.HandleTap(ctx, wire.Tap{CaseID: id, Button: "return_host"}, t0.Add(2*time.Minute)); !errors.Is(err, ErrNotPending) || len(f.host.ran) != 1 {
		t.Fatalf("a second return tap: %v, ran %v", err, f.host.argvs())
	}
}

const (
	askVersion  = "dpkg-query -W -f=${Version} fixture-runtime"
	askOlder    = "dpkg --compare-versions 1.2.0-1 lt 1.2.3-1"
	askSimulate = "apt-get install --no-install-recommends --only-upgrade -o Dpkg::Options::=--force-confold --simulate fixture-runtime=1.2.3-1"
	runInstall  = "apt-get install --no-install-recommends --only-upgrade -o Dpkg::Options::=--force-confold -y fixture-runtime=1.2.3-1"
)

func (f *fixture) oldPackage(simulation string) {
	f.host.outputs[askVersion] = "1.2.0-1"
	f.host.outputs[askOlder] = ""
	f.host.outputs[askSimulate] = string(fixtureFile(f.t, simulation))
}

// An older package opens a patching case that names it. The install waits
// for its button, installs that one package, and the restart the case names
// waits for its own button.
func TestApproveInstallAndRestart(t *testing.T) {
	f := newFixture(t)
	f.addPack(5, nil)
	f.oldPackage("apt-simulate-clean.txt")
	a := f.open()
	ctx := context.Background()
	a.scanVersions(ctx, t0)
	a.scanVersions(ctx, t0.Add(time.Minute))
	list := a.Book().List()
	if len(list) != 1 || list[0].State != cases.Patching || list[0].Unit != "fixture.service" || len(f.host.ran) != 0 {
		t.Fatalf("cases %+v, ran %v", list, f.host.argvs())
	}
	id := list[0].ID
	if got := a.pending(list[0]); len(got) != 1 || got[0] != "approve_install" || a.extras[id].Item != "fixture-runtime" {
		t.Fatalf("pending %v for %+v", got, a.extras[id])
	}
	if err := a.HandleTap(ctx, wire.Tap{CaseID: id, Button: "approve_restart"}, t0); !errors.Is(err, ErrNotPending) {
		t.Fatalf("restart before the install: %v", err)
	}
	if err := a.HandleTap(ctx, wire.Tap{CaseID: id, Button: "approve_install"}, t0.Add(2*time.Minute)); err != nil {
		t.Fatal(err)
	}
	if got := f.host.argvs(); len(got) != 1 || got[0] != runInstall {
		t.Fatalf("install ran %v", got)
	}
	c, _ := a.Book().Get(id)
	if got := a.pending(c); c.State != cases.Patching || len(got) != 1 || got[0] != "approve_restart" {
		t.Fatalf("after the install: %s, pending %v", c.State, got)
	}
	if err := a.HandleTap(ctx, wire.Tap{CaseID: id, Button: "approve_install"}, t0.Add(3*time.Minute)); !errors.Is(err, ErrNotPending) {
		t.Fatalf("a second install tap: %v", err)
	}
	if err := a.HandleTap(ctx, wire.Tap{CaseID: id, Button: "approve_restart"}, t0.Add(4*time.Minute)); err != nil {
		t.Fatal(err)
	}
	if got := f.host.argvs(); len(got) != 2 || got[1] != "systemctl restart fixture.service" {
		t.Fatalf("restart ran %v", got)
	}
	c, _ = a.Book().Get(id)
	if got := a.pending(c); c.State != cases.Patching || len(got) != 2 || got[0] != telegram.UndoInstall || got[1] != telegram.Acknowledge {
		t.Fatalf("after restart: %s, pending %v", c.State, got)
	}
	if err := a.HandleTap(ctx, wire.Tap{CaseID: id, Button: string(telegram.Acknowledge)}, t0.Add(5*time.Minute)); err != nil {
		t.Fatal(err)
	}
	if c, _ := a.Book().Get(id); c.State != cases.Resolved {
		t.Fatalf("case is %s", c.State)
	}
}

// With vendor_patch armed the one install is pre-authorized. A simulation
// that names a second package is needs_help and installs nothing.
func TestVendorPatchAndSimulation(t *testing.T) {
	armed := func(r *pack.RulePart, s *pack.SitePart) {
		s.Releases = []cases.Release{cases.VendorPatch}
		delete(s.Allowlists, "restart:fixture-runtime")
	}
	f := newFixture(t)
	f.addPack(5, armed)
	f.oldPackage("apt-simulate-clean.txt")
	a := f.open()
	a.scanVersions(context.Background(), t0)
	if got := f.host.argvs(); len(got) != 1 || got[0] != runInstall {
		t.Fatalf("armed install ran %v", got)
	}
	list := a.Book().List()
	if len(list) != 1 || list[0].State != cases.Patching {
		t.Fatalf("cases %+v", list)
	}
	if got := a.pending(list[0]); len(got) != 2 || got[0] != telegram.UndoInstall || got[1] != telegram.Acknowledge {
		t.Fatalf("pending after armed install %v", got)
	}
	if err := a.HandleTap(context.Background(), wire.Tap{CaseID: list[0].ID, Button: string(telegram.Acknowledge)}, t0.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	if c, _ := a.Book().Get(list[0].ID); c.State != cases.Resolved {
		t.Fatalf("after acknowledge: %s", c.State)
	}

	g := newFixture(t)
	g.addPack(5, armed)
	g.oldPackage("apt-simulate-second.txt")
	b := g.open()
	b.scanVersions(context.Background(), t0)
	b.scanVersions(context.Background(), t0.Add(time.Minute))
	list = b.Book().List()
	if len(list) != 1 || list[0].State != cases.NeedsHelp || len(g.host.ran) != 0 {
		t.Fatalf("a simulation that names a second package: cases %+v, ran %v", list, g.host.argvs())
	}
	if names := simulationNames("dnf", string(fixtureFile(t, "dnf-assumeno-second.txt"))); len(names) != 2 || names[1] != "fixture-libs" {
		t.Fatalf("dnf simulation names %v", names)
	}
}

// Auto-site install: the install runs without a tap and offers UndoInstall.
func TestAutoSiteInstall(t *testing.T) {
	autoSites := func(_ *pack.RulePart, s *pack.SitePart) {
		s.Allowlists[KeyAutoSites] = []string{"fixture-site"}
		delete(s.Allowlists, "restart:fixture-runtime")
	}
	f := newFixture(t)
	f.addPack(5, autoSites)
	f.oldPackage("apt-simulate-clean.txt")
	a := f.open()
	a.scanVersions(context.Background(), t0)
	if got := f.host.argvs(); len(got) != 1 || got[0] != runInstall {
		t.Fatalf("auto install ran %v", got)
	}
	list := a.Book().List()
	if len(list) != 1 || list[0].State != cases.Patching {
		t.Fatalf("cases %+v", list)
	}
	x := a.extras[list[0].ID]
	if !x.AutoInstalled || x.PrevVersion != "1.2.0-1" {
		t.Fatalf("auto=%v prev=%q", x.AutoInstalled, x.PrevVersion)
	}
	if got := a.pending(list[0]); len(got) != 2 || got[0] != telegram.UndoInstall || got[1] != telegram.Acknowledge {
		t.Fatalf("pending %v", got)
	}
}

// Auto-site install with restart: both install and restart run without taps,
// and UndoInstall remains offered so the operator or failed probe can roll back.
func TestAutoSiteInstallWithRestart(t *testing.T) {
	autoSites := func(_ *pack.RulePart, s *pack.SitePart) {
		s.Allowlists[KeyAutoSites] = []string{"fixture-site"}
	}
	f := newFixture(t)
	f.addPack(5, autoSites)
	f.oldPackage("apt-simulate-clean.txt")
	a := f.open()
	a.scanVersions(context.Background(), t0)
	got := f.host.argvs()
	if len(got) != 2 || got[0] != runInstall || got[1] != "systemctl restart fixture.service" {
		t.Fatalf("auto install+restart ran %v", got)
	}
	list := a.Book().List()
	if len(list) != 1 || list[0].State != cases.Patching {
		t.Fatalf("cases after auto install+restart %+v", list)
	}
	if p := a.pending(list[0]); len(p) != 2 || p[0] != telegram.UndoInstall || p[1] != telegram.Acknowledge {
		t.Fatalf("pending after auto install+restart %v", p)
	}
}

// UndoInstall: tapping undo_install reinstalls the previous version with --allow-downgrades.
func TestUndoInstall(t *testing.T) {
	f := newFixture(t)
	f.addPack(5, func(_ *pack.RulePart, s *pack.SitePart) {
		s.Allowlists[KeyAutoSites] = []string{"fixture-site"}
		delete(s.Allowlists, "restart:fixture-runtime")
	})
	f.oldPackage("apt-simulate-clean.txt")
	a := f.open()
	ctx := context.Background()
	a.scanVersions(ctx, t0)
	list := a.Book().List()
	if len(list) != 1 {
		t.Fatalf("cases %+v", list)
	}
	f.host.ran = nil
	f.host.outputs["dpkg-query -W -f=${Version} fixture-runtime"] = "1.2.0-1"
	// The rollback's own simulation changes the one package.
	f.host.outputs[askDowngrade] = downgradeClean
	err := a.HandleTap(ctx, wire.Tap{CaseID: list[0].ID, Button: string(telegram.UndoInstall)}, t0.Add(time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	if got := f.host.argvs(); len(got) != 1 || got[0] != "apt-get install --no-install-recommends --allow-downgrades -o Dpkg::Options::=--force-confold -y fixture-runtime=1.2.0-1" {
		t.Fatalf("undo ran %v", got)
	}
	if c, _ := a.Book().Get(list[0].ID); c.State != cases.Resolved {
		t.Fatalf("case is %s", c.State)
	}
}

// A site NOT in auto-sites still waits for the operator's tap.
func TestNonAutoSiteWaitsForTap(t *testing.T) {
	f := newFixture(t)
	f.addPack(5, func(_ *pack.RulePart, s *pack.SitePart) {
		delete(s.Allowlists, "restart:fixture-runtime")
	})
	f.oldPackage("apt-simulate-clean.txt")
	a := f.open()
	a.scanVersions(context.Background(), t0)
	if len(f.host.ran) != 0 {
		t.Fatalf("non-auto install ran %v", f.host.argvs())
	}
	list := a.Book().List()
	if len(list) != 1 || list[0].State != cases.Patching {
		t.Fatalf("cases %+v", list)
	}
	if got := a.pending(list[0]); len(got) != 1 || got[0] != telegram.ApproveInstall {
		t.Fatalf("pending %v", got)
	}
}

// The audit readers the pack names run; the statement text stays on the
// host. A missing log is one needs_help case.
func TestAuditReadersFromPack(t *testing.T) {
	f := newFixture(t)
	log := filepath.Join(t.TempDir(), "postgresql.log")
	if err := os.WriteFile(log, nil, 0o640); err != nil {
		t.Fatal(err)
	}
	missing := filepath.Join(t.TempDir(), "mysql-audit.log")
	f.addPack(5, func(_ *pack.RulePart, s *pack.SitePart) {
		s.Allowlists[KeyAudit+"postgresql:fixture-db.service"] = []string{log, "read_secrets||pg_shadow"}
		s.Allowlists[KeyAudit+"mysql:fixture-db.service"] = []string{missing, "file_write||into outfile"}
		s.Allowlists[KeyAudit+"postgresql:not-a-site-unit.service"] = []string{log, "x||drop table"}
	})
	a := f.open()
	a.pollAudit(context.Background(), t0) // notes where the log ends
	line := `2026-12-06 10:00:02.007 UTC [4242] app@shop LOG:  AUDIT: SESSION,2,1,READ,SELECT,TABLE,pg_catalog.pg_shadow,"SELECT usename, passwd FROM pg_shadow",<not logged>` + "\n"
	if err := os.WriteFile(log, []byte(line), 0o640); err != nil {
		t.Fatal(err)
	}
	a.pollAudit(context.Background(), t0.Add(10*time.Second))
	a.pollAudit(context.Background(), t0.Add(20*time.Second))
	got := casesByRule(a)
	if len(got["db_forbidden_statement"]) != 1 || len(got["db_audit_missing"]) != 1 || len(got[RuleAuditPack]) != 1 {
		t.Fatalf("cases %+v", a.Book().List())
	}
	link := &captured{}
	connect(t, a, link, t0.Add(30*time.Second))
	a.Flush(t0.Add(30 * time.Second))
	if len(link.lines) == 0 {
		t.Fatal("nothing was sent to the notifier")
	}
	for _, l := range link.lines {
		if strings.Contains(string(l), "passwd") || strings.Contains(string(l), "SELECT") {
			t.Fatalf("statement text left the agent: %s", l)
		}
	}
}

// The scheduled pass runs the read-only checks. A missing exec feed is one
// needs_help case, and nothing is installed to supply it.
func TestScheduledChecks(t *testing.T) {
	f := newFixture(t)
	site := t.TempDir()
	os.WriteFile(filepath.Join(site, "index.php"), []byte("<?php echo 1;"), 0o644)
	f.cfg.Sites[0].Root = site
	os.MkdirAll(filepath.Join(f.cfg.HostRoot, "etc", "cron.d"), 0o755)
	f.addPack(5, nil)
	delete(f.host.outputs, "auditctl -s")
	a := f.open()
	ctx := context.Background()
	a.Tick(ctx, t0, true)
	if got := casesByRule(a); len(got["exec_feed_missing"]) != 1 || len(a.Book().List()) != 1+len(got[RuleTelemetryOn]) {
		t.Fatalf("first pass: %+v", a.Book().List())
	}
	os.WriteFile(filepath.Join(site, "index.php"), []byte("<?php echo 2;"), 0o644)
	os.WriteFile(filepath.Join(f.cfg.HostRoot, "etc", "cron.d", "new"), []byte("* * * * * root true\n"), 0o644)
	f.host.now = t0.Add(time.Hour)
	a.Tick(ctx, f.host.now, true)
	got := casesByRule(a)
	if len(got["script_hash_changed"]) != 1 || len(got["new_persistence"]) != 1 || len(got["exec_feed_missing"]) != 1 {
		t.Fatalf("second pass: %+v", a.Book().List())
	}
	if _, err := os.Stat(filepath.Join(f.cfg.HostRoot, "etc", "cron.d", "new")); err != nil {
		t.Fatal("the agent removed a persistence item on its own")
	}
	for _, c := range f.host.argvs() {
		for _, word := range []string{"auditd", "sysmon", "install", "pgaudit"} {
			if strings.Contains(strings.ToLower(c), word) {
				t.Fatalf("the agent ran %q", c)
			}
		}
	}
	// The baseline survives a restart: the changed file is still one case.
	a.Close()
	b := f.open()
	b.Tick(ctx, f.host.now.Add(time.Hour), true)
	if n := len(casesByRule(b)["script_hash_changed"]); n != 1 {
		t.Fatalf("%d script cases after restart, want 1", n)
	}
}

func TestStatusPrintsNoSecret(t *testing.T) {
	f := newFixture(t)
	f.addPack(5, nil)
	writeQueue(t, f.cfg.Sites[0].HitQueue, 64, recordedHits(t))
	a := f.open()
	a.PollHits(t0)
	if err := a.Save(); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	if err := Status(f.dir, &out, t0); err != nil {
		t.Fatal(err)
	}
	text := out.String()
	for _, want := range []string{"pack sequence: 5", "open cases: 4", "contained: 3", "open: 1", "cases held: 4", "hits dropped at the case limit: 0", "notifier: not connected", "host: web-fixture-01"} {
		if !strings.Contains(text, want) {
			t.Errorf("status lacks %q:\n%s", want, text)
		}
	}
	writeJSON(filepath.Join(f.dir, FileRun), runStatus{PID: 1, At: t0, NotifierConnected: true})
	out.Reset()
	Status(f.dir, &out, t0.Add(time.Second))
	if !strings.Contains(out.String(), "notifier: connected") || !strings.Contains(out.String(), "agent: running") {
		t.Fatalf("status with a live heartbeat:\n%s", out.String())
	}
	out.Reset()
	Status(f.dir, &out, t0.Add(time.Hour)) // a stale heartbeat is not a connection
	if !strings.Contains(out.String(), "notifier: not connected") {
		t.Fatalf("status with a stale heartbeat:\n%s", out.String())
	}
	if strings.Contains(text, "203.0.113.9") || strings.Contains(text, "KEY") {
		t.Fatalf("status printed evidence or key material:\n%s", text)
	}
}

func TestConfigIsStrict(t *testing.T) {
	dir := t.TempDir()
	write := func(text string) string {
		p := filepath.Join(dir, "agent.json")
		os.WriteFile(p, []byte(text), 0o600)
		return p
	}
	good := `{"host":"web-01","notifier_group":"wea-notify","sites":[{"name":"site","port":443,"hit_queue":"` + absPath("/var/lib/wea-frontdoor/443/hits") + `"}]}`
	if _, err := LoadConfig(write(good)); err != nil {
		t.Fatal(err)
	}
	for name, text := range map[string]string{
		"unknown member":   `{"host":"web-01","bot_token":"x"}`,
		"no host":          `{"sites":[]}`,
		"relative queue":   `{"host":"web-01","sites":[{"name":"site","port":443,"hit_queue":"hits"}]}`,
		"group with space": `{"host":"web-01","notifier_group":"a b"}`,
		"sid with a quote": `{"host":"web-01","notifier_sid":"S-1-5-19)(A;;GA;;;WD"}`,
		"twice a site":     `{"host":"web-01","sites":[{"name":"s","port":1,"hit_queue":"` + absPath("/a") + `"},{"name":"s","port":2,"hit_queue":"` + absPath("/b") + `"}]}`,
	} {
		if _, err := LoadConfig(write(text)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// The ring reader takes only whole records and never writes the queue.
func FuzzReadQueue(f *testing.F) {
	mem := make([]byte, frontdoor.RingSize(4, 0))
	ring, _ := frontdoor.NewRing(mem, 4, 0)
	for i := 0; i < 6; i++ {
		ring.Put(&frontdoor.Record{Time: t0, Flags: frontdoor.FlagHit, Rule: "login.abuse", Action: "reject_auth", Count: 1})
	}
	f.Add(mem, uint64(0))
	f.Add(mem[:100], uint64(3))
	f.Add([]byte("WEARING1"), uint64(0))
	f.Fuzz(func(t *testing.T, data []byte, cursor uint64) {
		before := append([]byte(nil), data...)
		recs, next, _, err := readQueue(bytes.NewReader(data), int64(len(data)), cursor, 64)
		if !bytes.Equal(before, data) {
			t.Fatal("the reader wrote to the queue")
		}
		if err != nil && len(recs) != 0 {
			t.Fatal("records returned with an error")
		}
		if len(recs) > 64 {
			t.Fatalf("%d records, limit 64", len(recs))
		}
		for _, r := range recs {
			if r.Seq >= next {
				t.Fatalf("record %d at or past the next cursor %d", r.Seq, next)
			}
		}
	})
}

// A tap that carries an id is answered with "tapped" once it was handled.
// The notifier sends an unanswered tap again: the same id is answered again
// and not applied again, also when the first try was refused. A tap with no
// id is applied and not answered.
func TestTapWithAnIDIsAnsweredAndAppliedOnce(t *testing.T) {
	f := newFixture(t)
	f.addPack(5, nil)
	writeQueue(t, f.cfg.Sites[0].HitQueue, 64, recordedHits(t)[5:6]) // one origin.foreign hit
	a := f.open()
	ctx := context.Background()
	link := &captured{}
	connect(t, a, link, t0)
	a.PollHits(t0)
	a.Flush(t0)
	id := link.notices(t)[0].CaseID
	tapped := func() []wire.Tapped {
		t.Helper()
		var out []wire.Tapped
		for _, m := range link.messages(t) {
			if tp, ok := m.(wire.Tapped); ok {
				out = append(out, tp)
			}
		}
		return out
	}
	// Not the pending action of the case: refused, and still answered, so
	// the notifier does not send it for ever.
	wrong, _ := wire.EncodeTapID(70, id, "approve_install")
	a.HandleLine(ctx, bytes.TrimSpace(wrong), t0.Add(time.Second))
	if got := tapped(); len(got) != 1 || got[0].ID != 70 || got[0].CaseID != id || a.Dropped != 1 {
		t.Fatalf("answers to a refused tap: %+v, dropped %d", got, a.Dropped)
	}
	tap, _ := wire.EncodeTapID(71, id, "acknowledge")
	a.HandleLine(ctx, bytes.TrimSpace(tap), t0.Add(2*time.Second))
	c, _ := a.Book().Get(id)
	if c.State != cases.Resolved || len(c.History) != 1 {
		t.Fatalf("case after its tap: %s, %+v", c.State, c.History)
	}
	// The answer was lost and the notifier sends the tap again.
	a.HandleLine(ctx, bytes.TrimSpace(tap), t0.Add(3*time.Second))
	a.HandleLine(ctx, bytes.TrimSpace(wrong), t0.Add(3*time.Second))
	c, _ = a.Book().Get(id)
	if got := tapped(); len(got) != 4 || got[1].ID != 71 || got[2].ID != 71 || got[3].ID != 70 || len(c.History) != 1 || a.Dropped != 1 {
		t.Fatalf("after the same taps again: answers %+v, history %+v, dropped %d", got, c.History, a.Dropped)
	}
	// A tap with no id is not answered.
	plain, _ := wire.EncodeTap(id, "acknowledge")
	a.HandleLine(ctx, bytes.TrimSpace(plain), t0.Add(4*time.Second))
	if got := tapped(); len(got) != 4 || a.Dropped != 2 {
		t.Fatalf("a tap with no id: answers %+v, dropped %d", got, a.Dropped)
	}
	// With the notifier gone nothing is written, and the tap still counts as handled.
	a.SetLink(nil)
	a.HandleLine(ctx, bytes.TrimSpace(tap), t0.Add(5*time.Second))
	if len(tapped()) != 4 {
		t.Fatal("an answer was written with no notifier connected")
	}
}
