package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"web-edge-agent/internal/attach"
	"web-edge-agent/internal/build"
	cases "web-edge-agent/internal/case"
	"web-edge-agent/internal/frontdoor"
	"web-edge-agent/internal/pack"
)

// Production-readiness audit P-C7 and P-C8 (WEA-049): state files are read
// without refusing a field a newer program added, an unreadable one is moved
// aside, and a pack counts as handed to the front door only when the front
// door's own record names it.

// newerField is a field no build knows.
const newerField = "added_by_a_newer_build"

// addField rewrites a JSON state file as a newer build would have written
// it: the object at each of the paths gains one field this build does not
// know. A path is a list of keys; "*" is every element of an array.
func addField(t *testing.T, file string, paths ...[]string) {
	t.Helper()
	data, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	var doc any
	if err := json.Unmarshal(data, &doc); err != nil {
		t.Fatalf("%s: %v", file, err)
	}
	var add func(v any, path []string) int
	add = func(v any, path []string) int {
		if len(path) == 0 {
			obj, ok := v.(map[string]any)
			if !ok {
				return 0
			}
			obj[newerField] = map[string]any{"since": "the next release", "n": 1}
			return 1
		}
		if path[0] == "*" {
			n := 0
			list, _ := v.([]any)
			for _, e := range list {
				n += add(e, path[1:])
			}
			return n
		}
		obj, _ := v.(map[string]any)
		return add(obj[path[0]], path[1:])
	}
	if add(doc, nil) != 1 {
		t.Fatalf("%s is not a JSON object", file)
	}
	for _, p := range paths {
		if add(doc, p) == 0 {
			t.Fatalf("%s: nothing at %v to add a field to", file, p)
		}
	}
	out, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(file, out, 0o600); err != nil {
		t.Fatal(err)
	}
}

// newerState rewrites every state file of the agent's directory with the
// unknown field.
func newerState(t *testing.T, dir string) {
	t.Helper()
	addField(t, filepath.Join(dir, FileCases), []string{"cases", "*"}, []string{"cases", "*", "extra"})
	addField(t, filepath.Join(dir, FileHost))
	addField(t, filepath.Join(dir, FileOutbox), []string{"entries", "*"}, []string{"entries", "*", "notice"})
	addField(t, filepath.Join(dir, FileRun))
	addField(t, filepath.Join(dir, FilePackState), []string{"keys"})
}

// populated is an agent directory with every state file written: a pack in
// force, two cases with notices queued, and the status of a running agent.
func populated(t *testing.T) (f *fixture, open []uint64) {
	t.Helper()
	f = newFixture(t)
	f.addPack(5, nil)
	a, err := Open(f.dir, f.cfg, f.host.env())
	if err != nil {
		t.Fatal(err)
	}
	a.needsHelp("fixture:one", RulePackCopy, "", "first fixture case", f.host.now)
	a.needsHelp("fixture:two", RulePackCopy, "", "second fixture case", f.host.now)
	a.Tick(context.Background(), f.host.now, true)
	a.enqueue(f.host.now)
	if len(a.out.Entries) < 2 {
		t.Fatalf("the fixture queued %d notices", len(a.out.Entries))
	}
	for _, c := range a.Book().List() {
		open = append(open, c.ID)
	}
	if err := writeJSON(filepath.Join(f.dir, FileRun), a.runStatus(f.host.now)); err != nil {
		t.Fatal(err)
	}
	if err := a.Close(); err != nil {
		t.Fatal(err)
	}
	return f, open
}

func stateCases(a *Agent) []cases.Case { return casesByRule(a)[RuleStateFile] }

func asideFiles(t *testing.T, dir, name string) []string {
	t.Helper()
	found, err := filepath.Glob(filepath.Join(dir, name+".corrupt-*"))
	if err != nil {
		t.Fatal(err)
	}
	return found
}

// Each state file with one unknown field loads: the program an upgrade put
// back reads what the newer one wrote.
func TestOlderProgramReadsNewerState(t *testing.T) {
	f, before := populated(t)
	newerState(t, f.dir)

	a, err := Open(f.dir, f.cfg, f.host.env())
	if err != nil {
		t.Fatalf("the agent does not start on a newer program's state: %v", err)
	}
	defer a.Close()
	if got := a.Book().List(); len(got) != len(before) {
		t.Fatalf("%d cases after the restart, %d before", len(got), len(before))
	}
	if len(stateCases(a)) != 0 {
		t.Fatalf("a state file with a new field was treated as unreadable: %+v", stateCases(a))
	}
	for _, name := range []string{FileCases, FileHost, FileOutbox} {
		if moved := asideFiles(t, f.dir, name); len(moved) != 0 {
			t.Fatalf("%s was moved aside: %v", name, moved)
		}
	}
	if a.Host().PackSequence != 5 || a.Host().FrontDoorSequence != 5 {
		t.Fatalf("host record: %+v", a.Host())
	}
	if len(a.out.Entries) < 2 || a.out.skipped != 0 {
		t.Fatalf("notice queue: %d entries, %d left out", len(a.out.Entries), a.out.skipped)
	}

	// pack.state: the keyring and the pack in force are still read, and
	// still checked.
	if sequenceInForce(t, f.dir) != 5 {
		t.Fatal("the pack in force was lost")
	}
	// host.json as "agent status" and cmd/agent read it.
	data, err := os.ReadFile(filepath.Join(f.dir, FileHost))
	if err != nil {
		t.Fatal(err)
	}
	if rec, err := ParseHostRecord(data); err != nil || rec.Host != fixtureHost {
		t.Fatalf("ParseHostRecord: %+v, %v", rec, err)
	}
	// run.json.
	var out bytes.Buffer
	if err := Status(f.dir, &out, f.host.now); err != nil || !strings.Contains(out.String(), "agent: running") {
		t.Fatalf("status: %v\n%s", err, out.String())
	}

	// The front door's pack-in-force record, which the agent reads.
	state := filepath.Dir(f.cfg.Sites[0].HitQueue)
	addField(t, filepath.Join(state, frontdoor.FileInForce))
	if rec, ok, err := frontdoor.ReadInForce(state); err != nil || !ok || rec.Sequence != 5 {
		t.Fatalf("pack-in-force record: %+v, %v, %v", rec, ok, err)
	}

	// The host wiring is not state: a key nobody knows there is a typing
	// mistake of the operator and is still refused.
	cfg := filepath.Join(t.TempDir(), "agent.json")
	mustWrite(t, cfg, `{"host":"web-fixture-01","sites":[],"front_door_pak":"/x"}`)
	if _, err := LoadConfig(cfg); err == nil {
		t.Fatal("an unknown key in the configuration file was accepted")
	}
}

// Only a higher schema number is refused, and by name: the file is not
// damaged, so it is not moved aside.
func TestNewerSchemaIsRefusedByName(t *testing.T) {
	for _, tc := range []struct{ name, key string }{
		{FileCases, "version"}, {FileOutbox, "version"}, {FileHost, "schema"}, {FilePackState, "schema"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f, _ := populated(t)
			path := filepath.Join(f.dir, tc.name)
			var doc map[string]any
			if err := json.Unmarshal(fixtureFileAt(t, path), &doc); err != nil {
				t.Fatal(err)
			}
			doc[tc.key] = stateSchema + 1
			data, _ := json.Marshal(doc)
			mustWrite(t, path, string(data))
			_, err := Open(f.dir, f.cfg, f.host.env())
			if err == nil || !strings.Contains(err.Error(), "newer program") || !strings.Contains(err.Error(), tc.name) {
				t.Fatalf("a schema %d file: %v", stateSchema+1, err)
			}
			if _, serr := os.Stat(path); serr != nil || len(asideFiles(t, f.dir, tc.name)) != 0 {
				t.Fatalf("the file was moved: %v", serr)
			}
		})
	}
}

// A truncated cases.json or outbox.json is moved aside, the agent starts,
// and one needs_help case names the file.
func TestCorruptCasesFileStartsEmpty(t *testing.T) {
	for _, name := range []string{FileCases, FileOutbox} {
		t.Run(name, func(t *testing.T) {
			f, before := populated(t)
			path := filepath.Join(f.dir, name)
			whole := fixtureFileAt(t, path)
			cut := whole[:len(whole)*2/3]
			if err := os.WriteFile(path, cut, 0o600); err != nil {
				t.Fatal(err)
			}
			f.host.now = f.host.now.Add(time.Hour)

			a, err := Open(f.dir, f.cfg, f.host.env())
			if err != nil {
				t.Fatalf("the agent does not start on a truncated %s: %v", name, err)
			}
			moved := asideFiles(t, f.dir, name)
			if len(moved) != 1 || !bytes.Equal(fixtureFileAt(t, moved[0]), cut) {
				t.Fatalf("the truncated file was not kept aside: %v", moved)
			}
			if want := name + ".corrupt-" + f.host.now.UTC().Format("20060102T150405Z"); filepath.Base(moved[0]) != want {
				t.Fatalf("moved aside as %s, want %s", filepath.Base(moved[0]), want)
			}
			got := stateCases(a)
			if len(got) != 1 || got[0].State != cases.NeedsHelp ||
				!strings.Contains(got[0].Reason, name) || !strings.Contains(got[0].Reason, filepath.Base(moved[0])) {
				t.Fatalf("want one needs_help case that names %s, got %+v", name, got)
			}
			if strings.Contains(f.host.log.String(), name) == false {
				t.Fatalf("nothing logged: %q", f.host.log.String())
			}
			top := before[len(before)-1]
			if name == FileCases {
				// The book is empty but for that case, and no id of the
				// lost file is handed out again: a button already sent
				// names a case by id.
				if list := a.Book().List(); len(list) != 1 {
					t.Fatalf("%d cases after the start", len(list))
				}
				if got[0].ID <= top {
					t.Fatalf("the new case has id %d; the lost file showed ids from %d (highest %d)", got[0].ID, before[0], top)
				}
			} else {
				// The cases are all there and are told again.
				if list := a.Book().List(); len(list) != len(before)+1 {
					t.Fatalf("%d cases after the start, want %d", len(list), len(before)+1)
				}
				a.enqueue(f.host.now)
				told := map[uint64]bool{}
				for _, e := range a.out.Entries {
					if e.Kind == kindCase {
						told[e.Notice.CaseID] = true
					}
				}
				for _, id := range append(before, got[0].ID) {
					if !told[id] {
						t.Fatalf("case %d is not told again after the queue was lost (queued %v)", id, told)
					}
				}
			}
			if err := a.Close(); err != nil {
				t.Fatal(err)
			}

			// The next start reads what this one saved: one case, not two,
			// and nothing more is moved.
			b := f.open()
			if n := len(stateCases(b)); n != 1 {
				t.Fatalf("%d cases for the file after a second start", n)
			}
			if len(asideFiles(t, f.dir, name)) != 1 {
				t.Fatal("a readable file was moved aside")
			}
		})
	}

	t.Run("not JSON at all", func(t *testing.T) {
		f, _ := populated(t)
		mustWrite(t, filepath.Join(f.dir, FileCases), "\x00\x00 not a cases file")
		mustWrite(t, filepath.Join(f.dir, FileHost), "{")
		a := f.open()
		if got := stateCases(a); len(got) != 2 {
			t.Fatalf("want one case per file, got %+v", got)
		}
		if a.Host().Host != fixtureHost || a.Host().State != HostOK {
			t.Fatalf("host record: %+v", a.Host())
		}
	})

	t.Run("cases that cannot be replayed", func(t *testing.T) {
		f, _ := populated(t)
		path := filepath.Join(f.dir, FileCases)
		var doc map[string]any
		if err := json.Unmarshal(fixtureFileAt(t, path), &doc); err != nil {
			t.Fatal(err)
		}
		doc["cases"].([]any)[0].(map[string]any)["state"] = "no_such_state"
		data, _ := json.Marshal(doc)
		mustWrite(t, path, string(data))
		a := f.open()
		if got := stateCases(a); len(got) != 1 || len(asideFiles(t, f.dir, FileCases)) != 1 {
			t.Fatalf("cases: %+v", got)
		}
	})
}

// newerRun rewrites run.json after each restart of the agent as a newer
// build writes it: with a field the program that runs the upgrade does not
// know.
type newerRun struct {
	*upgradeHost
	after func()
}

func (h newerRun) Run(ctx context.Context, c attach.Command) error {
	err := h.upgradeHost.Run(ctx, c)
	if err == nil && strings.Join(c.Argv, " ") == "systemctl restart "+agentUnit {
		h.after()
	}
	return err
}

// The health check of an upgrade is run by the old program on the new
// program's run.json. A field the old program does not know is not "the
// running agent wrote no status".
func TestUpgradeAcceptsNewRunFields(t *testing.T) {
	ctx := context.Background()
	const newText = "agent build 2"
	want := build.HashText(newText)
	h, up, _ := newUpgrade(t)
	run := filepath.Join(up.Dir, FileRun)
	up.Env.Runner = newerRun{h, func() { addField(t, run) }}

	file := filepath.Join(t.TempDir(), "agent")
	mustWrite(t, file, newText)
	if err := up.Upgrade(ctx, want, file); err != nil {
		t.Fatalf("upgrade to a build that adds a field to run.json: %v\n%s", err, up.Out)
	}
	if content(t, h.target) != newText {
		t.Fatal("the new program was rolled back")
	}
	if !strings.Contains(content(t, run), newerField) {
		t.Fatal("the fixture did not write the new field")
	}
	if err := up.healthy(ctx, h.target, want, false); err != nil {
		t.Fatalf("healthy: %v", err)
	}

	// A higher schema number is refused by name, not as "no status".
	var doc map[string]any
	if err := json.Unmarshal(fixtureFileAt(t, run), &doc); err != nil {
		t.Fatal(err)
	}
	doc["schema"] = stateSchema + 1
	data, _ := json.Marshal(doc)
	mustWrite(t, run, string(data))
	if err := up.healthy(ctx, h.target, want, false); err == nil || !strings.Contains(err.Error(), "newer program") {
		t.Fatalf("a run.json of the next schema: %v", err)
	}
}

// Upgrade to a build that writes a new field in every state file, let it
// run one pass, and roll back: the old build starts on that state.
func TestUpgradeThenRollbackEndToEnd(t *testing.T) {
	ctx := context.Background()
	const oldText, newText = "agent build 1", "agent build 2"
	h, up, _ := newUpgrade(t)
	f := h.f

	// The old build ran: there are cases, a queue and a host record.
	old := f.openWith(up.Env)
	old.needsHelp("fixture:before-upgrade", RulePackCopy, "", "a case from before the upgrade", f.host.now)
	f.pass(old, time.Minute)
	if err := old.Close(); err != nil {
		t.Fatal(err)
	}
	before := len(old.Book().List())

	// The "new build": this program's agent, whose state files gain the
	// field after every save, as a later release would write them.
	var running *Agent
	startNew := func() {
		a, err := Open(f.dir, f.cfg, up.Env)
		if err != nil {
			t.Fatalf("the new build does not start: %v", err)
		}
		a.needsHelp("fixture:after-upgrade", RulePackCopy, "", "a case the new build opened", f.host.now)
		a.Tick(ctx, f.host.now, true) // one tick
		a.enqueue(f.host.now)
		if err := a.Close(); err != nil {
			t.Fatal(err)
		}
		running = a
		newerState(t, f.dir)
	}
	started := 0
	up.Env.Runner = newerRun{h, func() {
		started++
		if content(t, h.target) == newText {
			startNew()
		}
	}}

	file := filepath.Join(t.TempDir(), "agent")
	mustWrite(t, file, newText)
	if err := up.Upgrade(ctx, build.HashText(newText), file); err != nil {
		t.Fatalf("upgrade: %v\n%s", err, up.Out)
	}
	if running == nil || content(t, h.target) != newText {
		t.Fatal("the new build did not run")
	}
	for _, name := range []string{FileCases, FileHost, FileOutbox, FileRun, FilePackState} {
		if !strings.Contains(content(t, filepath.Join(f.dir, name)), newerField) {
			t.Fatalf("%s does not carry the new build's field", name)
		}
	}

	// Roll back. The old program is restarted by the service manager and
	// passes the health check, and it starts on the newer state.
	if err := up.Rollback(ctx); err != nil {
		var failed *UpgradeError
		errors.As(err, &failed)
		t.Fatalf("rollback: %v (%+v)\n%s", err, failed, up.Out)
	}
	if content(t, h.target) != oldText || started != 2 {
		t.Fatalf("after the rollback: %q installed, %d restarts", content(t, h.target), started)
	}
	back, err := Open(f.dir, f.cfg, up.Env)
	if err != nil {
		t.Fatalf("the old build does not start after the rollback: %v", err)
	}
	defer back.Close()
	if got := len(back.Book().List()); got != before+1 {
		t.Fatalf("%d cases after the rollback, want the %d from before and the one the new build opened", got, before)
	}
	if len(stateCases(back)) != 0 {
		t.Fatalf("the old build could not read a state file: %+v", stateCases(back))
	}
	if back.Host().PackSequence != 5 {
		t.Fatalf("host record after the rollback: %+v", back.Host())
	}
	f.pass(back, time.Minute)
	if err := back.Save(); err != nil {
		t.Fatalf("the old build cannot save: %v", err)
	}
	if sequenceInForce(t, f.dir) != 5 {
		t.Fatal("the pack in force was lost in the rollback")
	}
}

// ---- P-C8 -------------------------------------------------------------------

// A correctly signed pack the front door cannot load is refused by addpack,
// and the pack in force stays.
func TestAddPackRefusesWhatFrontDoorRefuses(t *testing.T) {
	f := newFixture(t)
	raw5 := f.addPack(5, nil)
	bad := seal(t, f.key, 6, func(_ *pack.RulePart, s *pack.SitePart) {
		s.Allowlists["front-door-changes"] = []string{"frame-deny", "teleport"}
	})
	// The signature is good: the pack opens.
	keys, err := readPublicKeys(f.dir)
	if err != nil {
		t.Fatal(err)
	}
	ring, err := pack.NewKeyring(keys...)
	if err != nil {
		t.Fatal(err)
	}
	if p, err := pack.Open(bad, ring, fixtureHost); err != nil || p.Sequence != 6 {
		t.Fatalf("the fixture pack is not correctly signed: %v", err)
	}
	file := filepath.Join(t.TempDir(), "offered.pack")
	if err := os.WriteFile(file, bad, 0o600); err != nil {
		t.Fatal(err)
	}
	_, err = AddPack(f.dir, fixtureHost, file, f.host.now)
	if !errors.Is(err, ErrFrontDoorRefuses) || !strings.Contains(err.Error(), "teleport") {
		t.Fatalf("addpack of a pack with an unknown front-door change: %v", err)
	}
	if sequenceInForce(t, f.dir) != 5 || !bytes.Equal(fixtureFileAt(t, filepath.Join(f.dir, FilePack)), raw5) {
		t.Fatal("the refused pack changed the pack in force")
	}
	// The next good pack is still taken.
	f.addPack(6, nil)
	if sequenceInForce(t, f.dir) != 6 {
		t.Fatal("a good pack after the refused one was not taken")
	}

	// A pack that took force under an earlier build and that this build's
	// front door cannot load is not handed over: one needs_help case.
	g := newFixture(t)
	g.addPack(5, nil)
	store, err := openStore(g.dir, fixtureHost, cases.NewBook())
	if err != nil {
		t.Fatal(err)
	}
	bad7 := seal(t, g.key, 7, func(_ *pack.RulePart, s *pack.SitePart) {
		if s.PathMarks == nil {
			s.PathMarks = map[string][]string{}
		}
		s.PathMarks["/x"] = []string{"teleport"}
	})
	if _, err := store.Apply(bad7, g.host.now); err != nil {
		t.Fatal(err)
	}
	mustWrite(t, filepath.Join(g.dir, FilePack), string(bad7))
	a := g.open()
	a.SyncPack(context.Background(), g.host.now, false)
	a.SyncPack(context.Background(), g.host.now.Add(time.Minute), true)
	for _, line := range g.host.argvs() {
		if strings.Contains(line, "wea-frontdoor") {
			t.Fatalf("a pack the front door cannot load was handed over: %v", g.host.argvs())
		}
	}
	if _, err := os.Stat(g.cfg.FrontDoorPack); err == nil {
		t.Fatal("the pack was copied to the front door")
	}
	if c, ok := a.Book().ByKey(keyPackRefused + "7"); !ok || c.State != cases.NeedsHelp || !strings.Contains(c.Reason, "teleport") {
		t.Fatalf("want a needs_help case that says why, got %+v", c)
	}
	if a.Host().FrontDoorSequence != 0 {
		t.Fatalf("front_door_sequence = %d for a pack that was never handed over", a.Host().FrontDoorSequence)
	}
}

// The front door refuses the reload. The reload command still exits 0; the
// agent reads the front door's own record, so within one slow tick it has a
// needs_help case and front_door_sequence is unchanged.
func TestAgentSeesRefusedReload(t *testing.T) {
	f := newFixture(t)
	f.addPack(5, nil)
	a := f.open()
	ctx := context.Background()
	a.Tick(ctx, f.host.now, true)
	if a.Host().FrontDoorSequence != 5 {
		t.Fatalf("pack 5 was confirmed by the front door, front_door_sequence = %d", a.Host().FrontDoorSequence)
	}

	f.doorRefuses = true
	raw6 := f.addPack(6, nil)
	a.Tick(ctx, f.host.now, false)
	if !bytes.Equal(fixtureFileAt(t, f.cfg.FrontDoorPack), raw6) {
		t.Fatal("pack 6 was not handed over")
	}
	if got := a.Host(); got.PackSequence != 6 || got.FrontDoorSequence != 5 {
		t.Fatalf("right after the reload signal: %+v", got)
	}
	if _, ok := a.Book().ByKey(keyPackUnconfirmed + "6"); ok {
		t.Fatal("a case before the front door had time to answer")
	}
	// One slow tick later.
	f.host.now = f.host.now.Add(slowEvery)
	a.Tick(ctx, f.host.now, true)
	c, ok := a.Book().ByKey(keyPackUnconfirmed + "6")
	if !ok || c.State != cases.NeedsHelp || c.Rule != RulePackCopy || !strings.Contains(c.Reason, "reports pack 5 in force") {
		t.Fatalf("want a needs_help case within one slow tick, got %+v (%v)", c, ok)
	}
	if got := a.Host().FrontDoorSequence; got != 5 {
		t.Fatalf("front_door_sequence = %d; the front door enforces 5", got)
	}
	if err := a.Save(); err != nil {
		t.Fatal(err)
	}
	if rec, err := ParseHostRecord(fixtureFileAt(t, filepath.Join(f.dir, FileHost))); err != nil || rec.FrontDoorSequence != 5 || rec.PackSequence != 6 {
		t.Fatalf("host.json: %+v, %v", rec, err)
	}
	// It does not signal the front door on every pass.
	reloads := func() (n int) {
		for _, line := range f.host.argvs() {
			if strings.HasPrefix(line, "systemctl reload wea-frontdoor@") {
				n++
			}
		}
		return n
	}
	had := reloads()
	for i := 0; i < 5; i++ {
		f.host.now = f.host.now.Add(tickEvery)
		a.Tick(ctx, f.host.now, false)
	}
	if reloads() != had || len(casesByRule(a)[RulePackCopy]) != 1 {
		t.Fatalf("%d reloads after the case (had %d), %d cases", reloads(), had, len(casesByRule(a)[RulePackCopy]))
	}

	// The front door takes the pack after all (it was upgraded): the pack
	// is handed over again, confirmed, and the case ends.
	f.doorRefuses = false
	f.host.now = f.host.now.Add(handAgainAfter)
	a.Tick(ctx, f.host.now, false)
	if got := a.Host().FrontDoorSequence; got != 6 {
		t.Fatalf("front_door_sequence = %d after the front door confirmed pack 6", got)
	}
	if c, _ := a.Book().ByKey(keyPackUnconfirmed + "6"); c.State != cases.Resolved {
		t.Fatalf("the case did not end: %+v", c)
	}

	// A front door that restarted on its previous pack is noticed on a
	// scheduled pass, and that is a new case.
	state := filepath.Dir(f.cfg.Sites[0].HitQueue)
	if err := frontdoor.WriteInForce(state, 5, []byte("the previous pack"), f.host.now); err != nil {
		t.Fatal(err)
	}
	a.SyncPack(ctx, f.host.now, true)
	a.SyncPack(ctx, f.host.now.Add(tickEvery), false)
	if got := a.Host().FrontDoorSequence; got != 5 {
		t.Fatalf("front_door_sequence = %d; the front door fell back to 5", got)
	}
	open := 0
	for _, c := range casesByRule(a)[RulePackCopy] {
		if c.State == cases.NeedsHelp {
			open++
		}
	}
	if open != 1 {
		t.Fatalf("%d open cases after the front door fell back, want 1: %+v", open, casesByRule(a)[RulePackCopy])
	}
}

// A front door that writes no record (it is down, or it is a build from
// before the record) does not get the pack counted as in force either.
func TestNoRecordIsNotConfirmation(t *testing.T) {
	f := newFixture(t)
	f.host.reload = nil
	f.addPack(5, nil)
	a := f.open()
	ctx := context.Background()
	a.Tick(ctx, f.host.now, false)
	f.host.now = f.host.now.Add(slowEvery)
	a.Tick(ctx, f.host.now, true)
	c, ok := a.Book().ByKey(keyPackUnconfirmed + "5")
	if !ok || !strings.Contains(c.Reason, "wrote no "+frontdoor.FileInForce) || a.Host().FrontDoorSequence != 0 {
		t.Fatalf("case %+v (%v), front_door_sequence %d", c, ok, a.Host().FrontDoorSequence)
	}
}
