package agent

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"web-edge-agent/internal/agent/wire"
	"web-edge-agent/internal/frontdoor"
	"web-edge-agent/internal/pack"
)

// inPlaceOf puts a directory that holds a file where a state file belongs:
// a thing that is not read as the file and that Remove does not take away.
func inPlaceOf(t *testing.T, path string) {
	t.Helper()
	os.Remove(path)
	if err := os.MkdirAll(path, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(path, "kept"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
}

// A directory where the store of records belongs is said once, at level 1
// (the store cannot be written) and at level 0 (it cannot be removed): not
// at every pass.
func TestDirectoryInPlaceOfTheMissStore(t *testing.T) {
	for level, want := range map[uint64]string{1: FileMisses + " not written", 0: FileMisses + " was not removed"} {
		f, a := newMissAgent(t, level)
		inPlaceOf(t, filepath.Join(f.dir, FileMisses))
		a.misses = nil
		for i := 0; i < 6; i++ {
			now := t0.Add(time.Duration(i) * time.Minute)
			f.doorWrites(&frontdoor.MissFile{Day: dayOf(now), Records: []frontdoor.MissRecord{nearRecord(i, 40, 1)}})
			// The file's time is its stamp: each pass finds a new one.
			os.Chtimes(filepath.Join(f.stateDir(), frontdoor.FileMisses), now, now)
			a.pollMisses(ctxb, now, true)
		}
		if n := strings.Count(f.host.log.String(), want); n != 1 {
			t.Fatalf("level %d: %q is in the log %d times:\n%s", level, want, n, f.host.log.String())
		}
		if level == 1 && len(a.missStore().Days[dayOf(t0)]) != 6 {
			t.Fatalf("level 1: %d records are kept while the store cannot be written", len(a.missStore().Days[dayOf(t0)]))
		}
	}
}

// A host that has no automation key any more takes the key away from every
// front door, also where the update beside it cannot be taken away: the
// front door is told to read again once, loads no automated update, and
// the log says it once.
func TestAutoRulesKeyLeavesWhereTheUpdateCannot(t *testing.T) {
	u := newUpdates(t, nil)
	a := u.a
	key := keyFile(t, u.dir, FileAutoRulesKey)
	a.pollRules(ctxb, t0)
	a.takeAutoRules(ctxb, autoFile(t, key, pack.AutoRules{Sequence: 40, Patterns: autoPatterns(0, 3)}), "a fixture", t0)
	state := filepath.Dir(a.cfg.Sites[0].HitQueue)
	update, doorKey := filepath.Join(state, frontdoor.FileAutoRules), filepath.Join(state, frontdoor.FileAutoRulesKey)
	if _, err := os.Stat(doorKey); err != nil {
		t.Fatal("the front door was not handed the key")
	}
	reloads := func() (n int) {
		for _, c := range u.host.ran {
			if len(c.Argv) == 3 && c.Argv[1] == "reload" {
				n++
			}
		}
		return n
	}
	inPlaceOf(t, update)
	if err := os.Remove(filepath.Join(u.dir, FileAutoRulesKey)); err != nil {
		t.Fatal(err)
	}
	n := reloads()
	for i := 1; i <= 5; i++ {
		a.pollRules(ctxb, t0.Add(time.Duration(i)*time.Minute))
	}
	if _, err := os.Lstat(doorKey); err == nil {
		t.Fatal("the key of a host that has none stays where the front door reads one")
	}
	if got := reloads() - n; got != 1 {
		t.Fatalf("the front door was told to read again %d times", got)
	}
	if got := strings.Count(u.host.log.String(), "not all of it could be taken away"); got != 1 {
		t.Fatalf("said %d times:\n%s", got, u.host.log.String())
	}
	// The directory is taken away by hand: nothing is left to do, and a
	// key put back brings the update back.
	if err := os.RemoveAll(update); err != nil {
		t.Fatal(err)
	}
	a.pollRules(ctxb, t0.Add(10*time.Minute))
	if reloads()-n != 1 || len(a.autoLeft) != 0 {
		t.Fatalf("with nothing left: %d reloads", reloads()-n)
	}
}

// The form a wrong refusal is reported with shows the shape as plain text:
// a shape is punctuation, and a field that renders it would change it. The
// link "agent report" prints fills every field of the form by its id.
func TestIssueFormTakesTheShapeAsText(t *testing.T) {
	data, err := os.ReadFile(filepath.Join("..", "..", ".github", "ISSUE_TEMPLATE", IssueTemplate))
	if err != nil {
		t.Fatal(err)
	}
	fields := map[string]string{}
	var kind, id string
	for _, line := range strings.Split(string(data), "\n") {
		switch text := strings.TrimSpace(line); {
		case strings.HasPrefix(text, "- type: "):
			kind, id = strings.TrimPrefix(text, "- type: "), ""
		case strings.HasPrefix(text, "id: "):
			id = strings.TrimPrefix(text, "id: ")
			fields[id] = kind
		case text == "render: text" && id != "":
			fields[id] += " as text"
		}
	}
	if fields["shape"] != "textarea as text" {
		t.Fatalf("the shape field is %q", fields["shape"])
	}
	link := (&Report{Case: 1, Rule: "sqli.union-select-query", Where: "query", Product: "1.0.0", Pack: "u5", Shape: "W' OR W='W"}).Link()
	at := strings.Index(link, "?")
	for _, pair := range strings.Split(link[at+1:], "&") {
		name, _, _ := strings.Cut(pair, "=")
		if name != "template" && name != "title" && fields[name] == "" {
			t.Fatalf("the link fills %q, which the form has no field for", name)
		}
	}
	if !strings.Contains(link, "&shape=W%27+OR+W%3D%27W") {
		t.Fatalf("the link does not fill the shape: %s", link)
	}
}

// With the level at 0, what the agent's directory still holds of telemetry
// is two days in sending.json, and no case names a kept shape any more.
func TestWhatStaysAtLevelZero(t *testing.T) {
	s := newSender(t, 2)
	now := s.settle()
	s.door(now, nearRecord(1, 40, 3))
	s.reply = func(sent) string { return wire.TelemetryLater }
	s.run(now, now.Add(26*time.Hour))
	st := s.state()
	if len(st.Handed) == 0 || st.Next == 0 || st.Since.IsZero() || st.Noticed == 0 || st.Day == "" {
		t.Fatalf("the fixture kept no schedule: %+v", st)
	}
	st.LastSent = dayOf(now)
	x := s.a.extra(77)
	x.RefusedWhere, x.Refused = "query", "0123456789ab"
	if err := SetHostSetting(s.f.dir, ThresholdTelemetry, 0); err != nil {
		t.Fatal(err)
	}
	at := now.Add(27 * time.Hour)
	s.a.pollSettings(at)
	s.a.pollMisses(ctxb, at, true)
	s.pass(at)
	raw, err := os.ReadFile(filepath.Join(s.f.dir, FileSending))
	if err != nil {
		t.Fatal(err)
	}
	var kept map[string]any
	if err := json.Unmarshal(raw, &kept); err != nil {
		t.Fatal(err)
	}
	if len(kept) != 3 || kept["schema"] != float64(1) || kept["first_run"] != dayOf(t0) || kept["last_sent"] != dayOf(now) {
		t.Fatalf("%s holds %s", FileSending, raw)
	}
	if x := s.a.extra(77); x.Refused != "" {
		t.Fatalf("a case still names a kept shape: %q", x.Refused)
	}
	for _, name := range []string{FileMisses, FileWrongOffered} {
		if _, err := os.Lstat(filepath.Join(s.f.dir, name)); err == nil {
			t.Fatalf("%s is still there", name)
		}
	}
}
