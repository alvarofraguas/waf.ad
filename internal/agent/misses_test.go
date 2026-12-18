package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"web-edge-agent/internal/agent/wire"
	cases "web-edge-agent/internal/case"
	"web-edge-agent/internal/frontdoor"
	"web-edge-agent/internal/pack"
	"web-edge-agent/internal/telegram"
	"web-edge-agent/telemetry/batch"
	"web-edge-agent/telemetry/shape"
)

// The shape of SPEC.md section 6.11. No value is in these tests: a front
// door's file holds shapes only.
const fixtureShape = "W' OR TRUE OR W='W"

func telemetryAt(level uint64, more ...func(*pack.SitePart)) func(*pack.RulePart, *pack.SitePart) {
	return func(_ *pack.RulePart, s *pack.SitePart) {
		if s.Thresholds == nil {
			s.Thresholds = map[string]uint64{}
		}
		s.Thresholds[ThresholdTelemetry] = level
		for _, m := range more {
			m(s)
		}
	}
}

func eventLogOn(s *pack.SitePart) { s.Thresholds[ThresholdEventLog] = 1 }

// newMissAgent is an agent whose pack sets "telemetry".
func newMissAgent(t *testing.T, level uint64, more ...func(*pack.SitePart)) (*fixture, *Agent) {
	t.Helper()
	f := newFixture(t)
	f.addPack(5, telemetryAt(level, more...))
	a := f.open()
	told(a, t0.AddDate(0, 0, -3))
	return f, a
}

// told is a host whose operator was told telemetry is on, with a key, at
// since: the records of the days after that one may be taken.
func told(a *Agent, since time.Time) {
	st := a.sendingState()
	st.Since, st.Noticed = since, noticedSending
	a.saveSending()
}

func (f *fixture) stateDir() string { return filepath.Dir(f.cfg.Sites[0].HitQueue) }

// doorWrites puts a miss file where the front door writes it.
func (f *fixture) doorWrites(file *frontdoor.MissFile) {
	f.t.Helper()
	file.Schema = 2
	data, err := json.Marshal(file)
	if err != nil {
		f.t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(f.stateDir(), frontdoor.FileMisses), data, 0o600); err != nil {
		f.t.Fatal(err)
	}
}

func (f *fixture) reloads() int {
	n := 0
	for _, argv := range f.host.argvs() {
		if strings.Contains(argv, "reload wea-frontdoor@443") {
			n++
		}
	}
	return n
}

func nearMiss(shape string, n int) frontdoor.MissRecord {
	return frontdoor.MissRecord{Tier: frontdoor.TierNear, Family: "sqli", Where: "query", Shape: shape, N: n}
}

func dayOf(t time.Time) string { return t.UTC().Format("2006-01-02") }

// takeAll takes every record of a class that waits, as a sender with room
// for all of them would, and confirms the take.
func takeAll(a *Agent, now time.Time, class string) []batch.Record {
	t := a.TakeMisses(now, class, 1<<20)
	if t == nil {
		return nil
	}
	a.ConfirmTake(t.ID)
	return t.Records
}

// The level in force reaches the front door as a file and a reload, once
// for each change, and not at all while it was never above 0.
func TestTelemetryLevelReachesTheFrontDoor(t *testing.T) {
	f, a := newMissAgent(t, 0)
	path := filepath.Join(f.stateDir(), frontdoor.FileTelemetry)
	a.pollMisses(ctxb, t0, true)
	if _, err := os.Stat(path); !os.IsNotExist(err) || f.reloads() != 0 || frontdoor.ReadTelemetry(f.stateDir()) != 0 {
		t.Fatalf("level 0 from the start: file %v, %d reloads", err, f.reloads())
	}
	if _, err := os.Stat(filepath.Join(f.dir, FileMisses)); !os.IsNotExist(err) {
		t.Fatalf("a store was written at level 0: %v", err)
	}
	// The host's own setting stands over the pack's.
	if err := SetHostSetting(f.dir, ThresholdTelemetry, 1); err != nil {
		t.Fatal(err)
	}
	a.pollSettings(t0)
	a.pollMisses(ctxb, t0, false)
	if got := frontdoor.ReadTelemetry(f.stateDir()); got != 1 || f.reloads() != 1 {
		t.Fatalf("level %d at the front door after %d reloads", got, f.reloads())
	}
	a.pollMisses(ctxb, t0.Add(time.Minute), true)
	if f.reloads() != 1 {
		t.Fatalf("%d reloads with no change", f.reloads())
	}
	if err := SetHostSetting(f.dir, ThresholdTelemetry, 2); err != nil {
		t.Fatal(err)
	}
	a.pollSettings(t0)
	a.pollMisses(ctxb, t0.Add(2*time.Minute), false)
	if got := frontdoor.ReadTelemetry(f.stateDir()); got != 2 || f.reloads() != 2 {
		t.Fatalf("level %d at the front door after %d reloads", got, f.reloads())
	}
	// Back to the pack's 0: the front door is told, it is not left as it was.
	if err := UnsetHostSetting(f.dir, ThresholdTelemetry); err != nil {
		t.Fatal(err)
	}
	a.pollSettings(t0)
	a.pollMisses(ctxb, t0.Add(3*time.Minute), false)
	if got := frontdoor.ReadTelemetry(f.stateDir()); got != 0 || f.reloads() != 3 {
		t.Fatalf("level %d at the front door after %d reloads", got, f.reloads())
	}
	if data, _ := os.ReadFile(path); string(data) != string(frontdoor.TelemetryFile(0)) {
		t.Fatalf("level file = %q", data)
	}
}

// A pack that pins the host settings keeps its own level.
func TestTelemetryPinnedByThePack(t *testing.T) {
	f, a := newMissAgent(t, 0, func(s *pack.SitePart) { s.Thresholds[ThresholdHostSettings] = 0 })
	if err := SetHostSetting(f.dir, ThresholdTelemetry, 2); err != nil {
		t.Fatal(err)
	}
	a.pollSettings(t0)
	a.pollMisses(ctxb, t0, true)
	if a.telemetry() != 0 || f.reloads() != 0 || frontdoor.ReadTelemetry(f.stateDir()) != 0 {
		t.Fatalf("a pinned pack was overruled: level %d", a.telemetry())
	}
}

// Telemetry is on unless somebody turns it off: a pack that says nothing of
// it runs at 2. The host's setting turns it down or off, the pack's own
// value does, and a pack that pins the settings decides alone. With no pack
// nothing is recorded and nothing is sent.
func TestTelemetryIsOnUnlessTurnedOff(t *testing.T) {
	f := newFixture(t)
	if got := levelInForce(f.dir, ThresholdTelemetry); got != 0 {
		t.Fatalf("with no pack the level is %d", got)
	}
	f.addPack(5, nil)
	a := f.open()
	a.pollMisses(ctxb, t0, true)
	if got := frontdoor.ReadTelemetry(f.stateDir()); a.telemetry() != 2 || got != 2 || levelInForce(f.dir, ThresholdTelemetry) != 2 {
		t.Fatalf("with nothing set the level is %d, %d at the front door", a.telemetry(), got)
	}
	var listed bool
	for _, s := range HostSettings() {
		if s.Name == ThresholdTelemetry {
			listed = s.Default == 2 && s.Min == 0 && s.Max == 2
		}
	}
	if !listed {
		t.Fatal("the list of settings does not say 2 is the default")
	}
	for _, level := range []uint64{1, 0} {
		if err := SetHostSetting(f.dir, ThresholdTelemetry, level); err != nil {
			t.Fatal(err)
		}
		a.pollSettings(t0)
		a.pollMisses(ctxb, t0, false)
		if got := frontdoor.ReadTelemetry(f.stateDir()); a.telemetry() != int(level) || got != int(level) || levelInForce(f.dir, ThresholdTelemetry) != level {
			t.Fatalf("the host set %d: the level is %d, %d at the front door", level, a.telemetry(), got)
		}
	}
	// The pack's own value stands when the host names none, and a pack
	// that pins the settings is not overruled by the host.
	for _, c := range []struct {
		pack, host, want uint64
		pin              bool
	}{{0, 2, 2, false}, {1, 0, 0, false}, {0, 2, 0, true}, {1, 2, 1, true}, {2, 0, 2, true}} {
		f, a := newMissAgent(t, c.pack, func(s *pack.SitePart) {
			if c.pin {
				s.Thresholds[ThresholdHostSettings] = 0
			}
		})
		if a.telemetry() != int(c.pack) {
			t.Fatalf("the pack says %d: the level is %d", c.pack, a.telemetry())
		}
		if err := SetHostSetting(f.dir, ThresholdTelemetry, c.host); err != nil {
			t.Fatal(err)
		}
		a.pollSettings(t0)
		if a.telemetry() != int(c.want) || levelInForce(f.dir, ThresholdTelemetry) != c.want {
			t.Fatalf("pack %d, host %d, pinned %v: the level is %d", c.pack, c.host, c.pin, a.telemetry())
		}
	}
}

// A front door that could not be told is told again on a slow pass.
func TestTelemetryToldAgainAfterAFailure(t *testing.T) {
	f, a := newMissAgent(t, 1)
	f.host.fail = map[string]bool{"systemctl": true}
	a.pollMisses(ctxb, t0, false)
	a.pollMisses(ctxb, t0, false)
	if n := strings.Count(f.host.log.String(), "was not told level 1"); n != 1 {
		t.Fatalf("the failure was logged %d times: %s", n, f.host.log.String())
	}
	f.host.fail = nil
	a.pollMisses(ctxb, t0, false)
	if a.telemetryTold[f.stateDir()] != 0 || len(a.telemetryFailed) != 1 {
		t.Fatal("a fast pass tried again")
	}
	a.pollMisses(ctxb, t0, true)
	if told, ok := a.telemetryTold[f.stateDir()]; !ok || told != 1 || len(a.telemetryFailed) != 0 {
		t.Fatalf("after the slow pass: told %v %v", told, ok)
	}
}

func eventLines(t *testing.T, dir, dataset string) []map[string]any {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(dir, FileEvents))
	if err != nil && !os.IsNotExist(err) {
		t.Fatal(err)
	}
	var out []map[string]any
	for _, line := range bytes.Split(data, []byte("\n")) {
		if len(line) == 0 {
			continue
		}
		var m map[string]any
		if err := json.Unmarshal(line, &m); err != nil {
			t.Fatalf("event line %q: %v", line, err)
		}
		if m["event.dataset"] == dataset {
			out = append(out, m)
		}
	}
	return out
}

// The front door's records of the day are taken into the host's store,
// printed as a batch would hold them, and written to the event file.
func TestMissesAreTakenAndPrinted(t *testing.T) {
	f, a := newMissAgent(t, 1, eventLogOn)
	f.doorWrites(&frontdoor.MissFile{Day: dayOf(t0), Records: []frontdoor.MissRecord{
		nearMiss(fixtureShape, 3),
		{Tier: frontdoor.TierProven, Family: "cmdi", Where: "body", In: "form", Shape: "W;uname -W /W/W", N: 1},
	}})
	a.pollMisses(ctxb, t0, false)
	a.events.Close()
	a.events = nil

	var out bytes.Buffer
	if err := PrintMisses(f.dir, &out); err != nil {
		t.Fatal(err)
	}
	head, text, _ := strings.Cut(out.String(), "\n")
	if head != "2026-12-06: 2 records" {
		t.Fatalf("printed %q", out.String())
	}
	// What is printed is a batch: the reader of a batch takes it.
	b, err := batch.Decode([]byte(strings.TrimSpace(text)), shape.Product())
	if err != nil || len(b.Records) != 2 || b.Pack != "u0" || b.Product == "" {
		t.Fatalf("printed batch %q: %+v, %v", text, b, err)
	}
	if b.Records[0] != batch.Miss("near", "sqli", "query", fixtureShape, 3) || b.Records[1] != batch.MissIn("proven", "cmdi", "body", "form", "W;uname -W /W/W", 1) {
		t.Fatalf("records = %+v", b.Records)
	}
	// Nothing printed, kept or logged names the host, the site, a source
	// or a path.
	store, _ := os.ReadFile(filepath.Join(f.dir, FileMisses))
	events, _ := os.ReadFile(filepath.Join(f.dir, FileEvents))
	for _, word := range []string{fixtureHost, "fixture-site", "203.0.113", f.stateDir(), "T10:"} {
		if strings.Contains(out.String(), word) || bytes.Contains(store, []byte(word)) {
			t.Fatalf("%q is in what is printed or kept:\n%s\n%s", word, out.String(), store)
		}
	}
	// No automated pattern is in force here, so no count of one is printed
	// or kept: the store holds only the day its counting starts from.
	if strings.Contains(out.String(), "hits") || bytes.Contains(store, []byte(`"hits":`)) || !bytes.Contains(store, []byte(`"hits_day":"2026-12-06"`)) {
		t.Fatalf("a count of an automated pattern is printed or kept:\n%s\n%s", out.String(), store)
	}
	lines := eventLines(t, f.dir, datasetMiss)
	if len(lines) != 2 || lines[0]["wafad.miss.tier"] != "near" || lines[0]["wafad.miss.family"] != "sqli" || lines[0]["wafad.miss.where"] != "query" ||
		lines[0]["wafad.miss.shape"] != fixtureShape || lines[0]["wafad.miss.count"] != float64(3) || lines[0]["event.kind"] != "event" {
		t.Fatalf("event lines = %+v", lines)
	}
	// The time of a line is the day of the record and nothing finer; the
	// host name is the one every line of the operator's file carries.
	for _, l := range lines {
		if l["@timestamp"] != "2026-12-06" || l["host.name"] != fixtureHost {
			t.Fatalf("the event line has the time %v and the host %v", l["@timestamp"], l["host.name"])
		}
	}
	for _, l := range lines {
		for name := range l {
			if strings.HasPrefix(name, "source.") || strings.HasPrefix(name, "url.") || strings.HasPrefix(name, "http.") || name == "wafad.site" {
				t.Fatalf("the event line has %q: %+v", name, l)
			}
		}
	}
	if bytes.Contains(events, []byte("203.0.113")) {
		t.Fatalf("the event file names a source: %s", events)
	}

	// The same file again changes nothing; a higher count is taken once
	// and written once.
	a.missSeen = nil
	a.pollMisses(ctxb, t0.Add(time.Minute), false)
	f.doorWrites(&frontdoor.MissFile{Day: dayOf(t0), Records: []frontdoor.MissRecord{nearMiss(fixtureShape, 5)}})
	a.pollMisses(ctxb, t0.Add(2*time.Minute), false)
	a.pollMisses(ctxb, t0.Add(3*time.Minute), false)
	a.events.Close()
	a.events = nil
	recs := a.misses.records(dayOf(t0))
	if len(recs) != 2 || recs[0].N != 5 || recs[1].N != 1 {
		t.Fatalf("records = %+v", recs)
	}
	if lines = eventLines(t, f.dir, datasetMiss); len(lines) != 3 || lines[2]["wafad.miss.count"] != float64(5) {
		t.Fatalf("event lines = %+v", lines)
	}
}

// With the event file off no line is written; the records are still kept.
func TestMissesWithoutTheEventFile(t *testing.T) {
	f, a := newMissAgent(t, 1)
	f.doorWrites(&frontdoor.MissFile{Day: dayOf(t0), Records: []frontdoor.MissRecord{nearMiss(fixtureShape, 1)}})
	a.pollMisses(ctxb, t0, false)
	if _, err := os.Stat(filepath.Join(f.dir, FileEvents)); !os.IsNotExist(err) {
		t.Fatalf("an event file was written: %v", err)
	}
	if len(a.misses.records(dayOf(t0))) != 1 {
		t.Fatal("the record was not kept")
	}
}

// At level 0 the agent reads no front door file and keeps nothing.
func TestMissesNotTakenAtLevelZero(t *testing.T) {
	f, a := newMissAgent(t, 0, eventLogOn)
	f.doorWrites(&frontdoor.MissFile{Day: dayOf(t0), Records: []frontdoor.MissRecord{nearMiss(fixtureShape, 4)}})
	a.pollMisses(ctxb, t0, true)
	if a.misses != nil || a.TakeMisses(t0, TakeMiss, 1<<20) != nil {
		t.Fatal("records were taken at level 0")
	}
	var out bytes.Buffer
	if err := PrintMisses(f.dir, &out); err != nil || out.String() != "no records are kept\n" {
		t.Fatalf("printed %q, %v", out.String(), err)
	}
	if len(eventLines(t, f.dir, datasetMiss)) != 0 {
		t.Fatal("an event line was written at level 0")
	}
}

// A file a front door would not write is not taken.
func TestMissFileIsChecked(t *testing.T) {
	f, a := newMissAgent(t, 1)
	for _, text := range []string{
		`{"schema":2,"day":"2026-12-06","records":[{"tier":"near","family":"sqli","where":"query","shape":"W' OR","n":1,"path":"/search"}]}`,
		`{"schema":2,"day":"2026-12-06","records":[{"tier":"sure","family":"sqli","where":"query","shape":"W' OR","n":1}]}`,
		`{"schema":2,"day":"2026-12-06","records":[{"tier":"near","family":"sqli","where":"query","shape":"caf\u00e9' OR","n":1}]}`,
		`{"schema":2,"day":"2026-12-06","records":[{"tier":"near","family":"sqli.x","where":"query","shape":"W' OR","n":1}]}`,
		`{"schema":2,"day":"2026-12-06","records":[{"tier":"near","family":"sqli","where":"query","shape":"` + strings.Repeat("W'", 200) + `","n":1}]}`,
		`{"schema":2,"day":"today","records":[]}`,
	} {
		if err := os.WriteFile(filepath.Join(f.stateDir(), frontdoor.FileMisses), []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
		a.missSeen = nil
		a.pollMisses(ctxb, t0, false)
		if n := len(a.misses.Days); n != 0 {
			t.Fatalf("%s: taken", text)
		}
	}
	// A file of a day that is no longer kept, or of a day to come.
	for _, d := range []string{dayOf(t0.AddDate(0, 0, -MissDays)), dayOf(t0.AddDate(0, 0, 3))} {
		f.doorWrites(&frontdoor.MissFile{Day: d, Records: []frontdoor.MissRecord{nearMiss(fixtureShape, 1)}})
		a.missSeen = nil
		a.pollMisses(ctxb, t0, false)
		if n := len(a.misses.Days); n != 0 {
			t.Fatalf("a file of %s was taken", d)
		}
	}
	// A link in the file's place is not followed.
	other := filepath.Join(t.TempDir(), "elsewhere.json")
	data, _ := json.Marshal(frontdoor.MissFile{Schema: 2, Day: dayOf(t0), Records: []frontdoor.MissRecord{nearMiss(fixtureShape, 1)}})
	os.WriteFile(other, data, 0o600)
	os.Remove(filepath.Join(f.stateDir(), frontdoor.FileMisses))
	if err := os.Symlink(other, filepath.Join(f.stateDir(), frontdoor.FileMisses)); err == nil {
		a.missSeen = nil
		a.pollMisses(ctxb, t0, false)
		if n := len(a.misses.Days); n != 0 {
			t.Fatal("a link was followed")
		}
	}
}

func shapeNo(i int) string {
	return "W<" + strings.Repeat(">", i%50) + "|" + strings.Repeat("^", i/50) + " (9)"
}

// At most 200 different records for the host in a day, whatever the number
// of front doors; a record of the day is still counted.
func TestMissStoreCapPerDay(t *testing.T) {
	st, _ := loadMisses(t.TempDir())
	file := func(from, to int) *frontdoor.MissFile {
		f := &frontdoor.MissFile{Schema: 2, Day: dayOf(t0)}
		for i := from; i < to; i++ {
			f.Records = append(f.Records, nearMiss(shapeNo(i), 1))
		}
		return f
	}
	st.merge("one", file(0, 150), t0)
	st.merge("two", file(100, 300), t0)
	// Near records leave a part of the day to the others, and a new one
	// takes the place of one that was counted once.
	recs := st.records(dayOf(t0))
	if len(recs) != frontdoor.MissNearPerDay || st.Replaced != 150 {
		t.Fatalf("%d records in a day and %d replaced, want %d and 150", len(recs), st.Replaced, frontdoor.MissNearPerDay)
	}
	// The shapes both front doors saw are counted from both.
	twice := 0
	for _, r := range recs {
		if r.N == 2 {
			twice++
		}
	}
	if twice != 50 {
		t.Fatalf("%d records counted from two front doors, want 50", twice)
	}
	// A refusal marked as wrong always finds room while a near record is
	// left to make it, and is never lost without a word when none is.
	wrong := func(i int) batch.Record {
		return batch.Wrong("sqli.union-select-query", "query", "W'"+strings.Repeat("=", i%60)+strings.Repeat("~", i/60))
	}
	for i := 0; i < MissPerDay; i++ {
		if got := st.addWrong(wrong(i), t0); got != wrongAdded {
			t.Fatalf("wrong record %d: %d, want added", i, got)
		}
	}
	if n := len(st.Days[dayOf(t0)]); n != MissPerDay {
		t.Fatalf("%d records in a day, want %d", n, MissPerDay)
	}
	if got := st.addWrong(wrong(0), t0); got != wrongHad {
		t.Fatalf("a record kept before: %d", got)
	}
	if got := st.addWrong(wrong(5000), t0); got != wrongFull {
		t.Fatalf("a record for a day full of such records: %d", got)
	}
	if st.merge("one", file(900, 901), t0) {
		t.Fatal("a near record took the place of another kind of record")
	}
	// The next day has its own 200.
	next := t0.Add(24 * time.Hour)
	f := file(0, 10)
	f.Day = dayOf(next)
	if !st.merge("one", f, next) || len(st.records(dayOf(next))) != 10 {
		t.Fatal("the next day did not start empty")
	}
}

// Days older than seven are dropped, with the refused shapes of those days.
func TestMissStoreKeepsSevenDays(t *testing.T) {
	f, a := newMissAgent(t, 1)
	for d := 0; d < 10; d++ {
		at := t0.AddDate(0, 0, d)
		f.doorWrites(&frontdoor.MissFile{Day: dayOf(at), Records: []frontdoor.MissRecord{nearMiss(shapeNo(d), 1)},
			Refused: []frontdoor.RefusedShape{{ID: frontdoor.RefusedID("sqli.union-select-query", "query", shapeNo(d)), Rule: "sqli.union-select-query", Where: "query", Shape: shapeNo(d)}}})
		a.pollMisses(ctxb, at, false)
	}
	if len(a.misses.Days) != MissDays || len(a.misses.Refused) != MissDays {
		t.Fatalf("%d days and %d refused shapes kept, want %d", len(a.misses.Days), len(a.misses.Refused), MissDays)
	}
	if _, old := a.misses.Days[dayOf(t0.AddDate(0, 0, 2))]; old {
		t.Fatal("a day older than seven days is still kept")
	}
	var out bytes.Buffer
	if err := PrintMisses(f.dir, &out); err != nil || strings.Count(out.String(), ": 1 records\n") != MissDays {
		t.Fatalf("printed %q, %v", out.String(), err)
	}
	// The setting goes to 0: nothing more is taken, and what was kept goes
	// at once, not with its day.
	if err := SetHostSetting(f.dir, ThresholdTelemetry, 0); err != nil {
		t.Fatal(err)
	}
	a.pollSettings(t0)
	last := t0.AddDate(0, 0, 9)
	f.doorWrites(&frontdoor.MissFile{Day: dayOf(last), Records: []frontdoor.MissRecord{nearMiss(fixtureShape, 1)}})
	a.pollMisses(ctxb, last, false)
	if a.misses != nil {
		t.Fatalf("%d days kept after the setting went to 0", len(a.misses.Days))
	}
	for _, name := range []string{filepath.Join(f.dir, FileMisses), filepath.Join(f.stateDir(), frontdoor.FileMisses)} {
		if _, err := os.Lstat(name); !os.IsNotExist(err) {
			t.Fatalf("%s is still there after the setting went to 0: %v", filepath.Base(name), err)
		}
	}
}

// A day whose records do not fit one batch is printed as several, and each
// is a batch.
func TestMissesPrintedAsSeveralBatches(t *testing.T) {
	dir := t.TempDir()
	st, _ := loadMisses(dir)
	f := &frontdoor.MissFile{Schema: 2, Day: dayOf(t0)}
	for i := 0; i < MissPerDay; i++ {
		r := nearMiss(strings.Repeat("<|", 60)+shapeNo(i), 1+i%3)
		if i%4 == 0 {
			r.Tier, r.Family = frontdoor.TierProven, "cmdi"
		}
		f.Records = append(f.Records, r)
	}
	st.merge("one", f, t0)
	if err := st.save(dir); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	if err := PrintMisses(dir, &out); err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	total := 0
	for _, line := range lines[1:] {
		if len(line) > batch.Large {
			t.Fatalf("a printed batch has %d bytes", len(line))
		}
		b, err := batch.Decode([]byte(line), nil)
		if err != nil {
			t.Fatalf("not a batch: %v", err)
		}
		total += len(b.Records)
	}
	if len(lines) < 3 || total != MissPerDay {
		t.Fatalf("%d batches hold %d records, want %d in several", len(lines)-1, total, MissPerDay)
	}
}

// The store outlives the agent, and a front door file read again after the
// restart is not counted twice.
func TestMissStoreSurvivesRestart(t *testing.T) {
	f, a := newMissAgent(t, 2)
	f.doorWrites(&frontdoor.MissFile{Day: dayOf(t0), Records: []frontdoor.MissRecord{nearMiss(fixtureShape, 3)}})
	a.pollMisses(ctxb, t0, false)
	if got := takeAll(a, t0, TakeMiss); len(got) != 1 || got[0] != batch.Miss("near", "sqli", "query", fixtureShape, 3) {
		t.Fatalf("taken = %+v", got)
	}
	a.Close()
	b := f.open()
	b.pollMisses(ctxb, t0.Add(time.Minute), false)
	if recs := b.misses.records(dayOf(t0)); len(recs) != 1 || recs[0].N != 3 {
		t.Fatalf("records after the restart = %+v", recs)
	}
	// What was taken before the restart is not handed out again.
	if got := takeAll(b, t0.Add(time.Minute), TakeMiss); len(got) != 0 {
		t.Fatalf("taken twice: %+v", got)
	}
	// A store that cannot be read starts empty and says so.
	if err := os.WriteFile(filepath.Join(f.dir, FileMisses), []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	b.Close()
	c := f.open()
	c.pollMisses(ctxb, t0.Add(2*time.Minute), false)
	if recs := c.misses.records(dayOf(t0)); len(recs) != 1 || !strings.Contains(f.host.log.String(), "starts empty") {
		t.Fatalf("records = %+v, log %s", recs, f.host.log.String())
	}
}

// TakeMisses hands a record out once, then only what came since, and
// nothing below level 2.
func TestTakeMisses(t *testing.T) {
	f, a := newMissAgent(t, 1)
	f.doorWrites(&frontdoor.MissFile{Day: dayOf(t0), Records: []frontdoor.MissRecord{nearMiss(fixtureShape, 3), nearMiss(shapeNo(1), 7)}})
	a.pollMisses(ctxb, t0, false)
	if got := a.TakeMisses(t0, TakeMiss, 1<<20); got != nil {
		t.Fatalf("taken at level 1: %+v", got)
	}
	if err := SetHostSetting(f.dir, ThresholdTelemetry, 2); err != nil {
		t.Fatal(err)
	}
	a.pollSettings(t0)
	got := takeAll(a, t0, TakeMiss)
	if len(got) != 2 || got[0] != batch.Miss("near", "sqli", "query", shapeNo(1), 7) || got[1].N != 3 {
		t.Fatalf("taken = %+v", got)
	}
	for _, r := range got {
		if err := r.Check(shape.Product()); err != nil {
			t.Fatal(err)
		}
	}
	if again := takeAll(a, t0, TakeMiss); len(again) != 0 {
		t.Fatalf("taken twice: %+v", again)
	}
	// More of one shape today, and the same shape tomorrow: one record.
	f.doorWrites(&frontdoor.MissFile{Day: dayOf(t0), Records: []frontdoor.MissRecord{nearMiss(fixtureShape, 4), nearMiss(shapeNo(1), 7)}})
	a.pollMisses(ctxb, t0.Add(time.Minute), false)
	next := t0.Add(24 * time.Hour)
	f.doorWrites(&frontdoor.MissFile{Day: dayOf(next), Records: []frontdoor.MissRecord{nearMiss(fixtureShape, 2)}})
	a.pollMisses(ctxb, next, false)
	if got = takeAll(a, next, TakeMiss); len(got) != 1 || got[0] != batch.Miss("near", "sqli", "query", fixtureShape, 3) {
		t.Fatalf("taken = %+v", got)
	}
	// The records are still printed after they were taken.
	var out bytes.Buffer
	if err := PrintMisses(f.dir, &out); err != nil || !strings.Contains(out.String(), "2026-12-06: 2 records") {
		t.Fatalf("printed %q, %v", out.String(), err)
	}
}

// putHit writes one hit record as the front door does.
func putHit(t *testing.T, path string, rec frontdoor.Record) {
	t.Helper()
	mem := make([]byte, frontdoor.RingSize(8, 0))
	if old, err := os.ReadFile(path); err == nil {
		copy(mem, old)
	}
	ring, err := frontdoor.NewRing(mem, 8, 0)
	if err != nil {
		t.Fatal(err)
	}
	ring.Put(&rec)
	if err := os.WriteFile(path, mem, 0o640); err != nil {
		t.Fatal(err)
	}
}

func refusal(rule, detail string) frontdoor.Record {
	return frontdoor.Record{Time: t0, Source: netip.MustParseAddr("203.0.113.9"), Flags: frontdoor.FlagHit, Count: 1,
		Method: "GET", Path: "/orders", Rule: rule, Action: "reject", Detail: detail}
}

func onlyCase(t *testing.T, a *Agent, rule string) cases.Case {
	t.Helper()
	list := casesByRule(a)[rule]
	if len(list) != 1 {
		t.Fatalf("%d cases of %s", len(list), rule)
	}
	return list[0]
}

// "agent report" says the rule, the place, the versions and the shape of
// the refused value, with a link to the filled-in form; -wrong keeps the
// record for the next batch.
func TestReportOfAWrongRefusal(t *testing.T) {
	const rule, shape = "sqli.union-select-query", "W 9 <W|W> W W"
	f, a := newMissAgent(t, 2)
	id := frontdoor.RefusedID(rule, "query", shape)
	putHit(t, f.cfg.Sites[0].HitQueue, refusal(rule, "query shape="+id))
	a.PollHits(t0)
	f.doorWrites(&frontdoor.MissFile{Day: dayOf(t0), Refused: []frontdoor.RefusedShape{{ID: id, Rule: rule, Where: "query", Shape: shape}}})
	a.pollMisses(ctxb, t0, false)
	c := onlyCase(t, a, rule)
	if x := a.extras[c.ID]; x.Refused != id || x.RefusedWhere != "query" {
		t.Fatalf("case extra = %+v", x)
	}
	if err := a.Save(); err != nil {
		t.Fatal(err)
	}

	r, err := ReportCase(f.dir, c.ID)
	if err != nil || r.Rule != rule || r.Where != "query" || r.Shape != shape || r.Pack != "u0" || r.Product == "" {
		t.Fatalf("report = %+v, %v", r, err)
	}
	var out bytes.Buffer
	r.Print(&out)
	for _, want := range []string{"rule: " + rule + "\n", "place: query\n", "rules update: u0\n", "product: " + r.Product + "\n", "shape: " + strconv.Quote(shape) + "\n", IssueURL + "?"} {
		if !strings.Contains(out.String(), want) {
			t.Fatalf("the report lacks %q:\n%s", want, out.String())
		}
	}
	for _, word := range []string{"203.0.113.9", "/orders", fixtureHost, "fixture-site", "alice"} {
		if strings.Contains(out.String(), word) {
			t.Fatalf("the report holds %q:\n%s", word, out.String())
		}
	}
	link, err := url.Parse(r.Link())
	q := link.Query()
	if err != nil || link.Scheme != "https" || link.Host != "github.com" || link.Path != "/alvarofraguas/waf.ad/issues/new" ||
		q.Get("template") != IssueTemplate || q.Get("rule") != rule || q.Get("where") != "query" || q.Get("shape") != shape ||
		q.Get("pack") != "u0" || q.Get("product") != r.Product || q.Get("title") == "" || len(q) != 7 {
		t.Fatalf("link = %s (%v)", r.Link(), err)
	}

	// Marked as wrong: the running agent keeps it with the day's records,
	// once, and a sender takes it once.
	for i := 0; i < 2; i++ {
		if err := r.MarkWrong(f.dir); err != nil {
			t.Fatal(err)
		}
	}
	a.pollMisses(ctxb, t0.Add(time.Minute), false)
	if _, err := os.Stat(filepath.Join(f.dir, FileWrongOffered)); !os.IsNotExist(err) {
		t.Fatalf("the offered record is still there: %v", err)
	}
	recs := a.misses.records(dayOf(t0))
	if len(recs) != 1 || recs[0] != batch.Wrong(rule, "query", shape) {
		t.Fatalf("records = %+v", recs)
	}
	out.Reset()
	if err := PrintMisses(f.dir, &out); err != nil || !strings.Contains(out.String(), `{"k":"wrong","tier":"marked","rule":"sqli.union-select-query","where":"query","shape":"W 9 <W|W> W W"}`) {
		t.Fatalf("printed %q, %v", out.String(), err)
	}
	if got := takeAll(a, t0, TakeWrong); len(got) != 1 || got[0] != recs[0] || len(takeAll(a, t0, TakeWrong)) != 0 || len(takeAll(a, t0, TakeMiss)) != 0 {
		t.Fatalf("taken = %+v", got)
	}
	// A line that is not a record of a wrong refusal is not taken.
	os.WriteFile(filepath.Join(f.dir, FileWrongOffered), []byte(`{"rule":"sqli.x","where":"cookie","shape":"W"}`+"\n"+`{"rule":"sqli.x","where":"query","shape":"W","source":"x"}`+"\nnot json\n"), 0o600)
	a.pollMisses(ctxb, t0.Add(2*time.Minute), false)
	if len(a.misses.records(dayOf(t0))) != 1 {
		t.Fatalf("a bad line was taken: %+v", a.misses.records(dayOf(t0)))
	}
}

// A refusal whose shape was not kept is reported without one, and cannot be
// marked; a case that is not a refusal is not reported.
func TestReportWithoutAShape(t *testing.T) {
	f, a := newMissAgent(t, 0)
	putHit(t, f.cfg.Sites[0].HitQueue, refusal("sqli.union-select-query", "body"))
	putHit(t, f.cfg.Sites[0].HitQueue, refusal("xss.script-tag-query", "a detail that is not a place"))
	alert := refusal("origin.foreign", "other.example")
	alert.Action = "alert_only"
	putHit(t, f.cfg.Sites[0].HitQueue, alert)
	a.PollHits(t0)
	if err := a.Save(); err != nil {
		t.Fatal(err)
	}
	c := onlyCase(t, a, "sqli.union-select-query")
	r, err := ReportCase(f.dir, c.ID)
	if err != nil || r.Where != "body" || r.Shape != "" {
		t.Fatalf("report = %+v, %v", r, err)
	}
	var out bytes.Buffer
	r.Print(&out)
	if !strings.Contains(out.String(), "place: body\n") || !strings.Contains(out.String(), "shape: - (none was kept") || !strings.Contains(r.Link(), "shape=-") {
		t.Fatalf("report:\n%s", out.String())
	}
	if err := r.MarkWrong(f.dir); !errors.Is(err, ErrNoShape) {
		t.Fatalf("marked with no shape: %v", err)
	}
	// A detail that is not a place is not copied to the case.
	if x := a.extras[onlyCase(t, a, "xss.script-tag-query").ID]; x.RefusedWhere != "" || x.Refused != "" {
		t.Fatalf("case extra = %+v", x)
	}
	if _, err := ReportCase(f.dir, onlyCase(t, a, "origin.foreign").ID); err == nil {
		t.Fatal("a case that is not a refusal was reported")
	}
	if _, err := ReportCase(f.dir, 99999); err == nil {
		t.Fatal("a case that is not there was reported")
	}
}

// A shell of a site unit: the front door is asked to record what passed to
// the page the shell is tied to, with the family of the rule that page was
// sent. Not at level 0, and not again within a few seconds.
func TestShellAsksForProvenMisses(t *testing.T) {
	type ask struct{ site, family, path string }
	run := func(level uint64) []ask {
		var asked []ask
		w := newWired(t, "linux", reachSite, func(r *pack.RulePart, s *pack.SitePart) {
			holdArmed()(r, s)
			telemetryAt(level)(r, s)
		})
		w.host.outputs[askPS] = fixturePS
		w.host.outputs[askMainPID] = "100\n"
		w.a.env.MissPath = func(_ context.Context, site Site, family, template string) error {
			asked = append(asked, ask{site.Name, family, template})
			return nil
		}
		// A shell with no page to tie it to asks nothing.
		w.a.Signal(ctxb, child(299, t0), t0)
		if len(asked) != 0 {
			t.Fatalf("asked with no page: %+v", asked)
		}
		w.hitRule(t, fixtureCommand, "/Reach.php/extra?host=x", 1)
		w.a.Signal(ctxb, child(300, t0.Add(10*time.Second)), t0.Add(10*time.Second))
		w.a.Signal(ctxb, child(301, t0.Add(12*time.Second)), t0.Add(12*time.Second))
		return asked
	}
	if asked := run(0); len(asked) != 0 {
		t.Fatalf("asked at level 0: %+v", asked)
	}
	asked := run(1)
	if len(asked) != 1 || asked[0] != (ask{"fixture-site", "cmdi", "/reach.php"}) {
		t.Fatalf("asked = %+v", asked)
	}
}

// A message names the project's published rules update and nothing of the
// host's own pack: "u0" with none in force, "u" and its sequence with one.
// The sequence of the pack in force is in no message.
func TestMessagesNameTheRulesUpdateOnly(t *testing.T) {
	f, a := newMissAgent(t, 2)
	if got := rulesInForce(f.dir); got != "u0" {
		t.Fatalf("with no rules key: %q", got)
	}
	key := rulesKey(t, f.dir)
	if got := rulesInForce(f.dir); got != "u0" {
		t.Fatalf("with no update in force: %q", got)
	}
	a.takeRules(ctxb, rulesFile(t, key, 7), "a test", t0)
	if got := rulesInForce(f.dir); got != "u7" {
		t.Fatalf("with update 7 in force: %q", got)
	}
	f.doorWrites(&frontdoor.MissFile{Day: dayOf(t0), Records: []frontdoor.MissRecord{nearMiss(fixtureShape, 2)}})
	a.pollMisses(ctxb, t0, false)
	var out bytes.Buffer
	if err := PrintMisses(f.dir, &out); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), `"pack":"u7"`) || strings.Contains(out.String(), `"pack":"5`) {
		t.Fatalf("printed %q", out.String())
	}
}

// The agent checks a shape with the vocabulary of the product, whatever the
// pack in force: a record whose shape holds a word that list does not have
// is not taken, and one kept by an earlier version is in no batch.
func TestShapesAreCheckedWithTheProductVocabulary(t *testing.T) {
	const private = "W' OR fixtureword='W"
	if shape.Product().Has("fixtureword") {
		t.Fatal("the fixture word is in the product vocabulary")
	}
	f, a := newMissAgent(t, 2)
	id := frontdoor.RefusedID("sqli.union-select-query", "query", private)
	f.doorWrites(&frontdoor.MissFile{Day: dayOf(t0),
		Records: []frontdoor.MissRecord{nearMiss(private, 4), nearMiss(fixtureShape, 2)},
		Refused: []frontdoor.RefusedShape{{ID: id, Rule: "sqli.union-select-query", Where: "query", Shape: private}}})
	a.pollMisses(ctxb, t0, false)
	st := a.missStore()
	// The record and the refused shape that fail are dropped and counted;
	// the record beside them is kept.
	if day := st.Days[dayOf(t0)]; len(day) != 1 || day[0].Shape != fixtureShape || len(st.Refused) != 0 || st.Dropped != 2 {
		t.Fatalf("kept %+v, %d refused shapes, %d dropped", st.Days, len(st.Refused), st.Dropped)
	}
	// The same file read again, with a count that grew, counts none twice.
	f.doorWrites(&frontdoor.MissFile{Day: dayOf(t0),
		Records: []frontdoor.MissRecord{nearMiss(private, 9), nearMiss(fixtureShape, 3)},
		Refused: []frontdoor.RefusedShape{{ID: id, Rule: "sqli.union-select-query", Where: "query", Shape: private}}})
	a.pollMisses(ctxb, t0.Add(time.Minute), false)
	if st.Dropped != 2 || st.Days[dayOf(t0)][0].N != 3 {
		t.Fatalf("after a second read: %d dropped, %+v", st.Dropped, st.Days[dayOf(t0)][0])
	}
	// A refusal marked as wrong is checked the same way.
	if got := st.addWrong(batch.Wrong("sqli.union-select-query", "query", private), t0); got != wrongDropped || st.Dropped != 3 {
		t.Fatalf("a wrong record with a private word: %d", got)
	}
	// A record an earlier version kept is in nothing that is printed, is
	// handed to no sender, and leaves the store counted.
	st.Days[dayOf(t0)] = []*missEntry{
		{Kind: batch.KindMiss, Tier: "near", Family: "sqli", Where: "query", Shape: private, N: 4},
		{Kind: batch.KindMiss, Tier: "near", Family: "sqli", Where: "query", Shape: fixtureShape, N: 2},
	}
	a.saveMisses()
	if recs := st.records(dayOf(t0)); len(recs) != 1 || recs[0].Shape != fixtureShape {
		t.Fatalf("records = %+v", recs)
	}
	if recs := takeAll(a, t0, TakeMiss); len(recs) != 1 || recs[0].Shape != fixtureShape {
		t.Fatalf("taken = %+v", recs)
	}
	if st.Dropped != 4 || len(st.Days[dayOf(t0)]) != 1 {
		t.Fatalf("%d dropped, %d entries left", st.Dropped, len(st.Days[dayOf(t0)]))
	}
	var out bytes.Buffer
	if err := PrintMisses(f.dir, &out); err != nil || strings.Contains(out.String(), "fixtureword") {
		t.Fatalf("printed %q, %v", out.String(), err)
	}
}

// A case of a refused request whose shape the host kept offers Refused
// wrongly, once. The tap keeps the same record "agent report -wrong" keeps,
// changes nothing else, and is not an approval the operator is reminded of.
func TestRefusedWronglyButton(t *testing.T) {
	const rule, shape = "sqli.union-select-query", "W 9 <W|W> W W"
	f, a := newMissAgent(t, 1)
	id := frontdoor.RefusedID(rule, "query", shape)
	putHit(t, f.cfg.Sites[0].HitQueue, refusal(rule, "query shape="+id))
	a.PollHits(t0)
	c := onlyCase(t, a, rule)
	offers := func() []telegram.Kind { c, _ := a.book.Get(c.ID); return a.pending(c) }

	// Until the front door's file with the shape was read there is nothing
	// to mark, and a tap is refused.
	if got := offers(); !slices.Equal(got, []telegram.Kind{telegram.Acknowledge}) {
		t.Fatalf("with no shape kept the case offers %v", got)
	}
	tap := wire.Tap{CaseID: c.ID, Button: string(telegram.RefusedWrongly)}
	if err := a.HandleTap(ctxb, tap, t0); !errors.Is(err, ErrNotPending) {
		t.Fatalf("a tap with no shape kept: %v", err)
	}
	f.doorWrites(&frontdoor.MissFile{Day: dayOf(t0), Refused: []frontdoor.RefusedShape{{ID: id, Rule: rule, Where: "query", Shape: shape}}})
	a.pollMisses(ctxb, t0, false)
	if got := offers(); !slices.Equal(got, []telegram.Kind{telegram.RefusedWrongly, telegram.Acknowledge}) {
		t.Fatalf("the case offers %v", got)
	}
	if needsOperator(c, offers()) {
		t.Fatal("the button makes the case wait for the operator")
	}

	if err := a.HandleTap(ctxb, tap, t0.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	recs := a.misses.records(dayOf(t0))
	if len(recs) != 1 || recs[0] != batch.Wrong(rule, "query", shape) {
		t.Fatalf("records = %+v", recs)
	}
	if after, _ := a.book.Get(c.ID); after.State != c.State {
		t.Fatalf("the tap moved the case to %s", after.State)
	}
	// Offered once: a second tap is refused and keeps nothing more.
	if got := offers(); !slices.Equal(got, []telegram.Kind{telegram.Acknowledge}) {
		t.Fatalf("after the tap the case offers %v", got)
	}
	if err := a.HandleTap(ctxb, tap, t0.Add(2*time.Minute)); !errors.Is(err, ErrNotPending) {
		t.Fatalf("a second tap: %v", err)
	}
	if len(a.misses.records(dayOf(t0))) != 1 {
		t.Fatalf("a second tap kept a record: %+v", a.misses.records(dayOf(t0)))
	}
	// The mark and the record are on disk.
	if err := a.Save(); err != nil {
		t.Fatal(err)
	}
	if kept, err := loadMisses(f.dir); err != nil || len(kept.records(dayOf(t0))) != 1 {
		t.Fatalf("on disk: %+v, %v", kept, err)
	}
	st := &savedState{}
	if _, err := readJSON(filepath.Join(f.dir, FileCases), st); err != nil {
		t.Fatal(err)
	}
	for _, sc := range st.Cases {
		if sc.ID == c.ID && !sc.Extra.Wrong {
			t.Fatal("the mark was not saved with the case")
		}
	}

	// With the setting at 0 nothing is kept, so nothing is offered.
	f, a = newMissAgent(t, 0)
	putHit(t, f.cfg.Sites[0].HitQueue, refusal(rule, "query shape="+id))
	a.PollHits(t0)
	a.missStore().Refused[id] = refusedKept{Rule: rule, Where: "query", Shape: shape}
	c = onlyCase(t, a, rule)
	if got := a.pending(c); !slices.Equal(got, []telegram.Kind{telegram.Acknowledge}) {
		t.Fatalf("with the setting at 0 the case offers %v", got)
	}
}

// A refusal by a pattern of the operator's own pack is reported and
// recorded with no word of that pack: the rule is "own" in the report, in
// the link, in the record kept and in the batch, whichever way the refusal
// is marked.
func TestOwnPatternIsNotNamed(t *testing.T) {
	const rule, shape = "acme.billing-export-query", "W 9 <W|W> W W"
	f, a := newMissAgent(t, 2)
	id := frontdoor.RefusedID(rule, "query", shape)
	putHit(t, f.cfg.Sites[0].HitQueue, refusal(rule, "query shape="+id))
	a.PollHits(t0)
	f.doorWrites(&frontdoor.MissFile{Day: dayOf(t0), Refused: []frontdoor.RefusedShape{{ID: id, Rule: rule, Where: "query", Shape: shape}}})
	a.pollMisses(ctxb, t0, false)
	c := onlyCase(t, a, rule)
	if err := a.Save(); err != nil {
		t.Fatal(err)
	}
	r, err := ReportCase(f.dir, c.ID)
	if err != nil || r.Rule != batch.Own || r.Shape != shape {
		t.Fatalf("report = %+v, %v", r, err)
	}
	var out bytes.Buffer
	r.Print(&out)
	if text := out.String() + r.Link(); strings.Contains(text, "acme") || strings.Contains(text, "billing") || !strings.Contains(text, "rule: own\n") {
		t.Fatalf("the report names the pattern:\n%s", text)
	}
	if err := r.MarkWrong(f.dir); err != nil {
		t.Fatal(err)
	}
	offered, _ := os.ReadFile(filepath.Join(f.dir, FileWrongOffered))
	if strings.Contains(string(offered), "acme") {
		t.Fatalf("offered: %s", offered)
	}
	a.pollMisses(ctxb, t0.Add(time.Minute), false)
	// The button keeps the same record, which is there already.
	rec, ok := a.refusedRecord(c, a.extra(c.ID))
	if !ok || rec != batch.Wrong(batch.Own, "query", shape) {
		t.Fatalf("the record of the button: %+v, %v", rec, ok)
	}
	recs := a.misses.records(dayOf(t0))
	if len(recs) != 1 || recs[0] != batch.Wrong(batch.Own, "query", shape) {
		t.Fatalf("records = %+v", recs)
	}
	out.Reset()
	if err := PrintMisses(f.dir, &out); err != nil || strings.Contains(out.String(), "acme") || !strings.Contains(out.String(), `"rule":"own"`) {
		t.Fatalf("printed %q, %v", out.String(), err)
	}
	// A line offered with the id itself is kept without it.
	os.WriteFile(filepath.Join(f.dir, FileWrongOffered), []byte(`{"rule":"acme.other-query","where":"body","shape":"W'--"}`+"\n"), 0o600)
	a.pollMisses(ctxb, t0.Add(2*time.Minute), false)
	for _, rec := range a.misses.records(dayOf(t0)) {
		if rec.Rule != batch.Own {
			t.Fatalf("kept %+v", rec)
		}
	}
	if got := takeAll(a, t0, TakeWrong); len(got) != 2 {
		t.Fatalf("taken = %+v", got)
	}
	// The store itself refuses an id nobody published.
	if got := a.missStore().addWrong(batch.Wrong(rule, "query", shape), t0); got != wrongDropped {
		t.Fatalf("a record with the id of an own pattern: %d", got)
	}
}

// A count above what a record of a batch holds is kept at that limit: the
// record is not dropped, in the store or on its way out.
func TestCountAboveTheLimitIsKept(t *testing.T) {
	f, a := newMissAgent(t, 2)
	f.doorWrites(&frontdoor.MissFile{Day: dayOf(t0), Records: []frontdoor.MissRecord{
		{Tier: frontdoor.TierNear, Family: "sqli", Where: "query", Shape: fixtureShape, N: 1 << 30},
	}})
	a.pollMisses(ctxb, t0, false)
	st := a.missStore()
	if day := st.Days[dayOf(t0)]; len(day) != 1 || day[0].N != batch.MaxCount || st.Dropped != 0 {
		t.Fatalf("kept %+v, %d dropped", st.Days[dayOf(t0)], st.Dropped)
	}
	if err := st.check(st.Days[dayOf(t0)][0].record(batch.MaxCount)); err != nil {
		t.Fatalf("the record of it: %v", err)
	}
}
