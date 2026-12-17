package agent

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"web-edge-agent/internal/codefix"
	"web-edge-agent/internal/frontdoor"
	"web-edge-agent/telemetry/batch"
)

// leftBySection lists what section 6.11 keeps on the host that is still on
// disk: the agent's store, the refusals that wait, and the front door's
// file of records.
func (f *fixture) leftBySection() (left []string) {
	for _, name := range []string{
		filepath.Join(f.dir, FileMisses), filepath.Join(f.dir, FileWrongOffered), filepath.Join(f.dir, fileWrongTaking),
		filepath.Join(f.stateDir(), frontdoor.FileMisses),
	} {
		if _, err := os.Lstat(name); err == nil {
			left = append(left, filepath.Base(name))
		}
	}
	return left
}

// With the setting at 0 nothing the section kept stays on disk: not when it
// goes from 2 to 0 while the agent runs, and not when the agent starts at 0
// and finds what an earlier run left.
func TestLevelZeroLeavesNothing(t *testing.T) {
	f, a := newMissAgent(t, 2, eventLogOn)
	id := frontdoor.RefusedID("sqli.union-select-query", "query", fixtureShape)
	f.doorWrites(&frontdoor.MissFile{Day: dayOf(t0), Records: []frontdoor.MissRecord{nearMiss(fixtureShape, 3)},
		Refused: []frontdoor.RefusedShape{{ID: id, Rule: "sqli.union-select-query", Where: "query", Shape: fixtureShape}}})
	a.pollMisses(ctxb, t0, false)
	r := &Report{Rule: "sqli.union-select-query", Where: "query", Shape: fixtureShape}
	if err := r.MarkWrong(f.dir); err != nil {
		t.Fatal(err)
	}
	if left := f.leftBySection(); len(left) != 3 {
		t.Fatalf("at level 2 the host keeps %v", left)
	}
	a.events.Close()
	a.events = nil
	if len(eventLines(t, f.dir, datasetMiss)) != 1 {
		t.Fatal("no event line was written at level 2")
	}
	if err := SetHostSetting(f.dir, ThresholdTelemetry, 0); err != nil {
		t.Fatal(err)
	}
	a.pollSettings(t0)
	a.pollMisses(ctxb, t0.Add(time.Minute), false)
	if left := f.leftBySection(); len(left) != 0 || a.misses != nil {
		t.Fatalf("after 2 to 0 the host still keeps %v", left)
	}
	// What stays: the level, which is 0, and the lines the operator's own
	// event file already holds.
	if data, err := os.ReadFile(filepath.Join(f.stateDir(), frontdoor.FileTelemetry)); err != nil || !bytes.Equal(data, frontdoor.TelemetryFile(0)) {
		t.Fatalf("telemetry.json = %q, %v", data, err)
	}
	if len(eventLines(t, f.dir, datasetMiss)) != 1 {
		t.Fatal("the line of the operator's event file is gone")
	}
	if a.TakeMisses(t0.Add(time.Minute), TakeMiss, 1<<20) != nil || a.TakeMisses(t0.Add(time.Minute), TakeWrong, 1<<20) != nil {
		t.Fatal("a record was taken at level 0")
	}

	// An agent that starts at 0 and finds the files of an earlier run.
	f.doorWrites(&frontdoor.MissFile{Day: dayOf(t0), Records: []frontdoor.MissRecord{nearMiss(fixtureShape, 3)}})
	os.WriteFile(filepath.Join(f.dir, FileMisses), []byte(`{"schema":1}`+"\n"), 0o600)
	os.WriteFile(filepath.Join(f.dir, FileWrongOffered), []byte("{}\n"), 0o600)
	os.WriteFile(filepath.Join(f.dir, fileWrongTaking), []byte("{}\n"), 0o600)
	again := f.open()
	again.pollSettings(t0)
	again.pollMisses(ctxb, t0.Add(2*time.Minute), false)
	if left := f.leftBySection(); len(left) != 0 {
		t.Fatalf("an agent that started at 0 left %v", left)
	}
}

// A refusal marked as wrong is not lost when the day is full, nor when the
// agent stopped between reading the file and keeping what it read.
func TestWrongOfferedIsNotLost(t *testing.T) {
	f, a := newMissAgent(t, 2)
	offer := func(i int) *Report {
		return &Report{Rule: "sqli.union-select-query", Where: "query", Shape: "W'" + strings.Repeat("=", i+1)}
	}
	// The day is full of records nothing makes room among.
	st := a.missStore()
	for i := 0; i < MissPerDay; i++ {
		if got := st.addWrong(batch.Wrong("xss.script-tag-query", "query", "W\""+strings.Repeat("=", i%60)+strings.Repeat("~", i/60)), t0); got != wrongAdded {
			t.Fatalf("record %d: %d", i, got)
		}
	}
	for i := 0; i < 3; i++ {
		if err := offer(i).MarkWrong(f.dir); err != nil {
			t.Fatal(err)
		}
	}
	a.pollMisses(ctxb, t0.Add(time.Minute), false)
	a.pollMisses(ctxb, t0.Add(2*time.Minute), false)
	waiting, err := os.ReadFile(filepath.Join(f.dir, fileWrongTaking))
	if err != nil || strings.Count(string(waiting), "\n") != 3 {
		t.Fatalf("the refusals that found no room wait as %q, %v", waiting, err)
	}
	// One more is offered meanwhile; the next day all four are kept.
	if err := offer(3).MarkWrong(f.dir); err != nil {
		t.Fatal(err)
	}
	next := t0.Add(24 * time.Hour)
	a.pollMisses(ctxb, next, false)
	a.pollMisses(ctxb, next.Add(time.Minute), false)
	kept := 0
	for _, e := range a.misses.Days[dayOf(next)] {
		if e.Kind == batch.KindWrong && e.Rule == "sqli.union-select-query" {
			kept++
		}
	}
	if kept != 4 || len(f.leftBySection()) != 1 {
		t.Fatalf("%d of 4 refusals kept the next day; on disk: %v", kept, f.leftBySection())
	}

	// An agent that stopped after it took the file and before it kept the
	// records finds the file it took, and what was offered since.
	f2, _ := newMissAgent(t, 2)
	if err := offer(10).MarkWrong(f2.dir); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(filepath.Join(f2.dir, FileWrongOffered), filepath.Join(f2.dir, fileWrongTaking)); err != nil {
		t.Fatal(err)
	}
	if err := offer(11).MarkWrong(f2.dir); err != nil {
		t.Fatal(err)
	}
	b := f2.open()
	b.pollMisses(ctxb, t0, false)
	b.pollMisses(ctxb, t0.Add(time.Minute), false)
	if recs := b.misses.records(dayOf(t0)); len(recs) != 2 {
		t.Fatalf("records after a stop in between: %+v", recs)
	}
	if left := f2.leftBySection(); len(left) != 1 || left[0] != FileMisses {
		t.Fatalf("on disk: %v", left)
	}
	// The same record offered twice is one record.
	for i := 0; i < 2; i++ {
		offer(10).MarkWrong(f2.dir)
	}
	b.pollMisses(ctxb, t0.Add(2*time.Minute), false)
	if recs := b.misses.records(dayOf(t0)); len(recs) != 2 {
		t.Fatalf("records after the same offer again: %+v", recs)
	}
}

// The last counts of a day reach the store after midnight, a front door
// that began to count again does not stall the count, and the event file
// says the day of the record.
func TestMissDayRollover(t *testing.T) {
	f, a := newMissAgent(t, 1, eventLogOn)
	f.doorWrites(&frontdoor.MissFile{Day: dayOf(t0), Records: []frontdoor.MissRecord{nearMiss(fixtureShape, 3)}})
	a.pollMisses(ctxb, t0, false)
	// After midnight the front door writes the day that ended beside the
	// new one, with what it counted last.
	next := t0.Add(24 * time.Hour)
	f.doorWrites(&frontdoor.MissFile{Day: dayOf(next), Before: dayOf(t0), BeforeRecords: []frontdoor.MissRecord{
		nearMiss(fixtureShape, 5), nearMiss("W<>|W", 1)}})
	a.pollMisses(ctxb, next, false)
	recs := a.misses.records(dayOf(t0))
	if len(recs) != 2 || recs[0] != batch.Miss("near", "sqli", "query", fixtureShape, 5) || recs[1].N != 1 {
		t.Fatalf("the day that ended holds %+v", recs)
	}
	a.events.Close()
	a.events = nil
	lines := eventLines(t, f.dir, datasetMiss)
	if len(lines) != 3 || lines[1]["@timestamp"] != dayOf(t0) || lines[1]["wafad.miss.count"] != float64(5) || lines[2]["@timestamp"] != dayOf(t0) {
		t.Fatalf("event lines = %+v", lines)
	}
	// The front door counts a record from 1 again: it is added, not
	// waited for until it passes the old count.
	f.doorWrites(&frontdoor.MissFile{Day: dayOf(next), Records: []frontdoor.MissRecord{nearMiss(fixtureShape, 4)}})
	a.pollMisses(ctxb, next.Add(time.Minute), false)
	f.doorWrites(&frontdoor.MissFile{Day: dayOf(next), Records: []frontdoor.MissRecord{nearMiss(fixtureShape, 1)}})
	a.pollMisses(ctxb, next.Add(2*time.Minute), false)
	f.doorWrites(&frontdoor.MissFile{Day: dayOf(next), Records: []frontdoor.MissRecord{nearMiss(fixtureShape, 2)}})
	a.pollMisses(ctxb, next.Add(3*time.Minute), false)
	a.pollMisses(ctxb, next.Add(4*time.Minute), false)
	if recs = a.misses.records(dayOf(next)); len(recs) != 1 || recs[0].N != 6 {
		t.Fatalf("after the front door began again: %+v", recs)
	}
}

// The front door notes a page as sent a command pattern by the rules the
// agent ties an event of a unit to a page by: the two must name the same
// rules, or a page the agent asks about has no memory.
func TestCommandRulesAreTheSameOnBothSides(t *testing.T) {
	for _, rule := range []string{"cmdi.semicolon-query", "cmdi.x", "cmdi", "sqli.union-select-query", "xss.script-tag", "traversal.dot-dot",
		"rfi.include-http-query", "ssti.jndi-lookup-header", "nosql.key-ne-body", "CMDI.x", ""} {
		tmpl, ok := codefix.FixFor(rule)
		if agent, door := ok && tmpl == codefix.TemplateCommand, frontdoor.CommandRule(rule); agent != door {
			t.Errorf("%q: a command rule to the agent %v, to the front door %v", rule, agent, door)
		}
	}
}
