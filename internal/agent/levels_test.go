package agent

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"web-edge-agent/internal/agent/wire"
	"web-edge-agent/internal/frontdoor"
)

// What each level does, with the same records at each: at 0 nothing is
// kept and nothing leaves, at 1 the records are kept and nothing leaves, at
// 2 they are kept and leave.
func TestLevelsZeroOneTwo(t *testing.T) {
	for level := uint64(0); level <= 2; level++ {
		s := newSender(t, level)
		s.pass(t0)
		day := midnight(t0).Add(72 * time.Hour)
		s.door(day, nearRecord(1, 40, 3), frontdoor.MissRecord{Tier: frontdoor.TierProven, Family: "cmdi", Where: "body", In: "form", Shape: markShape(2, 40), N: 1})
		got := s.run(day, day.Add(26*time.Hour))
		kept := 0
		if st, err := loadMisses(s.f.dir); err == nil {
			for _, entries := range st.Days {
				kept += len(entries)
			}
		}
		_, doorErr := os.Lstat(filepath.Join(s.f.stateDir(), frontdoor.FileMisses))
		told, _ := os.ReadFile(filepath.Join(s.f.stateDir(), frontdoor.FileTelemetry))
		switch level {
		case 0:
			if kept != 0 || len(got) != 0 || !os.IsNotExist(doorErr) || len(told) != 0 {
				t.Fatalf("level 0: %d records kept, %d messages handed over, the front door's file: %v, told %q", kept, len(got), doorErr, told)
			}
		case 1:
			if kept != 2 || len(got) != 0 || !bytes.Equal(told, frontdoor.TelemetryFile(1)) {
				t.Fatalf("level 1: %d records kept, %d messages handed over, told %q", kept, len(got), told)
			}
		case 2:
			if kept != 2 || len(kinds(got, kindBatch)) == 0 || len(counts(got)) != 2 || !bytes.Equal(told, frontdoor.TelemetryFile(2)) {
				t.Fatalf("level 2: %d records kept, %d messages handed over with %d shapes, told %q", kept, len(got), len(counts(got)), told)
			}
		}
	}
}

// From 2 to 0, with records kept, a refusal marked as wrong that waits, a
// take that is open and sealed messages in the spool: what is left on disk
// is what SPEC section 6.11 says stays, and nothing else.
func TestTwoToZeroLeavesOnlyWhatStays(t *testing.T) {
	s := newSender(t, 2)
	now := s.settle()
	s.fill(now, 3)
	// The notifier takes nothing, so the sealed messages wait.
	s.reply = func(sent) string { return wire.TelemetryLater }
	s.run(now, now.Add(90*time.Minute))
	if len(s.state().Spool) == 0 {
		t.Fatal("no message waits in the spool: the test tests nothing")
	}
	if err := (&Report{Rule: "sqli.union-select-query", Where: "query", Shape: fixtureShape}).MarkWrong(s.f.dir); err != nil {
		t.Fatal(err)
	}
	s.f.doorWrites(&frontdoor.MissFile{Day: dayOf(now), Records: []frontdoor.MissRecord{nearRecord(1, 40, 3)}})
	s.a.pollMisses(ctxb, now.Add(90*time.Minute), false)
	if told, _ := os.ReadFile(filepath.Join(s.f.stateDir(), frontdoor.FileTelemetry)); !bytes.Equal(told, frontdoor.TelemetryFile(2)) {
		t.Fatalf("at level 2 the front door is told %q", told)
	}
	before, _ := os.ReadFile(filepath.Join(s.f.dir, FileSending))
	if !bytes.Contains(before, []byte(`"spool"`)) {
		t.Fatalf("sending.json holds no message before: %s", before)
	}

	if err := SetHostSetting(s.f.dir, ThresholdTelemetry, 0); err != nil {
		t.Fatal(err)
	}
	at := now.Add(91 * time.Minute)
	s.a.pollSettings(at)
	for i := 0; i < 2; i++ {
		s.a.pollSending(ctxb, at)
		s.a.pollMisses(ctxb, at, false)
	}
	if left := s.f.leftBySection(); len(left) != 0 {
		t.Fatalf("after 2 to 0 the host still keeps %v", left)
	}
	if told, _ := os.ReadFile(filepath.Join(s.f.stateDir(), frontdoor.FileTelemetry)); !bytes.Equal(told, frontdoor.TelemetryFile(0)) {
		t.Fatalf("the front door is told %q", told)
	}
	// sending.json: no message, no take, no time of the setting; the day of
	// the first run, the day of the last message and the day's minutes.
	data, err := os.ReadFile(filepath.Join(s.f.dir, FileSending))
	if err != nil {
		t.Fatal(err)
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(data, &fields); err != nil {
		t.Fatal(err)
	}
	allowed := map[string]bool{"schema": true, "first_run": true, "day": true, "batch_at": true, "wrong_at": true, "usage_at": true,
		"batch_done": true, "wrong_done": true, "usage_done": true, "sealed": true, "posted": true, "last_sent": true, "next": true, "handed": true}
	for name := range fields {
		if !allowed[name] {
			t.Fatalf("after 2 to 0 sending.json still has %q: %s", name, data)
		}
	}
	// Nothing leaves any more, and nothing is taken.
	s.reply = nil
	if got := s.run(at, at.Add(26*time.Hour)); len(got) != 0 {
		t.Fatalf("%d messages were handed over at level 0", len(got))
	}
	if left := s.f.leftBySection(); len(left) != 0 {
		t.Fatalf("a day later the host keeps %v", left)
	}
}
