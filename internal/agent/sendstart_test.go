package agent

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	cases "web-edge-agent/internal/case"
	"web-edge-agent/internal/pack"
)

func notices(a *Agent) []cases.Case { return casesByRule(a)[RuleTelemetryOn] }

// A host is told once that telemetry is on: one alert case that says what
// is sent, when the first messages leave and how to turn it off. An agent
// that starts again does not say it again; a level that left 2 and came
// back is said again.
func TestTelemetryNoticeOnce(t *testing.T) {
	s := newSender(t, 2)
	s.run(t0, t0.Add(3*time.Hour))
	got := notices(s.a)
	if len(got) != 1 || got[0].Action != cases.AlertOnly || got[0].State != cases.Open {
		t.Fatalf("%d notices: %+v", len(got), got)
	}
	for _, want := range []string{"Telemetry is on (level 2)", "sealed", "shapes of request values", "no request, no address; of a value only its punctuation and words of a fixed public list of the keywords and names the published rules look for", "usage record",
		"At least once a day, and in up to 12 batches on a day with much to send",
		"The first messages leave on 2026-12-08 (UTC)", "no miss and no count recorded before 2026-12-07 is sent",
		"a refusal you mark as wrong (agent report -wrong) is your own word to send it",
		"agent misses -dir DIR.", "agent settings -dir DIR telemetry 0", "DIR is the agent's directory"} {
		if !strings.Contains(got[0].Reason, want) {
			t.Fatalf("the notice lacks %q:\n%s", want, got[0].Reason)
		}
	}
	// The case names no path of the host; "agent status" prints the
	// commands with the agent's directory.
	if strings.Contains(got[0].Reason, s.f.dir) {
		t.Fatalf("the notice names the agent's directory:\n%s", got[0].Reason)
	}
	if err := s.a.Save(); err != nil {
		t.Fatal(err)
	}
	var status bytes.Buffer
	if err := Status(s.f.dir, &status, t0.Add(3*time.Hour)); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"agent settings -dir " + s.f.dir + " telemetry 0",
		"no miss and no count recorded before 2026-12-07 is sent (a refusal marked as wrong with \"agent report -wrong\" is sent as marked)"} {
		if !strings.Contains(status.String(), want) {
			t.Fatalf("\"agent status\" lacks %q:\n%s", want, status.String())
		}
	}
	if s.state().Noticed != noticedSending {
		t.Fatalf("noticed %d", s.state().Noticed)
	}
	s.restart(t0.Add(3 * time.Hour))
	s.run(t0.Add(3*time.Hour), t0.Add(80*time.Hour))
	if n := len(notices(s.a)); n != 1 {
		t.Fatalf("%d notices after a restart and three days", n)
	}
	// Below 2 and back: the operator is told again.
	at := t0.Add(80 * time.Hour)
	for i, level := range []uint64{0, 2} {
		if err := SetHostSetting(s.f.dir, ThresholdTelemetry, level); err != nil {
			t.Fatal(err)
		}
		now := at.Add(time.Duration(i) * time.Hour)
		s.a.pollSettings(now)
		s.pass(now)
	}
	got = notices(s.a)
	if len(got) != 2 || !strings.Contains(got[1].Reason, "The first messages leave on "+firstSendDay(at.Add(time.Hour))) {
		t.Fatalf("after the level came back to 2: %d notices", len(got))
	}
}

// Where the pack pins the host settings, the "agent settings" command
// changes nothing, and the notice names the setting of the pack instead: in
// the case and in "agent status".
func TestTelemetryNoticeNamesThePackWherePinned(t *testing.T) {
	f := newFixture(t)
	// The pack names no "telemetry": the default, 2, is in force.
	f.addPack(5, func(_ *pack.RulePart, s *pack.SitePart) {
		s.Thresholds = map[string]uint64{ThresholdHostSettings: 0}
	})
	s := &sender{t: t, f: f, a: f.open()}
	s.newKey(3)
	s.connect(t0)
	s.pass(t0)
	got := notices(s.a)
	if len(got) != 1 {
		t.Fatalf("%d notices", len(got))
	}
	for _, text := range []string{got[0].Reason, func() string {
		if err := s.a.Save(); err != nil {
			t.Fatal(err)
		}
		var out bytes.Buffer
		if err := Status(f.dir, &out, t0.Add(time.Minute)); err != nil {
			t.Fatal(err)
		}
		return out.String()
	}()} {
		if !strings.Contains(text, `set "telemetry" to 0 in the thresholds of the pack`) || !strings.Contains(text, "pins the host settings") {
			t.Fatalf("the pack's setting is not named:\n%s", text)
		}
		if strings.Contains(text, "settings -dir") {
			t.Fatalf("a command that changes nothing on this host is named:\n%s", text)
		}
	}
}

// The 24 hours begin when the level reads 2 and the host has a key it can
// use. A host that had none is told so, sends nothing, and takes nothing;
// the day a key arrives it is told again and the 24 hours begin then, and
// no miss recorded before that leaves the host.
func TestSendingBeginsWhenTheKeyIsThere(t *testing.T) {
	s := newSender(t, 2)
	keyFile := filepath.Join(s.f.dir, FileTelemetryKey)
	if err := os.Remove(keyFile); err != nil {
		t.Fatal(err)
	}
	s.door(t0, nearRecord(1, 40, 3))
	if got := s.run(t0, t0.Add(60*time.Hour)); len(got) != 0 {
		t.Fatalf("%d messages with no key", len(got))
	}
	got := notices(s.a)
	if len(got) != 1 || !strings.Contains(got[0].Reason, "no key to seal a message to") || !strings.Contains(got[0].Reason, "nothing is sent") {
		t.Fatalf("with no key: %+v", got)
	}
	if st := s.state(); !st.Since.IsZero() || st.Noticed != noticedNoKey {
		t.Fatalf("with no key: the 24 hours began at %v, noticed %d", st.Since, st.Noticed)
	}
	// The key arrives 60 hours on: long after 24 hours at level 2.
	arrived := t0.Add(60 * time.Hour)
	s.door(arrived, nearRecord(2, 40, 4))
	s.newKey(3)
	first := midnight(arrived).Add(48 * time.Hour)
	if got := s.run(arrived, first); len(got) != 0 {
		t.Fatalf("%d messages before the first day after the key came", len(got))
	}
	if st := s.state(); !st.Since.Equal(arrived) {
		t.Fatalf("the 24 hours began at %v, want %v", st.Since, arrived)
	}
	got = notices(s.a)
	if len(got) != 2 || !strings.Contains(got[1].Reason, "The first messages leave on "+dayOf(first)) {
		t.Fatalf("when the key came: %d notices", len(got))
	}
	s.door(first.Add(-time.Hour), nearRecord(3, 40, 5))
	left := counts(s.run(first, first.Add(24*time.Hour)))
	if left[markShape(3, 40)] != 5 || len(left) != 1 {
		t.Fatalf("what left on the first day: %v", left)
	}
	// "agent misses" says which days stay on the host.
	var out bytes.Buffer
	if err := PrintMisses(s.f.dir, &out); err != nil {
		t.Fatal(err)
	}
	text := out.String()
	for day, stays := range map[string]bool{dayOf(t0): true, dayOf(arrived): true, dayOf(first.Add(-time.Hour)): false} {
		at := strings.Index(text, day+": ")
		if at < 0 {
			t.Fatalf("no day %s:\n%s", day, text)
		}
		line, _, _ := strings.Cut(text[at:], "\n{")
		if strings.Contains(line, "stay on this host") != stays {
			t.Fatalf("day %s: said to stay is %v:\n%s", day, !stays, text)
		}
	}
	// The key goes away: what waits is dropped and nothing is taken; back
	// again, the 24 hours begin again.
	if err := os.Remove(keyFile); err != nil {
		t.Fatal(err)
	}
	gone := first.Add(24 * time.Hour)
	s.pass(gone)
	if st := s.state(); !st.Since.IsZero() || len(st.Spool) != 0 {
		t.Fatalf("with the key gone: since %v, %d wait", st.Since, len(st.Spool))
	}
	s.newKey(3)
	s.pass(gone.Add(time.Hour))
	if st := s.state(); !st.Since.Equal(gone.Add(time.Hour)) {
		t.Fatalf("with the key back: since %v", st.Since)
	}
}

// A key that goes and comes back starts the 24 hours again, and the
// operator is told so in a new case that names the new day: one notice
// with the key, the same one while it is gone, two when it is back.
func TestKeyBackIsANewNotice(t *testing.T) {
	s := newSender(t, 2)
	keyFile := filepath.Join(s.f.dir, FileTelemetryKey)
	s.run(t0, t0.Add(30*time.Hour))
	if n := len(notices(s.a)); n != 1 {
		t.Fatalf("%d notices with the key", n)
	}
	if err := os.Remove(keyFile); err != nil {
		t.Fatal(err)
	}
	gone := t0.Add(31 * time.Hour)
	s.run(gone, gone.Add(2*time.Hour))
	if n := len(notices(s.a)); n != 1 {
		t.Fatalf("%d notices with the key gone", n)
	}
	s.restart(gone.Add(2 * time.Hour))
	back := gone.Add(50 * time.Hour)
	s.newKey(3)
	s.run(back, back.Add(3*time.Hour))
	got := notices(s.a)
	if len(got) != 2 {
		t.Fatalf("%d notices with the key back", len(got))
	}
	if want := "The first messages leave on " + firstSendDay(back) + " (UTC)"; !strings.Contains(got[1].Reason, want) || strings.Contains(got[1].Reason, firstSendDay(t0)+" (UTC)") {
		t.Fatalf("the new notice lacks %q:\n%s", want, got[1].Reason)
	}
	if st := s.state(); !st.Since.Equal(back) || st.Noticed != noticedSending {
		t.Fatalf("since %v, noticed %d", st.Since, st.Noticed)
	}
}

// waiting puts a sealed message in the spool and a take in both stores, as
// a host has them between two passes.
func (s *sender) waiting(now time.Time) {
	st := s.state()
	st.Spool = append(st.Spool, &spooled{ID: 41, Kind: kindBatch, Take: 7, At: now, Day: dayOf(now), Data: []byte("a fixture")})
	st.Takes = append(st.Takes, 7)
	ms := s.a.missStore()
	ms.Takes = append(ms.Takes, &pendingTake{ID: 8, Class: TakeMiss, Day: dayOf(now)})
	s.a.saveSending()
	s.a.saveMisses()
}

// nothingWaits fails when a sealed message or a take is left.
func (s *sender) nothingWaits(when string) {
	s.t.Helper()
	if st := s.state(); len(st.Spool) != 0 || len(st.Takes) != 0 || !st.EarlyAt.IsZero() {
		s.t.Fatalf("%s: %d sealed messages and %d takes wait", when, len(st.Spool), len(st.Takes))
	}
	if ms := s.a.missStore(); len(ms.Takes) != 0 {
		s.t.Fatalf("%s: %d takes are kept in the miss store", when, len(ms.Takes))
	}
	// And not in the files either.
	if st, err := loadSending(s.f.dir); err != nil || len(st.Spool) != 0 || len(st.Takes) != 0 {
		s.t.Fatalf("%s: the file holds %d sealed messages: %v", when, len(st.Spool), err)
	}
	if ms, err := loadMisses(s.f.dir); err != nil || len(ms.Takes) != 0 {
		s.t.Fatalf("%s: the miss store on disk holds %d takes: %v", when, len(ms.Takes), err)
	}
}

// Whenever the 24 hours are set anew, nothing sealed or taken before them
// waits on: where the clock went back behind their start, and where the
// level left 2 and came back between two passes of the agent.
func TestNothingWaitsAcrossANewStart(t *testing.T) {
	t.Run("the clock went back", func(t *testing.T) {
		s := newSender(t, 2)
		s.pass(t0)
		later := t0.Add(50 * time.Hour)
		s.pass(later)
		s.waiting(later)
		back := t0.Add(-3 * time.Hour)
		s.pass(back)
		s.nothingWaits("after the clock went back")
		if st := s.state(); !st.Since.Equal(back) {
			t.Fatalf("since %v, want %v", st.Since, back)
		}
	})
	t.Run("the level left 2 between two passes", func(t *testing.T) {
		s := newSender(t, 2)
		s.pass(t0)
		later := t0.Add(50 * time.Hour)
		s.pass(later)
		s.waiting(later)
		for _, level := range []uint64{0, 2} {
			if err := SetHostSetting(s.f.dir, ThresholdTelemetry, level); err != nil {
				t.Fatal(err)
			}
		}
		next := later.Add(time.Minute)
		s.a.pollSettings(next)
		s.pass(next)
		s.nothingWaits("after the level left 2 and came back")
		got := notices(s.a)
		if st := s.state(); !st.Since.Equal(next) || len(got) != 2 || !strings.Contains(got[1].Reason, "The first messages leave on "+firstSendDay(next)) {
			t.Fatalf("since %v, %d notices", st.Since, len(got))
		}
		// A value that stays 2 is no new start.
		if err := SetHostSetting(s.f.dir, ThresholdTelemetry, 2); err != nil {
			t.Fatal(err)
		}
		s.a.pollSettings(next.Add(time.Minute))
		s.pass(next.Add(time.Minute))
		if st := s.state(); !st.Since.Equal(next) || len(notices(s.a)) != 2 {
			t.Fatalf("writing 2 again: since %v, %d notices", st.Since, len(notices(s.a)))
		}
		// Taking the host's value away is one: the pack's may be lower.
		if err := UnsetHostSetting(s.f.dir, ThresholdTelemetry); err != nil {
			t.Fatal(err)
		}
		s.a.pollSettings(next.Add(2 * time.Minute))
		s.pass(next.Add(2 * time.Minute))
		if st := s.state(); !st.Since.Equal(next.Add(2*time.Minute)) || len(notices(s.a)) != 3 {
			t.Fatalf("after the host's value went: since %v, %d notices", st.Since, len(notices(s.a)))
		}
	})
}

// onSendDay is a sender on a day it may send, with the day's plan drawn.
func onSendDay(t *testing.T) (*sender, time.Time) {
	t.Helper()
	s := newSender(t, 2)
	s.pass(t0)
	day := midnight(t0).Add(72 * time.Hour)
	s.door(day, nearRecord(1, 40, 3))
	// The plan is drawn a minute into the day, so no time is due in the
	// pass that draws it.
	s.pass(day.Add(time.Minute))
	return s, day
}

// A kind whose minute passed while the agent did not run is not sealed
// when it runs again: each gets a new minute of its own in what is left of
// the day, and the three never land in one pass.
func TestMissedMinuteIsDrawnAgain(t *testing.T) {
	type plan struct{ batch, usage, wrong int }
	var plans []plan
	for round := 0; round < 4; round++ {
		s, day := onSendDay(t)
		st := s.state()
		st.BatchAt, st.UsageAt, st.WrongAt = 60, 62, 64
		// The agent does not run from before the first minute to 05:00.
		now := day.Add(5 * time.Hour)
		if got := s.pass(now); len(got) != 0 || len(s.state().Spool) != 0 {
			t.Fatalf("%d messages left and %d were sealed in the pass after the minutes were missed", len(got), len(s.state().Spool))
		}
		st = s.state()
		p := plan{st.BatchAt, st.UsageAt, st.WrongAt}
		for _, m := range []int{p.batch, p.usage, p.wrong} {
			if m <= minuteOfDay(now) || m >= 24*60 {
				t.Fatalf("a new minute %d, drawn at minute %d", m, minuteOfDay(now))
			}
		}
		if st.BatchDone || st.UsageDone || st.WrongDone {
			t.Fatalf("a kind was given up for the day: %+v", st)
		}
		plans = append(plans, p)
		// The rest of the day: a batch and a usage record, never sealed in
		// one pass.
		sealed := map[time.Time]int{}
		var got []sent
		for at := now.Add(time.Minute); at.Before(day.Add(24 * time.Hour)); at = at.Add(time.Minute) {
			before := s.state().Next
			got = append(got, s.pass(at)...)
			if n := int(s.state().Next - before); n > 0 {
				sealed[at] = n
			}
		}
		if len(kinds(got, kindBatch)) != 1 || len(kinds(got, kindUsage)) != 1 {
			t.Fatalf("%d messages in the rest of the day", len(got))
		}
		for at, n := range sealed {
			if n != 1 {
				t.Fatalf("%d messages sealed in the pass at %v", n, at)
			}
		}
	}
	same := true
	for _, p := range plans[1:] {
		same = same && p == plans[0]
	}
	if same {
		t.Fatalf("the same new minutes every time: %+v", plans)
	}
}

// Two kinds whose minutes came in one pass are not sealed together: the
// earlier one is sealed and the other is drawn again.
func TestTwoKindsAreNotSealedInOnePass(t *testing.T) {
	s, day := onSendDay(t)
	st := s.state()
	st.BatchAt, st.UsageAt, st.WrongAt = 298, 299, 900
	now := day.Add(5 * time.Hour)
	s.reply = func(sent) string { return "" }
	got := s.pass(now)
	st = s.state()
	if len(got) != 1 || got[0].kind() != kindBatch || len(st.Spool) != 1 {
		t.Fatalf("%d messages left, %d were sealed", len(got), len(st.Spool))
	}
	if st.UsageDone || st.UsageAt <= 300 || !st.BatchDone {
		t.Fatalf("the usage record: done %v, at minute %d", st.UsageDone, st.UsageAt)
	}
}

// With too little of the day left, a missed kind waits for the next day.
func TestMissedMinuteLateInTheDay(t *testing.T) {
	s, day := onSendDay(t)
	st := s.state()
	st.BatchAt, st.UsageAt, st.WrongAt = 60, 62, 64
	if got := s.run(day.Add(24*time.Hour-10*time.Minute), day.Add(24*time.Hour)); len(got) != 0 || len(s.state().Spool) != 0 {
		t.Fatalf("%d messages in the day's last minutes", len(got))
	}
	if st := s.state(); !st.BatchDone || !st.UsageDone || !st.WrongDone {
		t.Fatalf("not left for the next day: %+v", st)
	}
	got := s.run(day.Add(24*time.Hour), day.Add(48*time.Hour))
	if len(kinds(got, kindBatch)) != 1 || len(kinds(got, kindUsage)) != 1 {
		t.Fatalf("%d messages on the next day", len(got))
	}
}
