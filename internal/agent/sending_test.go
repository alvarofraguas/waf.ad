package agent

import (
	"bytes"
	"crypto/hpke"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"web-edge-agent/internal/agent/wire"
	cases "web-edge-agent/internal/case"
	"web-edge-agent/internal/frontdoor"
	"web-edge-agent/telemetry/batch"
	tseal "web-edge-agent/telemetry/seal"
	"web-edge-agent/telemetry/shape"
)

// The tests of sending use a throwaway key made here, a clock they move by
// hand and a notifier that is a list of lines: nothing is posted anywhere.
// The shapes are punctuation, W and 9 only, so no test depends on which
// words the vocabulary holds.

// markShape is a shape of marks only, different for each i below 4096, of
// at most size bytes when size is 40 or more, and never longer than a shape
// may be.
func markShape(i, size int) string {
	sh := "W'|" + strings.Repeat("=", max(size-41, 1)) + "|" + strings.Repeat("^", i%16) + strings.Repeat(";", i/16%16) + strings.Repeat("~", i/256) + "9"
	if len(sh) > shape.Max {
		panic("a fixture shape longer than a shape")
	}
	return sh
}

func nearRecord(i, size, n int) frontdoor.MissRecord {
	return frontdoor.MissRecord{Tier: frontdoor.TierNear, Family: "sqli", Where: "query", Shape: markShape(i, size), N: n}
}

// sent is one message the agent handed to the notifier, opened with the
// private key only this test has.
type sent struct {
	at    time.Time
	id    uint64
	size  int
	batch *batch.Batch
	usage *batch.Usage
}

func (s sent) kind() string {
	switch {
	case s.usage != nil:
		return kindUsage
	case len(s.batch.Records) > 0 && s.batch.Records[0].Kind == batch.KindWrong:
		return kindWrong
	}
	return kindBatch
}

type sender struct {
	t    *testing.T
	f    *fixture
	a    *Agent
	link *captured
	priv hpke.PrivateKey
	read int
	// reply is what the notifier answers for a message; nil answers
	// "sent". An empty answer is no answer at all.
	reply func(sent) string
	all   []sent
}

// newSender is an agent whose pack sets "telemetry" to level, with a key
// file and a connected notifier.
func newSender(t *testing.T, level uint64) *sender {
	t.Helper()
	f, a := newMissAgent(t, level)
	// Nobody was told yet: the agent says it itself, on its first pass.
	*a.sendingState() = sendingState{Schema: 1}
	a.saveSending()
	s := &sender{t: t, f: f, a: a}
	s.newKey(3)
	s.connect(t0)
	return s
}

func (s *sender) newKey(number uint16) {
	s.t.Helper()
	priv, err := tseal.KEM().GenerateKey()
	if err != nil {
		s.t.Fatal(err)
	}
	s.priv = priv
	if err := tseal.WriteKeyFile(filepath.Join(s.f.dir, FileTelemetryKey), tseal.Key{Number: number, Public: priv.PublicKey()}); err != nil {
		s.t.Fatal(err)
	}
}

func (s *sender) connect(now time.Time) {
	s.link, s.read = &captured{}, 0
	connect(s.t, s.a, s.link, now)
}

// restart stops the agent and starts it again on the same directory, with
// the notifier connected again.
func (s *sender) restart(now time.Time) {
	s.t.Helper()
	if err := s.a.Close(); err != nil {
		s.t.Fatal(err)
	}
	s.a = s.f.open()
	s.connect(now)
}

// handed returns the telemetry messages the agent wrote since the last
// call, opened.
func (s *sender) handed(now time.Time) []sent {
	s.t.Helper()
	var out []sent
	for _, m := range s.link.messagesFrom(s.t, s.read) {
		s.read++
		tm, ok := m.(wire.Telemetry)
		if !ok {
			continue
		}
		data, err := tm.Bytes()
		if err != nil {
			s.t.Fatal(err)
		}
		plain, number, err := tseal.Open(s.priv, data)
		if err != nil || number != 3 {
			s.t.Fatalf("a message that does not open with the key of the host: key %d, %v", number, err)
		}
		if size, ok := batch.PaddedSize(len(plain)); !ok || size != len(plain) {
			s.t.Fatalf("a plain text of %d bytes", len(plain))
		}
		b, u, err := batch.Parse(plain, shape.Product())
		if err != nil {
			s.t.Fatalf("a message the reader refuses: %v", err)
		}
		out = append(out, sent{at: now, id: tm.ID, size: len(data), batch: b, usage: u})
	}
	return out
}

func (s *sender) answer(id uint64, result string, now time.Time) {
	s.t.Helper()
	line, err := wire.EncodeTelemetryResult(id, result)
	if err != nil {
		s.t.Fatal(err)
	}
	s.a.HandleLine(ctxb, bytes.TrimSpace(line), now)
}

// pass is one pass of the agent over sending at now; the notifier answers
// what it was handed.
func (s *sender) pass(now time.Time) []sent {
	s.t.Helper()
	s.f.host.now = now
	s.a.pollSending(ctxb, now)
	got := s.handed(now)
	for _, m := range got {
		result := wire.TelemetrySent
		if s.reply != nil {
			result = s.reply(m)
		}
		if result != "" {
			s.answer(m.id, result, now)
		}
	}
	s.all = append(s.all, got...)
	return got
}

// run passes once a minute from from up to and without to, and returns the
// messages handed over in that time.
func (s *sender) run(from, to time.Time) []sent {
	s.t.Helper()
	var out []sent
	for now := from; now.Before(to); now = now.Add(time.Minute) {
		out = append(out, s.pass(now)...)
	}
	return out
}

// door puts records in the front door's file and has the agent read them.
func (s *sender) door(now time.Time, recs ...frontdoor.MissRecord) {
	s.t.Helper()
	s.f.doorWrites(&frontdoor.MissFile{Day: dayOf(now), Records: recs})
	s.a.pollMisses(ctxb, now, false)
}

func (s *sender) state() *sendingState { return s.a.sendingState() }

// counts adds up, by shape, the counts of the miss records of messages.
func counts(msgs []sent) map[string]int {
	out := map[string]int{}
	for _, m := range msgs {
		if m.batch == nil {
			continue
		}
		for _, r := range m.batch.Records {
			if r.Kind == batch.KindMiss {
				out[r.Shape] += r.N
			}
		}
	}
	return out
}

func kinds(msgs []sent, kind string) []sent {
	var out []sent
	for _, m := range msgs {
		if m.kind() == kind {
			out = append(out, m)
		}
	}
	return out
}

func midnight(t time.Time) time.Time { return t.UTC().Truncate(24 * time.Hour) }

// Nothing leaves in the 24 hours after the operator was told, nor in what
// is left of the day they end on: no batch, no usage record, not even for a
// proven miss. The first messages leave on the first day that begins after
// the 24 hours, and no miss of the day the operator was told on is among
// them. The time is kept across a restart, and setting the level away from
// 2 and back starts it all again.
func TestSendingWaits24Hours(t *testing.T) {
	s := newSender(t, 2)
	proven := frontdoor.MissRecord{Tier: frontdoor.TierProven, Family: "cmdi", Where: "body", In: "form", Shape: markShape(2, 40), N: 1}
	s.door(t0, nearRecord(1, 40, 3), proven)
	if got := s.run(t0, t0.Add(12*time.Hour)); len(got) != 0 {
		t.Fatalf("%d messages in the first 12 hours", len(got))
	}
	if since := s.state().Since; !since.Equal(t0) {
		t.Fatalf("the 24 hours began at %v", since)
	}
	if want := dayOf(midnight(t0).Add(48 * time.Hour)); firstSendDay(t0) != want {
		t.Fatalf("the first messages leave on %s, want %s", firstSendDay(t0), want)
	}
	s.restart(t0.Add(12 * time.Hour))
	// The day after: its records are ones the operator was told about.
	next := midnight(t0).Add(24 * time.Hour)
	first := midnight(t0).Add(48 * time.Hour)
	if got := s.run(t0.Add(12*time.Hour), next.Add(time.Hour)); len(got) != 0 {
		t.Fatalf("%d messages before the 24 hours were over", len(got))
	}
	proven.Shape = markShape(3, 40)
	s.door(next.Add(time.Hour), nearRecord(4, 40, 2), proven)
	// The 24 hours end at 10:00 of that day; the rest of it is still quiet.
	if got := s.run(next.Add(time.Hour), first); len(got) != 0 {
		t.Fatalf("%d messages before the first day after the 24 hours", len(got))
	}
	st := s.state()
	if !st.Since.Equal(t0) || len(st.Spool) != 0 || len(s.a.missStore().Takes) != 0 || !st.EarlyAt.IsZero() {
		t.Fatalf("before the first day: since %v, %d sealed, %d takes, early %v", st.Since, len(st.Spool), len(s.a.missStore().Takes), st.EarlyAt)
	}
	got := s.run(first, first.Add(24*time.Hour))
	if len(kinds(got, kindBatch)) == 0 || len(kinds(got, kindUsage)) != 1 {
		t.Fatalf("on the first day: %d messages", len(got))
	}
	left := counts(got)
	if left[markShape(4, 40)] != 2 || left[markShape(3, 40)] != 1 {
		t.Fatalf("the records of the day after the notice did not leave: %v", left)
	}
	if left[markShape(1, 40)] != 0 || left[markShape(2, 40)] != 0 {
		t.Fatalf("a record of the day the operator was told on left the host: %v", left)
	}
	// They are still on the host, for the operator to read.
	if n := len(s.a.missStore().Days[dayOf(t0)]); n != 2 {
		t.Fatalf("%d records of the first day are kept", n)
	}

	// Away from 2: what waited is dropped. Back to 2: it all starts again.
	later := first.Add(30 * time.Hour)
	s.door(later, nearRecord(5, 40, 2))
	s.reply = func(sent) string { return wire.TelemetryLater }
	s.pass(later)
	st = s.state()
	st.BatchDone, st.BatchAt, st.EarlyAt = false, minuteOfDay(later.Add(time.Hour)), time.Time{}
	s.pass(later.Add(time.Hour))
	if len(s.state().Spool) == 0 {
		t.Fatal("nothing sealed to drop")
	}
	if err := SetHostSetting(s.f.dir, ThresholdTelemetry, 1); err != nil {
		t.Fatal(err)
	}
	s.a.pollSettings(later.Add(2 * time.Hour))
	s.pass(later.Add(2 * time.Hour))
	if st := s.state(); !st.Since.IsZero() || len(st.Spool) != 0 || st.Noticed != 0 {
		t.Fatalf("at level 1: since %v, %d sealed messages wait, noticed %d", st.Since, len(st.Spool), st.Noticed)
	}
	if err := SetHostSetting(s.f.dir, ThresholdTelemetry, 2); err != nil {
		t.Fatal(err)
	}
	again := later.Add(3 * time.Hour)
	s.a.pollSettings(again)
	s.reply = nil
	s.door(again, nearRecord(6, 40, 2))
	second := midnight(again).Add(48 * time.Hour)
	if got := s.run(again, second); len(got) != 0 {
		t.Fatalf("%d messages before the first day after the setting went back to 2", len(got))
	}
	if !s.state().Since.Equal(again) {
		t.Fatalf("since %v, want %v", s.state().Since, again)
	}
	if got := s.run(second, second.Add(24*time.Hour)); len(kinds(got, kindUsage)) != 1 {
		t.Fatal("nothing left on the first day after the second 24 hours")
	}
}

// One batch a day and one usage record a day, each at the minute drawn for
// the day. The minutes stay as drawn through the day and through a restart,
// change from day to day, and a batch and a usage record never leave in the
// same minute.
func TestSendingDailySchedule(t *testing.T) {
	s := newSender(t, 2)
	s.pass(t0)
	day := midnight(t0).Add(48 * time.Hour) // the 24 hours are long over
	type plan struct{ batch, usage, wrong int }
	var plans []plan
	for d := 0; d < 6; d++ {
		start := day.Add(time.Duration(d) * 24 * time.Hour)
		s.door(start, nearRecord(d, 40, d+1))
		// A time drawn at the day's first minute is due in this pass.
		got := s.pass(start)
		st := s.state()
		p := plan{st.BatchAt, st.UsageAt, st.WrongAt}
		plans = append(plans, p)
		for _, m := range []int{p.batch, p.usage, p.wrong} {
			if m < 0 || m >= 24*60 {
				t.Fatalf("day %d: a time outside the day: %+v", d, p)
			}
		}
		if abs(p.batch-p.usage) < 2 || abs(p.batch-p.wrong) < 2 || abs(p.usage-p.wrong) < 2 {
			t.Fatalf("day %d: two times in the same minute or the next: %+v", d, p)
		}
		// The plan does not move during the day, nor with a restart.
		half := start.Add(12 * time.Hour)
		got = append(got, s.run(start.Add(time.Minute), half)...)
		s.restart(half)
		got = append(got, s.run(half, start.Add(24*time.Hour))...)
		if st := s.state(); st.BatchAt != p.batch || st.UsageAt != p.usage || st.WrongAt != p.wrong {
			t.Fatalf("day %d: the plan moved: %+v, then %+v", d, p, st)
		}
		batches, usages := kinds(got, kindBatch), kinds(got, kindUsage)
		if len(batches) != 1 || len(usages) != 1 || len(got) != 2 {
			t.Fatalf("day %d: %d batches, %d usage records, %d messages", d, len(batches), len(usages), len(got))
		}
		if m := minuteOfDay(batches[0].at); m != p.batch {
			t.Errorf("day %d: the batch left at minute %d, drawn %d", d, m, p.batch)
		}
		if m := minuteOfDay(usages[0].at); m != p.usage {
			t.Errorf("day %d: the usage record left at minute %d, drawn %d", d, m, p.usage)
		}
		if batches[0].at.Truncate(time.Minute).Equal(usages[0].at.Truncate(time.Minute)) {
			t.Fatalf("day %d: a batch and a usage record in the same minute", d)
		}
		b := batches[0].batch
		if len(b.Records) != 1 || b.Records[0] != batch.Miss("near", "sqli", "query", markShape(d, 40), d+1) || b.Pack != "u0" || b.Product == "" {
			t.Fatalf("day %d: the batch holds %+v", d, b)
		}
		if u := usages[0].usage; *u != (batch.Usage{OS: "linux", Product: b.Product, Rules: batch.RulesRelease, Server: "other", Age: ageBucket(dayOf(t0), start)}) {
			t.Fatalf("day %d: the usage record is %+v", d, u)
		}
		if usages[0].size != wire.TelemetrySizes[0] {
			t.Fatalf("day %d: a usage record of %d bytes", d, usages[0].size)
		}
	}
	same := 0
	for _, p := range plans[1:] {
		if p == plans[0] {
			same++
		}
	}
	if same == len(plans)-1 {
		t.Fatalf("the same times on every day: %+v", plans)
	}
	if st := s.state(); st.LastSent != dayOf(day.Add(5*24*time.Hour)) {
		t.Fatalf("last sent on %q", st.LastSent)
	}
}

func abs(x int) int {
	if x < 0 {
		return -x
	}
	return x
}

// settle moves the sender past the 24 hours to the start of a day whose
// daily batch is already dealt with, so that only an early batch can leave.
func (s *sender) settle() time.Time {
	s.t.Helper()
	s.pass(t0)
	// Far enough on that every day the store keeps began after the notice.
	day := midnight(t0).Add((MissDays + 2) * 24 * time.Hour)
	s.pass(day)
	st := s.state()
	st.BatchAt, st.UsageAt, st.WrongAt = 0, 2, 4
	s.run(day, day.Add(10*time.Minute))
	if st := s.state(); !st.BatchDone || !st.UsageDone || !st.WrongDone {
		s.t.Fatalf("the day's messages are not dealt with: %+v", st)
	}
	s.all = nil
	return day.Add(10 * time.Minute)
}

// A proven miss, or records that would fill a batch, do not wait for the
// next day: they leave after a delay drawn between 5 and 60 minutes. Near
// misses that fit one batch wait.
func TestSendingEarly(t *testing.T) {
	for name, records := range map[string]func() []frontdoor.MissRecord{
		"a proven miss": func() []frontdoor.MissRecord {
			return []frontdoor.MissRecord{nearRecord(1, 40, 2), {Tier: frontdoor.TierProven, Family: "cmdi", Where: "body", In: "form", Shape: markShape(3, 40), N: 1}}
		},
		"a full batch": func() []frontdoor.MissRecord {
			var out []frontdoor.MissRecord
			for i := 0; i < 80; i++ {
				out = append(out, nearRecord(i, 240, i+1))
			}
			return out
		},
	} {
		t.Run(name, func(t *testing.T) {
			var delays []time.Duration
			for round := 0; round < 4; round++ {
				s := newSender(t, 2)
				now := s.settle()
				// Near misses that fit a batch are no reason to hurry.
				s.door(now, nearRecord(900, 40, 5))
				if got := s.run(now, now.Add(3*time.Hour)); len(got) != 0 || !s.state().EarlyAt.IsZero() {
					t.Fatalf("near misses left early: %d messages", len(got))
				}
				now = now.Add(3 * time.Hour)
				s.door(now, append(records(), nearRecord(900, 40, 5))...)
				s.pass(now)
				early := s.state().EarlyAt
				if d := early.Sub(now); d < earlyMin || d > earlyMax {
					t.Fatalf("the delay drawn is %v", d)
				}
				delays = append(delays, early.Sub(now))
				got := s.run(now.Add(time.Minute), now.Add(2*time.Hour))
				if len(got) == 0 || len(kinds(got, kindBatch)) != len(got) {
					t.Fatalf("%d messages after the delay", len(got))
				}
				if got[0].at.Before(early) || got[0].at.Sub(early) >= time.Minute {
					t.Fatalf("the batch left at %v, the delay ended at %v", got[0].at, early)
				}
				if name == "a full batch" && got[0].size != wire.TelemetrySizes[2] {
					t.Fatalf("a full batch of %d bytes", got[0].size)
				}
			}
			different := false
			for _, d := range delays[1:] {
				different = different || d != delays[0]
			}
			if !different {
				t.Fatalf("the same delay every time: %v", delays)
			}
		})
	}
}

// fill gives the store records for at most n batches of the largest size,
// spread over the days it keeps, and returns the count of each shape.
func (s *sender) fill(now time.Time, batches int) map[string]int {
	s.t.Helper()
	// A full batch holds at least this many of the records made here.
	product, pack := s.a.names()
	perBatch := batch.Room(product, pack) / (batch.Record{Kind: batch.KindMiss, Tier: frontdoor.TierNear, Family: "sqli", Where: "query", Shape: markShape(4095, 240), N: 999}.Size() + 1)
	want := map[string]int{}
	st := s.a.missStore()
	i := 0
	for d := 0; i < batches*perBatch; d++ {
		if d >= MissDays {
			s.t.Fatal("more records than the store keeps")
		}
		f := &frontdoor.MissFile{Day: dayOf(now.AddDate(0, 0, -d))}
		for len(f.Records) < frontdoor.MissNearPerDay && i < batches*perBatch {
			r := nearRecord(i, 240, 1+i%997)
			f.Records = append(f.Records, r)
			want[r.Shape] += r.N
			i++
		}
		st.merge("fixture", f, now)
	}
	s.a.saveMisses()
	return want
}

// At most 12 batches are sealed and posted in a day. What does not fit
// waits for the next day, and what goes first is what was counted most.
// Every record leaves once, with its whole count.
func TestSendingAtMost12BatchesADay(t *testing.T) {
	s := newSender(t, 2)
	now := s.settle()
	want := s.fill(now, 20)
	day := midnight(now)
	var all []sent
	lowest := 1 << 30
	for d := 0; d < 3; d++ {
		from := now
		if d > 0 {
			from = day.Add(time.Duration(d) * 24 * time.Hour)
		}
		got := kinds(s.run(from, day.Add(time.Duration(d+1)*24*time.Hour)), kindBatch)
		if len(got) > batchesPerDay {
			t.Fatalf("day %d: %d batches", d, len(got))
		}
		if d == 0 && len(got) != batchesPerDay {
			t.Fatalf("day 0: %d batches, want %d", len(got), batchesPerDay)
		}
		for _, m := range got {
			for _, r := range m.batch.Records {
				// The most counted leave first, across batches and days.
				if r.N > lowest {
					t.Fatalf("day %d: a record counted %d left after one counted %d", d, r.N, lowest)
				}
				lowest = r.N
			}
		}
		all = append(all, got...)
	}
	if len(all) <= batchesPerDay || len(all) > 2*batchesPerDay {
		t.Fatalf("%d batches in all", len(all))
	}
	got := counts(all)
	if len(got) != len(want) {
		t.Fatalf("%d shapes left, %d were kept", len(got), len(want))
	}
	for sh, n := range want {
		if got[sh] != n {
			t.Fatalf("a shape counted %d left with %d", n, got[sh])
		}
	}
	for _, m := range all[:len(all)-1] {
		if m.size != wire.TelemetrySizes[2] {
			t.Fatalf("a batch of %d bytes among full ones", m.size)
		}
	}
}

// A message is padded to 1, 4 or 16 KiB before it is sealed, so what is
// handed to the notifier is one of three sizes and nothing else.
func TestSendingSizeClasses(t *testing.T) {
	for records, class := range map[int]int{1: 0, 12: 1, 60: 2} {
		s := newSender(t, 2)
		now := s.settle()
		var recs []frontdoor.MissRecord
		for i := 0; i < records; i++ {
			recs = append(recs, nearRecord(i, 200, i+1))
		}
		recs = append(recs, frontdoor.MissRecord{Tier: frontdoor.TierProven, Family: "cmdi", Where: "body", In: "form", Shape: markShape(1, 20), N: 1})
		s.door(now, recs...)
		got := s.run(now, now.Add(2*time.Hour))
		if len(got) != 1 || got[0].size != wire.TelemetrySizes[class] || len(got[0].batch.Records) != records+1 {
			t.Fatalf("%d records: %d messages, the first of %d bytes, want %d", records, len(got), got[0].size, wire.TelemetrySizes[class])
		}
		if !tseal.EnvelopeSize(got[0].size) {
			t.Fatalf("%d bytes is no size of a sealed message", got[0].size)
		}
	}
}

// A refusal the operator marked as wrong leaves in a message of its own, at
// a time of its own: never with a miss, and not in the minute a batch or a
// usage record leaves.
func TestWrongRecordsLeaveByThemselves(t *testing.T) {
	s := newSender(t, 2)
	s.pass(t0)
	day := midnight(t0).Add(72 * time.Hour)
	s.door(day, nearRecord(1, 40, 3), nearRecord(2, 40, 1))
	st := s.a.missStore()
	for i, rule := range []string{"sqli.union-select-query", "xss.script-tag-query"} {
		if got := st.addWrong(batch.Wrong(rule, "query", markShape(40+i, 30)), day); got != wrongAdded {
			t.Fatal("the wrong record was not kept")
		}
	}
	s.a.saveMisses()
	got := s.run(day, day.Add(24*time.Hour))
	wrong, misses, usage := kinds(got, kindWrong), kinds(got, kindBatch), kinds(got, kindUsage)
	if len(wrong) != 1 || len(misses) != 1 || len(usage) != 1 {
		t.Fatalf("%d wrong, %d miss, %d usage messages", len(wrong), len(misses), len(usage))
	}
	for _, r := range wrong[0].batch.Records {
		if r.Kind != batch.KindWrong {
			t.Fatalf("a %s record in the message of wrong refusals", r.Kind)
		}
	}
	for _, r := range misses[0].batch.Records {
		if r.Kind != batch.KindMiss {
			t.Fatalf("a %s record in the batch of misses", r.Kind)
		}
	}
	if len(wrong[0].batch.Records) != 2 || len(misses[0].batch.Records) != 2 {
		t.Fatalf("%d wrong records, %d misses", len(wrong[0].batch.Records), len(misses[0].batch.Records))
	}
	plan := s.state()
	if minuteOfDay(wrong[0].at) != plan.WrongAt || minuteOfDay(misses[0].at) != plan.BatchAt {
		t.Fatalf("wrong at minute %d (drawn %d), misses at %d (drawn %d)", minuteOfDay(wrong[0].at), plan.WrongAt, minuteOfDay(misses[0].at), plan.BatchAt)
	}
	for i, a := range got {
		for _, b := range got[i+1:] {
			if a.at.Truncate(time.Minute).Equal(b.at.Truncate(time.Minute)) {
				t.Fatalf("a %s and a %s message in the same minute", a.kind(), b.kind())
			}
		}
	}
	// Marked once, sent once.
	if again := s.run(day.Add(24*time.Hour), day.Add(48*time.Hour)); len(kinds(again, kindWrong)) != 0 {
		t.Fatal("the wrong records left twice")
	}
}

// Messages of two kinds that are due together are still not handed over in
// the same minute, nor in the next.
func TestKindsAreNotHandedTogether(t *testing.T) {
	widest := time.Duration(0)
	for round := 0; round < 4; round++ {
		s := newSender(t, 2)
		s.pass(t0)
		day := midnight(t0).Add(72 * time.Hour)
		s.door(day, nearRecord(1, 40, 3))
		if got := s.a.missStore().addWrong(batch.Wrong("sqli.union-select-query", "query", markShape(9, 30)), day); got != wrongAdded {
			t.Fatal("the wrong record was not kept")
		}
		s.a.saveMisses()
		// The notifier is away while all three fall due.
		s.a.SetLink(nil)
		s.a.pollSending(ctxb, day)
		st := s.state()
		st.BatchAt, st.UsageAt, st.WrongAt = 60, 200, 400
		back := day.Add(12 * time.Hour)
		for now := day; now.Before(back); now = now.Add(time.Minute) {
			s.a.pollSending(ctxb, now)
		}
		if n := len(s.state().Spool); n != 3 {
			t.Fatalf("%d messages wait, want 3", n)
		}
		s.connect(back)
		got := s.run(back, back.Add(heldMax+10*time.Minute))
		if len(got) != 3 {
			t.Fatalf("%d messages left", len(got))
		}
		for i, a := range got {
			if d := a.at.Sub(back); d < heldMin {
				t.Fatalf("a %s message left %v after the notifier was back", a.kind(), d)
			}
			for _, b := range got[i+1:] {
				if a.kind() == b.kind() || b.at.Unix()/60-a.at.Unix()/60 < 2 {
					t.Fatalf("a %s message at %v and a %s message at %v", a.kind(), a.at, b.kind(), b.at)
				}
			}
		}
		widest = max(widest, got[2].at.Sub(got[0].at))
	}
	// Each kind has a delay of its own: they do not leave one after the
	// other, a couple of minutes apart, every time the notifier is back.
	if widest < 10*time.Minute {
		t.Fatalf("in every round the three kinds left within %v of each other", widest)
	}
}

// With no key file, below level 2, or with no notifier, nothing is handed
// over. Without a key nothing is even taken.
func TestSendingNeedsKeyLevelAndNotifier(t *testing.T) {
	// No key.
	s := newSender(t, 2)
	if err := os.Remove(filepath.Join(s.f.dir, FileTelemetryKey)); err != nil {
		t.Fatal(err)
	}
	s.door(t0, nearRecord(1, 40, 3))
	if got := s.run(t0, t0.Add(50*time.Hour)); len(got) != 0 || len(s.state().Spool) != 0 {
		t.Fatalf("with no key: %d messages, %d sealed", len(got), len(s.state().Spool))
	}
	if st := s.a.missStore(); len(st.Takes) != 0 || st.Days[dayOf(t0)][0].Taken != 0 {
		t.Fatal("records were taken with no key to seal them to")
	}
	// A key file that is not one.
	if err := os.WriteFile(filepath.Join(s.f.dir, FileTelemetryKey), []byte("waf.ad-telemetry-key-v1 3 AAAA\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if got := s.run(t0.Add(50*time.Hour), t0.Add(75*time.Hour)); len(got) != 0 || !strings.Contains(s.f.host.log.String(), "cannot be used") {
		t.Fatalf("with a bad key: %d messages", len(got))
	}

	// Level 1.
	s = newSender(t, 1)
	s.door(t0, nearRecord(1, 40, 3))
	if got := s.run(t0, t0.Add(50*time.Hour)); len(got) != 0 || !s.state().Since.IsZero() {
		t.Fatalf("at level 1: %d messages", len(got))
	}

	// No notifier: the messages are sealed and wait; with one, they leave.
	s = newSender(t, 2)
	s.pass(t0)
	s.a.SetLink(nil)
	day := midnight(t0).Add(72 * time.Hour)
	s.door(day, nearRecord(1, 40, 3))
	s.a.pollSending(ctxb, day)
	s.state().BatchAt, s.state().UsageAt, s.state().WrongAt = 100, 300, 500
	for now := day; now.Before(day.Add(20 * time.Hour)); now = now.Add(time.Minute) {
		s.a.pollSending(ctxb, now)
	}
	if n := len(s.state().Spool); n != 2 {
		t.Fatalf("%d messages wait with no notifier, want a batch and a usage record", n)
	}
	// A notifier that has not said hello is not written to.
	s.link, s.read = &captured{}, 0
	s.a.SetLink(s.link)
	s.a.pollSending(ctxb, day.Add(20*time.Hour))
	if len(s.link.lines) != 0 {
		t.Fatal("a message was written before the notifier's hello")
	}
	s.connect(day.Add(20 * time.Hour))
	if got := s.run(day.Add(20*time.Hour), day.Add(20*time.Hour+heldMax+10*time.Minute)); len(got) != 2 || len(s.state().Spool) != 0 {
		t.Fatalf("%d messages left once the notifier was back", len(got))
	}
}

// The agent stops, or the notifier goes away, in the middle of a send: the
// sealed message is still in the spool and is handed over again. A message
// the intake did not take waits longer each time; one it refused is
// dropped; one that waited 3 days is dropped.
func TestSendingSurvivesRestartsAndFailures(t *testing.T) {
	s := newSender(t, 2)
	now := s.settle()
	s.door(now, nearRecord(1, 40, 3), frontdoor.MissRecord{Tier: frontdoor.TierProven, Family: "cmdi", Where: "body", In: "form", Shape: markShape(2, 40), N: 1})
	// The notifier takes the message and never answers.
	s.reply = func(sent) string { return "" }
	var first []sent
	for at := now; len(first) == 0 && at.Before(now.Add(90*time.Minute)); at = at.Add(time.Minute) {
		first = s.pass(at)
	}
	if len(first) != 1 {
		t.Fatalf("%d messages handed over", len(first))
	}
	at := first[0].at
	// The agent stops before any answer and starts again: the same sealed
	// bytes wait, and nothing was taken twice.
	raw, err := os.ReadFile(filepath.Join(s.f.dir, FileSending))
	if err != nil || !bytes.Contains(raw, []byte(`"spool"`)) {
		t.Fatalf("the spool is not on disk: %v", err)
	}
	s.restart(at.Add(time.Minute))
	if n := len(s.state().Spool); n != 1 {
		t.Fatalf("%d messages in the spool after the restart", n)
	}
	// It waits a delay of its own first, like any message that waited
	// while the notifier was away.
	var second []sent
	for now := at.Add(time.Minute); len(second) == 0 && now.Before(at.Add(heldMax+5*time.Minute)); now = now.Add(time.Minute) {
		second = s.pass(now)
	}
	if len(second) != 1 || fmt.Sprint(second[0].batch) != fmt.Sprint(first[0].batch) {
		t.Fatalf("after the restart: %d messages", len(second))
	}
	// The notifier goes away with the message and a new one connects: the
	// message is handed over again once its answer is given up.
	gone := second[0].at
	s.connect(gone.Add(time.Minute))
	if got := s.run(gone.Add(time.Minute), gone.Add(sendWait)); len(got) != 0 {
		t.Fatal("handed over again while the answer was still waited for")
	}
	third := s.run(gone.Add(sendWait), gone.Add(sendWait+sendRetry+sendRetry/4+2*time.Minute))
	if len(third) != 1 {
		t.Fatalf("%d messages after the notifier was replaced", len(third))
	}
	// "later": each wait is longer than the one before, to a ceiling.
	s.reply = func(sent) string { return wire.TelemetryLater }
	s.answer(third[0].id, wire.TelemetryLater, third[0].at)
	var gaps []time.Duration
	last := third[0].at
	for _, m := range kinds(s.run(last.Add(time.Minute), last.Add(40*time.Hour)), kindBatch) {
		gaps = append(gaps, m.at.Sub(last))
		last = m.at
	}
	if len(gaps) < 6 {
		t.Fatalf("handed over %d more times in 40 hours", len(gaps))
	}
	for i, g := range gaps {
		if g < sendRetry || g > sendRetryMax+sendRetryMax/4+time.Minute {
			t.Fatalf("wait %d is %v", i, g)
		}
		if i > 0 && i < 5 && g <= gaps[i-1] {
			t.Fatalf("the waits do not grow: %v", gaps)
		}
	}
	// 3 days after it was sealed it is dropped, and the records with it:
	// they were taken once and are not taken again.
	sealedAt := s.state().Spool[0].At
	s.run(last.Add(time.Minute), sealedAt.Add(spoolKept+time.Minute))
	for _, e := range s.state().Spool {
		if e.Kind == kindBatch {
			t.Fatal("the batch still waits after 3 days")
		}
	}
	if !strings.Contains(s.f.host.log.String(), "were not posted in 3 days and were dropped") {
		t.Fatalf("the log does not say the message was dropped:\n%s", s.f.host.log.String())
	}

	// A message the intake refuses for good is dropped at once.
	s.reply = func(m sent) string {
		if m.usage != nil {
			return wire.TelemetrySent
		}
		return wire.TelemetryDropped
	}
	next := midnight(sealedAt.Add(spoolKept)).Add(24 * time.Hour)
	s.door(next, nearRecord(7, 40, 2))
	got := kinds(s.run(next, next.Add(24*time.Hour)), kindBatch)
	if len(got) != 1 || len(s.state().Spool) != 0 {
		t.Fatalf("a refused message: handed over %d times, %d wait", len(got), len(s.state().Spool))
	}
	// An answer for a message the spool does not have is counted, not taken.
	dropped := s.a.Dropped
	s.answer(987654, wire.TelemetrySent, next.Add(25*time.Hour))
	if s.a.Dropped != dropped+1 {
		t.Fatal("an answer for no message was taken")
	}
}

// The spool is bounded: with a notifier that never takes a message, at most
// maxSpool sealed messages wait, in at most maxSpoolBytes, and the records
// that found no room stay in the store, untaken.
func TestSpoolIsBounded(t *testing.T) {
	s := newSender(t, 2)
	now := s.settle()
	s.fill(now, 20)
	s.a.SetLink(nil)
	most := 0
	for d := 0; d < 6; d++ {
		for at := now.Add(time.Duration(d) * 24 * time.Hour); at.Before(now.Add(time.Duration(d+1) * 24 * time.Hour)); at = at.Add(5 * time.Minute) {
			s.a.pollSending(ctxb, at)
			st := s.state()
			if len(st.Spool) > maxSpool || st.spoolBytes() > maxSpoolBytes {
				t.Fatalf("the spool holds %d messages, %d bytes", len(st.Spool), st.spoolBytes())
			}
			most = max(most, len(st.Spool))
			// Twenty batches of records more on each of two days, where
			// a day seals twelve: there is more to seal than the day
			// takes at every pass of those days.
			if d < 2 && at.Equal(now.Add(time.Duration(d)*24*time.Hour)) {
				s.fill(at, 20)
			}
		}
	}
	// What waited was more than a day's batches: the spool was kept under
	// its bound over several days, with records left to seal.
	if most <= batchesPerDay {
		t.Fatalf("the spool never held more than %d messages", most)
	}
	info, err := os.Stat(filepath.Join(s.f.dir, FileSending))
	if err != nil || info.Size() > maxSending {
		t.Fatalf("the spool file: %v, %v", info, err)
	}
	privateFile(t, filepath.Join(s.f.dir, FileSending))
}

// A stop between the take and the spool, and a stop between the spool and
// the confirmation of the take: no record is lost and none is sent twice.
func TestCrashAroundATake(t *testing.T) {
	t.Run("between take and spool", func(t *testing.T) {
		s := newSender(t, 2)
		now := s.settle()
		s.door(now, nearRecord(1, 40, 3), nearRecord(2, 40, 8))
		// The take is made and is on disk; the agent stops before it
		// seals anything.
		take := s.a.TakeMisses(now, TakeMiss, batch.Room(s.a.names()))
		if take == nil || len(take.Records) != 2 {
			t.Fatalf("take = %+v", take)
		}
		s.restart(now.Add(time.Minute))
		if n := len(s.state().Spool); n != 0 {
			t.Fatalf("%d messages in the spool", n)
		}
		// The same take is offered again, with its id and its records.
		again := s.a.TakeMisses(now.Add(time.Minute), TakeMiss, batch.Room(s.a.names()))
		if again == nil || again.ID != take.ID || fmt.Sprint(again.Records) != fmt.Sprint(take.Records) {
			t.Fatalf("offered again as %+v, was %+v", again, take)
		}
		// It is sealed and sent on the next pass, once.
		got := s.run(now.Add(time.Minute), now.Add(48*time.Hour))
		sum := counts(got)
		if len(sum) != 2 || sum[markShape(1, 40)] != 3 || sum[markShape(2, 40)] != 8 {
			t.Fatalf("what left: %v", sum)
		}
		if len(kinds(got, kindBatch)) != 1 || got[0].at.Sub(now) > 2*time.Minute {
			t.Fatalf("%d batches, the first at %v", len(kinds(got, kindBatch)), got[0].at)
		}
		if len(s.a.missStore().Takes) != 0 {
			t.Fatal("the take is still pending")
		}
	})
	t.Run("between spool and confirm", func(t *testing.T) {
		s := newSender(t, 2)
		now := s.settle()
		s.door(now, nearRecord(1, 40, 3), nearRecord(2, 40, 8))
		take := s.a.TakeMisses(now, TakeMiss, batch.Room(s.a.names()))
		if take == nil {
			t.Fatal("nothing taken")
		}
		// The batch of the take reaches the spool, on disk, and the agent
		// stops before the take is confirmed.
		product, rules := s.a.names()
		plain, err := (&batch.Batch{Product: product, Pack: rules, Records: take.Records}).Encode(shape.Product())
		if err != nil {
			t.Fatal(err)
		}
		key, _ := s.a.telemetryKey()
		sealed, err := tseal.Seal(key.Public, key.Number, plain)
		if err != nil {
			t.Fatal(err)
		}
		st := s.state()
		st.Next++
		st.Spool = append(st.Spool, &spooled{ID: st.Next, Kind: kindBatch, Take: take.ID, At: now, Day: dayOf(now), Data: sealed})
		st.Takes = append(st.Takes, take.ID)
		st.Sealed++
		if err := s.a.saveSending(); err != nil {
			t.Fatal(err)
		}
		s.restart(now.Add(time.Minute))
		if ms := s.a.missStore(); len(ms.Takes) != 1 || ms.Takes[0].ID != take.ID {
			t.Fatalf("the take is not pending after the restart: %+v", ms.Takes)
		}
		got := s.run(now.Add(time.Minute), now.Add(48*time.Hour))
		// One batch, with each record once: the take was not sealed again.
		if len(kinds(got, kindBatch)) != 1 {
			t.Fatalf("%d batches left", len(kinds(got, kindBatch)))
		}
		sum := counts(got)
		if len(sum) != 2 || sum[markShape(1, 40)] != 3 || sum[markShape(2, 40)] != 8 {
			t.Fatalf("what left: %v", sum)
		}
		if len(s.a.missStore().Takes) != 0 {
			t.Fatal("the take is still pending")
		}
	})
	t.Run("a budget leaves the rest untaken", func(t *testing.T) {
		s := newSender(t, 2)
		now := s.settle()
		s.door(now, nearRecord(1, 40, 3), nearRecord(2, 40, 8), nearRecord(3, 40, 5))
		one := batch.Miss("near", "sqli", "query", markShape(2, 40), 8).Size() + 1
		take := s.a.TakeMisses(now, TakeMiss, one)
		if take == nil || len(take.Records) != 1 || take.Records[0].N != 8 {
			t.Fatalf("with room for one record: %+v", take)
		}
		// Until it is confirmed, the same take comes back, whatever the room.
		if again := s.a.TakeMisses(now, TakeMiss, 1<<20); again.ID != take.ID || len(again.Records) != 1 {
			t.Fatalf("a second take before the first was confirmed: %+v", again)
		}
		s.a.ConfirmTake(take.ID)
		rest := s.a.TakeMisses(now, TakeMiss, 1<<20)
		if rest == nil || rest.ID == take.ID || len(rest.Records) != 2 || rest.Records[0].N != 5 || rest.Records[1].N != 3 {
			t.Fatalf("the rest: %+v", rest)
		}
		s.a.ConfirmTake(rest.ID)
		if s.a.TakeMisses(now, TakeMiss, 1<<20) != nil || s.a.TakeMisses(now, TakeMiss, 0) != nil {
			t.Fatal("a record was taken twice")
		}
	})
}

// fixtureConfigPath is where a fixture site keeps the configuration file of
// a kind of server, as a path of this system: on Windows a drive path with
// its own separators, as the configuration of a host there has it.
func fixtureConfigPath(kind string) string {
	if runtime.GOOS == "windows" {
		if kind == "iis" {
			return `C:\inetpub\fixture-site\web.config`
		}
		return `C:\fixture\conf\` + kind
	}
	return "/etc/fixture/" + kind
}

// The usage record: the kind of web server is what the configuration
// states and "other" otherwise, the age is one of four ranges counted from
// the day the agent first ran, and the pack is the rules update in force.
func TestUsageRecord(t *testing.T) {
	s := newSender(t, 2)
	s.pass(t0)
	if first := s.state().FirstRun; first != dayOf(t0) {
		t.Fatalf("first run %q", first)
	}
	for kinds, want := range map[string]string{
		"": "other", "nginx": "nginx", "apache": "apache", "iis": "iis",
		"tomcat_server,tomcat_web": "tomcat", "nginx,php_ini,dotenv": "nginx",
		"nginx,apache": "other", "php_ini": "other",
	} {
		s.a.cfg.Sites[0].Configs = nil
		for _, k := range strings.Split(kinds, ",") {
			if k != "" {
				s.a.cfg.Sites[0].Configs = append(s.a.cfg.Sites[0].Configs, SiteConfig{Kind: k, Path: fixtureConfigPath(k)})
			}
		}
		if got := s.a.serverKind(); got != want {
			t.Errorf("configs %q: server %q, want %q", kinds, got, want)
		}
	}
	for days, want := range map[int]string{0: "7", 6: "7", 7: "30", 29: "30", 30: "90", 89: "90", 90: "more", 4000: "more"} {
		if got := ageBucket(dayOf(t0), t0.AddDate(0, 0, days)); got != want {
			t.Errorf("%d days: %q, want %q", days, got, want)
		}
	}
	key := rulesKey(t, s.f.dir)
	s.a.takeRules(ctxb, rulesFile(t, key, 9), "a test", t0)
	u := s.a.usage(s.state(), t0.AddDate(0, 0, 45))
	if err := u.Check(); err != nil || u.Rules != batch.RulesUpdate || u.Age != "90" || u.OS != "linux" {
		t.Fatalf("usage = %+v, %v", u, err)
	}
	// The record does not say which update: a host on another one sends
	// the same bytes.
	plain, err := u.Encode()
	if err != nil || bytes.Contains(plain, []byte("u9")) || bytes.Contains(plain, []byte(`"pack"`)) {
		t.Fatalf("the usage record names the update in force: %s, %v", bytes.TrimSpace(plain), err)
	}
	s.a.takeRules(ctxb, rulesFile(t, key, 12), "a test", t0)
	if other, err := s.a.usage(s.state(), t0.AddDate(0, 0, 45)).Encode(); err != nil || !bytes.Equal(other, plain) {
		t.Fatalf("on another update the usage record differs: %v", err)
	}
	// The age is counted from the earliest day the state shows: a case
	// the book holds from before sending.json was first written.
	st := &sendingState{FirstRun: dayOf(t0)}
	if got := s.a.firstSeen(st); got > dayOf(t0) {
		t.Fatalf("first seen %s", got)
	}
	if _, _, err := s.a.book.OpenOnce(cases.Spec{Key: "fixture:old", Rule: RuleHostSetting, Action: cases.AlertOnly, State: cases.Open, Reason: "a fixture"}, t0.AddDate(0, 0, -100)); err != nil {
		t.Fatal(err)
	}
	if got := s.a.firstSeen(st); got != dayOf(t0.AddDate(0, 0, -100)) {
		t.Fatalf("first seen %s with a case 100 days old", got)
	}
	if u := s.a.usage(st, t0); u.Age != "more" {
		t.Fatalf("age %q with a case 100 days old", u.Age)
	}
	// With nothing that old, the widest range is not claimed.
	if got := ageBucket("", t0); got == "more" {
		t.Fatalf("age %q with no day to count from", got)
	}
	// The first run is kept: a restart does not make the install younger.
	// The configuration the agent starts with names the server's files by
	// paths of this system, and the record says the kind they are of.
	s.a.cfg.Sites[0].Configs = []SiteConfig{{Kind: "iis", Path: fixtureConfigPath("iis")}}
	if !filepath.IsAbs(fixtureConfigPath("iis")) {
		t.Fatalf("%s is not a path of this system", fixtureConfigPath("iis"))
	}
	s.restart(t0.AddDate(0, 0, 45))
	s.pass(t0.AddDate(0, 0, 45))
	if first := s.state().FirstRun; first != dayOf(t0) {
		t.Fatalf("first run after a restart %q", first)
	}
	if u := s.a.usage(s.state(), t0.AddDate(0, 0, 45)); u.Check() != nil || u.Server != "iis" {
		t.Fatalf("after a restart with the configuration of an IIS site: %+v, %v", u, u.Check())
	}
}

// "agent status" says the level in force, whether the host has a key, when
// the first message may leave, the day of the last one that was taken, and
// how many wait.
func TestStatusSaysWhatIsSent(t *testing.T) {
	status := func(s *sender, now time.Time) string {
		t.Helper()
		if err := s.a.Save(); err != nil {
			t.Fatal(err)
		}
		var out bytes.Buffer
		if err := Status(s.f.dir, &out, now); err != nil {
			t.Fatal(err)
		}
		return out.String()
	}
	has := func(text string, lines ...string) {
		t.Helper()
		for _, line := range lines {
			if !strings.Contains(text, line+"\n") {
				t.Fatalf("status lacks %q:\n%s", line, text)
			}
		}
	}
	s := newSender(t, 2)
	s.pass(t0)
	has(status(s, t0.Add(time.Hour)),
		"telemetry: 2 (shapes and a daily usage record are sent, sealed)",
		"telemetry key: present",
		"telemetry first send: on 2026-12-08 (UTC), at a time drawn for the day; no miss and no count recorded before 2026-12-07 is sent (a refusal marked as wrong with \"agent report -wrong\" is sent as marked)",
		"telemetry last sent: never",
		"telemetry messages waiting: 0",
		"telemetry off: agent settings -dir "+s.f.dir+" telemetry 0 (1 keeps the shapes on this host)")
	// Sealed and waiting, then sent.
	day := midnight(t0).Add(72 * time.Hour)
	s.door(day, nearRecord(1, 40, 3))
	s.reply = func(sent) string { return wire.TelemetryLater }
	s.run(day, day.Add(24*time.Hour-time.Minute))
	has(status(s, day.Add(23*time.Hour)), "telemetry first send: the 24 hours have passed", "telemetry last sent: never", "telemetry messages waiting: 2")
	s.reply = nil
	s.run(day.Add(24*time.Hour), day.Add(48*time.Hour))
	text := status(s, day.Add(48*time.Hour))
	has(text, "telemetry last sent: "+dayOf(day.Add(24*time.Hour)), "telemetry messages waiting: 0")
	// The day and nothing finer.
	if strings.Contains(text, "last sent: "+dayOf(day.Add(24*time.Hour))+" ") || strings.Contains(text, "last sent: "+dayOf(day.Add(24*time.Hour))+"T") {
		t.Fatalf("the last send is told finer than the day:\n%s", text)
	}

	// No key, and the host's own setting over the pack's.
	if err := os.Remove(filepath.Join(s.f.dir, FileTelemetryKey)); err != nil {
		t.Fatal(err)
	}
	has(status(s, day.Add(48*time.Hour)), "telemetry key: none (telemetry.pub is not there): nothing is sent")
	if err := SetHostSetting(s.f.dir, ThresholdTelemetry, 1); err != nil {
		t.Fatal(err)
	}
	text = status(s, day.Add(48*time.Hour))
	has(text, "telemetry: 1 (shapes are kept on this host; nothing is sent)")
	if strings.Contains(text, "telemetry first send") || strings.Contains(text, "telemetry off") {
		t.Fatalf("status of level 1 speaks of sending:\n%s", text)
	}
	if err := SetHostSetting(s.f.dir, ThresholdTelemetry, 0); err != nil {
		t.Fatal(err)
	}
	has(status(s, day.Add(48*time.Hour)), "telemetry: 0 (nothing is recorded and nothing is sent)")
}

// The key file is one of the files the agent's integrity record holds.
func TestTelemetryKeyIsInTheIntegrityRecord(t *testing.T) {
	s := newSender(t, 2)
	items := selfItems(ctxb, s.a.env, s.a.cfg, s.f.dir)
	if items["key:"+FileTelemetryKey] == "" {
		t.Fatalf("the integrity items are %v", items)
	}
	os.Remove(filepath.Join(s.f.dir, FileTelemetryKey))
	if _, ok := selfItems(ctxb, s.a.env, s.a.cfg, s.f.dir)["key:"+FileTelemetryKey]; ok {
		t.Fatal("an item for a file that is not there")
	}
}

// Everything the agent hands to the notifier for telemetry is a sealed
// message: no record, no shape and no count is on the wire in the clear.
func TestNothingPlainReachesTheNotifier(t *testing.T) {
	s := newSender(t, 2)
	now := s.settle()
	sh := markShape(77, 60)
	s.door(now, frontdoor.MissRecord{Tier: frontdoor.TierProven, Family: "cmdi", Where: "body", In: "form", Shape: sh, N: 1})
	if got := s.run(now, now.Add(2*time.Hour)); len(got) != 1 {
		t.Fatalf("%d messages", len(got))
	}
	for _, line := range s.link.lines {
		for _, word := range []string{sh, `"shape"`, `"family"`, "cmdi", "proven", `"records"`} {
			if bytes.Contains(line, []byte(word)) {
				t.Fatalf("a line to the notifier holds %q", word)
			}
		}
	}
}
