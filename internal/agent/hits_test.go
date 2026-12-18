package agent

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"web-edge-agent/internal/codefix"
	"web-edge-agent/internal/frontdoor"
	"web-edge-agent/internal/pack"
	"web-edge-agent/telemetry/batch"
	"web-edge-agent/telemetry/shape"
)

// The day's counts of the patterns an automated rules update brought
// (SPEC.md sections 6.11 and 11.6). The tests hold pattern ids, states and
// numbers: a hits record has nothing else.

// newHitsAgent is an agent whose pack sets "telemetry" to level, with an
// automated update of n patterns in force.
func newHitsAgent(t *testing.T, level uint64, n int) (*fixture, *Agent) {
	t.Helper()
	f, a := newMissAgent(t, level)
	key := keyFile(t, f.dir, FileAutoRulesKey)
	a.takeAutoRules(ctxb, autoFile(t, key, pack.AutoRules{Sequence: 7, Patterns: autoPatterns(0, n)}), "a fixture", t0)
	if _, ids := a.autoIDs(); len(ids) != n {
		t.Fatalf("%d automated patterns are in force, want %d", len(ids), n)
	}
	return f, a
}

func autoID(i int) string { return fmt.Sprintf("auto.fixture-%d-query", i) }

// dayAt is a time of the day after t0's by n days.
func dayAt(n int, clock time.Duration) time.Time { return midnight(t0).AddDate(0, 0, n).Add(clock) }

func hitsOf(recs []batch.Record) []string {
	var out []string
	for _, r := range recs {
		if r.Kind == batch.KindHits {
			if r.N != 0 {
				panic("a hits record with a number")
			}
			out = append(out, fmt.Sprintf("%s %s %s", r.Rule, r.State, r.Seen))
		}
	}
	return out
}

// takeEach takes and confirms until nothing is left: the records of each
// message.
func takeEach(a *Agent, now time.Time, class string) (out [][]batch.Record) {
	for {
		recs := takeAll(a, now, class)
		if recs == nil {
			return out
		}
		out = append(out, recs)
	}
}

func flat(takes [][]batch.Record) (out []batch.Record) {
	for _, recs := range takes {
		out = append(out, recs...)
	}
	return out
}

// One record a pattern and day, with the state and the count, taken once,
// after the day ended; a pattern that matched nothing has a record too.
func TestHitsRecordsOfADay(t *testing.T) {
	f, a := newHitsAgent(t, 2, 5)
	first, second := dayOf(dayAt(1, 0)), dayOf(dayAt(2, 0))
	door := func(states map[int]string, days map[int]map[string]uint64) {
		patterns := map[string]*frontdoor.ProbationPattern{}
		for i := 0; i < 5; i++ {
			p := &frontdoor.ProbationPattern{State: frontdoor.ProbationObserve, Since: t0, Days: days[i]}
			switch states[i] {
			case batch.StateWaiting:
				p.Unanswered, p.Noted = []string{"192.0.2.7"}, t0
			case "":
			default:
				p.State = states[i]
			}
			patterns[autoID(i)] = p
		}
		// An id the update in force does not carry is in no record.
		patterns["auto.fixture-70-query"] = &frontdoor.ProbationPattern{State: frontdoor.ProbationHeld, Days: map[string]uint64{first: 99, second: 99}}
		probationFile(t, f.stateDir(), 7, patterns)
	}
	states := map[int]string{1: batch.StateWaiting, 2: batch.StateRefuse, 3: batch.StateHeld}
	door(states, map[int]map[string]uint64{
		0: {dayOf(t0): 50, first: 4}, 1: {first: 2}, 2: {first: 31}, 3: {first: 1},
	})

	// The day the store begins on is not counted, and a day is not counted
	// before it ended, nor in the minutes after in which a front door may
	// still write its last count.
	for _, now := range []time.Time{t0, dayAt(0, 23*time.Hour), dayAt(1, 6*time.Minute), dayAt(1, 23*time.Hour+59*time.Minute), dayAt(2, 4*time.Minute)} {
		a.pollMisses(ctxb, now, false)
		if got := takeAll(a, now, TakeMiss); got != nil {
			t.Fatalf("at %s: taken %v", now.Format(time.RFC3339), got)
		}
	}
	now := dayAt(2, 6*time.Minute)
	a.pollMisses(ctxb, now, false)
	var out bytes.Buffer
	if err := PrintMisses(f.dir, &out); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		first + ": 5 records\n",
		`{"k":"hits","state":"refuse","seen":"10-99","wrong":"0","rules":["auto.fixture-2-query"]},{"k":"hits","state":"observe","seen":"1-9","wrong":"0","rules":["auto.fixture-0-query"]},` +
			`{"k":"hits","state":"waiting","seen":"1-9","wrong":"0","rules":["auto.fixture-1-query"]},{"k":"hits","state":"held","seen":"1-9","wrong":"0","rules":["auto.fixture-3-query"]},` +
			`{"k":"hits","state":"observe","seen":"0","wrong":"0","rules":["auto.fixture-4-query"]}]}`,
	} {
		if !strings.Contains(out.String(), want) {
			t.Fatalf("agent misses lacks %q:\n%s", want, out.String())
		}
	}
	if strings.Contains(out.String(), "fixture-70") || strings.Contains(out.String(), `"n":`) || strings.Contains(out.String(), "31") {
		t.Fatalf("agent misses prints a count of another id, or a number:\n%s", out.String())
	}
	if got := takeAll(a, now, TakeWrong); got != nil {
		t.Fatalf("a take of marked refusals holds %v", got)
	}
	// The most counted first.
	got := takeAll(a, now, TakeMiss)
	want := []string{"auto.fixture-2-query refuse 10-99", "auto.fixture-0-query observe 1-9", "auto.fixture-1-query waiting 1-9", "auto.fixture-3-query held 1-9", "auto.fixture-4-query observe 0"}
	if fmt.Sprint(hitsOf(got)) != fmt.Sprint(want) || len(got) != len(want) {
		t.Fatalf("taken %v", got)
	}
	for _, r := range got {
		if r.Tier != "" || r.Family != "" || r.Where != "" || r.Shape != "" {
			t.Fatalf("a hits record with more than an id, a state and a range: %+v", r)
		}
	}
	// Once: not on a later pass of the day, not after the front door
	// counted on, and not after a restart.
	door(states, map[int]map[string]uint64{0: {first: 400, second: 7}, 2: {second: 3}})
	a.pollMisses(ctxb, now.Add(time.Hour), false)
	if got := takeAll(a, now.Add(time.Hour), TakeMiss); got != nil {
		t.Fatalf("taken again: %v", got)
	}
	if err := a.Close(); err != nil {
		t.Fatal(err)
	}
	a = f.open()
	a.pollMisses(ctxb, now.Add(2*time.Hour), false)
	if got := takeAll(a, now.Add(2*time.Hour), TakeMiss); got != nil {
		t.Fatalf("taken again after a restart: %v", got)
	}
	// The next day has its own records, with the state of that time.
	door(map[int]string{0: batch.StateRefuse, 2: batch.StateRefuse, 3: batch.StateHeld}, map[int]map[string]uint64{0: {first: 400, second: 7}, 2: {second: 3}})
	now = dayAt(3, 6*time.Minute)
	got = takeAll(a, now, TakeMiss)
	want = []string{"auto.fixture-0-query refuse 1-9", "auto.fixture-2-query refuse 1-9", "auto.fixture-1-query observe 0", "auto.fixture-3-query held 0", "auto.fixture-4-query observe 0"}
	if fmt.Sprint(hitsOf(got)) != fmt.Sprint(want) {
		t.Fatalf("the next day: %v", got)
	}
	out.Reset()
	if err := PrintMisses(f.dir, &out); err != nil || !strings.Contains(out.String(), first+": 5 records\n") || !strings.Contains(out.String(), second+": 5 records\n") {
		t.Fatalf("agent misses after two days: %v\n%s", err, out.String())
	}
	// The counts leave the store with their day.
	a.pollMisses(ctxb, dayAt(2+MissDays, time.Hour), false)
	if st := a.missStore(); len(st.Hits[first]) != 0 || len(st.Hits[second]) != 0 {
		t.Fatalf("counts older than the store keeps: %v", st.Hits)
	}
}

// The counts join the misses of the day in one take, under its byte budget:
// what does not fit waits, the most counted first, and a take that was not
// confirmed is offered again as it was.
func TestHitsRecordsUnderTheBudget(t *testing.T) {
	f, a := newHitsAgent(t, 2, 6)
	day := dayOf(dayAt(1, 0))
	patterns := map[string]*frontdoor.ProbationPattern{}
	for i := 0; i < 6; i++ {
		patterns[autoID(i)] = &frontdoor.ProbationPattern{State: frontdoor.ProbationObserve, Since: t0, Days: map[string]uint64{day: []uint64{0, 1, 5, 10, 50, 100}[i]}}
	}
	probationFile(t, f.stateDir(), 7, patterns)
	a.pollMisses(ctxb, t0, false)
	now := dayAt(2, 10*time.Minute)
	f.doorWrites(&frontdoor.MissFile{Day: dayOf(now), Records: []frontdoor.MissRecord{nearMiss(fixtureShape, 5)}})
	a.pollMisses(ctxb, now, false)

	one := batch.Hits(autoID(0), batch.StateObserve, 10, 0).Size() + 1
	take := a.TakeMisses(now, TakeMiss, 2*one)
	if take == nil || fmt.Sprint(hitsOf(take.Records)) != fmt.Sprint([]string{"auto.fixture-5-query observe 100+", "auto.fixture-3-query observe 10-99"}) {
		t.Fatalf("the first take: %+v", take)
	}
	// Not confirmed: the same take, whatever room the caller has now, also
	// after a restart.
	if again := a.TakeMisses(now, TakeMiss, 1<<20); again == nil || again.ID != take.ID || fmt.Sprint(again.Records) != fmt.Sprint(take.Records) {
		t.Fatalf("offered again as %+v", again)
	}
	if err := a.Close(); err != nil {
		t.Fatal(err)
	}
	a = f.open()
	if again := a.TakeMisses(now, TakeMiss, 1<<20); again == nil || again.ID != take.ID || fmt.Sprint(again.Records) != fmt.Sprint(take.Records) {
		t.Fatalf("offered again after a restart as %+v", again)
	}
	a.ConfirmTake(take.ID)
	// The rest, in the one order of the message: the miss counted 5
	// stands between the patterns counted in the tens and under ten.
	rest := takeAll(a, now, TakeMiss)
	var order []string
	for _, r := range rest {
		order = append(order, fmt.Sprintf("%s %d%s", r.Kind, r.N, r.Seen))
	}
	if fmt.Sprint(order) != fmt.Sprint([]string{"hits 010-99", "miss 5", "hits 01-9", "hits 01-9", "hits 00"}) {
		t.Fatalf("the rest: %v", order)
	}
	if got := takeAll(a, now, TakeMiss); got != nil {
		t.Fatalf("a third take: %v", got)
	}
}

// At level 1 the counts are kept on the host and printed, and nothing is
// taken for sending. At level 0 nothing is kept, and a host that leaves 0
// keeps no count of a day before.
func TestHitsRecordsAndTheLevel(t *testing.T) {
	f, a := newHitsAgent(t, 1, 2)
	days := map[string]uint64{}
	for d := 0; d < 12; d++ {
		days[dayOf(dayAt(d, 0))] = uint64(d + 1)
	}
	door := func() {
		probationFile(t, f.stateDir(), 7, map[string]*frontdoor.ProbationPattern{
			autoID(0): {State: frontdoor.ProbationRefuse, Since: t0, Days: days},
			autoID(1): {State: frontdoor.ProbationObserve, Since: t0},
		})
	}
	door()
	a.pollMisses(ctxb, t0, false)
	now := dayAt(2, time.Hour)
	a.pollMisses(ctxb, now, false)
	var out bytes.Buffer
	if err := PrintMisses(f.dir, &out); err != nil || !strings.Contains(out.String(), `{"k":"hits","state":"refuse","seen":"1-9","wrong":"0","rules":["auto.fixture-0-query"]}`) {
		t.Fatalf("level 1: agent misses prints %q, %v", out.String(), err)
	}
	for _, class := range []string{TakeMiss, TakeWrong} {
		if take := a.TakeMisses(now, class, 1<<20); take != nil {
			t.Fatalf("level 1: a take of class %s: %+v", class, take)
		}
	}
	if st := a.missStore(); len(st.Takes) != 0 || st.Hits[dayOf(dayAt(1, 0))][0].Taken {
		t.Fatal("level 1: a count was marked as taken")
	}

	// Level 0: the store goes, with the counts in it.
	if err := SetHostSetting(f.dir, ThresholdTelemetry, 0); err != nil {
		t.Fatal(err)
	}
	now = dayAt(3, time.Hour)
	a.pollSettings(now)
	a.pollMisses(ctxb, now, false)
	out.Reset()
	if err := PrintMisses(f.dir, &out); err != nil || out.String() != "no records are kept\n" {
		t.Fatalf("level 0: agent misses prints %q, %v", out.String(), err)
	}
	if _, err := os.Stat(filepath.Join(f.dir, FileMisses)); !os.IsNotExist(err) {
		t.Fatalf("level 0: the store is still there: %v", err)
	}
	if a.TakeMisses(now, TakeMiss, 1<<20) != nil {
		t.Fatal("level 0: a take")
	}
	a.pollMisses(ctxb, dayAt(5, time.Hour), false)
	if a.misses != nil {
		t.Fatal("level 0: a store was made")
	}
	if rec, err := frontdoor.ReadProbation(f.stateDir()); err != nil || rec == nil || rec.Told != nil {
		t.Fatalf("level 0: the front door's record still holds what telemetry is told from: %+v, %v", rec, err)
	}

	// Back to 2 on day 6: the days before it, and day 6 itself, were not
	// seen whole by the store and are not counted. Day 7 is.
	if err := SetHostSetting(f.dir, ThresholdTelemetry, 2); err != nil {
		t.Fatal(err)
	}
	a.pollSettings(dayAt(6, 12*time.Hour))
	// The front door, told the level, keeps its counts again.
	door()
	for _, now := range []time.Time{dayAt(6, 12*time.Hour), dayAt(7, time.Hour), dayAt(7, 23*time.Hour)} {
		a.pollMisses(ctxb, now, false)
		if got := takeAll(a, now, TakeMiss); got != nil {
			t.Fatalf("at %s after level 0: taken %v", now.Format(time.RFC3339), got)
		}
	}
	now = dayAt(8, time.Hour)
	a.pollMisses(ctxb, now, false)
	if got := hitsOf(takeAll(a, now, TakeMiss)); fmt.Sprint(got) != fmt.Sprint([]string{"auto.fixture-0-query refuse 1-9", "auto.fixture-1-query observe 0"}) {
		t.Fatalf("the first whole day at level 2: %v", got)
	}
}

// A host whose agent did not run for a day or two counts each day it
// missed, as a day of its own. A front door's record that cannot be read
// when the day ends is asked for again for an hour; a host with no
// automated update in force closes the day at once.
func TestHitsRecordsOfDaysTheAgentMissed(t *testing.T) {
	// The same range on each of the days: a record a day, each in a message
	// of its own, and a strict reader takes every one.
	for _, missed := range []int{2, 3} {
		f, a := newHitsAgent(t, 2, 1)
		same := map[string]uint64{}
		for d := 0; d <= missed; d++ {
			same[dayOf(dayAt(d, 0))] = 5
		}
		probationFile(t, f.stateDir(), 7, map[string]*frontdoor.ProbationPattern{autoID(0): {State: frontdoor.ProbationRefuse, Since: t0, Days: same}})
		a.pollMisses(ctxb, t0, false)
		now := dayAt(missed+1, time.Hour)
		a.pollMisses(ctxb, now, false)
		takes := takeEach(a, now, TakeMiss)
		if len(takes) != missed {
			t.Fatalf("%d days with the same range: %d messages: %v", missed, len(takes), takes)
		}
		for _, recs := range takes {
			if got := hitsOf(recs); fmt.Sprint(got) != fmt.Sprint([]string{"auto.fixture-0-query refuse 1-9"}) {
				t.Fatalf("%d days with the same range: a message of %v", missed, got)
			}
			product, rules := a.names()
			b := &batch.Batch{Product: product, Pack: rules, Records: recs, Names: a.published()}
			plain, err := b.Encode(shape.Product())
			if err != nil {
				t.Fatalf("%d days with the same range: %v", missed, err)
			}
			if back, _, err := batch.ParseNames(plain, shape.Product(), a.published()); err != nil || len(back.Records) != 1 || back.Records[0] != recs[0] {
				t.Fatalf("%d days with the same range: read back %+v, %v", missed, back, err)
			}
		}
	}
	f, a := newHitsAgent(t, 2, 1)
	days := map[string]uint64{}
	for d := 0; d < 12; d++ {
		days[dayOf(dayAt(d, 0))] = []uint64{0, 1, 10, 100, 5, 50, 500, 2, 20, 200, 3, 7}[d]
	}
	write := func() {
		probationFile(t, f.stateDir(), 7, map[string]*frontdoor.ProbationPattern{autoID(0): {State: frontdoor.ProbationRefuse, Since: t0, Days: days}})
	}
	write()
	a.pollMisses(ctxb, t0, false)
	// Days 1 to 3 ended while the agent did not run.
	now := dayAt(4, time.Hour)
	a.pollMisses(ctxb, now, false)
	if got := hitsOf(flat(takeEach(a, now, TakeMiss))); fmt.Sprint(got) != fmt.Sprint([]string{"auto.fixture-0-query refuse 100+", "auto.fixture-0-query refuse 10-99", "auto.fixture-0-query refuse 1-9"}) {
		t.Fatalf("three days at once: %v", got)
	}
	// Longer than the front doors keep counts for: the last days only.
	now = dayAt(10, time.Hour)
	a.pollMisses(ctxb, now, false)
	if got := hitsOf(flat(takeEach(a, now, TakeMiss))); fmt.Sprint(got) != fmt.Sprint([]string{"auto.fixture-0-query refuse 100+", "auto.fixture-0-query refuse 10-99", "auto.fixture-0-query refuse 1-9"}) {
		t.Fatalf("after six days: %v", got)
	}

	// The record is not there when day 10 ends, and is there half an hour
	// later.
	record := filepath.Join(f.stateDir(), frontdoor.FileProbation)
	if err := os.Remove(record); err != nil {
		t.Fatal(err)
	}
	now = dayAt(11, 6*time.Minute)
	a.pollMisses(ctxb, now, false)
	if got := takeAll(a, now, TakeMiss); got != nil || a.missStore().HitsDay != dayOf(dayAt(9, 0)) {
		t.Fatalf("with no record: taken %v, counted up to %s", got, a.missStore().HitsDay)
	}
	write()
	now = dayAt(11, 30*time.Minute)
	a.pollMisses(ctxb, now, false)
	if got := hitsOf(flat(takeEach(a, now, TakeMiss))); fmt.Sprint(got) != fmt.Sprint([]string{"auto.fixture-0-query refuse 1-9"}) {
		t.Fatalf("read on a later pass: %v", got)
	}
	// Never there: the day is closed after the hour, with no record.
	os.Remove(record)
	now = dayAt(12, 30*time.Minute)
	a.pollMisses(ctxb, now, false)
	if a.missStore().HitsDay != dayOf(dayAt(10, 0)) {
		t.Fatalf("closed within the hour: %s", a.missStore().HitsDay)
	}
	now = dayAt(12, 2*time.Hour)
	a.pollMisses(ctxb, now, false)
	if got := takeAll(a, now, TakeMiss); got != nil || a.missStore().HitsDay != dayOf(dayAt(11, 0)) {
		t.Fatalf("after the hour: taken %v, counted up to %s", got, a.missStore().HitsDay)
	}

	// No automated update in force: nothing to wait for.
	g, b := newMissAgent(t, 2)
	b.pollMisses(ctxb, t0, false)
	now = dayAt(1, 6*time.Minute)
	b.pollMisses(ctxb, now, false)
	if got := takeAll(b, now, TakeMiss); got != nil || b.missStore().HitsDay != dayOf(t0) || len(b.missStore().Hits) != 0 {
		t.Fatalf("with no automated update: taken %v, %+v", got, b.missStore().Hits)
	}
	_ = g
}

// The records of the rules leave in the room they are given: in at most
// batch.RuleBatches of the day's 12 batches, whatever their number, and the
// misses have the others. What does not leave waits for the next day.
func TestRuleRecordsLeaveInTheirShareOfTheDaysBatches(t *testing.T) {
	s := newSender(t, 2)
	now := s.settle()
	product, rules := s.a.names()
	longID := func(i int) string { return fmt.Sprintf("auto.fixture-%045d-query", i) }
	perBatch := batch.Room(product, rules) / (len(longID(0)) + 3)
	n := 10 * perBatch
	st := s.a.missStore()
	st.HitsDay = dayOf(now)
	day := dayOf(now.AddDate(0, 0, -1))
	for i := 0; i < n; i++ {
		st.Hits = map[string][]*hitEntry{day: append(st.Hits[day], &hitEntry{Rule: longID(i), State: batch.StateRefuse, Seen: batch.SeenHundreds})}
	}
	// Misses for more than the day's batches, each counted less than any
	// of the rules.
	missPerBatch := batch.Room(product, rules) / (batch.Record{Kind: batch.KindMiss, Tier: frontdoor.TierNear, Family: "sqli", Where: "query", Shape: markShape(4095, 240), N: 99}.Size() + 1)
	misses := 0
	for d := 0; misses < 9*missPerBatch; d++ {
		f := &frontdoor.MissFile{Day: dayOf(now.AddDate(0, 0, -d))}
		for len(f.Records) < frontdoor.MissNearPerDay && misses < 9*missPerBatch {
			f.Records = append(f.Records, nearRecord(misses, 240, 1+misses%99))
			misses++
		}
		st.merge("fixture", f, now)
	}
	s.a.saveMisses()

	start := midnight(now)
	left, leftMisses := n, misses
	for d := 0; d < 2; d++ {
		from := start.AddDate(0, 0, d)
		if d == 0 {
			from = now
		}
		sentDay := kinds(s.run(from, start.AddDate(0, 0, d+1)), kindBatch)
		with, without := 0, 0
		for _, m := range sentDay {
			hits := 0
			for _, r := range m.batch.Records {
				if r.Kind == batch.KindHits {
					hits++
				} else {
					leftMisses--
				}
			}
			if left -= hits; hits > 0 {
				with++
			} else {
				without++
			}
		}
		if with > batch.RuleBatches || with+without > batchesPerDay {
			t.Fatalf("day %d: %d batches with records of rules and %d without", d, with, without)
		}
		if d == 0 && (with != batch.RuleBatches || without != batchesPerDay-batch.RuleBatches || left == 0) {
			t.Fatalf("the first day: %d batches with records of rules and %d without, %d records left", with, without, left)
		}
	}
	if left != 0 || leftMisses != 0 {
		t.Fatalf("after the second day %d records of rules and %d misses are left", left, leftMisses)
	}
}

// The counts leave in the batches of misses, sealed, under the same rules:
// at most 12 batches a day, the most counted first, each record once, and a
// reader with the strict decoder takes every one of them.
func TestHitsRecordsAreSentInTheDaysBatches(t *testing.T) {
	s := newSender(t, 2)
	now := s.settle()
	product, rules := s.a.names()
	// The day's record of a rule beside others of its state and range is
	// its id, two quotes and a comma: with the longest ids, more records
	// than the batches of a day hold.
	longID := func(i int) string { return fmt.Sprintf("auto.fixture-%045d-query", i) }
	if len(longID(0)) != 64 {
		t.Fatalf("an id of %d bytes", len(longID(0)))
	}
	perBatch := batch.Room(product, rules) / (len(longID(0)) + 3)
	n := 14 * perBatch
	if n > pack.MaxAutoPatterns {
		t.Fatalf("%d records are more than an update may carry", n)
	}
	// The counts of the day before, as noteHits would have kept them.
	st := s.a.missStore()
	st.HitsDay = dayOf(now)
	day := dayOf(now.AddDate(0, 0, -1))
	want := map[string]int{}
	states := []string{batch.StateObserve, batch.StateWaiting, batch.StateRefuse, batch.StateHeld}
	for i := 0; i < n; i++ {
		h := &hitEntry{Rule: longID(i), State: states[i%len(states)], Seen: batch.Seen(uint64(i % 150))}
		st.Hits = map[string][]*hitEntry{day: append(st.Hits[day], h)}
		want[h.Rule+" "+h.State] = batch.SeenFloor(h.Seen)
	}
	s.a.saveMisses()
	s.door(now, nearRecord(1, 40, n/2))

	got := map[string]int{}
	lowest := 1 << 30
	start := midnight(now)
	for d := 0; d < 3 && len(got) < n; d++ {
		from := start.AddDate(0, 0, d)
		if d == 0 {
			from = now
		}
		sentDay := kinds(s.run(from, start.AddDate(0, 0, d+1)), kindBatch)
		if len(sentDay) > batchesPerDay {
			t.Fatalf("day %d: %d batches", d, len(sentDay))
		}
		if d == 0 && len(sentDay) != batch.RuleBatches {
			t.Fatalf("the first day: %d batches, want %d", len(sentDay), batch.RuleBatches)
		}
		highest := 0
		for _, m := range sentDay {
			for _, r := range m.batch.Records {
				if r.Kind == batch.KindMiss {
					if r.N != n/2 {
						t.Fatalf("the miss left as %+v", r)
					}
					got["miss"]++
					continue
				}
				if r.Kind != batch.KindHits {
					t.Fatalf("a record of kind %s in a batch of misses", r.Kind)
				}
				key := r.Rule + " " + r.State
				floor := batch.SeenFloor(r.Seen)
				if _, twice := got[key]; twice || want[key] != floor || r.N != 0 {
					t.Fatalf("%s left as %+v (twice: %v), want the range from %d", key, r, twice, want[key])
				}
				got[key] = floor
				highest = max(highest, floor)
				if d == 0 {
					lowest = min(lowest, floor)
				}
			}
		}
		// What waited for the next day was counted no more than all that
		// left on the first.
		if d > 0 && highest > lowest {
			t.Fatalf("day %d sent a record counted %d; the first day sent one counted %d", d, highest, lowest)
		}
	}
	if got["miss"] != 1 {
		t.Fatalf("the miss left %d times", got["miss"])
	}
	delete(got, "miss")
	if len(got) != n {
		t.Fatalf("%d of %d counts left", len(got), n)
	}
}

// The front door remembers what a source forwarded to a page for the
// command patterns the agent ties a page by, and for no other: both read
// the same ids as command patterns.
func TestCommandPatternsAreTheSameForAgentAndFrontDoor(t *testing.T) {
	for _, rule := range []string{"cmdi.fixture-q", "cmdi.address-chain", "cmdi", "auto.cmdi-fixture-q", "auto.cmdi.fixture-q", "sqli.fixture-q", "auto.sqli-fixture-q", "traversal.fixture-path", frontdoor.RuleSessionNeeded, ""} {
		fix, ok := codefix.FixFor(rule)
		if agent, door := ok && fix == codefix.TemplateCommand, frontdoor.CommandRule(rule); agent != door {
			t.Errorf("%q: a command pattern for the agent %v, for the front door %v", rule, agent, door)
		}
	}
}
