package agent

import (
	"bytes"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"web-edge-agent/internal/frontdoor"
	"web-edge-agent/telemetry/batch"
)

func describe(recs []batch.Record) []string {
	var out []string
	for _, r := range recs {
		switch r.Kind {
		case batch.KindHits:
			out = append(out, fmt.Sprintf("hits %s %s %s wrong %s", r.Rule, r.State, r.Seen, r.Wrong))
		case batch.KindWrong:
			out = append(out, fmt.Sprintf("wrong %s %s %s %s", r.Tier, r.Rule, r.Where, r.Shape))
		default:
			out = append(out, fmt.Sprintf("miss %s %s %s", r.Where, r.Sub(), r.Shape))
		}
	}
	slices.Sort(out)
	return out
}

// A day that ended gives one record for each published rule that matched,
// with what the host did and the range of the wrong records of the day; the
// rules of the operator's own pack are one record, named "own". A refusal a
// front door counted as likely wrong leaves with the misses, under the name
// of a published rule or as "own".
func TestRuleRecordsAndLikelyWrongOfADay(t *testing.T) {
	const published, second = "sqli.union-select-query", "request.path-dots"
	f, a := newMissAgent(t, 2)
	a.pollMisses(ctxb, t0, false)
	day := dayAt(1, time.Hour)
	rules := []frontdoor.RuleCount{
		{Rule: published, N: 12, Refused: 12},
		{Rule: second, N: 3},
		{Rule: "acme.one-query", N: 3},
		{Rule: "acme.two-body", N: 4, Refused: 1},
		// The own rules a front door had no place for, counted together
		// there: they are counted with the others here.
		{Rule: batch.Own, N: 2},
		// An automated pattern is counted from its probation record.
		{Rule: autoID(0), N: 500, Refused: 500},
	}
	likely := []frontdoor.LikelyWrong{
		{Rule: published, Where: "query", Shape: fixtureShape},
		{Rule: published, Where: "query", Shape: fixtureShape},
		{Rule: "acme.one-query", Where: "body", Shape: shapeNo(1)},
		{Rule: "acme.two-body", Where: "body", Shape: shapeNo(2)},
	}
	f.doorWrites(&frontdoor.MissFile{Day: dayOf(day), Rules: rules, Likely: likely,
		Records: []frontdoor.MissRecord{
			{Tier: frontdoor.TierNear, Family: "sqli", Where: "header", In: "cookie", Shape: fixtureShape, N: 2},
			{Tier: frontdoor.TierNear, Family: "traversal", Where: "path", Shape: "/W/boot.ini", N: 1},
			{Tier: frontdoor.TierNear, Family: "sqli", Where: "body", In: "json", Shape: fixtureShape, N: 1},
		}})
	a.pollMisses(ctxb, day, false)
	// Read twice, counted once.
	a.pollMisses(ctxb, day.Add(time.Minute), false)

	// Before the day ended: the misses and the likely records, no count.
	got := describe(takeAll(a, day.Add(2*time.Minute), TakeMiss))
	want := []string{
		"miss body json " + fixtureShape, "miss header cookie " + fixtureShape, "miss path  /W/boot.ini",
		"wrong likely own body " + shapeNo(1), "wrong likely own body " + shapeNo(2),
		"wrong likely " + published + " query " + fixtureShape,
	}
	slices.Sort(want)
	if !slices.Equal(got, want) {
		t.Fatalf("taken in the day:\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	if got := takeAll(a, day.Add(3*time.Minute), TakeWrong); got != nil {
		t.Fatalf("a likely record left as the operator's word: %+v", got)
	}

	now := dayAt(2, 10*time.Minute)
	f.doorWrites(&frontdoor.MissFile{Day: dayOf(now), Before: dayOf(day), BeforeRules: rules, BeforeLikely: likely})
	a.pollMisses(ctxb, now, false)
	got = describe(takeAll(a, now, TakeMiss))
	want = []string{
		"hits own refuse 1-9 wrong 1-9",
		"hits " + published + " refuse 10-99 wrong 1-9",
		"hits " + second + " observe 1-9 wrong 0",
	}
	slices.Sort(want)
	if !slices.Equal(got, want) {
		t.Fatalf("taken after the day:\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	// Nothing kept or printed names a rule of the operator's own pack.
	var out bytes.Buffer
	if err := PrintMisses(f.dir, &out); err != nil || strings.Contains(out.String(), "acme") {
		t.Fatalf("printed %q, %v", out.String(), err)
	}
	if a.missStore().Rules[dayOf(day)] != nil {
		t.Fatal("the counts of a day that was counted are still kept")
	}
	// A file read after the day was counted adds nothing.
	a.pollMisses(ctxb, now.Add(time.Minute), false)
	if got := takeAll(a, now.Add(time.Minute), TakeMiss); got != nil {
		t.Fatalf("taken again: %+v", got)
	}
}

// A host sends frontdoor.LikelyPerRule refusals counted as likely wrong for
// a rule in a day, whatever its front doors wrote, and one a front door
// took back before a take had it is not sent.
func TestLikelyWrongBoundAndTakenBack(t *testing.T) {
	const published = "sqli.union-select-query"
	f, a := newMissAgent(t, 2)
	a.pollMisses(ctxb, t0, false)
	var likely []frontdoor.LikelyWrong
	for i := 0; i < 2*frontdoor.LikelyPerRule; i++ {
		likely = append(likely, frontdoor.LikelyWrong{Rule: published, Where: "query", Shape: shapeNo(i)})
	}
	f.doorWrites(&frontdoor.MissFile{Day: dayOf(t0), Likely: likely})
	a.pollMisses(ctxb, t0, false)
	st := a.missStore()
	if n := len(st.Days[dayOf(t0)]); n != frontdoor.LikelyPerRule {
		t.Fatalf("%d records for one rule, want %d", n, frontdoor.LikelyPerRule)
	}
	// The front door takes one back: a second rule refused the visitor.
	f.doorWrites(&frontdoor.MissFile{Day: dayOf(t0), Likely: likely[1:frontdoor.LikelyPerRule]})
	a.pollMisses(ctxb, t0.Add(time.Minute), false)
	got := takeAll(a, t0.Add(time.Minute), TakeMiss)
	if len(got) != frontdoor.LikelyPerRule-1 {
		t.Fatalf("taken %+v", got)
	}
	for _, r := range got {
		if r != batch.Likely(published, "query", r.Shape) || r.Shape == shapeNo(0) {
			t.Fatalf("taken %+v", r)
		}
	}
	// A record in a place where no refusal is counted as likely wrong is
	// not one a front door writes: the file is not taken.
	f.doorWrites(&frontdoor.MissFile{Day: dayOf(t0), Likely: []frontdoor.LikelyWrong{{Rule: published, Where: "header", Shape: fixtureShape}}})
	a.pollMisses(ctxb, t0.Add(2*time.Minute), false)
	if got := takeAll(a, t0.Add(2*time.Minute), TakeMiss); got != nil {
		t.Fatalf("taken %+v", got)
	}
}

// A refusal counted as likely wrong on a day the operator had not been told
// on stays on the host, as a miss of that day does.
func TestLikelyWrongOfADayBeforeTheNoticeStays(t *testing.T) {
	f, a := newMissAgent(t, 2)
	f.doorWrites(&frontdoor.MissFile{Day: dayOf(t0), Likely: []frontdoor.LikelyWrong{{Rule: "sqli.union-select-query", Where: "query", Shape: fixtureShape}}})
	a.pollMisses(ctxb, t0, false)
	st := a.missStore()
	st.from = dayOf(t0)
	if found, _ := st.waiting(TakeMiss, true); len(found) != 0 {
		t.Fatalf("waits to be sent: %+v", found)
	}
	st.from = dayOf(t0.AddDate(0, 0, -1))
	if found, _ := st.waiting(TakeMiss, true); len(found) != 1 || found[0].rec.Tier != batch.TierLikely {
		t.Fatalf("waits to be sent: %+v", found)
	}
	if found, _ := st.waiting(TakeWrong, true); len(found) != 0 {
		t.Fatalf("waits as the operator's word: %+v", found)
	}
}
