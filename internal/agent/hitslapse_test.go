package agent

import (
	"bytes"
	"fmt"
	"strings"
	"testing"

	"web-edge-agent/telemetry/batch"
)

// The records of rules that found no room in a batch in the days they are
// kept are let go, and the agent says how many: none goes without a word.
// One that a take has had is not among them.
func TestRuleRecordsLetGoAreSaid(t *testing.T) {
	s := newSender(t, 2)
	now := s.settle()
	st := s.a.missStore()
	st.HitsDay = dayOf(now)
	old := dayOf(now.AddDate(0, 0, -MissDays))
	kept := dayOf(now.AddDate(0, 0, -1))
	st.Hits = map[string][]*hitEntry{}
	for i := 0; i < 5; i++ {
		h := &hitEntry{Rule: fmt.Sprintf("auto.fixture-%d-query", i), State: batch.StateObserve, Seen: batch.Seen(3)}
		// Two of the old day's were sent.
		h.Taken = i < 2
		st.Hits[old] = append(st.Hits[old], h)
		st.Hits[kept] = append(st.Hits[kept], &hitEntry{Rule: h.Rule, State: h.State, Seen: h.Seen})
	}
	s.a.saveMisses()
	var log bytes.Buffer
	s.a.env.Log = &log
	s.a.pollMisses(ctxb, now, false)
	const want = "telemetry: the records of 3 rules of 1 day waited 7 days for room in a batch and were let go: they are not sent"
	if got := log.String(); strings.Count(got, want) != 1 {
		t.Fatalf("the log does not say once %q:\n%s", want, got)
	}
	if st := s.a.missStore(); len(st.Hits[old]) != 0 || len(st.Hits[kept]) != 5 {
		t.Fatalf("after the pass: %d records of the old day and %d of the day before", len(st.Hits[old]), len(st.Hits[kept]))
	}
	// A day whose records all left says nothing.
	log.Reset()
	st = s.a.missStore()
	for _, h := range st.Hits[kept] {
		h.Taken = true
	}
	s.a.pollMisses(ctxb, now.AddDate(0, 0, MissDays), false)
	if got := log.String(); strings.Contains(got, "let go") || len(s.a.missStore().Hits[kept]) != 0 {
		t.Fatalf("a day whose records all left:\n%s", got)
	}
}
