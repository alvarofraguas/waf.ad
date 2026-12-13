package agent

import (
	"strings"
	"testing"
	"time"

	"web-edge-agent/internal/agent/wire"
	"web-edge-agent/internal/pack"
)

func summaryPack(minutes uint64) func(*pack.RulePart, *pack.SitePart) {
	return func(_ *pack.RulePart, s *pack.SitePart) {
		if s.Thresholds == nil {
			s.Thresholds = map[string]uint64{}
		}
		s.Thresholds[ThresholdNoticeSummary] = minutes
	}
}

// With "notice-summary-minutes" set, a notice that needs no action is not
// sent on its own: it is counted, and one summary with the counts by state
// and by rule category goes out when the window ends. A case that waits for
// the operator is sent at once, as without the setting.
func TestNoticesThatNeedNoActionBecomeOneSummary(t *testing.T) {
	f := newFixture(t)
	f.addPack(5, summaryPack(60))
	writeQueue(t, f.cfg.Sites[0].HitQueue, 512, rejected(300, func(i int) string { return []string{"203.0.113.9", "198.51.100.7", "192.0.2.44"}[i%3] }))
	a := f.open()
	link := &captured{}
	connect(t, a, link, t0)
	a.PollHits(t0.Add(time.Minute))
	a.Flush(t0.Add(time.Minute))
	a.Flush(t0.Add(30 * time.Minute))
	if len(link.lines) != 0 {
		t.Fatalf("%d messages for 300 hits that needed no action, want none before the window ended", len(link.lines))
	}

	// A case that waits for the operator is not held back.
	urgent := needsHelp(t, a, t0.Add(31*time.Minute))
	a.Flush(t0.Add(31 * time.Minute))
	if n := link.notices(t); len(link.lines) != 1 || n[0].CaseID != urgent.ID || n[0].Status != "needs_help" {
		t.Fatalf("the case that needs the operator: %d messages", len(link.lines))
	}
	done := ackAll(t, a, link, 0, t0.Add(31*time.Minute))

	a.Flush(t0.Add(60*time.Minute + 59*time.Second))
	if len(link.lines) != 1 {
		t.Fatal("the summary was sent before its window ended")
	}
	a.Flush(t0.Add(61 * time.Minute))
	if len(link.lines) != 2 {
		t.Fatalf("%d messages after the window ended, want one summary more", len(link.lines))
	}
	s, ok := link.messages(t)[1].(wire.Summary)
	if !ok {
		t.Fatalf("second message is not a summary: %s", link.lines[1])
	}
	if s.Host != fixtureHost || s.Notices != 300 || s.First != t0.Add(time.Minute).Unix() || s.Last != t0.Add(time.Minute).Unix() {
		t.Fatalf("summary %+v", s)
	}
	if len(s.States) != 1 || s.States[0] != (wire.Count{Name: "contained", N: 300}) {
		t.Fatalf("summary states %+v", s.States)
	}
	if len(s.Categories) != 2 || s.Categories[0].N+s.Categories[1].N != 300 {
		t.Fatalf("summary categories %+v", s.Categories)
	}
	for _, l := range link.lines {
		if text := string(l); strings.Contains(text, "/private") || strings.Contains(text, "203.0.113.9") {
			t.Fatalf("a request path or a source is in a summary: %s", text)
		}
	}
	ackAll(t, a, link, done, t0.Add(61*time.Minute))

	// A window with nothing in it sends nothing.
	a.Flush(t0.Add(3 * time.Hour))
	if len(link.lines) != 2 || len(a.out.Entries) != 0 || a.out.Summary != nil {
		t.Fatalf("after the summary: %d messages, %d waiting", len(link.lines), len(a.out.Entries))
	}
}

// The open window is kept in the outbox file: an agent that starts again
// goes on counting in it. A pack without the setting ends the window, and
// what it counted is sent.
func TestSummaryWindowOutlivesARestartAndEndsWithTheSetting(t *testing.T) {
	f := newFixture(t)
	f.addPack(5, summaryPack(60))
	writeQueue(t, f.cfg.Sites[0].HitQueue, 64, rejected(10, oneSource))
	a := f.open()
	link := &captured{}
	connect(t, a, link, t0)
	a.PollHits(t0.Add(time.Minute))
	a.Flush(t0.Add(time.Minute))
	if a.out.Summary == nil || a.out.Summary.Notices != 10 {
		t.Fatalf("open window: %+v", a.out.Summary)
	}
	if err := a.Close(); err != nil {
		t.Fatal(err)
	}

	f.addPack(6, summaryPack(0))
	a = f.open()
	link = &captured{}
	connect(t, a, link, t0.Add(2*time.Minute))
	a.Flush(t0.Add(2 * time.Minute))
	var got *wire.Summary
	for _, m := range link.messages(t) {
		if s, ok := m.(wire.Summary); ok {
			got = &s
		}
	}
	if got == nil || got.Notices != 10 {
		t.Fatalf("the window the old pack opened was not sent: %d messages", len(link.lines))
	}
}
