package agent

import (
	"bytes"
	"context"
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"web-edge-agent/internal/agent/wire"
	cases "web-edge-agent/internal/case"
)

// rejected returns n recorded hits the front door already rejected, each
// with its own rule id in one of two rule categories. source names the
// source of hit i.
func rejected(n int, source func(i int) string) []hitLine {
	lines := make([]hitLine, n)
	for i := range lines {
		category := []string{"sqli", "traversal"}[i%2]
		lines[i] = hitLine{At: i % 50, Source: source(i), Rule: fmt.Sprintf("%s.fixture-%03d", category, i), Action: "reject",
			Flags: 1, Path: "/private/report"}
	}
	return lines
}

func oneSource(int) string { return "203.0.113.9" }

// ackAll acknowledges every message the agent wrote to link from line from
// on, as the notifier does once Telegram took each, and returns the number
// of lines written so far.
func ackAll(t *testing.T, a *Agent, link *captured, from int, now time.Time) int {
	t.Helper()
	for from < len(link.lines) {
		var id uint64
		switch m := link.messages(t)[from].(type) {
		case wire.Notice:
			id = m.ID
		case wire.Digest:
			id = m.ID
		case wire.Backlog:
			id = m.ID
		case wire.Summary:
			id = m.ID
		}
		ack, err := wire.EncodeAck(id)
		if err != nil {
			t.Fatalf("line %d has no queue id: %s", from, link.lines[from])
		}
		a.HandleLine(context.Background(), bytes.TrimSpace(ack), now)
		from++
	}
	return from
}

func needsHelp(t *testing.T, a *Agent, now time.Time) cases.Case {
	t.Helper()
	c, err := a.book.Open(cases.Spec{Rule: "fixture_needs_help", Action: cases.AlertOnly, State: cases.NeedsHelp,
		Reason: "A fixture case that waits for the operator."}, now)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// A burst of 100 hits the front door already rejected, all from one source:
// the first has its own notice, the other 99 are one digest when the window
// ends. The digest has the host, the source, the counts per rule category,
// the first and last time and the requests rejected, and no request path.
func TestBurstFromOneSourceIsOneDigest(t *testing.T) {
	f := newFixture(t)
	f.addPack(5, nil)
	hits := rejected(100, oneSource)
	hits[10].Count = 3
	writeQueue(t, f.cfg.Sites[0].HitQueue, 256, hits)
	a := f.open()
	link := &captured{}
	connect(t, a, link, t0)
	a.PollHits(t0.Add(time.Minute))
	if n := len(a.Book().List()); n != 100 {
		t.Fatalf("%d cases, want 100", n)
	}
	a.Flush(t0.Add(time.Minute))
	a.Flush(t0.Add(2 * time.Minute))
	if len(link.lines) != 1 {
		t.Fatalf("%d messages for the burst before the window ended, want the first case only", len(link.lines))
	}
	first, ok := link.messages(t)[0].(wire.Notice)
	if !ok || first.Rule != "sqli.fixture-000" || first.Status != "contained" || first.Action != "reject" || len(first.Offer) != 1 {
		t.Fatalf("first message: %+v", link.messages(t)[0])
	}
	done := ackAll(t, a, link, 0, t0.Add(2*time.Minute))

	a.Flush(t0.Add(10*time.Minute + 59*time.Second))
	if len(link.lines) != 1 {
		t.Fatal("the digest was sent before its window ended")
	}
	a.Flush(t0.Add(11 * time.Minute))
	if len(link.lines) != 2 {
		t.Fatalf("%d messages after the window ended, want the first case and one digest", len(link.lines))
	}
	d, ok := link.messages(t)[1].(wire.Digest)
	if !ok {
		t.Fatalf("second message is not a digest: %s", link.lines[1])
	}
	if d.Host != fixtureHost || d.Source != "203.0.113.9" || d.Cases != 99 || d.Requests != 101 ||
		d.First != t0.Unix() || d.Last != t0.Add(49*time.Second).Unix() {
		t.Fatalf("digest %+v", d)
	}
	if len(d.Categories) != 2 || d.Categories[0] != (wire.Count{Name: "traversal", N: 50}) || d.Categories[1] != (wire.Count{Name: "sqli", N: 49}) {
		t.Fatalf("digest categories %+v", d.Categories)
	}
	for _, l := range link.lines {
		if text := string(l); strings.Contains(text, "/private") || strings.Contains(text, "alice") || strings.Contains(text, "evidence") {
			t.Fatalf("a request path or evidence left the agent: %s", text)
		}
	}
	ackAll(t, a, link, done, t0.Add(11*time.Minute))
	a.Flush(t0.Add(30 * time.Minute))
	if len(link.lines) != 2 || len(a.out.Entries) != 0 || len(a.out.Sources) != 0 {
		t.Fatalf("after the digest: %d messages, %d waiting, %d open windows", len(link.lines), len(a.out.Entries), len(a.out.Sources))
	}

	// A later hit from the same source starts a new window: its own notice.
	writeQueue(t, f.cfg.Sites[0].HitQueue, 256, []hitLine{{At: 1900, Source: "203.0.113.9", Rule: "sqli.fixture-later", Action: "reject", Flags: 1}})
	a.PollHits(t0.Add(32 * time.Minute))
	a.Flush(t0.Add(32 * time.Minute))
	if n := link.notices(t); len(link.lines) != 3 || n[len(n)-1].Rule != "sqli.fixture-later" {
		t.Fatalf("the first hit of a new window: %d messages", len(link.lines))
	}
}

// A needs_help case is sent at once, before the notices that wait, and is
// never dropped. When the queue is full the oldest contained notices are
// dropped and counted.
func TestNeedsHelpIsSentFirstAndNeverDropped(t *testing.T) {
	f := newFixture(t)
	f.addPack(5, nil)
	const sources = maxOutbox + 88
	writeQueue(t, f.cfg.Sites[0].HitQueue, 1024, rejected(sources, func(i int) string { return fmt.Sprintf("10.0.%d.%d", i/250, i%250+1) }))
	a := f.open()
	link := &captured{}
	connect(t, a, link, t0)
	a.PollHits(t0.Add(time.Minute))
	help := needsHelp(t, a, t0.Add(time.Minute))
	a.Flush(t0.Add(time.Minute))

	if len(link.lines) != sendWindow {
		t.Fatalf("%d messages are with the notifier unacknowledged, want %d", len(link.lines), sendWindow)
	}
	if n, ok := link.messages(t)[0].(wire.Notice); !ok || n.CaseID != help.ID || n.Status != "needs_help" {
		t.Fatalf("the first message is not the needs_help case: %s", link.lines[0])
	}
	if a.out.Dropped != sources+1-maxOutbox || len(a.out.Entries) != maxOutbox {
		t.Fatalf("dropped %d, %d waiting; want %d dropped and a full queue", a.out.Dropped, len(a.out.Entries), sources+1-maxOutbox)
	}
	kept := false
	for _, e := range a.out.Entries {
		kept = kept || e.Urgent && e.Notice.CaseID == help.ID
		if e.Kind == kindCase && e.Notice.Rule == "sqli.fixture-000" {
			t.Fatal("the oldest contained notice was kept while later ones were dropped")
		}
	}
	if !kept {
		t.Fatal("the needs_help notice was dropped")
	}
	if !strings.Contains(f.host.log.String(), "notices dropped") {
		t.Fatalf("the drop was not logged: %s", f.host.log.String())
	}
	if err := a.Save(); err != nil {
		t.Fatal(err)
	}
	var status bytes.Buffer
	if err := Status(f.dir, &status, t0); err != nil || !strings.Contains(status.String(), fmt.Sprintf("notices dropped: %d", sources+1-maxOutbox)) ||
		!strings.Contains(status.String(), fmt.Sprintf("notices waiting: %d", maxOutbox)) {
		t.Fatalf("status: %v\n%s", err, status.String())
	}
	// Each ack lets one more message out; nothing leaves the queue without
	// one.
	for i := 0; i < sendWindow; i++ {
		ack, _ := wire.EncodeAck(link.messages(t)[i].(wire.Notice).ID)
		a.HandleLine(context.Background(), bytes.TrimSpace(ack), t0.Add(time.Minute))
	}
	if len(a.out.Entries) != maxOutbox-sendWindow || len(link.lines) != 2*sendWindow {
		t.Fatalf("after %d acks: %d waiting, %d messages written", sendWindow, len(a.out.Entries), len(link.lines))
	}
}

// A notice the notifier did not acknowledge is on disk. After a restart of
// the agent it is sent again, and it leaves the queue only on its ack. A
// notifier with no bot token is sent nothing and the notice keeps waiting.
func TestUndeliveredNoticesSurviveRestart(t *testing.T) {
	f := newFixture(t)
	f.addPack(5, nil)
	writeQueue(t, f.cfg.Sites[0].HitQueue, 64, recordedHits(t)[5:6]) // one origin.foreign hit
	a := f.open()
	link := &captured{}
	connect(t, a, link, t0)
	a.PollHits(t0)
	a.Flush(t0)
	if len(link.lines) != 1 {
		t.Fatalf("%d messages, want 1", len(link.lines))
	}
	sent := link.notices(t)[0]
	a.Flush(t0.Add(time.Second))
	if len(link.lines) != 1 {
		t.Fatal("an unacknowledged notice was written twice to the same connection")
	}
	if err := a.Close(); err != nil {
		t.Fatal(err)
	}
	onDisk := &outbox{}
	if ok, err := readJSON(filepath.Join(f.dir, FileOutbox), onDisk); !ok || err != nil || len(onDisk.Entries) != 1 || onDisk.Entries[0].ID != sent.ID {
		t.Fatalf("the undelivered notice is not on disk: %v %+v", err, onDisk.Entries)
	}

	b := f.open()
	silent := &captured{}
	b.SetLink(silent)
	hello, _ := wire.EncodeHello(false)
	b.HandleLine(context.Background(), bytes.TrimSpace(hello), t0.Add(time.Minute))
	b.Flush(t0.Add(time.Minute))
	if len(silent.lines) != 0 || len(b.out.Entries) != 1 {
		t.Fatalf("a notifier with no bot token was sent %d messages; %d waiting", len(silent.lines), len(b.out.Entries))
	}
	again := &captured{}
	connect(t, b, again, t0.Add(2*time.Minute))
	b.Flush(t0.Add(2 * time.Minute))
	if len(again.lines) != 1 {
		t.Fatalf("%d messages after the restart, want the undelivered one", len(again.lines))
	}
	if got := again.notices(t)[0]; got.ID != sent.ID || got.CaseID != sent.CaseID || got.Rule != "origin.foreign" || len(got.Offer) != 1 {
		t.Fatalf("after the restart the notice is %+v, was %+v", got, sent)
	}
	ackAll(t, b, again, 0, t0.Add(2*time.Minute))
	b.Flush(t0.Add(3 * time.Minute))
	if err := b.Save(); err != nil {
		t.Fatal(err)
	}
	onDisk = &outbox{}
	if _, err := readJSON(filepath.Join(f.dir, FileOutbox), onDisk); err != nil || len(onDisk.Entries) != 0 || len(again.lines) != 1 {
		t.Fatalf("after the ack: %v, %d on disk, %d messages", err, len(onDisk.Entries), len(again.lines))
	}
	if b.Dropped != 0 {
		t.Fatalf("%d lines of the protocol were dropped", b.Dropped)
	}
}

// Cases that existed before a notifier with a bot token first connected are
// one backlog summary with counts by state and by rule category, not one
// message each. A needs_help case still gets its own message, first.
func TestBacklogAtFirstConnectIsOneSummary(t *testing.T) {
	f := newFixture(t)
	f.addPack(5, nil)
	hits := rejected(30, func(i int) string { return fmt.Sprintf("198.51.100.%d", i%3+1) })
	hits = append(hits, hitLine{At: 55, Source: "192.0.2.44", Rule: "origin.foreign", Action: "alert_only", Flags: 1, Path: "/private/report"})
	writeQueue(t, f.cfg.Sites[0].HitQueue, 64, hits)
	a := f.open()
	a.PollHits(t0.Add(time.Minute))
	help := needsHelp(t, a, t0.Add(time.Minute))
	a.Flush(t0.Add(time.Minute)) // no notifier yet: everything waits on disk
	if err := a.Save(); err != nil {
		t.Fatal(err)
	}

	link := &captured{}
	connect(t, a, link, t0.Add(2*time.Minute))
	a.Flush(t0.Add(2 * time.Minute))
	if len(link.lines) != 2 {
		t.Fatalf("%d messages at the first connect, want the needs_help case and one summary", len(link.lines))
	}
	if n, ok := link.messages(t)[0].(wire.Notice); !ok || n.CaseID != help.ID || n.Status != "needs_help" {
		t.Fatalf("first message: %s", link.lines[0])
	}
	b, ok := link.messages(t)[1].(wire.Backlog)
	if !ok || b.Host != fixtureHost || b.Cases != 31 {
		t.Fatalf("second message: %s", link.lines[1])
	}
	if len(b.States) != 2 || b.States[0] != (wire.Count{Name: "contained", N: 30}) || b.States[1] != (wire.Count{Name: "open", N: 1}) {
		t.Fatalf("backlog states %+v", b.States)
	}
	want := map[string]uint64{"sqli": 15, "traversal": 15, "origin": 1}
	for _, c := range b.Categories {
		if want[c.Name] != c.N {
			t.Fatalf("backlog categories %+v", b.Categories)
		}
		delete(want, c.Name)
	}
	if len(want) != 0 {
		t.Fatalf("backlog categories %+v", b.Categories)
	}
	if strings.Contains(string(link.lines[1]), "/private") || strings.Contains(string(link.lines[1]), "198.51.100") {
		t.Fatalf("the summary carries more than counts: %s", link.lines[1])
	}
	ackAll(t, a, link, 0, t0.Add(2*time.Minute))
	// Nothing of the backlog follows: no digest and no notice per case.
	a.Flush(t0.Add(30 * time.Minute))
	if len(link.lines) != 2 || len(a.out.Entries) != 0 {
		t.Fatalf("%d messages and %d waiting after the summary", len(link.lines), len(a.out.Entries))
	}
	// A notifier that reconnects is not sent the backlog again.
	second := &captured{}
	connect(t, a, second, t0.Add(40*time.Minute))
	a.Flush(t0.Add(40 * time.Minute))
	for _, m := range second.messages(t) {
		if n, ok := m.(wire.Notice); !ok || n.CaseID != help.ID {
			t.Fatalf("a reconnect was sent more than the needs_help case: %+v", m)
		}
	}
}

// With its heartbeat the agent sends the notifier the ids of the cases that
// are still open in its book, so the notifier's reminders follow the book
// after a reset. A resolved case is not on the list.
func TestHeartbeatCarriesTheOpenList(t *testing.T) {
	f := newFixture(t)
	f.addPack(5, nil)
	a := f.open()
	link := &captured{}
	connect(t, a, link, t0)
	help := needsHelp(t, a, t0)
	done := needsHelp(t, a, t0)
	if _, err := a.book.Move(done.ID, cases.Resolved, cases.CauseOperatorActed, t0); err != nil {
		t.Fatal(err)
	}
	a.beat(t0)
	var open *wire.Open
	for _, m := range link.messages(t) {
		if o, ok := m.(wire.Open); ok {
			open = &o
		}
	}
	if open == nil || open.Host != f.cfg.Host || len(open.Cases) != 1 || open.Cases[0] != help.ID {
		t.Fatalf("open list %+v, want case %d only", open, help.ID)
	}
}

// S-25: a case whose path or detail holds a control byte, a bidi override
// or a line separator still reaches the notifier, with those runes written
// out visibly, so a file cannot silence its own alert or disguise its name.
func TestNoticeShowsUnprintableFileNameVisibly(t *testing.T) {
	f := newFixture(t)
	f.addPack(5, nil)
	a := f.open()
	link := &captured{}
	connect(t, a, link, t0)
	c := needsHelp(t, a, t0)
	x := a.extra(c.ID)
	x.Path = "uploads/a\x01b\u202egnp.php\xff"
	x.Detail = "line one\u2028line two\u0085"
	a.Flush(t0)
	var got *wire.Notice
	for _, m := range link.messages(t) {
		if n, ok := m.(wire.Notice); ok && n.CaseID == c.ID {
			got = &n
		}
	}
	if got == nil {
		t.Fatalf("no notice for the case; log: %s", f.host.log.String())
	}
	if want := `uploads/a\x01b\u202egnp.php\xff`; got.Path != want {
		t.Fatalf("path %q, want %q", got.Path, want)
	}
	if want := `line one\u2028line two\u0085`; got.Detail != want {
		t.Fatalf("detail %q, want %q", got.Detail, want)
	}
}
