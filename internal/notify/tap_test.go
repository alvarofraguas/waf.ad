package notify

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"web-edge-agent/internal/agent/wire"
)

// lastAnswer returns the body of the last answerCallbackQuery call.
func lastAnswer(t *testing.T, r *replay) string {
	t.Helper()
	calls := r.to("answerCallbackQuery")
	if len(calls) == 0 {
		t.Fatal("the tap was not answered")
	}
	return calls[len(calls)-1].body
}

func waitFor(t *testing.T, what string, ok func() bool) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for !ok() {
		if time.Now().After(deadline) {
			t.Fatal(what)
		}
		time.Sleep(time.Millisecond)
	}
}

func (n *Notifier) holding() int {
	n.linkMu.Lock()
	defer n.linkMu.Unlock()
	return len(n.held)
}

// The connection to the agent drops after the tap was polled and before its
// line is written. The tap is not gone: the case keeps waiting, the operator
// is told the tap is kept, and on the next connection the agent receives the
// tap, once. Its "tapped" ends the wait; nothing is sent again after it.
func TestTapSurvivesAgentRestart(t *testing.T) {
	ctx := context.Background()
	log := &safeLog{}
	n, r, _ := newNotifier(t, func(c *Config) { c.Log = log })
	r.updates = [][]byte{fixture(t, "updates_button.json")}
	m := needsHelp()
	m.CaseID = 1
	if err := n.Notice(ctx, m); err != nil {
		t.Fatal(err)
	}
	// The first connection: its write fails, as on a socket the agent
	// closed when it restarted.
	gen := n.attach(func([]byte) error { return errors.New("broken pipe") })
	handed, err := n.Poll(ctx)
	if err != nil || len(handed) != 0 {
		t.Fatalf("a tap was handed to a connection that is gone: %q, %v", handed, err)
	}
	n.detach(gen)
	if n.holding() != 1 || n.Waiting() != 1 {
		t.Fatalf("%d taps kept and %d cases waiting, want 1 and 1", n.holding(), n.Waiting())
	}
	if body := lastAnswer(t, r); !strings.Contains(body, `"callback_query_id":"cb-20"`) || !strings.Contains(body, tapKept) {
		t.Fatalf("answer to the tap: %s", body)
	}

	// The agent is back.
	a := runNotifier(t, n)
	if h, ok := a.next().(wire.Hello); !ok || !h.Sending {
		t.Fatal("no hello on the new connection")
	}
	tap, ok := a.next().(wire.Tap)
	if !ok || tap.CaseID != 1 || tap.Button != "acknowledge" || tap.ID == 0 {
		t.Fatalf("the agent did not receive the kept tap after the hello: %+v", tap)
	}
	if n.Waiting() != 1 {
		t.Fatal("the case stopped waiting before the agent confirmed the tap")
	}
	tapped, err := wire.EncodeTapped(tap.ID, tap.CaseID)
	if err != nil {
		t.Fatal(err)
	}
	a.write(tapped)
	waitFor(t, "the agent's confirmation did not end the wait", func() bool { return n.Waiting() == 0 && n.holding() == 0 })

	// Once: the next line the agent reads is the ack of a notice, not the
	// tap again, and a later connection gets no tap either.
	a.write(queuedNotice(41, 2))
	if ack, ok := a.next().(wire.Ack); !ok || ack.ID != 41 {
		t.Fatal("the line after the tap is not the ack of the next notice")
	}
	a.cancel()
	<-a.done
	a.done <- nil // for the cleanup of this connection
	b := runNotifier(t, n)
	b.next() // hello
	b.write(queuedNotice(42, 3))
	if ack, ok := b.next().(wire.Ack); !ok || ack.ID != 42 {
		t.Fatal("a confirmed tap was sent again on a later connection")
	}
	if text := log.String(); !strings.Contains(text, "case 1: the tap could not be written to the agent") || !strings.Contains(text, "case 1: the tap the agent had not confirmed was sent again") {
		t.Fatalf("log:\n%s", text)
	}
}

// A tap arrives while no agent is connected. It is not applied and not
// spent: the case still waits for its reminder, the answer to the tap is
// the fixed text that asks to tap again, and the same button counts when
// the agent is back.
func TestTapWhileAgentDown(t *testing.T) {
	ctx := context.Background()
	n, r, clock, _, log := reminding(t, nil)
	r.updates = [][]byte{fixture(t, "updates_button.json")}
	m := needsHelp()
	m.CaseID = 1
	if err := n.Notice(ctx, m); err != nil {
		t.Fatal(err)
	}
	taps, err := n.Poll(ctx)
	if err != nil || len(taps) != 0 {
		t.Fatalf("a tap was handed over with no agent connected: %q, %v", taps, err)
	}
	if n.Waiting() != 1 || n.holding() != 0 {
		t.Fatalf("%d cases wait and %d taps are kept, want 1 and 0", n.Waiting(), n.holding())
	}
	answers := r.to("answerCallbackQuery")
	if len(answers) != 1 || !strings.Contains(answers[0].body, `"callback_query_id":"cb-20"`) ||
		!strings.Contains(answers[0].body, `"text":"`+tapNotApplied+`"`) || !strings.Contains(answers[0].body, `"show_alert":true`) {
		t.Fatalf("answers to the tap: %+v", answers)
	}
	if !strings.Contains(log.String(), "case 1: a tap arrived while the agent is not connected") {
		t.Fatalf("log:\n%s", log)
	}
	// The reminder still comes.
	next := taker(t, r)
	next()
	clock.at(15 * time.Minute)
	n.Remind(ctx)
	if got := next(); len(got) != 1 || !strings.HasPrefix(got[0].Text, "reminder: no operator tap for 15m\ncase 1\n") {
		t.Fatalf("reminder after the tap that was not applied: %+v", got)
	}

	// The agent is back and the operator taps the same button again, on a
	// notifier that did not send a reminder in between.
	n, r, _, _, _ = reminding(t, nil)
	r.updates = [][]byte{fixture(t, "updates_button.json")}
	if err := n.Notice(ctx, m); err != nil {
		t.Fatal(err)
	}
	if taps, _ := n.Poll(ctx); len(taps) != 0 {
		t.Fatal("a tap was handed over with no agent connected")
	}
	r.updates = [][]byte{bytes.ReplaceAll(fixture(t, "updates_button.json"), []byte(`"update_id":70`), []byte(`"update_id":71`))}
	if again := poll(t, n); len(again) != 1 || again[0].CaseID != 1 || again[0].Button != "acknowledge" {
		t.Fatalf("the second tap on the same button, with the agent back: %+v", again)
	}
	if body := lastAnswer(t, r); strings.Contains(body, "text") {
		t.Fatalf("a tap that was handed over was answered with a text: %s", body)
	}
}

// A tap the agent never confirms is not kept for ever: an approval is not
// applied by a connection that comes back long after it was given. The case
// still waits, so its reminder asks again.
func TestUnconfirmedTapIsGivenUp(t *testing.T) {
	ctx := context.Background()
	n, r, clock, _, log := reminding(t, nil)
	r.updates = [][]byte{fixture(t, "updates_button.json")}
	m := needsHelp()
	m.CaseID = 1
	if err := n.Notice(ctx, m); err != nil {
		t.Fatal(err)
	}
	gen := n.attach(func([]byte) error { return errors.New("broken pipe") })
	n.Poll(ctx)
	n.detach(gen)
	if n.holding() != 1 {
		t.Fatal("the tap was not kept")
	}
	clock.at(tapKeep + time.Minute)
	var lines [][]byte
	n.detach(n.attach(func(line []byte) error { lines = append(lines, line); return nil }))
	if len(lines) != 0 || n.holding() != 0 || n.Waiting() != 1 {
		t.Fatalf("%d lines sent, %d taps kept, %d cases waiting", len(lines), n.holding(), n.Waiting())
	}
	if !strings.Contains(log.String(), "case 1: a tap the agent did not confirm within 10m is given up") {
		t.Fatalf("log:\n%s", log)
	}
}

// The agent's confirmation ends the wait the operator tapped on. When the
// case has had a new notice since, which waits for another tap, that wait
// is kept.
func TestConfirmationEndsOnlyTheWaitThatWasTapped(t *testing.T) {
	ctx := context.Background()
	n, r, _, _, _ := reminding(t, nil)
	r.updates = [][]byte{fixture(t, "updates_button.json")}
	m := needsHelp()
	m.CaseID = 1
	if err := n.Notice(ctx, m); err != nil {
		t.Fatal(err)
	}
	taps := poll(t, n)
	if len(taps) != 1 {
		t.Fatalf("taps %+v", taps)
	}
	// The case moved on and asks for an approval before the confirmation
	// of the first tap is read.
	m.Status, m.Action, m.Item, m.Offer = "patching", "upgrade_package", "nginx", []string{"approve_install"}
	if err := n.Notice(ctx, m); err != nil {
		t.Fatal(err)
	}
	n.confirmed(taps[0].ID)
	if n.Waiting() != 1 || n.holding() != 0 {
		t.Fatalf("%d cases wait and %d taps are kept, want the new wait and no tap", n.Waiting(), n.holding())
	}
}
