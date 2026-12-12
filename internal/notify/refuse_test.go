package notify

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode/utf16"

	"web-edge-agent/internal/agent/wire"
	"web-edge-agent/internal/agent/wire/wiretest"
	"web-edge-agent/internal/telegram"
)

// refusing stands between the notifier and the recorded replies and answers
// sendMessage with a status of its own when status says so.
type refusing struct {
	next http.RoundTripper
	mu   sync.Mutex
	// status returns the status for a sendMessage body, or 0 to let the
	// call through to the recording.
	status func(body string) int
}

func (f *refusing) set(status func(body string) int) {
	f.mu.Lock()
	f.status = status
	f.mu.Unlock()
}

func (f *refusing) RoundTrip(req *http.Request) (*http.Response, error) {
	if strings.HasSuffix(req.URL.Path, "/sendMessage") {
		body, _ := io.ReadAll(req.Body)
		req.Body = io.NopCloser(bytes.NewReader(body))
		f.mu.Lock()
		status := f.status
		f.mu.Unlock()
		if status != nil {
			if code := status(string(body)); code != 0 {
				reply := []byte(`{"ok":false,"error_code":` + http.StatusText(code) + `}`)
				return &http.Response{StatusCode: code, Header: http.Header{}, Body: io.NopCloser(bytes.NewReader(reply)), Request: req}, nil
			}
		}
	}
	return f.next.RoundTrip(req)
}

// refusable returns a notifier whose sendMessage calls pass through f.
func refusable(t *testing.T, change func(*Config)) (*Notifier, *replay, *refusing, *safeLog) {
	t.Helper()
	f := &refusing{}
	log := &safeLog{}
	n, r, _ := newNotifier(t, func(c *Config) {
		f.next = c.HTTP.Transport
		c.HTTP = &http.Client{Transport: f}
		c.Log = log
		if change != nil {
			change(c)
		}
	})
	return n, r, f, log
}

// caseMessage reports whether a sendMessage body is the full notice of that
// case, and not the short notice that stands in for it.
func caseMessage(body, id string) bool {
	return strings.Contains(body, `"text":"case `+id+`\n`)
}

func queuedNotice(id, caseID uint64) []byte {
	m := notice()
	m.ID, m.CaseID = id, caseID
	line, _ := wire.EncodeNotice(m)
	return line
}

// Telegram answers 400 to the notice of case 1 and will never take it. The
// notice does not hold up the queue: the log names the case, a short fixed
// notice that names it is sent in its place, it is acknowledged, and the
// notice of case 2 behind it is sent and acknowledged.
func TestPermanentRefusalDoesNotBlockQueue(t *testing.T) {
	n, r, f, log := refusable(t, nil)
	f.set(func(body string) int {
		if caseMessage(body, "1") {
			return http.StatusBadRequest
		}
		return 0
	})
	a := runNotifier(t, n)
	a.next() // hello
	a.write(queuedNotice(11, 1))
	a.write(queuedNotice(12, 2))
	for _, want := range []uint64{11, 12} {
		if ack, ok := a.next().(wire.Ack); !ok || ack.ID != want {
			t.Fatalf("queue id %d was not acknowledged next; log:\n%s", want, log)
		}
	}
	sent := r.texts(t)
	if len(sent) != 2 || !strings.HasPrefix(sent[0], "notice not shown: case 1\nhost: web-fixture-01\n") || !strings.HasPrefix(sent[1], "case 2\n") {
		t.Fatalf("messages Telegram took: %q", sent)
	}
	if text := log.String(); !strings.Contains(text, "case 1: Telegram refused the message") || !strings.Contains(text, "status 400") ||
		strings.Contains(text, "case 2: Telegram refused") || strings.Contains(text, botFixture) {
		t.Fatalf("log:\n%s", text)
	}
	if n.BotState() != "" {
		t.Fatalf("one refused message set the bot state %q", n.BotState())
	}
	// The refused notice had buttons nobody was shown: none of them waits.
	if n.reg.Waiting() != 1 {
		t.Fatalf("%d buttons wait, want the one of case 2", n.reg.Waiting())
	}
}

// S-44: a notice the wire accepts but the composer cannot turn into a
// message (here an install button with no package named) does not hold up
// the queue: it is logged, the short notice stands in for it, it is
// acknowledged, and the notice behind it goes out. It does not wait for a
// reminder: no button of it was shown.
func TestUncomposableNoticeDoesNotBlockQueue(t *testing.T) {
	n, r, _, log := refusable(t, nil)
	a := runNotifier(t, n)
	a.next() // hello
	bad := notice()
	bad.ID, bad.CaseID, bad.Status, bad.Action, bad.Offer = 11, 1, "patching", "upgrade_package", []string{"approve_install"}
	line, err := wire.EncodeNotice(bad)
	if err != nil {
		t.Fatalf("the wire refuses the fixture: %v", err)
	}
	a.write(line)
	a.write(queuedNotice(12, 2))
	for _, want := range []uint64{11, 12} {
		if ack, ok := a.next().(wire.Ack); !ok || ack.ID != want {
			t.Fatalf("queue id %d was not acknowledged next; log:\n%s", want, log)
		}
	}
	sent := r.texts(t)
	if len(sent) != 2 || !strings.HasPrefix(sent[0], "notice not shown: case 1\nhost: web-fixture-01\n") ||
		!strings.Contains(sent[0], "could not be composed") || !strings.HasPrefix(sent[1], "case 2\n") {
		t.Fatalf("messages Telegram took: %q", sent)
	}
	if text := log.String(); !strings.Contains(text, "case 1: the message could not be composed") {
		t.Fatalf("log:\n%s", text)
	}
	if n.Waiting() != 0 || n.reg.Waiting() != 1 {
		t.Fatalf("%d cases wait for a reminder, %d buttons wait", n.Waiting(), n.reg.Waiting())
	}
}

// When Telegram refuses the short notice as well, the chat takes nothing
// from this bot (it was removed, or the chat id is wrong). Nothing is
// acknowledged then, so nothing is lost; the heartbeat report says so; and
// when the chat takes messages again the queue goes on.
func TestRefusingChatKeepsTheQueueAndIsReported(t *testing.T) {
	n, r, f, log := refusable(t, nil)
	f.set(func(string) int { return http.StatusForbidden })
	a := runNotifier(t, n)
	a.next() // hello
	a.write(queuedNotice(21, 1))
	deadline := time.Now().Add(10 * time.Second)
	for n.BotState() != wire.BotChatRefused {
		if time.Now().After(deadline) {
			t.Fatalf("the refusing chat was never noticed; log:\n%s", log)
		}
		time.Sleep(time.Millisecond)
	}
	if r.sent != 0 {
		t.Fatal("a message was taken by a chat that refuses")
	}
	// The chat takes messages again, from the next full notice on.
	back := false
	f.set(func(body string) int {
		if back = back || caseMessage(body, "1"); back {
			return 0
		}
		return http.StatusForbidden
	})
	if ack, ok := a.next().(wire.Ack); !ok || ack.ID != 21 {
		t.Fatal("the notice was not acknowledged once the chat took it")
	}
	if sent := r.texts(t); !strings.HasPrefix(sent[len(sent)-1], "case 1\n") || n.BotState() != "" {
		t.Fatalf("after the chat came back: bot state %q, last message %q", n.BotState(), sent[len(sent)-1])
	}
	if text := log.String(); strings.Count(text, "needs_help: Telegram refuses this bot's messages") != 1 || !strings.Contains(text, "the host's chat takes messages again") {
		t.Fatalf("log:\n%s", text)
	}
}

// A refused digest does not hold up the queue either.
func TestRefusedDigestIsReplaced(t *testing.T) {
	n, r, f, _ := refusable(t, nil)
	f.set(func(body string) int {
		if strings.Contains(body, `"text":"digest:`) {
			return http.StatusBadRequest
		}
		return 0
	})
	a := runNotifier(t, n)
	a.next()
	line, err := wire.EncodeDigest(wire.Digest{ID: 31, Host: "web-fixture-01", Source: "203.0.113.7", Cases: 3, Requests: 9,
		First: t0.Unix(), Last: t0.Unix() + 60, Categories: []wire.Count{{Name: "sqli", N: 3}}})
	if err != nil {
		t.Fatal(err)
	}
	a.write(line)
	if ack, ok := a.next().(wire.Ack); !ok || ack.ID != 31 {
		t.Fatal("the refused digest was not acknowledged")
	}
	if sent := r.texts(t); len(sent) != 1 || !strings.HasPrefix(sent[0], "notice not shown: digest for 203.0.113.7\n") {
		t.Fatalf("messages: %q", sent)
	}
}

// A notice whose text would be 6,000 characters is sent as one message of
// at most 4,096, which Telegram takes. Its beginning, the case and its
// fields, and its buttons are kept.
func TestLongNoticeIsTruncated(t *testing.T) {
	n, r, f, _ := refusable(t, nil)
	// As Telegram does: a text over the limit is refused whole.
	f.set(func(body string) int {
		var msg struct {
			Text string `json:"text"`
		}
		if json.Unmarshal([]byte(body), &msg) != nil || len(utf16.Encode([]rune(msg.Text))) > telegram.MaxText {
			return http.StatusBadRequest
		}
		return 0
	})
	m := notice()
	full := "case 1\nhost: " + m.Host + "\nrule: " + m.Rule + "\nunit: " + m.Unit + "\nstatus: " + m.Status + "\naction: " + m.Action + "\nsummary: "
	long := strings.Repeat("é", 6000-len([]rune(full)))
	if err := n.notice(context.Background(), m, summaryLabel+long, nil); err != nil {
		t.Fatal(err)
	}
	calls := r.to("sendMessage")
	if len(calls) != 1 {
		t.Fatalf("%d sendMessage calls, want one", len(calls))
	}
	var msg telegram.SendMessage
	if err := json.Unmarshal([]byte(calls[0].body), &msg); err != nil {
		t.Fatal(err)
	}
	units := len(utf16.Encode([]rune(msg.Text)))
	if units > telegram.MaxText || units < telegram.MaxText-2 {
		t.Fatalf("the message has %d characters, want at most %d and no shorter than needed", units, telegram.MaxText)
	}
	if !strings.HasPrefix(msg.Text, full+"ééé") || !strings.Contains(msg.Text[len(msg.Text)-80:], "[cut: ") || len(msg.Buttons()) != 1 {
		t.Fatalf("message begins %q, ends %q, %d buttons", msg.Text[:40], msg.Text[len(msg.Text)-80:], len(msg.Buttons()))
	}
	// A plain message is cut the same way.
	if err := n.plain(context.Background(), []string{"digest: hits already rejected", strings.Repeat("x", 6000)}); err != nil {
		t.Fatal(err)
	}
	if sent := r.texts(t); len(sent) != 2 || len(sent[1]) != telegram.MaxText {
		t.Fatalf("%d messages, the plain one of %d characters", len(sent), len(sent[len(sent)-1]))
	}
}

// 4,096 buttons wait and nobody tapped them. The notice of a new case is
// still sent, with its button: the oldest button made room. A tap on that
// oldest id is not accepted, and the reminder of its case, which still
// waits, issues a fresh one that is.
func TestPendingCapEvictsOldest(t *testing.T) {
	ctx := context.Background()
	// The real random source: the counting one of the fixtures repeats
	// after 255 buttons.
	n, r, clock, _, _ := reminding(t, func(c *Config) { c.Rand = nil })
	if err := n.Notice(ctx, needsHelp()); err != nil {
		t.Fatal(err)
	}
	button := func() string {
		t.Helper()
		calls := r.to("sendMessage")
		m := callbackData.FindStringSubmatch(calls[len(calls)-1].body)
		if m == nil {
			t.Fatalf("the last message has no button: %s", calls[len(calls)-1].body)
		}
		return m[1]
	}
	oldest := button()
	for n.reg.Waiting() < 4096 {
		if _, err := n.reg.Issue(telegram.Pending{Host: "web-fixture-01", CaseID: uint64(1000 + n.reg.Waiting()), Kind: telegram.Acknowledge}); err != nil {
			t.Fatal(err)
		}
	}
	if err := n.Notice(ctx, approval()); err != nil {
		t.Fatalf("the notice of a new case was refused for buttons nobody tapped: %v", err)
	}
	if newest := button(); newest == oldest || n.reg.Waiting() != 4096 {
		t.Fatalf("%d buttons wait after the new notice", n.reg.Waiting())
	}
	tapOn := func(id string, update string) []wire.Tap {
		t.Helper()
		reply := bytes.ReplaceAll(fixture(t, "updates_button.json"), []byte(recordedButton), []byte(id))
		reply = bytes.ReplaceAll(reply, []byte(`"update_id":70`), []byte(`"update_id":`+update))
		r.updates = [][]byte{reply}
		return poll(t, n)
	}
	if taps := tapOn(oldest, "71"); len(taps) != 0 {
		t.Fatalf("the button that made room was accepted: %+v", taps)
	}
	if n.Waiting() != 2 {
		t.Fatalf("%d cases wait, want both", n.Waiting())
	}
	clock.at(15 * time.Minute)
	next := taker(t, r)
	next()
	n.Remind(ctx)
	got := next()
	if len(got) != 2 || !strings.Contains(got[0].Text, "\ncase 5\n") || got[0].Buttons != 1 {
		t.Fatalf("reminders: %+v, want the two cases that wait, case 5 first", got)
	}
	var fresh string
	for _, c := range r.to("sendMessage") {
		if strings.Contains(c.body, `reminder: no operator tap for 15m\ncase 5\n`) {
			fresh = callbackData.FindStringSubmatch(c.body)[1]
		}
	}
	if fresh == "" || fresh == oldest {
		t.Fatalf("the reminder of case 5 carries the button %q, the old one was %q", fresh, oldest)
	}
	if taps := tapOn(fresh, "72"); len(taps) != 1 || taps[0].CaseID != 5 || taps[0].Button != "acknowledge" {
		t.Fatalf("the fresh button of the reminder: %+v", taps)
	}
}

// Telegram answers 401 to sendMessage: the bot token was revoked. The
// notice is not acknowledged, the state is set, and the heartbeat report
// carries it to the fleet watcher, which alerts through its own bot. A call
// Telegram accepts ends the state.
func TestRevokedTokenIsReported(t *testing.T) {
	fl := newFleet(t)
	f := &refusing{}
	n, r, log := fl.watched(t, t.TempDir(), fl.token(fleetHost), func(c *Config) {
		f.next = c.HTTP.Transport
		c.HTTP = &http.Client{Transport: f}
	})
	ctx := context.Background()
	hb := wiretest.Heartbeat(fleetHost)
	if !n.report(ctx, &hb) || fl.row(fleetHost).Entry.Bot != "" {
		t.Fatalf("heartbeat not taken, or a bot state before any refusal; log:\n%s", log)
	}
	f.set(func(string) int { return http.StatusUnauthorized })
	if err := n.Notice(ctx, notice()); err == nil || !tokenRejected(err) || refused(err) {
		t.Fatalf("a notice Telegram answered 401: %v", err)
	}
	if n.BotState() != wire.BotTokenRejected || r.sent != 0 {
		t.Fatalf("bot state %q, %d messages taken", n.BotState(), r.sent)
	}
	if !n.report(ctx, &hb) {
		t.Fatalf("heartbeat not taken; log:\n%s", log)
	}
	if row := fl.row(fleetHost); row.Entry.Bot != wire.BotTokenRejected {
		t.Fatalf("the heartbeat report did not carry the state: %+v", row.Entry)
	}
	alerts := fl.alerts.all()
	if len(alerts) != 1 || !strings.Contains(alerts[0], "host "+fleetHost+": Telegram rejects its bot token") {
		t.Fatalf("watcher alerts: %q", alerts)
	}
	if text := log.String(); strings.Count(text, "needs_help: Telegram rejects this host's bot token") != 1 || strings.Contains(text, botFixture) {
		t.Fatalf("log:\n%s", text)
	}
	// The token is accepted again.
	f.set(nil)
	if err := n.Notice(ctx, notice()); err != nil {
		t.Fatal(err)
	}
	if !n.report(ctx, &hb) || n.BotState() != "" || fl.row(fleetHost).Entry.Bot != "" {
		t.Fatalf("the state did not end: %q", n.BotState())
	}
	if alerts := fl.alerts.all(); len(alerts) != 2 || !strings.Contains(alerts[1], "accepts its bot token again") {
		t.Fatalf("watcher alerts: %q", alerts)
	}
}
