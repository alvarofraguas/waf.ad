package notify

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"web-edge-agent/internal/agent/wire"
)

const escalationChat = int64(-7001)

// moving is a clock the test sets. Nothing in these tests sleeps.
type moving struct {
	mu  sync.Mutex
	now time.Time
}

func (m *moving) Now() time.Time {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.now
}

// at sets the clock to d after the start.
func (m *moving) at(d time.Duration) {
	m.mu.Lock()
	m.now = t0.Add(d)
	m.mu.Unlock()
}

// gate stands between the notifier and the recorded replies. It can answer
// getUpdates with the recorded 409, fail sendMessage, or hold sendMessage
// back until the test lets it go.
type gate struct {
	next http.RoundTripper
	mu   sync.Mutex
	// conflict holds the recorded 409 reply while another poller has the bot.
	conflict []byte
	failSend bool
	hold     chan struct{}
}

func (g *gate) set(change func(*gate)) {
	g.mu.Lock()
	change(g)
	g.mu.Unlock()
}

func (g *gate) RoundTrip(req *http.Request) (*http.Response, error) {
	g.mu.Lock()
	conflict, failSend, hold := g.conflict, g.failSend, g.hold
	g.mu.Unlock()
	answer := func(status int, body []byte) (*http.Response, error) {
		return &http.Response{StatusCode: status, Header: http.Header{}, Body: io.NopCloser(bytes.NewReader(body)), Request: req}, nil
	}
	switch {
	case strings.HasSuffix(req.URL.Path, "/getUpdates") && conflict != nil:
		return answer(http.StatusConflict, conflict)
	case strings.HasSuffix(req.URL.Path, "/sendMessage") && failSend:
		return answer(http.StatusBadGateway, []byte("bad gateway"))
	case strings.HasSuffix(req.URL.Path, "/sendMessage") && hold != nil:
		select {
		case <-hold:
		case <-req.Context().Done():
			return nil, req.Context().Err()
		}
	}
	return g.next.RoundTrip(req)
}

// reminding returns a notifier with a clock the test sets, an escalation
// chat, and a gate in front of the recorded replies.
func reminding(t *testing.T, change func(*Config)) (*Notifier, *replay, *moving, *gate, *bytes.Buffer) {
	t.Helper()
	clock := &moving{now: t0}
	g := &gate{}
	n, r, log := newNotifier(t, func(c *Config) {
		c.Now = clock.Now
		c.EscalationChat = escalationChat
		g.next = c.HTTP.Transport
		c.HTTP = &http.Client{Transport: g}
		if change != nil {
			change(c)
		}
	})
	return n, r, clock, g, log
}

type sent struct {
	Chat    int64
	Text    string
	Buttons int
}

// taker returns a function that gives the messages sent since its last call.
func taker(t *testing.T, r *replay) func() []sent {
	seen := 0
	return func() []sent {
		t.Helper()
		calls := r.to("sendMessage")
		var out []sent
		for _, c := range calls[seen:] {
			var msg struct {
				ChatID      int64  `json:"chat_id"`
				Text        string `json:"text"`
				ReplyMarkup struct {
					Rows [][]json.RawMessage `json:"inline_keyboard"`
				} `json:"reply_markup"`
			}
			if err := json.Unmarshal([]byte(c.body), &msg); err != nil {
				t.Fatal(err)
			}
			out = append(out, sent{msg.ChatID, msg.Text, len(msg.ReplyMarkup.Rows)})
		}
		seen = len(calls)
		return out
	}
}

func needsHelp() wire.Notice {
	return wire.Notice{CaseID: 5, Host: "web-fixture-01", Rule: "exec-feed-missing", Status: "needs_help", Action: "alert_only",
		Offer: []string{"acknowledge"}}
}

func approval() wire.Notice {
	return wire.Notice{CaseID: 6, Host: "web-fixture-01", Rule: "version-nginx", Unit: "nginx.service", Status: "patching",
		Action: "upgrade_package", Item: "nginx", Offer: []string{"approve_install"}}
}

// A needs_help case with no tap is sent again after 15 minutes and then
// every hour. After the escalation delay, one hour by default, it is also
// sent to the escalation chat: once when the delay ends and then with every
// reminder. Nothing is sent between those times.
func TestReminderAndEscalationTiming(t *testing.T) {
	n, r, clock, _, _ := reminding(t, nil)
	next := taker(t, r)
	ctx := context.Background()
	if err := n.Notice(ctx, needsHelp()); err != nil {
		t.Fatal(err)
	}
	if first := next(); len(first) != 1 || first[0].Chat != chat || strings.Contains(first[0].Text, "reminder") {
		t.Fatalf("first notice: %+v", first)
	}
	quiet := func(d time.Duration) {
		t.Helper()
		clock.at(d)
		n.Remind(ctx)
		if got := next(); len(got) != 0 {
			t.Fatalf("at %s: sent %+v, want nothing", d, got)
		}
	}
	reminder := func(d time.Duration, waited string, escalated bool) {
		t.Helper()
		clock.at(d)
		n.Remind(ctx)
		got := next()
		want := 1
		if escalated {
			want = 2
		}
		if len(got) != want {
			t.Fatalf("at %s: %d messages, want %d: %+v", d, len(got), want, got)
		}
		if got[0].Chat != chat || got[0].Buttons != 1 ||
			!strings.HasPrefix(got[0].Text, "reminder: no operator tap for "+waited+"\ncase 5\nhost: web-fixture-01\nrule: exec-feed-missing\n") ||
			!strings.Contains(got[0].Text, "status: needs_help") {
			t.Fatalf("at %s: reminder %+v", d, got[0])
		}
		if escalated && (got[1].Chat != escalationChat || got[1].Buttons != 0 ||
			!strings.HasPrefix(got[1].Text, "escalation: no operator tap for "+waited+"\ncase 5\nhost: web-fixture-01\n")) {
			t.Fatalf("at %s: escalation copy %+v", d, got[1])
		}
		// The same time again sends nothing.
		n.Remind(ctx)
		if again := next(); len(again) != 0 {
			t.Fatalf("at %s: a second pass sent %+v", d, again)
		}
	}

	quiet(time.Minute)
	quiet(15*time.Minute - time.Second)
	reminder(15*time.Minute, "15m", false)
	quiet(59*time.Minute + 59*time.Second)

	// The escalation delay ends: the escalation chat gets the case, with no
	// button, since a tap counts only in the host's chat.
	clock.at(time.Hour)
	n.Remind(ctx)
	got := next()
	if len(got) != 1 || got[0].Chat != escalationChat || got[0].Buttons != 0 ||
		!strings.HasPrefix(got[0].Text, "escalation: no operator tap for 1h\ncase 5\n") ||
		!strings.HasSuffix(got[0].Text, "the buttons are in the host's own chat") {
		t.Fatalf("at 1h: %+v", got)
	}
	quiet(time.Hour + time.Second)
	quiet(time.Hour + 15*time.Minute - time.Second)
	reminder(time.Hour+15*time.Minute, "1h15m", true)
	quiet(2*time.Hour + 14*time.Minute)
	reminder(2*time.Hour+15*time.Minute, "2h15m", true)
	reminder(3*time.Hour+15*time.Minute, "3h15m", true)

	// A notifier that could not run for a day sends one reminder, not one
	// for every hour it missed.
	reminder(27*time.Hour+40*time.Minute, "27h40m", true)
	quiet(28*time.Hour + 14*time.Minute)
	reminder(28*time.Hour+15*time.Minute, "28h15m", true)
}

// WEA_ESCALATE_AFTER moves the escalation; with no escalation chat nothing
// is escalated and the reminders still go out.
func TestEscalationDelayAndNoEscalationChat(t *testing.T) {
	ctx := context.Background()
	n, r, clock, _, _ := reminding(t, func(c *Config) { c.EscalateAfter = 20 * time.Minute })
	next := taker(t, r)
	if err := n.Notice(ctx, approval()); err != nil {
		t.Fatal(err)
	}
	next()
	clock.at(15 * time.Minute)
	n.Remind(ctx)
	if got := next(); len(got) != 1 || got[0].Chat != chat || !strings.Contains(got[0].Text, "status: patching") || got[0].Buttons != 1 {
		t.Fatalf("at 15m: %+v", got)
	}
	clock.at(20 * time.Minute)
	n.Remind(ctx)
	if got := next(); len(got) != 1 || got[0].Chat != escalationChat || !strings.HasPrefix(got[0].Text, "escalation: no operator tap for 20m\ncase 6\n") {
		t.Fatalf("at 20m: %+v", got)
	}

	n, r, clock, _, _ = reminding(t, func(c *Config) { c.EscalationChat = 0 })
	next = taker(t, r)
	if err := n.Notice(ctx, needsHelp()); err != nil {
		t.Fatal(err)
	}
	next()
	for _, d := range []time.Duration{15 * time.Minute, time.Hour, time.Hour + 15*time.Minute} {
		clock.at(d)
		n.Remind(ctx)
	}
	got := next()
	if len(got) != 2 || got[0].Chat != chat || got[1].Chat != chat {
		t.Fatalf("with no escalation chat: %+v", got)
	}
}

// Only a needs_help case or one that asks for an approval waits. A case that
// only offers an acknowledge, or the undo of an action that ran, is not sent
// again; and a waiting case stops waiting when its state moves on.
func TestOnlyCasesThatNeedTheOperatorAreReminded(t *testing.T) {
	ctx := context.Background()
	n, r, clock, _, _ := reminding(t, nil)
	next := taker(t, r)
	open := wire.Notice{CaseID: 2, Host: "web-fixture-01", Rule: "csrf-01", Status: "open", Action: "alert_only", Offer: []string{"acknowledge"}}
	blocked := wire.Notice{CaseID: 3, Host: "web-fixture-01", Rule: "sqli-01", Status: "contained", Action: "block_ip", Offer: []string{"acknowledge", "remove_block_ip"}}
	for _, m := range []wire.Notice{notice(), open, blocked} {
		if err := n.Notice(ctx, m); err != nil {
			t.Fatal(err)
		}
	}
	if n.Waiting() != 0 {
		t.Fatalf("%d cases wait; none asks for the operator", n.Waiting())
	}
	for _, m := range []wire.Notice{needsHelp(), approval()} {
		if err := n.Notice(ctx, m); err != nil {
			t.Fatal(err)
		}
	}
	if n.Waiting() != 2 {
		t.Fatalf("%d cases wait, want 2", n.Waiting())
	}
	// The approval arrived by another way and the case moved on.
	done := approval()
	done.Status, done.Offer = "resolved", nil
	if err := n.Notice(ctx, done); err != nil {
		t.Fatal(err)
	}
	next()
	clock.at(15 * time.Minute)
	n.Remind(ctx)
	got := next()
	if len(got) != 1 || !strings.Contains(got[0].Text, "\ncase 5\n") {
		t.Fatalf("reminders: %+v, want the needs_help case alone", got)
	}
}

// An operator's tap ends the reminders of that case, once the agent has
// confirmed that the tap reached it.
func TestTapEndsTheReminders(t *testing.T) {
	ctx := context.Background()
	n, r, clock, _, _ := reminding(t, nil)
	next := taker(t, r)
	r.updates = [][]byte{fixture(t, "updates_button.json")}
	if err := n.Notice(ctx, needsHelp()); err != nil {
		t.Fatal(err)
	}
	if n.Waiting() != 1 {
		t.Fatal("the needs_help case does not wait")
	}
	taps := poll(t, n)
	if len(taps) != 1 || taps[0].CaseID != 5 || taps[0].ID == 0 {
		t.Fatalf("taps %+v", taps)
	}
	if n.Waiting() != 1 {
		t.Fatal("the case stopped waiting before the agent confirmed the tap")
	}
	n.confirmed(taps[0].ID)
	if n.Waiting() != 0 {
		t.Fatal("the case still waits after its tap")
	}
	next()
	for _, d := range []time.Duration{15 * time.Minute, time.Hour, 2*time.Hour + 15*time.Minute} {
		clock.at(d)
		n.Remind(ctx)
	}
	if got := next(); len(got) != 0 {
		t.Fatalf("sent after the tap: %+v", got)
	}

	// A tap in another chat, or by someone not on the allowlist, is not a
	// tap: the case keeps waiting.
	n, r, _, _, _ = reminding(t, nil)
	r.updates = [][]byte{fixture(t, "updates_stranger.json")}
	if err := n.Notice(ctx, needsHelp()); err != nil {
		t.Fatal(err)
	}
	if taps := poll(t, n); len(taps) != 0 || n.Waiting() != 1 {
		t.Fatalf("a stranger's tap ended the wait: %+v, %d waiting", taps, n.Waiting())
	}
}

// A reminder or an escalation Telegram did not take stays due.
func TestReminderIsSentAgainAfterAFailure(t *testing.T) {
	ctx := context.Background()
	n, r, clock, g, log := reminding(t, nil)
	next := taker(t, r)
	if err := n.Notice(ctx, needsHelp()); err != nil {
		t.Fatal(err)
	}
	next()
	g.set(func(g *gate) { g.failSend = true })
	clock.at(15 * time.Minute)
	n.Remind(ctx)
	clock.at(16 * time.Minute)
	n.Remind(ctx)
	if got := next(); len(got) != 0 || !strings.Contains(log.String(), "reminder not sent yet") {
		t.Fatalf("sent %+v; log:\n%s", got, log)
	}
	g.set(func(g *gate) { g.failSend = false })
	clock.at(17 * time.Minute)
	n.Remind(ctx)
	if got := next(); len(got) != 1 || !strings.HasPrefix(got[0].Text, "reminder: no operator tap for 17m\n") {
		t.Fatalf("after the failure: %+v", got)
	}
	// The next reminder keeps its hour.
	clock.at(time.Hour + 14*time.Minute)
	g.set(func(g *gate) { g.failSend = true })
	n.Remind(ctx) // the escalation is due and fails
	g.set(func(g *gate) { g.failSend = false })
	n.Remind(ctx)
	if got := next(); len(got) != 1 || got[0].Chat != escalationChat {
		t.Fatalf("escalation after a failure: %+v", got)
	}
	clock.at(time.Hour + 15*time.Minute)
	n.Remind(ctx)
	if got := next(); len(got) != 2 || got[0].Chat != chat || got[1].Chat != escalationChat {
		t.Fatalf("at 1h15m: %+v", got)
	}
}

// The waiting cases are kept in the state directory: a notifier that
// restarts goes on reminding, with the escalation delay still counted from
// the first notice. A saved file that is not what the notifier wrote is left
// out.
func TestWaitingCasesSurviveARestart(t *testing.T) {
	ctx := context.Background()
	dir := filepath.Join(t.TempDir(), "state")
	n, _, clock, _, _ := reminding(t, func(c *Config) { c.StateDir = dir })
	if err := n.Notice(ctx, needsHelp()); err != nil {
		t.Fatal(err)
	}
	clock.at(15 * time.Minute)
	n.Remind(ctx)
	if info, err := os.Stat(filepath.Join(dir, waitingFile)); err != nil || info.Mode().Perm()&0o077 != 0 && os.PathSeparator == '/' {
		t.Fatalf("%s: %v, %v", waitingFile, info, err)
	}

	n, r, clock, _, _ := reminding(t, func(c *Config) { c.StateDir = dir })
	next := taker(t, r)
	if n.Waiting() != 1 {
		t.Fatalf("%d cases wait after the restart", n.Waiting())
	}
	clock.at(30 * time.Minute)
	n.Remind(ctx)
	if got := next(); len(got) != 0 {
		t.Fatalf("the restart sent the 15 minute reminder twice: %+v", got)
	}
	clock.at(time.Hour + 15*time.Minute)
	n.Remind(ctx)
	got := next()
	if len(got) != 2 || got[0].Buttons != 1 || !strings.HasPrefix(got[0].Text, "reminder: no operator tap for 1h15m\ncase 5\n") || got[1].Chat != escalationChat {
		t.Fatalf("after the restart: %+v", got)
	}

	for name, data := range map[string]string{
		"not json":       "case 5",
		"not a notice":   `[{"notice":{"type":"notice","v":1,"case_id":5,"host":"web-fixture-01","rule":"r","status":"exploded","action":"alert_only"},"first":"2026-12-06T10:00:00Z","since":"2026-12-06T10:00:00Z"}]`,
		"not waiting":    `[{"notice":{"type":"notice","v":1,"case_id":5,"host":"web-fixture-01","rule":"r","status":"resolved","action":"alert_only"},"first":"2026-12-06T10:00:00Z","since":"2026-12-06T10:00:00Z"}]`,
		"two-line text":  `[{"notice":{"type":"notice","v":1,"case_id":5,"host":"web-fixture-01","rule":"r","status":"needs_help","action":"alert_only"},"summary":"a\nhost: other","first":"2026-12-06T10:00:00Z","since":"2026-12-06T10:00:00Z"}]`,
		"no first time":  `[{"notice":{"type":"notice","v":1,"case_id":5,"host":"web-fixture-01","rule":"r","status":"needs_help","action":"alert_only"}}]`,
		"null and empty": `[null]`,
	} {
		if err := os.WriteFile(filepath.Join(dir, waitingFile), []byte(data), 0o600); err != nil {
			t.Fatal(err)
		}
		if n, _, _, _, _ := reminding(t, func(c *Config) { c.StateDir = dir }); n.Waiting() != 0 {
			t.Errorf("%s: %d cases were loaded", name, n.Waiting())
		}
	}
}

// The cases the notifier keeps for a reminder follow the agent's case book:
// after the agent's directory was reset (its book is empty, or holds other
// cases) the open list it sends with its heartbeat ends the reminders of
// every case that is not on it, and of any other host, also on disk.
func TestWaitingIsReconciledWithTheAgentsBook(t *testing.T) {
	ctx := context.Background()
	dir := filepath.Join(t.TempDir(), "state")
	n, _, _, _, _ := reminding(t, func(c *Config) { c.StateDir = dir })
	old := needsHelp()
	old.Host, old.CaseID = "renamed-host", 9
	for _, m := range []wire.Notice{needsHelp(), approval(), old} {
		if err := n.Notice(ctx, m); err != nil {
			t.Fatal(err)
		}
	}
	if n.Waiting() != 3 {
		t.Fatalf("%d cases wait, want 3", n.Waiting())
	}

	n, r, clock, _, log := reminding(t, func(c *Config) { c.StateDir = dir })
	next := taker(t, r)
	if n.Waiting() != 3 {
		t.Fatalf("%d cases wait after the restart, want 3", n.Waiting())
	}
	a := runNotifier(t, n)
	a.next() // hello
	line, err := wire.EncodeOpen(wire.Open{Host: "web-fixture-01", Cases: []uint64{6, 40}})
	if err != nil {
		t.Fatal(err)
	}
	a.write(line)
	for deadline := time.Now().Add(5 * time.Second); n.Waiting() != 1; {
		if time.Now().After(deadline) {
			t.Fatalf("%d cases wait after the open list, want 1; log:\n%s", n.Waiting(), log)
		}
		time.Sleep(5 * time.Millisecond)
	}
	clock.at(15 * time.Minute)
	n.Remind(ctx)
	if got := next(); len(got) != 1 || !strings.Contains(got[0].Text, "\ncase 6\n") {
		t.Fatalf("reminders after the open list: %+v", got)
	}
	if n, _, _, _, _ := reminding(t, func(c *Config) { c.StateDir = dir }); n.Waiting() != 1 {
		t.Fatalf("%d cases are loaded from disk, want 1", n.Waiting())
	}
	// An empty list (a book reset to nothing) ends every reminder.
	empty, _ := wire.EncodeOpen(wire.Open{Host: "web-fixture-01"})
	a.write(empty)
	for deadline := time.Now().Add(5 * time.Second); n.Waiting() != 0; {
		if time.Now().After(deadline) {
			t.Fatalf("%d cases wait after an empty open list", n.Waiting())
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func TestEscalationFromEnv(t *testing.T) {
	base := map[string]string{EnvToken: botFixture, EnvChat: "-5001", EnvAllow: "1001"}
	env := func(extra map[string]string) func(string) string {
		return func(k string) string {
			if v, ok := extra[k]; ok {
				return v
			}
			return base[k]
		}
	}
	c, err := FromEnv(env(map[string]string{EnvEscalationChat: "-7001", EnvEscalateAfter: "45m", EnvStateDir: "/var/lib/wea-notify"}))
	if err != nil || c.EscalationChat != escalationChat || c.EscalateAfter != 45*time.Minute || c.StateDir != "/var/lib/wea-notify" {
		t.Fatalf("got %+v, %v", c, err)
	}
	c, err = FromEnv(env(nil))
	if err != nil || c.EscalationChat != 0 {
		t.Fatalf("got %+v, %v", c, err)
	}
	if n, err := New(c); err != nil || n.cfg.EscalateAfter != time.Hour {
		t.Fatalf("the default escalation delay is not one hour: %v", err)
	}
	for name, extra := range map[string]map[string]string{
		"chat that is not an id":      {EnvEscalationChat: "ops"},
		"delay that is not a time":    {EnvEscalateAfter: "soon"},
		"negative delay":              {EnvEscalateAfter: "-1h"},
		"escalation with no token":    {EnvToken: "", EnvEscalationChat: "-7001"},
		"watcher over plain http":     {EnvWatchURL: "http://watch.fixture.example:8444", EnvWatchCA: "ca.crt", EnvStateDir: "d"},
		"watcher address with a path": {EnvWatchURL: "https://watch.fixture.example:8444/v1/checkin?x=1", EnvWatchCA: "ca.crt", EnvStateDir: "d"},
		"watcher with no authority":   {EnvWatchURL: "https://watch.fixture.example:8444", EnvStateDir: "d"},
		"watcher with no state dir":   {EnvWatchURL: "https://watch.fixture.example:8444", EnvWatchCA: "ca.crt"},
	} {
		if _, err := FromEnv(env(extra)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// HTTP 409 from getUpdates means another poller holds the bot. The notifier
// raises one needs_help notice, in its log and in both chats, however many
// polls fail; the conflict is over only after polling has worked for ten
// minutes, and a new one is a new notice.
func TestPollConflictRaisesOneNotice(t *testing.T) {
	ctx := context.Background()
	n, r, clock, g, log := reminding(t, nil)
	next := taker(t, r)
	if err := n.Notice(ctx, notice()); err != nil { // the host name is known from here on
		t.Fatal(err)
	}
	n.sawHost(notice().Host)
	next()
	if poll(t, n); n.conflicted() {
		t.Fatal("a poll that worked is a conflict")
	}

	g.set(func(g *gate) { g.conflict = fixture(t, "updates_conflict.json") })
	for i := 0; i < 5; i++ {
		if _, err := n.Poll(ctx); err == nil || !strings.Contains(err.Error(), "409") {
			t.Fatalf("poll %d: %v", i, err)
		}
		n.Remind(ctx)
	}
	got := next()
	if len(got) != 2 || got[0].Chat != chat || got[1].Chat != escalationChat || got[0].Text != got[1].Text || got[0].Buttons != 0 {
		t.Fatalf("notices after five 409 replies: %+v", got)
	}
	want := "needs_help: another poller holds this host's bot\nhost: web-fixture-01\nstatus: needs_help\ngetUpdates answered HTTP 409\n" +
		"taps on this bot's buttons may not reach the host; replace the bot token"
	if got[0].Text != want {
		t.Fatalf("notice text:\n%s\nwant:\n%s", got[0].Text, want)
	}
	if c := strings.Count(log.String(), "needs_help: HTTP 409 from getUpdates"); c != 1 || strings.Contains(log.String(), botFixture) {
		t.Fatalf("%d local notices; log:\n%s", c, log)
	}
	if !n.conflicted() {
		t.Fatal("the conflict is not kept")
	}

	// The other poller and this one take turns: one poll that works does
	// not end the conflict, and the next 409 is not a new notice.
	g.set(func(g *gate) { g.conflict = nil })
	poll(t, n)
	clock.at(9 * time.Minute)
	poll(t, n)
	g.set(func(g *gate) { g.conflict = fixture(t, "updates_conflict.json") })
	n.Poll(ctx)
	g.set(func(g *gate) { g.conflict = nil })
	clock.at(10 * time.Minute)
	poll(t, n)
	clock.at(19 * time.Minute)
	poll(t, n)
	if got := next(); len(got) != 0 || !n.conflicted() {
		t.Fatalf("sent %+v, conflict %v", got, n.conflicted())
	}
	// Ten minutes of polls that work end it.
	clock.at(20 * time.Minute)
	poll(t, n)
	if n.conflicted() || !strings.Contains(log.String(), "polls its bot alone again") {
		t.Fatalf("the conflict did not end; log:\n%s", log)
	}
	if got := next(); len(got) != 0 {
		t.Fatalf("sent %+v when the conflict ended", got)
	}

	// A new conflict is a new notice. This time Telegram does not take it at
	// once; it is owed and sent by the next pass, once.
	g.set(func(g *gate) { g.conflict = fixture(t, "updates_conflict.json"); g.failSend = true })
	n.Poll(ctx)
	if got := next(); len(got) != 0 {
		t.Fatalf("sent %+v through a failing sendMessage", got)
	}
	g.set(func(g *gate) { g.failSend = false })
	n.Remind(ctx)
	n.Remind(ctx)
	if got := next(); len(got) != 2 || got[0].Text != want {
		t.Fatalf("the owed notice: %+v", got)
	}
	if c := strings.Count(log.String(), "needs_help: HTTP 409 from getUpdates"); c != 2 {
		t.Fatalf("%d local notices, want 2", c)
	}
}

// A 409 on a call that is not the poll is not a stolen poll.
func TestConflictIsOnlyThePoll(t *testing.T) {
	n, _, _, _, log := reminding(t, nil)
	n.http = &http.Client{Transport: roundTrip(func(req *http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: http.StatusConflict, Header: http.Header{}, Body: io.NopCloser(strings.NewReader("{}")), Request: req}, nil
	})}
	if _, err := n.call(context.Background(), "sendMessage", struct{}{}, time.Second); err == nil || n.conflicted() {
		t.Fatalf("got %v, conflict %v", err, n.conflicted())
	}
	if strings.Contains(log.String(), "needs_help") {
		t.Fatalf("log:\n%s", log)
	}
}

// waitsForOperator returns false for auto-applied notices.
func TestAutoNoticeSkipsReminder(t *testing.T) {
	m := wire.Notice{Auto: true, Status: "patching", Offer: []string{"undo_install", "acknowledge"}}
	if waitsForOperator(m) {
		t.Fatal("auto notice should not wait for operator")
	}
	m2 := wire.Notice{Auto: false, Status: "patching", Offer: []string{"approve_install"}}
	if !waitsForOperator(m2) {
		t.Fatal("non-auto approval should wait for operator")
	}
	m3 := wire.Notice{Auto: false, Status: "needs_help"}
	if !waitsForOperator(m3) {
		t.Fatal("needs_help should wait for operator")
	}
	m4 := wire.Notice{Auto: true, Status: "needs_help"}
	if !waitsForOperator(m4) {
		t.Fatal("needs_help must still wait for operator even if Auto is set")
	}
}

type roundTrip func(*http.Request) (*http.Response, error)

func (f roundTrip) RoundTrip(req *http.Request) (*http.Response, error) { return f(req) }
