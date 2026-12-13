package notify

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"web-edge-agent/internal/agent/wire"
	"web-edge-agent/internal/summary"
)

// Fixture values. They are not credentials of anything.
const (
	botFixture   = "fixture-bot-value"
	modelFixture = "fixture-model-value"
	chat         = int64(-5001)
	operator     = int64(1001)
)

var t0 = time.Date(2026, 12, 6, 10, 0, 0, 0, time.UTC)

func fixture(t *testing.T, name string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// countingRand fills the n-th read with the byte n, so the button ids in the
// recorded updates are the ids the registry issues.
type countingRand struct{ n byte }

func (c *countingRand) Read(p []byte) (int, error) {
	c.n++
	for i := range p {
		p[i] = c.n
	}
	return len(p), nil
}

type call struct {
	url  string
	body string
	auth string
}

// replay answers every outbound call from recorded replies. No connection
// is opened. A call to any other address fails the test.
type replay struct {
	t       *testing.T
	mu      sync.Mutex
	calls   []call
	updates [][]byte // getUpdates replies, in order; then empty results
	// afterSend holds the recorded updates back until a message was sent,
	// as a long poll would: a tap cannot arrive before its button exists.
	afterSend bool
	sent      int
	model     []byte // the model's reply
	// tooMany holds recorded 429 replies; each answers one sendMessage call
	// before any is accepted.
	tooMany [][]byte
	// tapFor names a rule. The recorded updates are then held back until
	// the message of that rule was sent, and the recorded tap carries the
	// button id of that message.
	tapFor string
	button string
}

// recordedButton is the button id in the recorded updates.
const recordedButton = "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEB"

var callbackData = regexp.MustCompile(`"callback_data":"([^"]+)"`)

func (r *replay) RoundTrip(req *http.Request) (*http.Response, error) {
	body, _ := io.ReadAll(req.Body)
	r.mu.Lock()
	defer r.mu.Unlock()
	r.calls = append(r.calls, call{url: req.URL.String(), body: string(body), auth: req.Header.Get("Authorization")})
	reply := []byte(`{"ok":true,"result":true}`)
	status := http.StatusOK
	switch req.URL.String() {
	case telegramAPI + "/bot" + botFixture + "/sendMessage":
		if len(r.tooMany) > 0 {
			reply, r.tooMany = r.tooMany[0], r.tooMany[1:]
			status = http.StatusTooManyRequests
			break
		}
		r.sent++
		if m := callbackData.FindSubmatch(body); m != nil && r.tapFor != "" && bytes.Contains(body, []byte(`rule: `+r.tapFor+`\n`)) {
			r.button = string(m[1])
		}
		reply = []byte(`{"ok":true,"result":{"message_id":40}}`)
	case telegramAPI + "/bot" + botFixture + "/getUpdates":
		reply = []byte(`{"ok":true,"result":[]}`)
		ready := !r.afterSend || r.sent > 0
		if r.tapFor != "" {
			ready = r.button != ""
		}
		if len(r.updates) > 0 && ready {
			reply, r.updates = r.updates[0], r.updates[1:]
			if r.button != "" {
				reply = bytes.ReplaceAll(reply, []byte(recordedButton), []byte(r.button))
			}
		} else {
			r.mu.Unlock()
			select {
			case <-req.Context().Done():
			case <-time.After(5 * time.Millisecond):
			}
			r.mu.Lock()
		}
	case telegramAPI + "/bot" + botFixture + "/answerCallbackQuery":
	case summary.Endpoint:
		reply = r.model
	default:
		r.t.Errorf("call to an address that is not in the recording: %s", req.URL.Host)
	}
	return &http.Response{StatusCode: status, Header: http.Header{}, Body: io.NopCloser(bytes.NewReader(reply)), Request: req}, nil
}

func (r *replay) to(method string) []call {
	r.mu.Lock()
	defer r.mu.Unlock()
	var out []call
	for _, c := range r.calls {
		if strings.HasSuffix(c.url, "/"+method) || c.url == method {
			out = append(out, c)
		}
	}
	return out
}

// texts returns the text of every message sent, in order.
func (r *replay) texts(t *testing.T) []string {
	t.Helper()
	var out []string
	for _, c := range r.to("sendMessage") {
		var msg struct {
			Text string `json:"text"`
		}
		if err := json.Unmarshal([]byte(c.body), &msg); err != nil {
			t.Fatal(err)
		}
		out = append(out, msg.Text)
	}
	return out
}

// clock is a clock that only moves when the notifier waits: no test sleeps
// for a pause or a pace.
type clock struct {
	mu    sync.Mutex
	now   time.Time
	waits []time.Duration
}

func (c *clock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *clock) Sleep(ctx context.Context, d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = c.now.Add(d)
	c.waits = append(c.waits, d)
}

func (c *clock) waited() []time.Duration {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]time.Duration(nil), c.waits...)
}

// safeLog is a log the test may read while the notifier writes.
type safeLog struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *safeLog) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *safeLog) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}

func newNotifier(t *testing.T, change func(*Config)) (*Notifier, *replay, *bytes.Buffer) {
	t.Helper()
	r := &replay{t: t}
	log := &bytes.Buffer{}
	cfg := Config{Token: botFixture, ChatID: chat, Allow: []int64{operator}, HTTP: &http.Client{Transport: r},
		Rand: &countingRand{}, Log: log, Now: func() time.Time { return t0 },
		Sleep: func(ctx context.Context, _ time.Duration) {
			if ctx.Err() != nil {
				return
			}
		}}
	if change != nil {
		change(&cfg)
	}
	n, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	return n, r, log
}

func notice() wire.Notice {
	return wire.Notice{Type: wire.TypeNotice, V: wire.Version, CaseID: 1, Host: "web-fixture-01", Rule: "auth-burst-01",
		Unit: "nginx.service", Status: "contained", Action: "reject_auth", Source: "203.0.113.7", Offer: []string{"acknowledge"}}
}

// A notice sends one message: plain text, the section 13 fields, link
// previews off, and one one-time button.
// S-40: a button that accepts a signing key or installs a package stands
// below the key id, or the package and version, it acts on.
func TestNoticeNamesTheItemItsButtonApproves(t *testing.T) {
	n, r, _ := newNotifier(t, nil)
	key := strings.Repeat("0f", 32)
	m := notice()
	m.Status, m.Action, m.Rule, m.Item, m.Offer = "needs_help", "alert_only", "pack_new_key", key, []string{"accept_signing_key"}
	if err := n.Notice(context.Background(), m); err != nil {
		t.Fatal(err)
	}
	m = notice()
	m.CaseID, m.Status, m.Action, m.Rule, m.Item, m.Version, m.Offer = 2, "patching", "upgrade_package", "site_package_old", "libexample", "1.2.3-4", []string{"approve_install"}
	if err := n.Notice(context.Background(), m); err != nil {
		t.Fatal(err)
	}
	texts := r.texts(t)
	if len(texts) != 2 || !strings.Contains(texts[0], "\nsigning key: "+key+"\n") ||
		!strings.Contains(texts[1], "\npackage: libexample\nversion: 1.2.3-4\n") {
		t.Fatalf("messages: %q", texts)
	}
}

func TestNoticeSendsOneMessage(t *testing.T) {
	n, r, log := newNotifier(t, nil)
	if err := n.Notice(context.Background(), notice()); err != nil {
		t.Fatal(err)
	}
	sent := r.to("sendMessage")
	if len(sent) != 1 || len(r.calls) != 1 {
		t.Fatalf("%d calls, %d of them sendMessage; want one call", len(r.calls), len(sent))
	}
	var msg struct {
		ChatID      int64           `json:"chat_id"`
		Text        string          `json:"text"`
		ParseMode   *string         `json:"parse_mode"`
		LinkPreview map[string]bool `json:"link_preview_options"`
		ReplyMarkup map[string][][]struct {
			Text         string `json:"text"`
			CallbackData string `json:"callback_data"`
		} `json:"reply_markup"`
	}
	if err := json.Unmarshal([]byte(sent[0].body), &msg); err != nil {
		t.Fatal(err)
	}
	want := "case 1\nhost: web-fixture-01\nrule: auth-burst-01\nunit: nginx.service\nstatus: contained\naction: reject_auth\n" +
		"summary: Rule auth-burst-01 matched on unit nginx.service. Action already chosen: reject_auth."
	if msg.Text != want {
		t.Fatalf("message text:\n%s\nwant:\n%s", msg.Text, want)
	}
	if msg.ChatID != chat || msg.ParseMode != nil || !msg.LinkPreview["is_disabled"] {
		t.Fatalf("message is not plain text to the chat with previews off: %s", sent[0].body)
	}
	rows := msg.ReplyMarkup["inline_keyboard"]
	if len(rows) != 1 || len(rows[0]) != 1 || rows[0][0].CallbackData != "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEB" || len(rows[0][0].CallbackData) > 64 {
		t.Fatalf("buttons: %+v", rows)
	}
	if strings.Contains(sent[0].body, "203.0.113.7") {
		t.Fatal("the source address is not a Telegram field")
	}
	if strings.Contains(log.String(), botFixture) {
		t.Fatal("the bot token was logged")
	}
}

func poll(t *testing.T, n *Notifier) []wire.Tap {
	t.Helper()
	// An agent is connected and takes the lines: a tap that arrives with
	// no agent is not handed over (tap_test.go).
	gen := n.attach(func([]byte) error { return nil })
	defer n.detach(gen)
	lines, err := n.Poll(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	var out []wire.Tap
	for _, l := range lines {
		tap, err := wire.DecodeTap(bytes.TrimSpace(l))
		if err != nil {
			t.Fatalf("the notifier produced a line the agent drops: %v", err)
		}
		out = append(out, tap)
	}
	return out
}

// The recorded tap of an allowlisted operator is handed to the agent once,
// though Telegram delivered it twice. The poll is getUpdates: no webhook.
func TestAllowlistedTapOnce(t *testing.T) {
	n, r, _ := newNotifier(t, nil)
	r.updates = [][]byte{fixture(t, "updates_button.json"), fixture(t, "updates_button.json")}
	if err := n.Notice(context.Background(), notice()); err != nil {
		t.Fatal(err)
	}
	taps := poll(t, n)
	if len(taps) != 1 || taps[0].CaseID != 1 || taps[0].Button != "acknowledge" {
		t.Fatalf("taps %+v, want one acknowledge for case 1", taps)
	}
	if again := poll(t, n); len(again) != 0 {
		t.Fatalf("the same recorded update produced a tap again: %+v", again)
	}
	polls := r.to("getUpdates")
	if len(polls) != 2 || !strings.Contains(polls[0].body, `"offset":0`) || !strings.Contains(polls[1].body, `"offset":7022`) ||
		!strings.Contains(polls[0].body, `"timeout":50`) {
		t.Fatalf("getUpdates calls: %+v", polls)
	}
	for _, c := range r.calls {
		if strings.Contains(c.url, "setWebhook") {
			t.Fatal("a webhook was set")
		}
	}
}

// A stranger's tap, a tap from another chat, a made-up button id and a typed
// "approve" do nothing: no tap reaches the agent and nothing is answered.
func TestStrangerAndTypedDoNothing(t *testing.T) {
	n, r, _ := newNotifier(t, nil)
	r.updates = [][]byte{fixture(t, "updates_stranger.json"), fixture(t, "updates_typed.json")}
	if err := n.Notice(context.Background(), notice()); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 2; i++ {
		if taps := poll(t, n); len(taps) != 0 {
			t.Fatalf("poll %d produced taps: %+v", i, taps)
		}
	}
	if len(r.to("answerCallbackQuery")) != 0 || len(r.to("sendMessage")) != 1 {
		t.Fatalf("calls: %+v", r.calls)
	}
	// The button is still waiting for the operator.
	r.updates = [][]byte{fixture(t, "updates_button.json")}
	if taps := poll(t, n); len(taps) != 1 {
		t.Fatalf("the operator's tap after the strangers: %+v", taps)
	}
}

// With no token the notice is logged locally and no call is made.
func TestNoTokenMeansNoNetworkCall(t *testing.T) {
	cfg, err := FromEnv(func(name string) string {
		return map[string]string{EnvChat: "-5001", EnvAllow: "1001", EnvModel: "deepseek-v4.1-flash:1017-cloud", EnvKey: modelFixture}[name]
	})
	if err != nil {
		t.Fatal(err)
	}
	n, r, log := newNotifier(t, func(c *Config) {
		c.Token, c.ChatID, c.Allow, c.Model, c.Key = cfg.Token, cfg.ChatID, cfg.Allow, cfg.Model, cfg.Key
	})
	if n.Sending() {
		t.Fatal("a notifier with no token says it sends")
	}
	if err := n.Notice(context.Background(), notice()); err != nil {
		t.Fatal(err)
	}
	if taps, err := n.Poll(context.Background()); err != nil || len(taps) != 0 {
		t.Fatalf("poll with no token: %v, %v", taps, err)
	}
	if len(r.calls) != 0 {
		t.Fatalf("calls with no token: %+v", r.calls)
	}
	if !strings.Contains(log.String(), "case 1 host=web-fixture-01 rule=auth-burst-01") || strings.Contains(log.String(), modelFixture) {
		t.Fatalf("local log: %s", log.String())
	}
}

func withModel(c *Config) { c.Model, c.Key = "deepseek-v4.1-flash:1017-cloud", modelFixture }

// A recorded model reply that names a command is discarded: the message
// carries the fixed template and no word of the reply.
func TestModelReplyNamingACommandIsDiscarded(t *testing.T) {
	n, r, log := newNotifier(t, withModel)
	r.model = fixture(t, "reply_command.json")
	if err := n.Notice(context.Background(), notice()); err != nil {
		t.Fatal(err)
	}
	sent := r.to("sendMessage")
	if len(sent) != 1 || len(r.to(summary.Endpoint)) != 1 {
		t.Fatalf("calls: %+v", r.calls)
	}
	if strings.Contains(sent[0].body, "systemctl") || strings.Contains(sent[0].body, "sign-in") {
		t.Fatalf("part of the discarded reply was sent: %s", sent[0].body)
	}
	if !strings.Contains(sent[0].body, `\nsummary: Rule auth-burst-01 matched on unit nginx.service. Action already chosen: reject_auth.`) ||
		strings.Contains(sent[0].body, ModelSummaryLabel) {
		t.Fatalf("the fixed template was not used: %s", sent[0].body)
	}
	if !strings.Contains(log.String(), "discarded") || strings.Contains(log.String(), "systemctl") {
		t.Fatalf("log: %s", log.String())
	}
	model := r.to(summary.Endpoint)[0]
	if !strings.HasSuffix(model.auth, " "+modelFixture) || strings.Contains(model.body, "tools") {
		t.Fatalf("model call: %+v", model)
	}
}

// A clean recorded reply is the summary. With the model turned off no model
// call is made.
func TestModelSummaryAndModelOff(t *testing.T) {
	n, r, _ := newNotifier(t, withModel)
	r.model = fixture(t, "reply_clean.json")
	if err := n.Notice(context.Background(), notice()); err != nil {
		t.Fatal(err)
	}
	// S-45: the model's sentence is labelled as the model's, apart from the
	// fixed template's.
	if body := r.to("sendMessage")[0].body; !strings.Contains(body, `\n`+ModelSummaryLabel+"Repeated failed sign-in attempts from 203.0.113.7 reached nginx.service") ||
		strings.Contains(body, `\nsummary: `) {
		t.Fatalf("the clean reply was not used, or not labelled as the model's: %s", body)
	}

	off, err := FromEnv(func(name string) string {
		return map[string]string{EnvToken: botFixture, EnvChat: "-5001", EnvAllow: "1001, 1002", EnvModel: "off", EnvKey: modelFixture}[name]
	})
	if err != nil || off.Model != "" || len(off.Allow) != 2 || off.ChatID != chat {
		t.Fatalf("config %+v, %v", off, err)
	}
	m, r2, _ := newNotifier(t, func(c *Config) { c.Model, c.Key = off.Model, off.Key })
	if err := m.Notice(context.Background(), notice()); err != nil {
		t.Fatal(err)
	}
	if len(r2.to(summary.Endpoint)) != 0 || len(r2.to("sendMessage")) != 1 {
		t.Fatalf("calls with the model off: %+v", r2.calls)
	}
}

func TestFromEnvRefusesAHalfConfiguredBot(t *testing.T) {
	for name, env := range map[string]map[string]string{
		"no chat":      {EnvToken: botFixture, EnvAllow: "1001"},
		"no allowlist": {EnvToken: botFixture, EnvChat: "-5001"},
		"bad user id":  {EnvToken: botFixture, EnvChat: "-5001", EnvAllow: "1001,operator"},
	} {
		_, err := FromEnv(func(k string) string { return env[k] })
		if err == nil || strings.Contains(err.Error(), botFixture) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if _, err := New(Config{Token: "fixture/../x", ChatID: chat, Allow: []int64{operator}}); err == nil {
		t.Error("a token that changes the address was accepted")
	}
}

// pipe is an in-memory connection to the agent.
type pipe struct {
	io.Reader
	io.Writer
}

// agentSide is the agent's end of an in-memory connection to the notifier.
type agentSide struct {
	t      *testing.T
	to     *io.PipeWriter
	from   *bufio.Reader
	cancel context.CancelFunc
	done   chan error
}

// runNotifier runs n over an in-memory connection.
func runNotifier(t *testing.T, n *Notifier) *agentSide {
	t.Helper()
	fromAgent, toNotifier := io.Pipe()
	fromNotifier, toAgent := io.Pipe()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	a := &agentSide{t: t, to: toNotifier, from: bufio.NewReader(fromNotifier), cancel: cancel, done: make(chan error, 1)}
	go func() { a.done <- n.Run(ctx, pipe{fromAgent, toAgent}) }()
	t.Cleanup(func() {
		cancel()
		toNotifier.Close()
		fromNotifier.Close()
		<-a.done
	})
	return a
}

// next reads the next line the notifier wrote, as the agent decodes it.
func (a *agentSide) next() any {
	a.t.Helper()
	type result struct {
		m   any
		err error
	}
	got := make(chan result, 1)
	go func() {
		line, err := a.from.ReadBytes('\n')
		if err != nil {
			got <- result{nil, err}
			return
		}
		m, err := wire.DecodeFromNotifier(bytes.TrimSpace(line))
		if err != nil {
			err = fmt.Errorf("the notifier wrote %q: %w", line, err)
		}
		got <- result{m, err}
	}()
	select {
	case r := <-got:
		if r.err != nil {
			a.t.Fatal(r.err)
		}
		return r.m
	case <-time.After(10 * time.Second):
		a.t.Fatal("the notifier wrote nothing")
		return nil
	}
}

func (a *agentSide) write(line []byte) {
	a.t.Helper()
	if _, err := a.to.Write(line); err != nil {
		a.t.Fatal(err)
	}
}

// Run says hello, takes notices from the agent, acknowledges the one Telegram
// took and writes back only verified taps. A line that is not a message of
// the agent is dropped.
func TestRunOverTheSocketProtocol(t *testing.T) {
	n, r, _ := newNotifier(t, nil)
	r.afterSend = true
	r.updates = [][]byte{fixture(t, "updates_typed.json"), fixture(t, "updates_button.json")}
	a := runNotifier(t, n)
	if h, ok := a.next().(wire.Hello); !ok || !h.Sending {
		t.Fatal("the notifier's first line is not the hello of a notifier that sends")
	}
	m := notice()
	m.ID = 7
	line, _ := wire.EncodeNotice(m)
	a.write([]byte("{\"type\":\"exec\",\"v\":1}\n"))
	a.write(line)
	if ack, ok := a.next().(wire.Ack); !ok || ack.ID != 7 {
		t.Fatal("the delivered notice was not acknowledged by its queue id")
	}
	if tap, ok := a.next().(wire.Tap); !ok || tap.CaseID != 1 || tap.Button != "acknowledge" {
		t.Fatalf("the notifier did not hand back the operator's tap")
	}
	if len(r.to("sendMessage")) != 1 {
		t.Fatalf("messages sent: %d", len(r.to("sendMessage")))
	}
}

// Telegram's recorded 429 reply names a wait. The notifier waits that long,
// sends the same message again, and acknowledges it once: the notice is
// neither lost nor delivered twice. The agent sending the line again after a
// lost ack gets the ack again and no second message.
func TestRateLimitedNoticeIsRetriedAndDeliveredOnce(t *testing.T) {
	c := &clock{now: t0}
	log := &safeLog{}
	n, r, _ := newNotifier(t, func(cfg *Config) { cfg.Now, cfg.Sleep, cfg.Log = c.Now, c.Sleep, log })
	r.tooMany = [][]byte{fixture(t, "reply_429.json")}
	a := runNotifier(t, n)
	a.next() // hello
	m := notice()
	m.ID = 9
	line, _ := wire.EncodeNotice(m)
	a.write(line)
	if ack, ok := a.next().(wire.Ack); !ok || ack.ID != 9 {
		t.Fatal("the notice was not acknowledged after the retry")
	}
	calls := r.to("sendMessage")
	if len(calls) != 2 || calls[0].body != calls[1].body || r.sent != 1 {
		t.Fatalf("%d sendMessage calls, %d accepted; want the same message twice and one accepted", len(calls), r.sent)
	}
	if w := c.waited(); len(w) != 1 || w[0] != 7*time.Second {
		t.Fatalf("waits %v, want the 7s Telegram named", w)
	}
	if text := log.String(); !strings.Contains(text, "pause of 7s") || strings.Contains(text, "not delivered") || strings.Contains(text, botFixture) {
		t.Fatalf("log: %s", text)
	}
	a.write(line)
	if ack, ok := a.next().(wire.Ack); !ok || ack.ID != 9 {
		t.Fatal("the line sent again was not acknowledged again")
	}
	if len(r.to("sendMessage")) != 2 {
		t.Fatal("a notice Telegram already took was sent to Telegram again")
	}
}

// A failure that is not a rate limit loses nothing either: the notice is
// tried again and acknowledged only once Telegram took it.
func TestFailedSendIsTriedAgain(t *testing.T) {
	c := &clock{now: t0}
	log := &safeLog{}
	n, r, _ := newNotifier(t, func(cfg *Config) { cfg.Now, cfg.Sleep, cfg.Log = c.Now, c.Sleep, log })
	fail := &failFirst{next: r, left: 2}
	n.http = &http.Client{Transport: fail}
	a := runNotifier(t, n)
	a.next()
	m := notice()
	m.ID = 3
	line, _ := wire.EncodeNotice(m)
	a.write(line)
	if ack, ok := a.next().(wire.Ack); !ok || ack.ID != 3 {
		t.Fatal("the notice was not acknowledged")
	}
	if r.sent != 1 || !strings.Contains(log.String(), "case 1: not delivered yet, it stays queued") {
		t.Fatalf("%d accepted; log: %s", r.sent, log.String())
	}
}

// A transport that always fails causes the Run-based test to end within
// the context deadline (not hang). The deliver loop retries, but each
// retry checks ctx.Err() and returns once the context expires.
func TestDeliberateTransportFailureFailsFast(t *testing.T) {
	c := &clock{now: t0}
	n, _, _ := newNotifier(t, func(cfg *Config) { cfg.Now, cfg.Sleep = c.Now, c.Sleep })
	n.http = &http.Client{Transport: &failAlways{}}
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	fromAgent, toNotifier := io.Pipe()
	fromNotifier, toAgent := io.Pipe()
	done := make(chan error, 1)
	go func() { done <- n.Run(ctx, pipe{fromAgent, toAgent}) }()
	lines := bufio.NewReader(fromNotifier)
	if _, err := lines.ReadBytes('\n'); err != nil {
		t.Fatal(err)
	}
	m := notice()
	m.ID = 1
	line, _ := wire.EncodeNotice(m)
	toNotifier.Write(line)
	toNotifier.Close()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("Run did not return within 5 s with a failing transport")
	}
	toAgent.Close()
}

type failAlways struct{}

func (failAlways) RoundTrip(req *http.Request) (*http.Response, error) {
	if strings.HasSuffix(req.URL.Path, "/getUpdates") {
		select {
		case <-req.Context().Done():
			return nil, req.Context().Err()
		case <-time.After(5 * time.Millisecond):
		}
	}
	return nil, errors.New("connection refused in the fixture")
}

// failFirst fails the first calls to sendMessage as a broken connection
// would.
type failFirst struct {
	next http.RoundTripper
	mu   sync.Mutex
	left int
}

func (f *failFirst) RoundTrip(req *http.Request) (*http.Response, error) {
	f.mu.Lock()
	fail := f.left > 0 && strings.HasSuffix(req.URL.Path, "/sendMessage")
	if fail {
		f.left--
	}
	f.mu.Unlock()
	if fail {
		return nil, errors.New("connection reset in the fixture")
	}
	return f.next.RoundTrip(req)
}

// Messages to the chat are paced: one per 3 seconds by default, and per the
// configured interval when one is set.
func TestSendsArePaced(t *testing.T) {
	c := &clock{now: t0}
	n, r, _ := newNotifier(t, func(cfg *Config) { cfg.Now, cfg.Sleep = c.Now, c.Sleep })
	for i := 1; i <= 3; i++ {
		m := notice()
		m.CaseID = uint64(i)
		if err := n.Notice(context.Background(), m); err != nil {
			t.Fatal(err)
		}
	}
	if w := c.waited(); len(w) != 2 || w[0] != 3*time.Second || w[1] != 3*time.Second || r.sent != 3 {
		t.Fatalf("waits %v for %d messages, want 3s before the second and the third", w, r.sent)
	}

	cfg, err := FromEnv(func(name string) string {
		return map[string]string{EnvToken: botFixture, EnvChat: "-5001", EnvAllow: "1001", EnvPace: "500ms"}[name]
	})
	if err != nil || cfg.Pace != 500*time.Millisecond {
		t.Fatalf("config %+v, %v", cfg.Pace, err)
	}
	if _, err := FromEnv(func(name string) string { return map[string]string{EnvPace: "fast"}[name] }); err == nil {
		t.Fatal("a send interval that is not a duration was accepted")
	}
	c2 := &clock{now: t0}
	m, _, _ := newNotifier(t, func(k *Config) { k.Now, k.Sleep, k.Pace = c2.Now, c2.Sleep, cfg.Pace })
	m.Notice(context.Background(), notice())
	m.Notice(context.Background(), notice())
	if w := c2.waited(); len(w) != 1 || w[0] != 500*time.Millisecond {
		t.Fatalf("waits %v with a 500ms interval", w)
	}
}

// A digest and a backlog summary are one plain message each, with counts
// and no button.
func TestDigestAndBacklogMessages(t *testing.T) {
	n, r, _ := newNotifier(t, nil)
	d := wire.Digest{Host: "web-fixture-01", Source: "203.0.113.9", Cases: 99, Requests: 101,
		First: t0.Unix(), Last: t0.Add(49 * time.Second).Unix(),
		Categories: []wire.Count{{Name: "traversal", N: 50}, {Name: "sqli", N: 49}}}
	if err := n.Digest(context.Background(), d); err != nil {
		t.Fatal(err)
	}
	b := wire.Backlog{Host: "web-fixture-01", Cases: 31, States: []wire.Count{{Name: "contained", N: 30}, {Name: "open", N: 1}},
		Categories: []wire.Count{{Name: "sqli", N: 15}, {Name: "traversal", N: 15}, {Name: "origin", N: 1}}}
	if err := n.Backlog(context.Background(), b); err != nil {
		t.Fatal(err)
	}
	texts := r.texts(t)
	wantDigest := "digest: hits already rejected\nhost: web-fixture-01\nsource: 203.0.113.9\ncases: 99\nrequests rejected: 101\n" +
		"first: 2026-12-06T10:00:00Z\nlast: 2026-12-06T10:00:49Z\ntraversal: 50\nsqli: 49"
	wantBacklog := "backlog: cases from before this notifier was sending\nhost: web-fixture-01\ncases: 31\n" +
		"status contained: 30\nstatus open: 1\nsqli: 15\ntraversal: 15\norigin: 1"
	if len(texts) != 2 || texts[0] != wantDigest || texts[1] != wantBacklog {
		t.Fatalf("messages:\n%s", strings.Join(texts, "\n--\n"))
	}
	for _, c := range r.to("sendMessage") {
		if strings.Contains(c.body, "reply_markup") || strings.Contains(c.body, "parse_mode") || !strings.Contains(c.body, `"is_disabled":true`) {
			t.Fatalf("not a plain message with previews off and no button: %s", c.body)
		}
	}
}

// A notifier with no bot token says so in its hello and acknowledges
// nothing: the agent keeps the notice.
func TestNoTokenAcknowledgesNothing(t *testing.T) {
	n, r, log := newNotifier(t, func(c *Config) { c.Token = "" })
	fromAgent, toNotifier := io.Pipe()
	fromNotifier, toAgent := io.Pipe()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- n.Run(ctx, pipe{fromAgent, toAgent}) }()
	lines := bufio.NewReader(fromNotifier)
	first, err := lines.ReadBytes('\n')
	if err != nil {
		t.Fatal(err)
	}
	if h, err := wire.DecodeFromNotifier(bytes.TrimSpace(first)); err != nil || h.(wire.Hello).Sending {
		t.Fatalf("hello of a notifier with no token: %s", first)
	}
	m := notice()
	m.ID = 4
	line, _ := wire.EncodeNotice(m)
	toNotifier.Write(line)
	toNotifier.Close()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("Run did not return within 5 s after the connection closed")
	}
	toAgent.Close()
	if rest, _ := io.ReadAll(lines); len(rest) != 0 {
		t.Fatalf("a notifier with no token wrote %q", rest)
	}
	if len(r.calls) != 0 || !strings.Contains(log.String(), "case 1 host=web-fixture-01") {
		t.Fatalf("calls %d, log: %s", len(r.calls), log.String())
	}
}

// A summary is one plain message: how many alerts needed no action in the
// window, by case state and by rule category.
func TestSummaryMessage(t *testing.T) {
	n, r, _ := newNotifier(t, nil)
	s := wire.Summary{Host: "web-fixture-01", Notices: 300, First: t0.Unix(), Last: t0.Add(59 * time.Minute).Unix(),
		States:     []wire.Count{{Name: "contained", N: 290}, {Name: "open", N: 10}},
		Categories: []wire.Count{{Name: "sqli", N: 200}, {Name: "traversal", N: 90}, {Name: "response", N: 10}}}
	if err := n.Summary(context.Background(), s); err != nil {
		t.Fatal(err)
	}
	want := "summary: alerts that needed no action\nhost: web-fixture-01\nalerts: 300\n" +
		"first: 2026-12-06T10:00:00Z\nlast: 2026-12-06T10:59:00Z\nstatus contained: 290\nstatus open: 10\nsqli: 200\ntraversal: 90\nresponse: 10"
	if texts := r.texts(t); len(texts) != 1 || texts[0] != want {
		t.Fatalf("messages:\n%s", strings.Join(texts, "\n--\n"))
	}
	for _, c := range r.to("sendMessage") {
		if strings.Contains(c.body, "reply_markup") {
			t.Fatalf("a summary has no button: %s", c.body)
		}
	}
}
