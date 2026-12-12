package watch

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// Fixture values. They are not credentials of anything.
const (
	botFixture  = "fixture-watch-bot-value"
	chatFixture = int64(-9001)
)

func recorded(t *testing.T, name string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

type recordedReply struct {
	status int
	body   []byte
}

// replay answers every call from recorded Telegram replies. No connection
// is opened. A call to any other address fails the test.
type replay struct {
	t       *testing.T
	replies []recordedReply
	bodies  []string
}

func (r *replay) RoundTrip(req *http.Request) (*http.Response, error) {
	if req.URL.String() != telegramAPI+"/bot"+botFixture+"/sendMessage" || req.Method != http.MethodPost {
		r.t.Errorf("call that is not in the recording: %s %s", req.Method, req.URL.Host+req.URL.Path)
	}
	body, _ := io.ReadAll(req.Body)
	r.bodies = append(r.bodies, string(body))
	reply := recordedReply{http.StatusOK, recorded(r.t, "send_ok.json")}
	if len(r.replies) > 0 {
		reply, r.replies = r.replies[0], r.replies[1:]
	}
	return &http.Response{StatusCode: reply.status, Header: http.Header{}, Body: io.NopCloser(bytes.NewReader(reply.body)), Request: req}, nil
}

func newBot(t *testing.T) (*Bot, *replay, *time.Time) {
	t.Helper()
	b, err := NewBot(botFixture, chatFixture)
	if err != nil {
		t.Fatal(err)
	}
	r := &replay{t: t}
	now := time.Date(2026, 12, 6, 10, 0, 0, 0, time.UTC)
	b.HTTP = &http.Client{Transport: r}
	b.Now = func() time.Time { return now }
	return b, r, &now
}

// An alert is one sendMessage call: plain text to the watcher's chat, link
// previews off, no button and no parse mode.
func TestBotSendsPlainText(t *testing.T) {
	b, r, _ := newBot(t)
	text := alertText(&Entry{Host: "web-fixture-01"}, condSilent, true)
	if err := b.Send(context.Background(), text); err != nil {
		t.Fatal(err)
	}
	if len(r.bodies) != 1 {
		t.Fatalf("%d calls", len(r.bodies))
	}
	var msg map[string]any
	if err := json.Unmarshal([]byte(r.bodies[0]), &msg); err != nil {
		t.Fatal(err)
	}
	if msg["chat_id"] != float64(chatFixture) || msg["text"] != "watch: host web-fixture-01 is silent\nmissed heartbeats: 3\nlast heartbeat: never" {
		t.Fatalf("message: %s", r.bodies[0])
	}
	if _, ok := msg["parse_mode"]; ok || msg["reply_markup"] != nil || len(msg) != 3 {
		t.Fatalf("message is not plain text with no button: %s", r.bodies[0])
	}
	if preview, _ := msg["link_preview_options"].(map[string]any); preview["is_disabled"] != true {
		t.Fatalf("link previews are on: %s", r.bodies[0])
	}
}

// A recorded 429 reply is waited out for the time Telegram names: no call is
// made before it, and the error never holds the token.
func TestBotWaitsOutA429(t *testing.T) {
	b, r, now := newBot(t)
	r.replies = []recordedReply{{http.StatusTooManyRequests, recorded(t, "send_429.json")}}
	err := b.Send(context.Background(), "watch: fixture")
	if err == nil || !strings.Contains(err.Error(), "retry after 7s") || strings.Contains(err.Error(), botFixture) {
		t.Fatalf("got %v", err)
	}
	*now = now.Add(6 * time.Second)
	if err := b.Send(context.Background(), "watch: fixture"); err == nil || len(r.bodies) != 1 {
		t.Fatalf("a call was made inside the pause: %v, %d calls", err, len(r.bodies))
	}
	*now = now.Add(time.Second)
	if err := b.Send(context.Background(), "watch: fixture"); err != nil || len(r.bodies) != 2 {
		t.Fatalf("after the pause: %v, %d calls", err, len(r.bodies))
	}

	r.replies = []recordedReply{{http.StatusBadGateway, []byte("bad gateway")}}
	if err := b.Send(context.Background(), "watch: fixture"); err == nil || strings.Contains(err.Error(), botFixture) {
		t.Fatalf("got %v", err)
	}
}

func TestBotFromEnv(t *testing.T) {
	env := func(m map[string]string) func(string) string { return func(k string) string { return m[k] } }
	if b, err := BotFromEnv(env(nil)); b != nil || err != nil {
		t.Fatalf("no token: %v, %v", b, err)
	}
	if _, err := BotFromEnv(env(map[string]string{EnvToken: botFixture})); err == nil {
		t.Fatal("a token with no chat id was accepted")
	}
	if _, err := BotFromEnv(env(map[string]string{EnvToken: "fixture/../x", EnvChat: "-9001"})); err == nil {
		t.Fatal("a token that changes the address was accepted")
	}
	b, err := BotFromEnv(env(map[string]string{EnvToken: botFixture, EnvChat: " -9001 "}))
	if err != nil || b.chat != chatFixture {
		t.Fatalf("got %+v, %v", b, err)
	}
}
