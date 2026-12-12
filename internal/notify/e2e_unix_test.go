//go:build unix

package notify

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"web-edge-agent/internal/agent"
	"web-edge-agent/internal/attach"
	"web-edge-agent/internal/frontdoor"
)

type noCommands struct{ t *testing.T }

func (n noCommands) Run(_ context.Context, c attach.Command) error {
	n.t.Errorf("the agent ran %v", c.Argv)
	return nil
}

// hitQueue is a hit queue file the test writes the way a front door does.
type hitQueue struct {
	t    *testing.T
	path string
	mem  []byte
	ring *frontdoor.Ring
}

func newHitQueue(t *testing.T, path string, slots int) *hitQueue {
	t.Helper()
	q := &hitQueue{t: t, path: path, mem: make([]byte, frontdoor.RingSize(slots, 0))}
	var err error
	if q.ring, err = frontdoor.NewRing(q.mem, slots, 0); err != nil {
		t.Fatal(err)
	}
	return q
}

// put records hits and writes the file in place: the records first, the
// header that counts them last, so a reader never sees a count ahead of its
// records.
func (q *hitQueue) put(recs ...frontdoor.Record) {
	q.t.Helper()
	for i := range recs {
		q.ring.Put(&recs[i])
	}
	f, err := os.OpenFile(q.path, os.O_WRONLY|os.O_CREATE, 0o640)
	if err != nil {
		q.t.Fatal(err)
	}
	defer f.Close()
	const header = 64
	if _, err := f.WriteAt(q.mem[header:], header); err != nil {
		q.t.Fatal(err)
	}
	if _, err := f.WriteAt(q.mem[:header], 0); err != nil {
		q.t.Fatal(err)
	}
}

// lab is both halves of the agent over the real socket, with Telegram
// replayed. No connection leaves the test.
type lab struct {
	t      *testing.T
	dir    string
	queue  *hitQueue
	now    atomic.Int64 // the agent's clock, in seconds after t0
	replay *replay
	log    *safeLog
	stop   func()
}

func (l *lab) clock() time.Time { return t0.Add(time.Duration(l.now.Load()) * time.Second) }

// startLab starts "agent run" with the hits in before already in its queue,
// waits for its socket, and starts "agent notify". The test's name is part
// of the socket's path: a long name does not fit a socket address.
func startLab(t *testing.T, r *replay, slots int, before ...frontdoor.Record) *lab {
	t.Helper()
	l := &lab{t: t, dir: t.TempDir(), replay: r, log: &safeLog{}}
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	der, _ := x509.MarshalPKIXPublicKey(pub)
	os.WriteFile(filepath.Join(l.dir, agent.FilePublicKey), pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}), 0o644)
	other := t.TempDir()
	l.queue = newHitQueue(t, filepath.Join(other, "hits"), slots)
	l.queue.put(before...)
	cfg := &agent.Config{Host: "web-fixture-01", HostRoot: other, Sites: []agent.Site{{Name: "fixture-site", Port: 443, HitQueue: l.queue.path}}}
	env := &agent.Env{GOOS: "linux", Now: l.clock, Runner: noCommands{t},
		Output: func(context.Context, []string) (string, error) { return "", errors.New("not in the fixture") }}

	ctx, cancel := context.WithCancel(context.Background())
	agentDone := make(chan error, 1)
	go func() { agentDone <- agent.Run(ctx, l.dir, cfg, env) }()
	for i := 0; ; i++ {
		if _, err := os.Stat(filepath.Join(l.dir, agent.FileSocket)); err == nil {
			break
		}
		select {
		case err := <-agentDone:
			t.Fatalf("the agent stopped: %v", err)
		default:
		}
		if i > 300 {
			t.Fatal("the agent's socket never opened")
		}
		time.Sleep(10 * time.Millisecond)
	}
	notifyDone := make(chan error, 1)
	go func() {
		notifyDone <- Serve(ctx, filepath.Join(l.dir, agent.FileSocket), Config{Token: botFixture, ChatID: chat, Allow: []int64{operator},
			HTTP: &http.Client{Transport: r}, Rand: &countingRand{}, Log: l.log, Now: func() time.Time { return t0 },
			Sleep: func(context.Context, time.Duration) {}})
	}()
	stopped := false
	l.stop = func() {
		if !stopped {
			stopped = true
			cancel()
			<-agentDone
			<-notifyDone
		}
	}
	t.Cleanup(l.stop)
	return l
}

// until waits for ok, for at most 20 seconds.
func (l *lab) until(what string, ok func() bool) {
	l.t.Helper()
	deadline := time.Now().Add(20 * time.Second)
	for !ok() {
		if time.Now().After(deadline) {
			l.t.Fatalf("%s\nmessages:\n%s\nlog: %s", what, strings.Join(l.replay.texts(l.t), "\n--\n"), l.log.String())
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// file reads one JSON file of the agent's directory.
func (l *lab) file(name string, v any) {
	if data, err := os.ReadFile(filepath.Join(l.dir, name)); err == nil {
		json.Unmarshal(data, v)
	}
}

// sending waits until the agent took the hello of a notifier that sends.
func (l *lab) sending() {
	l.t.Helper()
	l.until("the notifier never connected", func() bool {
		var run struct {
			Sending bool `json:"notifier_sending"`
		}
		l.file("run.json", &run)
		return run.Sending
	})
}

// with returns the messages sent so far whose text contains part.
func (l *lab) with(part string) []string {
	var out []string
	for _, text := range l.replay.texts(l.t) {
		if strings.Contains(text, part) {
			out = append(out, text)
		}
	}
	return out
}

// Both halves over the real socket, with Telegram replayed: a recorded hit
// becomes one message, the operator's recorded tap resolves that case once,
// and the stranger's tap and the typed "approve" before it change nothing.
func TestHitToTelegramAndBack(t *testing.T) {
	r := &replay{t: t, afterSend: true, tapFor: "origin.foreign", updates: [][]byte{fixture(t, "updates_stranger.json"),
		fixture(t, "updates_typed.json"), fixture(t, "updates_button.json"), fixture(t, "updates_button.json")}}
	l := startLab(t, r, 8)
	l.sending()
	l.queue.put(frontdoor.Record{Time: t0, Source: netip.MustParseAddr("198.51.100.7"), Flags: frontdoor.FlagHit, Count: 1,
		Method: "POST", Path: "/transfer", Rule: "origin.foreign", Action: "alert_only"})

	type savedCase struct {
		ID      uint64            `json:"id"`
		Rule    string            `json:"rule"`
		State   string            `json:"state"`
		History []json.RawMessage `json:"history"`
	}
	var hit savedCase
	l.until("the case of the hit was not resolved", func() bool {
		var got struct {
			Cases []savedCase `json:"cases"`
		}
		l.file(agent.FileCases, &got)
		for _, c := range got.Cases {
			if c.Rule == "origin.foreign" {
				hit = c
			}
		}
		return hit.State == "resolved" && len(r.to("getUpdates")) >= 5
	})
	l.stop()

	if len(hit.History) != 1 {
		t.Fatalf("the case after the recorded updates: %+v", hit)
	}
	sent := l.with("rule: origin.foreign")
	want := fmt.Sprintf("case %d\nhost: web-fixture-01\nrule: origin.foreign\nunit: fixture-site\nstatus: open\naction: alert_only", hit.ID)
	if len(sent) != 2 || !strings.HasPrefix(sent[0], want) || !strings.Contains(sent[1], "status: resolved") {
		t.Fatalf("messages of the case: %q", sent)
	}
	for _, c := range r.to("sendMessage") {
		if strings.Contains(c.body, "/transfer") {
			t.Fatal("the request path reached Telegram")
		}
	}
	if n := len(r.to("answerCallbackQuery")); n != 1 {
		t.Fatalf("%d taps were answered, want the operator's one", n)
	}
	if strings.Contains(l.log.String(), botFixture) {
		t.Fatal("the bot token was logged")
	}
}

// The live finding, replayed. Hits that were there before the notifier first
// connected are one backlog summary; a needs_help case has its own message.
// Then a burst of 100 rejected hits from one source is the first case and,
// when the digest window ends, one digest. Telegram's recorded 429 reply to
// the first send loses nothing. Everything is acknowledged: nothing waits on
// disk at the end.
func TestBacklogThenDigest(t *testing.T) {
	hit := func(i int, source, rule string) frontdoor.Record {
		return frontdoor.Record{Time: t0.Add(time.Duration(i%50) * time.Second), Source: netip.MustParseAddr(source), Flags: frontdoor.FlagHit,
			Count: 1, Method: "GET", Path: "/private/report", Rule: rule, Action: "reject"}
	}
	var before []frontdoor.Record
	for i := 0; i < 5; i++ {
		before = append(before, hit(i, "198.51.100.7", fmt.Sprintf("sqli.fixture-old-%d", i)))
	}
	r := &replay{t: t, tooMany: [][]byte{fixture(t, "reply_429.json")}}
	l := startLab(t, r, 256, before...)
	l.sending()
	l.until("no backlog summary", func() bool { return len(l.with("backlog:")) == 1 })
	want := "backlog: cases from before this notifier was sending\nhost: web-fixture-01\ncases: 5\nstatus contained: 5\nsqli: 5"
	if got := l.with("backlog:")[0]; got != want {
		t.Fatalf("backlog summary:\n%s", got)
	}
	if len(l.with("rule: sqli.fixture-old")) != 0 {
		t.Fatal("a case of the backlog was also sent as its own message")
	}

	var burst []frontdoor.Record
	for i := 0; i < 100; i++ {
		burst = append(burst, hit(i, "203.0.113.9", fmt.Sprintf("%s.fixture-%03d", []string{"sqli", "traversal"}[i%2], i)))
	}
	l.queue.put(burst...)
	l.until("the first case of the burst has no message", func() bool { return len(l.with("rule: sqli.fixture-000")) == 1 })
	l.now.Store(11 * 60) // the digest window ends
	l.until("no digest", func() bool { return len(l.with("digest:")) == 1 })
	wantDigest := "digest: hits already rejected\nhost: web-fixture-01\nsource: 203.0.113.9\ncases: 99\nrequests rejected: 99\n" +
		"first: 2026-12-06T10:00:00Z\nlast: 2026-12-06T10:00:49Z\ntraversal: 50\nsqli: 49"
	if got := l.with("digest:")[0]; got != wantDigest {
		t.Fatalf("digest:\n%s", got)
	}
	l.until("messages still wait on disk", func() bool {
		var out struct {
			Entries []json.RawMessage `json:"entries"`
		}
		out.Entries = []json.RawMessage{nil}
		l.file(agent.FileOutbox, &out)
		return len(out.Entries) == 0
	})
	l.stop()

	help := 0
	for _, text := range r.texts(t) {
		switch {
		case strings.HasPrefix(text, "backlog:"), strings.HasPrefix(text, "digest:"), strings.Contains(text, "rule: sqli.fixture-000\n"):
		case strings.Contains(text, "status: needs_help"):
			help++
		default:
			t.Fatalf("a message that is none of the expected ones:\n%s", text)
		}
	}
	if help == 0 || len(l.with("backlog:")) != 1 || len(l.with("digest:")) != 1 {
		t.Fatalf("%d needs_help messages, %d summaries, %d digests", help, len(l.with("backlog:")), len(l.with("digest:")))
	}
	// The 429 was answered by sending the same message again, once.
	calls := r.to("sendMessage")
	if len(calls) != r.sent+1 || calls[0].body != calls[1].body {
		t.Fatalf("%d sendMessage calls for %d accepted messages", len(calls), r.sent)
	}
	for _, c := range calls {
		if strings.Contains(c.body, "/private") {
			t.Fatal("a request path reached Telegram")
		}
	}
	if text := l.log.String(); strings.Contains(text, "not delivered") || strings.Contains(text, botFixture) {
		t.Fatalf("log: %s", text)
	}
}
