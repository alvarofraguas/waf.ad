package notify

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"web-edge-agent/internal/agent/wire"
	"web-edge-agent/internal/agent/wire/wiretest"
	"web-edge-agent/internal/center"
	"web-edge-agent/internal/watch"
)

const fleetHost = "web-fixture-01"

// fleetAlerts keeps what the watcher's bot would send.
type fleetAlerts struct {
	mu   sync.Mutex
	sent []string
}

func (a *fleetAlerts) Send(_ context.Context, text string) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.sent = append(a.sent, text)
	return nil
}

func (a *fleetAlerts) all() []string {
	a.mu.Lock()
	defer a.mu.Unlock()
	return append([]string(nil), a.sent...)
}

// fleet is a real watcher on a loopback listener: the certificate authority,
// the enrollment and the check-in endpoint of internal/center, over TLS.
type fleet struct {
	t      *testing.T
	dir    string
	store  *center.Store
	w      *watch.Watcher
	srv    *httptest.Server
	alerts *fleetAlerts
}

func newFleet(t *testing.T) *fleet {
	t.Helper()
	f := &fleet{t: t, dir: t.TempDir(), alerts: &fleetAlerts{}}
	if err := center.InitCA(f.dir, []string{"127.0.0.1"}, time.Now()); err != nil {
		t.Fatal(err)
	}
	var err error
	if f.store, err = center.OpenStore(f.dir); err != nil {
		t.Fatal(err)
	}
	ca, err := center.LoadCA(f.dir)
	if err != nil {
		t.Fatal(err)
	}
	if f.w, err = watch.Open(f.dir, f.store, time.Now()); err != nil {
		t.Fatal(err)
	}
	f.w.Alert = f.alerts
	cfg, err := center.TLSConfig(f.dir, ca)
	if err != nil {
		t.Fatal(err)
	}
	f.srv = httptest.NewUnstartedServer(f.w.Handler(ca))
	f.srv.TLS = cfg
	f.srv.StartTLS()
	t.Cleanup(f.srv.Close)
	return f
}

func (f *fleet) token(host string) string {
	f.t.Helper()
	token, err := f.store.MintToken(host, time.Hour, time.Now())
	if err != nil {
		f.t.Fatal(err)
	}
	return token
}

// row sweeps and returns the roster line of host.
func (f *fleet) row(host string) watch.Row {
	f.t.Helper()
	if err := f.w.Sweep(context.Background()); err != nil {
		f.t.Fatal(err)
	}
	rows, _, err := watch.Roster(f.dir, f.store)
	if err != nil {
		f.t.Fatal(err)
	}
	for _, r := range rows {
		if r.Host == host {
			return r
		}
	}
	return watch.Row{Host: host, State: "not enrolled"}
}

// until waits for the watcher to have what the notifier sent.
func (f *fleet) until(what string, ok func(watch.Row) bool) watch.Row {
	f.t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for {
		row := f.row(fleetHost)
		if ok(row) {
			return row
		}
		if time.Now().After(deadline) {
			f.t.Fatalf("the watcher never had: %s (row %+v)", what, row)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// watched returns a notifier configured for the fleet's watcher, with the
// real clock: the certificates are checked against it.
func (f *fleet) watched(t *testing.T, state, token string, change func(*Config)) (*Notifier, *replay, *safeLog) {
	t.Helper()
	log := &safeLog{}
	n, r, _ := newNotifier(t, func(c *Config) {
		c.Now = time.Now
		c.Log = log
		c.StateDir = state
		c.WatchURL = f.srv.URL
		c.WatchCA = filepath.Join(f.dir, "ca.crt")
		c.WatchToken = token
		if change != nil {
			change(c)
		}
	})
	r.afterSend = true // an empty long poll takes a moment, as a real one does
	t.Cleanup(func() {
		if n.watch != nil && n.watch.client != nil {
			n.watch.client.CloseIdleConnections()
		}
	})
	return n, r, log
}

// The notifier enrolls with the one-time token, keeps the client key in its
// own state directory, and forwards the agent's heartbeat over mutual TLS.
// A heartbeat is not a Telegram message and is not acknowledged.
func TestHeartbeatIsForwardedOverMutualTLS(t *testing.T) {
	f := newFleet(t)
	state := filepath.Join(t.TempDir(), "notify-state")
	token := f.token(fleetHost)
	n, r, log := f.watched(t, state, token, nil)
	a := runNotifier(t, n)
	if h, ok := a.next().(wire.Hello); !ok || !h.Sending {
		t.Fatalf("first line: %+v", h)
	}
	hb := wiretest.Heartbeat(fleetHost)
	hb.PackSequence = 12
	a.write(wiretest.Line(t, hb))
	row := f.until("the heartbeat", func(r watch.Row) bool { return r.Entry.Heartbeat != nil })
	if row.State != watch.StateOK || row.Entry.Heartbeat.PackSequence != 12 || row.Entry.Heartbeat.Host != fleetHost || row.Entry.PollConflict {
		t.Fatalf("roster row: %+v", row)
	}
	if !strings.Contains(log.String(), "enrolled with the fleet watcher") || strings.Contains(log.String(), token) {
		t.Fatalf("log:\n%s", log)
	}
	for _, name := range []string{watchKeyFile, watchCertFile} {
		info, err := os.Stat(filepath.Join(state, name))
		if err != nil || os.PathSeparator == '/' && info.Mode().Perm() != 0o600 {
			t.Fatalf("%s: %v, %v", name, info, err)
		}
	}
	key, _ := os.ReadFile(filepath.Join(state, watchKeyFile))

	// The next line the agent reads is the ack of a notice, not of the
	// heartbeat, and the heartbeat made no Telegram call.
	m := notice()
	m.ID = 9
	line, err := wire.EncodeNotice(m)
	if err != nil {
		t.Fatal(err)
	}
	a.write(line)
	if ack, ok := a.next().(wire.Ack); !ok || ack.ID != 9 {
		t.Fatalf("got %+v, want the ack of the notice", ack)
	}
	if sent := r.texts(t); len(sent) != 1 || strings.Contains(sent[0], "heartbeat") {
		t.Fatalf("messages: %q", sent)
	}

	// A second heartbeat goes out on the same enrollment.
	hb.PackSequence = 13
	a.write(wiretest.Line(t, hb))
	f.until("the second heartbeat", func(r watch.Row) bool { return r.Entry.Heartbeat != nil && r.Entry.Heartbeat.PackSequence == 13 })

	// A notifier that restarts uses the key and certificate it kept: it
	// needs no token.
	n2, _, _ := f.watched(t, state, "", nil)
	hb.PackSequence = 14
	if !n2.report(context.Background(), &hb) {
		t.Fatal("the restarted notifier's report was not taken")
	}
	if now, _ := os.ReadFile(filepath.Join(state, watchKeyFile)); !bytes.Equal(key, now) {
		t.Fatal("the restart replaced the client key")
	}

	// The token was spent: another notifier cannot enroll as this host
	// with it, and its report does not reach the roster.
	n3, _, log3 := f.watched(t, filepath.Join(t.TempDir(), "thief"), token, nil)
	hb.PackSequence = 99
	if n3.report(context.Background(), &hb) || !strings.Contains(log3.String(), "enrollment refused") {
		t.Fatalf("a spent token enrolled; log:\n%s", log3)
	}
	if row := f.row(fleetHost); row.Entry.Heartbeat.PackSequence != 14 {
		t.Fatalf("roster row after the refused enrollment: %+v", row.Entry.Heartbeat)
	}
}

// A heartbeat goes to the watcher while a message waits for Telegram, so a
// host whose chat is slow is not called silent.
func TestHeartbeatDoesNotWaitForTelegram(t *testing.T) {
	f := newFleet(t)
	hold := make(chan struct{})
	g := &gate{hold: hold}
	n, _, _ := f.watched(t, t.TempDir(), f.token(fleetHost), func(c *Config) {
		g.next = c.HTTP.Transport
		c.HTTP = &http.Client{Transport: g}
	})
	a := runNotifier(t, n)
	a.next() // hello
	m := notice()
	m.ID = 4
	line, err := wire.EncodeNotice(m)
	if err != nil {
		t.Fatal(err)
	}
	a.write(line)
	a.write(wiretest.Line(t, wiretest.Heartbeat(fleetHost)))
	f.until("the heartbeat sent behind a waiting notice", func(r watch.Row) bool { return r.Entry.Heartbeat != nil })
	close(hold)
	if ack, ok := a.next().(wire.Ack); !ok || ack.ID != 4 {
		t.Fatalf("got %+v, want the ack of the notice", ack)
	}
}

// The watcher takes a heartbeat only for the host the certificate names,
// and the notifier trusts only the authority it was given.
func TestWatcherLinkIsBoundToHostAndAuthority(t *testing.T) {
	f := newFleet(t)
	n, _, log := f.watched(t, t.TempDir(), f.token(fleetHost), nil)
	other := wiretest.Heartbeat("web-fixture-02")
	if n.report(context.Background(), &other) || !strings.Contains(log.String(), "status 403") {
		t.Fatalf("a heartbeat for another host was taken; log:\n%s", log)
	}
	if row := f.row(fleetHost); row.Entry.Heartbeat != nil {
		t.Fatalf("roster row: %+v", row)
	}

	// Another authority's file: the enrollment call is not made to a server
	// this notifier cannot verify, and the token stays unspent.
	elsewhere := t.TempDir()
	if err := center.InitCA(elsewhere, []string{"127.0.0.1"}, time.Now()); err != nil {
		t.Fatal(err)
	}
	token := f.token(fleetHost)
	hb := wiretest.Heartbeat(fleetHost)
	state := t.TempDir()
	wrong, _, wrongLog := f.watched(t, state, token, func(c *Config) { c.WatchCA = filepath.Join(elsewhere, "ca.crt") })
	if wrong.report(context.Background(), &hb) || !strings.Contains(wrongLog.String(), "enrollment call failed") {
		t.Fatalf("a watcher of another authority was trusted; log:\n%s", wrongLog)
	}
	right, _, _ := f.watched(t, state, token, nil)
	if !right.report(context.Background(), &hb) {
		t.Fatal("the token was spent by the refused call")
	}
}

// A 409 from getUpdates is told to the watcher, which alerts through its own
// bot: stolen polling is reported even when the host's chat is not read.
func TestPollConflictIsToldToTheWatcher(t *testing.T) {
	f := newFleet(t)
	g := &gate{}
	n, r, log := f.watched(t, t.TempDir(), f.token(fleetHost), func(c *Config) {
		g.next = c.HTTP.Transport
		c.HTTP = &http.Client{Transport: g}
	})
	ctx := context.Background()
	hb := wiretest.Heartbeat(fleetHost)
	if !n.report(ctx, &hb) {
		t.Fatalf("heartbeat not taken; log:\n%s", log)
	}
	g.set(func(g *gate) { g.conflict = fixture(t, "updates_conflict.json") })
	for i := 0; i < 3; i++ {
		n.Poll(ctx)
	}
	row := f.row(fleetHost)
	if !row.Entry.PollConflict {
		t.Fatalf("the watcher was not told: %+v", row)
	}
	alerts := f.alerts.all()
	if len(alerts) != 1 || !strings.Contains(alerts[0], "host "+fleetHost+": another poller holds its bot") {
		t.Fatalf("watcher alerts: %q", alerts)
	}
	if sent := r.texts(t); len(sent) != 1 || !strings.HasPrefix(sent[0], "needs_help: another poller holds this host's bot") {
		t.Fatalf("local notices: %q", sent)
	}
	// The next heartbeat still carries it.
	if !n.report(ctx, &hb) || !f.row(fleetHost).Entry.PollConflict {
		t.Fatal("the conflict was dropped by the next heartbeat")
	}
}

// With no watcher configured a heartbeat is read and goes nowhere.
func TestNoWatcherConfigured(t *testing.T) {
	n, r, _ := newNotifier(t, nil)
	hb := wiretest.Heartbeat(fleetHost)
	if n.report(context.Background(), &hb) || len(r.calls) != 0 {
		t.Fatalf("%d calls with no watcher", len(r.calls))
	}
	if _, err := New(Config{WatchURL: "https://watch.fixture.example:8444"}); err == nil {
		t.Fatal("a watcher with no state directory and no authority was accepted")
	}
}

func TestClearEnvTokenAfterEnrollment(t *testing.T) {
	dir := t.TempDir()
	envFile := filepath.Join(dir, "notify.env")
	content := "WEA_TELEGRAM_BOT_TOKEN=abc\nWEA_WATCH_ENROLL_TOKEN=secret-one-time\nWEA_WATCH_URL=https://watch:8444\n"
	if err := os.WriteFile(envFile, []byte(content), 0o640); err != nil {
		t.Fatal(err)
	}
	n := &Notifier{cfg: Config{EnvFile: envFile}}
	n.clearEnvToken()
	got, err := os.ReadFile(envFile)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(got), "secret-one-time") {
		t.Fatalf("token not cleared: %s", got)
	}
	if !strings.Contains(string(got), "WEA_WATCH_ENROLL_TOKEN=\n") {
		t.Fatalf("token line missing: %s", got)
	}
	if !strings.Contains(string(got), "WEA_TELEGRAM_BOT_TOKEN=abc") {
		t.Fatalf("other env vars disturbed: %s", got)
	}
}

// A spent enrollment token is not kept for use. The notifier forgets
// it once it enrolled, marks it spent in its state directory, and a
// notifier that starts with the same token still in its environment (the
// env file is root's and stays as it was) ignores it and says to remove it.
// A failure to clear the env file is logged, not silent.
func TestSpentEnrollmentTokenIsNotKept(t *testing.T) {
	f := newFleet(t)
	state := filepath.Join(t.TempDir(), "notify-state")
	token := f.token(fleetHost)
	envFile := filepath.Join(t.TempDir(), "missing-dir", "notify.env")
	n, _, log := f.watched(t, state, token, func(c *Config) { c.EnvFile = envFile })
	hb := wiretest.Heartbeat(fleetHost)
	if !n.report(context.Background(), &hb) {
		t.Fatalf("first report; log:\n%s", log)
	}
	if n.cfg.WatchToken != "" {
		t.Fatal("the spent token is still held")
	}
	if !strings.Contains(log.String(), "could not be cleared") || strings.Contains(log.String(), token) {
		t.Fatalf("the failure to clear the env file was not logged, or the token was; log:\n%s", log)
	}
	n2, _, log2 := f.watched(t, state, token, nil)
	if n2.cfg.WatchToken != "" || !strings.Contains(log2.String(), "already spent") || strings.Contains(log2.String(), token) {
		t.Fatalf("a restarted notifier kept the spent token; log:\n%s", log2)
	}
	if !n2.report(context.Background(), &hb) {
		t.Fatalf("report with the kept certificate; log:\n%s", log2)
	}
}

// The client key and the state directory are the notifier's alone. A
// key file or a directory others can read is tightened before use, and a
// key that is a link is refused.
func TestSecretFileModesAreChecked(t *testing.T) {
	if os.PathSeparator != '/' {
		t.Skip("file modes are unix")
	}
	f := newFleet(t)
	state := filepath.Join(t.TempDir(), "notify-state")
	n, _, log := f.watched(t, state, f.token(fleetHost), nil)
	hb := wiretest.Heartbeat(fleetHost)
	if !n.report(context.Background(), &hb) {
		t.Fatalf("first report; log:\n%s", log)
	}
	key := filepath.Join(state, watchKeyFile)
	if err := os.Chmod(key, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(state, 0o755); err != nil {
		t.Fatal(err)
	}
	n2, _, log2 := f.watched(t, state, "", nil)
	if !n2.report(context.Background(), &hb) {
		t.Fatalf("report; log:\n%s", log2)
	}
	for path, want := range map[string]os.FileMode{key: 0o600, state: 0o700} {
		if info, err := os.Stat(path); err != nil || info.Mode().Perm() != want {
			t.Fatalf("%s: %v %v, want %o", path, info.Mode(), err, want)
		}
	}
	if !strings.Contains(log2.String(), "tightened") {
		t.Fatalf("log:\n%s", log2)
	}
	// A key that is a link is not followed.
	moved := filepath.Join(t.TempDir(), "elsewhere.key")
	if err := os.Rename(key, moved); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(moved, key); err != nil {
		t.Fatal(err)
	}
	n3, _, log3 := f.watched(t, state, "", nil)
	if n3.report(context.Background(), &hb) || !strings.Contains(log3.String(), "not a regular file") {
		t.Fatalf("a linked key was used; log:\n%s", log3)
	}
}

// An env file every account can read is reported at start.
func TestWorldReadableEnvFileIsReported(t *testing.T) {
	if os.PathSeparator != '/' {
		t.Skip("file modes are unix")
	}
	envFile := filepath.Join(t.TempDir(), "notify.env")
	if err := os.WriteFile(envFile, []byte("WEA_TELEGRAM_CHAT_ID=-5001\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(envFile, 0o644); err != nil {
		t.Fatal(err)
	}
	log := &safeLog{}
	if _, err := New(Config{EnvFile: envFile, Log: log}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(log.String(), "can be read by every account") {
		t.Fatalf("log:\n%s", log)
	}
}

// The notifier's own HTTP client sends no plain-http request through a
// proxy named in the environment: an Ollama endpoint on http would hand the
// key to it. An https request may still go through one (as a tunnel).
func TestDefaultClientSendsNoPlainHTTPThroughAProxy(t *testing.T) {
	t.Setenv("HTTP_PROXY", "http://proxy.fixture.example:3128")
	t.Setenv("http_proxy", "http://proxy.fixture.example:3128")
	n, err := New(Config{})
	if err != nil {
		t.Fatal(err)
	}
	tr, ok := n.http.Transport.(*http.Transport)
	if !ok || tr.Proxy == nil {
		t.Fatalf("the notifier's client has no transport of its own: %T", n.http.Transport)
	}
	req, _ := http.NewRequest(http.MethodPost, "http://ollama.fixture.example:11434/v1/chat/completions", nil)
	if u, err := tr.Proxy(req); err != nil || u != nil {
		t.Fatalf("a plain-http request goes through %v (%v)", u, err)
	}
}

// A certificate near its expiry is renewed by a notifier that keeps running,
// the watcher takes the renewed one, and the old one speaks for no one.
func TestWatcherCertificateRenewal(t *testing.T) {
	f := newFleet(t)
	state := t.TempDir()
	n, _, log := f.watched(t, state, f.token(fleetHost), nil)
	hb := wiretest.Heartbeat(fleetHost)
	if !n.report(context.Background(), &hb) {
		t.Fatalf("first report; log:\n%s", log)
	}
	first, _ := os.ReadFile(filepath.Join(state, watchCertFile))

	// Twenty days before the certificate ends, the same notifier renews.
	n.cfg.Now = func() time.Time { return time.Now().Add(center.ClientLifetime - 20*24*time.Hour) }
	if !n.report(context.Background(), &hb) {
		t.Fatalf("report after renewal; log:\n%s", log)
	}
	second, _ := os.ReadFile(filepath.Join(state, watchCertFile))
	if bytes.Equal(first, second) || !strings.Contains(log.String(), "renewed watcher certificate") {
		t.Fatalf("not renewed; log:\n%s", log)
	}
	// It keeps reporting with the renewed certificate.
	if !n.report(context.Background(), &hb) {
		t.Fatalf("second report after renewal; log:\n%s", log)
	}
	block, _ := pem.Decode(first)
	old, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.store.Authenticate(old); err == nil {
		t.Fatal("the certificate the renewal replaced still speaks for the host")
	}
}

// End-to-end: the notifier queues blocking/containment notices and digests,
// ignores observe-only and loopback addresses, and delivers source signals over
// mTLS to the watcher's perimeter ban store.
func TestWatcherSourceSignalsEndToEnd(t *testing.T) {
	f := newFleet(t)
	if err := f.w.EnableFirewalls(&watch.FirewallConfig{Threshold: 3, TTL: "1h"}, time.Now()); err != nil {
		t.Fatal(err)
	}
	defer f.w.Close()

	n, _, log := f.watched(t, t.TempDir(), f.token(fleetHost), nil)
	ctx := context.Background()

	// Observe-only, resolved, and loopback notices are ignored.
	n.noteWatchNotice(ctx, wire.Notice{CaseID: 1, Host: fleetHost, Rule: "sqli.union", Action: "alert_only", Status: "open", Source: "203.0.113.10", Count: 10})
	n.noteWatchNotice(ctx, wire.Notice{CaseID: 2, Host: fleetHost, Rule: "sqli.union", Action: "reject", Status: "resolved", Source: "203.0.113.11", Count: 10})
	n.noteWatchNotice(ctx, wire.Notice{CaseID: 3, Host: fleetHost, Rule: "sqli.union", Action: "reject", Status: "open", Source: "127.0.0.1", Count: 10})

	// Reject + digest for 203.0.113.50 reach threshold 3 and get banned on next report.
	n.noteWatchNotice(ctx, wire.Notice{CaseID: 4, Host: fleetHost, Rule: "ssti.jinja", Action: "reject", Status: "open", Source: "203.0.113.50", Count: 2})
	n.noteWatchDigest(ctx, wire.Digest{ID: 1, Host: fleetHost, Source: "203.0.113.50", Cases: 1, Requests: 2})

	hb := wiretest.Heartbeat(fleetHost)
	if !n.report(ctx, &hb) {
		t.Fatalf("report failed; log:\n%s", log)
	}
	active := f.w.Bans.Active(time.Now())
	if len(active) != 1 || active[0].IP != "203.0.113.50" || active[0].Hits != 4 {
		t.Fatalf("active bans=%+v", active)
	}
	// Signals were drained after successful delivery.
	if got := n.snapshotWatchSources(time.Now()); len(got) != 0 {
		t.Fatalf("sources not drained: %+v", got)
	}
}

func TestWatcherHeartbeatSourcesEndToEnd(t *testing.T) {
	f := newFleet(t)
	if err := f.w.EnableFirewalls(&watch.FirewallConfig{Threshold: 3, TTL: "1h"}, time.Now()); err != nil {
		t.Fatal(err)
	}
	defer f.w.Close()

	n, _, log := f.watched(t, t.TempDir(), f.token(fleetHost), nil)
	ctx := context.Background()

	hb := wiretest.Heartbeat(fleetHost)
	hb.Sources = []wire.SourceSignal{
		{IP: "203.0.113.77", Rule: "sqli.quote-operator", Hits: 4},
	}
	n.noteWatchHeartbeat(&hb)
	if len(hb.Sources) != 0 {
		t.Fatalf("noteWatchHeartbeat did not strip hb.Sources: %+v", hb.Sources)
	}
	if !n.report(ctx, &hb) {
		t.Fatalf("report failed; log:\n%s", log)
	}
	active := f.w.Bans.Active(time.Now())
	if len(active) != 1 || active[0].IP != "203.0.113.77" || active[0].Hits != 4 {
		t.Fatalf("active bans=%+v", active)
	}
}
