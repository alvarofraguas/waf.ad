package watch_test

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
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

const (
	hostA = "web-fixture-01"
	hostB = "web-fixture-02"
)

// alerts is the watcher's bot in these tests: it keeps what was sent.
type alerts struct {
	mu   sync.Mutex
	sent []string
	fail error
}

func (a *alerts) Send(_ context.Context, text string) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.fail != nil {
		return a.fail
	}
	a.sent = append(a.sent, text)
	return nil
}

// take returns the alerts sent since the last call.
func (a *alerts) take() []string {
	a.mu.Lock()
	defer a.mu.Unlock()
	out := a.sent
	a.sent = nil
	return out
}

// rig is one watcher on a loopback listener with a clock the test moves.
type rig struct {
	t      *testing.T
	dir    string
	store  *center.Store
	ca     *center.CA
	w      *watch.Watcher
	srv    *httptest.Server
	alerts *alerts
	mu     sync.Mutex
	now    time.Time
}

func (r *rig) clock() time.Time {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.now
}

func (r *rig) advance(d time.Duration) {
	r.mu.Lock()
	r.now = r.now.Add(d)
	r.mu.Unlock()
}

func newRig(t *testing.T) *rig {
	t.Helper()
	// The start is the real time, so the certificates made here pass the
	// TLS handshake; the clock only moves forward from it.
	r := &rig{t: t, dir: t.TempDir(), now: time.Now().UTC().Truncate(time.Second), alerts: &alerts{}}
	if err := center.InitCA(r.dir, []string{"127.0.0.1"}, r.now); err != nil {
		t.Fatal(err)
	}
	var err error
	if r.store, err = center.OpenStore(r.dir); err != nil {
		t.Fatal(err)
	}
	if r.ca, err = center.LoadCA(r.dir); err != nil {
		t.Fatal(err)
	}
	r.open()
	cfg, err := center.TLSConfig(r.dir, r.ca)
	if err != nil {
		t.Fatal(err)
	}
	// The handler reads r.w on each call, so a test can restart the watcher.
	r.srv = httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		r.mu.Lock()
		h := r.w.Handler(r.ca)
		r.mu.Unlock()
		h.ServeHTTP(w, req)
	}))
	r.srv.TLS = cfg
	r.srv.StartTLS()
	t.Cleanup(r.srv.Close)
	return r
}

// open starts a watcher over the rig's directory, as a restart does.
func (r *rig) open() {
	r.t.Helper()
	w, err := watch.Open(r.dir, r.store, r.clock())
	if err != nil {
		r.t.Fatal(err)
	}
	w.Alert, w.Now = r.alerts, r.clock
	r.mu.Lock()
	r.w = w
	r.mu.Unlock()
}

func (r *rig) client(cert *tls.Certificate) *http.Client {
	cfg := &tls.Config{RootCAs: r.ca.Pool(), MinVersion: tls.VersionTLS13}
	if cert != nil {
		cfg.Certificates = []tls.Certificate{*cert}
	}
	tr := &http.Transport{TLSClientConfig: cfg}
	r.t.Cleanup(tr.CloseIdleConnections)
	return &http.Client{Transport: tr, Timeout: 10 * time.Second}
}

func post(t testing.TB, c *http.Client, url string, body []byte) (int, []byte) {
	t.Helper()
	resp, err := c.Post(url, "application/json", bytes.NewReader(body))
	if err != nil {
		t.Fatalf("POST %s: %v", url, err)
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, data
}

// enroll enrolls host as its notifier does and returns a client that
// presents the issued certificate.
func (r *rig) enroll(host string) *http.Client {
	r.t.Helper()
	token, err := r.store.MintToken(host, time.Hour, r.clock())
	if err != nil {
		r.t.Fatal(err)
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		r.t.Fatal(err)
	}
	csr, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{}, key)
	if err != nil {
		r.t.Fatal(err)
	}
	body, _ := json.Marshal(center.EnrollRequest{Token: token, CSR: csr, HostInfo: center.HostInfo{OS: "linux"}})
	status, reply := post(r.t, r.client(nil), r.srv.URL+"/v1/enroll", body)
	if status != http.StatusOK {
		r.t.Fatalf("enroll %s: status %d: %s", host, status, reply)
	}
	var resp center.EnrollResponse
	if err := json.Unmarshal(reply, &resp); err != nil {
		r.t.Fatal(err)
	}
	block, _ := pem.Decode([]byte(resp.Certificate))
	if block == nil {
		r.t.Fatal("no certificate in the enroll response")
	}
	return r.client(&tls.Certificate{Certificate: [][]byte{block.Bytes}, PrivateKey: key})
}

// beat sends one heartbeat of host through c and wants it taken.
func (r *rig) beat(c *http.Client, host string, change func(*wire.Heartbeat)) {
	r.t.Helper()
	h := wiretest.Heartbeat(host)
	if change != nil {
		change(&h)
	}
	if status, body := post(r.t, c, r.srv.URL+"/v1/checkin", wiretest.Report(r.t, &h, false)); status != http.StatusNoContent || len(body) != 0 {
		r.t.Fatalf("heartbeat: status %d, body %q; want 204 and no body", status, body)
	}
}

func (r *rig) sweep() []string {
	r.t.Helper()
	r.mu.Lock()
	w := r.w
	r.mu.Unlock()
	if err := w.Sweep(context.Background()); err != nil {
		r.t.Fatal(err)
	}
	return r.alerts.take()
}

func (r *rig) state(host string) string {
	r.t.Helper()
	rows, _, err := watch.Roster(r.dir, r.store)
	if err != nil {
		r.t.Fatal(err)
	}
	for _, row := range rows {
		if row.Host == host {
			return row.State
		}
	}
	return "not on the roster"
}

func one(t *testing.T, got []string, want string) {
	t.Helper()
	if len(got) != 1 || !strings.Contains(got[0], want) {
		t.Fatalf("alerts %q, want one that holds %q", got, want)
	}
}

func none(t *testing.T, got []string) {
	t.Helper()
	if len(got) != 0 {
		t.Fatalf("alerts %q, want none", got)
	}
}

// A host is silent after three missed heartbeats, not before, and the chat
// is told once. It is back when a heartbeat arrives, and the chat is told
// once again.
func TestSilentAfterThreeMissesAndRecovery(t *testing.T) {
	r := newRig(t)
	a := r.enroll(hostA)
	r.beat(a, hostA, nil)
	none(t, r.sweep())
	if got := r.state(hostA); got != watch.StateOK {
		t.Fatalf("state %s after a heartbeat", got)
	}

	// Two missed heartbeats, and the third only just due: not silent.
	for _, step := range []time.Duration{watch.Interval, watch.Interval, watch.Interval} {
		r.advance(step)
		none(t, r.sweep())
	}
	if got := r.state(hostA); got != watch.StateOK {
		t.Fatalf("state %s before the third heartbeat was missed", got)
	}
	// The third is missed.
	r.advance(watch.Interval / 2)
	one(t, r.sweep(), "host "+hostA+" is silent")
	if got := r.state(hostA); got != watch.StateSilent {
		t.Fatalf("state %s after three missed heartbeats", got)
	}
	// Still silent an hour later: nothing is said twice.
	r.advance(time.Hour)
	none(t, r.sweep())

	// One heartbeat brings it back.
	r.beat(a, hostA, nil)
	one(t, r.sweep(), "host "+hostA+" is back")
	if got := r.state(hostA); got != watch.StateOK {
		t.Fatalf("state %s after the heartbeat that ended the silence", got)
	}
	none(t, r.sweep())

	// A host that keeps its minute is never silent.
	for i := 0; i < 10; i++ {
		r.advance(watch.Interval)
		r.beat(a, hostA, nil)
		none(t, r.sweep())
	}
}

// A host that enrolled and never sent a heartbeat is silent three missed
// heartbeats after its enrollment. Another host's heartbeats do not count
// for it.
func TestEnrolledHostThatNeverReports(t *testing.T) {
	r := newRig(t)
	a := r.enroll(hostA)
	r.enroll(hostB)
	r.beat(a, hostA, nil)
	none(t, r.sweep())
	if got := r.state(hostB); got != watch.StateWaiting {
		t.Fatalf("state %s for a host with no heartbeat yet", got)
	}
	for i := 0; i < 3; i++ {
		r.advance(watch.Interval)
		r.beat(a, hostA, nil)
	}
	r.advance(watch.Interval / 2)
	one(t, r.sweep(), "host "+hostB+" is silent")
	if r.state(hostA) != watch.StateOK || r.state(hostB) != watch.StateSilent {
		t.Fatalf("states %s, %s", r.state(hostA), r.state(hostB))
	}
}

// An alert Telegram did not take is owed and sent by a later sweep, once. A
// silence that ended before anyone was told is not told at all.
func TestAlertIsOwedUntilSent(t *testing.T) {
	r := newRig(t)
	a := r.enroll(hostA)
	r.beat(a, hostA, nil)
	r.advance(4 * watch.Interval)
	r.alerts.fail = errors.New("telegram: sendMessage: status 502")
	none(t, r.sweep())
	none(t, r.sweep())
	r.alerts.fail = nil
	one(t, r.sweep(), "is silent")
	none(t, r.sweep())

	b := r.enroll(hostB)
	r.beat(b, hostB, nil)
	r.advance(4 * watch.Interval)
	r.alerts.fail = errors.New("telegram: sendMessage: call failed")
	none(t, r.sweep())
	r.beat(b, hostB, nil)
	r.alerts.fail = nil
	none(t, r.sweep())
}

// A watcher that was down does not call every host silent when it starts,
// and does not forget a silence it already told.
func TestRestartKeepsTheRoster(t *testing.T) {
	r := newRig(t)
	a := r.enroll(hostA)
	b := r.enroll(hostB)
	r.beat(a, hostA, nil)
	r.beat(b, hostB, nil)
	r.advance(4 * watch.Interval)
	r.beat(b, hostB, nil)
	one(t, r.sweep(), "host "+hostA+" is silent")

	// The watcher is down for an hour. No heartbeat could arrive.
	r.advance(time.Hour)
	r.open()
	none(t, r.sweep())
	if r.state(hostA) != watch.StateSilent || r.state(hostB) != watch.StateOK {
		t.Fatalf("states after the restart: %s, %s", r.state(hostA), r.state(hostB))
	}
	// hostB reports within three heartbeats of the restart; hostA does not.
	r.advance(watch.Interval)
	r.beat(b, hostB, nil)
	r.advance(3*watch.Interval + watch.Interval/2)
	one(t, r.sweep(), "host "+hostB+" is silent")
	r.beat(a, hostA, nil)
	one(t, r.sweep(), "host "+hostA+" is back")
}

// S-42: an enrolled host that flips a condition on every report cannot
// flood the alert chat. Each host has a small budget of alerts that refills
// slowly; past it the chat is told once that the host's alerts are held,
// the changes in between fold into the latest state, and that state is told
// when the budget allows. Another host's alerts are not held.
func TestFlappingHostCannotFloodTheChat(t *testing.T) {
	r := newRig(t)
	a := r.enroll(hostA)
	b := r.enroll(hostB)
	r.beat(a, hostA, nil)
	r.beat(b, hostB, nil)
	none(t, r.sweep())
	var got []string
	for i := 0; i < 40; i++ {
		r.beat(a, hostA, func(h *wire.Heartbeat) { h.Integrity = wire.IntegrityFailed })
		got = append(got, r.sweep()...)
		r.beat(a, hostA, nil)
		got = append(got, r.sweep()...)
	}
	if len(got) > 10 {
		t.Fatalf("%d alerts from one flapping host: %q", len(got), got)
	}
	held := 0
	for _, s := range got {
		if strings.Contains(s, "host "+hostA+": its alerts are held") {
			held++
		}
	}
	if held != 1 {
		t.Fatalf("the hold was told %d times: %q", held, got)
	}
	// Another host is told at once.
	r.beat(b, hostB, func(h *wire.Heartbeat) { h.Integrity = wire.IntegrityFailed })
	one(t, r.sweep(), "host "+hostB+": the agent's integrity check failed")
	// The flapping host's last state is failed. Once the budget refills, the
	// chat is told the state as it is now, once.
	r.beat(a, hostA, func(h *wire.Heartbeat) { h.Integrity = wire.IntegrityFailed })
	r.sweep()
	r.advance(time.Hour)
	r.beat(a, hostA, func(h *wire.Heartbeat) { h.Integrity = wire.IntegrityFailed })
	r.beat(b, hostB, func(h *wire.Heartbeat) { h.Integrity = wire.IntegrityFailed })
	r.sweep()
	none(t, r.sweep())
	r.beat(a, hostA, nil)
	one(t, r.sweep(), "host "+hostA+": the agent's integrity check passes again")
}

// The notifier's word that another poller holds its bot, and a failed
// integrity check, are each told once when they start and once when they
// end. A report with no heartbeat does not count as one.
func TestPollConflictAndIntegrityAlerts(t *testing.T) {
	r := newRig(t)
	a := r.enroll(hostA)
	r.beat(a, hostA, nil)
	none(t, r.sweep())

	if status, _ := post(t, a, r.srv.URL+"/v1/checkin", wiretest.Report(t, nil, true)); status != http.StatusNoContent {
		t.Fatalf("status %d", status)
	}
	one(t, r.sweep(), "another poller holds its bot")
	none(t, r.sweep())
	// The conflict report is not a heartbeat: the host still goes silent.
	r.advance(4 * watch.Interval)
	post(t, a, r.srv.URL+"/v1/checkin", wiretest.Report(t, nil, true))
	one(t, r.sweep(), "is silent")
	h := wiretest.Heartbeat(hostA)
	post(t, a, r.srv.URL+"/v1/checkin", wiretest.Report(t, &h, false))
	got := r.sweep()
	if len(got) != 2 || !strings.Contains(got[0], "is back") || !strings.Contains(got[1], "polled by the host alone again") {
		t.Fatalf("alerts %q", got)
	}

	r.beat(a, hostA, func(h *wire.Heartbeat) { h.Integrity = wire.IntegrityFailed })
	one(t, r.sweep(), "integrity check failed")
	r.beat(a, hostA, func(h *wire.Heartbeat) { h.Integrity = wire.IntegrityFailed })
	none(t, r.sweep())
	r.beat(a, hostA, nil)
	one(t, r.sweep(), "integrity check passes again")
}

// The check-in endpoint takes a valid report from the host its certificate
// names and nothing else, and answers with no body.
func TestCheckInValidation(t *testing.T) {
	r := newRig(t)
	a := r.enroll(hostA)
	r.enroll(hostB)
	h := wiretest.Heartbeat(hostA)
	good := wiretest.Report(t, &h, false)
	other := wiretest.Heartbeat(hostB)
	url := r.srv.URL + "/v1/checkin"

	for name, c := range map[string]struct {
		client *http.Client
		body   []byte
		want   int
	}{
		"no client certificate":   {r.client(nil), good, http.StatusUnauthorized},
		"another host's name":     {a, wiretest.Report(t, &other, false), http.StatusForbidden},
		"unknown field":           {a, []byte(strings.TrimSuffix(string(good), "}") + `,"run":"id"}`), http.StatusBadRequest},
		"unknown heartbeat field": {a, bytes.Replace(good, []byte(`"host":`), []byte(`"install":"pkg","host":`), 1), http.StatusBadRequest},
		"unknown status value":    {a, bytes.Replace(good, []byte(`"exec_feed":"ok"`), []byte(`"exec_feed":"restart"`), 1), http.StatusBadRequest},
		"oversize":                {a, append(append([]byte{}, good...), bytes.Repeat([]byte(" "), wire.MaxReport)...), http.StatusRequestEntityTooLarge},
		"oversize field":          {a, bytes.Replace(good, []byte(`"version":"1.0.0-fixture"`), []byte(`"version":"`+strings.Repeat("v", 4000)+`"`), 1), http.StatusBadRequest},
		"a center host report":    {a, []byte(`{"os":"Debian 12","pack_sequence":3}`), http.StatusBadRequest},
		"not json":                {a, []byte("heartbeat"), http.StatusBadRequest},
		"empty":                   {a, nil, http.StatusBadRequest},
	} {
		status, body := post(t, c.client, url, c.body)
		if status != c.want {
			t.Errorf("%s: status %d, want %d", name, status, c.want)
		}
		if name != "no client certificate" && len(body) != 0 {
			t.Errorf("%s: the watcher answered with a body: %q", name, body)
		}
	}
	r.sweep()
	if got := r.state(hostA); got != watch.StateWaiting {
		t.Fatalf("a refused report was recorded: state %s", got)
	}

	r.beat(a, hostA, nil)
	// A revoked host's certificate speaks for no one, and nothing is told
	// about a revoked host.
	if err := r.store.Revoke(hostA); err != nil {
		t.Fatal(err)
	}
	if status, _ := post(t, a, url, good); status != http.StatusForbidden {
		t.Fatalf("a revoked host's heartbeat: status %d", status)
	}
	r.advance(time.Hour)
	for _, text := range r.sweep() {
		if strings.Contains(text, hostA) {
			t.Fatalf("alert about a revoked host: %q", text)
		}
	}
	if got := r.state(hostA); got != watch.StateRevoked {
		t.Fatalf("state %s for a revoked host", got)
	}
}

// The watcher has nothing to hand to a host: no pack call, no case call, and
// no other method on the check-in call.
func TestWatcherSendsNothingToHosts(t *testing.T) {
	r := newRig(t)
	a := r.enroll(hostA)
	for _, path := range []string{"/v1/pack", "/v1/pack?after=0", "/v1/cases", "/v1/checkin", "/", "/roster.json", "/ca.key"} {
		resp, err := a.Get(r.srv.URL + path)
		if err != nil {
			t.Fatal(err)
		}
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode != http.StatusNotFound && resp.StatusCode != http.StatusMethodNotAllowed {
			t.Errorf("GET %s: status %d", path, resp.StatusCode)
		}
		if bytes.Contains(body, []byte("{")) {
			t.Errorf("GET %s returned data: %q", path, body)
		}
	}
	if status, _ := post(t, a, r.srv.URL+"/v1/cases", []byte(`{}`)); status != http.StatusNotFound {
		t.Errorf("POST /v1/cases: status %d", status)
	}
}

func TestRosterIsPrinted(t *testing.T) {
	r := newRig(t)
	a := r.enroll(hostA)
	r.enroll(hostB)
	r.beat(a, hostA, func(h *wire.Heartbeat) { h.Bypass = wire.BypassOn })
	post(t, a, r.srv.URL+"/v1/checkin", wiretest.Report(t, nil, true))
	r.advance(4 * watch.Interval)
	r.sweep()

	rows, sweptAt, err := watch.Roster(r.dir, r.store)
	if err != nil || len(rows) != 2 || !sweptAt.Equal(r.clock()) {
		t.Fatalf("roster: %d rows, swept %s, %v", len(rows), sweptAt, err)
	}
	var out bytes.Buffer
	watch.PrintRoster(&out, rows, sweptAt, r.clock())
	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	if len(lines) != 2 {
		t.Fatalf("roster:\n%s", &out)
	}
	for _, want := range []string{hostA + "\tsilent\t", "silent_since=", `version="1.0.0-fixture"`, "hash=abababababab\t", "pack=7",
		"exec_feed=ok", "audit_rules=ok", "db_audit=off", "bypass=bypassed", "integrity=ok", "cases=open:2,needs_help:1", "bot=poll_conflict"} {
		if !strings.Contains(lines[0], want) {
			t.Errorf("the line of %s lacks %q:\n%s", hostA, want, lines[0])
		}
	}
	if !strings.HasPrefix(lines[1], hostB+"\tsilent\tlast_seen=never") {
		t.Errorf("the line of %s:\n%s", hostB, lines[1])
	}

	// A roster whose watcher stopped says so.
	out.Reset()
	watch.PrintRoster(&out, rows, sweptAt, r.clock().Add(time.Hour))
	if !strings.HasPrefix(out.String(), "# the watcher last ran at ") {
		t.Fatalf("no note about a stopped watcher:\n%s", &out)
	}
	// The roster file is private to the watcher's account.
	if info, err := os.Stat(filepath.Join(r.dir, "roster.json")); err != nil || info.Mode().Perm()&0o077 != 0 && os.PathSeparator == '/' {
		t.Fatalf("roster.json: %v, %v", info, err)
	}
}

// A host whose notifier reports that Telegram rejects its bot token, or
// that its chat refuses its messages, cannot alert by itself. The watcher
// tells its own chat once when that starts and once when it ends.
func TestBotStateAlerts(t *testing.T) {
	r := newRig(t)
	a := r.enroll(hostA)
	r.beat(a, hostA, nil)
	none(t, r.sweep())
	h := wiretest.Heartbeat(hostA)
	report := func(bot string) {
		t.Helper()
		body, err := wire.EncodeReport(wire.Report{Heartbeat: &h, Bot: bot})
		if err != nil {
			t.Fatal(err)
		}
		if status, _ := post(t, a, r.srv.URL+"/v1/checkin", body); status != http.StatusNoContent {
			t.Fatalf("status %d", status)
		}
	}
	report(wire.BotTokenRejected)
	one(t, r.sweep(), "host "+hostA+": Telegram rejects its bot token")
	report(wire.BotTokenRejected)
	none(t, r.sweep())
	report(wire.BotChatRefused)
	got := r.sweep()
	if len(got) != 2 || !strings.Contains(got[0], "accepts its bot token again") || !strings.Contains(got[1], "refuses the messages to its chat") {
		t.Fatalf("alerts %q", got)
	}
	report("")
	one(t, r.sweep(), "its chat takes messages again")
	report("")
	none(t, r.sweep())
}
