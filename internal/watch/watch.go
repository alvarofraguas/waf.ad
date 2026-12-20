// Package watch is the fleet watcher of SPEC.md section 13.1. Each host's
// notifier sends it a report every minute over mutual TLS. The watcher keeps
// the roster, marks a host silent after three missed heartbeats and back when
// one arrives, and alerts through its own bot.
//
// It reuses internal/center for transport: the same certificate authority,
// the same one-time enrollment, and the check-in endpoint behind the same
// client-certificate check. The key it holds names hosts on the transport
// and nothing else. It holds no pack signing key and no host secret, stores
// no pack, and answers a report with no body: it sends nothing to a host.
// guard_test.go fails the gate if that changes.
package watch

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"web-edge-agent/internal/agent/wire"
	"web-edge-agent/internal/center"
	"web-edge-agent/internal/eventlog"
)

const (
	// Interval is how often a host sends a heartbeat.
	Interval = wire.HeartbeatEvery * time.Second
	// MissedLimit is how many heartbeats in a row may be missed before the
	// host is silent.
	MissedLimit = 3

	rosterFile = "roster.json"
	// maxRoster bounds the hosts the roster holds.
	maxRoster = 16384

	// alertBurst is how many alerts one host may cause in a row, and
	// alertRefill how long it takes to earn one more. A host that
	// flips a condition on every report is held to that; the changes in
	// between fold into its latest state, which is told when it may.
	alertBurst  = 8
	alertRefill = 15 * time.Minute
	// kickGap is the least time between two sweeps a report asked for, so
	// a host that reports changes in a tight loop does not keep the watcher
	// sweeping and writing the roster.
	kickGap = 2 * time.Second
)

// budget is what one host may still cause in alerts.
type budget struct {
	tokens float64
	at     time.Time
	// held is true once the chat was told this host's alerts are held, until
	// one of them is sent again.
	held bool
}

// take spends one alert of the budget at now, and reports whether there was
// one.
func (b *budget) take(now time.Time) bool {
	if now.After(b.at) {
		b.tokens = min(alertBurst, b.tokens+float64(now.Sub(b.at))/float64(alertRefill))
		b.at = now
	}
	if b.tokens < 1 {
		return false
	}
	b.tokens--
	return true
}

// Host states in the roster.
const (
	StateOK = "ok"
	// StateSilent: three heartbeats in a row were missed.
	StateSilent = "silent"
	// StateWaiting: enrolled, no heartbeat yet, and not yet overdue.
	StateWaiting = "waiting"
	// StateRevoked: the host's certificate no longer speaks for it.
	StateRevoked = "revoked"
)

// Conditions a host can be in. Each is told to the chat once when it starts
// and once when it ends.
const (
	condSilent    = "silent"
	condConflict  = "poll_conflict"
	condIntegrity = "integrity_failed"
	// The host's notifier cannot send: Telegram rejects its bot token, or
	// refuses its chat. The host's own alerts do not arrive.
	condToken = "bot_token_rejected"
	condChat  = "bot_chat_refused"
)

var conditions = []string{condSilent, condConflict, condIntegrity, condToken, condChat}

// Entry is what the watcher keeps for one host.
type Entry struct {
	Host string `json:"host"`
	// LastSeen is when the last heartbeat arrived, by the watcher's clock.
	// Zero: none yet.
	LastSeen time.Time `json:"last_seen"`
	// Heartbeat is the last one received.
	Heartbeat *wire.Heartbeat `json:"heartbeat,omitempty"`
	// Silent is set after MissedLimit missed heartbeats and cleared only by
	// a heartbeat.
	Silent      bool      `json:"silent,omitempty"`
	SilentSince time.Time `json:"silent_since"`
	// PollConflict is the notifier's last word on its bot: true while
	// another poller holds it.
	PollConflict bool `json:"poll_conflict,omitempty"`
	// Bot is the notifier's last word on what Telegram says of its bot:
	// empty, wire.BotTokenRejected or wire.BotChatRefused.
	Bot string `json:"bot,omitempty"`
	// CertExpiry is the NotAfter of the host's last client certificate.
	CertExpiry time.Time `json:"cert_expiry,omitempty"`
	// Told lists the conditions the chat was told have started and has not
	// yet been told have ended.
	Told []string `json:"told,omitempty"`
}

func (e *Entry) told(cond string) bool {
	for _, c := range e.Told {
		if c == cond {
			return true
		}
	}
	return false
}

func (e *Entry) setTold(cond string, on bool) {
	out := e.Told[:0:0]
	for _, c := range e.Told {
		if c != cond {
			out = append(out, c)
		}
	}
	if on {
		out = append(out, cond)
		sort.Strings(out)
	}
	e.Told = out
}

func (e *Entry) active(cond string) bool {
	switch cond {
	case condSilent:
		return e.Silent
	case condConflict:
		return e.PollConflict
	case condIntegrity:
		return e.Heartbeat != nil && e.Heartbeat.Integrity == wire.IntegrityFailed
	case condToken:
		return e.Bot == wire.BotTokenRejected
	case condChat:
		return e.Bot == wire.BotChatRefused
	}
	return false
}

type rosterDoc struct {
	// SweptAt is when the running watcher last looked at every host.
	SweptAt time.Time `json:"swept_at"`
	Hosts   []*Entry  `json:"hosts"`
}

// Alerter sends one plain-text alert to the operators.
type Alerter interface {
	Send(ctx context.Context, text string) error
}

// Watcher is the roster and the rules that mark a host silent.
type Watcher struct {
	// Store is the center store that holds the enrolled hosts.
	Store *center.Store
	// Alert sends alerts. Nil: alerts are logged and nothing is sent.
	Alert Alerter
	// Bans aggregates attacker IP signals into perimeter firewall bans.
	// Nil disables ban aggregation.
	Bans *BanStore
	// Firewalls pushes ban/unban changes to configured perimeter firewalls.
	// Nil disables active push (pull feeds still work when FeedToken is set).
	Firewalls *FirewallDispatcher
	// Events writes ECS JSONL fleet and firewall events. Nil disables file logging.
	Events *eventlog.Log
	// FeedUser and FeedToken authenticate GET /v1/feed/* on the watcher HTTPS
	// listener. Empty FeedToken disables the feed endpoints (404).
	FeedUser  string
	FeedToken string
	// Now is the clock. Nil means time.Now.
	Now func() time.Time
	Log io.Writer

	dir     string
	mu      sync.Mutex
	entries map[string]*Entry
	sweptAt time.Time
	// since is when this watcher started. A host is not silent for
	// heartbeats the watcher was not running to receive.
	since time.Time
	kick  chan struct{}
	// sweeping makes sweeps one at a time, so an alert is not sent twice.
	sweeping sync.Mutex
	// budgets holds what each host may still cause in alerts. It is kept in
	// memory: a restart gives every host a full budget.
	budgets map[string]*budget
}

// budgetOf returns the alert budget of host. The caller holds w.mu.
func (w *Watcher) budgetOf(host string, now time.Time) *budget {
	if w.budgets == nil {
		w.budgets = map[string]*budget{}
	}
	b := w.budgets[host]
	if b == nil {
		b = &budget{tokens: alertBurst, at: now}
		w.budgets[host] = b
	}
	return b
}

// Open loads the roster kept in dir, the data directory it shares with the
// center store.
func Open(dir string, store *center.Store, now time.Time) (*Watcher, error) {
	if dir == "" || store == nil {
		return nil, errors.New("watch: a data directory and a store are required")
	}
	w := &Watcher{Store: store, dir: dir, entries: map[string]*Entry{}, since: now, kick: make(chan struct{}, 1)}
	doc, err := readRoster(dir)
	if err != nil {
		return nil, err
	}
	w.sweptAt = doc.SweptAt
	for _, e := range doc.Hosts {
		if e != nil && e.Host != "" && len(w.entries) < maxRoster {
			w.entries[e.Host] = e
		}
	}
	return w, nil
}

// EnableEventLog opens <dir>/events.jsonl for fleet condition and perimeter
// firewall ban ECS JSONL logging.
func (w *Watcher) EnableEventLog() {
	if w.Events == nil {
		w.Events = eventlog.Open(filepath.Join(w.dir, EventLogFile))
	}
}

// EnableFirewalls attaches the fleet ban store, authenticated pull-feed
// credentials, and optional real-time firewall push dispatcher to w.
func (w *Watcher) EnableFirewalls(cfg *FirewallConfig, now time.Time) error {
	if cfg == nil {
		return nil
	}
	policy, err := cfg.Policy()
	if err != nil {
		return err
	}
	bans, err := OpenBanStore(w.dir, policy, now)
	if err != nil {
		return err
	}
	disp, err := NewFirewallDispatcher(cfg.Targets, w.logf, func(ch BanChange, target, kind string, perr error) {
		emitFirewallPush(w.Events, w.now(), ch, target, kind, perr)
	}, w.now)
	if err != nil {
		return err
	}
	w.Bans = bans
	w.Firewalls = disp
	w.FeedUser = cfg.FeedUser
	w.FeedToken = cfg.FeedToken
	return nil
}

// Close flushes pending firewall pushes and buffered ECS event log lines.
func (w *Watcher) Close() {
	if w.Firewalls != nil {
		w.Firewalls.Close()
	}
	if w.Events != nil {
		w.Events.Close()
	}
}

func readRoster(dir string) (rosterDoc, error) {
	var doc rosterDoc
	data, err := os.ReadFile(filepath.Join(dir, rosterFile))
	if errors.Is(err, os.ErrNotExist) {
		return doc, nil
	}
	if err != nil {
		return doc, err
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		return doc, fmt.Errorf("watch: %s is not a roster: %v", rosterFile, err)
	}
	return doc, nil
}

func (w *Watcher) now() time.Time {
	if w.Now != nil {
		return w.Now()
	}
	return time.Now()
}

func (w *Watcher) logf(format string, args ...any) {
	if w.Log != nil {
		fmt.Fprintln(w.Log, "watch: "+fmt.Sprintf(format, args...))
	}
}

// save writes the roster. The caller holds w.mu.
func (w *Watcher) save() error {
	doc := rosterDoc{SweptAt: w.sweptAt.UTC(), Hosts: make([]*Entry, 0, len(w.entries))}
	for _, e := range w.entries {
		doc.Hosts = append(doc.Hosts, e)
	}
	sort.Slice(doc.Hosts, func(i, j int) bool { return doc.Hosts[i].Host < doc.Hosts[j].Host })
	data, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return err
	}
	path := filepath.Join(w.dir, rosterFile)
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, append(data, '\n'), 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// ErrNotThisHost means a heartbeat names a host other than the one its
// client certificate speaks for.
var ErrNotThisHost = errors.New("watch: the heartbeat names another host")

// Report records one report from host, the name the client certificate
// carries. Only a report that holds a heartbeat counts as one: it marks the
// host seen and ends a silence.
func (w *Watcher) Report(host string, r wire.Report, now time.Time) error {
	if r.Heartbeat != nil && r.Heartbeat.Host != host {
		return ErrNotThisHost
	}
	w.mu.Lock()
	e := w.entries[host]
	if e == nil {
		if len(w.entries) >= maxRoster {
			w.mu.Unlock()
			return errors.New("watch: the roster is full")
		}
		e = &Entry{Host: host}
		w.entries[host] = e
	}
	wake := e.PollConflict != r.PollConflict || e.Bot != r.Bot
	e.PollConflict, e.Bot = r.PollConflict, r.Bot
	if r.Heartbeat != nil {
		h := *r.Heartbeat
		wake = wake || e.Silent || e.active(condIntegrity) != (h.Integrity == wire.IntegrityFailed)
		e.Heartbeat, e.LastSeen = &h, now.UTC()
		e.Silent, e.SilentSince = false, time.Time{}
	}
	w.mu.Unlock()
	if w.Bans != nil && len(r.Sources) > 0 {
		changes, err := w.Bans.Record(host, r.Sources, now)
		if err != nil {
			w.logf("ban store save: %v", err)
		}
		for _, ch := range changes {
			emitBanChange(w.Events, now, ch)
			w.Firewalls.Enqueue(ch)
		}
	}
	if wake {
		// A change the chat should hear about now, not at the next tick.
		select {
		case w.kick <- struct{}{}:
		default:
		}
	}
	return nil
}

func (w *Watcher) ReportWithCert(host string, r wire.Report, certExpiry time.Time, now time.Time) error {
	if err := w.Report(host, r, now); err != nil {
		return err
	}
	if !certExpiry.IsZero() {
		w.mu.Lock()
		if e := w.entries[host]; e != nil {
			e.CertExpiry = certExpiry.UTC()
		}
		w.mu.Unlock()
	}
	return nil
}

// silentAfter is how long after its last heartbeat a host is silent: the
// third heartbeat in a row is then half an interval overdue.
func silentAfter() time.Duration { return MissedLimit*Interval + Interval/2 }

// Sweep looks at every enrolled host once: it marks the ones that missed
// three heartbeats silent, sends the alerts that are owed, and saves the
// roster. An alert that could not be sent stays owed and is sent by a later
// sweep, so each change is told once.
func (w *Watcher) Sweep(ctx context.Context) error {
	w.sweeping.Lock()
	defer w.sweeping.Unlock()
	now := w.now()
	hosts, err := w.Store.Hosts()
	if err != nil {
		return err
	}
	type alert struct {
		host, cond string
		on         bool
		text       string
	}
	var owed []alert
	w.mu.Lock()
	for i := range hosts {
		h := &hosts[i]
		e := w.entries[h.Name]
		if h.CertSHA256 == "" {
			// Revoked: no heartbeat is expected and nothing is told.
			if e != nil && (e.Silent || len(e.Told) > 0) {
				e.Silent, e.SilentSince, e.Told = false, time.Time{}, nil
			}
			continue
		}
		if e == nil {
			if len(w.entries) >= maxRoster {
				continue
			}
			e = &Entry{Host: h.Name}
			w.entries[h.Name] = e
		}
		// The time a heartbeat was last known to be not overdue: the last
		// one, else the enrollment, and never before this watcher started.
		base := e.LastSeen
		for _, t := range []time.Time{h.EnrolledAt, w.since} {
			if t.After(base) {
				base = t
			}
		}
		if !e.Silent && now.Sub(base) >= silentAfter() {
			e.Silent, e.SilentSince = true, now.UTC()
		}
		for _, cond := range conditions {
			if on := e.active(cond); on != e.told(cond) {
				owed = append(owed, alert{h.Name, cond, on, alertText(e, cond, on)})
			}
		}
	}
	w.mu.Unlock()

	for _, a := range owed {
		w.mu.Lock()
		b := w.budgetOf(a.host, now)
		allowed := b.take(now)
		tellHold := !allowed && !b.held
		if tellHold {
			b.held = true
		}
		w.mu.Unlock()
		if !allowed {
			// The alert stays owed; a later sweep tells the state as it is
			// then. The chat hears once that this host is held.
			if tellHold {
				text := fmt.Sprintf("watch: host %s: its alerts are held: it changed state too often\n"+
					"its latest state is told at most every %s; see watch hosts", a.host, alertRefill)
				if !w.send(ctx, a.host, text) {
					w.mu.Lock()
					b.held = false
					w.mu.Unlock()
				}
			}
			continue
		}
		if !w.send(ctx, a.host, a.text) {
			w.mu.Lock()
			b.tokens++ // not spent: nothing reached the chat
			w.mu.Unlock()
			if ctx.Err() != nil {
				break
			}
			continue
		}
		w.mu.Lock()
		b.held = false
		if e := w.entries[a.host]; e != nil {
			e.setTold(a.cond, a.on)
		}
		w.mu.Unlock()
		emitWatchCondition(w.Events, now, a.host, a.cond, a.on)
	}

	if w.Bans != nil {
		expired, err := w.Bans.Expire(now)
		if err != nil {
			w.logf("ban expiry save: %v", err)
		}
		for _, ch := range expired {
			emitBanChange(w.Events, now, ch)
			w.Firewalls.Enqueue(ch)
		}
	}

	w.mu.Lock()
	defer w.mu.Unlock()
	w.sweptAt = now
	return w.save()
}

// send sends one alert, or logs it when there is no bot, and reports whether
// it is done with.
func (w *Watcher) send(ctx context.Context, host, text string) bool {
	if w.Alert == nil {
		w.logf("%s (no bot token: not sent)", strings.ReplaceAll(text, "\n", "; "))
		return true
	}
	if err := w.Alert.Send(ctx, text); err != nil {
		w.logf("alert for %s not sent yet, it is sent again at the next sweep: %v", host, err)
		return false
	}
	return true
}

func stamp(t time.Time) string {
	if t.IsZero() {
		return "never"
	}
	return t.UTC().Format(time.RFC3339)
}

// alertText is the message for one change. The host name was checked at
// enrollment and every other value is a time or a fixed text.
func alertText(e *Entry, cond string, on bool) string {
	switch {
	case cond == condSilent && on:
		return fmt.Sprintf("watch: host %s is silent\nmissed heartbeats: %d\nlast heartbeat: %s", e.Host, MissedLimit, stamp(e.LastSeen))
	case cond == condSilent:
		return fmt.Sprintf("watch: host %s is back\nheartbeat: %s", e.Host, stamp(e.LastSeen))
	case cond == condConflict && on:
		return fmt.Sprintf("watch: host %s: another poller holds its bot (HTTP 409 from getUpdates)\napprovals tapped in its chat may not reach the host", e.Host)
	case cond == condConflict:
		return fmt.Sprintf("watch: host %s: its bot is polled by the host alone again", e.Host)
	case cond == condIntegrity && on:
		return fmt.Sprintf("watch: host %s: the agent's integrity check failed", e.Host)
	case cond == condToken && on:
		return fmt.Sprintf("watch: host %s: Telegram rejects its bot token (HTTP 401)\nthe host's alerts are not delivered and taps do not reach it; replace the token in the notifier's environment", e.Host)
	case cond == condToken:
		return fmt.Sprintf("watch: host %s: Telegram accepts its bot token again", e.Host)
	case cond == condChat && on:
		return fmt.Sprintf("watch: host %s: Telegram refuses the messages to its chat (HTTP 400 or 403)\nthe host's alerts are not delivered; check the chat id and that the bot is in the chat", e.Host)
	case cond == condChat:
		return fmt.Sprintf("watch: host %s: its chat takes messages again", e.Host)
	}
	return fmt.Sprintf("watch: host %s: the agent's integrity check passes again", e.Host)
}

// Run sweeps until ctx ends: on every tick, and at once when a report
// changes what the chat was told.
func (w *Watcher) Run(ctx context.Context, every time.Duration) {
	if every <= 0 {
		every = Interval / 4
	}
	tick := time.NewTicker(every)
	defer tick.Stop()
	for {
		if err := w.Sweep(ctx); err != nil && ctx.Err() == nil {
			w.logf("sweep: %v", err)
		}
		select {
		case <-ctx.Done():
			// What arrived since the last sweep is kept for "watch hosts"
			// and for the next start.
			w.mu.Lock()
			if err := w.save(); err != nil {
				w.logf("the roster could not be saved: %v", err)
			}
			w.mu.Unlock()
			return
		case <-tick.C:
		case <-w.kick:
			// Reports that ask for a sweep in a tight loop get one every
			// kickGap at most; what they changed is in the next one.
			select {
			case <-ctx.Done():
			case <-time.After(kickGap):
			}
		}
	}
}

// Handler returns the watcher's HTTPS interface: enrollment and the check-in
// endpoint of internal/center, with a report as the check-in body. The reply
// to a report is a status code and no body. When FeedToken is set, the
// authenticated perimeter firewall feeds (/v1/feed/*) are also served.
func (w *Watcher) Handler(ca *center.CA) http.Handler {
	api := &center.Server{Store: w.Store, CA: ca, Now: w.Now}
	checkIn := api.CheckInHandler(func(rw http.ResponseWriter, r *http.Request, host string) {
		body, err := io.ReadAll(http.MaxBytesReader(rw, r.Body, wire.MaxReport))
		if err != nil {
			rw.WriteHeader(http.StatusRequestEntityTooLarge)
			return
		}
		report, err := wire.DecodeReport(body)
		if err != nil {
			rw.WriteHeader(http.StatusBadRequest)
			return
		}
		var certExpiry time.Time
		if r.TLS != nil && len(r.TLS.VerifiedChains) > 0 && len(r.TLS.VerifiedChains[0]) > 0 {
			certExpiry = r.TLS.VerifiedChains[0][0].NotAfter
		}
		switch err := w.ReportWithCert(host, report, certExpiry, w.now()); {
		case errors.Is(err, ErrNotThisHost):
			rw.WriteHeader(http.StatusForbidden)
		case err != nil:
			rw.WriteHeader(http.StatusInsufficientStorage)
		default:
			rw.WriteHeader(http.StatusNoContent)
		}
	})
	if w.FeedToken == "" {
		return checkIn
	}
	feed := w.FeedHandler(w.FeedUser, w.FeedToken)
	return http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/v1/feed/") {
			feed.ServeHTTP(rw, r)
			return
		}
		checkIn.ServeHTTP(rw, r)
	})
}

// Row is one line of the roster.
type Row struct {
	Host  string
	State string
	Entry Entry
}

// Roster returns every enrolled host with what the running watcher last
// recorded for it, by name, and the time of the watcher's last sweep. It
// reads the files only, so "watch hosts" shows the state the server keeps.
func Roster(dir string, store *center.Store) ([]Row, time.Time, error) {
	doc, err := readRoster(dir)
	if err != nil {
		return nil, time.Time{}, err
	}
	byHost := map[string]*Entry{}
	for _, e := range doc.Hosts {
		if e != nil {
			byHost[e.Host] = e
		}
	}
	hosts, err := store.Hosts()
	if err != nil {
		return nil, time.Time{}, err
	}
	rows := make([]Row, 0, len(hosts))
	for i := range hosts {
		row := Row{Host: hosts[i].Name, Entry: Entry{Host: hosts[i].Name}}
		if e := byHost[row.Host]; e != nil {
			row.Entry = *e
		}
		switch {
		case hosts[i].CertSHA256 == "":
			row.State = StateRevoked
		case row.Entry.Silent:
			row.State = StateSilent
		case row.Entry.LastSeen.IsZero():
			row.State = StateWaiting
		default:
			row.State = StateOK
		}
		rows = append(rows, row)
	}
	sort.Slice(rows, func(i, j int) bool { return rows[i].Host < rows[j].Host })
	return rows, doc.SweptAt, nil
}

// PrintRoster writes the roster as "watch hosts" shows it: one line per
// host. Every reported text is printed quoted, as plain text.
func PrintRoster(out io.Writer, rows []Row, sweptAt, now time.Time) {
	switch {
	case sweptAt.IsZero():
		fmt.Fprintln(out, "# the watcher has not run yet: states are as enrolled")
	case now.Sub(sweptAt) > 2*Interval:
		fmt.Fprintf(out, "# the watcher last ran at %s: states are as of then\n", stamp(sweptAt))
	}
	for _, r := range rows {
		line := fmt.Sprintf("%s\t%s\tlast_seen=%s", r.Host, r.State, stamp(r.Entry.LastSeen))
		if !r.Entry.CertExpiry.IsZero() {
			days := int(r.Entry.CertExpiry.Sub(now) / (24 * time.Hour))
			line += fmt.Sprintf("\tcert_expiry=%s(%dd)", stamp(r.Entry.CertExpiry), days)
		}
		if r.Entry.Silent {
			line += "\tsilent_since=" + stamp(r.Entry.SilentSince)
		}
		if h := r.Entry.Heartbeat; h != nil {
			var counts []string
			for _, c := range h.Cases {
				counts = append(counts, fmt.Sprintf("%s:%d", c.Name, c.N))
			}
			line += fmt.Sprintf("\tversion=%q\thash=%.12s\tpack=%d\texec_feed=%s\taudit_rules=%s\tdb_audit=%s\tbypass=%s\tintegrity=%s\tcases=%s",
				h.Version, h.BinaryHash, h.PackSequence, h.ExecFeed, h.AuditRules, h.DBAudit, h.Bypass, h.Integrity, strings.Join(counts, ","))
		}
		if r.Entry.PollConflict {
			line += "\tbot=poll_conflict"
		}
		if r.Entry.Bot != "" {
			line += "\tbot=" + r.Entry.Bot
		}
		fmt.Fprintln(out, line)
	}
}
