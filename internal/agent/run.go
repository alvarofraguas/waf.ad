package agent

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"time"

	"web-edge-agent/internal/agent/wire"
	"web-edge-agent/internal/build"
	cases "web-edge-agent/internal/case"
	"web-edge-agent/internal/checks"
)

// notifierListener accepts the notifier on the local socket: a unix socket
// on Linux, a pair of named pipes on Windows.
type notifierListener interface {
	Accept() (io.ReadWriteCloser, error)
	Close() error
}

// errPeerRefused is the error Accept returns for a connection whose peer is
// not one the socket is for. The connection is closed; the listener
// goes on, and Run logs the refusal.
var errPeerRefused = errors.New("notifier socket: connection refused")

const (
	tickEvery = 2 * time.Second
	// slowEvery is the interval of the passes that read a log or start a
	// program: the audit readers and the supervisor's notices.
	slowEvery = 10 * time.Second
	// writeTime bounds one write to the notifier, so a notifier that stops
	// reading cannot stall the agent.
	writeTime = 5 * time.Second
)

// runStatus is the heartbeat "agent status" reads.
type runStatus struct {
	PID               int       `json:"pid"`
	At                time.Time `json:"at"`
	NotifierConnected bool      `json:"notifier_connected"`
	// NotifierSending is true when the connected notifier has a bot token.
	NotifierSending bool `json:"notifier_sending"`
	// Version and BinaryHash name the program that is running.
	Version    string `json:"version,omitempty"`
	BinaryHash string `json:"binary_hash,omitempty"`
	// Integrity is the result of the last check of the agent's own state,
	// and Drift names what differed.
	Integrity string   `json:"integrity,omitempty"`
	Drift     []string `json:"drift,omitempty"`
	// Rings holds, per site, what the front door's ring last showed.
	Rings map[string]RingRate `json:"rings,omitempty"`
	// AutoRules is what the front doors last said of the patterns of the
	// automated rules update; nil when none is in force.
	AutoRules *AutoRulesStatus `json:"auto_rules,omitempty"`
}

// runStatus returns what "agent run" writes for "agent status".
func (a *Agent) runStatus(now time.Time) runStatus {
	return runStatus{PID: a.env.pid(), At: now.UTC(), NotifierConnected: a.link != nil, NotifierSending: a.link != nil && a.sending,
		Version: build.Stamp(), BinaryHash: a.binaryHash, Integrity: a.Heartbeat(now).Integrity, Drift: a.drift, Rings: a.rates, AutoRules: a.autoRules}
}

// Tick is one pass of the agent. slow also runs the passes that read a log
// or start a program.
func (a *Agent) Tick(ctx context.Context, now time.Time, slow bool) {
	a.SyncPack(ctx, now, false)
	a.pollSettings(now)
	a.pollRules(ctx, now)
	a.watchCgroups(ctx, now)
	a.retain(now)
	a.PollHits(now)
	a.pollMisses(ctx, now, slow)
	a.pollFeed(ctx, now)
	a.expireWatching(now)
	a.endBlocks(ctx, now)
	a.endTimed(now)
	a.collectInstalls(ctx, now)
	if slow {
		a.scanUpdates(ctx, now)
		a.collectUpdates(ctx, now)
		a.matchCVEs(ctx, now)
		a.pollAudit(ctx, now)
		a.readSupervisor(ctx)
		a.checkReleases(ctx, now)
		a.watchFixes(ctx, now)
		a.measureRings(now)
		a.pollProbation(now)
		a.recheckEgressSIDs(ctx, now)
		a.pollSending(ctx, now)
	}
	every := a.cfg.checksEvery()
	if every <= 0 {
		every = checks.DefaultEvery
	}
	if a.lastPass.IsZero() || now.Sub(a.lastPass) >= every {
		a.runChecks(ctx, now)
	} else {
		a.collectScan(ctx, now)
		a.recheckIntegrity(ctx, now)
	}
	a.Flush(now)
	a.beat(now)
	if err := a.save(now, false); err != nil {
		a.logf("state not saved: %v", err)
	}
}

type deadliner interface{ SetWriteDeadline(time.Time) error }

// timedWriter bounds each write when the connection can.
type timedWriter struct{ w io.Writer }

func (t timedWriter) Write(p []byte) (int, error) {
	if d, ok := t.w.(deadliner); ok {
		d.SetWriteDeadline(time.Now().Add(writeTime))
	}
	return t.w.Write(p)
}

type lineFrom struct {
	conn uint64
	line []byte
	eof  bool
}

// The lines a notifier sends are metered: each costs one unit, and a
// line longer than wire.MaxLine one more per MaxLine it holds. meterBurst
// units are taken at once, then meterRate a second. A notifier sends a few
// lines a minute (acks, taps, drafts); one that sends more is read more
// slowly, and every line still costs the agent a pass.
const (
	meterRate  = 64
	meterBurst = 256
)

type lineMeter struct {
	tokens float64
	at     time.Time
}

func newLineMeter(now time.Time) *lineMeter { return &lineMeter{tokens: meterBurst, at: now} }

// wait takes one line of n bytes at now and returns how long the reader
// waits before it hands the line on.
func (m *lineMeter) wait(n int, now time.Time) time.Duration {
	if now.After(m.at) {
		m.tokens = min(meterBurst, m.tokens+now.Sub(m.at).Seconds()*meterRate)
		m.at = now
	}
	cost := 1.0
	if n > wire.MaxLine {
		cost += float64(n) / wire.MaxLine
	}
	m.tokens -= cost
	if m.tokens >= 0 {
		return 0
	}
	return time.Duration(-m.tokens / meterRate * float64(time.Second))
}

// Run is "agent run": it serves the notifier's socket and runs the passes
// until ctx ends. It opens no network connection and no listener but the
// local socket.
func Run(ctx context.Context, dir string, cfg *Config, env *Env) error {
	a, err := Open(dir, cfg, env)
	if err != nil {
		return err
	}
	defer a.Close()
	l, err := listenNotifier(dir, cfg)
	if err != nil {
		return fmt.Errorf("notifier socket: %w", err)
	}
	defer l.Close()

	conns := make(chan io.ReadWriteCloser)
	lines := make(chan lineFrom, 16)
	refusals := make(chan string, 4)
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				if ctx.Err() != nil {
					return
				}
				if errors.Is(err, errPeerRefused) {
					// Told to the log by the main loop; a full channel
					// drops the note, not the check.
					select {
					case refusals <- err.Error():
					default:
					}
				}
				time.Sleep(time.Second)
				continue
			}
			select {
			case conns <- c:
			case <-ctx.Done():
				c.Close()
				return
			}
		}
	}()

	var current io.ReadWriteCloser
	var currentN uint64
	heartbeat := func(now time.Time) {
		writeJSON(filepath.Join(dir, FileRun), a.runStatus(now))
	}
	defer func() {
		if current != nil {
			current.Close()
		}
		os.Remove(filepath.Join(dir, FileRun))
	}()

	ticker := time.NewTicker(tickEvery)
	defer ticker.Stop()
	var lastSlow time.Time
	watchdog := env.Watchdog
	pass := func() {
		now := env.Now()
		slow := now.Sub(lastSlow) >= slowEvery
		if slow {
			lastSlow = now
		}
		a.Tick(ctx, now, slow)
		if a.link == nil && current != nil {
			current.Close()
			current = nil
		}
		heartbeat(now)
		if watchdog != nil {
			watchdog()
		}
	}
	pass()
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-ticker.C:
			pass()
		case note := <-refusals:
			a.logf("%s", note)
		case c := <-conns:
			// One notifier at a time: a new connection replaces the old.
			if current != nil {
				current.Close()
			}
			current = c
			a.SetLink(timedWriter{c})
			currentN = a.linkN
			go func(n uint64) {
				r := wire.NewBigReader(c)
				meter := newLineMeter(time.Now())
				for {
					line, err := r.Next()
					if err != nil {
						lines <- lineFrom{conn: n, eof: true}
						return
					}
					if d := meter.wait(len(line), time.Now()); d > 0 {
						time.Sleep(d)
					}
					lines <- lineFrom{conn: n, line: append([]byte(nil), line...)}
				}
			}(currentN)
			pass()
		case m := <-lines:
			if m.conn != currentN {
				continue
			}
			if m.eof {
				if current != nil {
					current.Close()
					current = nil
				}
				a.SetLink(nil)
				heartbeat(env.Now())
				continue
			}
			a.HandleLine(ctx, m.line, env.Now())
			pass()
		}
	}
}

// Status is "agent status": the pack sequence number, the case counts,
// whether the notifier is connected, and the notice queue. It reads the directory and changes
// nothing. It prints no key, no token and no case evidence.
func Status(dir string, w io.Writer, now time.Time) error {
	var host HostRecord
	if _, err := readJSON(filepath.Join(dir, FileHost), &host); err != nil {
		return err
	}
	st := &savedState{}
	if _, err := readJSON(filepath.Join(dir, FileCases), st); err != nil {
		return err
	}
	counts := map[cases.State]int{}
	open := 0
	for _, c := range st.Cases {
		counts[c.State]++
		if c.State != cases.Resolved {
			open++
		}
	}
	sequence := "none"
	if host.Host != "" {
		if store, err := openStore(dir, host.Host, cases.NewBook()); err == nil {
			if p := store.Current(); p != nil {
				sequence = fmt.Sprint(p.Sequence)
			}
		}
	}
	var run runStatus
	alive, _ := readJSON(filepath.Join(dir, FileRun), &run)
	alive = alive && now.Sub(run.At) < 5*tickEvery
	fmt.Fprintf(w, "version: %s\n", build.Stamp())
	fmt.Fprintf(w, "host: %s\n", orDash(host.Host))
	fmt.Fprintf(w, "host state: %s\n", orDash(host.State))
	fmt.Fprintf(w, "pack sequence: %s\n", sequence)
	if u, err := RulesInForce(dir); err == nil && u != nil {
		fmt.Fprintf(w, "rules update: %d\n", u.Sequence)
	}
	if u, err := AutoRulesInForce(dir); err == nil && u != nil {
		line := fmt.Sprintf("automated rules update: %d", u.Sequence)
		var run runStatus
		if ok, _ := readJSON(filepath.Join(dir, FileRun), &run); ok && run.AutoRules != nil && run.AutoRules.Sequence == u.Sequence {
			line += " (" + run.AutoRules.String() + ")"
		}
		fmt.Fprintln(w, line)
	}
	fmt.Fprintf(w, "open cases: %d\n", open)
	for _, s := range cases.States() {
		if counts[s] > 0 {
			fmt.Fprintf(w, "  %s: %d\n", s, counts[s])
		}
	}
	fmt.Fprintf(w, "agent: %s\n", map[bool]string{true: "running", false: "not running"}[alive])
	fmt.Fprintf(w, "notifier: %s\n", map[bool]string{true: "connected", false: "not connected"}[alive && run.NotifierConnected])
	if alive {
		// What the running agent says of itself. Its program may be another
		// build than the one that prints this.
		fmt.Fprintf(w, "running version: %s\n", orDash(run.Version))
		fmt.Fprintf(w, "running binary sha256: %s\n", orDash(run.BinaryHash))
		fmt.Fprintf(w, "integrity: %s\n", orDash(run.Integrity))
		for _, d := range run.Drift {
			fmt.Fprintf(w, "  drift: %s\n", strconv.Quote(d))
		}
		sites := make([]string, 0, len(run.Rings))
		for site := range run.Rings {
			sites = append(sites, site)
		}
		sort.Strings(sites)
		for _, site := range sites {
			r := run.Rings[site]
			line := fmt.Sprintf("ring %s: %d slots, ", site, r.Slots)
			if !r.Full {
				line += "not full yet"
			} else {
				line += fmt.Sprintf("holds %.1f s at %.0f requests/s", r.HoldsSeconds, r.PerSecond)
			}
			if r.Suggested > 0 {
				line += fmt.Sprintf(", suggested ring-slots %d", r.Suggested)
			}
			fmt.Fprintln(w, line)
		}
	}
	if out, err := loadOutbox(filepath.Join(dir, FileOutbox)); err == nil {
		fmt.Fprintf(w, "notices waiting: %d\n", len(out.Entries))
		fmt.Fprintf(w, "notices dropped: %d\n", out.Dropped)
	}
	printSending(dir, w, now)
	printAutoKey(dir, w)
	fmt.Fprintf(w, "cases held: %d\n", len(st.Cases))
	fmt.Fprintf(w, "hits dropped at the case limit: %d\n", st.DroppedHits)
	return nil
}

func orDash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}
