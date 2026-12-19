package frontdoor

import (
	"bufio"
	"bytes"
	"crypto/rand"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	cases "web-edge-agent/internal/case"
	"web-edge-agent/internal/eventlog"
	"web-edge-agent/telemetry/batch"
)

// Options are what the program around the core supplies. None of it is
// configuration of what to refuse: that is the pack.
type Options struct {
	// Dial opens the loopback connection to the web server for one client.
	// On Linux the caller dials with the client's address as the source
	// (section 6.3); that belongs to the attachment, not to this package.
	Dial func(client netip.AddrPort) (net.Conn, error)
	// Now is the clock. It defaults to time.Now.
	Now func() time.Time
	// RingMem and QueueMem are the shared mappings the agent reads. When
	// nil, private memory is used.
	RingMem, QueueMem []byte
	// StateDir holds the state file: hashes of sessions and known sources,
	// and the observe-mode clock. Empty means nothing is saved.
	StateDir string
	// OnEvent is called for each new hit record. It must not block.
	OnEvent func(Event)
	// EventLog is the file the pack's "event-log" threshold turns on
	// (eventlog.go). Nil writes nothing.
	EventLog *eventlog.Log
	// BackendTimeout bounds each wait on the web server. IdleTimeout bounds
	// each wait on the client outside the request head.
	BackendTimeout time.Duration
	IdleTimeout    time.Duration
	// Refused, when set, reports a source the front door refuses. It is
	// asked for the source of a request that came through a trusted hop.
	Refused func(netip.Addr) bool
	// WriteTimeout bounds each write of a relayed response to the client,
	// not the response: a response may take as long as the web server and
	// the client's link need, and a client that stops reading is dropped
	// one WriteTimeout later. It defaults to 60 seconds, or to
	// BackendTimeout when that is shorter.
	WriteTimeout time.Duration
	// FaultLog receives one entry, with the stack, when a fault in the
	// front door's own code ended a connection: at most one entry every
	// faultLogEvery. The caller bounds what it keeps. Nil keeps nothing;
	// the counter and the hit are written either way.
	FaultLog io.Writer
	// Log receives the one line New writes when the state file could not
	// be used and was moved aside. Nil writes nothing.
	Log io.Writer
	// H2C accepts HTTP/2 with prior knowledge on a connection that is not
	// TLS. It is off unless the operator turns it on. HTTP/2 over TLS is
	// served when the handshake the caller configured negotiated "h2".
	H2C bool
	// RejectLog receives one JSON line per rejected request. The lines are
	// rate-limited per rule and source: at most rejectLogBurst in one
	// second, then a suppressed count. Nil keeps nothing.
	RejectLog io.Writer
}

// Event is one thing the front door reports to the agent through the hit
// queue. It carries typed fields only: no body, no header value, no password.
type Event struct {
	Time     time.Time
	Rule     string
	Action   cases.Action
	Observed bool
	Source   netip.Addr
	Method   string
	Path     string
	Account  string
	Detail   string
	Status   uint16
}

// Stats are counters for tests and the host record.
type Stats struct {
	Requests, Rejected, Observed, Streamed, Aborted, Refused atomic.Uint64
	// Panics counts connections ended by a fault in the front door's own
	// code. AcceptRetries counts failed accepts that were tried again.
	Panics, AcceptRetries atomic.Uint64
}

type inForce struct {
	cfg        *Config
	matcher    *Matcher
	limits     Limits
	failure    *automaton
	disclosure *automaton
	// vocab is the words a shape keeps (shape.go). Nil while the level of
	// "telemetry" is 0: no shape is computed then.
	vocab vocabulary
}

// Server is the front door for one site.
type Server struct {
	opt      Options
	rt       atomic.Pointer[inForce]
	siteKey  atomic.Pointer[keyPieces] // pieces of the site's TLS key (keyleak.go)
	key      []byte
	ring     *Ring
	queue    *Ring
	hold     *Hold
	caps     *Caps
	h2s      h2Sources // HTTP/2 streams per source and in all (h2.go)
	auth     *Auth
	sessions *Sessions
	observe  *Observe
	// probation holds the states of the patterns an automated rules
	// update brought (probation.go).
	probation *probation
	// told is the second tracker, of what telemetry tells of those
	// patterns: it is given the matches counted for telemetry only.
	// toldOn is true while the level of the setting is not 0.
	told    *probation
	toldOn  atomic.Bool
	cfgMu   sync.Mutex
	volume  *volume
	once    *onceSet
	payment *paymentBaseline
	share   *concentration
	misses  *misses // shapes of what passed (misses.go)
	fixes   atomic.Pointer[edgeSet]
	fixMu   sync.Mutex
	Stats   Stats

	mu       sync.Mutex
	dedupe   map[string]dedupeEntry
	inflight map[string]bool
	conns    map[net.Conn]bool
	closed   bool

	// busy bounds the connections being answered 503 at the total limit.
	busy    chan struct{}
	faultMu sync.Mutex
	faultAt time.Time
	// hookRequest, when set by a test, runs at the start of each request.
	hookRequest func(*Request)

	rejectBuckets map[string]*rejectBucket
	statsAt       time.Time

	stateSaveMu    sync.Mutex
	lastStateHash  [32]byte
	lastStateSaved bool
}

type dedupeEntry struct {
	seq   uint64
	until time.Time
}

const maxDedupe = 4096

// rejectLogBurst is the most JSON lines per rule+source in one second.
const rejectLogBurst = 10

type rejectBucket struct {
	count      int
	suppressed int
	until      time.Time
}

// requestID returns six random bytes as twelve hex digits.
func requestID() string {
	var b [6]byte
	rand.Read(b[:])
	return hex.EncodeToString(b[:])
}

// StatsJSON returns the counters as a JSON object.
func (s *Stats) StatsJSON() []byte {
	var b []byte
	b = append(b, '{')
	for i, kv := range []struct {
		k string
		v *atomic.Uint64
	}{
		{"requests", &s.Requests},
		{"rejected", &s.Rejected},
		{"observed", &s.Observed},
		{"streamed", &s.Streamed},
		{"aborted", &s.Aborted},
		{"refused", &s.Refused},
	} {
		if i > 0 {
			b = append(b, ',')
		}
		b = append(b, '"')
		b = append(b, kv.k...)
		b = append(b, '"', ':')
		b = strconv.AppendUint(b, kv.v.Load(), 10)
	}
	b = append(b, '}', '\n')
	return b
}

// New builds a front door from the configuration of the pack in force.
func New(cfg *Config, opt Options) (*Server, error) {
	if opt.Dial == nil {
		return nil, errors.New("frontdoor: no web server to dial")
	}
	if opt.Now == nil {
		opt.Now = time.Now
	}
	if opt.BackendTimeout <= 0 {
		opt.BackendTimeout = 120 * time.Second
	}
	if opt.IdleTimeout <= 0 {
		opt.IdleTimeout = 60 * time.Second
	}
	if opt.WriteTimeout <= 0 {
		opt.WriteTimeout = min(opt.BackendTimeout, 60*time.Second)
	}
	s := &Server{
		opt: opt, caps: NewCaps(), observe: newObserve(), probation: newProbation(), told: newTold(), volume: newVolume(), once: newOnceSet(), payment: newPaymentBaseline(), share: newConcentration(), misses: newMisses(),
		dedupe: map[string]dedupeEntry{}, inflight: map[string]bool{}, conns: map[net.Conn]bool{},
		busy: make(chan struct{}, busySlots), rejectBuckets: map[string]*rejectBucket{},
	}
	// An unusable state file never keeps the front door from starting.
	st, note := openState(opt.StateDir, opt.Now())
	if note != "" && opt.Log != nil {
		fmt.Fprintln(opt.Log, "frontdoor:", note)
	}
	var fixes []EdgeFix
	var err error
	if st != nil {
		s.key, _ = hex.DecodeString(st.Key)
	} else if s.key, err = newKey(); err != nil {
		return nil, err
	}
	if s.ring, err = NewRing(opt.RingMem, cfg.RingSlots, cfg.CappedBytes); err != nil {
		return nil, err
	}
	if s.queue, err = NewRing(opt.QueueMem, cfg.QueueSlots, 0); err != nil {
		return nil, err
	}
	s.hold = NewHold(cfg.HoldTotal)
	s.auth = NewAuth(s.key)
	s.sessions = NewSessions(s.key, cfg.SessionSlots)
	if st != nil {
		s.sessions.restore(st.Sessions)
		s.sessions.restoreIssued(st.Issued)
		for k, at := range st.Known {
			if id, ok := identHex(k); ok && len(s.auth.known) < maxKnown {
				s.auth.known[id] = at
			}
		}
		s.observe.siteStart, s.observe.day = st.SiteStart, st.Day
		for id, at := range st.Rules {
			s.observe.rules[id] = at
		}
		for id, n := range st.Counts {
			s.observe.counts[id] = n
		}
		for id, paths := range st.Paths {
			for path, n := range paths {
				s.observe.countPath(id, path, n)
			}
		}
		fixes = restoreFixes(st.Fixes)
	}
	s.fixes.Store(newEdgeSet(fixes))
	if opt.StateDir != "" {
		// A record that cannot be read is no record: every automated
		// pattern then starts in observe again.
		if rec, err := ReadProbation(opt.StateDir); err == nil {
			s.probation.restore(rec)
			if rec != nil && cfg.Telemetry != TelemetryOff {
				s.told.restore(rec.Told)
			} else if rec != nil && rec.Told != nil {
				// Level 0: what a run before kept for telemetry is not
				// taken, and the record is written again without it.
				s.probation.touch(true)
			}
		}
		if cfg.Telemetry == TelemetryOff {
			// Nothing is kept at level 0, also not from a run before.
			os.Remove(filepath.Join(opt.StateDir, FileMisses))
		} else if f, ok, _ := ReadMisses(opt.StateDir); ok {
			// The day's records of the run before, so the day's cap
			// holds across a restart.
			s.misses.restore(f, cfg.publishedRule, opt.Now())
		}
	}
	s.SetConfig(cfg)
	return s, nil
}

// SetConfig puts a new pack's configuration in force. The buffers keep the
// shape they were given at start.
func (s *Server) SetConfig(cfg *Config) {
	// One configuration at a time: probation takes the automated patterns
	// of a configuration before any request is judged with it.
	s.cfgMu.Lock()
	defer s.cfgMu.Unlock()
	rt := &inForce{
		cfg: cfg, matcher: NewMatcher(cfg.Patterns),
		limits: Limits{Hosts: cfg.Hosts, MaxBody: cfg.MaxBody},
	}
	if len(cfg.FailureMarkers) > 0 {
		rt.failure = newAutomaton(cfg.FailureMarkers)
	}
	if len(cfg.ResponsePatterns) > 0 {
		rt.disclosure = newAutomaton(cfg.ResponsePatterns)
	}
	if cfg.Telemetry != TelemetryOff {
		rt.vocab = productVocabulary()
		s.misses.enable()
	} else {
		// Off: what was kept is dropped, also from the file, and a request
		// that began before adds nothing.
		s.misses.clear()
	}
	s.observe.Sync(cfg, s.opt.Now())
	s.probation.Sync(cfg, s.opt.Now())
	if cfg.Telemetry != TelemetryOff {
		s.told.Sync(cfg, s.opt.Now())
	} else if s.told.reset() {
		// Off: the states and the counts kept for telemetry are dropped,
		// and the record is written without them.
		s.probation.touch(true)
	}
	s.toldOn.Store(cfg.Telemetry != TelemetryOff)
	s.payment.reset()
	s.hold.SetShare(cfg.HoldShare)
	s.rt.Store(rt)
}

// Ring returns the request ring. Queue returns the hit queue.
func (s *Server) Ring() *Ring  { return s.ring }
func (s *Server) Queue() *Ring { return s.queue }

// Auth returns the login counter, for the operator's unblock button.
func (s *Server) Auth() *Auth { return s.auth }

// Hold returns the held-body budget.
func (s *Server) Hold() *Hold { return s.hold }

// SaveState writes the state file.
func (s *Server) SaveState() error {
	if s.opt.StateDir == "" {
		return nil
	}
	st := &savedState{Key: hex.EncodeToString(s.key), Sessions: s.sessions.saved(), Issued: s.sessions.savedIssued(), Known: map[string]int64{},
		Rules: map[string]time.Time{}, Counts: map[string]uint64{}, Paths: map[string]map[string]uint64{},
		Fixes: s.fixes.Load().list}
	s.auth.mu.Lock()
	for k, at := range s.auth.known {
		st.Known[hex.EncodeToString(k[:])] = at
	}
	s.auth.mu.Unlock()
	s.observe.mu.Lock()
	st.SiteStart, st.Day = s.observe.siteStart, s.observe.day
	for id, at := range s.observe.rules {
		st.Rules[id] = at
	}
	for id, n := range s.observe.counts {
		st.Counts[id] = n
	}
	for id, paths := range s.observe.paths {
		st.Paths[id] = make(map[string]uint64, len(paths))
		for path, n := range paths {
			st.Paths[id][path] = n
		}
	}
	s.observe.mu.Unlock()
	var told *probation
	if s.toldOn.Load() {
		told = s.told
	}
	perr := s.probation.save(s.opt.StateDir, told)
	s.stateSaveMu.Lock()
	err := writeStateIfChanged(s.opt.StateDir, st, &s.lastStateHash, &s.lastStateSaved)
	s.stateSaveMu.Unlock()
	if err != nil {
		return err
	}
	return perr
}

const statsEvery = 60 * time.Second

// Tick runs the work that follows the clock rather than a request: the one
// daily observe case, second steps that did not arrive, and a periodic stats
// line.
func (s *Server) Tick() {
	now := s.opt.Now()
	if s.opt.RejectLog != nil && (s.statsAt.IsZero() || now.Sub(s.statsAt) >= statsEvery) {
		s.statsAt = now
		s.opt.RejectLog.Write(s.Stats.StatsJSON())
	}
	if counts, paths := s.observe.Daily(now); counts != nil {
		// One record of the counts, then one per rule and top path so
		// the operator can write an exception before promoting. They
		// share a rule, an action and no source: one case. A line is a
		// rule id, two numbers and a path; no query and no body.
		detail, _ := countsDetail(counts)
		s.emit(Event{Time: now, Rule: RuleObserveDaily, Action: cases.AlertOnly, Detail: detail})
		for _, l := range observeLines(counts, paths) {
			s.emit(Event{Time: now, Rule: RuleObserveDaily, Action: cases.AlertOnly, Path: l.Path,
				Detail: "rule=" + l.Rule + " would-block=" + strconv.FormatUint(l.Count, 10) +
					" path-hits=" + strconv.FormatUint(l.Hits, 10)})
		}
	}
	for _, ev := range s.auth.Overdue(now) {
		s.emit(Event{Time: now, Rule: ev.Rule, Action: cases.AlertOnly, Source: ev.Source, Account: ev.Account})
	}
	s.misses.sweep(now)
	if err := s.saveMisses(now); err != nil && s.opt.Log != nil {
		fmt.Fprintln(s.opt.Log, "frontdoor: the day's shapes were not written:", err)
	}
	s.probation.Tick(now)
	s.told.Tick(now)
}

// emit copies a hit into the reserved queue. An identical hit inside the
// duplicate window is the same record with a higher count (section 6.6).
func (s *Server) emit(ev Event) {
	cfg := s.rt.Load().cfg
	s.logHit(cfg, ev)
	path := ev.Path
	if len(path) > maxRecPath {
		path = path[:maxRecPath]
	}
	key := ev.Rule + "\x00" + string(ev.Action) + "\x00" + ev.Source.String() + "\x00" + ev.Method + "\x00" + path
	if ev.Observed {
		key += "\x00o"
	}
	if ev.Rule == RuleObserveDaily {
		// Two rules may share a top path; their lines are two records.
		key += "\x00" + ev.Detail
	}
	s.mu.Lock()
	if d, ok := s.dedupe[key]; ok && ev.Time.Before(d.until) && s.queue.Bump(d.seq) {
		s.mu.Unlock()
		return
	}
	if len(s.dedupe) >= maxDedupe {
		for k, d := range s.dedupe {
			if !ev.Time.Before(d.until) {
				delete(s.dedupe, k)
			}
		}
		if len(s.dedupe) >= maxDedupe {
			s.dedupe = map[string]dedupeEntry{}
		}
	}
	flags := uint16(FlagHit)
	if ev.Observed {
		flags |= FlagObserved
	}
	seq := s.queue.Put(&Record{
		Time: ev.Time, Source: ev.Source, Status: ev.Status, Flags: flags, Count: 1, Method: ev.Method,
		Path: path, Rule: ev.Rule, Action: string(ev.Action), Account: ev.Account, Detail: ev.Detail,
	})
	s.dedupe[key] = dedupeEntry{seq: seq, until: ev.Time.Add(cfg.DuplicateWindow)}
	s.mu.Unlock()
	if s.opt.OnEvent != nil {
		s.opt.OnEvent(ev)
	}
}

// Serve accepts connections until the listener closes. The caps are applied
// here, before any byte is parsed.
func (s *Server) Serve(l net.Listener) error {
	stop := make(chan struct{})
	defer close(stop)
	go func() {
		t := time.NewTicker(10 * time.Second)
		defer t.Stop()
		for {
			select {
			case <-stop:
				return
			case <-t.C:
				s.tick()
			}
		}
	}()
	var pause time.Duration
	for {
		c, err := l.Accept()
		if err != nil {
			s.mu.Lock()
			closed := s.closed
			s.mu.Unlock()
			if closed || !temporaryAccept(err) {
				return err
			}
			// Out of descriptors or buffers for a moment: the connections
			// already open keep being served, and the listener is tried
			// again, a little later each time.
			pause = min(max(2*pause, acceptPauseMin), acceptPauseMax)
			s.Stats.AcceptRetries.Add(1)
			s.emit(Event{Time: s.opt.Now(), Rule: RuleAccept, Action: cases.AlertOnly, Detail: acceptDetail(err)})
			time.Sleep(pause)
			continue
		}
		pause = 0
		go s.Handle(c)
	}
}

const (
	acceptPauseMin = 5 * time.Millisecond
	acceptPauseMax = time.Second
)

// Winsock's codes for the same conditions; package syscall names only the
// POSIX ones on every system.
const (
	wsaEMFILE       = syscall.Errno(10024)
	wsaECONNABORTED = syscall.Errno(10053)
	wsaECONNRESET   = syscall.Errno(10054)
	wsaENOBUFS      = syscall.Errno(10055)
)

var acceptErrnos = []syscall.Errno{
	syscall.EMFILE, syscall.ENFILE, syscall.ECONNABORTED, syscall.ENOBUFS, syscall.ENOMEM, syscall.EINTR,
	wsaEMFILE, wsaECONNABORTED, wsaECONNRESET, wsaENOBUFS,
}

// temporaryAccept reports whether a failed accept is worth trying again: the
// process or the system is out of descriptors or buffers, or the client went
// away before it was accepted. A closed listener is not.
func temporaryAccept(err error) bool {
	if errors.Is(err, net.ErrClosed) {
		return false
	}
	for _, e := range acceptErrnos {
		if errors.Is(err, e) {
			return true
		}
	}
	var ne interface{ Temporary() bool }
	return errors.As(err, &ne) && ne.Temporary()
}

// acceptDetail names the condition; it carries nothing of a client.
func acceptDetail(err error) string {
	var e syscall.Errno
	if errors.As(err, &e) {
		return e.Error()
	}
	return "temporary accept error"
}

// tick is Tick for the clock goroutine: a fault in it is recorded and the
// front door keeps serving.
func (s *Server) tick() {
	defer func() {
		if v := recover(); v != nil {
			s.fault(netip.Addr{}, v)
		}
	}()
	s.Tick()
}

const (
	faultLogEvery = time.Minute
	maxFaultStack = 16 << 10
)

// fault records a panic that one connection's goroutine recovered from: a
// counter, at most one log entry with the stack every faultLogEvery, and a
// hit so that the agent opens a case. The hit names where the fault is in
// the front door's code and nothing of the request.
func (s *Server) fault(src netip.Addr, v any) {
	s.Stats.Panics.Add(1)
	where := faultSite()
	if s.opt.FaultLog != nil {
		wall := time.Now()
		s.faultMu.Lock()
		write := s.faultAt.IsZero() || wall.Sub(s.faultAt) >= faultLogEvery
		if write {
			s.faultAt = wall
		}
		s.faultMu.Unlock()
		if write {
			// The text of a runtime error is the runtime's own. Any other
			// value is named by its type only: it may quote a request.
			what := "panic"
			if re, ok := v.(runtime.Error); ok {
				what = re.Error()
			}
			stack := debug.Stack()
			if len(stack) > maxFaultStack {
				stack = stack[:maxFaultStack]
			}
			entry := append([]byte(wall.UTC().Format(time.RFC3339)+" frontdoor: fault at "+where+": "+what+
				" (faults so far: "+strconv.FormatUint(s.Stats.Panics.Load(), 10)+")\n"), stack...)
			s.opt.FaultLog.Write(append(entry, '\n'))
		}
	}
	defer func() { recover() }() // the report must not end what the recovery saved
	s.emit(Event{Time: s.opt.Now(), Rule: RulePanic, Action: cases.AlertOnly, Source: src, Detail: where})
}

// faultSite is the file and line of the frame that panicked.
func faultSite() string {
	pcs := make([]uintptr, 64)
	frames := runtime.CallersFrames(pcs[:runtime.Callers(2, pcs)])
	inPanic := false
	for {
		f, more := frames.Next()
		switch {
		case f.Function == "runtime.gopanic":
			inPanic = true
		case inPanic && !strings.HasPrefix(f.Function, "runtime."):
			return filepath.Base(f.File) + ":" + strconv.Itoa(f.Line)
		}
		if !more {
			return "unknown"
		}
	}
}

// Close closes every open connection and saves the state file.
func (s *Server) Close() error {
	s.mu.Lock()
	s.closed = true
	for c := range s.conns {
		c.Close()
	}
	s.mu.Unlock()
	return errors.Join(s.SaveState(), s.saveMisses(s.opt.Now()))
}

const maxRejectBuckets = 4096

// logReject writes one JSON line about a rejected request to RejectLog. The
// lines are rate-limited per rule and source: at most rejectLogBurst in one
// second, then one line with a suppressed count at the end of the window.
func (s *Server) logReject(now time.Time, rule string, action cases.Action, src netip.Addr, method, path string, status int, rid string) {
	if s.opt.RejectLog == nil {
		return
	}
	key := rule + "\x00" + src.String()
	s.mu.Lock()
	b := s.rejectBuckets[key]
	if b == nil || !now.Before(b.until) {
		if b != nil && b.suppressed > 0 {
			sup := b.suppressed
			s.mu.Unlock()
			s.writeRejectLine(b.until.Add(-time.Second), rule, action, src, "", "", 0, "", sup)
			s.mu.Lock()
		}
		if len(s.rejectBuckets) >= maxRejectBuckets {
			for k, old := range s.rejectBuckets {
				if !now.Before(old.until) {
					delete(s.rejectBuckets, k)
				}
			}
			if len(s.rejectBuckets) >= maxRejectBuckets {
				s.rejectBuckets = map[string]*rejectBucket{}
			}
		}
		b = &rejectBucket{until: now.Add(time.Second)}
		s.rejectBuckets[key] = b
	}
	b.count++
	if b.count > rejectLogBurst {
		b.suppressed++
		s.mu.Unlock()
		return
	}
	s.mu.Unlock()
	s.writeRejectLine(now, rule, action, src, method, path, status, rid, 0)
}

func (s *Server) writeRejectLine(t time.Time, rule string, action cases.Action, src netip.Addr, method, path string, status int, rid string, suppressed int) {
	if len(path) > maxRecPath {
		path = path[:maxRecPath]
	}
	var b []byte
	b = append(b, `{"time":"`...)
	b = append(b, t.UTC().Format(time.RFC3339Nano)...)
	b = append(b, `","rule":"`...)
	b = appendJSONSafe(b, rule)
	b = append(b, `","action":"`...)
	b = appendJSONSafe(b, string(action))
	b = append(b, '"')
	if src.IsValid() {
		b = append(b, `,"source":"`...)
		b = append(b, src.String()...)
		b = append(b, '"')
	}
	if method != "" {
		b = append(b, `,"method":"`...)
		b = appendJSONSafe(b, method)
		b = append(b, '"')
	}
	if path != "" {
		b = append(b, `,"path":"`...)
		b = appendJSONSafe(b, path)
		b = append(b, '"')
	}
	if status != 0 {
		b = append(b, `,"status":`...)
		b = strconv.AppendInt(b, int64(status), 10)
	}
	if rid != "" {
		b = append(b, `,"id":"`...)
		b = append(b, rid...)
		b = append(b, '"')
	}
	if suppressed > 0 {
		b = append(b, `,"suppressed":`...)
		b = strconv.AppendInt(b, int64(suppressed), 10)
	}
	b = append(b, '}', '\n')
	s.opt.RejectLog.Write(b)
}

// appendJSONSafe appends s with control characters and quotes escaped.
func appendJSONSafe(dst []byte, s string) []byte {
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c == '"' || c == '\\':
			dst = append(dst, '\\', c)
		case c < 0x20:
			dst = append(dst, '\\', 'u', '0', '0')
			dst = append(dst, "0123456789abcdef"[c>>4])
			dst = append(dst, "0123456789abcdef"[c&0xf])
		default:
			dst = append(dst, c)
		}
	}
	return dst
}

func peerOf(c net.Conn) netip.AddrPort {
	if a, ok := c.RemoteAddr().(*net.TCPAddr); ok {
		ap := a.AddrPort()
		return netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port())
	}
	ap, _ := netip.ParseAddrPort(c.RemoteAddr().String())
	return ap
}

// Handle applies the connection caps to one accepted connection and serves
// it.
func (s *Server) Handle(c net.Conn) {
	var peer netip.AddrPort
	// A fault while serving this connection ends this connection only. The
	// deferred calls below still give back its cap slots.
	defer func() {
		if v := recover(); v != nil {
			c.Close()
			s.fault(peer.Addr(), v)
		}
	}()
	cfg := s.rt.Load().cfg
	peer = peerOf(c)
	now := s.opt.Now()
	if rule := s.caps.Admit(cfg, peer.Addr(), now); rule != "" {
		s.Stats.Refused.Add(1)
		if rule == RuleCapTotal {
			// The site, not this source, is at its limit: one case for
			// the site, and the client is told to come back.
			s.emit(Event{Time: now, Rule: rule, Action: cases.Reject, Detail: "limit=" + strconv.Itoa(cfg.ConnsTotal)})
			s.refuseBusy(c)
			return
		}
		s.emit(Event{Time: now, Rule: rule, Action: cases.Reject, Source: peer.Addr()})
		c.Close()
		return
	}
	defer s.caps.Release(cfg, peer.Addr())
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		c.Close()
		return
	}
	s.conns[c] = true
	s.mu.Unlock()
	defer func() {
		s.mu.Lock()
		delete(s.conns, c)
		s.mu.Unlock()
	}()
	s.serveConn(c, peer)
}

const (
	// busySlots bounds how many connections are being answered 503 at one
	// time; over it a connection is closed with no answer, so the refusals
	// cannot themselves use up descriptors.
	busySlots   = 64
	busyTimeout = 5 * time.Second
	busyText    = "the site is at its connection limit\n"
)

var busyResponse = "HTTP/1.1 503 Service Unavailable\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: " +
	strconv.Itoa(len(busyText)) + "\r\nRetry-After: 5\r\nConnection: close\r\n\r\n" + busyText

// refuseBusy answers 503 on a connection over the site's total limit and
// closes it. Nothing of the request is parsed: on HTTP/2 only frame headers
// are read, to learn the number of the stream to answer.
func (s *Server) refuseBusy(c net.Conn) {
	defer c.Close()
	select {
	case s.busy <- struct{}{}:
	default:
		return
	}
	defer func() { <-s.busy }()
	c.SetDeadline(time.Now().Add(busyTimeout))
	var err error
	if tc, ok := c.(*tls.Conn); ok && tc.Handshake() != nil {
		return
	} else if ok && tc.ConnectionState().NegotiatedProtocol == "h2" {
		err = h2Busy(c)
	} else {
		_, err = io.WriteString(c, busyResponse)
	}
	if cw, ok := c.(interface{ CloseWrite() error }); ok && err == nil {
		// Let the client read the answer before the close.
		cw.CloseWrite()
		c.SetReadDeadline(time.Now().Add(time.Second))
		io.CopyN(io.Discard, c, 64<<10)
	}
}

// clientPiece is the most that one write deadline covers.
const clientPiece = readBufferSize

// clientWrite writes relayed response bytes for the client, and with flush
// sends everything written so far. The write deadline is set anew for each
// piece that reaches the connection, so it bounds a client that has stopped
// reading and never the length of a response.
func (s *Server) clientWrite(cs *connState, p []byte, flush bool) error {
	for len(p) > 0 {
		q := p[:min(len(p), clientPiece)]
		p = p[len(q):]
		if len(q) > cs.bw.Available() {
			cs.c.SetWriteDeadline(time.Now().Add(s.opt.WriteTimeout))
		}
		if _, err := cs.bw.Write(q); err != nil {
			return err
		}
	}
	if flush && cs.bw.Buffered() > 0 {
		cs.c.SetWriteDeadline(time.Now().Add(s.opt.WriteTimeout))
		return cs.bw.Flush()
	}
	return nil
}

type connState struct {
	c       net.Conn
	br      *bufio.Reader
	bw      *bufio.Writer
	peer    netip.AddrPort
	backend net.Conn
	bbr     *bufio.Reader
	buf     []byte
	// h2 is set when the request is one HTTP/2 stream; c is then the
	// stream and the response is written in HTTP/2 framing.
	h2 *h2Stream
	// idle is true when the web server connection was taken from the
	// HTTP/2 connection's idle ones rather than opened for this request.
	idle bool
}

var (
	bufioReaderPool = sync.Pool{New: func() any { return bufio.NewReaderSize(nil, readBufferSize) }}
	bufioWriterPool = sync.Pool{New: func() any { return bufio.NewWriterSize(nil, readBufferSize) }}
	h2WriterPool    = sync.Pool{New: func() any { return bufio.NewWriterSize(nil, h2MaxFrame) }}
	windowBufPool   sync.Pool
)

func getBufioReader(r io.Reader) *bufio.Reader {
	br := bufioReaderPool.Get().(*bufio.Reader)
	br.Reset(r)
	return br
}

func putBufioReader(br *bufio.Reader) {
	if br != nil {
		br.Reset(nil)
		bufioReaderPool.Put(br)
	}
}

func getBufioWriter(w io.Writer) *bufio.Writer {
	bw := bufioWriterPool.Get().(*bufio.Writer)
	bw.Reset(w)
	return bw
}

func putBufioWriter(bw *bufio.Writer) {
	if bw != nil {
		bw.Reset(nil)
		bufioWriterPool.Put(bw)
	}
}

func getH2Writer(w io.Writer) *bufio.Writer {
	bw := h2WriterPool.Get().(*bufio.Writer)
	bw.Reset(w)
	return bw
}

func putH2Writer(bw *bufio.Writer) {
	if bw != nil {
		bw.Reset(nil)
		h2WriterPool.Put(bw)
	}
}

func getWindowBuf(n int) *[]byte {
	if n <= readBufferSize {
		if p, ok := windowBufPool.Get().(*[]byte); ok && cap(*p) >= n {
			*p = (*p)[:n]
			return p
		}
	}
	b := make([]byte, n)
	return &b
}

func putWindowBuf(p *[]byte) {
	if p != nil && cap(*p) <= readBufferSize {
		windowBufPool.Put(p)
	}
}

func (cs *connState) dropBackend() {
	if cs.backend != nil {
		cs.backend.Close()
		putBufioReader(cs.bbr)
		cs.backend, cs.bbr = nil, nil
	}
}

func (s *Server) dial(cs *connState) error {
	if cs.backend != nil {
		return nil
	}
	cs.idle = false
	if cs.h2 != nil {
		// A web server connection an earlier stream of this client
		// connection left idle is used first.
		if b, ok := cs.h2.h.takeIdle(); ok {
			if !cs.h2.track(b.c) {
				b.c.Close()
				putBufioReader(b.br)
				return errH2Stream
			}
			cs.backend, cs.bbr, cs.idle = b.c, b.br, true
			return nil
		}
	}
	c, err := s.opt.Dial(cs.peer)
	if err != nil {
		return err
	}
	if cs.h2 != nil && !cs.h2.track(c) {
		c.Close()
		return errH2Stream
	}
	cs.backend, cs.bbr = c, getBufioReader(c)
	return nil
}

func (s *Server) serveConn(c net.Conn, peer netip.AddrPort) {
	defer c.Close()
	if tc, ok := c.(*tls.Conn); ok {
		c.SetDeadline(time.Now().Add(s.rt.Load().cfg.HeaderTimeout))
		if err := tc.Handshake(); err != nil {
			return
		}
		c.SetDeadline(time.Time{})
		state := tc.ConnectionState()
		if v := state.Version; v < tls.VersionTLS12 {
			if s.once.Changed(RuleTLS+"\x00"+peer.Addr().String(), "old") {
				now := s.opt.Now()
				s.emit(Event{Time: now, Rule: RuleTLS, Action: cases.AlertOnly, Source: peer.Addr(), Detail: tls.VersionName(v)})
			}
		}
		// HTTP/2 needs TLS 1.2; a client that negotiated it on an older
		// handshake is served nothing.
		if state.NegotiatedProtocol == "h2" {
			if state.Version >= tls.VersionTLS12 {
				s.serveH2(c, c, peer)
			}
			return
		}
	}
	br := getBufioReader(c)
	bw := getBufioWriter(c)
	defer putBufioReader(br)
	defer putBufioWriter(bw)
	cs := &connState{
		c: c, peer: peer,
		br: br, bw: bw,
	}
	var winBuf *[]byte
	defer func() {
		cs.dropBackend()
		putWindowBuf(winBuf)
	}()
	_, isTLS := c.(*tls.Conn)
	for first := true; ; first = false {
		rt := s.rt.Load()
		// Wait for the first byte on the idle clock, then give the head
		// the header timeout (section 9).
		c.SetReadDeadline(time.Now().Add(s.idleFor(rt.cfg, peer.Addr())))
		b, err := cs.br.Peek(1)
		if err != nil {
			return
		}
		c.SetReadDeadline(time.Now().Add(rt.cfg.HeaderTimeout))
		if first && s.opt.H2C && !isTLS && b[0] == h2Preface[0] {
			// HTTP/2 with prior knowledge. Anything else that starts
			// with the same byte is read as HTTP/1 below.
			if p, _ := cs.br.Peek(len(h2Preface)); string(p) == h2Preface {
				s.serveH2(c, cs.br, peer)
				return
			}
		}
		req, err := ReadRequest(cs.br, rt.limits)
		if err != nil {
			var rej *RejectError
			if errors.As(err, &rej) {
				now := s.opt.Now()
				s.Stats.Rejected.Add(1)
				s.ring.Put(&Record{Time: now, Source: peer.Addr(), Status: uint16(rej.Status), Flags: FlagHit | FlagRejected, Rule: RuleFraming, Detail: rej.Reason})
				s.emit(Event{Time: now, Rule: RuleFraming, Action: cases.Reject, Source: peer.Addr(), Detail: rej.Reason, Status: uint16(rej.Status)})
				s.respond(cs, rej.Status, rej.Reason)
			} else if ne, ok := err.(net.Error); ok && ne.Timeout() {
				s.respond(cs, 408, "request head timed out")
			}
			return
		}
		if cs.buf == nil {
			winBuf = getWindowBuf(rt.cfg.Window)
			cs.buf = *winBuf
		}
		if !s.serveRequest(cs, rt, req) {
			return
		}
	}
}

var statusText = map[int]string{
	400: "Bad Request", 403: "Forbidden", 405: "Method Not Allowed", 408: "Request Timeout",
	413: "Content Too Large", 417: "Expectation Failed", 421: "Misdirected Request",
	429: "Too Many Requests", 431: "Request Header Fields Too Large", 502: "Bad Gateway",
	503: "Service Unavailable", 505: "HTTP Version Not Supported",
}

// respond writes a response of the front door's own and ends the
// connection. The text is fixed by the caller; nothing from the request is
// echoed.
func (s *Server) respond(cs *connState, status int, text string) {
	s.respondBody(cs, status, text+"\n")
}

// respondWithID writes a response that includes a request reference the site
// owner can quote. The reference is the only variable part; the text is from
// the front door's closed list.
func (s *Server) respondWithID(cs *connState, status int, text, rid string) {
	if rid == "" {
		s.respond(cs, status, text)
		return
	}
	s.respondBody(cs, status, text+" ["+rid+"]\n")
}

func (s *Server) respondBody(cs *connState, status int, body string) {
	if cs.h2 != nil {
		cs.h2.respond(status, strings.TrimRight(body, "\n"))
		return
	}
	cs.c.SetWriteDeadline(time.Now().Add(10 * time.Second))
	cs.bw.WriteString("HTTP/1.1 " + strconv.Itoa(status) + " " + statusText[status] +
		"\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: " + strconv.Itoa(len(body)) +
		"\r\nConnection: close\r\n\r\n" + body)
	cs.bw.Flush()
	// Let the client read the answer before the close, even if it is still
	// sending a body.
	if cw, ok := cs.c.(interface{ CloseWrite() error }); ok {
		cw.CloseWrite()
		cs.c.SetReadDeadline(time.Now().Add(time.Second))
		io.CopyN(io.Discard, cs.br, 256<<10)
	}
}

// SetRefused sets the report of refused sources (Options.Refused). It is
// called before Serve.
func (s *Server) SetRefused(f func(netip.Addr) bool) { s.opt.Refused = f }

// idleFor is how long a connection of peer may wait for its next request.
func (s *Server) idleFor(cfg *Config, peer netip.Addr) time.Duration {
	if cfg.HopIdle > s.opt.IdleTimeout && inPrefixes(cfg.TrustedHops, peer) {
		return cfg.HopIdle
	}
	return s.opt.IdleTimeout
}

// source is the address a request is counted under: the TCP peer, unless the
// peer is a proxy the operator named as a trusted hop (section 6.3).
func source(cfg *Config, peer netip.Addr, req *Request) netip.Addr {
	if !inPrefixes(cfg.TrustedHops, peer) {
		return peer
	}
	hops := headerTokens(req.Values("X-Forwarded-For"))
	for i := len(hops) - 1; i >= 0; i-- {
		a, err := netip.ParseAddr(hops[i])
		if err != nil {
			return peer
		}
		if !inPrefixes(cfg.TrustedHops, a) {
			return a.Unmap()
		}
	}
	return peer
}

// relayed reports whether the request came through its source from
// somebody else: the source is the peer, no trusted hop, and the request
// carries a forwarding header; or the source is an address a trusted hop
// named, and the hop's list has more addresses before it.
func relayed(cfg *Config, peer netip.Addr, req *Request) bool {
	if !inPrefixes(cfg.TrustedHops, peer) {
		for _, h := range req.Headers {
			if relayHeader(headerKey(h.Name)) {
				return true
			}
		}
		return false
	}
	hops := headerTokens(req.Values("X-Forwarded-For"))
	for i := len(hops) - 1; i >= 0; i-- {
		a, err := netip.ParseAddr(hops[i])
		if err != nil {
			return false
		}
		if !inPrefixes(cfg.TrustedHops, a) {
			return i > 0
		}
	}
	return false
}

// txn is one request on its way through the front door.
type txn struct {
	s       *Server
	rt      *inForce
	cfg     *Config
	now     time.Time
	src     netip.Addr
	req     *Request
	account string
	flags   uint16
	// cands are the candidate forms of the request path and canon the
	// first of them as text: what exceptions match and what observe mode
	// counts.
	cands [][]string
	canon string
	// lastRule and lastAction are the rule that most recently rejected
	// or judged this request; the reject log uses them.
	lastRule   string
	lastAction cases.Action
	// autoSeen are the automated patterns that matched this request and
	// did not refuse it (probation.go).
	autoSeen []string
	// autoTold are the automated patterns whose match in this request is
	// counted for telemetry, and autoRefused is true when such a pattern
	// refused the request.
	autoTold      []string
	autoRefused   bool
	bodyUnexcused bool
	// reflect holds the markup this request carries, for the response to
	// be searched for (reflect.go). Nil when it carries none.
	reflect *reflection
	// missRule is the first pattern rule that refuses this request. query
	// and body give the fields a refused value is looked for in
	// (misses.go); body is nil until the body is being read.
	missRule string
	query    []Field
	// bodyNow gives the body as far as it has arrived, and how much of it
	// that is (bodyState).
	bodyNow func() (body []byte, contentType string, state bodyState)
	// missPath is true when the match of missRule stood in the path.
	// refusedWhere and refusedShape are the place and the shape of the
	// value the first pattern rule refused, and sessions the sessions the
	// request carries (likely.go).
	missPath     bool
	refusedRule  string
	refusedWhere string
	refusedShape string
	sessions     [][32]byte
	sessionsRead bool
	// refuser is the rule that refused the request: the last one whose
	// judgement was to refuse, and no rule that only reported it.
	refuser string
	// refuserQuiet is true when that refusal says nothing of the visitor
	// that may be counted: a pattern refused what a value that is never
	// read may hold, or the front door had no room to hold the body.
	refuserQuiet bool
	// ruleCounted are the rules this request was counted for in the count
	// of the day.
	ruleCounted []string
	// placed is where the match of each rule that was asked stands
	// (matchAt), read once. queryRead and bodyRead are what the query and
	// the body hold where they are read, split and matched once for every
	// rule that asks, and later what waits for the end of the body to be
	// counted (whenCounted).
	placed    []placedMatch
	queryRead *placeRead
	bodyRead  *placeRead
	later     []laterCount
}

// judge reports a rule that fired and returns true when the request must be
// refused. A rule that would reject does nothing but count while it is in
// observe mode (section 6.9).
func (tx *txn) judge(rule string, def cases.Action, from cases.Source, detail string) bool {
	return tx.judged(rule, def, from, detail, "")
}

// judgeHit judges a match of a signed pattern. Only here is probation
// asked: a pattern that the request's configuration has from the automated
// rules update refuses only once this front door moved it out of observe
// (probation.go). A rule of the front door itself goes through judge and
// is never on probation, whatever an update names its patterns.
func (tx *txn) judgeHit(h Hit) bool {
	return tx.judged(h.ID, cases.Reject, cases.SourcePackPattern, h.Where, tx.cfg.Auto[h.ID])
}

// judged is judge; autoSum is the sum of an automated pattern that matched,
// and empty for every other rule.
func (tx *txn) judged(rule string, def cases.Action, from cases.Source, detail, autoSum string) bool {
	act := tx.cfg.action(rule, def, from)
	observed := false
	// at is where the rule matched; detail may be given more to say.
	at := detail
	// A rule the pack excepts on this path is counted like a rule in
	// observe mode, so the daily report still shows what it sees there.
	auto := autoSum != ""
	if auto {
		// An automated pattern acts wherever it matches, as a pattern of
		// the pack does, and what it does on this host follows every match
		// of it: the state it has here as a rule is decided from all its
		// matches, at every telemetry level. Only what is told of it
		// follows the matches that are counted (hitCounted), so nothing
		// that is told comes from a value that is never read.
		refuses := tx.s.probation.Match(rule, autoSum, tx.src, tx.now)
		// The tracker of what telemetry tells began when the level left 0.
		tell := func() {
			tx.s.told.Match(rule, autoSum, tx.src, tx.now)
			tx.autoTold = append(tx.autoTold, rule)
		}
		if !refuses {
			// A pattern on probation that does not refuse yet is counted
			// in the probation record and nowhere else: its match is no
			// record of the hit queue, no line of the event log and not
			// the rule the reject log names for this request.
			tx.autoSeen = append(tx.autoSeen, rule)
			if tx.s.told.active.Load() {
				tx.whenCounted(rule, detail, true, tell)
			}
			return false
		}
		if tx.s.told.active.Load() {
			tx.whenCounted(rule, detail, false, tell)
		}
	}
	if act == cases.Reject && (tx.cfg.excepted(rule, tx.cands) || tx.s.observe.Active(tx.cfg, rule, tx.now)) {
		observed = true
		tx.s.observe.Count(rule, tx.canon)
		tx.s.Stats.Observed.Add(1)
		tx.flags |= FlagObserved
	}
	tx.flags |= FlagHit
	tx.lastRule, tx.lastAction = rule, act
	// passes is true for a rule that lets the request go on: whether its
	// match is counted may then wait for the end of the body.
	passes := act != cases.Reject || observed
	if !auto && tx.rt.vocab != nil {
		// The count of the day of a rule: a match where section 6.11
		// reads, and whether the rule refused. A pattern of an automated
		// update is counted by the tracker above, and nowhere twice. A
		// rule that matched in two places of one request, and refused in
		// neither, is one request it matched.
		count := func() {
			if !slices.Contains(tx.ruleCounted, rule) {
				tx.ruleCounted = append(tx.ruleCounted, rule)
				tx.s.misses.countRule(rule, tx.cfg.publishedRule(rule), !passes, tx.now)
			}
		}
		if from == cases.SourcePackPattern {
			tx.whenCounted(rule, detail, passes, count)
		} else if pathShapeRule(rule) && tx.refusalRead(rule, from, detail) {
			count()
		}
	}
	if from == cases.SourcePackPattern && tx.rt.vocab != nil && tx.flags&FlagAuthPath == 0 && CommandRule(rule) {
		// A page that was sent a command pattern is one an event of the
		// operating system may be tied to: what this source has forwarded
		// to it from now on is remembered for a while (misses.go).
		tx.whenCounted(rule, detail, passes, func() { tx.s.misses.noteSent(tx.src, tx.canon, tx.now) })
	}
	if from == cases.SourcePackPattern && act == cases.Reject && !observed && tx.rt.vocab != nil && tx.flags&FlagAuthPath == 0 {
		// The shape of the refused value is kept for a report of a wrong
		// refusal: the hit names it, and never holds the value.
		place := detail
		if where, sh := tx.refusedValue(rule, detail); len(sh) > 0 {
			if id := tx.s.misses.keepRefused(rule, where, string(sh)); id != "" {
				detail += refusedTag + id
			}
			if tx.refusedRule == "" {
				tx.refusedRule, tx.refusedWhere, tx.refusedShape = rule, where, string(sh)
			}
		}
		// What this source is next forwarded here is looked at only after
		// a refusal whose match stands where this section reads
		// (hitCounted): one in a header that is never read, or in a field
		// that is not to be read, starts nothing.
		if tx.missRule == "" && tx.hitCounted(rule, place) {
			tx.missRule, tx.missPath = rule, place == "path"
		}
	}
	tx.s.emit(Event{
		Time: tx.now, Rule: rule, Action: act, Observed: observed, Source: tx.src,
		Method: tx.req.Method, Path: tx.req.Path, Account: tx.account, Detail: detail,
	})
	if passes {
		return false
	}
	if !auto && secondOpinion(rule, from == cases.SourcePackPattern) {
		// Every such refusal is a second opinion on the automated patterns
		// of this host. What is told of them takes one only where the
		// match would be counted: a refusal for what a value that is never
		// read may hold is given to nothing that is told.
		tx.s.probation.Refused(tx.src, tx.now)
		if tx.s.told.active.Load() && tx.refusalRead(rule, from, at) {
			tx.s.told.Refused(tx.src, tx.now)
		}
	}
	if auto {
		tx.autoRefused = true
	}
	// Such a refusal says nothing of the visitor either, for the refusals
	// counted as likely wrong; those are kept only when shapes are.
	tx.refuser = rule
	tx.refuserQuiet = tx.rt.vocab != nil && from == cases.SourcePackPattern && !tx.hitCounted(rule, at)
	return true
}

// respRule judges a response condition. It is reported once per change of
// key (the once-set), but an armed reject acts on every response that has
// the condition, reported or not.
func (tx *txn) respRule(rule, key, value, detail string) bool {
	if tx.s.once.Changed(key, value) {
		return tx.judge(rule, cases.AlertOnly, cases.SourceFrontDoor, detail)
	}
	return tx.cfg.action(rule, cases.AlertOnly, cases.SourceFrontDoor) == cases.Reject &&
		!tx.cfg.excepted(rule, tx.cands) && !tx.s.observe.Active(tx.cfg, rule, tx.now)
}

// SetSiteKey gives the front door the site's TLS key file as it is on disk,
// so a response that carries a piece of it is refused (RulePrivateKey). The
// file's bytes are not kept: only its pieces. Nil or a file
// with no private key clears it.
func (s *Server) SetSiteKey(file []byte) {
	s.siteKey.Store(newKeyPieces(siteKeyPatterns(file)))
}

func stateChanging(method string) bool {
	switch method {
	case "GET", "HEAD", "OPTIONS", "TRACE":
		return false
	}
	return true
}

// sessionCookie is one named session cookie and its value.
type sessionCookie struct{ Name, Value string }

// sessionCookies returns the session cookies a request carries, in the
// order the pack names them: for each name, the first cookie of that name.
func sessionCookies(req *Request, names []string) []sessionCookie {
	if len(names) == 0 {
		return nil
	}
	var out []sessionCookie
	all := cookies(req.Values("Cookie"))
	for _, name := range names {
		for _, c := range all {
			if c.Name == name {
				if len(c.Value) > 0 {
					out = append(out, sessionCookie{name, string(c.Value)})
				}
				break
			}
		}
	}
	return out
}

func setCookieValue(resp *Response, name string) string {
	if name == "" {
		return ""
	}
	for _, v := range resp.Values("Set-Cookie") {
		pair, _, _ := strings.Cut(v, ";")
		n, value, ok := strings.Cut(strings.TrimSpace(pair), "=")
		if ok && n == name {
			return strings.Trim(value, `"`)
		}
	}
	return ""
}

// fieldValue returns the value of the first field with one of the names,
// matched as the web server reads names (fieldKeys). It is how the account
// in a login request is read.
func fieldValue(fields []Field, names []string) string {
	for _, name := range names {
		set := newFieldSet([]string{name})
		for _, f := range fields {
			if set.has(f.Name) && len(f.Value) > 0 {
				v := f.Value
				if len(v) > maxRecAccount {
					v = v[:maxRecAccount]
				}
				return strings.ToValidUTF8(string(v), "?")
			}
		}
	}
	return ""
}

// emptyPassword reports a sign-in that names an account and carries a
// password field with nothing in it, or only white space. A form that has
// another password field with a value is not one. A password field sent
// twice under one name, once empty and once with a value, is one: web
// servers do not agree on which of the two the page is handed. Names are
// compared without regard to case, as some servers read them.
func emptyPassword(fields []Field, accounts []string) bool {
	if fieldValue(fields, accounts) == "" {
		return false
	}
	type state struct{ empty, filled bool }
	var names []string
	seen := map[string]*state{}
	for _, f := range fields {
		if !passwordField(f.Name) {
			continue
		}
		name := strings.ToLower(f.Name)
		st := seen[name]
		if st == nil {
			st = &state{}
			seen[name] = st
			names = append(names, name)
		}
		switch {
		case f.Key:
			// The key of a JSON member: its value is the next entry.
		case len(bytes.TrimSpace(f.Value)) == 0, f.Bare && string(f.Value) == "null":
			st.empty = true
		default:
			st.filled = true
		}
	}
	filled := false
	for _, name := range names {
		st := seen[name]
		if st.empty && st.filled {
			return true
		}
		filled = filled || st.filled
	}
	return len(names) > 0 && !filled
}

// patternAccount reports a sign-in whose account is a search pattern and
// not a name: it holds a wildcard or a parenthesis, which a directory or a
// database reads as "any account". No account name is written with one.
func patternAccount(fields []Field, accounts []string) bool {
	return strings.ContainsAny(fieldValue(fields, accounts), "*()")
}

// noPassword reports a sign-in that names an account and carries no
// password field at all, in the body or in the query.
func noPassword(fields, query []Field, accounts []string) bool {
	if fieldValue(fields, accounts) == "" {
		return false
	}
	for _, list := range [][]Field{fields, query} {
		for _, f := range list {
			if passwordField(f.Name) {
				return false
			}
		}
	}
	return true
}

// passwordField reports whether a field is named as a password. Only the
// last part of a name a framework builds from several is read:
// "ctl00$Main$Password" and "user[password]" are "password". The name is
// read exactly as it was sent. One with white space at an end, a control
// byte, or a percent escape still in it after decoding is another name to
// the page behind the front door, which finds no password under it; it is
// not a password field here either.
func passwordField(name string) bool {
	if oddFieldName(name) || escapeLeft(name) {
		return false
	}
	name = strings.ToLower(strings.TrimRight(name, "]"))
	if i := strings.LastIndexAny(name, "$.[:"); i >= 0 {
		name = name[i+1:]
	}
	if strings.Contains(name, "passw") || strings.Contains(name, "pwd") || strings.Contains(name, "passphrase") {
		return true
	}
	for _, w := range strings.FieldsFunc(name, func(r rune) bool { return r == '_' || r == '-' }) {
		if w == "pass" || w == "secret" {
			return true
		}
	}
	return false
}

// serveRequest carries one request through the pack and, if nothing refuses
// it, to the web server and back. It returns false when the client
// connection must end.
func (s *Server) serveRequest(cs *connState, rt *inForce, req *Request) (keep bool) {
	if s.hookRequest != nil {
		s.hookRequest(req)
	}
	cfg := rt.cfg
	tx := &txn{s: s, rt: rt, cfg: cfg, now: s.opt.Now(), req: req}
	tx.src = source(cfg, cs.peer.Addr(), req)
	s.Stats.Requests.Add(1)
	relay := relayed(cfg, cs.peer.Addr(), req)
	s.probation.Request(tx.src, tx.now, relay)
	s.told.Request(tx.src, tx.now, relay)
	if tx.src != cs.peer.Addr() && s.opt.Refused != nil && s.opt.Refused(tx.src) {
		// A refused source is closed as it connects. One that comes
		// through a trusted hop shares the hop's connection, so it is
		// answered here instead.
		s.Stats.Refused.Add(1)
		s.respond(cs, 403, "request refused")
		return false
	}

	cands := candidatePaths(req.Path)
	rules := cfg.pathRules(cands)
	marks := map[string]bool{}
	for _, r := range rules {
		for m := range r.Marks {
			marks[m] = true
		}
	}
	changing := stateChanging(req.Method)
	for _, o := range methodOverrides(req) {
		// Judged as the method the application serves it as.
		changing = changing || stateChanging(o)
	}
	// A wrong second-step code is a failed attempt like a wrong password.
	failureCounted := marks[MarkLogin] || marks[MarkPayment] || marks[MarkSecondStep]
	attemptCounted := marks[MarkReset] || marks[MarkCreate]
	authPath := failureCounted || attemptCounted
	queryFields := formFields([]byte(req.RawQuery))
	tx.query = queryFields
	tx.reflect = tx.reflect.remember(queryFields, false)
	// An attempt is what the login counters count and reject_auth refuses:
	// a state-changing request, and also any other that carries
	// credentials, in an Authorization header or an account field in the
	// query. A plain view of a login page is not one.
	attempt := authPath && (changing || len(req.Values("Authorization")) > 0 || fieldValue(queryFields, cfg.AccountFields) != "")
	volumePath := "/" + strings.Join(cands[0], "/")
	tx.cands, tx.canon = cands, volumePath
	if detail, report := s.share.Add(cfg, tx.src, tx.now); report {
		// No source on the record: the address is most likely a proxy,
		// and nothing that acts on a source may be pointed at it.
		s.emit(Event{Time: tx.now, Rule: RuleConcentration, Action: cases.AlertOnly, Detail: detail})
	}

	// Passwords are never written to the ring (section 8): on a path that
	// takes credentials neither the query nor the body is stored.
	var capped []byte
	if authPath {
		tx.flags |= FlagAuthPath
	} else if req.HasQuery && cfg.CappedBytes > 0 {
		capped = append(capped, req.RawQuery...)
		capped = append(capped, '\n')
	}
	if len(capped) > cfg.CappedBytes {
		capped = capped[:cfg.CappedBytes]
	}
	path := req.Path
	if len(path) > maxRecPath {
		path = path[:maxRecPath]
	}
	// The record keeps what was sent without the values of secret fields
	// (redact.go).
	redacted := capped
	if len(capped) > 0 {
		redacted = redactRecord(capped)
	}
	seq := s.ring.Put(&Record{Time: tx.now, Source: tx.src, Method: req.Method, Path: path, Flags: tx.flags, Capped: redacted})
	status := 0
	defer func() {
		finalCapped := capped
		if len(capped) > 0 {
			finalCapped = redactRecord(capped)
		}
		s.ring.SetResult(seq, uint16(status), tx.flags, finalCapped)
		if tx.flags&FlagRejected == 0 {
			s.probation.Done(tx.now, tx.autoSeen)
		}
		if tx.flags&FlagRejected == 0 || tx.autoRefused {
			// What an automated pattern refused is a request the tracker
			// of what telemetry tells takes as forwarded: there the
			// pattern may still be observed.
			s.told.Done(tx.now, tx.autoTold)
		}
		s.logRequest(cfg, tx.now, tx.src, req.Method, path, status, tx.flags)
	}()

	answered := false // true once the web server was sent a whole request
	refuse := func(code int, text string) bool {
		rid := requestID()
		status = code
		tx.settle()
		if !answered && code != 502 {
			tx.flags |= FlagRejected
			s.Stats.Rejected.Add(1)
		}
		s.logReject(tx.now, tx.lastRule, tx.lastAction, tx.src, req.Method, req.Path, code, rid)
		s.respondWithID(cs, code, text, rid)
		// A source a pattern rule refused here is looked at when it is
		// next let through on this path (misses.go).
		if code == 403 && !answered && tx.missRule != "" {
			if family, ok := MissFamily(tx.missRule); ok {
				s.misses.noteRefusal(tx.src, tx.canon, family, tx.missPath, tx.now)
			}
		}
		// What refused, for the refusals counted as likely wrong: every
		// refusal of a rule counts against its session and its source,
		// whatever the status it was answered with, and only one of a
		// pattern, for a shape, can be counted for them. The rule is the
		// one that refused, not one that reported the request after it.
		if code != 502 && !answered && rt.vocab != nil && tx.refuser != "" && !tx.refuserQuiet {
			if !tx.sessionsRead {
				// Refused before the sessions of the request were
				// looked up: they are now, and nothing is noted of
				// their use.
				for _, c := range sessionCookies(req, cfg.SessionCookies) {
					if se, ok := s.sessions.Lookup(c.Name, c.Value, c.Name == cfg.SessionCookies[0]); ok {
						tx.sessions = append(tx.sessions, se.Hash)
					}
				}
				tx.sessionsRead = true
			}
			r := refusal{src: tx.src, sessions: tx.sessions, rule: tx.refuser, path: tx.canon}
			if tx.refusedRule == tx.refuser && !authPath {
				r.where, r.shape = tx.refusedWhere, tx.refusedShape
			}
			s.misses.noteRefused(r, tx.now)
		}
		// A request a rule refused counts against its source, and the
		// source that keeps trying is shut out (cap.refused).
		if code == 403 && !answered && tx.lastRule != RuleCapRefused && s.caps.Refused(cfg, tx.src, tx.now) {
			s.emit(Event{Time: tx.now, Rule: RuleCapRefused, Action: cases.Reject, Source: tx.src,
				Detail: "refused=" + strconv.FormatUint(cfg.RefusedRequests, 10) + " shut=" + strconv.FormatInt(cfg.ShutSeconds, 10) + "s"})
		}
		return false
	}

	// A source that was shut out for the requests the rules refused.
	if s.caps.Shut(cfg, tx.src, tx.now) {
		tx.flags |= FlagHit
		tx.lastRule, tx.lastAction = RuleCapRefused, cases.Reject
		tx.refuser = RuleCapRefused
		return refuse(403, "request refused")
	}

	// One source, more requests than the site allows it in the window
	// (section 9). Like the connection caps this is not subject to observe
	// mode, and a window is reported once.
	if over, first, long := s.caps.Request(cfg, tx.src, tx.now); over {
		tx.flags |= FlagHit
		tx.lastRule, tx.lastAction = RuleCapRequests, cases.Reject
		tx.refuser = RuleCapRequests
		if first {
			e := Event{Time: tx.now, Rule: RuleCapRequests, Action: cases.Reject, Source: tx.src}
			if long {
				e.Detail = "window=" + strconv.FormatInt(cfg.LongRateSeconds, 10) + "s"
			}
			s.emit(e)
		}
		return refuse(429, "too many requests from this address")
	}

	// A path the operator denied through the operator entry.
	fixes := s.fixes.Load()
	if fixes.denied(cands) {
		tx.flags |= FlagHit
		tx.lastRule, tx.lastAction = RuleDenyPath, cases.Reject
		tx.refuser = RuleDenyPath
		s.emit(Event{Time: tx.now, Rule: RuleDenyPath, Action: cases.Reject, Source: tx.src, Method: req.Method, Path: req.Path})
		return refuse(403, "request refused")
	}

	// reject_auth: further authentication attempts from this source are
	// refused. The rest of the port stays open.
	if attempt && s.auth.Blocked(cfg, tx.src, tx.now) {
		tx.flags |= FlagHit
		tx.lastRule, tx.lastAction = RuleLoginAbuse, cases.RejectAuth
		tx.refuser = RuleLoginAbuse
		s.emit(Event{Time: tx.now, Rule: RuleLoginAbuse, Action: cases.RejectAuth, Source: tx.src, Method: req.Method, Path: req.Path, Detail: "refused"})
		return refuse(429, "too many failed attempts from this address")
	}

	refused := false
	for _, h := range rt.matcher.MatchHead(req) {
		if tx.judgeHit(h) {
			refused = true
		}
	}

	// The shape of the path (pathshape.go).
	_, quotes := cfg.Arming[RulePathQuote]
	for _, sh := range pathShapes(req.Path, req.RawQuery, cfg.PathMax, quotes) {
		if tx.judge(sh.rule, cases.AlertOnly, cases.SourceFrontDoor, sh.detail) {
			refused = true
		}
	}

	// The shape of a field name (fieldname.go).
	for _, f := range queryFields {
		if oddFieldName(f.Name) {
			if tx.judge(RuleFieldName, cases.Reject, cases.SourceFrontDoor, "query") {
				refused = true
			}
			break
		}
	}

	// The shape of a value (valueshape.go): the path and the query, decoded
	// once and twice.
	// A rule says where it matched, the path before the query, and is
	// judged once.
	inPath := valueShapes(nil, decodeTwice([]byte(req.Path), false))
	inQuery := valueShapes(nil, decodeTwice([]byte(req.RawQuery), true))
	for _, f := range queryFields {
		inQuery = fieldShapes(inQuery, f.Value)
	}
	for _, rule := range inPath {
		if tx.judge(rule, cases.Reject, cases.SourcePackPattern, "path") {
			refused = true
		}
	}
	for _, rule := range inQuery {
		if !slices.Contains(inPath, rule) && tx.judge(rule, cases.Reject, cases.SourcePackPattern, "query") {
			refused = true
		}
	}

	// A token whose header names no signature algorithm.
	noAlg := false
	for _, v := range req.Values("Authorization") {
		if _, token, ok := strings.Cut(v, " "); ok && tokenNoAlg(token) {
			noAlg = true
		}
	}
	for _, v := range cookieValues(req.Values("Cookie")) {
		if tokenNoAlg(v) {
			noAlg = true
		}
	}
	for _, f := range queryFields {
		if tokenNoAlg(string(f.Value)) {
			noAlg = true
		}
	}
	if noAlg && tx.judge(RuleTokenNoAlg, cases.Reject, cases.SourcePackPattern, "token") {
		refused = true
	}

	// A sign-in in the query that names an account and leaves the password
	// empty. The same is judged in a body once it is read.
	if marks[MarkLogin] && emptyPassword(queryFields, cfg.AccountFields) {
		tx.account = fieldValue(queryFields, cfg.AccountFields)
		if tx.judge(RuleLoginEmpty, cases.AlertOnly, cases.SourceFrontDoor, "") {
			refused = true
		}
	}
	if marks[MarkLogin] && patternAccount(queryFields, cfg.AccountFields) &&
		tx.judge(RuleLoginPattern, cases.Reject, cases.SourceFrontDoor, "") {
		refused = true
	}

	if changing {
		if host := foreignOrigin(cfg, req); host != "" {
			if len(host) > maxRecDetail {
				host = host[:maxRecDetail]
			}
			if tx.judge(RuleOrigin, cases.AlertOnly, cases.SourceFrontDoor, strings.ToValidUTF8(host, "?")) {
				refused = true
			}
		}
	}

	// Sessions and bindings (sections 6.8 and 9).
	// A site may host several applications, each with its own session
	// cookie, and a browser sends every one of them with each request. The
	// request's sessions are the named cookies it carries that the front
	// door saw issued; the first, in the pack's order, is its session. The
	// pack does not say which path belongs to which application, so a path
	// rule is met by whichever of them meets it.
	carried := sessionCookies(req, cfg.SessionCookies)
	tx.sessionsRead = true
	var known []Session
	secondSource := false
	for _, c := range carried {
		first := c.Name == cfg.SessionCookies[0]
		se, ok := s.sessions.Lookup(c.Name, c.Value, first)
		if !ok {
			continue
		}
		known = append(known, se)
		tx.sessions = append(tx.sessions, se.Hash)
		if s.sessions.Seen(c.Name, c.Value, first, tx.src, tx.now, cfg.SessionSourceWindow) {
			secondSource = true
		}
	}
	hasSession := len(known) > 0
	if secondSource {
		tx.judge(RuleSessionSource, cases.AlertOnly, cases.SourceFrontDoor, "")
	}
	if marks[MarkSession] && !hasSession && tx.judge(RuleSessionNeeded, cases.Reject, cases.SourceFrontDoor, "") {
		refused = true
	}
	for i := range cfg.Bindings {
		b := &cfg.Bindings[i]
		for _, cand := range cands {
			param, ok := matchSegs(b.segs, cand)
			if !ok {
				continue
			}
			match := false
			for _, sess := range known {
				if (b.To == "account" && s.sessions.MatchesAccount(sess, param)) ||
					(b.To == "captured" && s.sessions.MatchesCaptured(sess, param)) {
					match = true
				}
			}
			if !match && tx.judge(RuleBinding, cases.Reject, cases.SourceFrontDoor, b.To) {
				refused = true
			}
			break
		}
	}
	for _, r := range rules {
		if !r.Marks[MarkAdmin] || !hasSession {
			continue
		}
		allowed := false
		for _, account := range r.Admins {
			for _, sess := range known {
				if s.sessions.MatchesAccount(sess, account) {
					allowed = true
				}
			}
		}
		if !allowed && tx.judge(RuleAdmin, cases.Reject, cases.SourceFrontDoor, "") {
			refused = true
		}
	}
	if marks[MarkSingle] && changing && hasSession && cfg.Arming[RuleSingleFlight] == cases.Reject {
		key := hex.EncodeToString(known[0].Hash[:8]) + volumePath
		s.mu.Lock()
		busy := s.inflight[key]
		if !busy && len(s.inflight) < maxDedupe {
			s.inflight[key] = true
			defer func() {
				s.mu.Lock()
				delete(s.inflight, key)
				s.mu.Unlock()
			}()
		}
		s.mu.Unlock()
		if busy && tx.judge(RuleSingleFlight, cases.Reject, cases.SourceFrontDoor, "") {
			refused = true
		}
	}
	if s.volume.Over(cfg, tx.src, volumePath, tx.now) && cfg.Arming[RuleVolume] == cases.Reject &&
		tx.judge(RuleVolume, cases.Reject, cases.SourceFrontDoor, "over") {
		refused = true
	}
	forbidden := func(fields []Field) {
		for _, r := range rules {
			for _, f := range fields {
				if r.Forbidden.has(f.Name) && tx.judge(RuleField, cases.Reject, cases.SourceFrontDoor, "") {
					refused = true
				}
			}
		}
	}
	forbidden(queryFields)
	if refused {
		return refuse(403, "request refused")
	}
	if req.WebSocket && !s.caps.AdmitWebSocket(cfg, cs.peer.Addr(), tx.now) {
		tx.flags |= FlagHit
		tx.lastRule, tx.lastAction = RuleCapWebSocket, cases.Reject
		tx.refuser = RuleCapWebSocket
		s.emit(Event{Time: tx.now, Rule: RuleCapWebSocket, Action: cases.Reject, Source: tx.src})
		return refuse(429, "too many WebSocket connections from this address")
	}
	if req.WebSocket {
		defer s.caps.ReleaseWebSocket(cfg, cs.peer.Addr())
	}

	// The body: held while it is scanned when it fits, streamed while it
	// is scanned when it does not (section 6.6).
	// A response is looked at for a private key (keyleak.go). Where one
	// would be refused, the response is asked for in a coding the front
	// door reads.
	siteKey := s.siteKey.Load()
	keyRejects := siteKey != nil && cfg.action(RuleSiteKey, cases.Reject, cases.SourceFrontDoor) == cases.Reject ||
		cfg.action(RulePrivateKey, cases.AlertOnly, cases.SourceFrontDoor) == cases.Reject
	opt := RewriteOptions{Identity: authPath && rt.failure != nil || tx.reflect != nil || marks[MarkPayment], Readable: cfg.Changes[ChangeErrorGeneric] || keyRejects}
	if cfg.ForwardHeader {
		opt.ForwardFor = tx.src.String()
		opt.HopScheme = inPrefixes(cfg.TrustedHops, cs.peer.Addr())
	}
	holding := true
	streaming := false
	// The hold is taken as the body arrives, from the source's share of it:
	// a Content-Length is a claim, not bytes.
	var held []byte
	var reserved int64
	release := func() {
		s.hold.ReleaseFor(tx.src, reserved)
		reserved = 0
	}
	defer release()
	const step = 16 << 10
	// unheld is called when a body cannot be held. On a path that refuses
	// such a body it returns true and the request is refused before the web
	// server is sent anything; everywhere else the body is streamed. A path
	// refuses one when it has the refuse-unheld mark, when the site sets
	// refuse-unheld-bodies, or (refuse-unheld-checked, on by default) when
	// the front door reads its body for more than patterns: a login,
	// payment, reset, account creation or second-step path, or one with
	// forbidden fields. A path marked upload always streams.
	checkedPath := authPath
	for _, r := range rules {
		if len(r.Forbidden) > 0 {
			checkedPath = true
		}
	}
	refuseUnheld := (marks[MarkRefuseUnheld] || cfg.RefuseUnheld || (cfg.RefuseUnheldChecked && checkedPath)) && !marks[MarkUpload]
	// A body in a character set whose bytes are not its text is read
	// decoded, so it must be held; one in a set the front door does not
	// read is refused.
	charset, charsetLabel := charsetASCII, ""
	// passedFields are the fields of a held body once it was split. A
	// value a pattern refuses before that is looked for in what is held.
	// arriving is the part of the body that was read and is not held yet.
	// passedUp says which of them are not to be read for a shape
	// (fieldUnread); it is filled only when shapes are kept.
	var passedFields []Field
	var passedUp []int32
	var arriving []byte
	// ended is true once the body was read to its end.
	ended := false
	// bodyDone asks the reader of the body whether its end has arrived,
	// before a read has said so.
	var bodyDone func() bool
	// joined is what is held with what is arriving after it, made once for
	// each window.
	var joined []byte
	joinedHeld, joinedArriving := -1, -1
	tx.bodyNow = func() ([]byte, string, bodyState) {
		if !req.HasBody || streaming || tx.flags&FlagStreamed != 0 || charset != charsetASCII || req.Get("Content-Encoding") != "" {
			return nil, "", bodyUnread
		}
		state := bodyPart
		if ended || bodyDone != nil && bodyDone() {
			state = bodyWhole
		}
		body := held
		if len(arriving) > 0 {
			if joinedHeld != len(held) || joinedArriving != len(arriving) {
				joined = append(held[:len(held):len(held)], arriving...)
				joinedHeld, joinedArriving = len(held), len(arriving)
			}
			body = joined
		}
		return body, req.Get("Content-Type"), state
	}
	if req.HasBody {
		charset, charsetLabel = bodyCharset(req.Get("Content-Type"))
	}
	if charset == charsetUnread {
		detail := strings.ToValidUTF8(charsetLabel[:min(len(charsetLabel), maxRecDetail)], "?")
		if tx.judge(RuleCharset, cases.Reject, cases.SourceFrontDoor, detail) {
			return refuse(415, "the request's character set is not read here")
		}
	}
	// why is "over-limit" (the body is larger than the hold limit),
	// "hold-full" (the hold or the source's share of it is full) or "slow"
	// (the body took longer than hold-seconds).
	unheld := func(why string) (refuseIt bool, code int, text string) {
		tx.bodyUnexcused = true
		if charset == charsetWide {
			refuseIt = tx.judge(RuleCharset, cases.Reject, cases.SourceFrontDoor, "unheld")
			if refuseIt && why == "hold-full" {
				// The front door had no room, as below.
				tx.refuserQuiet = true
			}
			return refuseIt, 415, "the request's character set is not read here"
		}
		if !refuseUnheld {
			return false, 0, ""
		}
		refuseIt = tx.judge(RuleUnheld, cases.Reject, cases.SourceFrontDoor, why)
		switch why {
		case "over-limit":
			return refuseIt, 413, "request body too large for this path"
		case "slow":
			return refuseIt, 408, "the request body took too long"
		}
		if refuseIt && why == "hold-full" {
			// The front door had no room: the visitor did nothing, and
			// the refusal counts against no session and no source.
			tx.refuserQuiet = true
		}
		return refuseIt, 503, "the request cannot be taken now"
	}
	holdUntil := tx.now.Add(cfg.HoldTimeout)
	if req.HasBody {
		scan := rt.matcher.NewBodyScan()
		// A pattern judged by its place (rulematch/place.go) is held back while the body
		// may still be held, and reported at once from the moment it is not.
		scan.Defer()
		bodyHits := func() bool {
			if !holding {
				scan.Release()
			}
			hit := false
			for _, h := range scan.New() {
				if tx.judgeHit(h) {
					hit = true
				}
			}
			return hit
		}
		if req.ContentLength > cfg.HoldLimit {
			holding = false
			if no, code, text := unheld("over-limit"); no {
				return refuse(code, text)
			}
		}
		if req.Expect100 {
			if cs.h2 != nil {
				if cs.h2.writeHead(100, nil) != nil {
					return false
				}
			} else {
				cs.bw.WriteString("HTTP/1.1 100 Continue\r\n\r\n")
				if cs.bw.Flush() != nil {
					return false
				}
			}
		}
		var body io.Reader
		if cs.h2 != nil {
			body = cs.h2 // the stream frames the body and holds it to the same maximum
			bodyDone = cs.h2.bodyEnded
		} else {
			r := newBodyReader(cs.br, req.ContentLength, req.Chunked, cfg.MaxBody)
			body, bodyDone = r, r.ended
		}
		var out []byte
		startStream := func() error {
			streaming = true
			tx.flags |= FlagStreamed
			s.Stats.Streamed.Add(1)
			if err := s.dial(cs); err != nil {
				return err
			}
			opt.ContentLength = req.ContentLength
			out = AppendRequestHead(out[:0], req, opt)
			if len(held) > 0 {
				if req.Chunked {
					out = appendChunk(out, held)
				} else {
					out = append(out, held...)
				}
			}
			held = nil
			release()
			cs.backend.SetWriteDeadline(time.Now().Add(s.opt.BackendTimeout))
			_, err := cs.backend.Write(out)
			return err
		}
		abort := func() bool {
			tx.flags |= FlagAborted
			s.Stats.Aborted.Add(1)
			cs.dropBackend()
			return refuse(403, "request refused")
		}
		for {
			cs.c.SetReadDeadline(time.Now().Add(s.opt.IdleTimeout))
			n, err := body.Read(cs.buf)
			ended = err == io.EOF
			if n > 0 {
				window := cs.buf[:n]
				scan.Write(window)
				if !authPath && len(capped) < cfg.CappedBytes {
					capped = append(capped, window[:min(n, cfg.CappedBytes-len(capped))]...)
				}
				arriving = window
				if bodyHits() {
					if streaming {
						return abort()
					}
					return refuse(403, "request refused")
				}
				if holding && cfg.HoldTimeout > 0 && !s.opt.Now().Before(holdUntil) {
					// A body that is still arriving after hold-seconds
					// gives its hold back.
					holding = false
					if no, code, text := unheld("slow"); no {
						return refuse(code, text)
					}
				}
				if holding {
					grown := int64(len(held) + n)
					fits := grown <= cfg.HoldLimit
					for fits && grown > reserved {
						if fits = s.hold.ReserveFor(tx.src, step); fits {
							reserved += step
						}
					}
					if fits {
						held = append(held, window...)
						arriving = nil
					} else {
						holding = false
						why := "hold-full"
						if grown > cfg.HoldLimit {
							why = "over-limit"
						}
						if no, code, text := unheld(why); no {
							return refuse(code, text)
						}
					}
				}
				if !holding {
					// What was held back is judged before the web server
					// is sent the first byte.
					if bodyHits() {
						if streaming {
							return abort()
						}
						return refuse(403, "request refused")
					}
					if !streaming {
						if err := startStream(); err != nil {
							cs.dropBackend()
							return refuse(502, "the web server is not reachable")
						}
					}
					if req.Chunked {
						out = appendChunk(out[:0], window)
					} else {
						out = append(out[:0], window...)
					}
					cs.backend.SetWriteDeadline(time.Now().Add(s.opt.BackendTimeout))
					if _, werr := cs.backend.Write(out); werr != nil {
						cs.dropBackend()
						return refuse(502, "the web server closed the connection")
					}
				}
				arriving = nil
			}
			if err == io.EOF {
				break
			}
			if err != nil {
				if streaming {
					// The web server has part of a body that will
					// never be finished.
					cs.dropBackend()
				}
				var rej *RejectError
				if errors.As(err, &rej) {
					tx.flags |= FlagHit
					s.emit(Event{Time: tx.now, Rule: RuleFraming, Action: cases.Reject, Source: tx.src, Method: req.Method, Path: req.Path, Detail: rej.Reason, Status: uint16(rej.Status)})
					return refuse(rej.Status, rej.Reason)
				}
				status = 400
				return false
			}
		}
		cs.c.SetReadDeadline(time.Time{})
		scan.Finish()
		// The body has ended: what waited for that to be counted is now.
		tx.settle()
		if !holding && !streaming {
			// A body too large to hold that turned out to be empty.
			holding = true
		}
		if streaming {
			if bodyHits() {
				return abort()
			}
			if req.Chunked {
				cs.backend.SetWriteDeadline(time.Now().Add(s.opt.BackendTimeout))
				if _, err := cs.backend.Write([]byte(lastChunk)); err != nil {
					cs.dropBackend()
					return refuse(502, "the web server closed the connection")
				}
			}
		} else if !s.analysisHold(tx.src, int64(len(held)), charset, &reserved) {
			// The copies the fields are read into do not fit the hold:
			// the body goes on unread, as one that could
			// not be held, or is refused where such a body is.
			if no, code, text := unheld("hold-full"); no {
				return refuse(code, text)
			}
			tx.flags |= FlagStreamed
			s.Stats.Streamed.Add(1)
			scan.Release()
			if bodyHits() || refused {
				return refuse(403, "request refused")
			}
		} else {
			// A held body is also split by its content type, and the
			// fields the pack names as base64 are decoded. A UTF-16 or
			// UTF-32 body is read decoded.
			ct := req.Get("Content-Type")
			var fields []Field
			var bodyShapes []string
			// up is nil, and nothing is noted, unless shapes are kept.
			var up *[]int32
			if rt.vocab != nil && !authPath {
				up = &passedUp
			}
			if charset == charsetWide {
				for _, text := range decodeWide(held, charsetLabel) {
					scan.View(text)
					first := len(passedUp)
					more := bodyFieldsUp(text, ct, up)
					// The entries count from the first field of this text.
					for i := first; i < len(passedUp); i++ {
						if passedUp[i] >= 0 {
							passedUp[i] += int32(len(fields))
						}
					}
					scan.Ends(text, more)
					fields = append(fields, more...)
					bodyShapes = valueShapes(bodyShapes, text)
				}
			} else {
				fields = bodyFieldsUp(held, ct, up)
				scan.Ends(held, fields)
				bodyShapes = valueShapes(bodyShapes, held)
			}
			// A value a multipart or JSON body carries is matched as the
			// value of a form is: with the "=" a pattern for the start of
			// a value begins with.
			named := mediaType(ct) != "application/x-www-form-urlencoded"
			for _, f := range fields {
				if named {
					scan.Value(f.Value)
				}
				bodyShapes = fieldShapes(bodyShapes, f.Value)
			}
			for _, rule := range bodyShapes {
				if tx.judge(rule, cases.Reject, cases.SourcePackPattern, "body") {
					refused = true
				}
			}
			// The name of a field of a form or of a multipart body. The
			// key of a JSON member is data, and a body of any other
			// type (text, XML, a file) has no field names: its lines
			// are not names.
			for _, f := range fields {
				if f.Key || !namedFields(ct) {
					break
				}
				if oddFieldName(f.Name) {
					if tx.judge(RuleFieldName, cases.Reject, cases.SourceFrontDoor, "body") {
						refused = true
					}
					break
				}
			}
			// plain: the body is read in no copy but its own and its
			// fields'.
			plain := charset != charsetWide && req.Get("Content-Encoding") == ""
			for _, f := range fields {
				if cfg.Base64Fields.has(f.Name) {
					if d, ok := decodeBase64(f.Value); ok {
						scan.View(d)
						plain = false
					}
				}
				if tokenNoAlg(string(f.Value)) && !noAlg {
					noAlg = true
					if tx.judge(RuleTokenNoAlg, cases.Reject, cases.SourcePackPattern, "token") {
						refused = true
					}
				}
			}
			if enc := req.Get("Content-Encoding"); enc != "" {
				// Decompressed window by window: no copy of the
				// whole decompressed body is made.
				view := scan.NewView()
				if inflateEach(held, enc, cfg.HoldLimit, view.Write) {
					view.Finish()
				}
			}
			passedFields = fields
			forbidden(fields)
			if tx.reflect = tx.reflect.remember(fields, true); tx.reflect != nil {
				opt.Identity = true
			}
			if marks[MarkLogin] && emptyPassword(fields, cfg.AccountFields) {
				tx.account = fieldValue(fields, cfg.AccountFields)
				if tx.judge(RuleLoginEmpty, cases.AlertOnly, cases.SourceFrontDoor, "") {
					refused = true
				}
			}
			if marks[MarkLogin] && patternAccount(fields, cfg.AccountFields) &&
				tx.judge(RuleLoginPattern, cases.Reject, cases.SourceFrontDoor, "") {
				refused = true
			}
			if marks[MarkLogin] && changing && noPassword(fields, queryFields, cfg.AccountFields) {
				tx.account = fieldValue(fields, cfg.AccountFields)
				if tx.judge(RuleLoginNoPassword, cases.AlertOnly, cases.SourceFrontDoor, "") {
					refused = true
				}
			}
			if !plain || !scan.Excuse(held, fields) {
				scan.Release()
			}
			if bodyHits() || refused {
				return refuse(403, "request refused")
			}
			tx.account = fieldValue(fields, cfg.AccountFields)
		}
	}
	if tx.account == "" {
		tx.account = fieldValue(queryFields, cfg.AccountFields)
	}

	// Forward. The web server receives only what the re-writer wrote.
	var resp *Response
	var err error
	if streaming {
		resp, err = s.readResponseHead(cs, req)
	} else {
		opt.ContentLength = int64(len(held))
		payload := AppendRequestHead(nil, req, opt)
		payload = append(payload, held...)
		held = nil
		resp, err = s.sendHeld(cs, payload, req)
		release()
	}
	if err != nil {
		cs.dropBackend()
		return refuse(502, "the web server did not answer")
	}
	status, answered = resp.Status, true
	if rt.vocab != nil && !authPath {
		// The request passed. Its dense shapes are remembered for the
		// path, and recorded when this source was refused here a moment
		// ago (misses.go). A path that takes credentials is never read.
		s.misses.forwarded(rt.vocab, cfg, tx.src, tx.canon, passed{
			rawPath: req.Path, query: queryFields, body: passedFields, up: passedUp,
			bodyType: batch.BodyType(mediaType(req.Get("Content-Type"))), headers: req.Headers,
		}, tx.now)
	}
	if rt.vocab != nil {
		s.misses.visitors.passed(tx.sessions, tx.now)
	}

	if resp.Status == 101 {
		if !req.WebSocket {
			cs.dropBackend()
			return refuse(502, "the web server did not answer")
		}
		return s.tunnel(cs, resp, cfg.WebSocketIdle)
	}

	// What the response means for the counters (section 8). It is counted
	// however the relay ends: a client that closes once it has the status,
	// a response cut short, a refused one. A login response
	// not relayed to its end may have held the failure marker past the
	// point reached, so it counts as a failure.
	var sent uint64
	failed, relayed := false, false
	defer func() {
		if attempt {
			s.countAttempt(tx, resp, marks, carried, failed || (failureCounted && !relayed), failureCounted)
		}
		if crossed, bytes, requests := s.volume.Add(cfg, tx.src, volumePath, sent, resp.Status < 400, tx.now); crossed {
			tx.judge(RuleVolume, cases.AlertOnly, cases.SourceFrontDoor,
				"bytes="+strconv.FormatUint(bytes, 10)+" requests="+strconv.FormatUint(requests, 10))
		}
	}()

	// Response headers (section 9), once per change.
	var extra []Header
	strip := map[string]bool{}
	found := map[string]bool{}
	for _, name := range cfg.SessionCookies {
		if v := setCookieValue(resp, name); v != "" {
			s.sessions.NoteIssued(name, v)
		}
	}
	for _, f := range checkResponseHeaders(cfg, req, resp) {
		found[f.Rule] = true
		key := f.Rule
		switch f.Rule {
		case RuleLocation, RuleCORS:
			key += "\x00" + f.Detail
		case RuleFrame:
			key += "\x00" + volumePath
		}
		refuseIt := tx.respRule(f.Rule, key, f.Detail, f.Detail)
		switch {
		case f.Rule == RuleFrame && cfg.Changes[ChangeFrameDeny]:
			extra = append(extra, Header{"X-Frame-Options", "DENY"})
		case f.Rule == RuleHSTS && cfg.Changes[ChangeHSTS]:
			extra = append(extra, Header{"Strict-Transport-Security", "max-age=31536000"})
		case f.Rule == RuleCORS && cfg.Changes[ChangeCORSStrip]:
			strip["access-control-allow-origin"], strip["access-control-allow-credentials"] = true, true
		case refuseIt && (f.Rule == RuleLocation || f.Rule == RuleCORS):
			cs.dropBackend()
			status = 502
			return refuse(502, "response refused")
		}
	}
	if !found[RuleFrame] {
		s.once.Changed(RuleFrame+"\x00"+volumePath, "")
	}
	if !found[RuleHSTS] {
		s.once.Changed(RuleHSTS, "")
	}
	if cfg.Changes[ChangeNoSniff] && resp.Get("X-Content-Type-Options") == "" {
		extra = append(extra, Header{"X-Content-Type-Options", "nosniff"})
	}
	if cfg.CSP != "" && resp.Get("Content-Security-Policy") == "" {
		extra = append(extra, Header{"Content-Security-Policy", cfg.CSP})
	}
	extra = fixes.headers(cfg.HTTPS, extra, strip)
	// After the edge fixes: a Server header a strip-header fix removed stays
	// removed.
	if cfg.Changes[ChangeBannerProd] {
		for _, h := range bannerHeaders {
			strip[h] = true
		}
		if v := resp.Get("Server"); v != "" && !strip["server"] {
			strip["server"] = true
			if p := productToken(v); p != "" {
				extra = append(extra, Header{"Server", p})
			}
		}
	}

	// An error response is held and looked at for a server's detail page
	// (errorpage.go). A held response goes on with its length known.
	var body io.Reader = responseBody(cs.bbr, resp)
	if holdsErrorPage(resp) {
		page, whole, herr := s.holdErrorPage(cs, body)
		if herr != nil {
			cs.dropBackend()
			return refuse(502, "the web server did not answer")
		}
		if !whole {
			body = io.MultiReader(bytes.NewReader(page), body)
		} else {
			kind := errorDetail(errorPlain(page, resp.Get("Content-Encoding")))
			if kind != "" && tx.respRule(RuleErrorDetail, RuleErrorDetail+"\x00"+kind, "found", kind) {
				cs.dropBackend()
				status = 502
				return refuse(502, "response refused")
			}
			if kind != "" && cfg.Changes[ChangeErrorGeneric] {
				page = genericErrorPage(resp.Status, resp.Reason)
				strip["content-type"], strip["content-encoding"] = true, true
				extra = append(extra, Header{"Content-Type", "text/html; charset=utf-8"})
			}
			body = bytes.NewReader(page)
			resp.Chunked, resp.ContentLength = false, int64(len(page))
		}
	}

	// Relay the response in the front door's own framing.
	keep = req.KeepAlive
	chunked := false
	length := resp.ContentLength
	switch {
	case resp.NoBody:
		length = -1
		if req.Method == "HEAD" {
			if v, err := strconv.ParseInt(resp.Get("Content-Length"), 10, 64); err == nil && v >= 0 {
				length = v
			}
		}
	case length >= 0:
	case cs.h2 != nil: // the end of the stream ends the body
	case req.Minor == 1:
		chunked = true
	default:
		keep = false
	}
	// The head goes out at once when the web server has sent nothing after
	// it yet: a streamed response (events, progress, a long poll) starts for
	// the client when it starts for the front door. Otherwise it leaves with
	// the first part of the body.
	if cs.h2 != nil {
		cs.c.SetWriteDeadline(time.Now().Add(s.opt.WriteTimeout))
		err = cs.h2.writeResponse(resp, length, extra, strip)
	} else {
		err = s.clientWrite(cs, appendResponseHead(nil, resp, length, chunked, connHeader(req, keep), extra, strip), cs.bbr.Buffered() == 0)
	}
	if err != nil {
		cs.dropBackend()
		return false
	}

	encoded := resp.Get("Content-Encoding") != "" && !strings.EqualFold(resp.Get("Content-Encoding"), "identity")
	scanFailure := authPath && rt.failure != nil && !encoded
	scanText := !encoded && isText(resp.Get("Content-Type"))
	var failState, discState int32
	cut := false
	keys := keyScanner{site: siteKey}
	keyCoded := encoded && keyCoding(resp.Get("Content-Encoding"))
	var keyHeld []byte
	keyWork := 0
	var scripts *scriptScanner
	var payScripts *paymentScriptScanner
	paymentCheck := marks[MarkPayment] && resp.Status >= 200 && resp.Status < 300
	var payHeaderDigest string
	if paymentCheck {
		payHeaderDigest = paymentHeaderDigest(resp, extra, strip)
	}
	if scanText && isHTML(resp.Get("Content-Type")) {
		scripts = &scriptScanner{}
		if paymentCheck {
			payScripts = &paymentScriptScanner{}
		}
	}
	echo := tx.reflect
	if !scanText || !isHTML(resp.Get("Content-Type")) {
		echo = nil
	}
	var out []byte
	for {
		cs.backend.SetReadDeadline(time.Now().Add(s.opt.BackendTimeout))
		n, err := body.Read(cs.buf)
		if n > 0 {
			window := cs.buf[:n]
			if echo != nil {
				if i := echo.scan(window); i >= 0 {
					// Markup from the query is refused each time it
					// is written back. Markup from a body is reported
					// once for a path, and refused when the pack arms
					// it: a page that shows an editor what they just
					// saved does the same.
					if !echo.body[i] {
						cut = tx.judge(RuleReflected, cases.Reject, cases.SourceFrontDoor, "query") || cut
					} else if tx.respRule(RuleReflectedBody, RuleReflectedBody+"\x00"+volumePath, "found", "body") {
						cut = true
					}
					echo = nil
				}
			}
			if scanFailure {
				failState = rt.failure.Scan(failState, window, func(int32) { failed = true })
			}
			if scanText && rt.disclosure != nil {
				discState = rt.disclosure.Scan(discState, window, func(int32) {
					if tx.respRule(RuleDisclosure, RuleDisclosure+"\x00"+volumePath, "found", "") {
						cut = true
					}
				})
			}
			if scripts != nil {
				scripts.Write(window, func(host string) {
					if cfg.Hosts[host] || cfg.ScriptHosts[host] {
						return
					}
					if len(host) > maxRecDetail {
						host = host[:maxRecDetail]
					}
					// An empty allowlist does not block.
					if tx.respRule(RuleScriptHost, RuleScriptHost+"\x00"+host, "seen", strings.ToValidUTF8(host, "?")) &&
						len(cfg.ScriptHosts) > 0 {
						cut = true
					}
				})
			}
			if payScripts != nil {
				payScripts.Write(window, cfg.PaymentScriptHashes, func(item string) {
					detail := "unauthorized script: " + item
					if len(detail) > maxRecDetail {
						detail = detail[:maxRecDetail]
					}
					if tx.respRule(RulePaymentTamper, RulePaymentTamper+"\x00"+volumePath+"\x00"+item, "unauth", strings.ToValidUTF8(detail, "?")) {
						cut = true
					}
				})
			}
			// A private key: the window that holds it is not sent. An
			// encoded body is decoded from its start each time, within
			// the bounds of keyleak.go.
			keyRule := ""
			switch {
			case !encoded:
				keyRule = keys.scan(window)
			case keyCoded && len(keyHeld) < keyHeldMax && keyWork < keyWorkMax:
				keyHeld = append(keyHeld, window...)
				if plain, ok := inflate(keyHeld, resp.Get("Content-Encoding"), keyPlainMax); ok {
					keyWork += len(plain)
					keyRule = keyIn(siteKey, plain)
				}
			}
			switch keyRule {
			case RuleSiteKey:
				cut = tx.judge(RuleSiteKey, cases.Reject, cases.SourceFrontDoor, "") || cut
			case RulePrivateKey:
				cut = tx.judge(RulePrivateKey, cases.AlertOnly, cases.SourceFrontDoor, "") || cut
			}
			if cut {
				// Armed: the rest of this response is not sent.
				cs.dropBackend()
				tx.flags |= FlagAborted
				return false
			}
			if chunked {
				out = appendChunk(out[:0], window)
				window = out
			}
			// What the web server has sent so far is sent on: the buffer
			// is flushed whenever nothing more is waiting to be read.
			if werr := s.clientWrite(cs, window, cs.bbr.Buffered() == 0); werr != nil {
				cs.dropBackend()
				return false
			}
			sent += uint64(n)
		}
		if err == io.EOF {
			break
		}
		if err != nil {
			cs.dropBackend()
			return false
		}
	}
	cs.backend.SetReadDeadline(time.Time{})
	if paymentCheck {
		scriptDigest := ""
		if payScripts != nil {
			scriptDigest = payScripts.Digest()
		}
		if detail, changed := s.payment.check(volumePath, payHeaderDigest, scriptDigest); changed {
			tx.respRule(RulePaymentTamper, RulePaymentTamper+"\x00"+volumePath, payHeaderDigest+":"+scriptDigest, detail)
		}
	}
	relayed = true // the whole body was read, and scanned
	var last []byte
	if chunked {
		last = []byte(lastChunk)
	}
	if s.clientWrite(cs, last, true) != nil {
		keep = false
	}
	cs.c.SetWriteDeadline(time.Time{})
	if resp.Close {
		cs.dropBackend()
	}
	return keep
}

// countAttempt feeds the login counter and the session table from one
// relayed response on a path the operator marked.
func (s *Server) countAttempt(tx *txn, resp *Response, marks map[string]bool, carried []sessionCookie, marker, failureCounted bool) {
	cfg := tx.cfg
	failure := marker || resp.Status == 401 || resp.Status == 403 || resp.Status == 429
	if !failureCounted {
		// A reset or an account creation has no failure page: each
		// request is counted.
		failure = true
	}
	if failure {
		arm := cfg.action(RuleLoginAbuse, cases.RejectAuth, cases.SourceFrontDoor) == cases.RejectAuth
		for _, ev := range s.auth.Failure(cfg, tx.account, tx.src, tx.now, arm) {
			act := cases.AlertOnly
			if ev.Rule == RuleLoginAbuse && arm {
				act = cases.RejectAuth
			}
			tx.flags |= FlagHit
			s.emit(Event{Time: tx.now, Rule: ev.Rule, Action: act, Source: ev.Source, Method: tx.req.Method, Path: tx.req.Path, Account: ev.Account, Detail: "count=" + strconv.Itoa(ev.Count)})
		}
		return
	}
	if marks[MarkSecondStep] && resp.Status < 400 {
		// Only a second step that went through ends the wait for it: a
		// view of its page or a wrong code does not.
		s.auth.SecondStep(tx.src)
	}
	if !marks[MarkLogin] || resp.Status >= 400 {
		return
	}
	// A login response with no failure marker that sets a session cookie
	// is a success, and each named cookie it sets is a session. So is one
	// that leaves the cookies the request carried in place, when the pack
	// names a failure marker to tell the two apart; that one is also a
	// session unchanged across login. Unchanged is judged per cookie name:
	// the response sets a name to the value the request carried under it.
	var issued []sessionCookie
	unchanged := false
	for _, name := range cfg.SessionCookies {
		v := setCookieValue(resp, name)
		if v == "" {
			continue
		}
		issued = append(issued, sessionCookie{name, v})
		for _, c := range carried {
			if c.Name == name && c.Value == v {
				unchanged = true
			}
		}
	}
	if len(issued) == 0 {
		if len(carried) == 0 || tx.rt.failure == nil {
			return
		}
		// Nothing says which carried cookie this login kept. Only a value
		// the web server itself set can be one: a value only the client
		// ever sent is not made a session. One that is
		// already a session was issued by an earlier login, most likely
		// another application's; the first that is not is taken.
		var kept []sessionCookie
		for _, c := range carried {
			if !s.sessions.WasIssued(c.Name, c.Value) {
				continue
			}
			if _, ok := s.sessions.Lookup(c.Name, c.Value, c.Name == cfg.SessionCookies[0]); !ok {
				kept = []sessionCookie{c}
				break
			}
		}
		if kept == nil {
			return
		}
		issued, unchanged = kept, true
	}
	captured := ""
	if name, ok := strings.CutPrefix(cfg.Capture, "header:"); ok {
		captured = resp.Get(name)
	} else if name, ok := strings.CutPrefix(cfg.Capture, "cookie:"); ok {
		captured = setCookieValue(resp, name)
	}
	for _, c := range issued {
		s.sessions.Record(c.Name, c.Value, tx.account, captured, tx.src, tx.now)
	}
	if unchanged {
		tx.judge(RuleSessionFixed, cases.AlertOnly, cases.SourceFrontDoor, "")
	}
	for _, ev := range s.auth.Success(cfg, tx.account, tx.src, tx.now) {
		tx.flags |= FlagHit
		s.emit(Event{Time: tx.now, Rule: ev.Rule, Action: cases.AlertOnly, Source: ev.Source, Method: tx.req.Method, Path: tx.req.Path, Account: ev.Account})
	}
	for _, r := range cfg.Paths {
		if r.Marks[MarkSecondStep] {
			s.auth.ExpectSecondStep(cfg, tx.account, tx.src, tx.now)
			break
		}
	}
}

// analysisHold takes from the hold the memory a held body's fields are read
// into: about the body's size again, and four times it for a UTF-16 or
// UTF-32 body, which is decoded in both byte orders first. It
// reports false when that does not fit.
func (s *Server) analysisHold(src netip.Addr, n int64, charset int, reserved *int64) bool {
	if n == 0 {
		return true
	}
	need := n
	if charset == charsetWide {
		need = 4 * n
	}
	if !s.hold.ReserveFor(src, need) {
		return false
	}
	*reserved += need
	return true
}

// readResponseHead reads the web server's response head, passing interim
// responses on to the client.
func (s *Server) readResponseHead(cs *connState, req *Request) (*Response, error) {
	for {
		cs.backend.SetReadDeadline(time.Now().Add(s.opt.BackendTimeout))
		resp, err := ReadResponse(cs.bbr, req.Method)
		if err != nil {
			return nil, err
		}
		if resp.Status >= 200 || resp.Status == 101 {
			return resp, nil
		}
		if resp.Status == 100 { // the front door already answered Expect itself
			continue
		}
		if cs.h2 != nil {
			cs.c.SetWriteDeadline(time.Now().Add(s.opt.WriteTimeout))
			err = cs.h2.writeResponse(resp, -1, nil, nil)
		} else {
			err = s.clientWrite(cs, appendResponseHead(nil, resp, -1, false, "", nil, nil), true)
		}
		if err != nil {
			return nil, err
		}
	}
}

// sendHeld writes a whole request and reads the response head. A connection
// to the web server that was idle may have been closed by it; when nothing
// came back on such a connection an idempotent request is sent once more on
// a new one. Another request is never sent twice: the web
// server may have acted on it before it closed. It is sent on a reused
// connection only after the connection is seen to be open.
func (s *Server) sendHeld(cs *connState, payload []byte, req *Request) (*Response, error) {
	again := idempotent(req)
	for {
		reused := cs.backend != nil
		if err := s.dial(cs); err != nil {
			return nil, err
		}
		reused = reused || cs.idle
		if reused && !again && !backendOpen(cs) {
			cs.dropBackend()
			continue
		}
		cs.backend.SetWriteDeadline(time.Now().Add(s.opt.BackendTimeout))
		_, err := cs.backend.Write(payload)
		if err == nil {
			var resp *Response
			if resp, err = s.readResponseHead(cs, req); err == nil {
				return resp, nil
			}
		}
		idleClosed := err == io.EOF || errors.Is(err, net.ErrClosed) || isReset(err)
		cs.dropBackend()
		if !reused || !idleClosed || !again {
			return nil, err
		}
		again = false // once
	}
}

// idempotent reports a request the web server may be sent twice: its method,
// and any method an override header names, is one RFC 9110 calls idempotent.
func idempotent(req *Request) bool {
	for _, m := range append(methodOverrides(req), req.Method) {
		switch m {
		case "GET", "HEAD", "OPTIONS", "TRACE", "PUT", "DELETE":
		default:
			return false
		}
	}
	return true
}

// backendOpen looks, without waiting, whether a kept web server connection
// is still open: nothing to read yet. A closed one reads its end at once; one
// with bytes waiting before any request is not in a state to reuse.
func backendOpen(cs *connState) bool {
	if cs.bbr.Buffered() > 0 {
		return false
	}
	cs.backend.SetReadDeadline(time.Now().Add(time.Millisecond))
	_, err := cs.bbr.Peek(1)
	cs.backend.SetReadDeadline(time.Time{})
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}

func isReset(err error) bool {
	var op *net.OpError
	return errors.As(err, &op) && !op.Timeout()
}

var responseHop = map[string]bool{
	"connection": true, "keep-alive": true, "proxy-connection": true, "transfer-encoding": true,
	"content-length": true, "upgrade": true, "te": true, "trailer": true,
}

// connHeader is the Connection header of a response to req. An HTTP/1.0
// client keeps a connection only when it is told so; an HTTP/1.1 client
// keeps one unless it is told otherwise.
func connHeader(req *Request, keep bool) string {
	switch {
	case !keep:
		return "close"
	case req.Minor == 0:
		return "keep-alive"
	}
	return ""
}

// appendResponseHead writes a new response head for the client. length is
// the body length, or -1 for none; chunked selects chunked framing instead.
// conn is the value of the Connection header, or "" for none.
func appendResponseHead(dst []byte, resp *Response, length int64, chunked bool, conn string, extra []Header, strip map[string]bool) []byte {
	dst = append(dst, "HTTP/1.1 "...)
	dst = strconv.AppendInt(dst, int64(resp.Status), 10)
	dst = append(dst, ' ')
	dst = append(dst, resp.Reason...)
	dst = append(dst, "\r\n"...)
	// strip names headers of the web server; a header the front door adds
	// is never one of them.
	for i, list := range [][]Header{resp.Headers, extra} {
		for _, h := range list {
			lower := strings.ToLower(h.Name)
			if (responseHop[lower] && resp.Status != 101) || (i == 0 && strip[lower]) {
				continue
			}
			dst = append(dst, h.Name...)
			dst = append(dst, ": "...)
			dst = append(dst, h.Value...)
			dst = append(dst, "\r\n"...)
		}
	}
	if resp.Status >= 200 {
		switch {
		case chunked:
			dst = append(dst, "Transfer-Encoding: chunked\r\n"...)
		case length >= 0:
			dst = append(dst, "Content-Length: "...)
			dst = strconv.AppendInt(dst, length, 10)
			dst = append(dst, "\r\n"...)
		}
		if conn != "" {
			dst = append(dst, "Connection: "...)
			dst = append(dst, conn...)
			dst = append(dst, "\r\n"...)
		}
	}
	return append(dst, "\r\n"...)
}

// tunnel passes an accepted WebSocket upgrade through. The upgrade request
// was matched like any other; frames are not inspected (section 6.1). A
// tunnel on which neither side sent anything for idle is closed; a side that stops reading is dropped one WriteTimeout later.
func (s *Server) tunnel(cs *connState, resp *Response, idle time.Duration) bool {
	cs.bw.Write(appendResponseHead(nil, resp, -1, false, "", nil, nil))
	if cs.bw.Flush() != nil {
		return false
	}
	cs.c.SetDeadline(time.Time{})
	cs.backend.SetDeadline(time.Time{})
	backend := cs.backend
	var last atomic.Int64 // when either side last sent, in Unix nanoseconds
	last.Store(time.Now().UnixNano())
	pipe := func(dst, src net.Conn, r io.Reader) {
		buf := make([]byte, 32<<10)
		for {
			if idle > 0 {
				src.SetReadDeadline(time.Now().Add(idle))
			}
			n, err := r.Read(buf)
			if n > 0 {
				last.Store(time.Now().UnixNano())
				dst.SetWriteDeadline(time.Now().Add(s.opt.WriteTimeout))
				if _, werr := dst.Write(buf[:n]); werr != nil {
					return
				}
			}
			if err != nil {
				// This side was quiet for idle; the tunnel stays while
				// the other side is not.
				var ne net.Error
				if errors.As(err, &ne) && ne.Timeout() && time.Since(time.Unix(0, last.Load())) < idle {
					continue
				}
				return
			}
		}
	}
	done := make(chan struct{}, 2)
	go func() {
		pipe(backend, cs.c, cs.br)
		backend.Close()
		done <- struct{}{}
	}()
	go func() {
		pipe(cs.c, backend, cs.bbr)
		cs.c.Close()
		done <- struct{}{}
	}()
	<-done
	<-done
	return false
}
