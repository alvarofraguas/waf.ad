package frontdoor

import (
	"encoding/json"
	"errors"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"time"

	"web-edge-agent/internal/pack"
)

// Probation of the patterns an automated rules update brought (SPEC.md
// section 11.6). Such a pattern is signed with the automation key and no
// person read it, so each front door tries it on its own traffic first.
//
// It starts in observe: a match is a hit like any other and refuses
// nothing. For each source it matches, the front door notes whether another
// rule refused a request of that source within ProbationWindow before or
// after the match. Then:
//
//   - observe to refuse: the pattern has been here ProbationAge and every
//     source it matched was refused by another rule as well. A pattern that
//     matched nothing moves after ProbationQuiet, a week, so that it saw
//     every day of the site's week first.
//   - observe to held: ProbationSources different sources matched it that
//     no other rule refused inside the window. It stays in observe, and the
//     agent tells the operator. With fewer such sources it stays in observe
//     and is not promoted.
//   - held to observe: after ProbationHold the pattern is tried again from
//     the start.
//
// A hold follows what the pattern looks for, not its id: the sum of a held
// pattern (place, header, bytes) is kept for the time of the hold, also
// after the pattern was withdrawn, and a pattern with that sum starts as
// held for the rest of it.
//
// "Another rule" is a pattern or a shape of the pack and of the release-key
// update. A rate, a sign-in or a session rule says nothing about what a
// request carries, and another pattern of the automation key is no second
// opinion, so neither counts.
//
// Probation is asked about a match of an automated pattern and about
// nothing else: a rule of the front door itself is never on probation,
// whatever an update names its patterns.
//
// The states are kept per pattern id in FileProbation and survive a
// restart. A pattern an update no longer carries loses its state, and with
// no automated update in force there are none.
const (
	// ProbationWindow is how long before or after a match the refusal by
	// another rule may be.
	ProbationWindow = 10 * time.Minute
	// ProbationAge is how long a pattern is observed at least, and
	// ProbationQuiet how long when it matched nothing.
	ProbationAge   = 24 * time.Hour
	ProbationQuiet = 7 * 24 * time.Hour
	// ProbationSources is how many different sources that no other rule
	// refused hold a pattern, and ProbationHold how long a hold lasts.
	ProbationSources = 3
	ProbationHold    = 7 * 24 * time.Hour

	// FileProbation is the record in the state directory, next to the hit
	// queue. The front door writes it; the agent reads it.
	FileProbation = "rules-probation.json"

	probationSchema = 1
	// maxProbationFile bounds what a reader takes of the record.
	maxProbationFile = 8 << 20
	// maxAwaited is the most matches that may wait for the second opinion
	// at one time, and maxRefusedSources the most sources whose last
	// refusal is remembered. Past either bound the front door cannot tell
	// that a source was refused by another rule, and the match counts as
	// one nobody else refused.
	maxAwaited        = 4096
	maxRefusedSources = 1 << 16
	// maxHeldSums is the most sums of held patterns that are kept.
	maxHeldSums = 10000
	// probationDays is how many days of hit counts are kept per pattern.
	probationDays = 4
)

// The states of a pattern on probation.
const (
	ProbationObserve = "observe"
	ProbationRefuse  = "refuse"
	ProbationHeld    = "held"
)

// ProbationPattern is what the front door keeps about one pattern of the
// automation key.
type ProbationPattern struct {
	// Sum names the bytes and the place the state was earned with.
	Sum   string `json:"sum"`
	State string `json:"state"`
	// Since is when the pattern's time in observe started here, Changed
	// when it left observe, and Until when its hold ends.
	Since   time.Time `json:"since"`
	Changed time.Time `json:"changed,omitzero"`
	Until   time.Time `json:"until,omitzero"`
	// Matched counts the requests it matched in all, Seen those of its
	// time in observe, and Days those of the last days, by UTC date.
	Matched uint64            `json:"matched,omitempty"`
	Seen    uint64            `json:"seen,omitempty"`
	Days    map[string]uint64 `json:"days,omitempty"`
	// Awaited holds the sources it matched that no other rule has refused
	// yet, with the time of the first such match. Unanswered holds those
	// no other rule refused inside the window.
	Awaited    map[string]int64 `json:"awaited,omitempty"`
	Unanswered []string         `json:"unanswered,omitempty"`
}

// ProbationLeftOut names an automated update that verified and that this
// front door could not load over its pack, with the reason. The pack and
// the release-key update are then in force without it.
type ProbationLeftOut struct {
	Sequence uint64 `json:"sequence"`
	Reason   string `json:"reason,omitempty"`
}

// ProbationRecord is FileProbation.
type ProbationRecord struct {
	Schema int `json:"schema"`
	// Sequence is the automated update the states belong to, or 0 when
	// none is in force.
	Sequence uint64                       `json:"sequence"`
	Patterns map[string]*ProbationPattern `json:"patterns"`
	// Held is, per sum of a held pattern, the time its hold ends.
	Held map[string]int64 `json:"held,omitempty"`
	// LeftOut is set when an automated update could not be loaded.
	LeftOut *ProbationLeftOut `json:"left_out,omitempty"`
}

// Counts returns how many patterns are in each state.
func (r *ProbationRecord) Counts() (observe, refuse, held int) {
	if r == nil {
		return
	}
	for _, p := range r.Patterns {
		switch p.State {
		case ProbationRefuse:
			refuse++
		case ProbationHeld:
			held++
		default:
			observe++
		}
	}
	return
}

// ReadProbation reads the record of a state directory. It returns nil with
// no error when there is none.
func ReadProbation(dir string) (*ProbationRecord, error) {
	f, err := os.Open(filepath.Join(dir, FileProbation))
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxProbationFile+1))
	if err != nil {
		return nil, err
	}
	if len(data) > maxProbationFile {
		return nil, errors.New("frontdoor: the probation record is too large")
	}
	var r ProbationRecord
	if err := json.Unmarshal(data, &r); err != nil {
		return nil, err
	}
	if r.Schema != probationSchema {
		return nil, errors.New("frontdoor: the probation record has another schema")
	}
	if len(r.Patterns) > pack.MaxAutoPatterns || len(r.Held) > maxHeldSums {
		return nil, errors.New("frontdoor: the probation record holds more than an automated update may bring")
	}
	for id, p := range r.Patterns {
		if p == nil {
			delete(r.Patterns, id)
			continue
		}
		switch p.State {
		case ProbationObserve, ProbationRefuse, ProbationHeld:
		default:
			p.State = ProbationObserve
		}
	}
	return &r, nil
}

// SetAuto marks the patterns an automated rules update added to this
// configuration, which already holds them. Probation takes the place of the
// observe period of a new rule for them.
func (c *Config) SetAuto(sequence uint64, added []pack.Pattern) {
	c.AutoSequence, c.Auto = sequence, make(map[string]string, len(added))
	if c.Promoted == nil {
		c.Promoted = map[string]bool{}
	}
	for _, pt := range added {
		c.Promoted[pt.ID] = true
		c.Auto[pt.ID] = pt.Sum()
	}
}

// probation is the tracker of one front door.
type probation struct {
	// active is false while no automated update is in force: a request
	// then pays one atomic read.
	active atomic.Bool

	mu       sync.Mutex
	sequence uint64
	// live holds the patterns of the automated update in force.
	live map[string]*ProbationPattern
	// awaited is, per source, the patterns that matched it and wait for
	// another rule to refuse it, with the time of the first such match.
	// waiting is the same by pattern id, so that a pattern that leaves is
	// forgotten without a walk over every source.
	awaited  map[netip.Addr]map[string]int64
	waiting  map[string]map[netip.Addr]struct{}
	nAwaited int
	// refused is when another rule last refused a request of a source.
	refused map[netip.Addr]int64
	// held is, per sum of a pattern that was held, when its hold ends. It
	// outlives the pattern: the same bytes at the same place under another
	// id, or back after a withdrawal, are held for the rest of that time.
	held map[string]int64
	// leftOut is the automated update this front door could not load.
	leftOut *ProbationLeftOut
	dirty   bool
}

func newProbation() *probation {
	return &probation{live: map[string]*ProbationPattern{}, awaited: map[netip.Addr]map[string]int64{},
		waiting: map[string]map[netip.Addr]struct{}{}, refused: map[netip.Addr]int64{}, held: map[string]int64{}}
}

// restore takes the record of the state directory.
func (p *probation) restore(r *ProbationRecord) {
	if r == nil {
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	p.sequence = r.Sequence
	for sum, until := range r.Held {
		p.held[sum] = until
	}
	for id, e := range r.Patterns {
		p.live[id] = e
		waited := e.Awaited
		e.Awaited = nil
		for text, at := range waited {
			src, err := netip.ParseAddr(text)
			if err != nil || p.nAwaited >= maxAwaited {
				// What cannot be followed cannot be answered.
				p.unanswered(e, text, time.Unix(at, 0))
				continue
			}
			p.await(src, id, at)
		}
	}
}

func (p *probation) await(src netip.Addr, id string, at int64) {
	m := p.awaited[src]
	if m == nil {
		m = map[string]int64{}
		p.awaited[src] = m
	}
	if _, ok := m[id]; ok {
		return
	}
	m[id] = at
	w := p.waiting[id]
	if w == nil {
		w = map[netip.Addr]struct{}{}
		p.waiting[id] = w
	}
	w[src] = struct{}{}
	p.nAwaited++
}

// answered ends the wait of one match.
func (p *probation) answered(src netip.Addr, id string) {
	m := p.awaited[src]
	if _, ok := m[id]; !ok {
		return
	}
	delete(m, id)
	if len(m) == 0 {
		delete(p.awaited, src)
	}
	if w := p.waiting[id]; w != nil {
		delete(w, src)
		if len(w) == 0 {
			delete(p.waiting, id)
		}
	}
	p.nAwaited--
}

// unanswered notes a source the pattern matched that no other rule refused
// inside the window. The pattern is held once ProbationSources different
// sources were such sources.
func (p *probation) unanswered(e *ProbationPattern, src string, now time.Time) {
	if e.State != ProbationObserve {
		return
	}
	for _, have := range e.Unanswered {
		if have == src {
			return
		}
	}
	e.Unanswered, p.dirty = append(e.Unanswered, src), true
	if len(e.Unanswered) < ProbationSources {
		return
	}
	until := now.Add(ProbationHold)
	e.State, e.Changed, e.Until = ProbationHeld, now.UTC(), until.UTC()
	p.holdSum(e.Sum, until.Unix())
}

// holdSum keeps the sum of a held pattern, within the bound: past it the
// hold that ends first makes room.
func (p *probation) holdSum(sum string, until int64) {
	if _, ok := p.held[sum]; !ok && len(p.held) >= maxHeldSums {
		first, at := "", int64(0)
		for s, u := range p.held {
			if first == "" || u < at || u == at && s < first {
				first, at = s, u
			}
		}
		delete(p.held, first)
	}
	p.held[sum] = until
}

// Sync takes the automated patterns of a configuration. A pattern that is
// new here starts in observe now, or held when the same bytes at the same
// place are still held; one whose bytes or place changed starts again; one
// the update no longer carries loses its state. With no automated update in
// force every state is dropped. What was held stays held by its bytes
// either way.
func (p *probation) Sync(cfg *Config, now time.Time) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.leftOut = nil
	if cfg.AutoLeftOut != 0 {
		p.leftOut = &ProbationLeftOut{Sequence: cfg.AutoLeftOut, Reason: cfg.AutoLeftOutWhy}
	}
	live := make(map[string]*ProbationPattern, len(cfg.Auto))
	if cfg.AutoSequence != 0 {
		for id, sum := range cfg.Auto {
			e := p.live[id]
			if e == nil || e.Sum != sum {
				p.forget(id)
				e = &ProbationPattern{Sum: sum, State: ProbationObserve, Since: now.UTC()}
				if until, ok := p.held[sum]; ok && until > now.Unix() {
					e.State, e.Changed, e.Until = ProbationHeld, now.UTC(), time.Unix(until, 0).UTC()
				}
			}
			live[id] = e
		}
	}
	for id := range p.live {
		if live[id] == nil {
			p.forget(id)
		}
	}
	p.live, p.sequence, p.dirty = live, cfg.AutoSequence, true
	p.active.Store(len(live) > 0)
}

// forget drops what waits for a pattern that is gone.
func (p *probation) forget(id string) {
	for src := range p.waiting[id] {
		m := p.awaited[src]
		delete(m, id)
		if len(m) == 0 {
			delete(p.awaited, src)
		}
		p.nAwaited--
	}
	delete(p.waiting, id)
}

// Match notes that the automated pattern id, with the sum the request's
// configuration has for it, matched a request of src, and reports whether
// it may refuse. A pattern the tracker does not know under that sum (a
// configuration that is on its way in or out) is in observe: it never
// refuses.
func (p *probation) Match(id, sum string, src netip.Addr, now time.Time) (refuses bool) {
	if !p.active.Load() {
		return false
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	e := p.live[id]
	if e == nil || e.Sum != sum {
		return false
	}
	e.Matched++
	if e.Days == nil {
		e.Days = map[string]uint64{}
	}
	e.Days[now.UTC().Format(time.DateOnly)]++
	p.dirty = true
	if e.State != ProbationObserve {
		return e.State == ProbationRefuse
	}
	e.Seen++
	sec, window := now.Unix(), int64(ProbationWindow/time.Second)
	if at, ok := p.refused[src]; ok && sec-at <= window && at-sec <= window {
		// Another rule refused this source inside the window before.
		return false
	}
	if _, waiting := p.awaited[src][id]; !waiting && p.nAwaited >= maxAwaited {
		p.unanswered(e, src.String(), now)
		return false
	}
	p.await(src, id, sec)
	return false
}

// Refused notes that another rule refused a request of src: the matches of
// that source inside the window are answered.
func (p *probation) Refused(src netip.Addr, now time.Time) {
	if !p.active.Load() {
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	sec := now.Unix()
	if _, ok := p.refused[src]; ok || len(p.refused) < maxRefusedSources {
		p.refused[src] = sec
	}
	for id, at := range p.awaited[src] {
		if sec-at <= int64(ProbationWindow/time.Second) {
			p.answered(src, id)
		}
	}
}

// Tick moves the states with the clock: a match that waited the whole
// window for another rule is a source nobody else refused, a hold that ran
// its time ends and the pattern is observed again, and a pattern that is
// old enough with every match answered moves to refuse.
func (p *probation) Tick(now time.Time) {
	p.mu.Lock()
	defer p.mu.Unlock()
	sec, window := now.Unix(), int64(ProbationWindow/time.Second)
	for sum, until := range p.held {
		if until <= sec {
			delete(p.held, sum)
			p.dirty = true
		}
	}
	if !p.active.Load() {
		return
	}
	for src, m := range p.awaited {
		for id, at := range m {
			if sec-at <= window {
				continue
			}
			p.answered(src, id)
			if e := p.live[id]; e != nil {
				p.unanswered(e, src.String(), now)
			}
		}
	}
	for src, at := range p.refused {
		if sec-at > window {
			delete(p.refused, src)
		}
	}
	first := now.UTC().AddDate(0, 0, -(probationDays - 1)).Format(time.DateOnly)
	for id, e := range p.live {
		for day := range e.Days {
			if day < first {
				delete(e.Days, day)
				p.dirty = true
			}
		}
		switch {
		case e.State == ProbationHeld:
			if e.Until.IsZero() {
				e.Until = e.Changed.Add(ProbationHold)
			}
			if !now.Before(e.Until) {
				// The hold ran its time: the pattern is tried again.
				*e = ProbationPattern{Sum: e.Sum, State: ProbationObserve, Since: now.UTC(), Matched: e.Matched, Days: e.Days}
				p.dirty = true
			}
		case e.State != ProbationObserve || len(p.waiting[id]) > 0 || len(e.Unanswered) > 0:
		default:
			age := now.Sub(e.Since)
			if age >= ProbationQuiet || age >= ProbationAge && e.Seen > 0 {
				e.State, e.Changed, p.dirty = ProbationRefuse, now.UTC(), true
			}
		}
	}
}

// record returns what is written to the state directory, or nil when
// nothing changed since the last one.
func (p *probation) record() []byte {
	p.mu.Lock()
	defer p.mu.Unlock()
	if !p.dirty {
		return nil
	}
	r := ProbationRecord{Schema: probationSchema, Sequence: p.sequence, Patterns: make(map[string]*ProbationPattern, len(p.live)),
		LeftOut: p.leftOut}
	if len(p.held) > 0 {
		r.Held = make(map[string]int64, len(p.held))
		for sum, until := range p.held {
			r.Held[sum] = until
		}
	}
	for id, e := range p.live {
		c := *e
		c.Awaited = nil
		r.Patterns[id] = &c
	}
	for src, m := range p.awaited {
		for id, at := range m {
			c := r.Patterns[id]
			if c == nil {
				continue
			}
			if c.Awaited == nil {
				c.Awaited = map[string]int64{}
			}
			c.Awaited[src.String()] = at
		}
	}
	data, err := json.Marshal(r)
	if err != nil {
		return nil
	}
	p.dirty = false
	return data
}

// save writes the record, whole or not at all.
func (p *probation) save(dir string) error {
	data := p.record()
	if data == nil {
		return nil
	}
	if err := writeDurable(filepath.Join(dir, FileProbation), data, 0o600); err != nil {
		p.mu.Lock()
		p.dirty = true
		p.mu.Unlock()
		return err
	}
	return nil
}

// state returns the state of a pattern, or "" for one that is not on
// probation.
func (p *probation) state(id string) string {
	p.mu.Lock()
	defer p.mu.Unlock()
	if e := p.live[id]; e != nil {
		return e.State
	}
	return ""
}

// secondOpinion reports whether a refusal by rule says something about what
// the request carried: a pattern or a value shape of the pack, or a shape
// of the request path. A rate, sign-in or session rule does not.
func secondOpinion(rule string, pattern bool) bool {
	if pattern {
		return true
	}
	switch rule {
	case RulePathDots, RulePathCookieless, RulePathSeparator, RulePathLong, RulePathQuote:
		return true
	}
	return false
}
