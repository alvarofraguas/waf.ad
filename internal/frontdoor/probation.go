package frontdoor

import (
	"encoding/json"
	"errors"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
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
//     matched nothing moves after ProbationQuiet.
//   - observe to held: the pattern matched a source that no other rule
//     refused inside the window. It stays in observe, and the agent tells
//     the operator. A held pattern stays held on this host until an update
//     withdraws it.
//
// "Another rule" is a pattern or a shape of the pack and of the release-key
// update. A rate, a sign-in or a session rule says nothing about what a
// request carries, and another pattern of the automation key is no second
// opinion, so neither counts.
//
// The states are kept per pattern id in FileProbation and survive a
// restart. A pattern an update no longer carries loses its state; one that
// comes back later starts again.
const (
	// ProbationWindow is how long before or after a match the refusal by
	// another rule may be.
	ProbationWindow = 10 * time.Minute
	// ProbationAge is how long a pattern is observed at least, and
	// ProbationQuiet how long when it matched nothing.
	ProbationAge   = 24 * time.Hour
	ProbationQuiet = 72 * time.Hour

	// FileProbation is the record in the state directory, next to the hit
	// queue. The front door writes it; the agent reads it.
	FileProbation = "rules-probation.json"

	probationSchema = 1
	// maxProbationFile bounds what a reader takes of the record.
	maxProbationFile = 8 << 20
	// maxAwaited is the most matches that may wait for the second opinion
	// at one time, and maxRefusedSources the most sources whose last
	// refusal is remembered. Past either bound the front door cannot tell
	// that a source was refused by another rule, and the pattern is held.
	maxAwaited        = 4096
	maxRefusedSources = 1 << 16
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
	// Since is when this front door first loaded the pattern, and Changed
	// when it left observe.
	Since   time.Time `json:"since"`
	Changed time.Time `json:"changed,omitzero"`
	// Matched counts the requests it matched in all, and Days those of
	// the last days, by UTC date.
	Matched uint64            `json:"matched,omitempty"`
	Days    map[string]uint64 `json:"days,omitempty"`
	// Awaited holds the sources it matched that no other rule has refused
	// yet, with the time of the first such match.
	Awaited map[string]int64 `json:"awaited,omitempty"`
}

// ProbationRecord is FileProbation.
type ProbationRecord struct {
	Schema int `json:"schema"`
	// Sequence is the automated update the states belong to.
	Sequence uint64                       `json:"sequence"`
	Patterns map[string]*ProbationPattern `json:"patterns"`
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
	// live holds the patterns of the update in force; kept holds every
	// state, also while no update is loaded.
	live map[string]*ProbationPattern
	kept map[string]*ProbationPattern
	// awaited is, per source, the patterns that matched it and wait for
	// another rule to refuse it, with the time of the first such match.
	awaited  map[netip.Addr]map[string]int64
	nAwaited int
	// refused is when another rule last refused a request of a source.
	refused map[netip.Addr]int64
	dirty   bool
}

func newProbation() *probation {
	return &probation{live: map[string]*ProbationPattern{}, kept: map[string]*ProbationPattern{},
		awaited: map[netip.Addr]map[string]int64{}, refused: map[netip.Addr]int64{}}
}

// restore takes the record of the state directory.
func (p *probation) restore(r *ProbationRecord) {
	if r == nil {
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	p.sequence = r.Sequence
	for id, e := range r.Patterns {
		if len(p.kept) >= pack.MaxAutoPatterns {
			break
		}
		p.kept[id] = e
		for text, at := range e.Awaited {
			src, err := netip.ParseAddr(text)
			if err != nil || p.nAwaited >= maxAwaited {
				// What cannot be followed cannot be answered.
				p.hold(e, time.Unix(at, 0))
				continue
			}
			p.await(src, id, at)
		}
		e.Awaited = nil
	}
}

func (p *probation) await(src netip.Addr, id string, at int64) {
	m := p.awaited[src]
	if m == nil {
		m = map[string]int64{}
		p.awaited[src] = m
	}
	if _, ok := m[id]; !ok {
		m[id] = at
		p.nAwaited++
	}
}

func (p *probation) hold(e *ProbationPattern, now time.Time) {
	if e.State == ProbationObserve {
		e.State, e.Changed, p.dirty = ProbationHeld, now.UTC(), true
	}
}

// Sync takes the automated patterns of a configuration. A pattern that is
// new here starts in observe now; one whose bytes or place changed starts
// again; one the update no longer carries loses its state. With no
// automated update in force nothing acts and the states are kept as they
// are, so a file that could not be read for a moment costs no pattern its
// state.
func (p *probation) Sync(cfg *Config, now time.Time) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if cfg.AutoSequence == 0 {
		p.live = map[string]*ProbationPattern{}
		p.active.Store(false)
		return
	}
	live := make(map[string]*ProbationPattern, len(cfg.Auto))
	for id, sum := range cfg.Auto {
		e := p.kept[id]
		if e == nil || e.Sum != sum {
			e = &ProbationPattern{Sum: sum, State: ProbationObserve, Since: now.UTC()}
			p.forget(id)
		}
		live[id] = e
	}
	for id := range p.kept {
		if live[id] == nil {
			p.forget(id)
		}
	}
	p.kept, p.live = live, live
	p.sequence, p.dirty = cfg.AutoSequence, true
	p.active.Store(len(live) > 0)
}

// forget drops what waits for a pattern that is gone.
func (p *probation) forget(id string) {
	for src, m := range p.awaited {
		if _, ok := m[id]; ok {
			delete(m, id)
			p.nAwaited--
			if len(m) == 0 {
				delete(p.awaited, src)
			}
		}
	}
}

// Match notes that the pattern matched a request of src. auto is true for a
// pattern on probation, and refuses when it may refuse.
func (p *probation) Match(id string, src netip.Addr, now time.Time) (auto, refuses bool) {
	if !p.active.Load() {
		return false, false
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	e := p.live[id]
	if e == nil {
		return false, false
	}
	e.Matched++
	if e.Days == nil {
		e.Days = map[string]uint64{}
	}
	e.Days[now.UTC().Format(time.DateOnly)]++
	p.dirty = true
	if e.State != ProbationObserve {
		return true, e.State == ProbationRefuse
	}
	sec := now.Unix()
	if at, ok := p.refused[src]; ok && sec-at <= int64(ProbationWindow/time.Second) && at-sec <= int64(ProbationWindow/time.Second) {
		// Another rule refused this source inside the window before.
		return true, false
	}
	if _, waiting := p.awaited[src][id]; !waiting && p.nAwaited >= maxAwaited {
		p.hold(e, now)
		return true, false
	}
	p.await(src, id, sec)
	return true, false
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
	m := p.awaited[src]
	for id, at := range m {
		if sec-at <= int64(ProbationWindow/time.Second) {
			delete(m, id)
			p.nAwaited--
		}
	}
	if len(m) == 0 {
		delete(p.awaited, src)
	}
}

// Tick moves the states with the clock: a match that waited the whole
// window for another rule holds its pattern, and a pattern that is old
// enough with every match answered moves to refuse.
func (p *probation) Tick(now time.Time) {
	if !p.active.Load() {
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	sec, window := now.Unix(), int64(ProbationWindow/time.Second)
	waiting := map[string]bool{}
	for src, m := range p.awaited {
		for id, at := range m {
			if sec-at <= window {
				waiting[id] = true
				continue
			}
			if e := p.live[id]; e != nil {
				p.hold(e, now)
			}
			delete(m, id)
			p.nAwaited--
		}
		if len(m) == 0 {
			delete(p.awaited, src)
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
		if e.State != ProbationObserve || waiting[id] {
			continue
		}
		age := now.Sub(e.Since)
		if age >= ProbationQuiet || age >= ProbationAge && e.Matched > 0 {
			e.State, e.Changed, p.dirty = ProbationRefuse, now.UTC(), true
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
	r := ProbationRecord{Schema: probationSchema, Sequence: p.sequence, Patterns: make(map[string]*ProbationPattern, len(p.kept))}
	for id, e := range p.kept {
		c := *e
		c.Awaited = nil
		r.Patterns[id] = &c
	}
	srcs := make([]netip.Addr, 0, len(p.awaited))
	for src := range p.awaited {
		srcs = append(srcs, src)
	}
	sort.Slice(srcs, func(i, j int) bool { return srcs[i].Less(srcs[j]) })
	for _, src := range srcs {
		for id, at := range p.awaited[src] {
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
	tmp, err := os.CreateTemp(dir, FileProbation+".*")
	if err != nil {
		p.touch()
		return err
	}
	defer os.Remove(tmp.Name())
	err = tmp.Chmod(0o600)
	if err == nil {
		_, err = tmp.Write(data)
	}
	if err == nil {
		err = tmp.Sync()
	}
	if cerr := tmp.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = os.Rename(tmp.Name(), filepath.Join(dir, FileProbation))
	}
	if err != nil {
		p.touch()
	}
	return err
}

func (p *probation) touch() {
	p.mu.Lock()
	p.dirty = true
	p.mu.Unlock()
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
