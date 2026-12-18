package frontdoor

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"maps"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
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
// A hold follows what the pattern looks for, not its id and not how it is
// spelled: the content of a held pattern (its place, the header name it is
// filed under, and its bytes as the matcher folds them) is kept for the
// time of the hold, also after the pattern was withdrawn. A pattern at an
// overlapping place whose folded bytes hold those bytes, or are held in
// them, starts as held for the rest of that time. The sources a pattern
// matched that no other rule refused are kept the same way, by its sum, so
// a pattern that leaves and comes back has them still.
//
// A source many visitors share says nothing of one of them. Two kinds of
// source are shared sources: a relay, which is a source that is no trusted
// hop and whose requests carry a forwarding header (forwardingHeaders),
// for an hour after the last such request; and a source that sent more
// than sharedPercent of the site's requests of the last hour, when there
// were sharedMin at least. A refusal of a shared source answers no match, a
// match from it is never answered, and ProbationShared such matches hold
// the pattern. There the requests are counted, not the sources.
//
// Whatever the sources, a pattern that matches a large part of what the
// site serves is held: more than breadthPercent of the requests of the
// last hour that the front door forwarded, when breadthMin at least of the
// forwarded ones matched it.
//
// A decision by source means what it says when the front door sees the
// visitors' addresses: a proxy in front of it is to be named as a trusted
// hop in the pack. The rules above are what the front door does when one
// is not.
//
// A pattern that one or two sources keep in observe is not kept there for
// good: what was noted lapses ProbationHold after the last such source.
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
//
// Probation is given the matches that are counted and nothing of the
// others (txn.hitCounted, counted.go): a match on a path that takes
// credentials, in a header that is never read, in a field that is not to be
// read or in a place where that is not known is noted for no source and
// moves no state, and neither does the refusal by another pattern in such
// a place. For such a match the pattern is only asked what it does
// (Refuses): what an automated pattern does never depends on where its
// match stands.
//
// What telemetry tells of a pattern is not read from these states. A second
// tracker (Server.told) is given the same matches under the same rules, and
// its states and its counts of the day are the "told" part of the record.
// The agent makes the "hits" records from that part alone. The second
// tracker runs while the level of the setting "telemetry" is not 0, and
// starts every pattern in observe when the level leaves 0, so nothing from
// before that is in a record.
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
	// ProbationShared is how many matched requests from shared sources
	// hold a pattern.
	ProbationShared = 3

	// FileProbation is the record in the state directory, next to the hit
	// queue. The front door writes it; the agent reads it.
	FileProbation = "rules-probation.json"

	probationSchema = 2
	// maxProbationFile bounds what a reader takes of the record.
	maxProbationFile = 16 << 20
	// maxAwaited is the most matches that may wait for the second opinion
	// at one time, and maxRefusedSources the most sources whose last
	// refusal is remembered. Past either bound the front door cannot tell
	// that a source was refused by another rule, and the match counts as
	// one nobody else refused.
	maxAwaited        = 4096
	maxRefusedSources = 1 << 16
	// maxHeldSums is the most held patterns whose content is kept, and
	// maxHeldBytes the most folded bytes of them together. maxNoted is the
	// most patterns that left whose sources are kept.
	maxHeldSums  = 10000
	maxHeldBytes = 4 << 20
	maxNoted     = 10000
	// A shared source: more than sharedPercent of the requests of the
	// last hour, when those were sharedMin at least. The hour is counted
	// in sharedBuckets buckets of sharedBucket each: the four full ones
	// before now and the one of now. maxSharedSources is how many sources
	// are counted at one time; past it a source with few requests makes
	// room.
	sharedPercent    = 30
	sharedMin        = 200
	sharedBucket     = 15 * time.Minute
	sharedBuckets    = 5
	maxSharedSources = 8192
	// A pattern is broad when more than breadthPercent of the requests
	// the front door forwarded in the last hour matched it, breadthMin of
	// them at least.
	breadthPercent = 5
	breadthMin     = 20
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
	// Matched counts the requests it matched in all, and Seen those of
	// its time in observe. Days counts those of the last days, by UTC
	// date, and is kept in the told part of the record only.
	Matched uint64            `json:"matched,omitempty"`
	Seen    uint64            `json:"seen,omitempty"`
	Days    map[string]uint64 `json:"days,omitempty"`
	// Awaited holds the sources it matched that no other rule has refused
	// yet, with the time of the first such match. Unanswered holds those
	// no other rule refused inside the window.
	Awaited    map[string]int64 `json:"awaited,omitempty"`
	Unanswered []string         `json:"unanswered,omitempty"`
	// Shared counts the requests it matched that came from a shared
	// source.
	Shared uint32 `json:"shared,omitempty"`
	// Noted is when a source was last added to Unanswered or a request to
	// Shared. What was noted lapses ProbationHold after it.
	Noted time.Time `json:"noted,omitzero"`
	// Reason says why a held pattern is held (the Held constants).
	Reason string `json:"reason,omitempty"`
}

// Why a pattern is held.
const (
	// HeldSources: it matched ProbationSources sources no other rule
	// refused.
	HeldSources = "sources"
	// HeldShared: it matched ProbationShared requests of shared sources.
	HeldShared = "shared"
	// HeldBroad: it matched a large part of the requests the site serves.
	HeldBroad = "broad"
	// HeldCovered: a hold covers what it looks for. It matched nothing
	// here that held it.
	HeldCovered = "covered"
)

// Waiting reports a pattern in observe that sources no other rule refused,
// or requests of a shared source, keep from moving to refuse, fewer than
// hold it.
func (e *ProbationPattern) Waiting() bool {
	return e.State == ProbationObserve && (len(e.Unanswered) > 0 || e.Shared > 0)
}

// HeldContent is the content of a pattern that is held, and when its hold
// ends: the place, the header name it is filed under, and the bytes as the
// matcher folds them.
type HeldContent struct {
	Where  string `json:"where"`
	Header string `json:"header,omitempty"`
	Match  []byte `json:"match"`
	Until  int64  `json:"until"`
}

// covers reports whether a pattern with this content at this place is one
// that h holds: the places overlap, and one's bytes hold the other's.
func (h *HeldContent) covers(where, header string, folded []byte) bool {
	if h.Where != where {
		return false
	}
	if where == "header" && h.Header != header && h.Header != pack.AnyHeader && header != pack.AnyHeader {
		return false
	}
	return bytes.Contains(folded, h.Match) || bytes.Contains(h.Match, folded)
}

// ProbationNoted is what is kept of a pattern that left while it was in
// observe: the sources it matched that no other rule refused and its count
// of matches from shared sources, until Until.
type ProbationNoted struct {
	Sources []string `json:"sources,omitempty"`
	Shared  uint32   `json:"shared,omitempty"`
	Until   int64    `json:"until"`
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
	// Held is the content of the patterns that are held, and Noted, per
	// sum, what is kept of a pattern that left.
	Held  []HeldContent              `json:"held,omitempty"`
	Noted map[string]*ProbationNoted `json:"noted,omitempty"`
	// LeftOut is set when an automated update could not be loaded.
	LeftOut *ProbationLeftOut `json:"left_out,omitempty"`
	// Told is the record of the second tracker, the one that is given the
	// matches counted for telemetry and no others. It is there while the
	// level of the setting "telemetry" is not 0, and holds no Told itself.
	Told *ProbationRecord `json:"told,omitempty"`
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
//
// The agent reads it as root from a directory the front door's account
// writes, so the file is opened the way every file of that directory is: a
// link in its place is not followed, and what is no regular file is not
// read and holds nobody (ReadState).
func ReadProbation(dir string) (*ProbationRecord, error) {
	data, ok, err := ReadState(filepath.Join(dir, FileProbation), maxProbationFile)
	if err != nil || !ok {
		return nil, err
	}
	var r ProbationRecord
	if err := json.Unmarshal(data, &r); err != nil {
		return nil, err
	}
	if r.Schema != probationSchema {
		return nil, errors.New("frontdoor: the probation record has another schema")
	}
	if err := r.check(); err != nil {
		return nil, err
	}
	if r.Told != nil {
		if err := r.Told.check(); err != nil {
			return nil, err
		}
		r.Told.Told = nil
	}
	return &r, nil
}

// check bounds one part of a record that was read and settles its states.
func (r *ProbationRecord) check() error {
	if len(r.Patterns) > pack.MaxAutoPatterns || len(r.Held) > maxHeldSums || len(r.Noted) > maxNoted {
		return errors.New("frontdoor: the probation record holds more than an automated update may bring")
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
	return nil
}

// SetAuto marks the patterns an automated rules update added to this
// configuration, which already holds them. Probation takes the place of the
// observe period of a new rule for them.
func (c *Config) SetAuto(sequence uint64, added []pack.Pattern) {
	c.AutoSequence, c.Auto = sequence, make(map[string]string, len(added))
	if c.Promoted == nil {
		c.Promoted = map[string]bool{}
	}
	c.autoContent = make(map[string]autoContent, len(added))
	for _, pt := range added {
		c.Promoted[pt.ID] = true
		c.Auto[pt.ID] = pt.Sum()
		header, folded := pt.Content()
		c.autoContent[pt.ID] = autoContent{pt.Where, header, folded}
	}
}

// autoContent is what an automated pattern looks for (pack.Pattern.Content).
type autoContent struct {
	where, header string
	folded        []byte
}

// probation is the tracker of one front door.
type probation struct {
	// active is false while no automated update is in force: a request
	// then pays one atomic read.
	active atomic.Bool
	// days is true for the tracker that keeps the count of each day (the
	// one of what telemetry tells).
	days bool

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
	// held is, per sum of a pattern that was held, its content and when
	// its hold ends. It outlives the pattern: the same content under
	// another id, or back after a withdrawal, is held for the rest of that
	// time. heldBytes is the folded bytes of all of them.
	held      map[string]*HeldContent
	heldBytes int
	// noted is, per sum, what is kept of a pattern that left in observe.
	noted map[string]*ProbationNoted
	// content is what each live pattern looks for.
	content map[string]autoContent
	// leftOut is the automated update this front door could not load.
	leftOut *ProbationLeftOut
	dirty   bool
	// syncing is true while Sync compares new patterns with the held ones
	// outside the lock, and heldNew what was held in that time. syncGap is
	// called in that time; tests set it.
	syncing bool
	heldNew []HeldContent
	syncGap func()

	// The requests of the last hour, in buckets: of each source, for the
	// shared sources; those the front door forwarded; and of those, the
	// ones each pattern in observe matched. rmu guards them; it is taken
	// after mu, never before.
	rmu       sync.Mutex
	reqSlot   int64
	reqTotal  buckets
	reqs      map[netip.Addr]*sourceCount
	forwarded buckets
	passed    map[string]*buckets
}

// buckets counts the requests of the last hour.
type buckets [sharedBuckets]uint32

func (b *buckets) sum() (n uint64) {
	for _, c := range b {
		n += uint64(c)
	}
	return n
}

// sourceCount is the requests of one source, and the bucket (plus one) in
// which a request of it last carried a forwarding header.
type sourceCount struct {
	n     buckets
	relay int64
}

func newProbation() *probation {
	return &probation{live: map[string]*ProbationPattern{}, awaited: map[netip.Addr]map[string]int64{},
		waiting: map[string]map[netip.Addr]struct{}{}, refused: map[netip.Addr]int64{}, held: map[string]*HeldContent{},
		noted: map[string]*ProbationNoted{}, content: map[string]autoContent{}, reqs: map[netip.Addr]*sourceCount{},
		passed: map[string]*buckets{}}
}

// Request counts one request of src, for the shared sources. relay is true
// for a request that came through src from somebody else (relayed). It
// costs one atomic read while no automated update is in force.
func (p *probation) Request(src netip.Addr, now time.Time, relay bool) {
	if !p.active.Load() {
		return
	}
	p.rmu.Lock()
	defer p.rmu.Unlock()
	slot := p.turn(now)
	p.reqTotal[slot]++
	c := p.reqs[src]
	if c == nil {
		if len(p.reqs) >= maxSharedSources {
			// A source with few requests among a few makes room: one
			// that is no relay before one that is. A source that sends a
			// large part of the requests is counted again with its next
			// request and stays.
			var out netip.Addr
			least, seen := uint64(0), 0
			for a, n := range p.reqs {
				sum := n.n.sum()
				if n.relay != 0 {
					sum += 1 << 40
				}
				if seen == 0 || sum < least {
					out, least = a, sum
				}
				if seen++; seen == 8 {
					break
				}
			}
			delete(p.reqs, out)
		}
		c = new(sourceCount)
		p.reqs[src] = c
	}
	c.n[slot]++
	if relay {
		c.relay = p.reqSlot + 1
	}
}

// Done ends a request that the front door forwarded: it is counted, and
// each pattern in observe it matched (seen) is counted with it. A pattern
// that matches a large part of what is forwarded is held.
func (p *probation) Done(now time.Time, seen []string) {
	if !p.active.Load() {
		return
	}
	if len(seen) == 0 {
		p.rmu.Lock()
		p.forwarded[p.turn(now)]++
		p.rmu.Unlock()
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	p.rmu.Lock()
	slot := p.turn(now)
	p.forwarded[slot]++
	total := p.forwarded.sum()
	var broad []*ProbationPattern
	for i, id := range seen {
		e := p.live[id]
		if e == nil || e.State != ProbationObserve || i > 0 && seen[i-1] == id {
			continue
		}
		c := p.passed[id]
		if c == nil {
			c = new(buckets)
			p.passed[id] = c
		}
		c[slot]++
		if n := c.sum(); n >= breadthMin && n*100 > breadthPercent*total {
			broad = append(broad, e)
		}
	}
	p.rmu.Unlock()
	for _, e := range broad {
		if e.State == ProbationObserve {
			p.holdPattern(e, now, HeldBroad)
		}
	}
}

// turn moves the buckets to now and returns the one of now. rmu is held.
func (p *probation) turn(now time.Time) int {
	slot := now.Unix() / int64(sharedBucket/time.Second)
	if slot != p.reqSlot {
		if slot < p.reqSlot || slot-p.reqSlot >= sharedBuckets {
			p.reqTotal, p.forwarded = buckets{}, buckets{}
			clear(p.reqs)
			clear(p.passed)
		} else {
			for s := p.reqSlot + 1; s <= slot; s++ {
				i := int(s % sharedBuckets)
				p.reqTotal[i], p.forwarded[i] = 0, 0
				for a, n := range p.reqs {
					n.n[i] = 0
					if n.n.sum() == 0 {
						delete(p.reqs, a)
					}
				}
				for id, n := range p.passed {
					n[i] = 0
					if n.sum() == 0 {
						delete(p.passed, id)
					}
				}
			}
		}
		p.reqSlot = slot
	}
	return int(slot % sharedBuckets)
}

// shared reports whether src is a shared source as of now: a relay, or a
// source with a large part of the site's requests.
func (p *probation) shared(src netip.Addr, now time.Time) bool {
	p.rmu.Lock()
	defer p.rmu.Unlock()
	p.turn(now)
	c := p.reqs[src]
	if c == nil {
		return false
	}
	if c.relay != 0 && p.reqSlot-(c.relay-1) < sharedBuckets {
		return true
	}
	total := p.reqTotal.sum()
	return total >= sharedMin && c.n.sum()*100 > sharedPercent*total
}

// newTold returns the tracker of what telemetry tells.
func newTold() *probation {
	p := newProbation()
	p.days = true
	return p
}

// reset drops everything the tracker holds: the tracker of what telemetry
// tells, when the level is 0. It reports whether there was anything.
func (p *probation) reset() bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.rmu.Lock()
	defer p.rmu.Unlock()
	had := len(p.live)+len(p.held)+len(p.noted) > 0 || p.sequence != 0
	p.active.Store(false)
	p.sequence, p.nAwaited, p.heldBytes, p.leftOut, p.dirty = 0, 0, 0, nil, false
	clear(p.live)
	clear(p.awaited)
	clear(p.waiting)
	clear(p.refused)
	clear(p.held)
	clear(p.noted)
	clear(p.content)
	clear(p.reqs)
	clear(p.passed)
	p.reqSlot, p.reqTotal, p.forwarded = 0, buckets{}, buckets{}
	return had
}

// restore takes the record of the state directory.
func (p *probation) restore(r *ProbationRecord) {
	if r == nil {
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	p.sequence = r.Sequence
	for i := range r.Held {
		h := r.Held[i]
		p.hold(autoContent{h.Where, h.Header, h.Match}, h.Until)
	}
	for sum, n := range r.Noted {
		if n != nil {
			p.noted[sum] = n
		}
	}
	for id, e := range r.Patterns {
		p.live[id] = e
		if !p.days && e.Days != nil {
			// The counts of a day are kept in the part telemetry is told
			// from and nowhere else: a record of an earlier version held
			// them here, and it is written again without them.
			e.Days, p.dirty = nil, true
		}
		if e.Waiting() && e.Noted.IsZero() {
			e.Noted = e.Since
		}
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
	e.Unanswered, e.Noted, p.dirty = append(e.Unanswered, src), now.UTC(), true
	if len(e.Unanswered) < ProbationSources {
		return
	}
	p.holdPattern(e, now, HeldSources)
}

// holdPattern holds a pattern from now. Its content is kept when the
// tracker has it; a pattern restored from the record gets it with the next
// Sync.
func (p *probation) holdPattern(e *ProbationPattern, now time.Time, reason string) {
	until := now.Add(ProbationHold)
	e.State, e.Changed, e.Until, e.Reason, p.dirty = ProbationHeld, now.UTC(), until.UTC(), reason, true
	delete(p.noted, e.Sum)
	for id, live := range p.live {
		if live == e {
			if c, ok := p.content[id]; ok {
				p.hold(c, until.Unix())
			}
			return
		}
	}
}

func contentSum(c autoContent) string {
	return pack.Pattern{Where: c.where, Header: c.header, Match: c.folded}.Sum()
}

// hold keeps the content of a held pattern, within the bounds: past either,
// the hold that ends first makes room.
func (p *probation) hold(c autoContent, until int64) {
	sum := contentSum(c)
	if h := p.held[sum]; h != nil {
		h.Until = max(h.Until, until)
		return
	}
	for len(p.held) > 0 && (len(p.held) >= maxHeldSums || p.heldBytes+len(c.folded) > maxHeldBytes) {
		first, at := "", int64(0)
		for s, h := range p.held {
			if first == "" || h.Until < at || h.Until == at && s < first {
				first, at = s, h.Until
			}
		}
		p.heldBytes -= len(p.held[first].Match)
		delete(p.held, first)
	}
	h := &HeldContent{Where: c.where, Header: c.header, Match: c.folded, Until: until}
	p.held[sum] = h
	p.heldBytes += len(c.folded)
	if p.syncing {
		p.heldNew = append(p.heldNew, *h)
	}
}

// heldUntil returns when the hold ends that covers a pattern with this
// content, or 0 for none. list is a copy of the held contents.
func heldUntil(list []HeldContent, c autoContent, now int64) (until int64) {
	for i := range list {
		if h := &list[i]; h.Until > now && h.Until > until && h.covers(c.where, c.header, c.folded) {
			until = h.Until
		}
	}
	return until
}

// Sync takes the automated patterns of a configuration. A pattern that is
// new here starts in observe now, with the sources that are still noted for
// its sum, or held when a hold covers what it looks for; one whose content
// changed starts again; one the update no longer carries loses its state,
// and what was noted of it is kept by its sum. With no automated update in
// force every state is dropped. What was held stays held by its content
// either way.
func (p *probation) Sync(cfg *Config, now time.Time) {
	// The new patterns are compared with what is held outside the lock a
	// request takes: an update may bring thousands. Sync is not called
	// twice at one time.
	p.mu.Lock()
	var fresh []string
	if cfg.AutoSequence != 0 {
		for id, sum := range cfg.Auto {
			if e := p.live[id]; e == nil || e.Sum != sum {
				fresh = append(fresh, id)
			}
		}
	}
	list := make([]HeldContent, 0, len(p.held))
	for _, h := range p.held {
		list = append(list, *h)
	}
	p.syncing, p.heldNew = true, nil
	p.mu.Unlock()
	covered := make(map[string]int64, len(fresh))
	for _, id := range fresh {
		if until := heldUntil(list, cfg.autoContent[id], now.Unix()); until != 0 {
			covered[id] = until
		}
	}
	if p.syncGap != nil {
		p.syncGap()
	}

	p.mu.Lock()
	defer p.mu.Unlock()
	// What was held while the lock was open is compared now: it is as
	// much as a few requests held in that time.
	for _, id := range fresh {
		if until := heldUntil(p.heldNew, cfg.autoContent[id], now.Unix()); until > covered[id] {
			covered[id] = until
		}
	}
	p.syncing, p.heldNew = false, nil
	p.leftOut = nil
	if cfg.AutoLeftOut != 0 {
		p.leftOut = &ProbationLeftOut{Sequence: cfg.AutoLeftOut, Reason: cfg.AutoLeftOutWhy}
	}
	live := make(map[string]*ProbationPattern, len(cfg.Auto))
	if cfg.AutoSequence != 0 {
		for id, sum := range cfg.Auto {
			if e := p.live[id]; e != nil && e.Sum == sum {
				live[id] = e
			}
		}
	}
	for id := range p.live {
		if live[id] == nil {
			p.forget(id, now)
		}
	}
	content := make(map[string]autoContent, len(live)+len(fresh))
	for _, id := range fresh {
		e := &ProbationPattern{Sum: cfg.Auto[id], State: ProbationObserve, Since: now.UTC()}
		if n := p.noted[e.Sum]; n != nil && n.Until > now.Unix() {
			e.Unanswered, e.Shared = append([]string(nil), n.Sources...), n.Shared
			e.Noted = time.Unix(n.Until, 0).Add(-ProbationHold).UTC()
		}
		live[id] = e
	}
	for id := range live {
		content[id] = cfg.autoContent[id]
	}
	p.live, p.content, p.sequence, p.dirty = live, content, cfg.AutoSequence, true
	for _, id := range fresh {
		e := live[id]
		switch until, ok := covered[id]; {
		case ok:
			// The hold that covers it stays the one that is kept: what
			// this pattern looks for beyond it was not tried here.
			e.State, e.Changed, e.Until, e.Reason = ProbationHeld, now.UTC(), time.Unix(until, 0).UTC(), HeldCovered
		case len(e.Unanswered) >= ProbationSources:
			p.holdPattern(e, now, HeldSources)
		case e.Shared >= ProbationShared:
			p.holdPattern(e, now, HeldShared)
		}
	}
	// A pattern that was held before its content was known here (the
	// record of a restart) is in the list from now on.
	for id, e := range live {
		if e.State == ProbationHeld && e.Reason != HeldCovered && !e.Until.IsZero() && e.Until.After(now) {
			p.hold(content[id], e.Until.Unix())
		}
	}
	p.active.Store(len(live) > 0)
}

// forget drops a pattern that is gone and what waits for it. The sources
// it matched in observe that no other rule refused, and those whose answer
// was still open, are kept by its sum for the time of a hold.
func (p *probation) forget(id string, now time.Time) {
	e := p.live[id]
	var open []string
	for src := range p.waiting[id] {
		m := p.awaited[src]
		delete(m, id)
		if len(m) == 0 {
			delete(p.awaited, src)
		}
		p.nAwaited--
		if len(open) < ProbationSources {
			open = append(open, src.String())
		}
	}
	delete(p.waiting, id)
	if e == nil || e.State != ProbationObserve {
		return
	}
	// What was noted lapses a hold's time after it was noted, here as
	// while the pattern is live.
	at := e.Noted
	if at.IsZero() {
		at = now
	}
	n := &ProbationNoted{Sources: append([]string(nil), e.Unanswered...), Shared: e.Shared, Until: at.Add(ProbationHold).Unix()}
	for _, src := range open {
		known := false
		for _, have := range n.Sources {
			known = known || have == src
		}
		if !known {
			n.Sources, n.Until = append(n.Sources, src), now.Add(ProbationHold).Unix()
		}
	}
	delete(p.passed, id)
	if len(n.Sources) == 0 && n.Shared == 0 {
		return
	}
	if old := p.noted[e.Sum]; old == nil && len(p.noted) >= maxNoted {
		first, at := "", int64(0)
		for s, o := range p.noted {
			if first == "" || o.Until < at || o.Until == at && s < first {
				first, at = s, o.Until
			}
		}
		delete(p.noted, first)
	}
	p.noted[e.Sum] = n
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
	if p.days {
		if e.Days == nil {
			e.Days = map[string]uint64{}
		}
		e.Days[now.UTC().Format(time.DateOnly)]++
	}
	p.dirty = true
	if e.State != ProbationObserve {
		return e.State == ProbationRefuse
	}
	e.Seen++
	if p.shared(src, now) {
		// A match from a source many visitors share is never answered.
		e.Noted = now.UTC()
		if e.Shared++; e.Shared >= ProbationShared {
			p.holdPattern(e, now, HeldShared)
		}
		return false
	}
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

// Refuses reports whether the automated pattern id, with the sum the
// request's configuration has for it, refuses now. It notes nothing: it is
// asked for a match that is not counted, which the pattern acts on as on
// any other and which moves no state.
func (p *probation) Refuses(id, sum string) bool {
	if !p.active.Load() {
		return false
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	e := p.live[id]
	return e != nil && e.Sum == sum && e.State == ProbationRefuse
}

// Refused notes that another rule refused a request of src: the matches of
// that source inside the window are answered.
func (p *probation) Refused(src netip.Addr, now time.Time) {
	if !p.active.Load() {
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.shared(src, now) {
		// The refusal of one visitor of a shared source says nothing of
		// the others.
		delete(p.refused, src)
		return
	}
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
	for sum, h := range p.held {
		if h.Until <= sec {
			p.heldBytes -= len(h.Match)
			delete(p.held, sum)
			p.dirty = true
		}
	}
	for sum, n := range p.noted {
		if n.Until <= sec {
			delete(p.noted, sum)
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
		case e.Waiting() && now.Sub(e.Noted) >= ProbationHold:
			// No further such source for the time of a hold: what was
			// noted lapses, as a hold does, and the pattern goes on.
			e.Unanswered, e.Shared, e.Noted, p.dirty = nil, 0, time.Time{}, true
		case e.State != ProbationObserve || len(p.waiting[id]) > 0 || e.Waiting():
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
	return probationFile(p, nil)
}

// probationFile is the record of a tracker and, when told is not nil, of
// the tracker of what telemetry tells with it. It returns nil when neither
// changed since the last one.
func probationFile(p, told *probation) []byte {
	r, changed := p.snapshot()
	if told != nil {
		t, c := told.snapshot()
		r.Told, changed = t, changed || c
	}
	if !changed {
		return nil
	}
	data, err := json.Marshal(r)
	if err != nil {
		p.touch(true)
		return nil
	}
	return data
}

// touch marks the tracker as changed since its last record, or not.
func (p *probation) touch(changed bool) {
	p.mu.Lock()
	p.dirty = p.dirty || changed
	p.mu.Unlock()
}

// snapshot returns the tracker's record and whether it changed since the
// last one, and takes it as written. The record shares nothing with the
// tracker: every map and slice of it is a copy, so it is written out after
// the lock is released while requests go on being judged.
func (p *probation) snapshot() (*ProbationRecord, bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	changed := p.dirty
	p.dirty = false
	r := &ProbationRecord{Schema: probationSchema, Sequence: p.sequence, Patterns: make(map[string]*ProbationPattern, len(p.live))}
	if p.leftOut != nil {
		l := *p.leftOut
		r.LeftOut = &l
	}
	for _, h := range p.held {
		c := *h
		c.Match = bytes.Clone(h.Match)
		r.Held = append(r.Held, c)
	}
	if len(p.noted) > 0 {
		r.Noted = make(map[string]*ProbationNoted, len(p.noted))
		for sum, n := range p.noted {
			c := *n
			c.Sources = slices.Clone(n.Sources)
			r.Noted[sum] = &c
		}
	}
	for id, e := range p.live {
		c := *e
		c.Awaited = nil
		c.Days = maps.Clone(e.Days)
		c.Unanswered = slices.Clone(e.Unanswered)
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
	return r, changed
}

// save writes the record, whole or not at all. told is the tracker of what
// telemetry tells, or nil when the level is 0: the record then has no such
// part.
func (p *probation) save(dir string, told *probation) error {
	data := probationFile(p, told)
	if data == nil {
		return nil
	}
	if err := writeDurable(filepath.Join(dir, FileProbation), data, 0o600); err != nil {
		p.touch(true)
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

// ForgetTold takes out of the probation record of a state directory what
// is kept for telemetry: the part a "hits" record is made from, and the
// counts of a day a record of an earlier version held in the part of the
// rules. Everything the rules need stays as it was written. It is what a
// front door does itself when the level reads 0, done by the agent so that
// it is done where no front door runs. changed is false when the record
// holds nothing of that, or when there is no record.
//
// The file is read and replaced without following or waiting on what
// stands in its place, the new file has the owner and the mode of the one
// it replaces, and a record that was written again meanwhile is left to
// the front door that wrote it.
func ForgetTold(dir string) (changed bool, err error) {
	path := filepath.Join(dir, FileProbation)
	before, err := os.Lstat(path)
	if err != nil || !before.Mode().IsRegular() {
		if errors.Is(err, os.ErrNotExist) {
			err = nil
		}
		return false, err
	}
	data, ok, err := ReadState(path, maxProbationFile)
	if err != nil || !ok {
		return false, err
	}
	var rec map[string]json.RawMessage
	if err := json.Unmarshal(data, &rec); err != nil {
		// A record nobody can read is no record to a front door either.
		return false, nil
	}
	if _, ok := rec["told"]; ok {
		delete(rec, "told")
		changed = true
	}
	var patterns map[string]map[string]json.RawMessage
	if raw, ok := rec["patterns"]; ok && json.Unmarshal(raw, &patterns) == nil {
		days := false
		for _, p := range patterns {
			if _, ok := p["days"]; ok {
				delete(p, "days")
				days = true
			}
		}
		if days {
			if rec["patterns"], err = json.Marshal(patterns); err != nil {
				return false, err
			}
			changed = true
		}
	}
	if !changed {
		return false, nil
	}
	out, err := json.Marshal(rec)
	if err != nil {
		return false, err
	}
	var name [8]byte
	if _, err := rand.Read(name[:]); err != nil {
		return false, err
	}
	tmp := path + "." + hex.EncodeToString(name[:]) + ".tmp"
	f, err := createStateFile(tmp, 0o600)
	if err != nil {
		return false, err
	}
	defer os.Remove(tmp)
	if err = ownLike(f, before); err == nil {
		err = f.Chmod(before.Mode().Perm())
	}
	if err == nil {
		_, err = f.Write(out)
	}
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return false, err
	}
	if now, err := os.Lstat(path); err != nil || !os.SameFile(before, now) || !now.ModTime().Equal(before.ModTime()) || now.Size() != before.Size() {
		// A front door wrote its record meanwhile: it is the newer one.
		return false, nil
	}
	return true, renameRetry(tmp, path)
}
