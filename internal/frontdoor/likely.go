package frontdoor

import (
	"net/netip"
	"slices"
	"sync"
	"time"

	"web-edge-agent/telemetry/batch"
)

// A refusal counted as likely wrong (section 6.11).
//
// Nobody marks most wrong refusals: the visitor who was refused goes away
// and the operator never hears of it. The front door counts a refusal as
// likely wrong when all of this holds, and in no other case:
//
//  1. the request carried a session this front door saw a login issue;
//  2. before the refusal, this front door forwarded likelyForwarded
//     requests of that session, the first of them likelyKnownFor or longer
//     before;
//  3. in the day, no other rule refused a request of that session or of
//     its source, before the refusal or after it;
//  4. the refused value stood in the query or in the body, where this
//     section reads, and has a shape;
//  5. the same session was refused again by the same rule, for the same
//     shape in the same place on the same path, between likelyRetryMin and
//     likelyRetryMax later: somebody who meant what was sent, sent it again.
//
// One session gives one such record a day, one rule LikelyPerRule and a
// front door LikelyPerDay. The record is the rule, the place and the shape
// of the refused value: what a refused shape of the day already holds.
const (
	// LikelyPerDay is the most refusals a front door counts as likely
	// wrong in a day, and LikelyPerRule the most for one rule.
	LikelyPerDay  = 20
	LikelyPerRule = 3

	likelyForwarded = 5
	likelyKnownFor  = 5 * time.Minute
	likelyRetryMin  = 2 * time.Second
	likelyRetryMax  = 10 * time.Minute

	maxVisitors = 4096
)

// visitor is what the day knows of one session.
type visitor struct {
	// first is when the first request of the session was forwarded, and
	// forwarded how many were.
	first     time.Time
	forwarded int
	// rule is the rule that refused the session in the day, and other is
	// true once a second rule did.
	rule  string
	other bool
	// The refusal a second one is waited for: where it stood, and whether
	// the session was known well enough when it came.
	where, shape, path string
	at                 time.Time
	known              bool
	counted            bool
}

// refusedBy is the rule that refused a source in the day, and whether a
// second rule did.
type refusedBy struct {
	rule  string
	other bool
}

// visitors is what the day knows of the sessions and of the sources that
// were refused. It holds keyed hashes of sessions and addresses in memory
// only; nothing of it is written.
type visitors struct {
	mu       sync.Mutex
	day      string
	sessions *recent[[32]byte, *visitor]
	sources  *recent[netip.Addr, *refusedBy]
	// lost is true once a source was forgotten to make room: what refused
	// it is no longer known, so the day counts no further refusal as
	// likely wrong.
	lost bool
	// off is true while the level is 0: nothing is kept, also of a request
	// that began before the level changed.
	off bool
}

func newVisitors() *visitors {
	v := &visitors{off: true}
	v.clear("")
	return v
}

// clear forgets everything and starts day.
func (v *visitors) clear(day string) {
	v.day, v.lost = day, false
	v.sessions = newRecent[[32]byte, *visitor](maxVisitors)
	v.sources = newRecent[netip.Addr, *refusedBy](maxVisitors)
}

// forget empties the tables and keeps them empty: the level is 0.
func (v *visitors) forget() {
	v.mu.Lock()
	defer v.mu.Unlock()
	v.clear("")
	v.off = true
}

// enable lets the tables fill: the level is above 0.
func (v *visitors) enable() {
	v.mu.Lock()
	defer v.mu.Unlock()
	v.off = false
}

func (v *visitors) roll(now time.Time) {
	if day := missDay(now); day != v.day {
		v.clear(day)
	}
}

func (v *visitors) session(key [32]byte) *visitor {
	s, ok := v.sessions.get(key)
	if !ok {
		s = &visitor{}
		v.sessions.put(key, s)
	}
	return s
}

// passed counts a forwarded request of each session it carried.
func (v *visitors) passed(sessions [][32]byte, now time.Time) {
	if len(sessions) == 0 {
		return
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.off {
		return
	}
	v.roll(now)
	for _, key := range sessions {
		s := v.session(key)
		if s.forwarded == 0 {
			s.first = now
		}
		if s.forwarded < likelyForwarded {
			s.forwarded++
		}
	}
}

// refusal is one refused request as the rule above reads it. where and
// shape are empty when the refused value has no shape this section keeps.
type refusal struct {
	src                      netip.Addr
	sessions                 [][32]byte
	rule, where, shape, path string
}

// refused notes a refusal. likely is true when it is the second refusal of
// rule 5 and everything else holds; by is then the session. spoiled are the
// sessions, and source the source, that a second rule has now refused: a
// refusal counted for one of them earlier in the day is counted no more.
func (v *visitors) refused(r refusal, now time.Time) (likely bool, by [32]byte, spoiled [][32]byte, source netip.Addr) {
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.off {
		return false, by, nil, source
	}
	v.roll(now)
	clean := !v.lost
	if r.src.IsValid() {
		key := sourceKey(r.src)
		from, ok := v.sources.get(key)
		if !ok {
			from = &refusedBy{rule: r.rule}
			if v.sources.put(key, from) {
				v.lost, clean = true, false
			}
		} else if from.rule != r.rule && !from.other {
			from.other, source = true, key
		}
		clean = clean && !from.other
	} else {
		clean = false
	}
	eligible := (r.where == batch.WhereQuery || r.where == batch.WhereBody) && r.shape != ""
	for _, key := range r.sessions {
		s := v.session(key)
		switch {
		case s.rule == "":
			s.rule = r.rule
		case s.rule != r.rule && !s.other:
			s.other = true
			spoiled = append(spoiled, key)
		}
		if s.other || s.counted || !eligible {
			continue
		}
		same := s.where == r.where && s.shape == r.shape && s.path == r.path && !s.at.IsZero()
		since := now.Sub(s.at)
		switch {
		case same && since < likelyRetryMin:
			// The same request twice at once is a program, not a
			// second try: the first refusal stays the one waited from.
		case same && since <= likelyRetryMax && s.known && clean && !likely:
			s.counted, likely, by = true, true, key
		default:
			s.where, s.shape, s.path, s.at = r.where, r.shape, r.path, now
			s.known = s.forwarded >= likelyForwarded && now.Sub(s.first) >= likelyKnownFor
		}
	}
	return likely, by, spoiled, source
}

// noteRefused gives a refusal to the rule of a refusal counted as likely
// wrong, counts it when the rule holds, and takes back what was counted
// for a session or a source a second rule has now refused.
func (m *misses) noteRefused(r refusal, now time.Time) {
	likely, by, spoiled, source := m.visitors.refused(r, now)
	if !likely && len(spoiled) == 0 && !source.IsValid() {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.off {
		return
	}
	m.roll(now)
	t := m.today
	if len(spoiled) > 0 || source.IsValid() {
		kept := t.likely[:0]
		for _, l := range t.likely {
			if l.counted && (slices.Contains(spoiled, l.session) || source.IsValid() && l.source == source) {
				t.likelyRule[l.Rule]--
				m.dirty = true
				continue
			}
			kept = append(kept, l)
		}
		t.likely = kept
	}
	if !likely {
		return
	}
	if len(t.likely) >= LikelyPerDay || t.likelyRule[r.rule] >= LikelyPerRule {
		m.dropped.Add(1)
		return
	}
	t.likely = append(t.likely, LikelyWrong{Rule: r.rule, Where: r.where, Shape: r.shape,
		session: by, source: sourceKey(r.src), counted: true})
	t.likelyRule[r.rule]++
	m.dirty = true
}
