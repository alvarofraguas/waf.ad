package pack

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"strings"
	"time"
	cases "web-edge-agent/internal/case"
	"web-edge-agent/rulematch"
)

// An automated rules update is a second list of patterns, signed with a key
// of its own: the automation key (SPEC.md section 11.6). It reaches hosts
// between two releases with no person signing it, so a host gives it less
// than it gives the release key:
//
//   - it adds patterns and does nothing else. Its patterns have ids of
//     their own, which start with AutoPrefix; no pattern of the pack or of
//     the release-key update has such an id, and no rule of the front door
//     itself. So nothing this file says names anything but its own patterns;
//   - one update adds at most MaxAutoNew patterns for each day since the
//     one before it, and carries at most MaxAutoPatterns;
//   - its sequence is at most MaxAutoAhead above the one in force;
//   - a pattern it brought leaves when a later update no longer carries
//     it, or names it in its list of withdrawn ids; neither removes anything
//     the automation key did not bring;
//   - a pattern looks for at least MinAutoFolded bytes, as the matcher folds
//     them;
//   - a pattern it brings starts in observe on every host (the front door's
//     probation).
//
// The file has the shape of a rules update with another format name and
// another signature domain, so a file signed with one key is never read as
// a file of the other.
const (
	// AutoRulesFormat names the file format.
	AutoRulesFormat = "wea-rules-auto/1"
	// KindAutoRules is the signature domain of an automated rules update.
	KindAutoRules = "rules-auto"
	// AutoPrefix starts the id of every automated pattern, and of no
	// other pattern or rule.
	AutoPrefix = cases.AutoRulePrefix
	// MaxAutoNew is the most patterns one update may add over the update
	// before it, for each day between the two.
	MaxAutoNew = 50
	// MaxAutoAhead is how far above the sequence in force the sequence of
	// an update may be, and MaxAutoFirst the highest sequence of the first
	// update a host sees from a key.
	MaxAutoAhead = 1000
	MaxAutoFirst = 1000000
	// MinAutoFolded is the least an automated pattern looks for: its bytes
	// as the matcher folds them (FoldPattern).
	MinAutoFolded = 8
	// MaxAutoPatterns is the most patterns an update may carry, and
	// MaxAutoWithdrawn the most ids it may withdraw. The file is the
	// bound a publisher meets first: MaxRulesSize holds 4000 of the
	// shortest patterns there can be, and about 2500 of an ordinary size.
	MaxAutoPatterns  = 4000
	MaxAutoWithdrawn = 5000
	// autoAhead is how far after the reader's clock an update may be
	// dated.
	autoAhead = 24 * time.Hour
)

// AutoRules is the signed body of an automated rules update.
type AutoRules struct {
	// Sequence orders the automated updates. It is a count of its own: it
	// says nothing about the sequence of the release-key update.
	Sequence uint64 `json:"sequence"`
	// Issued is when the update was signed.
	Issued time.Time `json:"issued"`
	// Patterns is the whole list in force after this update.
	Patterns []Pattern `json:"patterns"`
	// Withdrawn names patterns of earlier automated updates this one
	// takes back. It says so in words: a pattern an update no longer
	// carries is taken back either way.
	Withdrawn []string `json:"withdrawn,omitempty"`
}

// AutoRulesMessage is the byte string the signature of an automated rules
// update covers.
func AutoRulesMessage(body []byte) []byte {
	m := make([]byte, 0, len(AutoRulesFormat)+len(KindAutoRules)+2+len(body))
	m = append(m, AutoRulesFormat...)
	m = append(m, ' ')
	m = append(m, KindAutoRules...)
	m = append(m, '\n')
	return append(m, body...)
}

// Content returns what a pattern looks for as the matcher reads it: the
// header name it is filed under (rulematch.HeaderKey; empty for another
// place) and its bytes folded (rulematch.FoldPattern, the matcher's own). A pattern that folds to nothing is read as
// written.
func (p Pattern) Content() (header string, folded []byte) {
	if p.Where == "header" {
		header = rulematch.HeaderKey(p.Header)
	}
	if folded = rulematch.FoldPattern(p.Match); folded == nil {
		folded = p.Match
	}
	return header, folded
}

// Sum names what a pattern looks for and where, by its content: two
// patterns that differ only in how the header name or the bytes are spelled
// have the same sum.
func (p Pattern) Sum() string {
	header, folded := p.Content()
	h := sha256.New()
	fmt.Fprintf(h, "%d:%s\n%d:%s\n", len(p.Where), p.Where, len(header), header)
	h.Write(folded)
	return hex.EncodeToString(h.Sum(nil)[:16])
}

func samePattern(a, b Pattern) bool {
	return a.ID == b.ID && a.Where == b.Where && a.Header == b.Header && string(a.Match) == string(b.Match)
}

// Validate checks the body by itself: a sequence, a date, patterns a rule
// part could hold within the bound, and withdrawn ids that are not also
// carried.
func (u *AutoRules) Validate() error {
	if u.Sequence == 0 {
		return invalid("automated rules update: sequence must be at least 1")
	}
	if u.Issued.IsZero() {
		return invalid("automated rules update: issued is missing")
	}
	if len(u.Patterns) == 0 && len(u.Withdrawn) == 0 {
		return invalid("automated rules update: no patterns and nothing withdrawn")
	}
	if len(u.Patterns) > MaxAutoPatterns {
		return invalid("automated rules update: %d patterns, the most it may carry is %d", len(u.Patterns), MaxAutoPatterns)
	}
	if len(u.Withdrawn) > MaxAutoWithdrawn {
		return invalid("automated rules update: %d withdrawn ids, the most it may name is %d", len(u.Withdrawn), MaxAutoWithdrawn)
	}
	carried := make(map[string]bool, len(u.Patterns))
	for _, p := range u.Patterns {
		if !idRE.MatchString(p.ID) || carried[p.ID] {
			return invalid("pattern id %q is malformed or repeated", p.ID)
		}
		carried[p.ID] = true
		if err := p.checkFrom(true); err != nil {
			return err
		}
		if n := len(rulematch.FoldPattern(p.Match)); n < MinAutoFolded {
			return invalid("pattern %s: an automated pattern looks for at least %d bytes as the matcher folds them, this one for %d", p.ID, MinAutoFolded, n)
		}
	}
	gone := make(map[string]bool, len(u.Withdrawn))
	for _, id := range u.Withdrawn {
		if !idRE.MatchString(id) || gone[id] {
			return invalid("withdrawn id %q is malformed or repeated", id)
		}
		gone[id] = true
		if !strings.HasPrefix(id, AutoPrefix) {
			return invalid("withdrawn id %s: the id of an automated pattern starts with %q", id, AutoPrefix)
		}
		if carried[id] {
			return invalid("pattern %s is both carried and withdrawn", id)
		}
	}
	return nil
}

// OpenAutoRules reads an automated rules update: the file must be whole,
// signed by one of keys, and valid. With no key it is refused. A file that
// holds anything but the fields of AutoRules is refused.
func OpenAutoRules(raw []byte, keys ...ed25519.PublicKey) (*AutoRules, error) {
	if len(raw) == 0 || len(raw) > MaxRulesSize {
		return nil, fmt.Errorf("%w: automated rules update size %d is outside 1..%d", ErrMalformed, len(raw), MaxRulesSize)
	}
	var env RulesEnvelope
	if err := decodeStrict(raw, &env); err != nil {
		return nil, fmt.Errorf("%w: automated rules update: %v", ErrMalformed, err)
	}
	if env.Format != AutoRulesFormat {
		return nil, fmt.Errorf("%w: automated rules update format %q", ErrMalformed, env.Format)
	}
	if len(env.Sig) != ed25519.SignatureSize {
		return nil, fmt.Errorf("%w: automated rules update signature is %d bytes", ErrMalformed, len(env.Sig))
	}
	signed := false
	msg := AutoRulesMessage(env.Body)
	for _, k := range keys {
		if len(k) == ed25519.PublicKeySize && ed25519.Verify(k, msg, env.Sig) {
			signed = true
			break
		}
	}
	if !signed {
		return nil, ErrRulesKey
	}
	var u AutoRules
	if err := decodeStrict(env.Body, &u); err != nil {
		return nil, fmt.Errorf("%w: automated rules update body: %v", ErrMalformed, err)
	}
	if err := u.Validate(); err != nil {
		return nil, err
	}
	return &u, nil
}

// AutoDiff counts what next changes over prev: the patterns it adds and
// those it takes away. A pattern prev carried that next does not carry is
// taken away, named in the withdrawn list or not. An id next carries with
// another place or other bytes is both: the pattern prev had is taken away
// and a new one is added. With no prev everything is added.
func AutoDiff(prev, next *AutoRules) (added, withdrawn int) {
	if prev == nil {
		return len(next.Patterns), 0
	}
	had := make(map[string]Pattern, len(prev.Patterns))
	for _, p := range prev.Patterns {
		had[p.ID] = p
	}
	kept := 0
	for _, p := range next.Patterns {
		if old, ok := had[p.ID]; ok && samePattern(old, p) {
			kept++
			continue
		}
		added++
	}
	return added, len(prev.Patterns) - kept
}

// AutoStep checks next against prev, the automated update in force, as of
// now. took is when this host took prev, by its own clock; the zero time
// when that is not known. seen is the highest sequence this host took from
// the key that signed next, or 0. prev is nil on a host that has none: next
// then stands by itself.
//
//   - next is dated no earlier than prev and no more than a day after now;
//   - its sequence is higher than prev's and not lower than seen, by
//     MaxAutoAhead at most above the higher of the two; the first one a host
//     sees from a key is MaxAutoFirst at most;
//   - next adds at most MaxAutoNew patterns for each day between the two
//     dates, and for each day since this host took prev, whichever is
//     fewer. Both are counted in days of the calendar (UTC): from one date
//     to the next is one day, at whatever hour. On the day of prev, by its
//     date or by this host's clock, next adds none: it may take away. A
//     host that was away for a week takes that week's patterns and no more,
//     and one that asks once a day, earlier or later in the day, takes each
//     day's patterns.
//
// What prev carried and next does not is taken away, whether next names it
// as withdrawn or not: a host that missed an update in between takes the
// next one all the same. An id next carries with other bytes is a pattern
// taken away and a pattern added.
func AutoStep(prev, next *AutoRules, now, took time.Time, seen uint64) error {
	if next.Issued.After(now.Add(autoAhead)) {
		return invalid("automated rules update %d is dated %s, after this host's clock", next.Sequence, next.Issued.UTC().Format("2006-01-02"))
	}
	base := seen
	if prev != nil {
		if next.Sequence <= prev.Sequence {
			return fmt.Errorf("%w: it is update %d and update %d is in force", ErrRulesOld, next.Sequence, prev.Sequence)
		}
		base = max(base, prev.Sequence)
	}
	switch {
	case next.Sequence < seen:
		return fmt.Errorf("%w: it is update %d and this host took update %d from that key before", ErrRulesOld, next.Sequence, seen)
	case base == 0 && next.Sequence > MaxAutoFirst:
		return invalid("automated rules update %d: the first one a host takes from a key is %d at most", next.Sequence, MaxAutoFirst)
	case base != 0 && next.Sequence-base > MaxAutoAhead:
		return invalid("automated rules update %d is more than %d above update %d, the last one this host took", next.Sequence, MaxAutoAhead, base)
	}
	if prev == nil {
		return nil
	}
	if next.Issued.Before(prev.Issued) {
		return invalid("automated rules update %d is dated before update %d, which is in force", next.Sequence, prev.Sequence)
	}
	added, _ := AutoDiff(prev, next)
	days := daysBetween(prev.Issued, next.Issued)
	if !took.IsZero() {
		days = min(days, daysBetween(took, now))
	}
	days = max(days, 0)
	if allowed := days * MaxAutoNew; added > allowed {
		return invalid("automated rules update %d adds %d patterns over update %d, the most it may add after %d days is %d", next.Sequence, added, prev.Sequence, days, allowed)
	}
	return nil
}

// daysBetween counts the days of the calendar (UTC) from a to b: 0 on the
// same date, 1 from any hour of one date to any hour of the next.
func daysBetween(a, b time.Time) int {
	const day = 24 * time.Hour
	return int(b.UTC().Truncate(day).Sub(a.UTC().Truncate(day)) / day)
}

// WithAutoRules returns a copy of p with the patterns of the automated
// update added after its own, and the patterns that were added. A pattern
// whose id p already carries is left out. No valid file has one: the ids of
// automated patterns are their own (AutoPrefix).
// Nothing of p is removed or replaced. p is the pack with the release-key
// update already laid over it, and is not changed. A nil update returns p.
func WithAutoRules(p *Pack, u *AutoRules) (*Pack, []Pattern) {
	if p == nil || u == nil {
		return p, nil
	}
	out := *p
	have := make(map[string]bool, len(p.Rule.Patterns))
	out.Rule.Patterns = make([]Pattern, len(p.Rule.Patterns), len(p.Rule.Patterns)+len(u.Patterns))
	copy(out.Rule.Patterns, p.Rule.Patterns)
	for _, pt := range p.Rule.Patterns {
		have[pt.ID] = true
	}
	var added []Pattern
	for _, pt := range u.Patterns {
		if have[pt.ID] {
			continue
		}
		have[pt.ID] = true
		out.Rule.Patterns = append(out.Rule.Patterns, pt)
		added = append(added, pt)
	}
	return &out, added
}
