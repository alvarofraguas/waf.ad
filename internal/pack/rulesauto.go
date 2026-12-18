package pack

import (
	"crypto/ed25519"
	"errors"
	"fmt"
	"strings"
	"time"

	"web-edge-agent/rulematch"
	"web-edge-agent/rulematch/autorules"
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
//
// What a maker and a checker of an update need is defined once, in the
// public package rulematch/autorules: the names of the format, the limits,
// the rule of an id, the checks and the sum of a pattern. The names here
// are those, for the code of this module.
const (
	// AutoRulesFormat names the file format.
	AutoRulesFormat = autorules.Format
	// KindAutoRules is the signature domain of an automated rules update.
	KindAutoRules = autorules.Kind
	// AutoPrefix starts the id of every automated pattern, and of no
	// other pattern or rule.
	AutoPrefix = autorules.Prefix
	// MaxAutoNew is the most patterns one update may add over the update
	// before it, for each day between the two.
	MaxAutoNew = autorules.MaxNew
	// MaxAutoAhead is how far above the sequence in force the sequence of
	// an update may be, and MaxAutoFirst the highest sequence of the first
	// update a host sees from a key.
	MaxAutoAhead = autorules.MaxAhead
	MaxAutoFirst = autorules.MaxFirst
	// MinAutoFolded is the least an automated pattern looks for: its bytes
	// as the matcher folds them (FoldPattern).
	MinAutoFolded = autorules.MinFolded
	// MaxAutoPatterns is the most patterns an update may carry, and
	// MaxAutoWithdrawn the most ids it may withdraw.
	MaxAutoPatterns  = autorules.MaxPatterns
	MaxAutoWithdrawn = autorules.MaxWithdrawn
)

// fromAuto gives an error of the public package the errors of this one: an
// update that is not newer is ErrRulesOld and any other is ErrInvalid, with
// the same words.
func fromAuto(err error) error {
	if err == nil {
		return nil
	}
	text := err.Error()
	if errors.Is(err, autorules.ErrOld) {
		return fmt.Errorf("%w: %s", ErrRulesOld, strings.TrimPrefix(text, autorules.ErrOld.Error()+": "))
	}
	return invalid("%s", strings.TrimPrefix(text, autorules.ErrInvalid.Error()+": "))
}

// plainPatterns are patterns as the public packages take them.
func plainPatterns(patterns []Pattern) []rulematch.Pattern {
	out := make([]rulematch.Pattern, len(patterns))
	for i, p := range patterns {
		out[i] = rulematch.Pattern(p)
	}
	return out
}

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
func AutoRulesMessage(body []byte) []byte { return autorules.Message(body) }

// Content returns what a pattern looks for as the matcher reads it: the
// header name it is filed under and its bytes folded (autorules.Content).
func (p Pattern) Content() (header string, folded []byte) {
	return autorules.Content(rulematch.Pattern(p))
}

// Sum names what a pattern looks for and where, by its content
// (autorules.Sum): two patterns that differ only in how the header name or
// the bytes are spelled have the same sum.
func (p Pattern) Sum() string { return autorules.Sum(rulematch.Pattern(p)) }

// Validate checks the body by itself (autorules.Check): a sequence, a
// date, patterns a rule part could hold within the bound, and withdrawn ids
// that are not also carried.
func (u *AutoRules) Validate() error {
	return fromAuto(autorules.Check(u.Sequence, u.Issued, plainPatterns(u.Patterns), u.Withdrawn))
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
	return autorules.Diff(plainPatterns(prev.Patterns), plainPatterns(next.Patterns))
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
	var before *autorules.Update
	if prev != nil {
		before = &autorules.Update{Sequence: prev.Sequence, Issued: prev.Issued, Patterns: plainPatterns(prev.Patterns)}
	}
	return fromAuto(autorules.Step(before, autorules.Update{Sequence: next.Sequence, Issued: next.Issued, Patterns: plainPatterns(next.Patterns)}, now, took, seen))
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
