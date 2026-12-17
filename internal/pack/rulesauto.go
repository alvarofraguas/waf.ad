package pack

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"time"
)

// An automated rules update is a second list of patterns, signed with a key
// of its own: the automation key (SPEC.md section 11.6). It reaches hosts
// between two releases with no person signing it, so a host gives it less
// than it gives the release key:
//
//   - it adds patterns and does nothing else. A pattern of the pack or of
//     the release-key update keeps its bytes and its place whatever this
//     file says;
//   - one update adds at most MaxAutoNew patterns a day over the one before
//     it, and carries at most MaxAutoPatterns;
//   - a pattern it brought leaves only by its list of withdrawn ids, and
//     that list removes nothing the automation key did not bring;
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
	// MaxAutoNew is the most patterns one update may add over the update
	// before it, for each day between the two.
	MaxAutoNew = 50
	// MaxAutoPatterns is the most patterns an update may carry, and
	// MaxAutoWithdrawn the most ids it may withdraw.
	MaxAutoPatterns  = 5000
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
	// Withdrawn names the patterns of earlier automated updates this one
	// takes back.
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

// Sum names what a pattern looks for and where: two patterns with the same
// sum act the same.
func (p Pattern) Sum() string {
	h := sha256.New()
	fmt.Fprintf(h, "%d:%s\n%d:%s\n", len(p.Where), p.Where, len(p.Header), p.Header)
	h.Write(p.Match)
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
		if err := p.check(); err != nil {
			return err
		}
	}
	gone := make(map[string]bool, len(u.Withdrawn))
	for _, id := range u.Withdrawn {
		if !idRE.MatchString(id) || gone[id] {
			return invalid("withdrawn id %q is malformed or repeated", id)
		}
		gone[id] = true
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

// AutoStep checks next against prev, the automated update in force, as of
// now. prev is nil on a host that has none: next then stands by itself.
//
//   - next is dated no earlier than prev and no more than a day after now;
//   - a pattern of prev is carried by next with the same bytes and place,
//     or named in next's withdrawn list: it does not change under its id
//     and does not leave any other way;
//   - next adds at most MaxAutoNew patterns for each day between the two
//     dates (one day at least), so a host that was away for a week takes
//     the week's patterns and no more.
//
// The sequence is the caller's to compare.
func AutoStep(prev, next *AutoRules, now time.Time) error {
	if next.Issued.After(now.Add(autoAhead)) {
		return invalid("automated rules update %d is dated %s, after this host's clock", next.Sequence, next.Issued.UTC().Format("2006-01-02"))
	}
	if prev == nil {
		return nil
	}
	if next.Issued.Before(prev.Issued) {
		return invalid("automated rules update %d is dated before update %d, which is in force", next.Sequence, prev.Sequence)
	}
	carried := make(map[string]Pattern, len(next.Patterns))
	for _, p := range next.Patterns {
		carried[p.ID] = p
	}
	gone := make(map[string]bool, len(next.Withdrawn))
	for _, id := range next.Withdrawn {
		gone[id] = true
	}
	had := make(map[string]bool, len(prev.Patterns))
	for _, old := range prev.Patterns {
		had[old.ID] = true
		p, ok := carried[old.ID]
		switch {
		case ok && !samePattern(old, p):
			return invalid("automated rules update %d changes pattern %s: a pattern is added or withdrawn, never changed", next.Sequence, old.ID)
		case !ok && !gone[old.ID]:
			return invalid("automated rules update %d drops pattern %s without withdrawing it", next.Sequence, old.ID)
		}
	}
	added := 0
	for _, p := range next.Patterns {
		if !had[p.ID] {
			added++
		}
	}
	days := int((next.Issued.Sub(prev.Issued) + 12*time.Hour) / (24 * time.Hour))
	if days < 1 {
		days = 1
	}
	if allowed := days * MaxAutoNew; added > allowed {
		return invalid("automated rules update %d adds %d patterns over update %d, the most it may add is %d", next.Sequence, added, prev.Sequence, allowed)
	}
	return nil
}

// AutoAgainst checks an automated update against p, the pack in force with
// the release-key update laid over it: a pattern of the automated update
// that has the id of a pattern of p must be that pattern, byte for byte.
// The automation key adds; it does not change what the pack or the release
// key brought.
func AutoAgainst(p *Pack, u *AutoRules) error {
	if p == nil || u == nil {
		return nil
	}
	have := make(map[string]Pattern, len(p.Rule.Patterns))
	for _, pt := range p.Rule.Patterns {
		have[pt.ID] = pt
	}
	for _, pt := range u.Patterns {
		if old, ok := have[pt.ID]; ok && !samePattern(old, pt) {
			return invalid("automated rules update %d changes pattern %s of the pack or of the release rules update", u.Sequence, pt.ID)
		}
	}
	return nil
}

// WithAutoRules returns a copy of p with the patterns of the automated
// update added after its own, and the patterns that were added. A pattern
// whose id p already carries is left out: the pattern of the pack, or of
// the release-key update, is the one in force, and it is not on probation.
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
