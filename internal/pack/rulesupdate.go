package pack

import (
	"crypto/ed25519"
	"errors"
	"fmt"
	"time"
)

// A rules update is a list of patterns its publisher signed, laid over the
// patterns of the pack in force (SPEC.md section 11.6). It carries patterns
// and nothing else: no action, no threshold, no allowlist, no profile and no
// snapshot line. What a host does about a pattern stays in the operator's
// pack.
//
// The file is one JSON object: the format name, the body, and one ed25519
// signature over RulesMessage(body). The key that signs it is not an
// operator key: it signs rules updates and nothing a pack is made of.
const (
	// RulesFormat names the file format.
	RulesFormat = "wea-rules/1"
	// KindRules is the signature domain of a rules update.
	KindRules = "rules"
	// MaxRulesSize is the largest rules update file a reader accepts. It is
	// small enough to travel in one message between the notifier and the
	// agent.
	MaxRulesSize = 320 << 10
)

var (
	// ErrRulesKey says no key the reader was given signed the update.
	ErrRulesKey = errors.New("pack: the rules update is not signed by a rules key of this host")
	// ErrRulesOld says the update is not newer than the one in force.
	ErrRulesOld = errors.New("pack: the rules update is not newer than the one in force")
)

// RulesUpdate is the signed body of a rules update.
type RulesUpdate struct {
	// Sequence orders updates: a host takes one only with a higher number
	// than the one it has.
	Sequence uint64 `json:"sequence"`
	// Issued is when the update was signed.
	Issued   time.Time `json:"issued"`
	Patterns []Pattern `json:"patterns"`
}

// RulesEnvelope is the file.
type RulesEnvelope struct {
	Format string `json:"format"`
	Body   []byte `json:"body"`
	Sig    []byte `json:"sig"`
}

// RulesMessage is the byte string the signature of a rules update covers.
func RulesMessage(body []byte) []byte {
	m := make([]byte, 0, len(RulesFormat)+len(KindRules)+2+len(body))
	m = append(m, RulesFormat...)
	m = append(m, ' ')
	m = append(m, KindRules...)
	m = append(m, '\n')
	return append(m, body...)
}

// Validate checks the body: a sequence, a date, and patterns that pass the
// checks of a rule part.
func (u *RulesUpdate) Validate() error {
	if u.Issued.IsZero() {
		return invalid("rules update: issued is missing")
	}
	if len(u.Patterns) == 0 {
		return invalid("rules update: no patterns")
	}
	part := RulePart{Sequence: u.Sequence, Expires: u.Issued, Patterns: u.Patterns}
	return part.Validate()
}

// OpenRules reads a rules update: the file must be whole, signed by one of
// keys, and valid. With no key it is refused.
func OpenRules(raw []byte, keys ...ed25519.PublicKey) (*RulesUpdate, error) {
	if len(raw) == 0 || len(raw) > MaxRulesSize {
		return nil, fmt.Errorf("%w: rules update size %d is outside 1..%d", ErrMalformed, len(raw), MaxRulesSize)
	}
	var env RulesEnvelope
	if err := decodeStrict(raw, &env); err != nil {
		return nil, fmt.Errorf("%w: rules update: %v", ErrMalformed, err)
	}
	if env.Format != RulesFormat {
		return nil, fmt.Errorf("%w: rules update format %q", ErrMalformed, env.Format)
	}
	if len(env.Sig) != ed25519.SignatureSize {
		return nil, fmt.Errorf("%w: rules update signature is %d bytes", ErrMalformed, len(env.Sig))
	}
	signed := false
	msg := RulesMessage(env.Body)
	for _, k := range keys {
		if len(k) == ed25519.PublicKeySize && ed25519.Verify(k, msg, env.Sig) {
			signed = true
			break
		}
	}
	if !signed {
		return nil, ErrRulesKey
	}
	var u RulesUpdate
	if err := decodeStrict(env.Body, &u); err != nil {
		return nil, fmt.Errorf("%w: rules update body: %v", ErrMalformed, err)
	}
	if err := u.Validate(); err != nil {
		return nil, err
	}
	return &u, nil
}

// WithRules returns a copy of p whose patterns are those of p with the
// update laid over them: a pattern of the update takes the place of the
// pattern of p with the same id, and the others are added after. It also
// returns the ids of the update, which a reader treats as arrived with the
// update and not with the pack. p is not changed. A nil update returns p.
func WithRules(p *Pack, u *RulesUpdate) (*Pack, []string) {
	if p == nil || u == nil {
		return p, nil
	}
	out := *p
	at := make(map[string]int, len(p.Rule.Patterns))
	out.Rule.Patterns = make([]Pattern, len(p.Rule.Patterns), len(p.Rule.Patterns)+len(u.Patterns))
	copy(out.Rule.Patterns, p.Rule.Patterns)
	for i, pt := range out.Rule.Patterns {
		at[pt.ID] = i
	}
	ids := make([]string, 0, len(u.Patterns))
	for _, pt := range u.Patterns {
		ids = append(ids, pt.ID)
		if i, ok := at[pt.ID]; ok {
			out.Rule.Patterns[i] = pt
			continue
		}
		at[pt.ID] = len(out.Rule.Patterns)
		out.Rule.Patterns = append(out.Rule.Patterns, pt)
	}
	return &out, ids
}

// NewRules returns the ids of the update that p does not carry, or carries
// with other bytes or another place.
func NewRules(p *Pack, u *RulesUpdate) []string {
	if u == nil {
		return nil
	}
	have := map[string]Pattern{}
	if p != nil {
		for _, pt := range p.Rule.Patterns {
			have[pt.ID] = pt
		}
	}
	var out []string
	for _, pt := range u.Patterns {
		old, ok := have[pt.ID]
		if !ok || old.Where != pt.Where || old.Header != pt.Header || string(old.Match) != string(pt.Match) {
			out = append(out, pt.ID)
		}
	}
	return out
}
