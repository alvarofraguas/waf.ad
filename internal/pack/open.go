package pack

import (
	"crypto/ed25519"
	"fmt"
)

// UnknownKeyError is returned for a pack whose signatures verify under a key
// the operator has not accepted. The pack is refused. The key can be shown to
// an operator, who may accept it.
type UnknownKeyError struct {
	Key ed25519.PublicKey
}

func (e *UnknownKeyError) Error() string {
	return fmt.Sprintf("%s: key %s", ErrUnknownKey.Error(), KeyID(e.Key))
}

func (e *UnknownKeyError) Is(target error) bool { return target == ErrUnknownKey }

// ThresholdError is returned for a pack whose signatures all verify but whose
// two parts are signed by fewer accepted keys than the keyring requires.
type ThresholdError struct {
	Have, Need int
}

func (e *ThresholdError) Error() string {
	return fmt.Sprintf("%s: %d of %d; have another operator co-sign it", ErrThreshold.Error(), e.Have, e.Need)
}

func (e *ThresholdError) Is(target error) bool { return target == ErrThreshold }

// Open reads a pack file and returns the pack only if both parts are signed
// by a key in keys, both parts are signed by as many different accepted
// keys as keys requires, the content is valid, the two parts belong together,
// and the site part names host. Every other input is refused with an error.
//
// Open does not look at the sequence number in force or at the clock. Store
// does both.
func Open(raw []byte, keys *Keyring, host string) (*Pack, error) {
	return open(raw, keys, host, false)
}

// open reads a pack. inForce is set for the pack the store already holds: it
// passed the keyring when it took force, so a key retired since then and a
// threshold raised since then do not put it out of force. Its signatures are
// still checked.
func open(raw []byte, keys *Keyring, host string, inForce bool) (*Pack, error) {
	if len(raw) == 0 || len(raw) > MaxSize {
		return nil, fmt.Errorf("%w: size %d is outside 1..%d", ErrMalformed, len(raw), MaxSize)
	}
	var env Envelope
	if err := decodeStrict(raw, &env); err != nil {
		return nil, fmt.Errorf("%w: envelope: %v", ErrMalformed, err)
	}
	if env.Format != Format {
		return nil, fmt.Errorf("%w: format %q", ErrMalformed, env.Format)
	}
	if len(env.Rule.Body) == 0 || len(env.Site.Body) == 0 {
		return nil, fmt.Errorf("%w: a part is missing", ErrMalformed)
	}
	if len(env.Key) == 0 || len(env.Rule.Sig) == 0 || len(env.Site.Sig) == 0 {
		return nil, ErrUnsigned
	}
	if len(env.Key) != ed25519.PublicKeySize ||
		len(env.Rule.Sig) != ed25519.SignatureSize || len(env.Site.Sig) != ed25519.SignatureSize {
		return nil, fmt.Errorf("%w: key or signature has the wrong length", ErrBadSignature)
	}
	if len(env.Cosigners) > MaxRuleThreshold-1 {
		return nil, fmt.Errorf("%w: more than %d co-signatures", ErrMalformed, MaxRuleThreshold-1)
	}
	pub := ed25519.PublicKey(env.Key)
	signed := map[string]bool{KeyID(pub): true}
	for _, c := range env.Cosigners {
		if len(c.Key) != ed25519.PublicKeySize || len(c.Sig) != ed25519.SignatureSize ||
			c.SiteSig != nil && len(c.SiteSig) != ed25519.SignatureSize {
			return nil, fmt.Errorf("%w: co-signer key or signature has the wrong length", ErrBadSignature)
		}
		if id := KeyID(c.Key); signed[id] {
			return nil, fmt.Errorf("%w: key %s signs the rule part twice", ErrMalformed, id)
		} else {
			signed[id] = true
		}
	}

	status := keys.status(pub)
	if status == keyRetired && !inForce {
		return nil, ErrRetiredKey
	}
	ruleMessage := Message(KindRule, env.Rule.Body)
	siteMessage := Message(KindSite, env.Site.Body)
	if !ed25519.Verify(pub, ruleMessage, env.Rule.Sig) ||
		!ed25519.Verify(pub, siteMessage, env.Site.Sig) {
		return nil, ErrBadSignature
	}
	// Every co-signature must verify, whoever made it: a pack with a broken
	// signature on it is refused, not counted without it.
	for _, c := range env.Cosigners {
		if !ed25519.Verify(c.Key, ruleMessage, c.Sig) {
			return nil, fmt.Errorf("%w: co-signature by key %s", ErrBadSignature, KeyID(c.Key))
		}
		if c.SiteSig != nil && !ed25519.Verify(c.Key, siteMessage, c.SiteSig) {
			return nil, fmt.Errorf("%w: site co-signature by key %s", ErrBadSignature, KeyID(c.Key))
		}
	}
	if status == keyUnknown {
		return nil, &UnknownKeyError{Key: append(ed25519.PublicKey(nil), pub...)}
	}

	// A co-signature counts only when its key is accepted now and it covers
	// both parts. A key that is new or retired adds nothing, so a retired key
	// cannot help a new pack over the threshold. A signature over the rule
	// part alone adds nothing either: the site part holds the arming, the
	// trusted networks and the auto sites, and one operator alone could
	// otherwise put another site part under a rule part two had signed.
	p := &Pack{KeyID: KeyID(pub), RuleSigners: []string{KeyID(pub)}}
	for _, c := range env.Cosigners {
		if c.SiteSig == nil {
			continue
		}
		if s := keys.status(c.Key); s == keyAccepted || (s == keyRetired && inForce) {
			p.RuleSigners = append(p.RuleSigners, KeyID(c.Key))
		}
	}
	if need := keys.RuleThreshold(); len(p.RuleSigners) < need && !inForce {
		return nil, &ThresholdError{Have: len(p.RuleSigners), Need: need}
	}

	// Only bytes signed by accepted keys are parsed past this point.
	if err := decodeStrict(env.Rule.Body, &p.Rule); err != nil {
		return nil, fmt.Errorf("%w: rule part: %v", ErrInvalid, err)
	}
	if err := decodeStrict(env.Site.Body, &p.Site); err != nil {
		return nil, fmt.Errorf("%w: site part: %v", ErrInvalid, err)
	}
	if err := p.Rule.Validate(); err != nil {
		return nil, err
	}
	if err := p.Site.Validate(); err != nil {
		return nil, err
	}
	if p.Rule.Sequence != p.Site.Sequence || !p.Rule.Expires.Equal(p.Site.Expires) {
		return nil, invalid("the two parts carry different sequence numbers or expiry dates")
	}
	if p.Site.RuleSHA256 != RuleHash(env.Rule.Body) {
		return nil, invalid("the site part was signed with a different rule part")
	}
	if p.Site.Host != host {
		return nil, fmt.Errorf("%w: pack is for %q", ErrWrongHost, p.Site.Host)
	}
	p.Sequence = p.Rule.Sequence
	p.Expires = p.Rule.Expires
	return p, nil
}
