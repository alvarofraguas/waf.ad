// Package signer produces signed packs. It is the only code in the repository
// that signs, and only cmd/packsign may import it: the operator workstation
// holds the private key, and the agent, the front door and the center never
// do. internal/pack/guard_test.go fails the gate if another program imports
// this package.
package signer

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"io"
	"time"

	"web-edge-agent/internal/pack"
)

// Seal stamps the sequence number and the expiry date on both parts, binds
// the site part to the rule part, validates both, signs each, and returns the
// pack file.
func Seal(key ed25519.PrivateKey, rule pack.RulePart, site pack.SitePart, sequence uint64, expires time.Time) ([]byte, error) {
	if len(key) != ed25519.PrivateKeySize {
		return nil, errors.New("signer: not an ed25519 private key")
	}
	expires = expires.UTC().Truncate(time.Second)
	rule.Sequence, rule.Expires = sequence, expires
	if err := rule.Validate(); err != nil {
		return nil, err
	}
	ruleBody, err := json.Marshal(rule)
	if err != nil {
		return nil, err
	}
	site.Sequence, site.Expires = sequence, expires
	site.RuleSHA256 = pack.RuleHash(ruleBody)
	if err := site.Validate(); err != nil {
		return nil, err
	}
	siteBody, err := json.Marshal(site)
	if err != nil {
		return nil, err
	}
	out, err := json.Marshal(pack.Envelope{
		Format: pack.Format,
		Key:    key.Public().(ed25519.PublicKey),
		Rule:   pack.Signed{Body: ruleBody, Sig: ed25519.Sign(key, pack.Message(pack.KindRule, ruleBody))},
		Site:   pack.Signed{Body: siteBody, Sig: ed25519.Sign(key, pack.Message(pack.KindSite, siteBody))},
	})
	if err != nil {
		return nil, err
	}
	if len(out) > pack.MaxSize {
		return nil, errors.New("signer: the pack is larger than the agent accepts")
	}
	return append(out, '\n'), nil
}

// Cosign adds a second operator's signatures over both parts of a signed
// pack and returns the new pack file. A host that requires more than one
// signature counts a co-signer only when it signed the site part as well as
// the rule part, so the site part (arming, trusted networks, auto sites) is
// covered by the same threshold. No signed byte changes: the rule body,
// the site body and the signatures already there are carried over as they
// are. Cosign checks the first signer's two signatures and nothing about the
// content; the caller reads the pack with pack.Open before and after.
func Cosign(key ed25519.PrivateKey, raw []byte) ([]byte, error) {
	if len(key) != ed25519.PrivateKeySize {
		return nil, errors.New("signer: not an ed25519 private key")
	}
	var env pack.Envelope
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&env); err != nil {
		return nil, errors.New("signer: not a pack file: " + err.Error())
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, errors.New("signer: trailing data after the pack")
	}
	if env.Format != pack.Format {
		return nil, errors.New("signer: not a " + pack.Format + " pack")
	}
	message := pack.Message(pack.KindRule, env.Rule.Body)
	if len(env.Key) != ed25519.PublicKeySize ||
		!ed25519.Verify(env.Key, message, env.Rule.Sig) ||
		!ed25519.Verify(env.Key, pack.Message(pack.KindSite, env.Site.Body), env.Site.Sig) {
		return nil, errors.New("signer: the pack's own signatures do not verify; it is not co-signed")
	}
	pub := key.Public().(ed25519.PublicKey)
	if pub.Equal(ed25519.PublicKey(env.Key)) {
		return nil, errors.New("signer: this key already signed the pack; a co-signature needs a different operator key")
	}
	for _, c := range env.Cosigners {
		if pub.Equal(ed25519.PublicKey(c.Key)) {
			return nil, errors.New("signer: this key already co-signed the pack")
		}
	}
	if len(env.Cosigners) >= pack.MaxRuleThreshold-1 {
		return nil, errors.New("signer: the pack already carries as many co-signatures as the agent reads")
	}
	env.Cosigners = append(env.Cosigners, pack.Cosign{
		Key:     pub,
		Sig:     ed25519.Sign(key, message),
		SiteSig: ed25519.Sign(key, pack.Message(pack.KindSite, env.Site.Body)),
	})
	out, err := json.Marshal(env)
	if err != nil {
		return nil, err
	}
	if len(out) > pack.MaxSize {
		return nil, errors.New("signer: the pack is larger than the agent accepts")
	}
	return append(out, '\n'), nil
}
