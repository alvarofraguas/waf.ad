package pack_test

import (
	"bytes"
	"crypto/ed25519"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"testing"

	cases "web-edge-agent/internal/case"
	"web-edge-agent/internal/pack"
	"web-edge-agent/internal/pack/signer"
)

// cosign adds key's signature over the rule part of a signed pack.
func cosign(t testing.TB, raw []byte, key ed25519.PrivateKey) []byte {
	t.Helper()
	out, err := signer.Cosign(key, raw)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// twoKeyStore is a store that accepts keys a and b and requires both on a
// rule part.
func twoKeyStore(t testing.TB, path string, a, b ed25519.PublicKey) (*pack.Store, *cases.Book) {
	t.Helper()
	s, book := newStore(t, path, a, b)
	if err := s.SetRuleThreshold(2); err != nil {
		t.Fatal(err)
	}
	return s, book
}

func TestRulePartBelowThresholdIsRefused(t *testing.T) {
	pubA, keyA := newKey(t)
	pubB, keyB := newKey(t)
	_, keyC := newKey(t)
	s, book := twoKeyStore(t, "", pubA, pubB)

	single := seal(t, keyA, 1, expires)
	_, err := s.Apply(single, now)
	var short *pack.ThresholdError
	if !errors.Is(err, pack.ErrThreshold) || !errors.As(err, &short) || short.Have != 1 || short.Need != 2 {
		t.Fatalf("one signature where two are required: %v", err)
	}
	if s.Current() != nil {
		t.Fatal("a rule part below the threshold took force")
	}

	p, err := s.Apply(cosign(t, single, keyB), now)
	if err != nil {
		t.Fatal(err)
	}
	if len(p.RuleSigners) != 2 || p.RuleSigners[0] != pack.KeyID(pubA) || p.RuleSigners[1] != pack.KeyID(pubB) {
		t.Fatalf("rule signers: %v", p.RuleSigners)
	}
	inForce(t, s, 1)

	next := seal(t, keyA, 2, expires)
	good := cosign(t, next, keyB)
	other := cosign(t, seal(t, keyA, 3, expires), keyB)
	refused := []struct {
		name string
		raw  []byte
		want error
	}{
		{"a second signature by a key nobody accepted", cosign(t, next, keyC), pack.ErrThreshold},
		{"the signing key listed again as its own co-signer", edit(t, next, func(e *pack.Envelope) {
			e.Cosigners = []pack.Cosign{{Key: e.Key, Sig: e.Rule.Sig}}
		}), pack.ErrMalformed},
		{"the same co-signer listed twice", edit(t, good, func(e *pack.Envelope) {
			e.Cosigners = append(e.Cosigners, e.Cosigners[0])
		}), pack.ErrMalformed},
		{"a co-signature with one bit changed", edit(t, good, func(e *pack.Envelope) {
			e.Cosigners[0].Sig[0] ^= 1
		}), pack.ErrBadSignature},
		{"an accepted key named with no signature", edit(t, next, func(e *pack.Envelope) {
			e.Cosigners = []pack.Cosign{{Key: pubB}}
		}), pack.ErrBadSignature},
		{"a co-signature made for another rule part", edit(t, next, func(e *pack.Envelope) {
			var from pack.Envelope
			edit(t, other, func(o *pack.Envelope) { from = *o })
			e.Cosigners = from.Cosigners
		}), pack.ErrBadSignature},
		{"the second key's signature over the site part", edit(t, next, func(e *pack.Envelope) {
			e.Cosigners = []pack.Cosign{{Key: pubB, Sig: ed25519.Sign(keyB, pack.Message(pack.KindSite, e.Site.Body))}}
		}), pack.ErrBadSignature},
		{"more co-signatures than the reader takes", edit(t, good, func(e *pack.Envelope) {
			for i := 0; i < pack.MaxRuleThreshold; i++ {
				_, k := newKey(t)
				e.Cosigners = append(e.Cosigners, pack.Cosign{
					Key: k.Public().(ed25519.PublicKey), Sig: ed25519.Sign(k, pack.Message(pack.KindRule, e.Rule.Body)),
				})
			}
		}), pack.ErrMalformed},
	}
	for _, c := range refused {
		if _, err := s.Apply(c.raw, now); !errors.Is(err, c.want) {
			t.Errorf("%s: got %v, want %v", c.name, err, c.want)
		}
		inForce(t, s, 1)
	}
	// A co-signer nobody accepted is not put in front of an operator: only
	// the key that signs both parts is.
	if got := s.Keys().Pending(); len(got) != 0 || len(book.List()) != 0 {
		t.Fatalf("pending keys %v, cases %d", got, len(book.List()))
	}
	if _, err := s.Apply(good, now); err != nil {
		t.Fatal(err)
	}
	inForce(t, s, 2)
}

func TestThresholdOfOneKeepsReadingOnePackOneKey(t *testing.T) {
	pub, key := newKey(t)
	_, keyC := newKey(t)
	s, _ := newStore(t, "", pub)
	if got := s.Keys().RuleThreshold(); got != 1 {
		t.Fatalf("default threshold = %d", got)
	}
	// A co-signature by a key this host does not know adds nothing and
	// takes nothing away, so one pack file can serve hosts with either rule.
	p, err := s.Apply(cosign(t, seal(t, key, 1, expires), keyC), now)
	if err != nil {
		t.Fatal(err)
	}
	if len(p.RuleSigners) != 1 {
		t.Fatalf("rule signers: %v", p.RuleSigners)
	}
	// A broken co-signature is refused even where it is not needed.
	bad := edit(t, cosign(t, seal(t, key, 2, expires), keyC), func(e *pack.Envelope) { e.Cosigners[0].Sig[5] ^= 1 })
	if _, err := s.Apply(bad, now); !errors.Is(err, pack.ErrBadSignature) {
		t.Fatalf("broken co-signature: %v", err)
	}
	inForce(t, s, 1)
}

func TestSetRuleThresholdBounds(t *testing.T) {
	pubA, _ := newKey(t)
	pubB, _ := newKey(t)
	s, _ := newStore(t, "", pubA, pubB)
	for _, n := range []int{0, -1, 3, pack.MaxRuleThreshold + 1} {
		if err := s.SetRuleThreshold(n); !errors.Is(err, pack.ErrBadThreshold) {
			t.Errorf("threshold %d with two accepted keys: %v", n, err)
		}
	}
	if got := s.Keys().RuleThreshold(); got != 1 {
		t.Fatalf("a refused threshold changed the keyring: %d", got)
	}
	if err := s.SetRuleThreshold(2); err != nil {
		t.Fatal(err)
	}
	if err := s.SetRuleThreshold(1); err != nil {
		t.Fatal(err)
	}
}

// TestRotationUnderTwoSignatures walks one rotation on a host that requires
// two signatures: accept the new key, retire the old one.
func TestRotationUnderTwoSignatures(t *testing.T) {
	pubA, keyA := newKey(t)
	pubB, keyB := newKey(t)
	pubC, keyC := newKey(t)
	path := filepath.Join(t.TempDir(), "pack-state.json")
	s, book := twoKeyStore(t, path, pubA, pubB)
	if _, err := s.Apply(cosign(t, seal(t, keyA, 1, expires), keyB), now); err != nil {
		t.Fatal(err)
	}

	// The new key shows itself by signing a pack. Even co-signed by an
	// accepted key it is refused, and it waits for an operator.
	byNew := cosign(t, seal(t, keyC, 2, expires), keyB)
	if _, err := s.Apply(byNew, now); !errors.Is(err, pack.ErrUnknownKey) {
		t.Fatalf("pack signed by the new key: %v", err)
	}
	if got := s.Keys().Pending(); len(got) != 1 || got[0] != pack.KeyID(pubC) || len(book.List()) != 1 {
		t.Fatalf("pending %v, cases %d", got, len(book.List()))
	}
	// A new key as co-signer does not count either, before it is accepted.
	if _, err := s.Apply(cosign(t, seal(t, keyB, 2, expires), keyC), now); !errors.Is(err, pack.ErrThreshold) {
		t.Fatalf("co-signed by a waiting key: %v", err)
	}
	inForce(t, s, 1)

	if err := s.AcceptKey(pack.KeyID(pubC), now); err != nil {
		t.Fatal(err)
	}
	if err := s.RetireKey(pack.KeyID(pubA), now); err != nil {
		t.Fatal(err)
	}
	// The pack in force carries the retired key's signature and stays.
	inForce(t, s, 1)

	if _, err := s.Apply(cosign(t, seal(t, keyA, 2, expires), keyB), now); !errors.Is(err, pack.ErrRetiredKey) {
		t.Fatalf("signed by the retired key: %v", err)
	}
	if _, err := s.Apply(cosign(t, seal(t, keyB, 2, expires), keyA), now); !errors.Is(err, pack.ErrThreshold) {
		t.Fatalf("co-signed by the retired key: %v", err)
	}
	if _, err := s.Apply(seal(t, keyC, 2, expires), now); !errors.Is(err, pack.ErrThreshold) {
		t.Fatalf("new key alone: %v", err)
	}
	inForce(t, s, 1)

	// Restart before the first pack of the new pair arrives: the threshold,
	// the accepted pair and the old pack all come back.
	s2, _ := newStore(t, path, pubA, pubB)
	inForce(t, s2, 1)
	if got := s2.Keys().RuleThreshold(); got != 2 {
		t.Fatalf("threshold after restart = %d", got)
	}
	if _, err := s2.Apply(seal(t, keyB, 2, expires), now); !errors.Is(err, pack.ErrThreshold) {
		t.Fatalf("one signature after restart: %v", err)
	}
	p, err := s2.Apply(byNew, now)
	if err != nil {
		t.Fatal(err)
	}
	if p.KeyID != pack.KeyID(pubC) || len(p.RuleSigners) != 2 {
		t.Fatalf("pack after rotation: key %s, signers %v", p.KeyID, p.RuleSigners)
	}
	inForce(t, s2, 2)

	// Retiring a key is never refused for leaving too few. The pack in
	// force stays, and nothing new takes force until a key is accepted.
	if err := s2.RetireKey(pack.KeyID(pubB), now); err != nil {
		t.Fatal(err)
	}
	if _, err := s2.Apply(cosign(t, seal(t, keyC, 3, expires), keyB), now); !errors.Is(err, pack.ErrThreshold) {
		t.Fatalf("one accepted key left: %v", err)
	}
	s3, _ := newStore(t, path)
	inForce(t, s3, 2)
	if got := s3.Keys().RuleThreshold(); got != 2 {
		t.Fatalf("threshold with one key left = %d", got)
	}
}

func TestRaisingTheThresholdKeepsThePackInForce(t *testing.T) {
	pubA, keyA := newKey(t)
	pubB, keyB := newKey(t)
	path := filepath.Join(t.TempDir(), "pack-state.json")
	s, _ := newStore(t, path, pubA, pubB)
	if _, err := s.Apply(seal(t, keyA, 1, expires), now); err != nil {
		t.Fatal(err)
	}
	before, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(before, []byte("rule_threshold")) {
		t.Fatal("a threshold of 1 is written to the state file; an older agent would not read it")
	}
	if err := s.SetRuleThreshold(2); err != nil {
		t.Fatal(err)
	}
	inForce(t, s, 1)
	s2, _ := newStore(t, path)
	inForce(t, s2, 1)
	if _, err := s2.Apply(seal(t, keyA, 2, expires), now); !errors.Is(err, pack.ErrThreshold) {
		t.Fatalf("one signature after the threshold was raised: %v", err)
	}
	if _, err := s2.Apply(cosign(t, seal(t, keyB, 2, expires), keyA), now); err != nil {
		t.Fatal(err)
	}
	inForce(t, s2, 2)

	for _, bad := range []string{`{"keys":{"rule_threshold":-1}}`, `{"keys":{"rule_threshold":99}}`} {
		if err := os.WriteFile(path, []byte(bad), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := pack.NewStore(host, path, cases.NewBook()); !errors.Is(err, pack.ErrBadThreshold) {
			t.Fatalf("state %s: %v", bad, err)
		}
	}
}

// The threshold covers the site part too (S-30): the first signer alone
// cannot swap in another site part (arming, trusted networks, auto-sites)
// under a rule part the second operator co-signed.
func TestThresholdCoversTheSitePart(t *testing.T) {
	pubA, keyA := newKey(t)
	pubB, keyB := newKey(t)
	s, _ := twoKeyStore(t, "", pubA, pubB)

	reviewed := cosign(t, seal(t, keyA, 1, expires), keyB)
	var coSig pack.Cosign
	edit(t, reviewed, func(e *pack.Envelope) { coSig = e.Cosigners[0] })
	if len(coSig.SiteSig) == 0 {
		t.Fatal("cosign does not sign the site part")
	}

	// The first signer seals another site part for the same rule part and
	// copies the second operator's signatures onto it.
	rule, site := fixtureParts(t)
	site.TrustedNetworks = append(site.TrustedNetworks, netip.MustParsePrefix("0.0.0.0/0"))
	swapped, err := signer.Seal(keyA, rule, site, 1, expires)
	if err != nil {
		t.Fatal(err)
	}
	withCopied := edit(t, swapped, func(e *pack.Envelope) { e.Cosigners = []pack.Cosign{coSig} })
	if _, err := s.Apply(withCopied, now); !errors.Is(err, pack.ErrBadSignature) {
		t.Fatalf("a copied site co-signature over another site part: %v", err)
	}
	// A co-signature over the rule part alone, as an earlier packsign wrote
	// it, does not count towards the threshold.
	ruleOnly := edit(t, swapped, func(e *pack.Envelope) {
		e.Cosigners = []pack.Cosign{{Key: coSig.Key, Sig: coSig.Sig}}
	})
	var short *pack.ThresholdError
	if _, err := s.Apply(ruleOnly, now); !errors.As(err, &short) || short.Have != 1 {
		t.Fatalf("a rule-only co-signature under a swapped site part: %v", err)
	}
	if s.Current() != nil {
		t.Fatal("a site part signed by one key took force where two are required")
	}
	// The pack both operators signed takes force.
	if _, err := s.Apply(reviewed, now); err != nil {
		t.Fatal(err)
	}
	inForce(t, s, 1)
}

// A threshold of 1 still reads a pack co-signed the earlier way, over the
// rule part only, so a host that never raised it sees no change.
func TestRuleOnlyCosignatureStillReadsAtThresholdOne(t *testing.T) {
	pubA, keyA := newKey(t)
	_, keyB := newKey(t)
	s, _ := newStore(t, "", pubA)
	old := edit(t, cosign(t, seal(t, keyA, 1, expires), keyB), func(e *pack.Envelope) { e.Cosigners[0].SiteSig = nil })
	if _, err := s.Apply(old, now); err != nil {
		t.Fatal(err)
	}
	inForce(t, s, 1)
}

// S-31: a restore merges pack states. The higher sequence and every
// retirement survive, whichever file holds them.
func TestMergeState(t *testing.T) {
	pubA, keyA := newKey(t)
	pubB, _ := newKey(t)
	dir := t.TempDir()
	oldPath, curPath := filepath.Join(dir, "old"), filepath.Join(dir, "cur")
	old, _ := newStore(t, oldPath, pubA, pubB)
	if _, err := old.Apply(seal(t, keyA, 9, expires), now); err != nil {
		t.Fatal(err)
	}
	cur, _ := newStore(t, curPath, pubA, pubB)
	if _, err := cur.Apply(seal(t, keyA, 4, expires), now); err != nil {
		t.Fatal(err)
	}
	if err := cur.RetireKey(pack.KeyID(pubB), now); err != nil {
		t.Fatal(err)
	}
	oldRaw, _ := os.ReadFile(oldPath)
	curRaw, _ := os.ReadFile(curPath)
	merged, kept, seq, err := pack.MergeState(curRaw, oldRaw, host)
	if err != nil {
		t.Fatal(err)
	}
	if kept || seq != 9 {
		t.Fatalf("kept current %v, sequence %d; want the backup's pack 9", kept, seq)
	}
	out := filepath.Join(dir, "merged")
	if err := os.WriteFile(out, merged, 0o600); err != nil {
		t.Fatal(err)
	}
	s, _ := newStore(t, out)
	inForce(t, s, 9)
	if got := s.Keys().Retired(); len(got) != 1 || got[0] != pack.KeyID(pubB) {
		t.Fatalf("retired after merge: %v", got)
	}
	if got := s.Keys().Accepted(); len(got) != 1 || got[0] != pack.KeyID(pubA) {
		t.Fatalf("accepted after merge: %v", got)
	}
	if _, _, _, err := pack.MergeState([]byte("{"), oldRaw, host); err == nil {
		t.Fatal("a broken state file was merged")
	}
}

func TestCosignRefuses(t *testing.T) {
	_, keyA := newKey(t)
	_, keyB := newKey(t)
	raw := seal(t, keyA, 1, expires)
	if _, err := signer.Cosign(keyA, raw); err == nil {
		t.Fatal("the signing key co-signed its own pack")
	}
	once := cosign(t, raw, keyB)
	if _, err := signer.Cosign(keyB, once); err == nil {
		t.Fatal("one key co-signed twice")
	}
	tampered := edit(t, raw, func(e *pack.Envelope) { e.Rule.Body = append(e.Rule.Body, ' ') })
	if _, err := signer.Cosign(keyB, tampered); err == nil {
		t.Fatal("a pack whose own signature does not verify was co-signed")
	}
	if _, err := signer.Cosign(keyB, []byte("{}")); err == nil {
		t.Fatal("an empty envelope was co-signed")
	}
	// Co-signing changes no signed byte.
	var a, b pack.Envelope
	edit(t, raw, func(e *pack.Envelope) { a = *e })
	edit(t, once, func(e *pack.Envelope) { b = *e })
	if !bytes.Equal(a.Rule.Body, b.Rule.Body) || !bytes.Equal(a.Site.Body, b.Site.Body) ||
		!bytes.Equal(a.Rule.Sig, b.Rule.Sig) || !bytes.Equal(a.Site.Sig, b.Site.Sig) || !bytes.Equal(a.Key, b.Key) {
		t.Fatal("co-signing changed a signed part")
	}
}
