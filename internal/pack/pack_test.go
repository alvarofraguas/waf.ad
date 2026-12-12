package pack_test

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	cases "web-edge-agent/internal/case"
	"web-edge-agent/internal/pack"
	"web-edge-agent/internal/pack/signer"
)

const host = "web-fixture-01"

var (
	now     = time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC)
	expires = now.Add(90 * 24 * time.Hour)
)

// newKey makes a throwaway key for one test. No signing key is stored in the
// repository or handed to the worker.
func newKey(t testing.TB) (ed25519.PublicKey, ed25519.PrivateKey) {
	t.Helper()
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return pub, key
}

func fixtureParts(t testing.TB) (pack.RulePart, pack.SitePart) {
	t.Helper()
	var rule pack.RulePart
	var site pack.SitePart
	for name, v := range map[string]any{"rule.json": &rule, "site.json": &site} {
		data, err := os.ReadFile(filepath.Join("testdata", name))
		if err != nil {
			t.Fatal(err)
		}
		if err := json.Unmarshal(data, v); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
	}
	return rule, site
}

func seal(t testing.TB, key ed25519.PrivateKey, seq uint64, exp time.Time) []byte {
	t.Helper()
	rule, site := fixtureParts(t)
	raw, err := signer.Seal(key, rule, site, seq, exp)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// edit re-encodes a pack file after changing its envelope.
func edit(t testing.TB, raw []byte, change func(*pack.Envelope)) []byte {
	t.Helper()
	var env pack.Envelope
	if err := json.Unmarshal(raw, &env); err != nil {
		t.Fatal(err)
	}
	change(&env)
	out, err := json.Marshal(env)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func newStore(t testing.TB, path string, keys ...ed25519.PublicKey) (*pack.Store, *cases.Book) {
	t.Helper()
	book := cases.NewBook()
	s, err := pack.NewStore(host, path, book, keys...)
	if err != nil {
		t.Fatal(err)
	}
	return s, book
}

// inForce fails the test unless the pack in force has this sequence number.
func inForce(t testing.TB, s *pack.Store, seq uint64) {
	t.Helper()
	cur := s.Current()
	if cur == nil || cur.Sequence != seq {
		t.Fatalf("pack in force = %+v, want sequence %d", cur, seq)
	}
	if len(cur.Rule.Patterns) != 3 || cur.Site.Arming["fixture.path-marker"] != cases.Reject {
		t.Fatalf("pack in force lost its content: %+v", cur)
	}
}

func TestSignedPackTakesForce(t *testing.T) {
	pub, key := newKey(t)
	s, book := newStore(t, "", pub)
	if s.Current() != nil {
		t.Fatal("a new store has a pack in force")
	}
	p, err := s.Apply(seal(t, key, 1, expires), now)
	if err != nil {
		t.Fatal(err)
	}
	if p.KeyID != pack.KeyID(pub) || !p.Expires.Equal(expires) || p.Site.Host != host {
		t.Fatalf("applied pack: %+v", p)
	}
	inForce(t, s, 1)
	if _, err := s.Apply(seal(t, key, 2, expires), now); err != nil {
		t.Fatal(err)
	}
	inForce(t, s, 2)
	if n := len(book.List()); n != 0 {
		t.Fatalf("a good pack opened %d cases", n)
	}
	// The caller's copy cannot change the pack in force.
	s.Current().Site.Arming["fixture.path-marker"] = cases.AlertOnly
	inForce(t, s, 2)
}

func TestRefusedPackLeavesPreviousInForce(t *testing.T) {
	pub, key := newKey(t)
	_, otherKey := newKey(t)
	good := seal(t, key, 5, expires)
	next := seal(t, key, 6, expires)
	rule, site := fixtureParts(t)
	unsignedParts, _ := json.Marshal(map[string]any{"rule": rule, "site": site})
	otherHost := site
	otherHost.Host = "web-fixture-02"
	forOther, err := signer.Seal(key, rule, otherHost, 6, expires)
	if err != nil {
		t.Fatal(err)
	}
	fromOtherPack := seal(t, key, 6, expires.Add(time.Hour))

	refused := []struct {
		name string
		raw  []byte
		want error
	}{
		{"empty", nil, pack.ErrMalformed},
		{"not json", []byte("sequence: 6"), pack.ErrMalformed},
		{"unsigned parts with no envelope", unsignedParts, pack.ErrMalformed},
		{"oversize", make([]byte, pack.MaxSize+1), pack.ErrMalformed},
		{"trailing data", append(append([]byte(nil), next...), []byte("{}")...), pack.ErrMalformed},
		{"unknown envelope field", []byte(`{"format":"wea-pack/1","approved":true}`), pack.ErrMalformed},
		{"other format", edit(t, next, func(e *pack.Envelope) { e.Format = "wea-pack/0" }), pack.ErrMalformed},
		{"signatures removed", edit(t, next, func(e *pack.Envelope) { e.Rule.Sig, e.Site.Sig = nil, nil }), pack.ErrUnsigned},
		{"rule signature removed", edit(t, next, func(e *pack.Envelope) { e.Rule.Sig = nil }), pack.ErrUnsigned},
		{"site signature removed", edit(t, next, func(e *pack.Envelope) { e.Site.Sig = nil }), pack.ErrUnsigned},
		{"key removed", edit(t, next, func(e *pack.Envelope) { e.Key = nil }), pack.ErrUnsigned},
		{"short signature", edit(t, next, func(e *pack.Envelope) { e.Rule.Sig = e.Rule.Sig[:10] }), pack.ErrBadSignature},
		{"rule body changed", edit(t, next, func(e *pack.Envelope) { e.Rule.Body[len(e.Rule.Body)/2] ^= 1 }), pack.ErrBadSignature},
		{"site body changed", edit(t, next, func(e *pack.Envelope) { e.Site.Body[len(e.Site.Body)/2] ^= 1 }), pack.ErrBadSignature},
		{"signature changed", edit(t, next, func(e *pack.Envelope) { e.Site.Sig[0] ^= 1 }), pack.ErrBadSignature},
		{"parts swapped", edit(t, next, func(e *pack.Envelope) { e.Rule, e.Site = e.Site, e.Rule }), pack.ErrBadSignature},
		{"signed by a key the host never saw", seal(t, otherKey, 6, expires), pack.ErrUnknownKey},
		{"unknown key named on our signatures", edit(t, next, func(e *pack.Envelope) { e.Key = otherKey.Public().(ed25519.PublicKey) }), pack.ErrBadSignature},
		{"site part of another pack", edit(t, next, func(e *pack.Envelope) {
			var o pack.Envelope
			json.Unmarshal(fromOtherPack, &o)
			e.Site = o.Site
		}), pack.ErrInvalid},
		{"another host's pack", forOther, pack.ErrWrongHost},
		{"same sequence", seal(t, key, 5, expires.Add(time.Hour)), pack.ErrSequence},
		{"lower sequence", seal(t, key, 4, expires), pack.ErrSequence},
	}

	s, _ := newStore(t, "", pub)
	if _, err := s.Apply(good, now); err != nil {
		t.Fatal(err)
	}
	for _, tc := range refused {
		t.Run(tc.name, func(t *testing.T) {
			if p, err := s.Apply(tc.raw, now); p != nil || !errors.Is(err, tc.want) {
				t.Fatalf("Apply = %v, %v; want refusal %v", p, err, tc.want)
			}
			inForce(t, s, 5)
		})
	}
	// After every refusal the next good pack still takes force.
	if _, err := s.Apply(next, now); err != nil {
		t.Fatal(err)
	}
	inForce(t, s, 6)
}

func TestSignedButInvalidContentIsRefused(t *testing.T) {
	pub, key := newKey(t)
	rule, site := fixtureParts(t)
	rule.Sequence, rule.Expires = 2, expires
	site.Sequence, site.Expires = 2, expires

	// signRaw signs arbitrary part bodies, as a careless or stolen key could.
	signRaw := func(ruleBody, siteBody []byte) []byte {
		out, _ := json.Marshal(pack.Envelope{
			Format: pack.Format, Key: pub,
			Rule: pack.Signed{Body: ruleBody, Sig: ed25519.Sign(key, pack.Message(pack.KindRule, ruleBody))},
			Site: pack.Signed{Body: siteBody, Sig: ed25519.Sign(key, pack.Message(pack.KindSite, siteBody))},
		})
		return out
	}
	build := func(changeRule func(*pack.RulePart), changeSite func(*pack.SitePart)) []byte {
		r, s := rule, site
		s.Arming = map[string]cases.Action{"login.abuse": cases.RejectAuth}
		if changeRule != nil {
			changeRule(&r)
		}
		ruleBody, _ := json.Marshal(r)
		s.RuleSHA256 = pack.RuleHash(ruleBody)
		if changeSite != nil {
			changeSite(&s)
		}
		siteBody, _ := json.Marshal(s)
		return signRaw(ruleBody, siteBody)
	}

	s, _ := newStore(t, "", pub)
	if _, err := s.Apply(build(nil, nil), now); err != nil {
		t.Fatalf("the unmodified hand-built pack must verify: %v", err)
	}
	rule.Sequence, site.Sequence = 3, 3

	bad := map[string][]byte{
		"action outside the catalog": build(nil, func(s *pack.SitePart) { s.Arming["login.abuse"] = "lock_outbound" }),
		"action not in this build":   build(nil, func(s *pack.SitePart) { s.Arming["login.abuse"] = cases.LockExtension }),
		"unknown release":            build(nil, func(s *pack.SitePart) { s.Releases = []cases.Release{"approved"} }),
		"sequence zero":              build(func(r *pack.RulePart) { r.Sequence = 0 }, func(s *pack.SitePart) { s.Sequence = 0 }),
		"parts disagree on sequence": build(nil, func(s *pack.SitePart) { s.Sequence = 9 }),
		"parts disagree on expiry":   build(nil, func(s *pack.SitePart) { s.Expires = expires.Add(time.Hour) }),
		"no expiry":                  build(func(r *pack.RulePart) { r.Expires = time.Time{} }, func(s *pack.SitePart) { s.Expires = time.Time{} }),
		"rule hash for another rule": build(nil, func(s *pack.SitePart) { s.RuleSHA256 = pack.RuleHash([]byte("other")) }),
		"pattern over 1 KiB": build(func(r *pack.RulePart) {
			r.Patterns = []pack.Pattern{{ID: "big", Where: "body", Match: make([]byte, pack.MaxPattern+1)}}
		}, nil),
		"empty pattern":             build(func(r *pack.RulePart) { r.Patterns = []pack.Pattern{{ID: "empty", Where: "body"}} }, nil),
		"pattern in unknown place":  build(func(r *pack.RulePart) { r.Patterns = []pack.Pattern{{ID: "p", Where: "response", Match: []byte("x")}} }, nil),
		"header pattern, no header": build(func(r *pack.RulePart) { r.Patterns = []pack.Pattern{{ID: "p", Where: "header", Match: []byte("x")}} }, nil),
		"header name of wildcards": build(func(r *pack.RulePart) {
			r.Patterns = []pack.Pattern{{ID: "p", Where: "header", Header: "**", Match: []byte("x")}}
		}, nil),
		"any-header outside headers": build(func(r *pack.RulePart) {
			r.Patterns = []pack.Pattern{{ID: "p", Where: "query", Header: "*", Match: []byte("x")}}
		}, nil),
		"repeated pattern id":        build(func(r *pack.RulePart) { r.Patterns = append(r.Patterns, r.Patterns[0]) }, nil),
		"installer not apt or dnf":   build(func(r *pack.RulePart) { r.Snapshot[0].Installer = "sh" }, nil),
		"package with a space":       build(func(r *pack.RulePart) { r.Snapshot[0].Package = "fixture-runtime other-package" }, nil),
		"package that is a flag":     build(func(r *pack.RulePart) { r.Snapshot[0].Package = "--fixture" }, nil),
		"file hash not sha256":       build(nil, func(s *pack.SitePart) { s.FileHashes = map[string]string{"/var/www/fixture/index.php": "abc"} }),
		"unknown field in rule part": signRaw([]byte(`{"sequence":3,"expires":"2027-01-01T00:00:00Z","command":"x"}`), []byte(`{}`)),
	}
	for name, raw := range bad {
		t.Run(name, func(t *testing.T) {
			if p, err := s.Apply(raw, now); p != nil || !errors.Is(err, pack.ErrInvalid) {
				t.Fatalf("Apply = %v, %v; want ErrInvalid", p, err)
			}
			if cur := s.Current(); cur == nil || cur.Sequence != 2 {
				t.Fatalf("previous pack is not in force: %+v", cur)
			}
		})
	}
}

func TestExpiredPackKeepsEnforcingAndOpensOneCase(t *testing.T) {
	pub, key := newKey(t)
	s, book := newStore(t, "", pub)
	if _, err := s.Apply(seal(t, key, 3, expires), now); err != nil {
		t.Fatal(err)
	}
	if s.CheckExpiry(expires.Add(-time.Second)) || len(book.List()) != 0 {
		t.Fatal("pack reported expired before its date")
	}
	for i := 0; i < 5; i++ {
		if !s.CheckExpiry(expires.Add(time.Duration(i) * 24 * time.Hour)) {
			t.Fatal("pack not reported expired after its date")
		}
		inForce(t, s, 3)
	}
	list := book.List()
	if len(list) != 1 {
		t.Fatalf("expiry opened %d cases, want 1", len(list))
	}
	c := list[0]
	if c.State != cases.NeedsHelp || c.Rule != pack.RuleExpired || c.Action != cases.AlertOnly {
		t.Fatalf("expiry case: %+v", c)
	}

	// The case waits for an operator; resolving it does not reopen it, and
	// the pack is still in force.
	if _, err := book.Move(c.ID, cases.Resolved, cases.CauseOperatorActed, expires.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	s.CheckExpiry(expires.Add(48 * time.Hour))
	if len(book.List()) != 1 {
		t.Fatal("expiry case was opened again")
	}
	inForce(t, s, 3)

	// An expired pack in force still refuses a pack that is not newer, and
	// still accepts the operator's next pack.
	later := expires.Add(72 * time.Hour)
	if _, err := s.Apply(seal(t, key, 3, later.Add(time.Hour)), later); !errors.Is(err, pack.ErrSequence) {
		t.Fatalf("same sequence over an expired pack: %v", err)
	}
	if _, err := s.Apply(seal(t, key, 4, later.Add(24*time.Hour)), later); err != nil {
		t.Fatal(err)
	}
	inForce(t, s, 4)
	if s.CheckExpiry(later) || len(book.List()) != 1 {
		t.Fatal("the new pack is reported expired")
	}
}

func TestPackAlreadyExpiredOnArrivalEnforcesAndOpensOneCase(t *testing.T) {
	pub, key := newKey(t)
	s, book := newStore(t, "", pub)
	if _, err := s.Apply(seal(t, key, 1, now.Add(-time.Hour)), now); err != nil {
		t.Fatalf("a host with no pack must not be left with none: %v", err)
	}
	inForce(t, s, 1)
	if list := book.List(); len(list) != 1 || list[0].State != cases.NeedsHelp {
		t.Fatalf("cases: %+v", list)
	}
}

func TestNewSigningKeyWaitsForAnOperator(t *testing.T) {
	pub, key := newKey(t)
	newPub, newPriv := newKey(t)
	newID := pack.KeyID(newPub)
	s, book := newStore(t, "", pub)
	if _, err := s.Apply(seal(t, key, 1, expires), now); err != nil {
		t.Fatal(err)
	}

	fromNewKey := seal(t, newPriv, 2, expires)
	for i := 0; i < 3; i++ {
		if _, err := s.Apply(fromNewKey, now); !errors.Is(err, pack.ErrUnknownKey) {
			t.Fatalf("pack from a new key: %v", err)
		}
		inForce(t, s, 1)
	}
	list := book.List()
	if len(list) != 1 || list[0].State != cases.NeedsHelp || list[0].Rule != pack.RuleNewKey {
		t.Fatalf("new key cases: %+v", list)
	}
	if got := s.Keys().Pending(); len(got) != 1 || got[0] != newID {
		t.Fatalf("pending keys: %v", got)
	}
	if err := s.AcceptKey(pack.KeyID(pub), now); !errors.Is(err, pack.ErrNoSuchKey) {
		t.Fatalf("accepting a key that is not waiting: %v", err)
	}

	if err := s.AcceptKey(newID, now); err != nil {
		t.Fatal(err)
	}
	if c, _ := book.Get(list[0].ID); c.State != cases.Resolved {
		t.Fatalf("key case after the button: %+v", c)
	}
	inForce(t, s, 1) // accepting a key applies nothing by itself
	if _, err := s.Apply(fromNewKey, now); err != nil {
		t.Fatal(err)
	}
	inForce(t, s, 2)

	// Until it is retired, the first key still verifies.
	if _, err := s.Apply(seal(t, key, 3, expires), now); err != nil {
		t.Fatal(err)
	}
	if err := s.RetireKey(pack.KeyID(pub), now); err != nil {
		t.Fatal(err)
	}
	inForce(t, s, 3) // the pack in force outlives its key
	if _, err := s.Apply(seal(t, key, 4, expires), now); !errors.Is(err, pack.ErrRetiredKey) {
		t.Fatalf("pack from a retired key: %v", err)
	}
	inForce(t, s, 3)
	if err := s.AcceptKey(pack.KeyID(pub), now); err == nil {
		t.Fatal("a retired key was accepted again")
	}
	if len(book.List()) != 1 {
		t.Fatalf("a retired key opened a case: %+v", book.List())
	}
}

func TestPendingKeysAreBounded(t *testing.T) {
	pub, _ := newKey(t)
	s, book := newStore(t, "", pub)
	for i := 0; i < 20; i++ {
		_, k := newKey(t)
		if _, err := s.Apply(seal(t, k, 1, expires), now); !errors.Is(err, pack.ErrUnknownKey) {
			t.Fatal(err)
		}
	}
	if p, c := len(s.Keys().Pending()), len(book.List()); p != 8 || c != 8 {
		t.Fatalf("pending keys %d, cases %d; want 8 and 8", p, c)
	}
	if s.Current() != nil {
		t.Fatal("an unknown key put a pack in force")
	}
}

func TestStateSurvivesRestart(t *testing.T) {
	pub, key := newKey(t)
	newPub, newPriv := newKey(t)
	path := filepath.Join(t.TempDir(), "pack-state.json")

	s, _ := newStore(t, path, pub)
	if _, err := s.Apply(seal(t, key, 7, expires), now); err != nil {
		t.Fatal(err)
	}
	s.Apply(seal(t, newPriv, 8, expires), now)
	if err := s.AcceptKey(pack.KeyID(newPub), now); err != nil {
		t.Fatal(err)
	}
	if err := s.RetireKey(pack.KeyID(pub), now); err != nil {
		t.Fatal(err)
	}
	if info, err := os.Stat(path); err != nil || !permIs(info.Mode(), 0o600) {
		t.Fatalf("state file: %v %v", info, err)
	}

	// Restart with the installer key on the command line again: the saved
	// state wins, so the retired key stays retired.
	s2, book2 := newStore(t, path, pub)
	inForce(t, s2, 7)
	if _, err := s2.Apply(seal(t, key, 9, expires), now); !errors.Is(err, pack.ErrRetiredKey) {
		t.Fatalf("retired key after restart: %v", err)
	}
	if _, err := s2.Apply(seal(t, newPriv, 7, expires), now); !errors.Is(err, pack.ErrSequence) {
		t.Fatalf("sequence after restart: %v", err)
	}
	if _, err := s2.Apply(seal(t, newPriv, 8, expires), now); err != nil {
		t.Fatal(err)
	}
	inForce(t, s2, 8)
	if !s2.CheckExpiry(expires) || len(book2.List()) != 1 {
		t.Fatal("expiry is not checked after a restart")
	}

	// A damaged state file is an error, never a silent start with no pack.
	if err := os.WriteFile(path, []byte(`{"keys":{},"pack":"AAAA"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := pack.NewStore(host, path, cases.NewBook(), pub); err == nil {
		t.Fatal("a damaged state file was accepted")
	}
}

func TestPackThatCannotBeSavedDoesNotTakeForce(t *testing.T) {
	pub, key := newKey(t)
	dir := t.TempDir()
	path := filepath.Join(dir, "state", "pack-state.json")
	if err := os.Mkdir(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	s, _ := newStore(t, path, pub)
	if _, err := s.Apply(seal(t, key, 1, expires), now); err != nil {
		t.Fatal(err)
	}
	if err := os.RemoveAll(filepath.Dir(path)); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Apply(seal(t, key, 2, expires), now); err == nil {
		t.Fatal("a pack that could not be saved took force")
	}
	inForce(t, s, 1)
}

func TestOpenChecksTheKeyringOnly(t *testing.T) {
	pub, key := newKey(t)
	raw := seal(t, key, 1, expires)
	empty, _ := pack.NewKeyring()
	if _, err := pack.Open(raw, empty, host); !errors.Is(err, pack.ErrUnknownKey) {
		t.Fatalf("empty keyring: %v", err)
	}
	if len(empty.Pending()) != 0 {
		t.Fatal("Open changed the keyring")
	}
	keys, _ := pack.NewKeyring(pub)
	if _, err := pack.Open(raw, keys, host); err != nil {
		t.Fatal(err)
	}
	if _, err := pack.NewKeyring(pub[:8]); !errors.Is(err, pack.ErrBadKey) {
		t.Fatalf("short key: %v", err)
	}
}
