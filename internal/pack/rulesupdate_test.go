package pack_test

import (
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"web-edge-agent/internal/pack"
)

// sealRules signs a rules update the way packsign does, with a throwaway
// key of the test.
func sealRules(t testing.TB, key ed25519.PrivateKey, u pack.RulesUpdate) []byte {
	t.Helper()
	body, err := json.Marshal(u)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(pack.RulesEnvelope{Format: pack.RulesFormat, Body: body, Sig: ed25519.Sign(key, pack.RulesMessage(body))})
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func fixtureUpdate(seq uint64) pack.RulesUpdate {
	return pack.RulesUpdate{Sequence: seq, Issued: now, Patterns: []pack.Pattern{
		{ID: "fixture.one-query", Where: "query", Match: []byte("fixture-one")},
		{ID: "fixture.two-body", Where: "body", Match: []byte("fixture-two")},
	}}
}

func TestOpenRules(t *testing.T) {
	pub, key := newKey(t)
	other, stranger := newKey(t)
	raw := sealRules(t, key, fixtureUpdate(3))
	u, err := pack.OpenRules(raw, other, pub)
	if err != nil || u.Sequence != 3 || len(u.Patterns) != 2 || !u.Issued.Equal(now) {
		t.Fatalf("OpenRules = %+v, %v", u, err)
	}
	for name, bad := range map[string][]byte{
		"another key":  sealRules(t, stranger, fixtureUpdate(3)),
		"changed body": []byte(strings.Replace(string(raw), `"body":"`, `"body":"IAAA`, 1)),
	} {
		if _, err := pack.OpenRules(bad, pub); !errors.Is(err, pack.ErrRulesKey) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if _, err := pack.OpenRules(raw); !errors.Is(err, pack.ErrRulesKey) {
		t.Errorf("no key: %v", err)
	}
	var env pack.RulesEnvelope
	if err := json.Unmarshal(raw, &env); err != nil {
		t.Fatal(err)
	}
	env.Format = "wea-rules/2"
	wrong, _ := json.Marshal(env)
	for name, bad := range map[string][]byte{
		"empty":          nil,
		"too large":      make([]byte, pack.MaxRulesSize+1),
		"not JSON":       []byte("fixture"),
		"another format": wrong,
		"unknown field":  []byte(strings.Replace(string(raw), `{"format"`, `{"extra":1,"format"`, 1)),
	} {
		if _, err := pack.OpenRules(bad, pub); !errors.Is(err, pack.ErrMalformed) {
			t.Errorf("%s: %v", name, err)
		}
	}
	// Signed, and not a list of patterns a rule part could hold.
	for name, change := range map[string]func(*pack.RulesUpdate){
		"no patterns":                 func(u *pack.RulesUpdate) { u.Patterns = nil },
		"no date":                     func(u *pack.RulesUpdate) { u.Issued = time.Time{} },
		"a place that does not exist": func(u *pack.RulesUpdate) { u.Patterns[0].Where = "elsewhere" },
		"one id twice":                func(u *pack.RulesUpdate) { u.Patterns[1].ID = u.Patterns[0].ID },
		"nothing to match":            func(u *pack.RulesUpdate) { u.Patterns[0].Match = nil },
	} {
		u := fixtureUpdate(4)
		change(&u)
		if _, err := pack.OpenRules(sealRules(t, key, u), pub); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestWithRules(t *testing.T) {
	rule, site := fixtureParts(t)
	p := &pack.Pack{Rule: rule, Site: site}
	before := len(p.Rule.Patterns)
	if before == 0 {
		t.Fatal("the fixture has no pattern")
	}
	first := p.Rule.Patterns[0]
	u := fixtureUpdate(5)
	u.Patterns = append(u.Patterns, pack.Pattern{ID: first.ID, Where: first.Where, Header: first.Header, Match: []byte("fixture-replaced")})
	with, ids := pack.WithRules(p, &u)
	if len(ids) != 3 || len(with.Rule.Patterns) != before+2 {
		t.Fatalf("ids %v, %d patterns from %d", ids, len(with.Rule.Patterns), before)
	}
	if string(with.Rule.Patterns[0].Match) != "fixture-replaced" || with.Rule.Patterns[before].ID != "fixture.one-query" {
		t.Fatalf("laid over: %+v ... %+v", with.Rule.Patterns[0], with.Rule.Patterns[before])
	}
	if len(p.Rule.Patterns) != before || string(p.Rule.Patterns[0].Match) != string(first.Match) {
		t.Fatal("the pack was changed")
	}
	if fresh := pack.NewRules(p, &u); len(fresh) != 3 {
		t.Fatalf("new to the pack: %v", fresh)
	}
	if fresh := pack.NewRules(with, &u); len(fresh) != 0 {
		t.Fatalf("new to a pack that has them: %v", fresh)
	}
	if same, ids := pack.WithRules(p, nil); same != p || ids != nil {
		t.Fatal("no update is the pack itself")
	}
}
