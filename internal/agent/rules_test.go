package agent

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"web-edge-agent/internal/agent/wire"
	cases "web-edge-agent/internal/case"
	"web-edge-agent/internal/frontdoor"
	"web-edge-agent/internal/pack"
)

// rulesKey installs a throwaway rules key in the agent's directory.
func rulesKey(t *testing.T, dir string) ed25519.PrivateKey {
	t.Helper()
	return keyFile(t, dir, FileRulesKey)
}

// keyFile writes the public half of a throwaway key as name in dir.
func keyFile(t *testing.T, dir, name string) ed25519.PrivateKey {
	t.Helper()
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, name), pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}), 0o644); err != nil {
		t.Fatal(err)
	}
	return key
}

// rulesFile is a rules update signed the way packsign signs one.
func rulesFile(t *testing.T, key ed25519.PrivateKey, seq uint64) []byte {
	t.Helper()
	body, err := json.Marshal(pack.RulesUpdate{Sequence: seq, Issued: t0, Patterns: []pack.Pattern{
		{ID: "fixture.rules-one-query", Where: "query", Match: []byte("fixture-rules-one")},
	}})
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(pack.RulesEnvelope{Format: pack.RulesFormat, Body: body, Sig: ed25519.Sign(key, pack.RulesMessage(body))})
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func rulesCases(a *Agent) []cases.Case {
	var out []cases.Case
	for _, c := range a.Book().List() {
		if c.Rule == RuleRulesUpdate {
			out = append(out, c)
		}
	}
	return out
}

// rulesAsked returns the questions about rules the agent sent.
func rulesAsked(t *testing.T, link *captured) []wire.RulesGet {
	t.Helper()
	var out []wire.RulesGet
	for _, m := range link.messages(t) {
		if q, ok := m.(wire.RulesGet); ok {
			out = append(out, q)
		}
	}
	return out
}

func answer(id uint64, file []byte) wire.RulesGot {
	m := wire.RulesGot{Type: wire.TypeRulesGot, V: wire.Version, ID: id}
	if len(file) > 0 {
		m.Read, m.Data = true, base64.StdEncoding.EncodeToString(file)
	}
	return m
}

// The agent asks once a day, verifies what comes back with the rules key,
// puts a newer update in force and hands it to the front door.
func TestRulesUpdateAskedVerifiedAndPlaced(t *testing.T) {
	u := newUpdates(t, nil)
	a := u.a
	link := &captured{}
	connect(t, a, link, t0)
	a.pollRules(ctxb, t0)
	if len(rulesAsked(t, link)) != 0 {
		t.Fatal("a host with no rules key asked for an update")
	}
	key := rulesKey(t, u.dir)
	a.pollRules(ctxb, t0)
	q := rulesAsked(t, link)
	if len(q) != 1 || q[0].Have != 0 {
		t.Fatalf("asked: %+v", q)
	}
	a.pollRules(ctxb, t0.Add(time.Minute))
	if len(rulesAsked(t, link)) != 1 {
		t.Fatal("asked again while the first question was open")
	}
	raw := rulesFile(t, key, 3)
	a.handleRulesGot(ctxb, answer(q[0].ID, raw), t0.Add(2*time.Minute))
	if a.st.Rules.Sequence != 3 {
		t.Fatalf("sequence %d", a.st.Rules.Sequence)
	}
	state := filepath.Dir(a.cfg.Sites[0].HitQueue)
	for _, name := range []string{frontdoor.FileRules, frontdoor.FileRulesKey} {
		if _, err := os.Stat(filepath.Join(state, name)); err != nil {
			t.Fatalf("the front door was not handed %s: %v", name, err)
		}
	}
	got := rulesCases(a)
	if len(got) != 1 || got[0].Action != cases.AlertOnly || !strings.Contains(got[0].Reason, "Rules update 3") ||
		!strings.Contains(got[0].Reason, "fixture.rules-one-query") {
		t.Fatalf("cases: %+v", got)
	}
	if in, err := RulesInForce(u.dir); err != nil || in == nil || in.Sequence != 3 {
		t.Fatalf("RulesInForce = %+v, %v", in, err)
	}

	// Not before a day has gone by, and then with the sequence it has.
	a.pollRules(ctxb, t0.Add(23*time.Hour))
	if len(rulesAsked(t, link)) != 1 {
		t.Fatal("asked again inside the day")
	}
	a.pollRules(ctxb, t0.Add(25*time.Hour))
	q = rulesAsked(t, link)
	if len(q) != 2 || q[1].Have != 3 {
		t.Fatalf("asked: %+v", q)
	}
	// The same file again changes nothing and says nothing.
	a.handleRulesGot(ctxb, answer(q[1].ID, raw), t0.Add(25*time.Hour))
	if len(rulesCases(a)) != 1 || a.st.Rules.Sequence != 3 {
		t.Fatalf("after the same file: %d cases, sequence %d", len(rulesCases(a)), a.st.Rules.Sequence)
	}
	// An answer to a question that was not asked is dropped.
	a.handleRulesGot(ctxb, answer(q[1].ID+7, rulesFile(t, key, 9)), t0.Add(26*time.Hour))
	if a.st.Rules.Sequence != 3 {
		t.Fatal("an answer nobody asked for was taken")
	}
}

// A file that is older, signed by another key or not a rules update is
// refused in one case, and the update in force stays.
func TestRulesUpdateRefused(t *testing.T) {
	u := newUpdates(t, nil)
	a := u.a
	key := rulesKey(t, u.dir)
	_, stranger, _ := ed25519.GenerateKey(rand.Reader)
	a.takeRules(ctxb, rulesFile(t, key, 5), "a fixture", t0)
	if a.st.Rules.Sequence != 5 || len(rulesCases(a)) != 1 {
		t.Fatalf("sequence %d, %d cases", a.st.Rules.Sequence, len(rulesCases(a)))
	}
	n := 1
	for name, bad := range map[string][]byte{
		"older":       rulesFile(t, key, 4),
		"another key": rulesFile(t, stranger, 9),
		"not a file":  []byte("fixture"),
	} {
		for i := 0; i < 2; i++ {
			a.takeRules(ctxb, bad, "a fixture", t0.Add(time.Minute))
		}
		n++
		got := rulesCases(a)
		if len(got) != n || a.st.Rules.Sequence != 5 {
			t.Fatalf("%s: %d cases, sequence %d", name, len(got), a.st.Rules.Sequence)
		}
	}
	for _, c := range rulesCases(a)[1:] {
		if !strings.Contains(c.Reason, "was refused and nothing was changed") {
			t.Fatalf("case: %+v", c)
		}
	}
}

// "agent rules FILE" verifies a file and leaves it for the running agent.
func TestRulesUpdateOfferedOnTheHost(t *testing.T) {
	u := newUpdates(t, nil)
	if _, err := OfferRules(u.dir, []byte("fixture")); err != ErrNoRulesKey {
		t.Fatalf("no key: %v", err)
	}
	if in, err := RulesInForce(u.dir); err != ErrNoRulesKey || in != nil {
		t.Fatalf("no key: %+v, %v", in, err)
	}
	key := rulesKey(t, u.dir)
	_, stranger, _ := ed25519.GenerateKey(rand.Reader)
	if _, err := OfferRules(u.dir, rulesFile(t, stranger, 2)); err == nil {
		t.Fatal("a file signed by another key was offered")
	}
	if in, err := RulesInForce(u.dir); err != nil || in != nil {
		t.Fatalf("before any update: %+v, %v", in, err)
	}
	if up, err := OfferRules(u.dir, rulesFile(t, key, 2)); err != nil || up.Sequence != 2 {
		t.Fatalf("OfferRules = %+v, %v", up, err)
	}
	u.a.pollRules(ctxb, t0)
	if u.a.st.Rules.Sequence != 2 {
		t.Fatalf("sequence %d", u.a.st.Rules.Sequence)
	}
	if _, err := os.Stat(filepath.Join(u.dir, FileRulesOffered)); !os.IsNotExist(err) {
		t.Fatalf("the offered file was left: %v", err)
	}
}

// rule-updates 0 turns the updates off.
func TestRulesUpdateTurnedOff(t *testing.T) {
	u := newUpdates(t, func(_ *pack.RulePart, site *pack.SitePart) {
		site.Thresholds = map[string]uint64{ThresholdRuleUpdates: 0}
	})
	key := rulesKey(t, u.dir)
	link := &captured{}
	connect(t, u.a, link, t0)
	if _, err := OfferRules(u.dir, rulesFile(t, key, 2)); err != nil {
		t.Fatal(err)
	}
	u.a.pollRules(ctxb, t0)
	if len(rulesAsked(t, link)) != 0 || u.a.st.Rules.Sequence != 0 {
		t.Fatalf("asked %d, sequence %d", len(rulesAsked(t, link)), u.a.st.Rules.Sequence)
	}
}
