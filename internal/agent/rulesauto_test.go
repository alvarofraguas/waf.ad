package agent

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	cases "web-edge-agent/internal/case"
	"web-edge-agent/internal/frontdoor"
	"web-edge-agent/internal/pack"
)

// autoPatterns returns n fixture patterns numbered from first.
func autoPatterns(first, n int) []pack.Pattern {
	out := make([]pack.Pattern, 0, n)
	for i := first; i < first+n; i++ {
		out = append(out, pack.Pattern{ID: fmt.Sprintf("fixture.auto-%d-query", i), Where: "query", Match: []byte(fmt.Sprintf("fixture-auto-%d", i))})
	}
	return out
}

// autoFile is an automated rules update signed the way packsign signs one.
func autoFile(t *testing.T, key ed25519.PrivateKey, u pack.AutoRules) []byte {
	t.Helper()
	if u.Issued.IsZero() {
		u.Issued = t0
	}
	body, err := json.Marshal(u)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(pack.RulesEnvelope{Format: pack.AutoRulesFormat, Body: body, Sig: ed25519.Sign(key, pack.AutoRulesMessage(body))})
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// rawAutoFile signs a body as it is written, for what the type cannot say.
func rawAutoFile(t *testing.T, key ed25519.PrivateKey, body string) []byte {
	t.Helper()
	raw, err := json.Marshal(pack.RulesEnvelope{Format: pack.AutoRulesFormat, Body: []byte(body), Sig: ed25519.Sign(key, pack.AutoRulesMessage([]byte(body)))})
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// A host with the automation key asks for the automated update beside the
// release one, each with its own sequence, and hands both to the front door.
func TestAutoRulesAskedVerifiedAndPlaced(t *testing.T) {
	u := newUpdates(t, nil)
	a := u.a
	link := &captured{}
	connect(t, a, link, t0)
	rkey := rulesKey(t, u.dir)
	a.pollRules(ctxb, t0)
	if q := rulesAsked(t, link); len(q) != 1 || q[0].Auto {
		t.Fatalf("a host with no automation key asked: %+v", q)
	}
	akey := keyFile(t, u.dir, FileAutoRulesKey)
	a.pollRules(ctxb, t0.Add(time.Second))
	q := rulesAsked(t, link)
	if len(q) != 2 || !q[1].Auto || q[1].Have != 0 || q[1].ID == q[0].ID {
		t.Fatalf("asked: %+v", q)
	}
	// Each answer goes to the question it answers.
	a.handleRulesGot(ctxb, answer(q[1].ID, autoFile(t, akey, pack.AutoRules{Sequence: 40, Patterns: autoPatterns(0, 3)})), t0.Add(time.Minute))
	a.handleRulesGot(ctxb, answer(q[0].ID, rulesFile(t, rkey, 3)), t0.Add(time.Minute))
	if a.st.Rules.Sequence != 3 || a.st.RulesAuto.Sequence != 40 {
		t.Fatalf("sequences: release %d, automated %d", a.st.Rules.Sequence, a.st.RulesAuto.Sequence)
	}
	state := filepath.Dir(a.cfg.Sites[0].HitQueue)
	for _, name := range []string{frontdoor.FileRules, frontdoor.FileRulesKey, frontdoor.FileAutoRules, frontdoor.FileAutoRulesKey} {
		if _, err := os.Stat(filepath.Join(state, name)); err != nil {
			t.Fatalf("the front door was not handed %s: %v", name, err)
		}
	}
	var took []cases.Case
	for _, c := range rulesCases(a) {
		if strings.Contains(c.Reason, "Automated rules update 40") {
			took = append(took, c)
		}
	}
	if len(took) != 1 || took[0].Action != cases.AlertOnly || !strings.Contains(took[0].Reason, "3 patterns, 3 of them new, 0 withdrawn") ||
		!strings.Contains(took[0].Reason, "starts in observe") {
		t.Fatalf("cases: %+v", rulesCases(a))
	}
	if in, err := AutoRulesInForce(u.dir); err != nil || in == nil || in.Sequence != 40 {
		t.Fatalf("AutoRulesInForce = %+v, %v", in, err)
	}
	// The release-key update is what it was: one file is not the other.
	if in, err := RulesInForce(u.dir); err != nil || in == nil || in.Sequence != 3 || len(in.Patterns) != 1 {
		t.Fatalf("RulesInForce = %+v, %v", in, err)
	}

	// A day later both are asked for again, each with its own number.
	a.pollRules(ctxb, t0.Add(25*time.Hour))
	q = rulesAsked(t, link)
	if len(q) != 4 {
		t.Fatalf("asked: %+v", q)
	}
	for _, m := range q[2:] {
		if want := map[bool]uint64{false: 3, true: 40}[m.Auto]; m.Have != want {
			t.Fatalf("asked with %d, want %d: %+v", m.Have, want, m)
		}
	}
}

// What the host accepts from the automation key. Everything else in a file
// has the whole file refused in one case, and nothing changes.
func TestAutoRulesWhatTheHostAccepts(t *testing.T) {
	_, stranger, _ := ed25519.GenerateKey(rand.Reader)
	day := 24 * time.Hour
	// The update in force: ten patterns.
	first := pack.AutoRules{Sequence: 5, Patterns: autoPatterns(0, 10)}
	changed := autoPatterns(0, 10)
	changed[4].Match = []byte("fixture-other")
	type file func(t *testing.T, key ed25519.PrivateKey, rkey ed25519.PrivateKey, pk *pack.Pack) []byte
	sealed := func(u pack.AutoRules) file {
		return func(t *testing.T, key, _ ed25519.PrivateKey, _ *pack.Pack) []byte { return autoFile(t, key, u) }
	}
	for name, c := range map[string]struct {
		file file
		ok   bool
	}{
		"fifty more patterns":    {sealed(pack.AutoRules{Sequence: 6, Issued: t0.Add(day), Patterns: autoPatterns(0, 10+pack.MaxAutoNew)}), true},
		"fifty-one more":         {sealed(pack.AutoRules{Sequence: 6, Issued: t0.Add(day), Patterns: autoPatterns(0, 11+pack.MaxAutoNew)}), false},
		"a pattern withdrawn":    {sealed(pack.AutoRules{Sequence: 6, Issued: t0.Add(day), Patterns: autoPatterns(0, 9), Withdrawn: []string{"fixture.auto-9-query"}}), true},
		"a pattern dropped":      {sealed(pack.AutoRules{Sequence: 6, Issued: t0.Add(day), Patterns: autoPatterns(0, 9)}), false},
		"a pattern changed":      {sealed(pack.AutoRules{Sequence: 6, Issued: t0.Add(day), Patterns: changed}), false},
		"more than it may carry": {sealed(pack.AutoRules{Sequence: 6, Issued: t0.Add(day), Patterns: autoPatterns(0, pack.MaxAutoPatterns+1)}), false},
		"dated a month ahead":    {sealed(pack.AutoRules{Sequence: 6, Issued: t0.Add(30 * day), Patterns: autoPatterns(0, 10)}), false},
		"an older sequence":      {sealed(pack.AutoRules{Sequence: 4, Issued: t0.Add(day), Patterns: autoPatterns(0, 10)}), false},
		"another key": {func(t *testing.T, _, _ ed25519.PrivateKey, _ *pack.Pack) []byte {
			return autoFile(t, stranger, pack.AutoRules{Sequence: 6, Issued: t0.Add(day), Patterns: autoPatterns(0, 10)})
		}, false},
		"the release key": {func(t *testing.T, _, rkey ed25519.PrivateKey, _ *pack.Pack) []byte {
			return autoFile(t, rkey, pack.AutoRules{Sequence: 6, Issued: t0.Add(day), Patterns: autoPatterns(0, 10)})
		}, false},
		"a release update signed with the automation key": {func(t *testing.T, key, _ ed25519.PrivateKey, _ *pack.Pack) []byte {
			return rulesFile(t, key, 6)
		}, false},
		"a threshold beside the patterns": {func(t *testing.T, key, _ ed25519.PrivateKey, _ *pack.Pack) []byte {
			return rawAutoFile(t, key, `{"sequence":6,"issued":"2026-12-07T09:00:00Z","patterns":[{"id":"fixture.auto-0-query","where":"query","match":"Zml4dHVyZS1hdXRvLTA="}],"thresholds":{"rule-updates":0}}`)
		}, false},
		"an action on a pattern": {func(t *testing.T, key, _ ed25519.PrivateKey, _ *pack.Pack) []byte {
			return rawAutoFile(t, key, `{"sequence":6,"issued":"2026-12-07T09:00:00Z","patterns":[{"id":"fixture.auto-0-query","where":"query","match":"Zml4dHVyZS1hdXRvLTA=","action":"reject"}]}`)
		}, false},
		"a pack pattern with other bytes": {func(t *testing.T, key, _ ed25519.PrivateKey, pk *pack.Pack) []byte {
			own := pk.Rule.Patterns[0]
			own.Match = []byte("fixture-not-the-pack")
			return autoFile(t, key, pack.AutoRules{Sequence: 6, Issued: t0.Add(day), Patterns: append(autoPatterns(0, 10), own)})
		}, false},
		"a pack pattern as it is": {func(t *testing.T, key, _ ed25519.PrivateKey, pk *pack.Pack) []byte {
			return autoFile(t, key, pack.AutoRules{Sequence: 6, Issued: t0.Add(day), Patterns: append(autoPatterns(0, 10), pk.Rule.Patterns[0])})
		}, true},
		"a pattern of the release update with other bytes": {func(t *testing.T, key, _ ed25519.PrivateKey, _ *pack.Pack) []byte {
			return autoFile(t, key, pack.AutoRules{Sequence: 6, Issued: t0.Add(day), Patterns: append(autoPatterns(0, 10),
				pack.Pattern{ID: "fixture.rules-one-query", Where: "query", Match: []byte("fixture-not-the-release")})})
		}, false},
		"a pack pattern named as withdrawn": {func(t *testing.T, key, _ ed25519.PrivateKey, pk *pack.Pack) []byte {
			return autoFile(t, key, pack.AutoRules{Sequence: 6, Issued: t0.Add(day), Patterns: autoPatterns(0, 10),
				Withdrawn: []string{pk.Rule.Patterns[0].ID, "fixture.rules-one-query"}})
		}, true},
	} {
		t.Run(name, func(t *testing.T) {
			u := newUpdates(t, nil)
			a := u.a
			rkey := rulesKey(t, u.dir)
			key := keyFile(t, u.dir, FileAutoRulesKey)
			a.takeRules(ctxb, rulesFile(t, rkey, 2), "a fixture", t0)
			a.takeAutoRules(ctxb, autoFile(t, key, first), "a fixture", t0)
			if a.st.RulesAuto.Sequence != 5 {
				t.Fatalf("the first update was not taken: %+v", rulesCases(a))
			}
			before, _ := os.ReadFile(filepath.Join(u.dir, FileAutoRulesUpdate))
			pk := a.store.Current()
			if len(pk.Rule.Patterns) == 0 {
				t.Fatal("the fixture pack has no pattern")
			}
			own := pk.Rule.Patterns[0]
			raw := c.file(t, key, rkey, pk)
			n := len(rulesCases(a))
			for i := 0; i < 2; i++ {
				a.takeAutoRules(ctxb, raw, "a fixture", t0.Add(day))
			}
			got := rulesCases(a)
			if len(got) != n+1 {
				t.Fatalf("%d cases for one file", len(got)-n)
			}
			last := got[len(got)-1]
			after, _ := os.ReadFile(filepath.Join(u.dir, FileAutoRulesUpdate))
			if c.ok {
				if a.st.RulesAuto.Sequence != 6 || !strings.Contains(last.Reason, "took force") || !bytes.Equal(after, raw) {
					t.Fatalf("not taken: sequence %d, case %q", a.st.RulesAuto.Sequence, last.Reason)
				}
			} else if a.st.RulesAuto.Sequence != 5 || !strings.Contains(last.Reason, "was refused and nothing was changed") || !bytes.Equal(after, before) {
				t.Fatalf("not refused whole: sequence %d, case %q", a.st.RulesAuto.Sequence, last.Reason)
			}
			// Whatever the file said: the pack's pattern and the
			// release-key update are what they were.
			if now := a.store.Current().Rule.Patterns[0]; now.ID != own.ID || !bytes.Equal(now.Match, own.Match) {
				t.Fatal("a pack pattern changed")
			}
			if in, err := RulesInForce(u.dir); err != nil || in == nil || in.Sequence != 2 || string(in.Patterns[0].Match) != "fixture-rules-one" {
				t.Fatalf("the release-key update changed: %+v, %v", in, err)
			}
		})
	}
}

// The first automated update a host sees stands by itself, up to what one
// may carry; a host that was away takes the days it missed and no more.
func TestAutoRulesFirstAndAfterDaysAway(t *testing.T) {
	u := newUpdates(t, nil)
	a := u.a
	key := keyFile(t, u.dir, FileAutoRulesKey)
	a.takeAutoRules(ctxb, autoFile(t, key, pack.AutoRules{Sequence: 1, Patterns: autoPatterns(0, 400)}), "a fixture", t0)
	if a.st.RulesAuto.Sequence != 1 {
		t.Fatalf("the first update: %+v", rulesCases(a))
	}
	week := 7 * 24 * time.Hour
	a.takeAutoRules(ctxb, autoFile(t, key, pack.AutoRules{Sequence: 9, Issued: t0.Add(week), Patterns: autoPatterns(0, 401+7*pack.MaxAutoNew)}), "a fixture", t0.Add(week))
	if a.st.RulesAuto.Sequence != 1 {
		t.Fatal("more than a week's patterns after a week away")
	}
	a.takeAutoRules(ctxb, autoFile(t, key, pack.AutoRules{Sequence: 9, Issued: t0.Add(week), Patterns: autoPatterns(0, 400+7*pack.MaxAutoNew)}), "a fixture", t0.Add(week))
	if a.st.RulesAuto.Sequence != 9 {
		t.Fatalf("a week's patterns after a week away: %+v", rulesCases(a))
	}
}

// "agent rules FILE" takes either kind, each verified with its own key;
// rule-updates 0 turns both off; a host with no automation key takes none.
func TestAutoRulesOfferedAndTurnedOff(t *testing.T) {
	u := newUpdates(t, nil)
	rkey := rulesKey(t, u.dir)
	file := func(key ed25519.PrivateKey) []byte {
		return autoFile(t, key, pack.AutoRules{Sequence: 2, Patterns: autoPatterns(0, 2)})
	}
	if !IsAutoRules(file(rkey)) || IsAutoRules(rulesFile(t, rkey, 2)) || IsAutoRules([]byte("fixture")) {
		t.Fatal("the kind of a file")
	}
	if _, err := OfferAutoRules(u.dir, file(rkey)); err != ErrNoAutoRulesKey {
		t.Fatalf("no automation key: %v", err)
	}
	// Without the key a file left by hand is not taken either.
	if err := os.WriteFile(filepath.Join(u.dir, FileAutoRulesOffered), file(rkey), 0o600); err != nil {
		t.Fatal(err)
	}
	u.a.pollRules(ctxb, t0)
	if u.a.st.RulesAuto.Sequence != 0 {
		t.Fatal("a host with no automation key took an automated update")
	}
	os.Remove(filepath.Join(u.dir, FileAutoRulesOffered))

	key := keyFile(t, u.dir, FileAutoRulesKey)
	if _, err := OfferAutoRules(u.dir, file(rkey)); err == nil {
		t.Fatal("a file signed with the release key was offered as an automated update")
	}
	if up, err := OfferAutoRules(u.dir, file(key)); err != nil || up.Sequence != 2 {
		t.Fatalf("OfferAutoRules = %+v, %v", up, err)
	}
	u.a.pollRules(ctxb, t0)
	if u.a.st.RulesAuto.Sequence != 2 || u.a.st.Rules.Sequence != 0 {
		t.Fatalf("sequences: automated %d, release %d", u.a.st.RulesAuto.Sequence, u.a.st.Rules.Sequence)
	}

	off := newUpdates(t, func(_ *pack.RulePart, site *pack.SitePart) {
		site.Thresholds = map[string]uint64{ThresholdRuleUpdates: 0}
	})
	okey := keyFile(t, off.dir, FileAutoRulesKey)
	rulesKey(t, off.dir)
	link := &captured{}
	connect(t, off.a, link, t0)
	if _, err := OfferAutoRules(off.dir, file(okey)); err != nil {
		t.Fatal(err)
	}
	off.a.pollRules(ctxb, t0)
	if len(rulesAsked(t, link)) != 0 || off.a.st.RulesAuto.Sequence != 0 {
		t.Fatalf("rule-updates 0: asked %d, sequence %d", len(rulesAsked(t, link)), off.a.st.RulesAuto.Sequence)
	}
}

// probationFile writes what a front door keeps about automated patterns.
func probationFile(t *testing.T, dir string, seq uint64, patterns map[string]*frontdoor.ProbationPattern) {
	t.Helper()
	data, err := json.Marshal(frontdoor.ProbationRecord{Schema: 1, Sequence: seq, Patterns: patterns})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, frontdoor.FileProbation), data, 0o600); err != nil {
		t.Fatal(err)
	}
}

// The agent reads the states from the front door: the counts "agent status"
// and "agent rules" print, one case per held pattern, and the daily counts
// the telemetry sender will ask for.
func TestAutoRulesStatesAndDailyCounts(t *testing.T) {
	u := newUpdates(t, nil)
	a := u.a
	key := keyFile(t, u.dir, FileAutoRulesKey)
	a.takeAutoRules(ctxb, autoFile(t, key, pack.AutoRules{Sequence: 7, Patterns: autoPatterns(0, 4)}), "a fixture", t0)
	if a.AutoRuleHits("2026-12-06") != nil {
		t.Fatal("counts before any front door wrote its record")
	}
	state := filepath.Dir(a.cfg.Sites[0].HitQueue)
	probationFile(t, state, 7, map[string]*frontdoor.ProbationPattern{
		"fixture.auto-0-query": {State: frontdoor.ProbationObserve, Since: t0, Matched: 3, Days: map[string]uint64{"2026-12-06": 2, "2026-12-07": 1}},
		"fixture.auto-1-query": {State: frontdoor.ProbationRefuse, Since: t0, Matched: 12, Days: map[string]uint64{"2026-12-06": 12}},
		"fixture.auto-2-query": {State: frontdoor.ProbationHeld, Since: t0, Matched: 1, Days: map[string]uint64{"2026-12-07": 1}},
		"fixture.auto-3-query": {State: frontdoor.ProbationRefuse, Since: t0},
	})
	got := a.AutoRuleHits("2026-12-06")
	want := []AutoRuleHits{
		{"fixture.auto-0-query", "observe", 2}, {"fixture.auto-1-query", "refuse", 12},
		{"fixture.auto-2-query", "held", 0}, {"fixture.auto-3-query", "refuse", 0},
	}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Fatalf("AutoRuleHits = %+v", got)
	}

	n := len(rulesCases(a))
	for i := 0; i < 2; i++ {
		a.pollProbation(t0.Add(time.Hour))
	}
	if st := a.autoRules; st == nil || st.Sequence != 7 || st.Observe != 1 || st.Refuse != 2 || st.Held != 1 {
		t.Fatalf("status: %+v", st)
	}
	held := rulesCases(a)[n:]
	if len(held) != 1 || held[0].Action != cases.AlertOnly || !strings.Contains(held[0].Reason, "fixture.auto-2-query") || !strings.Contains(held[0].Reason, "held on this host") {
		t.Fatalf("cases for a held pattern: %+v", held)
	}
	if run := a.runStatus(t0.Add(time.Hour)); run.AutoRules == nil || run.AutoRules.String() != "1 in observe, 2 in refuse, 1 held" {
		t.Fatalf("run status: %+v", run.AutoRules)
	}

	// Two front doors: a pattern counts once, hits add up, and the state
	// is the one furthest from refuse.
	other := &frontdoor.ProbationRecord{Patterns: map[string]*frontdoor.ProbationPattern{
		"fixture.auto-1-query": {State: frontdoor.ProbationObserve, Days: map[string]uint64{"2026-12-06": 5}},
		"fixture.auto-3-query": {State: frontdoor.ProbationHeld},
	}}
	first, err := frontdoor.ReadProbation(state)
	if err != nil {
		t.Fatal(err)
	}
	both := autoRuleHits([]*frontdoor.ProbationRecord{first, other}, "2026-12-06")
	if fmt.Sprint(both[1]) != fmt.Sprint(AutoRuleHits{"fixture.auto-1-query", "observe", 17}) || both[3].State != "held" || len(both) != 4 {
		t.Fatalf("two front doors: %+v", both)
	}
}

// "agent rules" and "agent status" print the automated update beside the
// release one.
func TestAutoRulesPrinted(t *testing.T) {
	u := newUpdates(t, nil)
	a := u.a
	rkey := rulesKey(t, u.dir)
	var out bytes.Buffer
	if err := PrintRules(u.dir, &out); err != nil || out.String() != "no rules update is in force\n" {
		t.Fatalf("no automation key: %q, %v", out.String(), err)
	}
	key := keyFile(t, u.dir, FileAutoRulesKey)
	out.Reset()
	if err := PrintRules(u.dir, &out); err != nil || out.String() != "no rules update is in force\nno automated rules update is in force\n" {
		t.Fatalf("nothing in force: %q, %v", out.String(), err)
	}
	a.takeRules(ctxb, rulesFile(t, rkey, 3), "a fixture", t0)
	a.takeAutoRules(ctxb, autoFile(t, key, pack.AutoRules{Sequence: 7, Patterns: autoPatterns(0, 2)}), "a fixture", t0)
	probationFile(t, filepath.Dir(a.cfg.Sites[0].HitQueue), 7, map[string]*frontdoor.ProbationPattern{
		"fixture.auto-0-query": {State: frontdoor.ProbationObserve, Since: t0},
		"fixture.auto-1-query": {State: frontdoor.ProbationRefuse, Since: t0},
	})
	a.pollProbation(t0)
	data, err := json.Marshal(a.runStatus(t0))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(u.dir, FileRun), data, 0o600); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	if err := PrintRules(u.dir, &out); err != nil {
		t.Fatal(err)
	}
	for _, line := range []string{
		"rules update 3 of 2026-12-06 (1 patterns) is in force\n",
		"automated rules update 7 of 2026-12-06 (2 patterns) is in force\n",
		"  patterns: 1 in observe, 1 in refuse, 0 held\n",
	} {
		if !strings.Contains(out.String(), line) {
			t.Fatalf("agent rules prints %q, without %q", out.String(), line)
		}
	}
	out.Reset()
	if err := Status(u.dir, &out, t0); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "automated rules update: 7 (1 in observe, 1 in refuse, 0 held)\n") || !strings.Contains(out.String(), "rules update: 3\n") {
		t.Fatalf("agent status prints %q", out.String())
	}
}

// The automation key is one of the agent's own files: a host that has one
// records its hash, and a host without one records nothing for it.
func TestAutoRulesKeyIsInTheIntegrityRecord(t *testing.T) {
	dir := t.TempDir()
	env := &Env{GOOS: "linux", Root: t.TempDir()}
	cfg := &Config{}
	if _, ok := selfItems(ctxb, env, cfg, dir)["key:"+FileAutoRulesKey]; ok {
		t.Fatal("an item for a key that is not there")
	}
	keyFile(t, dir, FileAutoRulesKey)
	before := selfItems(ctxb, env, cfg, dir)["key:"+FileAutoRulesKey]
	if before == "" {
		t.Fatal("the automation key is not in the record")
	}
	keyFile(t, dir, FileAutoRulesKey)
	if after := selfItems(ctxb, env, cfg, dir)["key:"+FileAutoRulesKey]; after == before {
		t.Fatal("another key has the same item")
	}
}
