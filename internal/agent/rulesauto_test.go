package agent

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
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
		out = append(out, pack.Pattern{ID: fmt.Sprintf("auto.fixture-%d-query", i), Where: "query", Match: []byte(fmt.Sprintf("fixture-auto-%d", i))})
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
		"a pattern withdrawn":    {sealed(pack.AutoRules{Sequence: 6, Issued: t0.Add(day), Patterns: autoPatterns(0, 9), Withdrawn: []string{"auto.fixture-9-query"}}), true},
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
			return rawAutoFile(t, key, `{"sequence":6,"issued":"2026-12-07T09:00:00Z","patterns":[{"id":"auto.fixture-0-query","where":"query","match":"Zml4dHVyZS1hdXRvLTA="}],"thresholds":{"rule-updates":0}}`)
		}, false},
		"an action on a pattern": {func(t *testing.T, key, _ ed25519.PrivateKey, _ *pack.Pack) []byte {
			return rawAutoFile(t, key, `{"sequence":6,"issued":"2026-12-07T09:00:00Z","patterns":[{"id":"auto.fixture-0-query","where":"query","match":"Zml4dHVyZS1hdXRvLTA=","action":"reject"}]}`)
		}, false},
		// An id outside the automated prefix is no id of an automated
		// pattern, whatever carries it already.
		"a pack pattern with other bytes": {func(t *testing.T, key, _ ed25519.PrivateKey, pk *pack.Pack) []byte {
			own := pk.Rule.Patterns[0]
			own.Match = []byte("fixture-not-the-pack")
			return autoFile(t, key, pack.AutoRules{Sequence: 6, Issued: t0.Add(day), Patterns: append(autoPatterns(0, 10), own)})
		}, false},
		"a pack pattern as it is": {func(t *testing.T, key, _ ed25519.PrivateKey, pk *pack.Pack) []byte {
			return autoFile(t, key, pack.AutoRules{Sequence: 6, Issued: t0.Add(day), Patterns: append(autoPatterns(0, 10), pk.Rule.Patterns[0])})
		}, false},
		"a pattern of the release update with other bytes": {func(t *testing.T, key, _ ed25519.PrivateKey, _ *pack.Pack) []byte {
			return autoFile(t, key, pack.AutoRules{Sequence: 6, Issued: t0.Add(day), Patterns: append(autoPatterns(0, 10),
				pack.Pattern{ID: "fixture.rules-one-query", Where: "query", Match: []byte("fixture-not-the-release")})})
		}, false},
		"a pattern named after a rule of the front door": {sealed(pack.AutoRules{Sequence: 6, Issued: t0.Add(day), Patterns: append(autoPatterns(0, 10),
			pack.Pattern{ID: frontdoor.RuleSessionNeeded, Where: "path", Match: []byte("/fixture")})}), false},
		"a pack pattern named as withdrawn": {func(t *testing.T, key, _ ed25519.PrivateKey, pk *pack.Pack) []byte {
			return autoFile(t, key, pack.AutoRules{Sequence: 6, Issued: t0.Add(day), Patterns: autoPatterns(0, 10),
				Withdrawn: []string{pk.Rule.Patterns[0].ID}})
		}, false},
		// Whole days, counted down: under one whole day an update adds
		// nothing and may withdraw.
		"one more, dated an hour short of a day later": {sealed(pack.AutoRules{Sequence: 6, Issued: t0.Add(day - time.Hour), Patterns: autoPatterns(0, 11)}), false},
		"a withdrawal, dated an hour later":            {sealed(pack.AutoRules{Sequence: 6, Issued: t0.Add(time.Hour), Patterns: autoPatterns(0, 9), Withdrawn: []string{"auto.fixture-9-query"}}), true},
		// The host's own clock counts too: one day passed here since it
		// took the update in force, whatever the two dates say.
		"two days by its dates, one day on this host": {sealed(pack.AutoRules{Sequence: 6, Issued: t0.Add(2 * day), Patterns: autoPatterns(0, 11+pack.MaxAutoNew)}), false},
		"one day's patterns, dated two days later":    {sealed(pack.AutoRules{Sequence: 6, Issued: t0.Add(2 * day), Patterns: autoPatterns(0, 10+pack.MaxAutoNew)}), true},
		// The sequence moves up by a bounded step.
		"a sequence a thousand higher":           {sealed(pack.AutoRules{Sequence: 5 + pack.MaxAutoAhead, Issued: t0.Add(day), Patterns: autoPatterns(0, 10)}), true},
		"a sequence more than a thousand higher": {sealed(pack.AutoRules{Sequence: 6 + pack.MaxAutoAhead, Issued: t0.Add(day), Patterns: autoPatterns(0, 10)}), false},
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
				if a.st.RulesAuto.Sequence <= 5 || !strings.Contains(last.Reason, "took force") || !bytes.Equal(after, raw) {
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
	// A file offered by hand is held to the same number for each whole
	// day: an hour after the last one it adds nothing.
	if _, err := OfferAutoRules(u.dir, autoFile(t, key, pack.AutoRules{Sequence: 3, Issued: t0.Add(time.Hour), Patterns: autoPatterns(0, 3)})); err != nil {
		t.Fatal(err)
	}
	u.a.pollRules(ctxb, t0.Add(time.Hour))
	if last := rulesCases(u.a); u.a.st.RulesAuto.Sequence != 2 || !strings.Contains(last[len(last)-1].Reason, "the most it may add after 0 whole days is 0") {
		t.Fatalf("a file offered by hand an hour later: sequence %d, %+v", u.a.st.RulesAuto.Sequence, last[len(last)-1])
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
	probationRecord(t, dir, frontdoor.ProbationRecord{Schema: 1, Sequence: seq, Patterns: patterns})
}

func probationRecord(t *testing.T, dir string, rec frontdoor.ProbationRecord) {
	t.Helper()
	data, err := json.Marshal(rec)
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
// and "agent rules" print, and the daily counts the telemetry sender will
// ask for. It reads them for the patterns of the automated update in force
// and for no other id a record holds.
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
		"auto.fixture-0-query": {State: frontdoor.ProbationObserve, Since: t0, Matched: 3, Days: map[string]uint64{"2026-12-06": 2, "2026-12-07": 1}},
		"auto.fixture-1-query": {State: frontdoor.ProbationRefuse, Since: t0, Matched: 12, Days: map[string]uint64{"2026-12-06": 12}},
		"auto.fixture-2-query": {State: frontdoor.ProbationHeld, Since: t0, Matched: 1, Days: map[string]uint64{"2026-12-07": 1}},
		"auto.fixture-3-query": {State: frontdoor.ProbationRefuse, Since: t0},
		// Ids the update in force does not carry.
		"auto.fixture-70-query":     {State: frontdoor.ProbationHeld, Since: t0, Days: map[string]uint64{"2026-12-06": 9}},
		frontdoor.RuleSessionNeeded: {State: frontdoor.ProbationHeld, Since: t0, Days: map[string]uint64{"2026-12-06": 9}},
		"fixture.rules-one-query":   {State: frontdoor.ProbationObserve, Since: t0, Days: map[string]uint64{"2026-12-06": 9}},
	})
	got := a.AutoRuleHits("2026-12-06")
	want := []AutoRuleHits{
		{"auto.fixture-0-query", "observe", 2}, {"auto.fixture-1-query", "refuse", 12},
		{"auto.fixture-2-query", "held", 0}, {"auto.fixture-3-query", "refuse", 0},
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
	if len(held) != 1 || held[0].Action != cases.AlertOnly || !strings.Contains(held[0].Reason, "auto.fixture-2-query") || !strings.Contains(held[0].Reason, "held on this host") ||
		strings.Contains(held[0].Reason, "auto.fixture-70-query") || strings.Contains(held[0].Reason, frontdoor.RuleSessionNeeded) {
		t.Fatalf("cases for a held pattern: %+v", held)
	}
	if run := a.runStatus(t0.Add(time.Hour)); run.AutoRules == nil || run.AutoRules.String() != "1 in observe, 2 in refuse, 1 held" {
		t.Fatalf("run status: %+v", run.AutoRules)
	}

	// Two front doors: a pattern counts once, hits add up, and the state
	// is the one furthest from refuse.
	other := &frontdoor.ProbationRecord{Patterns: map[string]*frontdoor.ProbationPattern{
		"auto.fixture-1-query": {State: frontdoor.ProbationObserve, Days: map[string]uint64{"2026-12-06": 5}},
		"auto.fixture-3-query": {State: frontdoor.ProbationHeld},
	}}
	first, err := frontdoor.ReadProbation(state)
	if err != nil {
		t.Fatal(err)
	}
	_, ids := a.autoIDs()
	both := autoRuleHits([]siteProbation{{"one", first}, {"two", other}}, ids, "2026-12-06")
	if len(both) != 4 || fmt.Sprint(both[1]) != fmt.Sprint(AutoRuleHits{"auto.fixture-1-query", "observe", 17}) || both[3].State != "held" {
		t.Fatalf("two front doors: %+v", both)
	}

	// A record with more ids than an update may carry is not read.
	many := map[string]*frontdoor.ProbationPattern{}
	for i := 0; i <= pack.MaxAutoPatterns; i++ {
		many[fmt.Sprintf("auto.fixture-%d-query", i)] = &frontdoor.ProbationPattern{State: frontdoor.ProbationHeld, Days: map[string]uint64{"2026-12-06": 1}}
	}
	probationFile(t, state, 7, many)
	if got := a.AutoRuleHits("2026-12-06"); len(got) != 0 {
		t.Fatalf("%d counts from a record over the bound", len(got))
	}
}

// The patterns the front doors hold make one case for the update, whatever
// their number: it names the first of them and says how many more there are.
func TestAutoRulesHeldInOneCase(t *testing.T) {
	u := newUpdates(t, nil)
	a := u.a
	key := keyFile(t, u.dir, FileAutoRulesKey)
	a.takeAutoRules(ctxb, autoFile(t, key, pack.AutoRules{Sequence: 7, Patterns: autoPatterns(0, 400)}), "a fixture", t0)
	state := filepath.Dir(a.cfg.Sites[0].HitQueue)
	hold := func(n int) {
		held := map[string]*frontdoor.ProbationPattern{}
		for i := 0; i < n; i++ {
			held[fmt.Sprintf("auto.fixture-%d-query", 100+i)] = &frontdoor.ProbationPattern{State: frontdoor.ProbationHeld, Since: t0}
		}
		probationFile(t, state, 7, held)
	}
	n := len(rulesCases(a))
	hold(heldShown + 3)
	a.pollProbation(t0.Add(time.Hour))
	got := rulesCases(a)[n:]
	if len(got) != 1 {
		t.Fatalf("%d cases for %d held patterns", len(got), heldShown+3)
	}
	c := got[0]
	if !strings.Contains(c.Reason, fmt.Sprintf("%d held: auto.fixture-100-query, ", heldShown+3)) || !strings.Contains(c.Reason, " and 3 more") ||
		strings.Count(c.Reason, "auto.fixture-") != heldShown {
		t.Fatalf("the case: %q", c.Reason)
	}
	// More of them later: the same case, and its detail follows.
	hold(300)
	a.pollProbation(t0.Add(2 * time.Hour))
	if got := rulesCases(a)[n:]; len(got) != 1 || got[0].ID != c.ID {
		t.Fatalf("%d cases for 300 held patterns", len(got))
	}
	if d := a.extra(c.ID).Detail; !strings.HasPrefix(d, "300 held: ") || !strings.HasSuffix(d, fmt.Sprintf(" and %d more", 300-heldShown)) {
		t.Fatalf("the detail: %q", d)
	}
	if a.autoRules.Held != 300 || a.autoRules.Observe != 0 {
		t.Fatalf("status: %+v", a.autoRules)
	}
}

// A front door that could not load the automated update over its pack says
// so in its record, and the agent opens one case for the site.
func TestAutoRulesLeftOutByAFrontDoor(t *testing.T) {
	u := newUpdates(t, nil)
	a := u.a
	key := keyFile(t, u.dir, FileAutoRulesKey)
	a.takeAutoRules(ctxb, autoFile(t, key, pack.AutoRules{Sequence: 7, Patterns: autoPatterns(0, 2)}), "a fixture", t0)
	state := filepath.Dir(a.cfg.Sites[0].HitQueue)
	n := len(rulesCases(a))
	// What a front door said of an update before this one is not news.
	probationRecord(t, state, frontdoor.ProbationRecord{Schema: 1, LeftOut: &frontdoor.ProbationLeftOut{Sequence: 6, Reason: "a fixture reason"}})
	a.pollProbation(t0.Add(time.Hour))
	if got := rulesCases(a)[n:]; len(got) != 0 {
		t.Fatalf("cases for another update: %+v", got)
	}
	probationRecord(t, state, frontdoor.ProbationRecord{Schema: 1, LeftOut: &frontdoor.ProbationLeftOut{Sequence: 7, Reason: "a fixture reason"}})
	for i := 0; i < 2; i++ {
		a.pollProbation(t0.Add(2 * time.Hour))
	}
	got := rulesCases(a)[n:]
	if len(got) != 1 || got[0].Action != cases.AlertOnly || got[0].Unit != a.cfg.Sites[0].Name ||
		!strings.Contains(got[0].Reason, "left automated rules update 7 out") || !strings.Contains(got[0].Reason, "a fixture reason") {
		t.Fatalf("cases: %+v", got)
	}
}

// The front doors hold an automated update only while this host has the
// automation key and an update that verifies with it. Without the key file
// the update and the key leave every front door on the next pass; the same
// key put back brings the same update back; another key starts again.
func TestAutoRulesLeaveWithTheKey(t *testing.T) {
	u := newUpdates(t, nil)
	a := u.a
	key := keyFile(t, u.dir, FileAutoRulesKey)
	keyPath := filepath.Join(u.dir, FileAutoRulesKey)
	pub, err := os.ReadFile(keyPath)
	if err != nil {
		t.Fatal(err)
	}
	a.pollRules(ctxb, t0)
	a.takeAutoRules(ctxb, autoFile(t, key, pack.AutoRules{Sequence: 40, Patterns: autoPatterns(0, 3)}), "a fixture", t0)
	state := filepath.Dir(a.cfg.Sites[0].HitQueue)
	at := func(name string) bool {
		_, err := os.Stat(filepath.Join(state, name))
		return err == nil
	}
	reloads := func() (n int) {
		for _, c := range u.host.ran {
			if len(c.Argv) == 3 && c.Argv[1] == "reload" {
				n++
			}
		}
		return n
	}
	if !at(frontdoor.FileAutoRules) || !at(frontdoor.FileAutoRulesKey) {
		t.Fatal("the front door was not handed the update")
	}

	// The key file is removed.
	if err := os.Remove(keyPath); err != nil {
		t.Fatal(err)
	}
	n := reloads()
	a.pollRules(ctxb, t0.Add(time.Minute))
	if at(frontdoor.FileAutoRules) || at(frontdoor.FileAutoRulesKey) || reloads() != n+1 {
		t.Fatalf("without the key: update there %v, key there %v, %d reloads", at(frontdoor.FileAutoRules), at(frontdoor.FileAutoRulesKey), reloads()-n)
	}
	a.pollRules(ctxb, t0.Add(2*time.Minute))
	if reloads() != n+1 {
		t.Fatal("a front door with nothing to give up was told to read again")
	}
	if seq, ids := a.autoIDs(); seq != 0 || ids != nil {
		t.Fatal("ids of an update the host has no key for")
	}

	// The same key again: the same update, and nothing older.
	if err := os.WriteFile(keyPath, pub, 0o644); err != nil {
		t.Fatal(err)
	}
	a.pollRules(ctxb, t0.Add(3*time.Minute))
	if !at(frontdoor.FileAutoRules) || !at(frontdoor.FileAutoRulesKey) || a.st.RulesAuto.Sequence != 40 {
		t.Fatalf("the key is back: update there %v, sequence %d", at(frontdoor.FileAutoRules), a.st.RulesAuto.Sequence)
	}
	a.takeAutoRules(ctxb, autoFile(t, key, pack.AutoRules{Sequence: 39, Patterns: autoPatterns(0, 3)}), "a fixture", t0.Add(4*time.Minute))
	if a.st.RulesAuto.Sequence != 40 {
		t.Fatal("an older update was taken")
	}

	// Another key: the patterns of the key before it leave, and the
	// sequence starts again.
	other := keyFile(t, u.dir, FileAutoRulesKey)
	n = reloads()
	a.pollRules(ctxb, t0.Add(5*time.Minute))
	if at(frontdoor.FileAutoRules) || at(frontdoor.FileAutoRulesKey) || reloads() != n+1 || a.st.RulesAuto.Sequence != 0 {
		t.Fatalf("another key: update there %v, key there %v, sequence %d", at(frontdoor.FileAutoRules), at(frontdoor.FileAutoRulesKey), a.st.RulesAuto.Sequence)
	}
	if _, err := os.Stat(filepath.Join(u.dir, FileAutoRulesUpdate)); err == nil {
		t.Fatal("the update of the key before it is still kept")
	}
	a.takeAutoRules(ctxb, autoFile(t, key, pack.AutoRules{Sequence: 41, Patterns: autoPatterns(0, 3)}), "a fixture", t0.Add(6*time.Minute))
	if a.st.RulesAuto.Sequence != 0 || at(frontdoor.FileAutoRules) {
		t.Fatal("an update signed with the key before it was taken")
	}
	a.takeAutoRules(ctxb, autoFile(t, other, pack.AutoRules{Sequence: 2, Patterns: autoPatterns(50, 3)}), "a fixture", t0.Add(7*time.Minute))
	if a.st.RulesAuto.Sequence != 2 || !at(frontdoor.FileAutoRules) || !at(frontdoor.FileAutoRulesKey) {
		t.Fatalf("the first update of the new key: sequence %d, %+v", a.st.RulesAuto.Sequence, rulesCases(a))
	}

	// The update kept here stops verifying: it leaves the front doors too.
	if err := os.WriteFile(filepath.Join(u.dir, FileAutoRulesUpdate), []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	a.pollRules(ctxb, t0.Add(8*time.Minute))
	if at(frontdoor.FileAutoRules) || at(frontdoor.FileAutoRulesKey) || a.st.RulesAuto.Sequence != 0 {
		t.Fatalf("a kept update that does not verify: update there %v, sequence %d", at(frontdoor.FileAutoRules), a.st.RulesAuto.Sequence)
	}
}

// This happens also on a host that turned rule updates off.
func TestAutoRulesLeaveWithTheKeyWhenTurnedOff(t *testing.T) {
	u := newUpdates(t, func(_ *pack.RulePart, site *pack.SitePart) {
		site.Thresholds = map[string]uint64{ThresholdRuleUpdates: 0}
	})
	state := filepath.Dir(u.a.cfg.Sites[0].HitQueue)
	if err := os.MkdirAll(state, 0o755); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{frontdoor.FileAutoRules, frontdoor.FileAutoRulesKey} {
		if err := os.WriteFile(filepath.Join(state, name), []byte("fixture"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	u.a.pollRules(ctxb, t0)
	for _, name := range []string{frontdoor.FileAutoRules, frontdoor.FileAutoRulesKey} {
		if _, err := os.Stat(filepath.Join(state, name)); err == nil {
			t.Fatalf("%s is still with the front door", name)
		}
	}
}

// "agent rules" and "agent status" print the automated update beside the
// release one.
func TestAutoRulesPrinted(t *testing.T) {
	u := newUpdates(t, nil)
	a := u.a
	var out bytes.Buffer
	// A host with no release key for rules says so, as it did.
	if err := PrintRules(u.dir, &out); !errors.Is(err, ErrNoRulesKey) || out.Len() != 0 {
		t.Fatalf("no key at all: %q, %v", out.String(), err)
	}
	rkey := rulesKey(t, u.dir)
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
		"auto.fixture-0-query": {State: frontdoor.ProbationObserve, Since: t0},
		"auto.fixture-1-query": {State: frontdoor.ProbationRefuse, Since: t0},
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
