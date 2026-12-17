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

	"web-edge-agent/internal/agent/wire"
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
		"fifty more patterns": {sealed(pack.AutoRules{Sequence: 6, Issued: t0.Add(day), Patterns: autoPatterns(0, 10+pack.MaxAutoNew)}), true},
		"fifty-one more":      {sealed(pack.AutoRules{Sequence: 6, Issued: t0.Add(day), Patterns: autoPatterns(0, 11+pack.MaxAutoNew)}), false},
		"a pattern withdrawn": {sealed(pack.AutoRules{Sequence: 6, Issued: t0.Add(day), Patterns: autoPatterns(0, 9), Withdrawn: []string{"auto.fixture-9-query"}}), true},
		// What the update in force carried and this one does not is taken
		// away, named or not; an id with other bytes is a new pattern.
		"a pattern dropped":              {sealed(pack.AutoRules{Sequence: 6, Issued: t0.Add(day), Patterns: autoPatterns(0, 9)}), true},
		"a pattern with other bytes":     {sealed(pack.AutoRules{Sequence: 6, Issued: t0.Add(day), Patterns: changed}), true},
		"other bytes an hour later":      {sealed(pack.AutoRules{Sequence: 6, Issued: t0.Add(time.Hour), Patterns: changed}), false},
		"a pattern of seven bytes":       {sealed(pack.AutoRules{Sequence: 6, Issued: t0.Add(day), Patterns: append(autoPatterns(0, 10), pack.Pattern{ID: "auto.fixture-short-query", Where: "query", Match: []byte("fixture")})}), false},
		"seven bytes as they are folded": {sealed(pack.AutoRules{Sequence: 6, Issued: t0.Add(day), Patterns: append(autoPatterns(0, 10), pack.Pattern{ID: "auto.fixture-short-query", Where: "query", Match: []byte("FIX \t\n URE")})}), false},
		"more than it may carry":         {sealed(pack.AutoRules{Sequence: 6, Issued: t0.Add(day), Patterns: autoPatterns(0, pack.MaxAutoPatterns+1)}), false},
		"dated a month ahead":            {sealed(pack.AutoRules{Sequence: 6, Issued: t0.Add(30 * day), Patterns: autoPatterns(0, 10)}), false},
		"an older sequence":              {sealed(pack.AutoRules{Sequence: 4, Issued: t0.Add(day), Patterns: autoPatterns(0, 10)}), false},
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
		// Days of the calendar: on the date of the update in force an
		// update adds nothing and may withdraw.
		"one more, dated later the same day":         {sealed(pack.AutoRules{Sequence: 6, Issued: t0.Add(13 * time.Hour), Patterns: autoPatterns(0, 11)}), false},
		"one more, dated the next day an hour early": {sealed(pack.AutoRules{Sequence: 6, Issued: t0.Add(day - time.Hour), Patterns: autoPatterns(0, 11)}), true},
		"a withdrawal, dated an hour later":          {sealed(pack.AutoRules{Sequence: 6, Issued: t0.Add(time.Hour), Patterns: autoPatterns(0, 9), Withdrawn: []string{"auto.fixture-9-query"}}), true},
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
	// A file offered by hand is held to the same number for each day: an
	// hour after the last one it adds nothing.
	if _, err := OfferAutoRules(u.dir, autoFile(t, key, pack.AutoRules{Sequence: 3, Issued: t0.Add(time.Hour), Patterns: autoPatterns(0, 3)})); err != nil {
		t.Fatal(err)
	}
	u.a.pollRules(ctxb, t0.Add(time.Hour))
	if last := rulesCases(u.a); u.a.st.RulesAuto.Sequence != 2 || !strings.Contains(last[len(last)-1].Reason, "the most it may add after 0 days is 0") {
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
	probationRecord(t, dir, frontdoor.ProbationRecord{Schema: 2, Sequence: seq, Patterns: patterns})
}

func probationRecord(t *testing.T, dir string, rec frontdoor.ProbationRecord) {
	t.Helper()
	if rec.Told == nil && len(rec.Patterns) > 0 {
		// The fixture's front door told of its patterns what it does on
		// them.
		rec.Told = &frontdoor.ProbationRecord{Schema: rec.Schema, Sequence: rec.Sequence, Patterns: rec.Patterns}
	}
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
		{Rule: "auto.fixture-0-query", State: "observe", N: 2}, {Rule: "auto.fixture-1-query", State: "refuse", N: 12},
		{Rule: "auto.fixture-2-query", State: "held"}, {Rule: "auto.fixture-3-query", State: "refuse"},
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
	if run := a.runStatus(t0.Add(time.Hour)); run.AutoRules == nil || run.AutoRules.String() != "1 in observe, 0 waiting, 2 in refuse, 1 held" {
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
	if len(both) != 4 || fmt.Sprint(both[1]) != fmt.Sprint(AutoRuleHits{Rule: "auto.fixture-1-query", State: "observe", N: 17}) || both[3].State != "held" {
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

// A pattern in observe that one or two sources no rule refused keep there
// is shown as waiting, in the counts and in the record of the day, and the
// case for held patterns says why each is held.
func TestAutoRulesWaitingAndTheReasonOfAHold(t *testing.T) {
	u := newUpdates(t, nil)
	a := u.a
	key := keyFile(t, u.dir, FileAutoRulesKey)
	a.takeAutoRules(ctxb, autoFile(t, key, pack.AutoRules{Sequence: 7, Patterns: autoPatterns(0, 6)}), "a fixture", t0)
	state := filepath.Dir(a.cfg.Sites[0].HitQueue)
	id := func(i int) string { return fmt.Sprintf("auto.fixture-%d-query", i) }
	probationFile(t, state, 7, map[string]*frontdoor.ProbationPattern{
		id(0): {State: frontdoor.ProbationObserve, Since: t0},
		id(1): {State: frontdoor.ProbationObserve, Since: t0, Unanswered: []string{"192.0.2.7", "192.0.2.8"}, Noted: t0, Days: map[string]uint64{"2026-12-06": 2}},
		id(2): {State: frontdoor.ProbationObserve, Since: t0, Shared: 1, Noted: t0},
		id(3): {State: frontdoor.ProbationRefuse, Since: t0},
		id(4): {State: frontdoor.ProbationHeld, Since: t0, Reason: frontdoor.HeldCovered},
		id(5): {State: frontdoor.ProbationHeld, Since: t0, Reason: frontdoor.HeldCovered},
	})
	got := a.AutoRuleHits("2026-12-06")
	if len(got) != 6 || got[0].State != "observe" || got[1].State != AutoWaiting || got[1].N != 2 || got[2].State != AutoWaiting || got[3].State != "refuse" || got[4].State != "held" {
		t.Fatalf("AutoRuleHits = %+v", got)
	}
	n := len(rulesCases(a))
	a.pollProbation(t0.Add(time.Hour))
	if got := a.autoRules.String(); got != "1 in observe, 2 waiting, 1 in refuse, 2 held" {
		t.Fatalf("status: %s", got)
	}
	held := rulesCases(a)[n:]
	if len(held) != 1 || !strings.Contains(held[0].Reason, "Each matched nothing: a hold on this host covers what it looks for.") || strings.Contains(held[0].Reason, "several sources") {
		t.Fatalf("the case for patterns a hold covers: %+v", held)
	}
	for _, c := range []struct {
		why  map[string]int
		want string
	}{
		{map[string]int{frontdoor.HeldSources: 3}, "Each matched requests from several sources that no other rule refused."},
		{map[string]int{"": 2}, "Each matched requests from several sources that no other rule refused."},
		{map[string]int{frontdoor.HeldShared: 1}, "Each matched requests from a source that many visitors share, where no refusal says anything of one of them."},
		{map[string]int{frontdoor.HeldBroad: 1}, "Each matched more than a twentieth of the requests the site served in an hour."},
		{map[string]int{frontdoor.HeldSources: 1, frontdoor.HeldBroad: 2, frontdoor.HeldCovered: 4},
			"Of them, 1 matched requests from several sources that no other rule refused; 2 matched more than a twentieth of the requests the site served in an hour; 4 matched nothing: a hold on this host covers what it looks for."},
	} {
		if got := heldWhy(c.why); got != c.want {
			t.Errorf("heldWhy(%v) = %q", c.why, got)
		}
	}
	// Of two front doors, waiting on one shows; and held for a reason on
	// one is told before held because a hold covers it on the other.
	_, ids := a.autoIDs()
	one := &frontdoor.ProbationRecord{Patterns: map[string]*frontdoor.ProbationPattern{
		id(0): {State: frontdoor.ProbationRefuse}, id(4): {State: frontdoor.ProbationHeld, Reason: frontdoor.HeldCovered}}}
	two := &frontdoor.ProbationRecord{Patterns: map[string]*frontdoor.ProbationPattern{
		id(0): {State: frontdoor.ProbationObserve, Shared: 2}, id(4): {State: frontdoor.ProbationHeld, Reason: frontdoor.HeldBroad}}}
	both := autoRuleHits([]siteProbation{{"one", one}, {"two", two}}, ids, "")
	if len(both) != 2 || both[0].State != AutoWaiting || both[1].why != frontdoor.HeldBroad {
		t.Fatalf("two front doors: %+v", both)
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
	probationRecord(t, state, frontdoor.ProbationRecord{Schema: 2, LeftOut: &frontdoor.ProbationLeftOut{Sequence: 6, Reason: "a fixture reason"}})
	a.pollProbation(t0.Add(time.Hour))
	if got := rulesCases(a)[n:]; len(got) != 0 {
		t.Fatalf("cases for another update: %+v", got)
	}
	probationRecord(t, state, frontdoor.ProbationRecord{Schema: 2, LeftOut: &frontdoor.ProbationLeftOut{Sequence: 7, Reason: "a fixture reason"}})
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
		"  patterns: 1 in observe, 0 waiting, 1 in refuse, 0 held\n",
	} {
		if !strings.Contains(out.String(), line) {
			t.Fatalf("agent rules prints %q, without %q", out.String(), line)
		}
	}
	out.Reset()
	if err := Status(u.dir, &out, t0); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "automated rules update: 7 (1 in observe, 0 waiting, 1 in refuse, 0 held)\n") || !strings.Contains(out.String(), "rules update: 3\n") {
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

// A host that missed an update takes the next one: what it has and the new
// update does not carry is taken away, whether the update names it or not.
// An id that comes with other bytes is a pattern taken away and one added.
func TestAutoRulesAfterAnUpdateWasMissed(t *testing.T) {
	u := newUpdates(t, nil)
	a := u.a
	key := keyFile(t, u.dir, FileAutoRulesKey)
	day := 24 * time.Hour
	a.takeAutoRules(ctxb, autoFile(t, key, pack.AutoRules{Sequence: 1, Patterns: autoPatterns(0, 3)}), "a fixture", t0)
	// Update 2 withdrew pattern 0 by name; this host never saw it. Update
	// 3 carries on without naming it.
	a.takeAutoRules(ctxb, autoFile(t, key, pack.AutoRules{Sequence: 3, Issued: t0.Add(2 * day), Patterns: autoPatterns(1, 3)}), "a fixture", t0.Add(2*day))
	last := rulesCases(a)
	if a.st.RulesAuto.Sequence != 3 || !strings.Contains(last[len(last)-1].Reason, "3 patterns, 1 of them new, 1 withdrawn") {
		t.Fatalf("update 3 on a host that saw update 1: sequence %d, %+v", a.st.RulesAuto.Sequence, last[len(last)-1])
	}
	if in, err := AutoRulesInForce(u.dir); err != nil || len(in.Patterns) != 3 || in.Patterns[0].ID != "auto.fixture-1-query" {
		t.Fatalf("in force: %+v, %v", in, err)
	}
	reused := autoPatterns(1, 3)
	reused[0].Match = []byte("fixture-other-bytes")
	a.takeAutoRules(ctxb, autoFile(t, key, pack.AutoRules{Sequence: 4, Issued: t0.Add(3 * day), Patterns: reused}), "a fixture", t0.Add(3*day))
	last = rulesCases(a)
	if a.st.RulesAuto.Sequence != 4 || !strings.Contains(last[len(last)-1].Reason, "3 patterns, 1 of them new, 1 withdrawn") {
		t.Fatalf("an id with other bytes: sequence %d, %+v", a.st.RulesAuto.Sequence, last[len(last)-1])
	}
}

// The sequence is counted per key, and a key is known by what it is: the
// same key written another way is the same key, and a key that comes back
// after another takes nothing older than this host took from it before.
func TestAutoRulesSequencePerKey(t *testing.T) {
	u := newUpdates(t, nil)
	a := u.a
	keyA := keyFile(t, u.dir, FileAutoRulesKey)
	keyPath := filepath.Join(u.dir, FileAutoRulesKey)
	pubA, err := os.ReadFile(keyPath)
	if err != nil {
		t.Fatal(err)
	}
	a.pollRules(ctxb, t0)
	a.takeAutoRules(ctxb, autoFile(t, keyA, pack.AutoRules{Sequence: 40, Patterns: autoPatterns(0, 3)}), "a fixture", t0)
	state := filepath.Dir(a.cfg.Sites[0].HitQueue)
	at := func(name string) bool {
		_, err := os.Stat(filepath.Join(state, name))
		return err == nil
	}

	// The same key with line breaks around it.
	if err := os.WriteFile(keyPath, append(append([]byte("\n"), pubA...), "\n\n"...), 0o644); err != nil {
		t.Fatal(err)
	}
	a.pollRules(ctxb, t0.Add(time.Minute))
	if a.st.RulesAuto.Sequence != 40 || !at(frontdoor.FileAutoRules) {
		t.Fatalf("the same key written another way: sequence %d, update with the front door %v", a.st.RulesAuto.Sequence, at(frontdoor.FileAutoRules))
	}

	// Key B, with a sequence of its own.
	keyB := keyFile(t, u.dir, FileAutoRulesKey)
	a.pollRules(ctxb, t0.Add(2*time.Minute))
	a.takeAutoRules(ctxb, autoFile(t, keyB, pack.AutoRules{Sequence: 2, Patterns: autoPatterns(50, 3)}), "a fixture", t0.Add(3*time.Minute))
	if a.st.RulesAuto.Sequence != 2 {
		t.Fatalf("the first update of key B: %d, %+v", a.st.RulesAuto.Sequence, rulesCases(a))
	}

	// Key A again: nothing older than update 40.
	if err := os.WriteFile(keyPath, pubA, 0o644); err != nil {
		t.Fatal(err)
	}
	a.pollRules(ctxb, t0.Add(4*time.Minute))
	if a.st.RulesAuto.Sequence != 0 || at(frontdoor.FileAutoRules) {
		t.Fatalf("back to key A: sequence %d, update with the front door %v", a.st.RulesAuto.Sequence, at(frontdoor.FileAutoRules))
	}
	for _, seq := range []uint64{1, 39} {
		a.takeAutoRules(ctxb, autoFile(t, keyA, pack.AutoRules{Sequence: seq, Patterns: autoPatterns(100+int(seq), 3)}), "a fixture", t0.Add(5*time.Minute))
		if a.st.RulesAuto.Sequence != 0 || at(frontdoor.FileAutoRules) {
			t.Fatalf("update %d of key A was taken after update 40", seq)
		}
	}
	a.takeAutoRules(ctxb, autoFile(t, keyA, pack.AutoRules{Sequence: 1042, Patterns: autoPatterns(0, 3)}), "a fixture", t0.Add(5*time.Minute))
	if a.st.RulesAuto.Sequence != 0 {
		t.Fatal("an update more than a thousand above the last one of key A was taken")
	}
	a.takeAutoRules(ctxb, autoFile(t, keyA, pack.AutoRules{Sequence: 40, Patterns: autoPatterns(0, 3)}), "a fixture", t0.Add(6*time.Minute))
	if a.st.RulesAuto.Sequence != 40 || !at(frontdoor.FileAutoRules) {
		t.Fatalf("update 40 of key A again: %d, %+v", a.st.RulesAuto.Sequence, rulesCases(a))
	}
	// And key B has its own count still.
	if got := a.st.RulesAuto.seen(keyIdentity([]ed25519.PublicKey{keyB.Public().(ed25519.PublicKey)})); got != 2 {
		t.Fatalf("what was taken from key B: %d", got)
	}

	// Sixteen keys are remembered, the ones used last.
	var st rulesState
	for i := 0; i < maxKeysSeen+4; i++ {
		st.note(fmt.Sprintf("fixture-key-%d", i), uint64(100+i))
	}
	st.note("fixture-key-5", 7)
	if len(st.Seen) != maxKeysSeen || st.seen("fixture-key-0") != 0 || st.seen("fixture-key-5") != 105 || st.Seen[len(st.Seen)-1].Key != "fixture-key-5" {
		t.Fatalf("keys remembered: %+v", st.Seen)
	}
	// The first update a host takes from a key is a million at most.
	fresh := newUpdates(t, nil)
	fkey := keyFile(t, fresh.dir, FileAutoRulesKey)
	fresh.a.takeAutoRules(ctxb, autoFile(t, fkey, pack.AutoRules{Sequence: pack.MaxAutoFirst + 1, Patterns: autoPatterns(0, 3)}), "a fixture", t0)
	if fresh.a.st.RulesAuto.Sequence != 0 {
		t.Fatal("a first update over a million was taken")
	}
	fresh.a.takeAutoRules(ctxb, autoFile(t, fkey, pack.AutoRules{Sequence: pack.MaxAutoFirst, Patterns: autoPatterns(0, 3)}), "a fixture", t0)
	if fresh.a.st.RulesAuto.Sequence != pack.MaxAutoFirst {
		t.Fatalf("a first update of a million: %+v", rulesCases(fresh.a))
	}
}

// An agent that lost its state and finds an update kept beside it counts
// that update as taken now: what a later update may add is counted from
// here on.
func TestAutoRulesKeptUpdateAfterTheStateWasLost(t *testing.T) {
	u := newUpdates(t, nil)
	a := u.a
	key := keyFile(t, u.dir, FileAutoRulesKey)
	day := 24 * time.Hour
	a.takeAutoRules(ctxb, autoFile(t, key, pack.AutoRules{Sequence: 5, Patterns: autoPatterns(0, 3)}), "a fixture", t0)
	lost := t0.Add(5 * day)
	a.st.RulesAuto = rulesState{}
	a.pollRules(ctxb, lost)
	if st := a.st.RulesAuto; !st.TookAt.Equal(lost) || st.seen(st.Key) != 5 {
		t.Fatalf("after the state was lost: %+v", st)
	}
	next := autoFile(t, key, pack.AutoRules{Sequence: 6, Issued: t0.Add(5 * day), Patterns: autoPatterns(0, 3+5*pack.MaxAutoNew)})
	a.takeAutoRules(ctxb, next, "a fixture", lost.Add(time.Hour))
	if a.st.RulesAuto.Sequence == 6 {
		t.Fatal("five days of patterns an hour after the state was lost")
	}
	a.st.RulesAuto.Refused = ""
	a.takeAutoRules(ctxb, autoFile(t, key, pack.AutoRules{Sequence: 6, Issued: t0.Add(5 * day), Patterns: autoPatterns(0, 3+pack.MaxAutoNew)}), "a fixture", lost.Add(day))
	if a.st.RulesAuto.Sequence != 6 {
		t.Fatalf("one day of patterns a day after: %+v", rulesCases(a))
	}
}

// A notifier of an earlier version does not know the question for the
// automated update: it drops the line and answers nothing. The agent then
// asks once a day, not every hour, says so in one log line for each
// question, and opens no case. The release-key update is asked for and
// taken as before.
func TestAutoRulesQuestionWithoutAnAnswer(t *testing.T) {
	u := newUpdates(t, nil)
	a := u.a
	var log bytes.Buffer
	a.env.Log = &log
	link := &captured{}
	connect(t, a, link, t0)
	rkey := rulesKey(t, u.dir)
	keyFile(t, u.dir, FileAutoRulesKey)
	n := len(rulesCases(a))
	asked := func() (release, auto int) {
		for _, q := range rulesAsked(t, link) {
			if q.Auto {
				auto++
			} else {
				release++
			}
		}
		return
	}
	// Three days, a pass every ten minutes. The release question is
	// answered, the automated one never.
	answered := 0
	for at := t0; at.Before(t0.Add(72 * time.Hour)); at = at.Add(10 * time.Minute) {
		a.pollRules(ctxb, at)
		q := rulesAsked(t, link)
		for ; answered < len(q); answered++ {
			if !q[answered].Auto {
				a.handleRulesGot(ctxb, answer(q[answered].ID, rulesFile(t, rkey, 3)), at.Add(time.Minute))
			}
		}
	}
	release, auto := asked()
	if release != 3 || auto != 3 {
		t.Fatalf("in three days: %d questions for the release update, %d for the automated one", release, auto)
	}
	if lines := strings.Count(log.String(), "the question got no answer"); lines != 3 {
		t.Fatalf("%d log lines for 3 questions without an answer:\n%s", lines, log.String())
	}
	for _, c := range rulesCases(a)[n:] {
		if strings.Contains(c.Reason, "utomated") {
			t.Fatalf("a case about the automated update: %q", c.Reason)
		}
	}
	if a.st.Rules.Sequence != 3 || a.st.RulesAuto.Sequence != 0 {
		t.Fatalf("sequences: release %d, automated %d", a.st.Rules.Sequence, a.st.RulesAuto.Sequence)
	}
	// A notifier that knows the question and cannot read the file says
	// so, and that is asked again within the hour as before.
	a.pollRules(ctxb, t0.Add(97*time.Hour))
	q := rulesAsked(t, link)
	last := q[len(q)-1]
	if !last.Auto {
		last = q[len(q)-2]
	}
	a.handleRulesGot(ctxb, wire.RulesGot{Type: wire.TypeRulesGot, V: wire.Version, ID: last.ID}, t0.Add(97*time.Hour+time.Minute))
	_, before := asked()
	a.pollRules(ctxb, t0.Add(98*time.Hour+2*time.Minute))
	if _, after := asked(); after != before+1 {
		t.Fatalf("after an answer that the file could not be read: %d more questions in the next hour", after-before)
	}
}
