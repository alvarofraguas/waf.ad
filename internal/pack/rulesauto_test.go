package pack_test

import (
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"web-edge-agent/internal/pack"
)

// sealAuto signs an automated rules update the way packsign does, with a
// throwaway key of the test.
func sealAuto(t testing.TB, key ed25519.PrivateKey, u pack.AutoRules) []byte {
	t.Helper()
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

// autoPatterns returns n fixture patterns numbered from first.
func autoPatterns(first, n int) []pack.Pattern {
	out := make([]pack.Pattern, 0, n)
	for i := first; i < first+n; i++ {
		out = append(out, pack.Pattern{ID: fmt.Sprintf("fixture.auto-%d-query", i), Where: "query", Match: []byte(fmt.Sprintf("fixture-auto-%d", i))})
	}
	return out
}

func fixtureAuto(seq uint64) pack.AutoRules {
	return pack.AutoRules{Sequence: seq, Issued: now, Patterns: autoPatterns(0, 2)}
}

func TestOpenAutoRules(t *testing.T) {
	pub, key := newKey(t)
	_, stranger := newKey(t)
	u := fixtureAuto(3)
	u.Withdrawn = []string{"fixture.gone-query"}
	raw := sealAuto(t, key, u)
	got, err := pack.OpenAutoRules(raw, pub)
	if err != nil || got.Sequence != 3 || len(got.Patterns) != 2 || len(got.Withdrawn) != 1 {
		t.Fatalf("OpenAutoRules = %+v, %v", got, err)
	}
	if _, err := pack.OpenAutoRules(sealAuto(t, stranger, u), pub); !errors.Is(err, pack.ErrRulesKey) {
		t.Errorf("another key: %v", err)
	}
	if _, err := pack.OpenAutoRules(raw); !errors.Is(err, pack.ErrRulesKey) {
		t.Errorf("no key: %v", err)
	}

	// The two kinds of update are two formats and two signature domains:
	// a file of one is never read as a file of the other, whatever key
	// signed it.
	release := sealRules(t, key, fixtureUpdate(3))
	if _, err := pack.OpenAutoRules(release, pub); err == nil {
		t.Error("a release rules update was read as an automated one")
	}
	if _, err := pack.OpenRules(raw, pub); err == nil {
		t.Error("an automated rules update was read as a release one")
	}
	var env pack.RulesEnvelope
	if err := json.Unmarshal(release, &env); err != nil {
		t.Fatal(err)
	}
	env.Format = pack.AutoRulesFormat
	renamed, _ := json.Marshal(env)
	if _, err := pack.OpenAutoRules(renamed, pub); !errors.Is(err, pack.ErrRulesKey) {
		t.Errorf("a release update under the other format name: %v", err)
	}

	// A body that holds anything but the pattern list and the withdrawn
	// ids is refused as a whole.
	for name, body := range map[string]string{
		"a threshold":    `{"sequence":4,"issued":"2026-12-06T12:00:00Z","patterns":[{"id":"fixture.a-query","where":"query","match":"Zml4dHVyZQ=="}],"thresholds":{"rule-updates":0}}`,
		"an arming":      `{"sequence":4,"issued":"2026-12-06T12:00:00Z","patterns":[{"id":"fixture.a-query","where":"query","match":"Zml4dHVyZQ=="}],"arming":{"fixture.a-query":"reject"}}`,
		"a pattern flag": `{"sequence":4,"issued":"2026-12-06T12:00:00Z","patterns":[{"id":"fixture.a-query","where":"query","match":"Zml4dHVyZQ==","state":"refuse"}]}`,
		"trailing data":  `{"sequence":4,"issued":"2026-12-06T12:00:00Z","patterns":[{"id":"fixture.a-query","where":"query","match":"Zml4dHVyZQ=="}]} {}`,
	} {
		file, _ := json.Marshal(pack.RulesEnvelope{Format: pack.AutoRulesFormat, Body: []byte(body), Sig: ed25519.Sign(key, pack.AutoRulesMessage([]byte(body)))})
		if _, err := pack.OpenAutoRules(file, pub); !errors.Is(err, pack.ErrMalformed) {
			t.Errorf("%s: %v", name, err)
		}
	}
	for name, bad := range map[string][]byte{
		"empty":         nil,
		"too large":     make([]byte, pack.MaxRulesSize+1),
		"not JSON":      []byte("fixture"),
		"unknown field": []byte(strings.Replace(string(raw), `{"format"`, `{"extra":1,"format"`, 1)),
	} {
		if _, err := pack.OpenAutoRules(bad, pub); !errors.Is(err, pack.ErrMalformed) {
			t.Errorf("%s: %v", name, err)
		}
	}

	for name, c := range map[string]struct {
		change func(*pack.AutoRules)
		ok     bool
	}{
		"as it is":                    {func(u *pack.AutoRules) {}, true},
		"the most it may carry":       {func(u *pack.AutoRules) { u.Patterns = autoPatterns(0, pack.MaxAutoPatterns) }, true},
		"one more than it may carry":  {func(u *pack.AutoRules) { u.Patterns = autoPatterns(0, pack.MaxAutoPatterns+1) }, false},
		"only withdrawn ids":          {func(u *pack.AutoRules) { u.Patterns, u.Withdrawn = nil, []string{"fixture.auto-0-query"} }, true},
		"nothing at all":              {func(u *pack.AutoRules) { u.Patterns = nil }, false},
		"no sequence":                 {func(u *pack.AutoRules) { u.Sequence = 0 }, false},
		"no date":                     {func(u *pack.AutoRules) { u.Issued = time.Time{} }, false},
		"a place that does not exist": {func(u *pack.AutoRules) { u.Patterns[0].Where = "elsewhere" }, false},
		"one id twice":                {func(u *pack.AutoRules) { u.Patterns[1].ID = u.Patterns[0].ID }, false},
		"nothing to match":            {func(u *pack.AutoRules) { u.Patterns[0].Match = nil }, false},
		"carried and withdrawn":       {func(u *pack.AutoRules) { u.Withdrawn = []string{u.Patterns[0].ID} }, false},
		"a withdrawn id twice":        {func(u *pack.AutoRules) { u.Withdrawn = []string{"fixture.x-query", "fixture.x-query"} }, false},
		"a withdrawn id that is none": {func(u *pack.AutoRules) { u.Withdrawn = []string{"not an id"} }, false},
	} {
		u := fixtureAuto(4)
		c.change(&u)
		if err := u.Validate(); (err == nil) != c.ok {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// What one automated update may do over the one before it.
func TestAutoStep(t *testing.T) {
	prev := &pack.AutoRules{Sequence: 7, Issued: now, Patterns: autoPatterns(0, 10)}
	day := 24 * time.Hour
	with := func(issued time.Time, patterns []pack.Pattern, withdrawn ...string) *pack.AutoRules {
		return &pack.AutoRules{Sequence: 8, Issued: issued, Patterns: patterns, Withdrawn: withdrawn}
	}
	changed := autoPatterns(0, 10)
	changed[3].Match = []byte("fixture-other")
	moved := autoPatterns(0, 10)
	moved[3].Where = "body"
	for name, c := range map[string]struct {
		prev *pack.AutoRules
		next *pack.AutoRules
		at   time.Time
		ok   bool
	}{
		"the same list":                    {prev, with(now.Add(day), autoPatterns(0, 10)), now.Add(day), true},
		"the cap of new patterns":          {prev, with(now.Add(day), autoPatterns(0, 10+pack.MaxAutoNew)), now.Add(day), true},
		"one over the cap":                 {prev, with(now.Add(day), autoPatterns(0, 11+pack.MaxAutoNew)), now.Add(day), false},
		"the cap, issued the same hour":    {prev, with(now, autoPatterns(0, 10+pack.MaxAutoNew)), now, true},
		"over the cap, the same hour":      {prev, with(now, autoPatterns(0, 11+pack.MaxAutoNew)), now, false},
		"three days of patterns at once":   {prev, with(now.Add(3*day), autoPatterns(0, 10+3*pack.MaxAutoNew)), now.Add(3 * day), true},
		"more than three days of patterns": {prev, with(now.Add(3*day), autoPatterns(0, 11+3*pack.MaxAutoNew)), now.Add(3 * day), false},
		"a date ahead to add more":         {prev, with(now.Add(30*day), autoPatterns(0, 10+30*pack.MaxAutoNew)), now.Add(day), false},
		"dated before the one in force":    {prev, with(now.Add(-day), autoPatterns(0, 10)), now.Add(day), false},
		"a pattern with other bytes":       {prev, with(now.Add(day), changed), now.Add(day), false},
		"a pattern in another place":       {prev, with(now.Add(day), moved), now.Add(day), false},
		"a pattern dropped":                {prev, with(now.Add(day), autoPatterns(0, 9)), now.Add(day), false},
		"a pattern withdrawn":              {prev, with(now.Add(day), autoPatterns(0, 9), "fixture.auto-9-query"), now.Add(day), true},
		"withdrawn and others added":       {prev, with(now.Add(day), autoPatterns(1, 9+pack.MaxAutoNew), "fixture.auto-0-query"), now.Add(day), true},
		"withdrawn does not raise the cap": {prev, with(now.Add(day), autoPatterns(1, 10+pack.MaxAutoNew), "fixture.auto-0-query"), now.Add(day), false},
		"an id nobody had, withdrawn":      {prev, with(now.Add(day), autoPatterns(0, 10), "fixture.never-query"), now.Add(day), true},
		"the first one a host sees":        {nil, with(now, autoPatterns(0, pack.MaxAutoPatterns)), now, true},
		"the first one, dated ahead":       {nil, with(now.Add(3*day), autoPatterns(0, 2)), now, false},
	} {
		if err := c.next.Validate(); err != nil {
			t.Fatalf("%s: fixture: %v", name, err)
		}
		if err := pack.AutoStep(c.prev, c.next, c.at); (err == nil) != c.ok {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// The automation key adds. It does not change, replace or remove a pattern
// of the pack or of the release-key update.
func TestAutoRulesOverThePack(t *testing.T) {
	rule, site := fixtureParts(t)
	p := &pack.Pack{Rule: rule, Site: site}
	if len(p.Rule.Patterns) == 0 {
		t.Fatal("the fixture pack has no pattern")
	}
	// The release-key update brings one pattern of its own.
	release := pack.RulesUpdate{Sequence: 2, Issued: now, Patterns: []pack.Pattern{{ID: "fixture.release-query", Where: "query", Match: []byte("fixture-release")}}}
	base, _ := pack.WithRules(p, &release)
	own := base.Rule.Patterns[0]

	same := own
	other := own
	other.Match = []byte("fixture-something-else")
	elsewhere := own
	if elsewhere.Where == "body" {
		elsewhere.Where = "query"
	} else {
		elsewhere.Where = "body"
	}
	elsewhere.Header = ""
	fromRelease := release.Patterns[0]
	fromRelease.Match = []byte("fixture-not-the-release")
	for name, c := range map[string]struct {
		pattern pack.Pattern
		ok      bool
	}{
		"a new id":                              {autoPatterns(0, 1)[0], true},
		"a pack pattern as it is":               {same, true},
		"a pack pattern with other bytes":       {other, false},
		"a pack pattern in another place":       {elsewhere, false},
		"a release-update pattern, other bytes": {fromRelease, false},
	} {
		u := &pack.AutoRules{Sequence: 1, Issued: now, Patterns: []pack.Pattern{c.pattern}}
		if err := pack.AutoAgainst(base, u); (err == nil) != c.ok {
			t.Errorf("%s: %v", name, err)
		}
	}

	// Laid over the pack: the pack's own patterns are all still there,
	// first and unchanged; only ids the pack does not carry are added, and
	// a withdrawn id that names a pack pattern removes nothing.
	u := &pack.AutoRules{Sequence: 1, Issued: now, Patterns: append([]pack.Pattern{other}, autoPatterns(0, 2)...),
		Withdrawn: []string{release.Patterns[0].ID, base.Rule.Patterns[len(base.Rule.Patterns)-1].ID}}
	with, added := pack.WithAutoRules(base, u)
	if len(added) != 2 || len(with.Rule.Patterns) != len(base.Rule.Patterns)+2 {
		t.Fatalf("added %d patterns, %d in all over %d", len(added), len(with.Rule.Patterns), len(base.Rule.Patterns))
	}
	for i, pt := range base.Rule.Patterns {
		got := with.Rule.Patterns[i]
		if got.ID != pt.ID || got.Where != pt.Where || got.Header != pt.Header || string(got.Match) != string(pt.Match) {
			t.Fatalf("pattern %s of the pack changed: %+v", pt.ID, got)
		}
	}
	for _, pt := range added {
		if !strings.HasPrefix(pt.ID, "fixture.auto-") {
			t.Fatalf("added %s", pt.ID)
		}
	}
	if again, none := pack.WithAutoRules(base, nil); again != base || none != nil {
		t.Fatal("no update changed the pack")
	}
}

func TestPatternSum(t *testing.T) {
	a := pack.Pattern{ID: "fixture.a-query", Where: "query", Match: []byte("fixture")}
	b := a
	b.ID = "fixture.b-query"
	if a.Sum() != b.Sum() {
		t.Error("the id is part of the sum")
	}
	for name, change := range map[string]func(*pack.Pattern){
		"bytes":  func(p *pack.Pattern) { p.Match = []byte("fixturf") },
		"place":  func(p *pack.Pattern) { p.Where = "body" },
		"header": func(p *pack.Pattern) { p.Where, p.Header = "header", "x-fixture" },
	} {
		c := a
		change(&c)
		if c.Sum() == a.Sum() {
			t.Errorf("%s: the same sum", name)
		}
	}
}
