package pack_test

import (
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"
	cases "web-edge-agent/internal/case"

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
		out = append(out, pack.Pattern{ID: fmt.Sprintf("auto.fixture-%d-query", i), Where: "query", Match: []byte(fmt.Sprintf("fixture-auto-%d", i))})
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
	u.Withdrawn = []string{"auto.fixture-gone-query"}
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
		"a threshold":    `{"sequence":4,"issued":"2026-12-06T12:00:00Z","patterns":[{"id":"auto.fixture-a-query","where":"query","match":"Zml4dHVyZS1h"}],"thresholds":{"rule-updates":0}}`,
		"an arming":      `{"sequence":4,"issued":"2026-12-06T12:00:00Z","patterns":[{"id":"auto.fixture-a-query","where":"query","match":"Zml4dHVyZS1h"}],"arming":{"auto.fixture-a-query":"reject"}}`,
		"a pattern flag": `{"sequence":4,"issued":"2026-12-06T12:00:00Z","patterns":[{"id":"auto.fixture-a-query","where":"query","match":"Zml4dHVyZS1h","state":"refuse"}]}`,
		"trailing data":  `{"sequence":4,"issued":"2026-12-06T12:00:00Z","patterns":[{"id":"auto.fixture-a-query","where":"query","match":"Zml4dHVyZS1h"}]} {}`,
	} {
		file, _ := json.Marshal(pack.RulesEnvelope{Format: pack.AutoRulesFormat, Body: []byte(body), Sig: ed25519.Sign(key, pack.AutoRulesMessage([]byte(body)))})
		if _, err := pack.OpenAutoRules(file, pub); !errors.Is(err, pack.ErrMalformed) {
			t.Errorf("%s: %v", name, err)
		}
	}
	// The same body without the extra field is a file a host reads, so the
	// refusals above are about that field.
	plain := `{"sequence":4,"issued":"2026-12-06T12:00:00Z","patterns":[{"id":"auto.fixture-a-query","where":"query","match":"Zml4dHVyZS1h"}]}`
	file, _ := json.Marshal(pack.RulesEnvelope{Format: pack.AutoRulesFormat, Body: []byte(plain), Sig: ed25519.Sign(key, pack.AutoRulesMessage([]byte(plain)))})
	if _, err := pack.OpenAutoRules(file, pub); err != nil {
		t.Errorf("the body with nothing extra: %v", err)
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
		"only withdrawn ids":          {func(u *pack.AutoRules) { u.Patterns, u.Withdrawn = nil, []string{"auto.fixture-0-query"} }, true},
		"nothing at all":              {func(u *pack.AutoRules) { u.Patterns = nil }, false},
		"no sequence":                 {func(u *pack.AutoRules) { u.Sequence = 0 }, false},
		"no date":                     {func(u *pack.AutoRules) { u.Issued = time.Time{} }, false},
		"a place that does not exist": {func(u *pack.AutoRules) { u.Patterns[0].Where = "elsewhere" }, false},
		"one id twice":                {func(u *pack.AutoRules) { u.Patterns[1].ID = u.Patterns[0].ID }, false},
		"nothing to match":            {func(u *pack.AutoRules) { u.Patterns[0].Match = nil }, false},
		"carried and withdrawn":       {func(u *pack.AutoRules) { u.Withdrawn = []string{u.Patterns[0].ID} }, false},
		"a withdrawn id twice":        {func(u *pack.AutoRules) { u.Withdrawn = []string{"auto.fixture-x-query", "auto.fixture-x-query"} }, false},
		"a withdrawn id that is none": {func(u *pack.AutoRules) { u.Withdrawn = []string{"not an id"} }, false},
		"seven bytes to look for":     {func(u *pack.AutoRules) { u.Patterns[0].Match = []byte("fixture") }, false},
		"an id without the prefix":    {func(u *pack.AutoRules) { u.Patterns[0].ID = "fixture.auto-0-query" }, false},
		"the prefix without its dot":  {func(u *pack.AutoRules) { u.Patterns[0].ID = "autofixture-0-query" }, false},
		"the prefix further in":       {func(u *pack.AutoRules) { u.Patterns[0].ID = "sqli.auto.fixture-query" }, false},
		"a withdrawn id without it":   {func(u *pack.AutoRules) { u.Withdrawn = []string{"fixture.one-query"} }, false},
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
	const day, hour = 24 * time.Hour, time.Hour
	with := func(issued time.Time, patterns []pack.Pattern, withdrawn ...string) *pack.AutoRules {
		return &pack.AutoRules{Sequence: 8, Issued: issued, Patterns: patterns, Withdrawn: withdrawn}
	}
	seq := func(n uint64) *pack.AutoRules {
		return &pack.AutoRules{Sequence: n, Issued: now.Add(day), Patterns: autoPatterns(0, 10)}
	}
	first := func(n uint64) *pack.AutoRules {
		return &pack.AutoRules{Sequence: n, Issued: now, Patterns: autoPatterns(0, 2)}
	}
	changed := autoPatterns(0, 10)
	changed[3].Match = []byte("fixture-other")
	moved := autoPatterns(0, 10)
	moved[3].Where = "body"
	var never time.Time
	for name, c := range map[string]struct {
		prev *pack.AutoRules
		next *pack.AutoRules
		at   time.Time
		took time.Time
		seen uint64
		ok   bool
	}{
		"the same list":                         {prev, with(now.Add(day), autoPatterns(0, 10)), now.Add(day), never, 0, true},
		"the cap of new patterns":               {prev, with(now.Add(day), autoPatterns(0, 10+pack.MaxAutoNew)), now.Add(day), never, 0, true},
		"one over the cap":                      {prev, with(now.Add(day), autoPatterns(0, 11+pack.MaxAutoNew)), now.Add(day), never, 0, false},
		"one pattern inside the first day":      {prev, with(now.Add(11*hour), autoPatterns(0, 11)), now.Add(day), never, 0, false},
		"one pattern the same hour":             {prev, with(now, autoPatterns(0, 11)), now, never, 0, false},
		"a withdrawal inside the first day":     {prev, with(now.Add(hour), autoPatterns(0, 9), "auto.fixture-9-query"), now.Add(hour), never, 0, true},
		"the same list inside the first day":    {prev, with(now.Add(hour), autoPatterns(0, 10)), now.Add(hour), never, 0, true},
		"the second date after, an hour early":  {prev, with(now.Add(2*day-hour), autoPatterns(0, 10+2*pack.MaxAutoNew)), now.Add(2 * day), never, 0, true},
		"the second date after, one too many":   {prev, with(now.Add(2*day-hour), autoPatterns(0, 11+2*pack.MaxAutoNew)), now.Add(2 * day), never, 0, false},
		"three days of patterns at once":        {prev, with(now.Add(3*day), autoPatterns(0, 10+3*pack.MaxAutoNew)), now.Add(3 * day), never, 0, true},
		"more than three days of patterns":      {prev, with(now.Add(3*day), autoPatterns(0, 11+3*pack.MaxAutoNew)), now.Add(3 * day), never, 0, false},
		"a date ahead to add more":              {prev, with(now.Add(30*day), autoPatterns(0, 10+30*pack.MaxAutoNew)), now.Add(day), never, 0, false},
		"a day ahead, taken an hour ago":        {prev, with(now.Add(day), autoPatterns(0, 11)), now.Add(hour), now, 0, false},
		"three days by the date, one here":      {prev, with(now.Add(3*day), autoPatterns(0, 11+pack.MaxAutoNew)), now.Add(3 * day), now.Add(2 * day), 0, false},
		"three days by the date, one here, cap": {prev, with(now.Add(3*day), autoPatterns(0, 10+pack.MaxAutoNew)), now.Add(3 * day), now.Add(2 * day), 0, true},
		"one day by the date, a week here":      {prev, with(now.Add(day), autoPatterns(0, 11+pack.MaxAutoNew)), now.Add(7 * day), now, 0, false},
		"dated before the one in force":         {prev, with(now.Add(-day), autoPatterns(0, 10)), now.Add(day), never, 0, false},
		"a pattern with other bytes":            {prev, with(now.Add(day), changed), now.Add(day), never, 0, true},
		"a pattern in another place":            {prev, with(now.Add(day), moved), now.Add(day), never, 0, true},
		"a pattern dropped":                     {prev, with(now.Add(day), autoPatterns(0, 9)), now.Add(day), never, 0, true},
		"a pattern withdrawn":                   {prev, with(now.Add(day), autoPatterns(0, 9), "auto.fixture-9-query"), now.Add(day), never, 0, true},
		"withdrawn and others added":            {prev, with(now.Add(day), autoPatterns(1, 9+pack.MaxAutoNew), "auto.fixture-0-query"), now.Add(day), never, 0, true},
		"withdrawn does not raise the cap":      {prev, with(now.Add(day), autoPatterns(1, 10+pack.MaxAutoNew), "auto.fixture-0-query"), now.Add(day), never, 0, false},
		"an id nobody had, withdrawn":           {prev, with(now.Add(day), autoPatterns(0, 10), "auto.fixture-never-query"), now.Add(day), never, 0, true},
		"the first one a host sees":             {nil, with(now, autoPatterns(0, pack.MaxAutoPatterns)), now, never, 0, true},
		"the first one, dated ahead":            {nil, with(now.Add(3*day), autoPatterns(0, 2)), now, never, 0, false},
		"the same sequence":                     {prev, seq(7), now.Add(day), never, 0, false},
		"a lower sequence":                      {prev, seq(6), now.Add(day), never, 0, false},
		"a thousand above":                      {prev, seq(7 + pack.MaxAutoAhead), now.Add(day), never, 0, true},
		"a thousand and one above":              {prev, seq(8 + pack.MaxAutoAhead), now.Add(day), never, 0, false},
		"the highest number there is":           {prev, seq(1<<64 - 1), now.Add(day), never, 0, false},
		// Days are days of the calendar, by the dates and by the host's
		// clock: a host that asks once a day at any hour takes each day's
		// patterns, one that was away takes the days it was away, and
		// nothing is added twice on one date.
		"taken late, back 6 days 13 hours later": {prev, with(now.Add(7*day), autoPatterns(0, 10+7*pack.MaxAutoNew)), now.Add(7 * day), now.Add(11 * hour), 0, true},
		"the same, one more than seven days":     {prev, with(now.Add(7*day), autoPatterns(0, 11+7*pack.MaxAutoNew)), now.Add(7 * day), now.Add(11 * hour), 0, false},
		"asked earlier in the day, two dates on": {prev, with(now.Add(2*day), autoPatterns(0, 10+2*pack.MaxAutoNew)), now.Add(2*day - 3*hour), now.Add(6 * hour), 0, true},
		"asked an hour earlier the next day":     {prev, with(now.Add(day), autoPatterns(0, 10+pack.MaxAutoNew)), now.Add(day - hour), now, 0, true},
		"a second time on the date it was taken": {prev, with(now.Add(day), autoPatterns(0, 11)), now.Add(11 * hour), now.Add(-11 * hour), 0, false},
		"dated a day ahead, taken today":         {prev, with(now.Add(day), autoPatterns(0, 11)), now.Add(11 * hour), now, 0, false},
		"the clock set back":                     {prev, with(now.Add(day), autoPatterns(0, 11)), now, now.Add(day), 0, false},
		"the clock set back a week":              {prev, with(now.Add(day), autoPatterns(0, 11)), now.Add(-7 * day), now, 0, false},
		// An id with other bytes is a pattern taken away and one added.
		"other bytes inside the first day":    {prev, with(now.Add(hour), changed), now.Add(hour), never, 0, false},
		"other bytes and the cap of new ones": {prev, with(now.Add(day), append(changed[:10:10], autoPatterns(10, pack.MaxAutoNew)...)), now.Add(day), never, 0, false},
		"other bytes and one under the cap":   {prev, with(now.Add(day), append(changed[:10:10], autoPatterns(10, pack.MaxAutoNew-1)...)), now.Add(day), never, 0, true},
		"all dropped and the cap of new ones": {prev, with(now.Add(day), autoPatterns(100, pack.MaxAutoNew)), now.Add(day), never, 0, true},
		// The sequence of the first update a host takes from a key, and
		// what the host took from that key before.
		"the first one, a million":             {nil, first(pack.MaxAutoFirst), now, never, 0, true},
		"the first one, over a million":        {nil, first(pack.MaxAutoFirst + 1), now, never, 0, false},
		"none in force, below what it took":    {nil, first(39), now, never, 40, false},
		"none in force, what it took":          {nil, first(40), now, never, 40, true},
		"none in force, a thousand above that": {nil, first(40 + pack.MaxAutoAhead), now, never, 40, true},
		"none in force, further than that":     {nil, first(41 + pack.MaxAutoAhead), now, never, 40, false},
		"none in force, over a million before": {nil, first(pack.MaxAutoFirst + 500), now, never, pack.MaxAutoFirst, true},
		"in force, below what it took":         {prev, seq(8), now.Add(day), never, 900, false},
		"in force, above what it took":         {prev, seq(901), now.Add(day), never, 900, true},
	} {
		if err := c.next.Validate(); err != nil {
			t.Fatalf("%s: fixture: %v", name, err)
		}
		if err := pack.AutoStep(c.prev, c.next, c.at, c.took, c.seen); (err == nil) != c.ok {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// A host that missed an update takes the next one: what the update in
// force carried and the new one does not is taken away, named as withdrawn
// or not.
func TestAutoStepAfterAnUpdateWasMissed(t *testing.T) {
	const day = 24 * time.Hour
	one := &pack.AutoRules{Sequence: 1, Issued: now, Patterns: autoPatterns(0, 3)}
	two := &pack.AutoRules{Sequence: 2, Issued: now.Add(day), Patterns: autoPatterns(1, 2), Withdrawn: []string{"auto.fixture-0-query"}}
	three := &pack.AutoRules{Sequence: 3, Issued: now.Add(2 * day), Patterns: autoPatterns(1, 3)}
	for _, u := range []*pack.AutoRules{one, two, three} {
		if err := u.Validate(); err != nil {
			t.Fatal(err)
		}
	}
	if err := pack.AutoStep(one, two, now.Add(day), now, 1); err != nil {
		t.Fatalf("the update that withdraws: %v", err)
	}
	// The host that saw update 1 only.
	if err := pack.AutoStep(one, three, now.Add(2*day), now, 1); err != nil {
		t.Fatalf("the update after the one that was missed: %v", err)
	}
	if added, withdrawn := pack.AutoDiff(one, three); added != 1 || withdrawn != 1 {
		t.Fatalf("update 3 over update 1: %d added, %d taken away", added, withdrawn)
	}
	// The same id with other bytes: one taken away, one added.
	reused := &pack.AutoRules{Sequence: 4, Issued: now.Add(3 * day), Patterns: autoPatterns(1, 3)}
	reused.Patterns[0].Match = []byte("fixture-other-bytes")
	if added, withdrawn := pack.AutoDiff(three, reused); added != 1 || withdrawn != 1 {
		t.Fatalf("an id with other bytes: %d added, %d taken away", added, withdrawn)
	}
	if added, withdrawn := pack.AutoDiff(nil, one); added != 3 || withdrawn != 0 {
		t.Fatalf("the first update: %d added, %d taken away", added, withdrawn)
	}
}

// An automated pattern looks for at least eight bytes as the matcher folds
// them, whoever checks it.
func TestAutoPatternSize(t *testing.T) {
	for match, ok := range map[string]bool{
		"fixture8":         true,
		"fixture":          false,
		"FIXTURE8":         true,
		"fix   ture":       true,  // "fix ture"
		"fix \t\n ure":     false, // "fix ure"
		"fi^x^t^u^r^e":     false,
		"a/**/b/**/c":      false, // "a b c"
		"/a/./b//c":        false, // "/a/b/c"
		"   \t\n   \r\n  ": false,
		"fixture-of-bytes": true,
	} {
		u := pack.AutoRules{Sequence: 1, Issued: now, Patterns: []pack.Pattern{{ID: "auto.fixture-size-query", Where: "query", Match: []byte(match)}}}
		if err := u.Validate(); (err == nil) != ok {
			t.Errorf("%q: %v", match, err)
		}
	}
	// A pattern of a pack or of a release-key update is not held to it.
	u := fixtureUpdate(4)
	u.Patterns[0].Match = []byte("fix")
	if err := u.Validate(); err != nil {
		t.Errorf("a short pattern of the release-key update: %v", err)
	}
}

// The most patterns an update may carry fit in the largest file a host
// reads, and one that is a quarter longer than the shortest does not: the
// size of the file is the bound a publisher meets.
func TestAutoRulesBoundFitsTheFile(t *testing.T) {
	_, key := newKey(t)
	list := func(n int, match string) []byte {
		u := pack.AutoRules{Sequence: pack.MaxAutoFirst, Issued: now}
		for i := 0; i < n; i++ {
			u.Patterns = append(u.Patterns, pack.Pattern{ID: fmt.Sprintf("auto.%d", i), Where: "path", Match: []byte(match)})
		}
		return sealAuto(t, key, u)
	}
	if n := len(list(pack.MaxAutoPatterns, "fixture8")); n > pack.MaxRulesSize {
		t.Fatalf("%d of the shortest patterns are %d bytes, over the %d a file may have", pack.MaxAutoPatterns, n, pack.MaxRulesSize)
	}
	if n := len(list(pack.MaxAutoPatterns*5/4, "fixture8")); n <= pack.MaxRulesSize {
		t.Fatalf("a quarter more than the bound still fits (%d bytes): the bound is not the file's", n)
	}
	// A pattern of an ordinary size: an id that names its family and its
	// place, and 24 bytes.
	typical := func(n int) []byte {
		u := pack.AutoRules{Sequence: pack.MaxAutoFirst, Issued: now}
		for i := 0; i < n; i++ {
			u.Patterns = append(u.Patterns, pack.Pattern{ID: fmt.Sprintf("auto.sqli-fixture-%04d-query", i), Where: "query", Match: []byte("fixture-marker-of-24-byt")})
		}
		return sealAuto(t, key, u)
	}
	if len(typical(2500)) > pack.MaxRulesSize || len(typical(2600)) <= pack.MaxRulesSize {
		t.Fatalf("2500 ordinary patterns are %d bytes, 2600 are %d", len(typical(2500)), len(typical(2600)))
	}
}

// The family of an id, and the content a sum is taken over.
func TestFamilyAndContent(t *testing.T) {
	for id, want := range map[string]string{
		"cmdi.address-chain": "cmdi", "sqli.quote-operator": "sqli", "auto.cmdi-fixture-query": "cmdi",
		"auto.cmdi.fixture": "cmdi", "auto.xss-fixture": "xss", "auto.fixture": "fixture", "rules.update": "rules",
		"script_hash_changed": "script_hash_changed", "autocmdi.fixture": "autocmdi",
	} {
		if got := cases.Family(id); got != want {
			t.Errorf("Family(%q) = %q, want %q", id, got, want)
		}
	}
	base := pack.Pattern{Where: "header", Header: "X-Fixture", Match: []byte("fixture marker")}
	same := []pack.Pattern{
		{Where: "header", Header: "x-fixture", Match: []byte("fixture marker")},
		{Where: "header", Header: "X_FIXTURE", Match: []byte("FIXTURE  \tMarker")},
		{Where: "header", Header: "X-Fixture", Match: []byte("fixture/**/marker")},
	}
	for _, p := range same {
		if p.Sum() != base.Sum() {
			t.Errorf("%q %q has another sum", p.Header, p.Match)
		}
	}
	other := []pack.Pattern{
		{Where: "header", Header: "X-Other", Match: []byte("fixture marker")},
		{Where: "header", Header: "*", Match: []byte("fixture marker")},
		{Where: "query", Match: []byte("fixture marker")},
		{Where: "header", Header: "X-Fixture", Match: []byte("fixture marker ")},
	}
	for _, p := range other {
		if p.Sum() == base.Sum() {
			t.Errorf("%s %q %q has the same sum", p.Where, p.Header, p.Match)
		}
	}
}

// The ids of automated patterns are their own: a pack and a release-key
// update hold none, so an automated pattern never has the id of a pattern
// that is theirs now or in a later release.
func TestAutoPrefixIsNotForPacksOrReleaseUpdates(t *testing.T) {
	_, key := newKey(t)
	pub := key.Public().(ed25519.PublicKey)
	u := fixtureUpdate(4)
	u.Patterns[0].ID = "auto.fixture-0-query"
	if _, err := pack.OpenRules(sealRules(t, key, u), pub); err == nil || !strings.Contains(err.Error(), "kept for automated patterns") {
		t.Errorf("a release-key update with an automated id: %v", err)
	}
	rule, _ := fixtureParts(t)
	rule.Sequence, rule.Expires = 1, now.Add(time.Hour)
	if err := rule.Validate(); err != nil {
		t.Fatal(err)
	}
	rule.Patterns = append(rule.Patterns, pack.Pattern{ID: "auto.fixture-0-query", Where: "query", Match: []byte("fixture")})
	if err := rule.Validate(); err == nil || !strings.Contains(err.Error(), "kept for automated patterns") {
		t.Errorf("a rule part with an automated id: %v", err)
	}
	// A release that later names a pattern as an automated one does:
	// the file with the plain id is refused as an automated update, and
	// the one with the automated id as a release-key update. The two
	// lists cannot come to share an id.
	later := pack.Pattern{ID: "sqli.fixture-later-query", Where: "query", Match: []byte("fixture-later")}
	if err := (&pack.AutoRules{Sequence: 1, Issued: now, Patterns: []pack.Pattern{later}}).Validate(); err == nil {
		t.Error("an automated update carries the id of a release pattern")
	}
}

// Laid over the pack: the pack's own patterns are all still there, first
// and unchanged, and a withdrawn id removes nothing of the pack.
func TestAutoRulesOverThePack(t *testing.T) {
	rule, site := fixtureParts(t)
	p := &pack.Pack{Rule: rule, Site: site}
	if len(p.Rule.Patterns) == 0 {
		t.Fatal("the fixture pack has no pattern")
	}
	release := pack.RulesUpdate{Sequence: 2, Issued: now, Patterns: []pack.Pattern{{ID: "fixture.release-query", Where: "query", Match: []byte("fixture-release")}}}
	base, _ := pack.WithRules(p, &release)
	// A file that was not validated, with the id of a pack pattern and
	// other bytes: the pack's pattern stays.
	other := base.Rule.Patterns[0]
	other.Match = []byte("fixture-something-else")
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
		if !strings.HasPrefix(pt.ID, pack.AutoPrefix) {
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
