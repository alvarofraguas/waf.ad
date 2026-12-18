package frontdoor

import (
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"web-edge-agent/telemetry/batch"
	"web-edge-agent/telemetry/shape"
)

// A day counts MaxRuleCounts rules for a front door. The rules the project
// published have their place first: however many rules of the operator's
// own pack matched before, a published rule is counted by its id. An own
// rule has a place of its own while one is spare, and the others are
// counted together under batch.Own, so no match is left out of the day.
func TestRuleCountsOfADayAreBounded(t *testing.T) {
	now := time.Date(2026, 12, 6, 9, 0, 0, 0, time.UTC)
	published := batch.ReleaseRules()
	if len(published)+len(batch.ShapeRules()) >= MaxRuleCounts {
		t.Fatalf("%d published rules do not fit in the %d of a day", len(published)+len(batch.ShapeRules()), MaxRuleCounts)
	}
	total := func(m *misses) (n, refused uint64) {
		for _, c := range m.today.rules {
			n, refused = n+c.N, refused+c.Refused
		}
		return n, refused
	}

	// More own rules than the day holds, each matched once and refused.
	m := newMisses()
	m.enable()
	const own = MaxRuleCounts + 500
	for i := 0; i < own; i++ {
		m.countRule("fixture.rule-"+strconv.Itoa(i), false, true, now)
	}
	if n := m.dropped.Load(); n != 0 || len(m.today.rules) != MaxRuleCounts {
		t.Fatalf("%d rules, %d left out", len(m.today.rules), n)
	}
	together := m.today.rules[batch.Own]
	if together == nil || together.N != own-(MaxRuleCounts-1) || together.Refused != together.N {
		t.Fatalf("the own rules without a place: %+v", together)
	}
	if n, refused := total(m); n != own || refused != own {
		t.Fatalf("%d matches and %d refusals counted of %d", n, refused, own)
	}
	// A rule the day holds is counted where it is.
	m.countRule("fixture.rule-0", false, false, now)
	if c := *m.today.rules["fixture.rule-0"]; c != (RuleCount{"fixture.rule-0", 2, 1}) {
		t.Fatalf("a rule the day holds: %+v", c)
	}

	// Then every published rule matches: each is counted by its id, and
	// the own rules that gave their places are counted together.
	for _, id := range append(published, batch.ShapeRules()...) {
		m.countRule(id, true, true, now)
	}
	if n := m.dropped.Load(); n != 0 || len(m.today.rules) != MaxRuleCounts {
		t.Fatalf("with the published rules: %d rules, %d left out", len(m.today.rules), n)
	}
	for _, id := range append(published, batch.ShapeRules()...) {
		if c := m.today.rules[id]; c == nil || *c != (RuleCount{id, 1, 1}) {
			t.Fatalf("published rule %s: %+v", id, c)
		}
	}
	all := uint64(own + 1 + len(published) + len(batch.ShapeRules()))
	if n, _ := total(m); n != all {
		t.Fatalf("%d matches counted of %d", n, all)
	}
	if kept := len(m.today.own); kept != MaxRuleCounts-1-len(published)-len(batch.ShapeRules()) {
		t.Fatalf("%d own rules keep a place of their own", kept)
	}
	// An own rule that gave its place is counted with the others from then on.
	last := "fixture.rule-" + strconv.Itoa(MaxRuleCounts-2)
	before := m.today.rules[batch.Own].N
	m.countRule(last, false, false, now)
	if m.today.rules[last] != nil || m.today.rules[batch.Own].N != before+1 {
		t.Fatalf("an own rule without a place was not counted with the others")
	}

	// What is written is read back the same, across a restart.
	f, _, _ := m.file(now)
	if len(f.Rules) != MaxRuleCounts {
		t.Fatalf("%d rules written", len(f.Rules))
	}
	isPublished := func(id string) bool { return batch.Release().Has(id) }
	again := newMisses()
	again.enable()
	again.restore(f, isPublished, now)
	if n, _ := total(again); n != all+1 || len(again.today.rules) != MaxRuleCounts || len(again.today.own) != len(m.today.own) {
		t.Fatalf("read back: %d matches in %d rules, %d own", n, len(again.today.rules), len(again.today.own))
	}
	// A file of own rules only, as a front door before this one wrote it,
	// still leaves the published rules their place.
	old := &MissFile{Schema: missSchema, Day: missDay(now)}
	for i := 0; i < MaxRuleCounts; i++ {
		old.Rules = append(old.Rules, RuleCount{"fixture.rule-" + strconv.Itoa(i), 1, 0})
	}
	again = newMisses()
	again.enable()
	again.restore(old, isPublished, now)
	again.countRule(published[0], true, false, now)
	if c := again.today.rules[published[0]]; c == nil || c.N != 1 || again.dropped.Load() != 0 {
		t.Fatalf("a published rule after a full file: %+v", c)
	}
	if n, _ := total(again); n != MaxRuleCounts+1 {
		t.Fatalf("%d matches after a full file", n)
	}

	// Past the bound a rule is left out only when published rules hold
	// every place, which the published set does not reach.
	full := newMisses()
	full.enable()
	for i := 0; i < MaxRuleCounts; i++ {
		full.countRule("fixture.published-"+strconv.Itoa(i), true, true, now)
	}
	full.countRule("fixture.published-more", true, true, now)
	full.countRule("fixture.own", false, true, now)
	if n := full.dropped.Load(); n != 2 || len(full.today.rules) != MaxRuleCounts {
		t.Fatalf("a day full of published rules: %d rules, %d left out", len(full.today.rules), n)
	}

	// The next day starts empty.
	m.countRule("fixture.more-0", false, true, now.Add(24*time.Hour))
	if len(m.today.rules) != 1 || len(m.today.own) != 1 {
		t.Fatalf("the next day holds %d rules", len(m.today.rules))
	}
}

// A rule of the rules update laid over the pack is a published rule, as one
// of the rule part of this version and a shape rule of the front door are;
// a rule of the pack alone is not.
func TestPublishedRuleOfAConfig(t *testing.T) {
	c := &Config{RulesPublished: map[string]bool{"fixture.update-rule": true}}
	for id, want := range map[string]bool{
		batch.ReleaseRules()[0]: true, batch.ShapeRules()[0]: true, "fixture.update-rule": true,
		"fixture.own-rule": false, batch.Own: false, "": false,
	} {
		if got := c.publishedRule(id); got != want {
			t.Errorf("publishedRule(%q) = %v, want %v", id, got, want)
		}
	}
	var none *Config
	if none.publishedRule("fixture.update-rule") || !none.publishedRule(batch.ReleaseRules()[0]) {
		t.Error("without a configuration the published rules are those of the release")
	}
}

// likelyTwice is a session that is known and refused twice by rule from src,
// for one shape on one path: everything a refusal counted as likely wrong
// asks of one session. It reports whether the second refusal was counted.
func likelyTwice(m *misses, key [32]byte, src netip.Addr, rule string, now time.Time) bool {
	for i := 0; i < likelyForwarded; i++ {
		m.visitors.passed([][32]byte{key}, now)
	}
	r := refusal{src: src, sessions: [][32]byte{key}, rule: rule, where: "query", shape: "W'=9", path: "/p"}
	m.noteRefused(r, now.Add(likelyKnownFor))
	m.mu.Lock()
	m.roll(now.Add(likelyKnownFor))
	before := len(m.today.likely)
	m.mu.Unlock()
	m.noteRefused(r, now.Add(likelyKnownFor+likelyRetryMin))
	return len(m.today.likely) == before+1
}

func sessionKey(i int) (k [32]byte) {
	k[0], k[1], k[2] = byte(i), byte(i>>8), 1
	return k
}

func sourceOf(i int) netip.Addr {
	return netip.AddrFrom4([4]byte{198, 18, byte(i >> 8), byte(i)})
}

// The tables of the day's sessions and refused sources hold maxVisitors
// each. A session that was forgotten to make room has to be known again,
// and from the moment a refused source was forgotten the day counts no
// refusal as likely wrong: what refused that source is no longer known.
func TestVisitorTablesFailClosed(t *testing.T) {
	now := time.Date(2026, 12, 6, 9, 0, 0, 0, time.UTC)

	// A session forgotten between its requests and its refusals.
	m := newMisses()
	m.enable()
	first := sessionKey(0)
	for i := 0; i < likelyForwarded; i++ {
		m.visitors.passed([][32]byte{first}, now)
	}
	for i := 1; i <= maxVisitors; i++ {
		m.visitors.passed([][32]byte{sessionKey(i)}, now)
	}
	if n := m.visitors.sessions.len(); n != maxVisitors {
		t.Fatalf("%d sessions kept, the bound is %d", n, maxVisitors)
	}
	r := refusal{src: sourceOf(1), sessions: [][32]byte{first}, rule: "fixture.rule", where: "query", shape: "W'=9", path: "/p"}
	m.noteRefused(r, now.Add(likelyKnownFor))
	m.noteRefused(r, now.Add(likelyKnownFor+likelyRetryMin))
	if len(m.today.likely) != 0 {
		t.Fatalf("a session that was forgotten was counted: %+v", m.today.likely)
	}

	// A refused source forgotten to make room.
	m = newMisses()
	m.enable()
	if !likelyTwice(m, sessionKey(0), sourceOf(0), "fixture.rule", now) {
		t.Fatal("nothing is counted with room in the tables")
	}
	for i := 1; i <= maxVisitors; i++ {
		m.noteRefused(refusal{src: sourceOf(i), rule: "fixture.other"}, now.Add(likelyKnownFor))
	}
	if n := m.visitors.sources.len(); n != maxVisitors || !m.visitors.lost {
		t.Fatalf("%d sources kept, lost %v", n, m.visitors.lost)
	}
	if likelyTwice(m, sessionKey(7), sourceOf(maxVisitors+7), "fixture.rule", now) {
		t.Fatal("a refusal was counted after a refused source was forgotten")
	}
	// The next day the tables are empty and count again.
	if !likelyTwice(m, sessionKey(8), sourceOf(8), "fixture.rule", now.Add(24*time.Hour)) {
		t.Fatal("nothing is counted the day after")
	}
}

// A front door counts LikelyPerDay refusals as likely wrong in a day, over
// all its rules.
func TestLikelyWrongPerDay(t *testing.T) {
	m := newMisses()
	m.enable()
	now := time.Date(2026, 12, 6, 9, 0, 0, 0, time.UTC)
	counted := 0
	for i := 0; i < LikelyPerDay+LikelyPerRule; i++ {
		// A rule gives LikelyPerRule: enough rules to pass the day's bound.
		if likelyTwice(m, sessionKey(i), sourceOf(i), "fixture.rule-"+strconv.Itoa(i/LikelyPerRule), now) {
			counted++
		}
	}
	if counted != LikelyPerDay || len(m.today.likely) != LikelyPerDay {
		t.Fatalf("%d counted, %d kept, the bound is %d", counted, len(m.today.likely), LikelyPerDay)
	}
	if m.dropped.Load() != LikelyPerRule {
		t.Fatalf("%d left out", m.dropped.Load())
	}
}

// The file fits its bound with the rule counts and the refusals counted as
// likely wrong of both days full of the longest entries, beside every other
// table, and is read back whole.
func TestMissFileFitsWithRuleAndLikelyTablesFull(t *testing.T) {
	for _, mark := range []string{`"`, "<", "\n"} {
		dir := t.TempDir()
		s := missSite(t, TelemetryKeep, func(o *Options) { o.StateDir = dir })
		m := s.srv.misses
		long := func(i, max int) string {
			n := strconv.Itoa(i)
			return strings.Repeat(mark, max-len(n)) + n
		}
		fill := func(now time.Time) {
			m.mu.Lock()
			defer m.mu.Unlock()
			m.roll(now)
			for i := 0; i < MissPerDay; i++ {
				m.add(missTableKey{TierProven, "secretfile", "header", "user-agent", long(i, shape.Max)}, MaxMissCount, now)
			}
			for i := 0; i < MaxRuleCounts; i++ {
				rule := long(i, maxRecRule)
				m.today.rules[rule] = &RuleCount{Rule: rule, N: MaxMissCount, Refused: MaxMissCount}
			}
			for i := 0; i < LikelyPerDay; i++ {
				m.today.likely = append(m.today.likely, LikelyWrong{Rule: long(i, maxRecRule), Where: "query", Shape: long(i, shape.Max)})
			}
			m.dirty = true
		}
		fill(s.srv.opt.Now())
		s.advance(24 * time.Hour)
		fill(s.srv.opt.Now())
		for i := 0; i < maxRefusedShapes; i++ {
			m.keepRefused(long(0, maxRecRule), "header", long(i, shape.Max))
		}
		s.srv.Tick()
		info, err := os.Stat(filepath.Join(dir, FileMisses))
		if err != nil || info.Size() > MaxMissFile {
			t.Fatalf("%q: the file has %d bytes, the bound is %d: %v", mark, info.Size(), MaxMissFile, err)
		}
		f, _, _ := m.file(s.srv.opt.Now())
		if f == nil || len(f.Rules) != MaxRuleCounts || len(f.BeforeRules) != MaxRuleCounts || len(f.Likely) != LikelyPerDay ||
			len(f.BeforeLikely) != LikelyPerDay || len(f.Records) != MissPerDay || len(f.BeforeRecords) != MissPerDay || len(f.Refused) != maxRefusedShapes {
			t.Fatalf("%q: the file does not hold every table full", mark)
		}
		if data, err := f.encode(); err != nil || len(data) != int(info.Size()) || len(f.Rules) != MaxRuleCounts || len(f.Refused) != maxRefusedShapes {
			t.Fatalf("%q: written %d bytes, encoded %d, %v: something was left out to fit", mark, info.Size(), len(data), err)
		}
	}
}
