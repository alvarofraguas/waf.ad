package frontdoor

import (
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"web-edge-agent/telemetry/shape"
)

// A day counts MaxRuleCounts rules. A rule past that is not counted and is
// counted as left out; the rules the day holds go on counting.
func TestRuleCountsOfADayAreBounded(t *testing.T) {
	m := newMisses()
	m.enable()
	now := time.Date(2026, 12, 6, 9, 0, 0, 0, time.UTC)
	for i := 0; i < MaxRuleCounts; i++ {
		m.countRule("fixture.rule-"+strconv.Itoa(i), true, now)
	}
	if n := m.dropped.Load(); n != 0 || len(m.today.rules) != MaxRuleCounts {
		t.Fatalf("%d rules, %d left out", len(m.today.rules), n)
	}
	for i := 0; i < 5; i++ {
		m.countRule("fixture.more-"+strconv.Itoa(i), true, now)
	}
	if n := m.dropped.Load(); n != 5 || len(m.today.rules) != MaxRuleCounts {
		t.Fatalf("past the bound: %d rules, %d left out", len(m.today.rules), n)
	}
	m.countRule("fixture.rule-0", false, now)
	if c := *m.today.rules["fixture.rule-0"]; c != (RuleCount{"fixture.rule-0", 2, 1}) {
		t.Fatalf("a rule the day holds: %+v", c)
	}
	// The next day starts empty.
	m.countRule("fixture.more-0", true, now.Add(24*time.Hour))
	if len(m.today.rules) != 1 {
		t.Fatalf("the next day holds %d rules", len(m.today.rules))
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
