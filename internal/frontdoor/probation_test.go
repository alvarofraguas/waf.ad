package frontdoor

import (
	"bytes"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	cases "web-edge-agent/internal/case"
	"web-edge-agent/internal/pack"
)

// Documentation addresses (RFC 5737, RFC 3849).
var (
	probA = netip.MustParseAddr("192.0.2.10")
	probB = netip.MustParseAddr("192.0.2.20")
	probC = netip.MustParseAddr("2001:db8::30")
	probD = netip.MustParseAddr("198.51.100.40")
)

const probID = "auto.fixture-path"

var probStart = time.Date(2026, 12, 6, 9, 0, 0, 0, time.UTC)

func probPattern(id string) pack.Pattern {
	return pack.Pattern{ID: id, Where: "path", Match: []byte("/" + id)}
}

func probConfig(seq uint64, ids ...string) *Config {
	cfg := &Config{}
	var added []pack.Pattern
	for _, id := range ids {
		added = append(added, probPattern(id))
	}
	cfg.SetAuto(seq, added)
	return cfg
}

// probConfigOf is a configuration whose automated update holds patterns.
func probConfigOf(seq uint64, patterns ...pack.Pattern) *Config {
	cfg := &Config{}
	cfg.SetAuto(seq, patterns)
	return cfg
}

// probMatch is a match of the pattern as probConfig has it.
func probMatch(p *probation, id string, src netip.Addr, now time.Time) bool {
	return p.Match(id, probPattern(id).Sum(), src, now)
}

// A step of a probation story: at a time after the pattern arrived, the
// pattern matches a source, another rule refuses a source, or nothing
// happens but the clock.
type probStep struct {
	after  time.Duration
	match  netip.Addr
	refuse netip.Addr
}

func TestProbationStates(t *testing.T) {
	const min, hour, day = time.Minute, time.Hour, 24 * time.Hour
	m := func(after time.Duration, src netip.Addr) probStep { return probStep{after: after, match: src} }
	r := func(after time.Duration, src netip.Addr) probStep { return probStep{after: after, refuse: src} }
	at := func(after time.Duration) probStep { return probStep{after: after} }
	// three sources match and nobody refuses them: held 11 minutes later.
	three := []probStep{m(hour, probA), m(hour, probB), m(hour, probC), at(hour + 11*min)}
	then := func(steps []probStep, more ...probStep) []probStep {
		return append(append([]probStep{}, steps...), more...)
	}
	for name, c := range map[string]struct {
		steps []probStep
		want  string
	}{
		"new, nothing matched":                           {[]probStep{at(hour)}, ProbationObserve},
		"nothing matched for three days":                 {[]probStep{at(3 * day)}, ProbationObserve},
		"nothing matched just under a week":              {[]probStep{at(7*day - min)}, ProbationObserve},
		"nothing matched for a week":                     {[]probStep{at(7 * day)}, ProbationRefuse},
		"refused before the match":                       {[]probStep{r(hour, probA), m(hour+9*min, probA), at(day)}, ProbationRefuse},
		"refused after the match":                        {[]probStep{m(hour, probA), r(hour+9*min, probA), at(day)}, ProbationRefuse},
		"refused at the edge of the window, before":      {[]probStep{r(hour, probA), m(hour+10*min, probA), at(day)}, ProbationRefuse},
		"refused at the edge of the window, after":       {[]probStep{m(hour, probA), r(hour+10*min, probA), at(day)}, ProbationRefuse},
		"matched and answered, not a day old":            {[]probStep{m(hour, probA), r(hour+min, probA), at(day - min)}, ProbationObserve},
		"a match waits at the day mark":                  {[]probStep{m(day-min, probA), at(day)}, ProbationObserve},
		"that match answered":                            {[]probStep{m(day-min, probA), at(day), r(day+min, probA), at(day + 2*min)}, ProbationRefuse},
		"two sources, both refused":                      {[]probStep{m(hour, probA), m(hour, probC), r(hour+min, probA), r(hour+2*min, probC), at(day)}, ProbationRefuse},
		"one source nobody refused":                      {[]probStep{m(hour, probA), at(hour + 11*min)}, ProbationObserve},
		"one such source is no promotion either":         {[]probStep{m(hour, probA), at(hour + 11*min), at(day), at(8 * day)}, ProbationObserve},
		"refused too long before":                        {[]probStep{r(hour, probA), m(hour+11*min, probA), at(hour + 22*min), at(8 * day)}, ProbationObserve},
		"refused too long after":                         {[]probStep{m(hour, probA), at(hour + 11*min), r(hour+12*min, probA), at(8 * day)}, ProbationObserve},
		"two sources nobody refused":                     {[]probStep{m(hour, probA), m(hour, probB), at(hour + 11*min), at(8 * day)}, ProbationObserve},
		"three sources nobody refused":                   {three, ProbationHeld},
		"three such sources on three days":               {[]probStep{m(hour, probA), at(2 * hour), m(day, probB), at(day + hour), m(2*day, probC), at(2*day + 11*min)}, ProbationHeld},
		"one source three times is one source":           {[]probStep{m(hour, probA), at(2 * hour), m(3*hour, probA), at(4 * hour), m(5*hour, probA), at(6 * hour)}, ProbationObserve},
		"three sources, one of them refused":             {[]probStep{m(hour, probA), m(hour, probB), m(hour, probC), r(hour+min, probB), at(hour + 11*min)}, ProbationObserve},
		"a fourth source after two":                      {[]probStep{m(hour, probA), m(hour, probB), at(2 * hour), m(3*hour, probD), at(4 * hour)}, ProbationHeld},
		"still inside the window":                        {[]probStep{m(hour, probA), m(hour, probB), m(hour, probC), at(hour + 9*min)}, ProbationObserve},
		"held stays held when the sources are refused":   {then(three, r(2*hour, probA), m(2*hour+min, probA), at(5*day)), ProbationHeld},
		"held just under a week":                         {then(three, at(hour+11*min+7*day-min)), ProbationHeld},
		"held ends after a week":                         {then(three, at(hour+11*min+7*day)), ProbationObserve},
		"after the hold it is observed from the start":   {then(three, at(hour+11*min+7*day), at(hour+11*min+14*day-min)), ProbationObserve},
		"after the hold, a quiet week":                   {then(three, at(hour+11*min+7*day), at(hour+11*min+14*day)), ProbationRefuse},
		"after the hold, three such sources again":       {then(three, at(8*day), m(9*day, probA), m(9*day, probB), m(9*day, probD), at(9*day+11*min)), ProbationHeld},
		"refuse stays refuse on a source nobody refused": {[]probStep{at(7 * day), m(8*day, probA), m(8*day, probB), m(8*day, probC), at(9 * day)}, ProbationRefuse},
	} {
		p := newProbation()
		p.Sync(probConfig(1, probID), probStart)
		for _, s := range c.steps {
			now := probStart.Add(s.after)
			switch {
			case s.match.IsValid():
				probMatch(p, probID, s.match, now)
			case s.refuse.IsValid():
				p.Refused(s.refuse, now)
			}
			p.Tick(now)
		}
		if got := p.state(probID); got != c.want {
			t.Errorf("%s: %s, want %s", name, got, c.want)
		}
	}
}

// A pattern refuses only in the state refuse, and only when the tracker
// knows it with the bytes the request's configuration has for it: a
// configuration on its way in or out is observed, never refused.
func TestProbationGate(t *testing.T) {
	p := newProbation()
	if probMatch(p, probID, probA, probStart) {
		t.Fatal("a pattern refuses with no automated update in force")
	}
	p.Sync(probConfig(1, probID, "auto.fixture-held-path"), probStart)
	if probMatch(p, probID, probA, probStart) {
		t.Fatal("a pattern in observe refuses")
	}
	p.Refused(probA, probStart.Add(time.Minute))
	for _, src := range []netip.Addr{probB, probC, probD} {
		probMatch(p, "auto.fixture-held-path", src, probStart.Add(time.Hour))
	}
	p.Tick(probStart.Add(24 * time.Hour))
	later := probStart.Add(25 * time.Hour)
	if !probMatch(p, probID, probB, later) {
		t.Fatal("a pattern in refuse does not refuse")
	}
	if probMatch(p, "auto.fixture-held-path", probA, later) {
		t.Fatal("a held pattern refuses")
	}
	// The id is in refuse; a request whose configuration has other bytes
	// under it, or an id the tracker never took, is observed.
	if p.Match(probID, pack.Pattern{Where: "path", Match: []byte("/other")}.Sum(), probB, later) {
		t.Fatal("a pattern refuses with bytes the tracker did not try")
	}
	if p.Match("auto.fixture-unknown-path", probPattern("auto.fixture-unknown-path").Sum(), probB, later) {
		t.Fatal("a pattern the tracker does not know refuses")
	}
	// The next update withdraws it: a request still judged with the
	// configuration before is observed.
	p.Sync(probConfig(2, "auto.fixture-held-path"), later)
	if probMatch(p, probID, probB, later) {
		t.Fatal("a withdrawn pattern refuses for a request of the configuration before")
	}
}

// The states are per pattern id and follow the update: a withdrawn pattern
// loses its state, a pattern that comes back starts again, one whose bytes
// changed starts again, the others keep theirs, and with no automated
// update in force there are no states.
func TestProbationFollowsTheUpdate(t *testing.T) {
	const a, b, c, d = "auto.fixture-a-path", "auto.fixture-b-path", "auto.fixture-c-path", "auto.fixture-d-path"
	week := 7 * 24 * time.Hour
	p := newProbation()
	p.Sync(probConfig(1, a, b, c), probStart)
	p.Tick(probStart.Add(week))
	for _, id := range []string{a, b, c} {
		if got := p.state(id); got != ProbationRefuse {
			t.Fatalf("%s: %s", id, got)
		}
	}
	// Update 2 withdraws a and b and adds d.
	later := probStart.Add(week + time.Hour)
	p.Sync(probConfig(2, c, d), later)
	for id, want := range map[string]string{a: "", b: "", c: ProbationRefuse, d: ProbationObserve} {
		if got := p.state(id); got != want {
			t.Fatalf("after update 2, %s: %q, want %q", id, got, want)
		}
	}
	// Update 3 brings a back: it starts again. c has other bytes: again.
	cfg := probConfig(3, a, c, d)
	cfg.Auto[c] = pack.Pattern{Where: "path", Match: []byte("/fixture-other")}.Sum()
	p.Sync(cfg, later.Add(time.Hour))
	for _, id := range []string{a, c, d} {
		if got := p.state(id); got != ProbationObserve {
			t.Fatalf("after update 3, %s: %q", id, got)
		}
	}
	// With no automated update in force the states are gone, and a
	// pattern that comes back starts in observe.
	p.Tick(later.Add(2 * week))
	if got := p.state(d); got != ProbationRefuse {
		t.Fatalf("before the update left: %q", got)
	}
	p.Sync(&Config{}, later.Add(2*week))
	if probMatch(p, d, probA, later.Add(2*week)) || p.state(d) != "" {
		t.Fatal("a pattern has a state with no automated update in force")
	}
	p.Sync(probConfig(4, a, d), later.Add(2*week+time.Hour))
	if got := p.state(d); got != ProbationObserve {
		t.Fatalf("a pattern that came back after the update left: %q", got)
	}
}

// A hold follows what the pattern looks for, not its id: the same bytes at
// the same place stay held for the rest of the hold after a withdrawal,
// under another id, and with no update in force in between.
func TestProbationHoldFollowsTheBytes(t *testing.T) {
	const day = 24 * time.Hour
	hold := func(p *probation, id string, at time.Time) {
		t.Helper()
		for _, src := range []netip.Addr{probA, probB, probC} {
			probMatch(p, id, src, at)
		}
		p.Tick(at.Add(11 * time.Minute))
		if got := p.state(id); got != ProbationHeld {
			t.Fatalf("%s: %s", id, got)
		}
	}
	p := newProbation()
	p.Sync(probConfig(1, probID, "auto.fixture-other-path"), probStart)
	hold(p, probID, probStart)
	heldAt := probStart.Add(11 * time.Minute)

	// The same bytes under another id.
	renamed := func(seq uint64, id string) *Config {
		same := probPattern(probID)
		same.ID = id
		return probConfigOf(seq, probPattern("auto.fixture-other-path"), same)
	}
	p.Sync(renamed(2, "auto.fixture-renamed-path"), probStart.Add(day))
	if got := p.state("auto.fixture-renamed-path"); got != ProbationHeld {
		t.Fatalf("the same bytes under another id: %q", got)
	}
	if got := p.state("auto.fixture-other-path"); got != ProbationObserve {
		t.Fatalf("other bytes: %q", got)
	}
	// Withdrawn, no update in force for a while, and back.
	p.Sync(probConfig(3, "auto.fixture-other-path"), probStart.Add(2*day))
	p.Sync(&Config{}, probStart.Add(3*day))
	p.Tick(probStart.Add(3 * day))
	p.Sync(probConfig(4, probID), probStart.Add(4*day))
	if got := p.state(probID); got != ProbationHeld {
		t.Fatalf("back after a withdrawal: %q", got)
	}
	// It is held for the rest of the first hold, not for a new week.
	p.Tick(heldAt.Add(ProbationHold - time.Minute))
	if got := p.state(probID); got != ProbationHeld {
		t.Fatalf("just before the hold ends: %q", got)
	}
	p.Tick(heldAt.Add(ProbationHold))
	if got := p.state(probID); got != ProbationObserve {
		t.Fatalf("when the hold ends: %q", got)
	}
	// After the hold ended the bytes start in observe under any id.
	p.Sync(renamed(5, "auto.fixture-again-path"), heldAt.Add(ProbationHold+time.Hour))
	if got := p.state("auto.fixture-again-path"); got != ProbationObserve {
		t.Fatalf("the same bytes after the hold ended: %q", got)
	}

	// The list of what is held is bounded: past the bound the hold that
	// ends first makes room.
	q := newProbation()
	content := func(i int) autoContent {
		return autoContent{"path", "", []byte(fmt.Sprintf("/fixture-held-%d", i))}
	}
	for i := 0; i < maxHeldSums+5; i++ {
		q.hold(content(i), int64(1000+i))
	}
	if len(q.held) != maxHeldSums {
		t.Fatalf("%d held patterns are kept", len(q.held))
	}
	if _, ok := q.held[contentSum(content(0))]; ok {
		t.Fatal("the hold that ends first was kept past the bound")
	}
	if _, ok := q.held[contentSum(content(maxHeldSums+4))]; !ok {
		t.Fatal("the newest hold was not kept")
	}
	big := newProbation()
	for i := 0; i < 2*maxHeldBytes/pack.MaxPattern; i++ {
		c := autoContent{"body", "", bytes.Repeat([]byte{'a' + byte(i%26)}, pack.MaxPattern)}
		copy(c.folded, fmt.Sprintf("%08d", i))
		big.hold(c, int64(1000+i))
	}
	if big.heldBytes > maxHeldBytes || len(big.held) != maxHeldBytes/pack.MaxPattern {
		t.Fatalf("%d bytes of %d held patterns are kept", big.heldBytes, len(big.held))
	}
}

// What cannot be followed cannot be answered: past the bound of matches
// that wait, a match counts as one from a source nobody else refused.
func TestProbationBound(t *testing.T) {
	const late = "auto.fixture-late-path"
	p := newProbation()
	p.Sync(probConfig(1, probID, late), probStart)
	base := netip.MustParseAddr("2001:db8::1:0").As16()
	for i := 0; i < maxAwaited; i++ {
		a := base
		a[14], a[15] = byte(i>>8), byte(i)
		probMatch(p, probID, netip.AddrFrom16(a), probStart)
	}
	probMatch(p, late, probA, probStart)
	probMatch(p, late, probA, probStart)
	probMatch(p, late, probB, probStart)
	if got := p.state(late); got != ProbationObserve {
		t.Fatalf("two sources past the bound: %s", got)
	}
	probMatch(p, late, probC, probStart)
	if got := p.state(late); got != ProbationHeld {
		t.Fatalf("three sources past the bound: %s", got)
	}
}

// What waits is kept by source and by pattern id, and the two agree after
// matches, refusals, the clock and a pattern that leaves: a pattern is
// forgotten through its own list of sources.
func TestProbationWaitingIndex(t *testing.T) {
	const a, b = "auto.fixture-a-path", "auto.fixture-b-path"
	check := func(p *probation, what string, want int) {
		t.Helper()
		bySrc, byID := 0, 0
		for src, m := range p.awaited {
			bySrc += len(m)
			for id := range m {
				if _, ok := p.waiting[id][src]; !ok {
					t.Fatalf("%s: %s waits for %s by source only", what, id, src)
				}
			}
		}
		for _, w := range p.waiting {
			byID += len(w)
		}
		if bySrc != want || byID != want || p.nAwaited != want {
			t.Fatalf("%s: %d by source, %d by id, counted %d, want %d", what, bySrc, byID, p.nAwaited, want)
		}
	}
	p := newProbation()
	p.Sync(probConfig(1, a, b), probStart)
	for _, src := range []netip.Addr{probA, probB, probC} {
		probMatch(p, a, src, probStart)
		probMatch(p, b, src, probStart)
		probMatch(p, b, src, probStart.Add(time.Second))
	}
	check(p, "after the matches", 6)
	p.Refused(probA, probStart.Add(time.Minute))
	check(p, "after a refusal", 4)
	p.Sync(probConfig(2, b), probStart.Add(2*time.Minute))
	check(p, "after a pattern left", 2)
	if len(p.waiting[a]) != 0 {
		t.Fatal("a pattern that left still has sources waiting")
	}
	p.Tick(probStart.Add(11 * time.Minute))
	check(p, "after the window", 0)
	p.Sync(&Config{}, probStart.Add(12*time.Minute))
	check(p, "with no update", 0)
}

// The states survive a restart: they are in the state directory, with the
// matches that still wait, the sources nobody refused, the held sums and
// the counts of the day.
func TestProbationSurvivesRestart(t *testing.T) {
	const a, b, d = "auto.fixture-a-path", "auto.fixture-b-path", "auto.fixture-d-path"
	week := 7 * 24 * time.Hour
	dir := t.TempDir()
	p := newProbation()
	p.Sync(probConfig(4, a, b), probStart)
	for _, src := range []netip.Addr{probA, probB, probD} {
		probMatch(p, b, src, probStart.Add(6*24*time.Hour))
	}
	p.Tick(probStart.Add(week))
	p.Sync(probConfig(5, a, b, d), probStart.Add(week))
	stop := probStart.Add(week + time.Hour)
	probMatch(p, d, probA, probStart.Add(week))
	p.Tick(stop)
	probMatch(p, d, probC, stop)
	probMatch(p, a, probC, stop)
	if err := p.save(dir, nil); err != nil {
		t.Fatal(err)
	}

	rec, err := ReadProbation(dir)
	if err != nil || rec == nil || rec.Sequence != 5 || len(rec.Patterns) != 3 || len(rec.Held) != 1 {
		t.Fatalf("record: %+v, %v", rec, err)
	}
	if o, r, h := rec.Counts(); o != 1 || r != 1 || h != 1 {
		t.Fatalf("counts: observe %d, refuse %d, held %d", o, r, h)
	}
	if rec.Told != nil || rec.Patterns[a].Days != nil {
		t.Fatalf("the record of the rules holds what is kept for telemetry: %+v", rec.Patterns[a])
	}

	q := newProbation()
	q.restore(rec)
	q.Sync(probConfig(5, a, b, d), stop.Add(time.Minute))
	for id, want := range map[string]string{a: ProbationRefuse, b: ProbationHeld, d: ProbationObserve} {
		if got := q.state(id); got != want {
			t.Fatalf("after the restart, %s: %s, want %s", id, got, want)
		}
	}
	if got := q.live[d].Since; !got.Equal(probStart.Add(week)) {
		t.Fatalf("the pattern's age started again: %s", got)
	}
	if got := q.live[d].Unanswered; len(got) != 1 || got[0] != probA.String() {
		t.Fatalf("the source nobody refused: %v", got)
	}
	// The match that waited is still owed its answer: with it, and one
	// more, three sources matched that nobody refused.
	q.Tick(stop.Add(11 * time.Minute))
	if got := q.state(d); got != ProbationObserve || len(q.live[d].Unanswered) != 2 {
		t.Fatalf("the waiting match was lost: %s, %v", got, q.live[d].Unanswered)
	}
	probMatch(q, d, probB, stop.Add(time.Hour))
	q.Tick(stop.Add(2 * time.Hour))
	if got := q.state(d); got != ProbationHeld {
		t.Fatalf("the third source after the restart: %s", got)
	}
	// The hold of b is in the record by its bytes.
	if _, ok := q.held[probPattern(b).Sum()]; !ok {
		t.Fatal("the held sum was lost")
	}

	// No record is no states; a record with more than an update may
	// bring is not read.
	if rec, err := ReadProbation(t.TempDir()); rec != nil || err != nil {
		t.Fatalf("no record: %+v, %v", rec, err)
	}
}

// loadAuto puts the fixture pack in force with automated patterns after
// it, the way the front door program does.
func loadAuto(t *testing.T, s *site, seq uint64, paths ...string) *Config {
	t.Helper()
	p := fixturePack(t)
	var added []pack.Pattern
	for _, path := range paths {
		added = append(added, pack.Pattern{ID: "auto.fixture" + path[1:], Where: "path", Match: []byte(path)})
	}
	p.Rule.Patterns = append(p.Rule.Patterns, added...)
	cfg, err := FromPack(p)
	if err != nil {
		t.Fatal(err)
	}
	cfg.SetAuto(seq, added)
	s.srv.SetConfig(cfg)
	return cfg
}

// Through the front door: a pattern of the automation key is a hit that
// refuses nothing, until every source it matched was refused by a pack rule
// too and a day has gone by.
func TestAutomatedPatternStartsInObserve(t *testing.T) {
	dir := t.TempDir()
	s := newSite(t, nil, func(o *Options) { o.StateDir = dir })
	loadAuto(t, s, 1, "/-one-marker", "/-two-marker")

	// Source A matches the first pattern and is refused by a pack pattern.
	want(t, s.do(srcA, get("/-one-marker")), 200)
	want(t, s.do(srcA, get("/fixture-marker-path")), 403)
	// Three sources match the second pattern and nothing refuses them.
	for _, src := range []string{srcB, srcC, "198.51.100.40"} {
		want(t, s.do(src, get("/-two-marker")), 200)
	}
	// Only the refusal is a record: a match that refuses nothing is
	// counted in the probation record.
	hits := s.srv.Queue().Records()
	if len(hits) != 1 || hits[0].Rule != "fixture.path-marker" {
		t.Fatalf("hit queue = %+v", hits)
	}

	s.advance(24 * time.Hour)
	s.srv.Tick()
	want(t, s.do(srcC, get("/-one-marker")), 403)
	want(t, s.do(srcC, get("/-two-marker")), 200)
	if got := s.srv.probation.state("auto.fixture-two-marker"); got != ProbationHeld {
		t.Fatalf("the second pattern: %s", got)
	}

	// A restart keeps both states.
	if err := s.srv.SaveState(); err != nil {
		t.Fatal(err)
	}
	// The front door starts with the pack and the update, as its program
	// builds them, and reads the record of the state directory.
	again := newSite(t, nil)
	again.now = s.now
	opt := again.srv.opt
	opt.StateDir = dir
	withAuto := loadAuto(t, again, 1, "/-one-marker", "/-two-marker")
	var err error
	if again.srv, err = New(withAuto, opt); err != nil {
		t.Fatal(err)
	}
	s = again
	want(t, s.do(srcC, get("/-one-marker")), 403)
	want(t, s.do(srcC, get("/-two-marker")), 200)

	// Update 2 withdraws the first pattern: its path is served again, and
	// when it comes back it starts in observe.
	loadAuto(t, s, 2, "/-two-marker")
	want(t, s.do(srcB, get("/-one-marker")), 200)
	loadAuto(t, s, 3, "/-one-marker", "/-two-marker")
	want(t, s.do(srcB, get("/-one-marker")), 200)
	if got := s.srv.probation.state("auto.fixture-one-marker"); got != ProbationObserve {
		t.Fatalf("the pattern that came back: %s", got)
	}

	// The update and its key leave the state directory: the front door
	// loads the pack alone, and no state is left in the record.
	s.srv.SetConfig(s.cfg)
	if err := s.srv.SaveState(); err != nil {
		t.Fatal(err)
	}
	rec, err := ReadProbation(dir)
	if err != nil || rec == nil || rec.Sequence != 0 || len(rec.Patterns) != 0 {
		t.Fatalf("the record with no automated update: %+v, %v", rec, err)
	}
	if len(rec.Held) != 1 || string(rec.Held[0].Match) != "/-two-marker" || rec.Held[0].Where != "path" {
		t.Fatalf("the held content did not outlive the update: %+v", rec.Held)
	}
}

// A request that is judged with a configuration probation has not taken, or
// no longer has, is observed: while one configuration takes the place of
// another no automated pattern refuses on the word of the one before.
func TestAutomatedPatternBetweenTwoConfigurations(t *testing.T) {
	s := newSite(t, nil)
	cfg := loadAuto(t, s, 1, "/-one-marker")
	s.advance(ProbationQuiet)
	s.srv.Tick()
	want(t, s.do(srcA, get("/-one-marker")), 403)
	// The tracker is a step ahead of the configuration the request has:
	// update 2 withdrew the pattern.
	s.srv.probation.Sync(probConfig(2, "auto.fixture-else"), s.srv.opt.Now())
	want(t, s.do(srcA, get("/-one-marker")), 200)
	// And a step behind: the tracker has no update, the request has one.
	s.srv.probation.Sync(&Config{}, s.srv.opt.Now())
	want(t, s.do(srcA, get("/-one-marker")), 200)
	// The one event is the refusal: a match that refused nothing is none.
	if n := s.count("auto.fixture-one-marker"); n != 1 {
		t.Fatalf("%d events of the pattern", n)
	}
	// SetConfig takes the patterns before a request is judged with them.
	s.srv.SetConfig(cfg)
	if got := s.srv.probation.state("auto.fixture-one-marker"); got != ProbationObserve {
		t.Fatalf("after SetConfig: %q", got)
	}
}

// ruleConstants returns every rule id the front door declares as a Rule*
// constant, read from the source of this package.
func ruleConstants(t *testing.T) map[string]string {
	t.Helper()
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]string{}
	fset := token.NewFileSet()
	for _, name := range files {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		f, err := parser.ParseFile(fset, name, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		for _, d := range f.Decls {
			g, ok := d.(*ast.GenDecl)
			if !ok || g.Tok != token.CONST {
				continue
			}
			for _, sp := range g.Specs {
				v := sp.(*ast.ValueSpec)
				for i, n := range v.Names {
					if !strings.HasPrefix(n.Name, "Rule") || i >= len(v.Values) {
						continue
					}
					if lit, ok := v.Values[i].(*ast.BasicLit); ok && lit.Kind == token.STRING {
						id, err := strconv.Unquote(lit.Value)
						if err != nil {
							t.Fatal(err)
						}
						out[n.Name] = id
					}
				}
			}
		}
	}
	return out
}

// No automated update names a pattern after a rule of the front door: every
// Rule* constant is refused as the id of an automated pattern, and as a
// withdrawn id.
func TestAutomatedPatternNamedAfterARule(t *testing.T) {
	rules := ruleConstants(t)
	if len(rules) < 50 || rules["RuleSessionNeeded"] != RuleSessionNeeded || rules["RuleQuoteOperator"] != RuleQuoteOperator {
		t.Fatalf("%d Rule constants were read", len(rules))
	}
	for name, id := range rules {
		u := pack.AutoRules{Sequence: 1, Issued: probStart, Patterns: []pack.Pattern{{ID: id, Where: "path", Match: []byte("/fixture")}}}
		if err := u.Validate(); err == nil {
			t.Errorf("an automated pattern named %s (%s) was accepted", id, name)
		}
		u = pack.AutoRules{Sequence: 1, Issued: probStart, Withdrawn: []string{id}}
		if err := u.Validate(); err == nil {
			t.Errorf("an automated update that withdraws %s (%s) was accepted", id, name)
		}
		if strings.HasPrefix(id, pack.AutoPrefix) {
			t.Errorf("rule %s has the prefix of automated patterns", id)
		}
	}
}

// A rule of the front door is never on probation. With a file forced in
// that names its patterns after such rules, each rule still refuses: only a
// match of an automated pattern asks probation, and what it is told goes
// for that match alone.
func TestBuiltInRuleRefusesWhateverAnUpdateNames(t *testing.T) {
	forced := []pack.Pattern{
		{ID: RuleSessionNeeded, Where: "path", Match: []byte("/-forced-session")},
		{ID: RulePathDots, Where: "path", Match: []byte("/-forced-dots")},
		{ID: RuleQuoteOperator, Where: "path", Match: []byte("/-forced-quote")},
	}
	edit := func(p *pack.Pack) {
		p.Site.PathMarks["/export/*"] = []string{MarkSession}
		p.Site.Arming[RulePathDots] = "reject"
	}
	plain := newSite(t, edit)
	s := newSite(t, edit)
	p := fixturePack(t)
	edit(p)
	p.Rule.Patterns = append(p.Rule.Patterns, forced...)
	cfg, err := FromPack(p)
	if err != nil {
		t.Fatal(err)
	}
	cfg.SetAuto(1, forced)
	s.srv.SetConfig(cfg)
	for _, id := range []string{RuleSessionNeeded, RulePathDots, RuleQuoteOperator} {
		if got := s.srv.probation.state(id); got != ProbationObserve {
			t.Fatalf("the forced file is not in force: %s is %q", id, got)
		}
	}
	for name, req := range map[string][]byte{
		"session.required":    get("/export/private"),
		"request.path-dots":   get("/a/.../b"),
		"sqli.quote-operator": get("/search?q=1%27%7C%7C%271"),
		"a pack pattern":      get("/fixture-marker-path"),
	} {
		before := plain.do(srcA, req)
		if before.Status != 403 {
			t.Fatalf("%s: the fixture request is not refused without the file: %d", name, before.Status)
		}
		if got := s.do(srcB, req); got.Status != 403 {
			t.Errorf("%s: status %d with the forced file, 403 without it", name, got.Status)
		}
	}
	for _, ev := range s.events {
		if ev.Observed {
			t.Errorf("rule %s was observed: %+v", ev.Rule, ev)
		}
	}
}

// A refusal by a rule that says nothing about what the request carried, or
// by another pattern of the automation key, is no second opinion.
func TestProbationSecondOpinion(t *testing.T) {
	for rule, c := range map[string]struct {
		pattern bool
		want    bool
	}{
		"fixture.body-marker": {true, true},
		RulePathDots:          {false, true},
		RulePathQuote:         {false, true},
		RuleLoginEmpty:        {false, false},
		RuleSessionSource:     {false, false},
		RuleOrigin:            {false, false},
		RuleVolume:            {false, false},
		RuleCapRequests:       {false, false},
	} {
		if got := secondOpinion(rule, c.pattern); got != c.want {
			t.Errorf("%s: %v", rule, got)
		}
	}
}

// A front door that could not load an automated update over its pack says
// so in its record, with the update's number, for as long as that is so.
func TestProbationRecordsAnUpdateLeftOut(t *testing.T) {
	dir := t.TempDir()
	p := newProbation()
	without := probConfig(0)
	without.AutoLeftOut, without.AutoLeftOutWhy = 7, "a fixture reason"
	p.Sync(without, probStart)
	if err := p.save(dir, nil); err != nil {
		t.Fatal(err)
	}
	rec, err := ReadProbation(dir)
	if err != nil || rec == nil || rec.LeftOut == nil || rec.LeftOut.Sequence != 7 || rec.LeftOut.Reason != "a fixture reason" || len(rec.Patterns) != 0 {
		t.Fatalf("record: %+v, %v", rec, err)
	}
	p.Sync(probConfig(8, "auto.fixture-a-path"), probStart.Add(time.Hour))
	if err := p.save(dir, nil); err != nil {
		t.Fatal(err)
	}
	if rec, err := ReadProbation(dir); err != nil || rec == nil || rec.LeftOut != nil || rec.Sequence != 8 {
		t.Fatalf("record after an update that loaded: %+v, %v", rec, err)
	}
}

// A hold follows what a pattern looks for, however it is spelled: the same
// header name in another case, every header for a named one and the
// reverse, the same bytes in another case, a part of the bytes and the
// bytes with more around them.
func TestProbationHoldFollowsTheContent(t *testing.T) {
	const day = 24 * time.Hour
	held := pack.Pattern{ID: "auto.fixture-held-header", Where: "header", Header: "X-Fixture", Match: []byte("Fixture Marker")}
	anyHeld := pack.Pattern{ID: "auto.fixture-held-any", Where: "header", Header: "*", Match: []byte("fixture-everywhere")}
	p := newProbation()
	p.Sync(probConfigOf(1, held, anyHeld), probStart)
	for _, pt := range []pack.Pattern{held, anyHeld} {
		for _, src := range []netip.Addr{probA, probB, probC} {
			p.Match(pt.ID, pt.Sum(), src, probStart)
		}
	}
	p.Tick(probStart.Add(11 * time.Minute))
	if p.state(held.ID) != ProbationHeld || p.state(anyHeld.ID) != ProbationHeld {
		t.Fatalf("the fixture patterns are not held: %s, %s", p.state(held.ID), p.state(anyHeld.ID))
	}
	p.Sync(&Config{}, probStart.Add(time.Hour))

	seq := uint64(1)
	for name, c := range map[string]struct {
		pattern pack.Pattern
		want    string
	}{
		"the same pattern under its id":         {held, ProbationHeld},
		"the same pattern under another id":     {pack.Pattern{ID: "auto.fixture-renamed", Where: "header", Header: "X-Fixture", Match: []byte("Fixture Marker")}, ProbationHeld},
		"the header name in another case":       {pack.Pattern{ID: "auto.fixture-v1", Where: "header", Header: "x-fixture", Match: []byte("Fixture Marker")}, ProbationHeld},
		"the header name with an underscore":    {pack.Pattern{ID: "auto.fixture-v2", Where: "header", Header: "X_FIXTURE", Match: []byte("Fixture Marker")}, ProbationHeld},
		"every header":                          {pack.Pattern{ID: "auto.fixture-v3", Where: "header", Header: "*", Match: []byte("Fixture Marker")}, ProbationHeld},
		"a named header for one held for every": {pack.Pattern{ID: "auto.fixture-v4", Where: "header", Header: "X-Other", Match: []byte("fixture-everywhere")}, ProbationHeld},
		"the bytes in another case":             {pack.Pattern{ID: "auto.fixture-v5", Where: "header", Header: "X-Fixture", Match: []byte("fIXTURE mARKER")}, ProbationHeld},
		"the bytes with more whitespace":        {pack.Pattern{ID: "auto.fixture-v6", Where: "header", Header: "X-Fixture", Match: []byte("fixture \t marker")}, ProbationHeld},
		"a part of the bytes":                   {pack.Pattern{ID: "auto.fixture-v7", Where: "header", Header: "X-Fixture", Match: []byte("ture mark")}, ProbationHeld},
		"the bytes and a space after them":      {pack.Pattern{ID: "auto.fixture-v8", Where: "header", Header: "X-Fixture", Match: []byte("fixture marker ")}, ProbationHeld},
		"the bytes with more around them":       {pack.Pattern{ID: "auto.fixture-v9", Where: "header", Header: "X-Fixture", Match: []byte("a fixture marker here")}, ProbationHeld},
		"another header":                        {pack.Pattern{ID: "auto.fixture-n1", Where: "header", Header: "X-Other", Match: []byte("Fixture Marker")}, ProbationObserve},
		"another place":                         {pack.Pattern{ID: "auto.fixture-n2", Where: "query", Match: []byte("Fixture Marker")}, ProbationObserve},
		"other bytes":                           {pack.Pattern{ID: "auto.fixture-n3", Where: "header", Header: "X-Fixture", Match: []byte("fixture other")}, ProbationObserve},
	} {
		seq++
		p.Sync(probConfigOf(seq, c.pattern), probStart.Add(day))
		if got := p.state(c.pattern.ID); got != c.want {
			t.Errorf("%s: %s, want %s", name, got, c.want)
		}
		if c.want == ProbationHeld {
			if until := p.live[c.pattern.ID].Until; !until.Equal(probStart.Add(11*time.Minute + ProbationHold)) {
				t.Errorf("%s: held until %s, not for the rest of the first hold", name, until)
			}
		}
		p.Sync(&Config{}, probStart.Add(day))
	}
	// A pattern that never matched and left is not held when it is back.
	if len(p.noted) != 0 {
		t.Fatalf("sources were noted for patterns that matched nothing: %v", p.noted)
	}
}

// The sources a pattern matched that no other rule refused stay with what
// it looks for, for the time of a hold: a pattern that is withdrawn and
// comes back, under its id or another, has them still.
func TestProbationNotedSourcesOutliveAWithdrawal(t *testing.T) {
	const day = 24 * time.Hour
	one := pack.Pattern{ID: "auto.fixture-noted-path", Where: "path", Match: []byte("/fixture-noted")}
	other := pack.Pattern{ID: "auto.fixture-renamed-path", Where: "path", Match: []byte("/Fixture-NOTED")}
	for name, back := range map[string]pack.Pattern{"under the same id": one, "under another id, spelled another way": other} {
		dir := t.TempDir()
		p := newProbation()
		p.Sync(probConfigOf(1, one), probStart)
		p.Match(one.ID, one.Sum(), probA, probStart)
		p.Tick(probStart.Add(11 * time.Minute))
		// A match whose answer is still open when the pattern leaves.
		p.Match(one.ID, one.Sum(), probB, probStart.Add(time.Hour))
		p.Sync(probConfigOf(2, probPattern("auto.fixture-other-path")), probStart.Add(time.Hour+time.Minute))
		if err := p.save(dir, nil); err != nil {
			t.Fatal(err)
		}
		rec, err := ReadProbation(dir)
		if err != nil || rec == nil || len(rec.Noted) != 1 {
			t.Fatalf("%s: record: %+v, %v", name, rec, err)
		}
		q := newProbation()
		q.restore(rec)
		q.Sync(probConfigOf(2, probPattern("auto.fixture-other-path")), probStart.Add(2*time.Hour))
		q.Sync(probConfigOf(3, back), probStart.Add(day))
		e := q.live[back.ID]
		if e == nil || e.State != ProbationObserve || len(e.Unanswered) != 2 {
			t.Fatalf("%s: back with %+v", name, e)
		}
		// It does not move to refuse with them, and one more holds it.
		q.Tick(probStart.Add(3 * day))
		if got := q.state(back.ID); got != ProbationObserve {
			t.Fatalf("%s: after two days: %s", name, got)
		}
		q.Match(back.ID, back.Sum(), probC, probStart.Add(3*day))
		q.Tick(probStart.Add(3*day + 11*time.Minute))
		if got := q.state(back.ID); got != ProbationHeld {
			t.Fatalf("%s: the third source: %s", name, got)
		}
	}
	// After the time of a hold nothing is noted any more.
	p := newProbation()
	p.Sync(probConfigOf(1, one), probStart)
	p.Match(one.ID, one.Sum(), probA, probStart)
	p.Tick(probStart.Add(11 * time.Minute))
	p.Sync(&Config{}, probStart.Add(time.Hour))
	p.Tick(probStart.Add(time.Hour + ProbationHold))
	p.Sync(probConfigOf(2, one), probStart.Add(2*time.Hour+ProbationHold))
	if e := p.live[one.ID]; len(e.Unanswered) != 0 || len(p.noted) != 0 {
		t.Fatalf("noted past its time: %+v, %v", e, p.noted)
	}
}

// A source many visitors share: a proxy in front of the site that is no
// trusted hop. One visitor's refusal answers nothing for the others, so a
// pattern that matches requests from it is held and never moves to refuse.
func TestProbationSharedSource(t *testing.T) {
	const day = 24 * time.Hour
	proxy := netip.MustParseAddr("192.0.2.200")
	p := newProbation()
	p.Sync(probConfig(1, probID), probStart)
	now := probStart
	// The site's traffic: nine requests in ten come from the proxy.
	traffic := func(at time.Time) {
		for i := 0; i < 300; i++ {
			src := proxy
			if i%10 == 0 {
				src = netip.AddrFrom4([4]byte{198, 51, 100, byte(i / 10)})
			}
			p.Request(src, at, false)
		}
	}
	refused := false
	for step := 0; step < 9*24*4; step++ {
		now = now.Add(15 * time.Minute)
		traffic(now)
		// One visitor behind the proxy sends what the pattern looks for,
		// another is refused by a rule of the pack.
		if probMatch(p, probID, proxy, now) {
			refused = true
		}
		p.Refused(proxy, now.Add(time.Minute))
		p.Tick(now.Add(2 * time.Minute))
		if got := p.state(probID); got == ProbationRefuse {
			t.Fatalf("after %s the pattern refuses", now.Sub(probStart))
		}
		if step == 4 {
			if got := p.state(probID); got != ProbationHeld {
				t.Fatalf("after three matches from the shared source: %s (%+v)", got, p.live[probID])
			}
		}
	}
	if refused {
		t.Fatal("a request from the shared source was refused by the pattern")
	}
	if e := p.live[probID]; len(e.Unanswered) != 0 {
		t.Fatalf("requests are counted for a shared source, not sources: %v", e.Unanswered)
	}

	// A site whose sources are spread as usual behaves as before: a match
	// a pack rule answers moves the pattern to refuse after a day, and
	// three sources nobody refused hold it.
	q := newProbation()
	const quiet = "auto.fixture-quiet-path"
	q.Sync(probConfig(1, probID, quiet), probStart)
	spread := func(at time.Time) {
		for i := 0; i < 300; i++ {
			q.Request(netip.AddrFrom4([4]byte{198, 51, 100, byte(i % 100)}), at, false)
		}
		for _, src := range []netip.Addr{probA, probB, probC} {
			for i := 0; i < 20; i++ {
				q.Request(src, at, false)
			}
		}
	}
	spread(probStart)
	probMatch(q, probID, probA, probStart)
	q.Refused(probA, probStart.Add(time.Minute))
	for _, src := range []netip.Addr{probB, probC, probD} {
		probMatch(q, quiet, src, probStart)
	}
	spread(probStart.Add(11 * time.Minute))
	q.Tick(probStart.Add(11 * time.Minute))
	if got := q.state(quiet); got != ProbationHeld {
		t.Fatalf("three sources nobody refused: %s", got)
	}
	q.Tick(probStart.Add(day))
	if got := q.state(probID); got != ProbationRefuse {
		t.Fatalf("a pattern whose match was answered, after a day: %s (%+v)", got, q.live[probID])
	}

	// A site with few requests has no shared source, whoever sends them.
	r := newProbation()
	r.Sync(probConfig(1, probID), probStart)
	for i := 0; i < sharedMin-1; i++ {
		r.Request(proxy, probStart, false)
	}
	if r.shared(proxy, probStart) {
		t.Fatal("a shared source among fewer requests than the least")
	}
	r.Request(proxy, probStart, false)
	if !r.shared(proxy, probStart) {
		t.Fatal("the only source of the least number of requests is not shared")
	}
	// An hour later its requests are no longer counted.
	if r.shared(proxy, probStart.Add(sharedBuckets*sharedBucket)) {
		t.Fatal("requests of more than an hour ago still count")
	}
	// The table of sources is bounded, and a source with a large part of
	// the requests stays in it.
	for i := 0; i < 3*maxSharedSources; i++ {
		a := netip.MustParseAddr("2001:db8::").As16()
		a[13], a[14], a[15] = byte(i>>16), byte(i>>8), byte(i)
		r.Request(netip.AddrFrom16(a), probStart.Add(2*time.Hour), false)
		r.Request(proxy, probStart.Add(2*time.Hour), false)
	}
	if len(r.reqs) > maxSharedSources {
		t.Fatalf("%d sources are counted", len(r.reqs))
	}
	if !r.shared(proxy, probStart.Add(2*time.Hour)) {
		t.Fatal("the source with half of the requests is not shared past the bound")
	}
	// With no automated update a request is not counted.
	idle := newProbation()
	idle.Request(proxy, probStart, false)
	if len(idle.reqs) != 0 {
		t.Fatal("requests are counted with no automated update in force")
	}
}

// A match of an automated pattern that refuses nothing leaves no record in
// the hit queue and no event, and is not the rule the request is logged
// under: the count of the day in the probation record carries it. Refusals
// queued in between are all read.
func TestAutomatedMatchesLeaveTheHitQueueAlone(t *testing.T) {
	s := newSite(t, nil)
	loadAuto(t, s, 1, "/-seen-marker", "/-held-marker", "/-good-marker")
	want(t, s.do("203.0.113.250", get("/-good-marker")), 200)
	want(t, s.do("203.0.113.250", get("/fixture-marker-path")), 403)
	for _, src := range []string{srcA, srcB, srcC} {
		want(t, s.do(src, get("/-held-marker")), 200)
	}
	s.advance(11 * time.Minute)
	s.srv.Tick()
	if got := s.srv.probation.state("auto.fixture-held-marker"); got != ProbationHeld {
		t.Fatalf("the fixture pattern is not held: %s", got)
	}
	before := len(s.srv.Queue().Records())
	events := len(s.events)
	refusals := 0
	for i := 0; i < 500; i++ {
		src := fmt.Sprintf("198.51.100.%d", 1+i%200)
		want(t, s.do(src, get("/-seen-marker")), 200)
		want(t, s.do(src, get("/-held-marker")), 200)
		if i%25 == 0 {
			want(t, s.do(fmt.Sprintf("203.0.113.%d", 1+refusals), get("/fixture-marker-path")), 403)
			refusals++
		}
		if i%50 == 49 {
			s.advance(time.Minute)
		}
	}
	hits := s.srv.Queue().Records()[before:]
	if len(hits) != refusals {
		t.Fatalf("%d records in the hit queue for %d refusals and 1000 matches that refused nothing", len(hits), refusals)
	}
	for _, h := range hits {
		if h.Rule != "fixture.path-marker" {
			t.Fatalf("a record of %s", h.Rule)
		}
	}
	for _, ev := range s.events[events:] {
		if strings.HasPrefix(ev.Rule, pack.AutoPrefix) {
			t.Fatalf("an event of %s", ev.Rule)
		}
	}
	for _, id := range []string{"auto.fixture-seen-marker", "auto.fixture-held-marker"} {
		if n := s.srv.probation.live[id].Matched; n < 500 {
			t.Fatalf("%s: %d matches in the probation record", id, n)
		}
	}

	// The request itself: no flag, and no rule to log it under.
	tx := &txn{s: s.srv, rt: s.srv.rt.Load(), cfg: s.srv.rt.Load().cfg, now: s.now, src: netip.MustParseAddr(srcA), req: &Request{Method: "GET", Path: "/-seen-marker"}}
	if tx.judgeHit(Hit{ID: "auto.fixture-seen-marker", Where: "path"}) || tx.lastRule != "" || tx.flags != 0 {
		t.Fatalf("an observed match: rule %q, flags %x", tx.lastRule, tx.flags)
	}
	// A pattern that refuses reports like any pattern.
	s.advance(24 * time.Hour)
	s.srv.Tick()
	n := len(s.srv.Queue().Records())
	want(t, s.do("203.0.113.251", get("/-good-marker")), 403)
	if got := s.srv.Queue().Records(); len(got) != n+1 || got[n].Rule != "auto.fixture-good-marker" {
		t.Fatalf("a refusing automated pattern: %+v", got[n:])
	}
}

// A site's pack may set an automated pattern to alert only, by its id: the
// pattern then refuses nothing on that site, whatever probation says of it.
func TestAutomatedPatternSetToAlertOnly(t *testing.T) {
	added := []pack.Pattern{
		{ID: "auto.fixture-armed-marker", Where: "path", Match: []byte("/-armed-marker")},
		{ID: "auto.fixture-plain-marker", Where: "path", Match: []byte("/-plain-marker")},
	}
	s := newSite(t, nil)
	p := fixturePack(t)
	p.Site.Arming["auto.fixture-armed-marker"] = cases.AlertOnly
	p.Rule.Patterns = append(p.Rule.Patterns, added...)
	cfg, err := FromPack(p)
	if err != nil {
		t.Fatal(err)
	}
	cfg.SetAuto(1, added)
	s.srv.SetConfig(cfg)
	s.advance(ProbationQuiet)
	s.srv.Tick()
	for _, pt := range added {
		if got := s.srv.probation.state(pt.ID); got != ProbationRefuse {
			t.Fatalf("%s: %s", pt.ID, got)
		}
	}
	want(t, s.do(srcA, get("/-plain-marker")), 403)
	want(t, s.do(srcA, get("/-armed-marker")), 200)
	ev, ok := s.event("auto.fixture-armed-marker")
	if !ok || ev.Action != cases.AlertOnly {
		t.Fatalf("the event of the pattern that only alerts: %+v", ev)
	}
}

// probLayout is the traffic of one site in an hour: proxies in front of it
// that are no trusted hops, each with its requests, and visitors that send
// one request each from an address of their own.
type probLayout struct {
	name    string
	proxies []int
	singles int
}

var probLayouts = []probLayout{
	{"2 proxies, 1200 requests", []int{600, 600}, 0},
	{"3 proxies, 1200 requests", []int{400, 400, 400}, 0},
	{"4 proxies, 1200 requests", []int{300, 300, 300, 300}, 0},
	{"5 proxies, 1200 requests", []int{240, 240, 240, 240, 240}, 0},
	{"1 proxy at 300, 600 single addresses", []int{300}, 600},
	{"1 proxy at 190", []int{190}, 0},
}

// run plays 26 hours of the layout in quarter hours. With relay, the
// proxies' requests carry a forwarding header. With every, the pattern
// matches every request the site serves; without, one request of a proxy
// every 30 minutes. Every 15 minutes a rule of the pack refuses a request
// of the proxy that matched last. It returns the state at the end and
// whether the pattern ever refused.
func (l probLayout) run(relay, every bool) (state string, refused bool) {
	p := newProbation()
	p.Sync(probConfig(1, probID), probStart)
	sum := probPattern(probID).Sum()
	proxy := func(i int) netip.Addr { return netip.AddrFrom4([4]byte{192, 0, 2, byte(10 + i)}) }
	single := 0
	serve := func(src netip.Addr, now time.Time, fwd, match bool) {
		p.Request(src, now, fwd)
		var seen []string
		if match {
			if p.Match(probID, sum, src, now) {
				refused = true
				return
			}
			seen = []string{probID}
		}
		p.Done(now, seen)
	}
	last := 0
	for step := 0; step < 26*4; step++ {
		now := probStart.Add(time.Duration(step) * 15 * time.Minute)
		for i, perHour := range l.proxies {
			n := perHour / 4
			if perHour%4 != 0 && step%2 == 0 {
				n++
			}
			for j := 0; j < n; j++ {
				serve(proxy(i), now.Add(time.Duration(j)*time.Second), relay, every)
			}
		}
		for j := 0; j < l.singles/4; j++ {
			single++
			a := netip.MustParseAddr("2001:db8::").As16()
			a[13], a[14], a[15] = byte(single>>16), byte(single>>8), byte(single)
			serve(netip.AddrFrom16(a), now.Add(time.Duration(j)*time.Second), false, every)
		}
		if step%2 == 0 && !every {
			last = (step / 2) % len(l.proxies)
			serve(proxy(last), now.Add(10*time.Minute), relay, true)
		}
		// The pack refuses a request of the same source.
		p.Request(proxy(last), now.Add(11*time.Minute), relay)
		p.Refused(proxy(last), now.Add(11*time.Minute))
		p.Tick(now.Add(14 * time.Minute))
		if p.state(probID) == ProbationRefuse {
			refused = true
		}
	}
	p.Tick(probStart.Add(26 * time.Hour))
	return p.state(probID), refused
}

// Proxies in front of the site that are no trusted hops, in every layout:
// a pattern whose matches come through them never moves to refuse when the
// proxies say what they are, and a pattern that matches what the site
// serves is held whatever the sources say.
func TestProbationProxyLayouts(t *testing.T) {
	for _, l := range probLayouts {
		// Forwarding headers, a match every 30 minutes.
		state, refused := l.run(true, false)
		t.Logf("%-38s headers, a match every 30 minutes: %s", l.name, state)
		if refused || state != ProbationHeld {
			t.Errorf("%s, with forwarding headers: %s, refused %v", l.name, state, refused)
		}
		// No forwarding headers, and the pattern matches every request.
		state, refused = l.run(false, true)
		t.Logf("%-38s no headers, every request matches: %s", l.name, state)
		if refused || state != ProbationHeld {
			t.Errorf("%s, a pattern that matches every request: %s, refused %v", l.name, state, refused)
		}
		// No forwarding headers and a match every 30 minutes: what the
		// front door can tell from the shares alone. Stated, not asked.
		state, _ = l.run(false, false)
		t.Logf("%-38s no headers, a match every 30 minutes: %s", l.name, state)
	}
}

// The parts of the rule by themselves: a relay is a shared source for an
// hour after its last request with a forwarding header, a pattern is broad
// from 20 matches that are more than a twentieth of what was forwarded,
// and the hour is the four full quarters and the one of now.
func TestProbationRelayBreadthAndTheHour(t *testing.T) {
	relay := netip.MustParseAddr("192.0.2.77")
	p := newProbation()
	p.Sync(probConfig(1, probID), probStart)
	p.Request(relay, probStart, true)
	p.Request(probA, probStart, false)
	if !p.shared(relay, probStart) || p.shared(probA, probStart) {
		t.Fatal("one request with a forwarding header makes a relay, one without does not")
	}
	// A refusal of a relay answers nothing, and three matches hold.
	for i := 0; i < 3; i++ {
		if got := p.state(probID); got != ProbationObserve {
			t.Fatalf("before match %d: %s", i+1, got)
		}
		at := probStart.Add(time.Duration(i) * time.Minute)
		probMatch(p, probID, relay, at)
		p.Refused(relay, at.Add(time.Second))
	}
	if e := p.live[probID]; e.State != ProbationHeld || e.Reason != HeldShared || len(e.Unanswered) != 0 {
		t.Fatalf("three matches from a relay: %+v", e)
	}
	// It is a relay while its requests of the hour are counted.
	p.Request(relay, probStart.Add(59*time.Minute), false)
	if !p.shared(relay, probStart.Add(70*time.Minute)) {
		t.Fatal("a relay within the hour of its forwarding header")
	}
	if p.shared(relay, probStart.Add(3*time.Hour)) {
		t.Fatal("a relay three hours after its last request")
	}

	// The hour: a request counts for the quarter it came in and the four
	// after it.
	h := newProbation()
	h.Sync(probConfig(1, probID), probStart)
	start := probStart.Truncate(sharedBucket)
	for i := 0; i < sharedMin; i++ {
		h.Request(probA, start.Add(14*time.Minute), false)
	}
	for _, c := range []struct {
		after time.Duration
		want  bool
	}{{15 * time.Minute, true}, {59 * time.Minute, true}, {74 * time.Minute, true}, {75 * time.Minute, false}} {
		if got := h.shared(probA, start.Add(c.after)); got != c.want {
			t.Errorf("%s after the quarter began: shared %v", c.after, got)
		}
	}

	// Breadth: 19 matches of 19 forwarded requests do not hold, the 20th
	// does; 20 of 400 do not, more than a twentieth does.
	b := newProbation()
	b.Sync(probConfig(1, probID), probStart)
	for i := 0; i < breadthMin; i++ {
		if got := b.state(probID); got != ProbationObserve {
			t.Fatalf("after %d matches: %s", i, got)
		}
		b.Done(probStart, []string{probID})
	}
	if e := b.live[probID]; e.State != ProbationHeld || e.Reason != HeldBroad {
		t.Fatalf("20 matches of 20 forwarded requests: %+v", e)
	}
	n := newProbation()
	n.Sync(probConfig(1, probID), probStart)
	for i := 0; i < 380; i++ {
		n.Done(probStart, nil)
	}
	for i := 0; i < 20; i++ {
		n.Done(probStart, []string{probID})
	}
	if got := n.state(probID); got != ProbationObserve {
		t.Fatalf("20 matches of 400 forwarded requests: %s", got)
	}
	n.Done(probStart, []string{probID})
	n.Done(probStart, []string{probID})
	if got := n.state(probID); got != ProbationHeld {
		t.Fatalf("22 matches of 402 forwarded requests: %s", got)
	}
	// An hour on, the matches of then no longer count.
	w := newProbation()
	w.Sync(probConfig(1, probID), probStart)
	for i := 0; i < breadthMin-1; i++ {
		w.Done(probStart, []string{probID})
	}
	w.Done(probStart.Add(2*time.Hour), []string{probID})
	if got := w.state(probID); got != ProbationObserve {
		t.Fatalf("19 matches and one two hours later: %s", got)
	}
}

// What one or two sources nobody refused keep in observe lapses after the
// time of a hold with no further such source, and the pattern goes on.
func TestProbationNotedSourcesLapse(t *testing.T) {
	const day = 24 * time.Hour
	p := newProbation()
	p.Sync(probConfig(1, probID), probStart)
	probMatch(p, probID, probA, probStart)
	p.Tick(probStart.Add(11 * time.Minute))
	probMatch(p, probID, probB, probStart.Add(2*day))
	p.Tick(probStart.Add(2*day + 11*time.Minute))
	e := p.live[probID]
	if !e.Waiting() || len(e.Unanswered) != 2 {
		t.Fatalf("two sources nobody refused: %+v", e)
	}
	// Seven days after the first of them it still waits: the second was
	// later.
	p.Tick(probStart.Add(8 * day))
	if !e.Waiting() || p.state(probID) != ProbationObserve {
		t.Fatalf("seven days after the first source: %+v", e)
	}
	p.Tick(probStart.Add(9*day + 12*time.Minute))
	if e.Waiting() || len(e.Unanswered) != 0 {
		t.Fatalf("seven days after the last source: %+v", e)
	}
	// It goes on: with its matches answered it moves to refuse.
	p.Tick(probStart.Add(9*day + 13*time.Minute))
	if got := p.state(probID); got != ProbationRefuse {
		t.Fatalf("after what was noted lapsed: %s", got)
	}
}

// A hold that lands while Sync compares the new patterns with the held
// ones is seen: the pattern it covers starts held.
func TestProbationSyncSeesAHoldInBetween(t *testing.T) {
	one := pack.Pattern{ID: "auto.fixture-one-path", Where: "path", Match: []byte("/fixture-in-between")}
	same := pack.Pattern{ID: "auto.fixture-same-path", Where: "path", Match: []byte("/FIXTURE-in-between/more")}
	p := newProbation()
	p.Sync(probConfigOf(1, one), probStart)
	p.syncGap = func() {
		for _, src := range []netip.Addr{probA, probB, probC} {
			p.Match(one.ID, one.Sum(), src, probStart.Add(time.Minute))
		}
		p.Tick(probStart.Add(12 * time.Minute))
	}
	p.Sync(probConfigOf(2, one, same), probStart.Add(13*time.Minute))
	p.syncGap = nil
	if got := p.state(one.ID); got != ProbationHeld {
		t.Fatalf("the pattern held in between: %s", got)
	}
	if e := p.live[same.ID]; e.State != ProbationHeld || e.Reason != HeldCovered {
		t.Fatalf("the new pattern that hold covers: %+v", e)
	}
}

// The record is read as every file of the state directory is: a link in
// its place is not followed.
func TestReadProbationDoesNotFollowALink(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("links need a privilege on Windows")
	}
	dir, elsewhere := t.TempDir(), t.TempDir()
	p := newProbation()
	p.Sync(probConfig(1, probID), probStart)
	if err := p.save(elsewhere, nil); err != nil {
		t.Fatal(err)
	}
	if rec, err := ReadProbation(elsewhere); err != nil || rec == nil {
		t.Fatalf("the record itself: %+v, %v", rec, err)
	}
	if err := os.Symlink(filepath.Join(elsewhere, FileProbation), filepath.Join(dir, FileProbation)); err != nil {
		t.Fatal(err)
	}
	if rec, err := ReadProbation(dir); err == nil {
		t.Fatalf("a link was followed: %+v", rec)
	}
	if err := os.Remove(filepath.Join(dir, FileProbation)); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(dir, FileProbation), 0o755); err != nil {
		t.Fatal(err)
	}
	if rec, err := ReadProbation(dir); err == nil {
		t.Fatalf("a directory was read: %+v", rec)
	}
}

// Through the front door: a source that is no trusted hop and sends a
// forwarding header is a relay, whichever of the headers it is; behind a
// trusted hop the source is a relay when the header names more addresses
// before it. Three requests from a relay that match hold the pattern, and
// a pattern that matches a large part of what the site serves is held.
func TestAutomatedPatternThroughARelay(t *testing.T) {
	plain := &Config{}
	hop := &Config{TrustedHops: mustPrefixes("198.51.100.7/32")}
	peer := netip.MustParseAddr("192.0.2.9")
	trusted := netip.MustParseAddr("198.51.100.7")
	req := func(headers ...string) *Request {
		r := &Request{}
		for i := 0; i+1 < len(headers); i += 2 {
			r.Headers = append(r.Headers, Header{Name: headers[i], Value: headers[i+1]})
		}
		return r
	}
	for _, name := range []string{"X-Forwarded-For", "Forwarded", "Via", "X-Real-IP", "True-Client-IP", "CF-Connecting-IP", "x-forwarded-for", "VIA"} {
		if !relayed(plain, peer, req(name, "203.0.113.5")) {
			t.Errorf("a request with %s is not of a relay", name)
		}
	}
	for _, c := range []struct {
		name string
		cfg  *Config
		peer netip.Addr
		req  *Request
		want bool
	}{
		{"no forwarding header", plain, peer, req("Accept", "*/*", "X-Fixture", "203.0.113.5"), false},
		{"a trusted hop that names one address", hop, trusted, req("X-Forwarded-For", "203.0.113.5", "Via", "1.1 fixture"), false},
		{"a trusted hop that names none", hop, trusted, req(), false},
		{"a trusted hop that names two", hop, trusted, req("X-Forwarded-For", "203.0.113.5, 192.0.2.9"), true},
		{"a trusted hop behind a trusted hop", hop, trusted, req("X-Forwarded-For", "203.0.113.5, 198.51.100.7"), false},
		{"no trusted hop, with the header", hop, peer, req("X-Forwarded-For", "203.0.113.5"), true},
	} {
		if got := relayed(c.cfg, c.peer, c.req); got != c.want {
			t.Errorf("%s: relayed %v", c.name, got)
		}
	}

	s := newSite(t, nil)
	loadAuto(t, s, 1, "/-one-marker", "/-two-marker")
	for i := 0; i < ProbationShared; i++ {
		if got := s.srv.probation.state("auto.fixture-one-marker"); got != ProbationObserve {
			t.Fatalf("before request %d: %s", i+1, got)
		}
		want(t, s.do(srcA, get("/-one-marker", "X-Forwarded-For: 203.0.113.5")), 200)
		want(t, s.do(srcA, get("/fixture-marker-path", "X-Forwarded-For: 203.0.113.5")), 403)
	}
	if e := s.srv.probation.live["auto.fixture-one-marker"]; e.State != ProbationHeld || e.Reason != HeldShared {
		t.Fatalf("three matches through a relay: %+v", e)
	}
	// The second pattern matches every request the site serves, each from
	// a source of its own.
	for i := 0; i < breadthMin; i++ {
		if got := s.srv.probation.state("auto.fixture-two-marker"); got != ProbationObserve {
			t.Fatalf("after %d requests: %s", i, got)
		}
		want(t, s.do(fmt.Sprintf("203.0.113.%d", 10+i), get("/-two-marker")), 200)
	}
	if e := s.srv.probation.live["auto.fixture-two-marker"]; e.State != ProbationHeld || e.Reason != HeldBroad {
		t.Fatalf("a pattern that matches what the site serves: %+v", e)
	}
	s.advance(24 * time.Hour)
	s.srv.Tick()
	want(t, s.do(srcC, get("/-one-marker")), 200)
	want(t, s.do(srcC, get("/-two-marker")), 200)
}

// The record is written while requests are judged: one goroutine matches
// and one saves, for the tracker of the rules and for the one of what
// telemetry tells. What is written shares no map and no slice with a
// tracker, so the two never touch the same memory (run with -race).
func TestProbationIsSavedWhileRequestsMatch(t *testing.T) {
	const a, b = "auto.fixture-a-path", "auto.fixture-b-path"
	dir := t.TempDir()
	p, told := newProbation(), newTold()
	for _, tr := range []*probation{p, told} {
		tr.Sync(probConfig(4, a, b), probStart)
	}
	stop := make(chan struct{})
	done := make(chan struct{})
	go func() {
		defer close(done)
		for i := 0; ; i++ {
			select {
			case <-stop:
				return
			default:
			}
			// A new day every few matches, a new source every match: the
			// counts of the day, the sources that wait and the ones nobody
			// refused all change.
			now := probStart.Add(time.Duration(i) * 7 * time.Hour)
			src := netip.AddrFrom4([4]byte{203, 0, 113, byte(i)})
			for _, tr := range []*probation{p, told} {
				for _, id := range []string{a, b} {
					probMatch(tr, id, src, now)
				}
				tr.Tick(now)
				tr.Sync(probConfig(4+uint64(i/50), a, b), now)
			}
		}
	}()
	for i := 0; i < 400; i++ {
		if err := p.save(dir, told); err != nil {
			t.Error(err)
			break
		}
		if i%20 == 0 {
			if _, err := ReadProbation(dir); err != nil {
				t.Errorf("the record that was written: %v", err)
				break
			}
		}
	}
	close(stop)
	<-done
	// What a snapshot holds is its own: a match after it changes nothing
	// of it.
	now := probStart.Add(1000 * 24 * time.Hour)
	fresh := newTold()
	fresh.Sync(probConfig(9, a), now)
	probMatch(fresh, a, probA, now)
	rec, _ := fresh.snapshot()
	day := now.UTC().Format(time.DateOnly)
	probMatch(fresh, a, probB, now)
	fresh.Tick(now.Add(ProbationWindow + time.Minute))
	if e := rec.Patterns[a]; e.Days[day] != 1 || len(e.Unanswered) != 0 {
		t.Fatalf("a snapshot changed after it was taken: %+v", e)
	}
}
