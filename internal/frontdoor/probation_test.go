package frontdoor

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"net/netip"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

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
		cfg := probConfig(seq, "auto.fixture-other-path")
		cfg.Auto[id] = probPattern(probID).Sum()
		return cfg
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

	// The list of held sums is bounded: past the bound the hold that
	// ends first makes room.
	q := newProbation()
	for i := 0; i < maxHeldSums+5; i++ {
		q.holdSum(fmt.Sprintf("fixture-sum-%d", i), int64(1000+i))
	}
	if len(q.held) != maxHeldSums {
		t.Fatalf("%d held sums are kept", len(q.held))
	}
	if _, ok := q.held["fixture-sum-0"]; ok {
		t.Fatal("the hold that ends first was kept past the bound")
	}
	if _, ok := q.held[fmt.Sprintf("fixture-sum-%d", maxHeldSums+4)]; !ok {
		t.Fatal("the newest hold was not kept")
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
	if err := p.save(dir); err != nil {
		t.Fatal(err)
	}

	rec, err := ReadProbation(dir)
	if err != nil || rec == nil || rec.Sequence != 5 || len(rec.Patterns) != 3 || len(rec.Held) != 1 {
		t.Fatalf("record: %+v, %v", rec, err)
	}
	if o, r, h := rec.Counts(); o != 1 || r != 1 || h != 1 {
		t.Fatalf("counts: observe %d, refuse %d, held %d", o, r, h)
	}
	if n := rec.Patterns[a].Days[stop.Format(time.DateOnly)]; n != 1 {
		t.Fatalf("hits of the day: %d", n)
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
	hits := s.srv.Queue().Records()
	if len(hits) != 5 || hits[0].Rule != "auto.fixture-one-marker" || hits[0].Flags&FlagObserved == 0 {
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
	if len(rec.Held) != 1 {
		t.Fatalf("the held bytes did not outlive the update: %v", rec.Held)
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
	ev := s.events[len(s.events)-1]
	if ev.Rule != "auto.fixture-one-marker" || !ev.Observed {
		t.Fatalf("the hit: %+v", ev)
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
	if err := p.save(dir); err != nil {
		t.Fatal(err)
	}
	rec, err := ReadProbation(dir)
	if err != nil || rec == nil || rec.LeftOut == nil || rec.LeftOut.Sequence != 7 || rec.LeftOut.Reason != "a fixture reason" || len(rec.Patterns) != 0 {
		t.Fatalf("record: %+v, %v", rec, err)
	}
	p.Sync(probConfig(8, "auto.fixture-a-path"), probStart.Add(time.Hour))
	if err := p.save(dir); err != nil {
		t.Fatal(err)
	}
	if rec, err := ReadProbation(dir); err != nil || rec == nil || rec.LeftOut != nil || rec.Sequence != 8 {
		t.Fatalf("record after an update that loaded: %+v, %v", rec, err)
	}
}
