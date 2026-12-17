package frontdoor

import (
	"net/netip"
	"testing"
	"time"

	"web-edge-agent/internal/pack"
)

// Documentation addresses (RFC 5737, RFC 3849).
var (
	probA = netip.MustParseAddr("192.0.2.10")
	probB = netip.MustParseAddr("192.0.2.20")
	probC = netip.MustParseAddr("2001:db8::30")
)

const probID = "fixture.auto-path"

var probStart = time.Date(2026, 12, 6, 9, 0, 0, 0, time.UTC)

func probConfig(seq uint64, ids ...string) *Config {
	cfg := &Config{}
	var added []pack.Pattern
	for _, id := range ids {
		added = append(added, pack.Pattern{ID: id, Where: "path", Match: []byte("/" + id)})
	}
	cfg.SetAuto(seq, added)
	return cfg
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
	const min, hour = time.Minute, time.Hour
	m := func(after time.Duration, src netip.Addr) probStep { return probStep{after: after, match: src} }
	r := func(after time.Duration, src netip.Addr) probStep { return probStep{after: after, refuse: src} }
	at := func(after time.Duration) probStep { return probStep{after: after} }
	for name, c := range map[string]struct {
		steps []probStep
		want  string
	}{
		"new, nothing matched":                           {[]probStep{at(hour)}, ProbationObserve},
		"nothing matched for a day":                      {[]probStep{at(25 * hour)}, ProbationObserve},
		"nothing matched just under three days":          {[]probStep{at(72*hour - min)}, ProbationObserve},
		"nothing matched for three days":                 {[]probStep{at(72 * hour)}, ProbationRefuse},
		"refused before the match":                       {[]probStep{r(hour, probA), m(hour+9*min, probA), at(24 * hour)}, ProbationRefuse},
		"refused after the match":                        {[]probStep{m(hour, probA), r(hour+9*min, probA), at(24 * hour)}, ProbationRefuse},
		"refused at the edge of the window, before":      {[]probStep{r(hour, probA), m(hour+10*min, probA), at(24 * hour)}, ProbationRefuse},
		"refused at the edge of the window, after":       {[]probStep{m(hour, probA), r(hour+10*min, probA), at(24 * hour)}, ProbationRefuse},
		"refused too long before":                        {[]probStep{r(hour, probA), m(hour+11*min, probA), at(hour + 22*min)}, ProbationHeld},
		"refused too long after":                         {[]probStep{m(hour, probA), at(hour + 11*min), r(hour+12*min, probA), at(24 * hour)}, ProbationHeld},
		"never refused":                                  {[]probStep{m(hour, probA), at(hour + 11*min)}, ProbationHeld},
		"still inside the window":                        {[]probStep{m(hour, probA), at(hour + 9*min)}, ProbationObserve},
		"another source was refused":                     {[]probStep{m(hour, probA), r(hour+min, probB), at(hour + 11*min)}, ProbationHeld},
		"two sources, both refused":                      {[]probStep{m(hour, probA), m(hour, probC), r(hour+min, probA), r(hour+2*min, probC), at(24 * hour)}, ProbationRefuse},
		"two sources, one refused":                       {[]probStep{m(hour, probA), m(hour, probC), r(hour+min, probA), at(24 * hour)}, ProbationHeld},
		"matched and answered, not a day old":            {[]probStep{m(hour, probA), r(hour+min, probA), at(24*hour - min)}, ProbationObserve},
		"a match waits at the day mark":                  {[]probStep{m(24*hour-min, probA), at(24 * hour)}, ProbationObserve},
		"that match answered":                            {[]probStep{m(24*hour-min, probA), at(24 * hour), r(24*hour+min, probA), at(24*hour + 2*min)}, ProbationRefuse},
		"that match not answered":                        {[]probStep{m(24*hour-min, probA), at(24 * hour), at(24*hour + 10*min)}, ProbationHeld},
		"each match needs its refusal":                   {[]probStep{r(hour, probA), m(hour+min, probA), m(3*hour, probA), at(3*hour + 11*min)}, ProbationHeld},
		"a second refusal answers a second match":        {[]probStep{r(hour, probA), m(hour+min, probA), m(3*hour, probA), r(3*hour+5*min, probA), at(24 * hour)}, ProbationRefuse},
		"held stays held when the source is refused":     {[]probStep{m(hour, probA), at(hour + 11*min), r(2*hour, probA), m(2*hour+min, probA), at(80 * hour)}, ProbationHeld},
		"refuse stays refuse on a source nobody refused": {[]probStep{at(72 * hour), m(73*hour, probA), at(74 * hour)}, ProbationRefuse},
	} {
		p := newProbation()
		p.Sync(probConfig(1, probID), probStart)
		for _, s := range c.steps {
			now := probStart.Add(s.after)
			switch {
			case s.match.IsValid():
				if auto, _ := p.Match(probID, s.match, now); !auto {
					t.Fatalf("%s: the pattern is not on probation", name)
				}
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

// A pattern refuses only in the state refuse; a pattern that is not of the
// automation key is not the tracker's business.
func TestProbationGate(t *testing.T) {
	p := newProbation()
	if auto, refuses := p.Match(probID, probA, probStart); auto || refuses {
		t.Fatal("a pattern on probation with no automated update in force")
	}
	p.Sync(probConfig(1, probID, "fixture.held-path"), probStart)
	if auto, refuses := p.Match("fixture.pack-path", probA, probStart); auto || refuses {
		t.Fatal("a pack pattern is on probation")
	}
	if auto, refuses := p.Match(probID, probA, probStart); !auto || refuses {
		t.Fatalf("observe: auto %v, refuses %v", auto, refuses)
	}
	p.Refused(probA, probStart.Add(time.Minute))
	p.Match("fixture.held-path", probB, probStart.Add(time.Hour))
	p.Tick(probStart.Add(24 * time.Hour))
	if auto, refuses := p.Match(probID, probB, probStart.Add(25*time.Hour)); !auto || !refuses {
		t.Fatalf("refuse: auto %v, refuses %v", auto, refuses)
	}
	if auto, refuses := p.Match("fixture.held-path", probA, probStart.Add(25*time.Hour)); !auto || refuses {
		t.Fatalf("held: auto %v, refuses %v", auto, refuses)
	}
}

// The states are per pattern id and follow the update: a withdrawn pattern
// loses its state, a pattern that comes back starts again, one whose bytes
// changed starts again, and the others keep theirs.
func TestProbationFollowsTheUpdate(t *testing.T) {
	p := newProbation()
	p.Sync(probConfig(1, "fixture.a-path", "fixture.b-path", "fixture.c-path"), probStart)
	p.Match("fixture.b-path", probA, probStart.Add(time.Hour))
	p.Tick(probStart.Add(72 * time.Hour))
	for id, want := range map[string]string{"fixture.a-path": ProbationRefuse, "fixture.b-path": ProbationHeld, "fixture.c-path": ProbationRefuse} {
		if got := p.state(id); got != want {
			t.Fatalf("%s: %s, want %s", id, got, want)
		}
	}
	// Update 2 withdraws a and b and adds d.
	later := probStart.Add(73 * time.Hour)
	p.Sync(probConfig(2, "fixture.c-path", "fixture.d-path"), later)
	for id, want := range map[string]string{"fixture.a-path": "", "fixture.b-path": "", "fixture.c-path": ProbationRefuse, "fixture.d-path": ProbationObserve} {
		if got := p.state(id); got != want {
			t.Fatalf("after update 2, %s: %q, want %q", id, got, want)
		}
	}
	// Update 3 brings a back: it starts again. c has other bytes: again.
	cfg := probConfig(3, "fixture.a-path", "fixture.c-path", "fixture.d-path")
	cfg.Auto["fixture.c-path"] = pack.Pattern{Where: "path", Match: []byte("/fixture-other")}.Sum()
	p.Sync(cfg, later.Add(time.Hour))
	for _, id := range []string{"fixture.a-path", "fixture.c-path", "fixture.d-path"} {
		if got := p.state(id); got != ProbationObserve {
			t.Fatalf("after update 3, %s: %q", id, got)
		}
	}
	// With no automated update loaded nothing acts, and the states wait.
	p.Tick(later.Add(80 * time.Hour))
	p.Sync(&Config{}, later.Add(81*time.Hour))
	if auto, _ := p.Match("fixture.d-path", probA, later.Add(81*time.Hour)); auto {
		t.Fatal("a pattern acts with no automated update in force")
	}
	p.Sync(probConfig(3, "fixture.a-path", "fixture.d-path"), later.Add(82*time.Hour))
	if got := p.state("fixture.d-path"); got != ProbationRefuse {
		t.Fatalf("the state did not wait: %q", got)
	}
}

// What cannot be followed cannot be answered: past the bound of matches
// that wait, a pattern is held and not promoted.
func TestProbationBound(t *testing.T) {
	p := newProbation()
	p.Sync(probConfig(1, probID, "fixture.late-path"), probStart)
	base := netip.MustParseAddr("2001:db8::1:0").As16()
	for i := 0; i < maxAwaited; i++ {
		a := base
		a[14], a[15] = byte(i>>8), byte(i)
		p.Match(probID, netip.AddrFrom16(a), probStart)
	}
	if got := p.state("fixture.late-path"); got != ProbationObserve {
		t.Fatalf("before the bound: %s", got)
	}
	p.Match("fixture.late-path", probA, probStart)
	if got := p.state("fixture.late-path"); got != ProbationHeld {
		t.Fatalf("past the bound: %s", got)
	}
}

// The states survive a restart: they are in the state directory, with the
// matches that still wait and the counts of the day.
func TestProbationSurvivesRestart(t *testing.T) {
	dir := t.TempDir()
	p := newProbation()
	p.Sync(probConfig(4, "fixture.a-path", "fixture.b-path", "fixture.c-path"), probStart)
	p.Match("fixture.b-path", probA, probStart.Add(time.Hour))
	p.Tick(probStart.Add(72 * time.Hour))
	// c arrives later and has a match that waits when the front door stops.
	p.Sync(probConfig(5, "fixture.a-path", "fixture.b-path", "fixture.d-path"), probStart.Add(72*time.Hour))
	stop := probStart.Add(73 * time.Hour)
	p.Match("fixture.d-path", probC, stop)
	p.Match("fixture.a-path", probC, stop)
	if err := p.save(dir); err != nil {
		t.Fatal(err)
	}

	rec, err := ReadProbation(dir)
	if err != nil || rec == nil || rec.Sequence != 5 || len(rec.Patterns) != 3 {
		t.Fatalf("record: %+v, %v", rec, err)
	}
	if o, r, h := rec.Counts(); o != 1 || r != 1 || h != 1 {
		t.Fatalf("counts: observe %d, refuse %d, held %d", o, r, h)
	}
	if n := rec.Patterns["fixture.a-path"].Days[stop.Format(time.DateOnly)]; n != 1 {
		t.Fatalf("hits of the day: %d", n)
	}

	q := newProbation()
	q.restore(rec)
	q.Sync(probConfig(5, "fixture.a-path", "fixture.b-path", "fixture.d-path"), stop.Add(time.Minute))
	for id, want := range map[string]string{"fixture.a-path": ProbationRefuse, "fixture.b-path": ProbationHeld, "fixture.d-path": ProbationObserve} {
		if got := q.state(id); got != want {
			t.Fatalf("after the restart, %s: %s, want %s", id, got, want)
		}
	}
	if got := q.kept["fixture.d-path"].Since; !got.Equal(probStart.Add(72 * time.Hour)) {
		t.Fatalf("the pattern's age started again: %s", got)
	}
	// The match that waited is still owed its answer.
	q.Tick(stop.Add(11 * time.Minute))
	if got := q.state("fixture.d-path"); got != ProbationHeld {
		t.Fatalf("the waiting match was lost: %s", got)
	}

	// No record, and a record that is not one, are no states.
	if rec, err := ReadProbation(t.TempDir()); rec != nil || err != nil {
		t.Fatalf("no record: %+v, %v", rec, err)
	}
}

// Through the front door: a pattern of the automation key is a hit that
// refuses nothing, until every source it matched was refused by a pack rule
// too and a day has gone by.
func TestAutomatedPatternStartsInObserve(t *testing.T) {
	dir := t.TempDir()
	s := newSite(t, nil, func(o *Options) { o.StateDir = dir })
	load := func(seq uint64, paths ...string) {
		t.Helper()
		p := fixturePack(t)
		var added []pack.Pattern
		for _, path := range paths {
			added = append(added, pack.Pattern{ID: "fixture.auto" + path[1:], Where: "path", Match: []byte(path)})
		}
		p.Rule.Patterns = append(p.Rule.Patterns, added...)
		cfg, err := FromPack(p)
		if err != nil {
			t.Fatal(err)
		}
		cfg.SetAuto(seq, added)
		s.srv.SetConfig(cfg)
	}
	load(1, "/-one-marker", "/-two-marker")

	// Source A matches the first pattern and is refused by a pack pattern.
	want(t, s.do(srcA, get("/-one-marker")), 200)
	want(t, s.do(srcA, get("/fixture-marker-path")), 403)
	// Source B matches the second pattern and nothing refuses it.
	want(t, s.do(srcB, get("/-two-marker")), 200)
	hits := s.srv.Queue().Records()
	if len(hits) != 3 || hits[0].Rule != "fixture.auto-one-marker" || hits[0].Flags&FlagObserved == 0 {
		t.Fatalf("hit queue = %+v", hits)
	}

	s.advance(24 * time.Hour)
	s.srv.Tick()
	want(t, s.do(srcC, get("/-one-marker")), 403)
	want(t, s.do(srcC, get("/-two-marker")), 200)
	if got := s.srv.probation.state("fixture.auto-two-marker"); got != ProbationHeld {
		t.Fatalf("the second pattern: %s", got)
	}

	// A restart keeps both states.
	if err := s.srv.SaveState(); err != nil {
		t.Fatal(err)
	}
	again := newSite(t, nil, func(o *Options) { o.StateDir = dir })
	again.now = s.now
	s = again
	load(1, "/-one-marker", "/-two-marker")
	want(t, s.do(srcC, get("/-one-marker")), 403)
	want(t, s.do(srcC, get("/-two-marker")), 200)

	// Update 2 withdraws the first pattern: its path is served again, and
	// when it comes back it starts in observe.
	load(2, "/-two-marker")
	want(t, s.do(srcB, get("/-one-marker")), 200)
	load(3, "/-one-marker", "/-two-marker")
	want(t, s.do(srcB, get("/-one-marker")), 200)
	if got := s.srv.probation.state("fixture.auto-one-marker"); got != ProbationObserve {
		t.Fatalf("the pattern that came back: %s", got)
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
