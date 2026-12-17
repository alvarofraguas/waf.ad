package frontdoor

import (
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"

	"web-edge-agent/internal/pack"
)

// An automated pattern and the shapes of section 6.11 in one front door. A
// match of a pattern that does not refuse is not a refusal: it is counted
// in the probation record and nowhere else. Once the pattern refuses, its
// refusal is one like a pack pattern's of the same family.

const (
	autoQueryID   = "auto.sqli-fixture-q"
	autoCommandID = "auto.cmdi-fixture-q"
)

// autoMissSite is a front door at level 1 of "telemetry" whose pack has two
// automated patterns after it, as the front door program loads them.
func autoMissSite(t *testing.T, dir string) *site {
	t.Helper()
	s := newSite(t, nil, func(o *Options) { o.StateDir = dir })
	p := fixturePack(t)
	added := []pack.Pattern{
		{ID: autoQueryID, Where: "query", Match: []byte("<fixture|auto>")},
		{ID: autoCommandID, Where: "query", Match: []byte("<fixture|autocmd>")},
	}
	p.Rule.Patterns = append(p.Rule.Patterns, added...)
	cfg, err := FromPack(p)
	if err != nil {
		t.Fatal(err)
	}
	cfg.SetAuto(1, added)
	cfg.Telemetry = TelemetryKeep
	s.cfg = cfg
	s.srv.SetConfig(cfg)
	return s
}

func TestAutomatedPatternAndTheShapesOfWhatPassed(t *testing.T) {
	dir := t.TempDir()
	s := autoMissSite(t, dir)
	matched := func(mark string) []byte { return search("alice 42 " + mark + " OR TRUE") }
	day := s.now.UTC().Format(time.DateOnly)

	// In observe. The request the pattern matched is forwarded, and what
	// its source sends next is that of a source nothing refused: no near
	// record, no page remembered for the command pattern, no shape of a
	// "refused" value, no shape computed at all.
	want(t, s.do(srcA, matched("<fixture|auto>")), 200)
	want(t, s.do(srcA, matched("<fixture|autocmd>")), 200)
	want(t, s.do(srcA, search(passedValue)), 200)
	if recs := s.records(); len(recs) != 0 {
		t.Fatalf("a match in observe gave records: %+v", recs)
	}
	if f, _, _ := s.srv.misses.file(s.srv.opt.Now()); f != nil && len(f.Refused) != 0 {
		t.Fatalf("a match in observe kept the shape of a refused value: %+v", f.Refused)
	}
	if n := s.srv.misses.computed.Load(); n != 0 || s.srv.misses.sent.len() != 0 {
		t.Fatalf("a match in observe: %d shapes computed, %d pages remembered", n, s.srv.misses.sent.len())
	}
	if hits := s.srv.Queue().Records(); len(hits) != 0 {
		t.Fatalf("a match in observe is in the hit queue: %+v", hits)
	}
	// What is recorded of it is its count of the day, in the probation
	// record: the number a hits record carries.
	if err := s.srv.SaveState(); err != nil {
		t.Fatal(err)
	}
	rec, err := ReadProbation(dir)
	if err != nil || rec == nil || rec.Patterns[autoQueryID] == nil || rec.Patterns[autoQueryID].Days[day] != 1 || rec.Patterns[autoCommandID].Days[day] != 1 {
		t.Fatalf("the day's counts: %+v, %v", rec, err)
	}

	// The source is refused by a pack pattern too, a day goes by, and both
	// patterns refuse.
	want(t, s.do(srcA, get(refusedQuery)), 403)
	s.advance(24 * time.Hour)
	s.srv.Tick()
	for _, id := range []string{autoQueryID, autoCommandID} {
		if got := s.srv.probation.state(id); got != ProbationRefuse {
			t.Fatalf("%s after a day: %s", id, got)
		}
	}

	// Refusing. The hit names the shape of the refused value, so the
	// refusal can be reported as wrong under the pattern's own id, and the
	// source that passes next gives a near record under the family the id
	// names after its prefix.
	want(t, s.do(srcB, matched("<fixture|auto>")), 403)
	ev, ok := s.event(autoQueryID)
	_, id := RefusedRef(ev.Detail)
	if !ok || id == "" {
		t.Fatalf("the hit of a refusing automated pattern names no shape: %+v", ev)
	}
	f, _, _ := s.srv.misses.file(s.srv.opt.Now())
	kept := false
	for _, r := range f.Refused {
		kept = kept || r.ID == id && r.Rule == autoQueryID && r.Where == "query" && !strings.Contains(r.Shape, "alice")
	}
	if !kept {
		t.Fatalf("the shape of the refused value is not kept under the pattern: %+v", f.Refused)
	}
	want(t, s.do(srcB, search(passedValue)), 200)
	recs := s.records()
	if len(recs) != 1 || recs[0] != (MissRecord{TierNear, "sqli", "query", valueShape, 1}) {
		t.Fatalf("after a refusal by an automated pattern: %+v", recs)
	}
	// A command pattern of an automated update: a near record under its
	// family, and no page remembered, as the agent ties no page by one.
	want(t, s.do(srcC, matched("<fixture|autocmd>")), 403)
	want(t, s.do(srcC, get("/search?q="+url.QueryEscape(denseValue(3)))), 200)
	recs = s.records()
	if len(recs) != 2 || recs[1].Tier != TierNear || recs[1].Family != "cmdi" {
		t.Fatalf("after a refusal by an automated command pattern: %+v", recs)
	}
	if n := s.srv.misses.sent.len(); n != 0 {
		t.Fatalf("%d pages remembered for an automated command pattern", n)
	}
}

// The family of a refusal is read as every reader of an id reads it, and it
// is named only when it is one of the published rule part: any other is
// "other". A command pattern is one of the pack or of a release.
func TestMissFamilyOfAnAutomatedPattern(t *testing.T) {
	for rule, want := range map[string]string{
		"sqli.union-select-query": "sqli", "cmdi.fixture-q": "cmdi", "fixture": "other",
		"auto.sqli-fixture-q": "sqli", "auto.cmdi.fixture-q": "cmdi", "auto.cmdi": "cmdi", "auto": "other",
		"auto.": "other", "auto.-fixture": "other", "auto..fixture": "other", "": "", ".fixture": "other", "Sqli.fixture": "other", "auto.Sqli-fixture": "other",
		"auto." + strings.Repeat("a", 33) + "-fixture": "other",
		"acme.billing-export":                          "other", "auto.acme-billing": "other", "billing_2026.x": "other",
	} {
		got, ok := MissFamily(rule)
		if ok != (want != "") || ok && got != want {
			t.Errorf("MissFamily(%q) = %q, %v; want %q", rule, got, ok, want)
		}
		if ok && !familyOK(got) {
			t.Errorf("MissFamily(%q) = %q is not a family a record may hold", rule, got)
		}
	}
	for rule, want := range map[string]bool{"cmdi.fixture-q": true, "cmdi": true, "auto.cmdi-fixture-q": false, "auto.cmdi.fixture-q": false, "sqli.fixture-q": false, "auto.sqli-fixture-q": false} {
		if got := CommandRule(rule); got != want {
			t.Errorf("CommandRule(%q) = %v", rule, got)
		}
	}
}

// The count of the day, the number a hits record is made from, leaves out a
// match in a place that is never read for telemetry: a path that takes
// credentials, a header that is never read, a field whose name says it
// holds a secret. The pattern is judged there as anywhere: the match is
// counted for its probation, and only the count of the day does not grow.
func TestAutomatedCountLeavesOutWhatIsNeverRead(t *testing.T) {
	const (
		queryID  = "auto.sqli-fixture-q"
		headerID = "auto.sqli-fixture-h"
		bodyID   = "auto.sqli-fixture-b"
		mark     = "<fixture|counted>"
	)
	dir := t.TempDir()
	s := newSite(t, nil, func(o *Options) { o.StateDir = dir })
	p := fixturePack(t)
	added := []pack.Pattern{
		{ID: queryID, Where: "query", Match: []byte(mark)},
		{ID: headerID, Where: "header", Header: "*", Match: []byte(mark)},
		{ID: bodyID, Where: "body", Match: []byte(mark)},
	}
	p.Rule.Patterns = append(p.Rule.Patterns, added...)
	cfg, err := FromPack(p)
	if err != nil {
		t.Fatal(err)
	}
	cfg.SetAuto(1, added)
	cfg.Telemetry = TelemetryKeep
	s.cfg = cfg
	s.srv.SetConfig(cfg)
	day := s.now.UTC().Format(time.DateOnly)
	esc := url.QueryEscape(mark)
	form := "application/x-www-form-urlencoded"
	state := func() (matched, counted map[string]uint64) {
		t.Helper()
		if err := s.srv.SaveState(); err != nil {
			t.Fatal(err)
		}
		rec, err := ReadProbation(dir)
		if err != nil || rec == nil {
			t.Fatalf("the probation record: %v", err)
		}
		matched, counted = map[string]uint64{}, map[string]uint64{}
		for id, pt := range rec.Patterns {
			matched[id], counted[id] = pt.Matched, pt.Days[day]
		}
		return matched, counted
	}
	steps := []struct {
		what    string
		req     []byte
		id      string
		counted bool
	}{
		{"a value of the query", get("/search?q=" + esc), queryID, true},
		{"a field named as a secret", get("/search?page=2&password=" + esc), queryID, false},
		{"a field named as a secret in another language", get("/search?clave=" + esc), queryID, false},
		{"a path that takes credentials", get("/login?q=" + esc), queryID, false},
		{"a header that is read", get("/search?q=1", "X-Note: a "+mark), headerID, true},
		{"the cookie", get("/search?q=1", "Cookie: note="+mark), headerID, false},
		{"the authorization header", get("/search?q=1", "Authorization: Bearer "+mark), headerID, false},
		{"a header named as a secret", get("/search?q=1", "X-Api-Key: "+mark), headerID, false},
		{"a value of the body", post("/search", form, []byte("note="+esc)), bodyID, true},
		{"a body field named as a secret", post("/search", form, []byte("note=1&token="+esc)), bodyID, false},
		{"a body on a path that takes credentials", post("/login", form, []byte("note="+esc)), bodyID, false},
		{"a key of a document named as a secret", post("/search", "application/json", []byte(`{"note":"a","secret":{"hint":"`+mark+`"}}`)), bodyID, false},
		{"a value of a document", post("/search", "application/json", []byte(`{"note":"`+mark+`"}`)), bodyID, true},
	}
	for i, step := range steps {
		// Each from a source of its own, so none is held meanwhile.
		src := "203.0.113." + strconv.Itoa(100+i)
		matchedBefore, countedBefore := state()
		want(t, s.do(src, step.req), 200)
		matched, counted := state()
		if matched[step.id] != matchedBefore[step.id]+1 {
			t.Fatalf("%s: the pattern was not judged: matched %d, before %d", step.what, matched[step.id], matchedBefore[step.id])
		}
		grew := counted[step.id] - countedBefore[step.id]
		if step.counted && grew != 1 || !step.counted && grew != 0 {
			t.Fatalf("%s: the count of the day grew by %d", step.what, grew)
		}
	}
}
