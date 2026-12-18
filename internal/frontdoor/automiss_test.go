package frontdoor

import (
	"bytes"
	"encoding/json"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	cases "web-edge-agent/internal/case"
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
	if err != nil || rec == nil || rec.Told == nil || rec.Told.Patterns[autoQueryID] == nil || rec.Told.Patterns[autoQueryID].Days[day] != 1 || rec.Told.Patterns[autoCommandID].Days[day] != 1 {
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
	if len(recs) != 1 || recs[0] != (MissRecord{TierNear, "sqli", "query", "", valueShape, 1}) {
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
			matched[id], counted[id] = pt.Matched, rec.Told.Patterns[id].Days[day]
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
		{"a cookie the pack names as a session", get("/search?q=1", "Cookie: sid="+mark), headerID, false},
		{"a cookie named as a secret", get("/search?q=1", "Cookie: csrftoken="+mark), headerID, false},
		{"any other cookie", get("/search?q=1", "Cookie: lang=en; note="+mark), headerID, true},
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
		// On the host the pattern is judged for every match of it; the
		// count of the day that is told grows only where the match is read.
		if judged := matched[step.id] - matchedBefore[step.id]; judged != 1 {
			t.Fatalf("%s: the pattern was judged %d times: matched %d, before %d", step.what, judged, matched[step.id], matchedBefore[step.id])
		}
		grew := counted[step.id] - countedBefore[step.id]
		if step.counted && grew != 1 || !step.counted && grew != 0 {
			t.Fatalf("%s: the count of the day grew by %d", step.what, grew)
		}
	}
}

// What telemetry tells of a pattern follows from its counted matches only.
// A pattern that matched nowhere but in places that are never read (a
// field named as a secret, a path that takes credentials, each header that
// is never read) has, from one source and from three, the told record of a
// pattern that matched nothing: the same state, the same times, on every
// day up to the one both move to refuse. As a rule it is the same: a match
// in such a place is not counted, so the pattern neither waits nor is held
// for what stands there.
func TestToldStateFollowsCountedMatchesOnly(t *testing.T) {
	type place struct {
		id, where string
		req       func(mark string) []byte
	}
	esc := url.QueryEscape
	header := func(line string) func(string) []byte {
		return func(mark string) []byte { return get("/search?q=1", line+mark) }
	}
	places := []place{
		{"auto.sqli-fixture-field", "query", func(m string) []byte { return get("/search?page=2&password=" + esc(m)) }},
		{"auto.sqli-fixture-login", "query", func(m string) []byte { return get("/login?q=" + esc(m)) }},
		{"auto.sqli-fixture-cookie", "header", header("Cookie: sid=")},
		{"auto.sqli-fixture-cookienamed", "header", header("Cookie: lang=en; csrftoken=")},
		{"auto.sqli-fixture-setcookie", "header", header("Set-Cookie: note=")},
		{"auto.sqli-fixture-authz", "header", header("Authorization: Bearer ")},
		{"auto.sqli-fixture-proxyauthz", "header", header("Proxy-Authorization: Basic ")},
		{"auto.sqli-fixture-named", "header", header("X-Api-Key: ")},
	}
	const never = "auto.sqli-fixture-never"
	for _, sources := range []int{1, 3} {
		t.Run(strconv.Itoa(sources), func(t *testing.T) {
			dir := t.TempDir()
			s := newSite(t, nil, func(o *Options) { o.StateDir = dir })
			p := fixturePack(t)
			mark := func(id string) string { return "<fixture|" + strings.TrimPrefix(id, "auto.sqli-fixture-") + ">" }
			added := []pack.Pattern{{ID: never, Where: "query", Match: []byte(mark(never))}}
			for _, pl := range places {
				pt := pack.Pattern{ID: pl.id, Where: pl.where, Match: []byte(mark(pl.id))}
				if pl.where == "header" {
					pt.Header = "*"
				}
				added = append(added, pt)
			}
			p.Rule.Patterns = append(p.Rule.Patterns, added...)
			cfg, err := FromPack(p)
			if err != nil {
				t.Fatal(err)
			}
			cfg.SetAuto(1, added)
			cfg.Telemetry = TelemetrySend
			s.cfg = cfg
			s.srv.SetConfig(cfg)

			same := func(when string) *ProbationRecord {
				t.Helper()
				s.srv.Tick()
				if err := s.srv.SaveState(); err != nil {
					t.Fatal(err)
				}
				rec, err := ReadProbation(dir)
				if err != nil || rec == nil || rec.Told == nil || rec.Told.Patterns[never] == nil {
					t.Fatalf("%s: the record: %+v, %v", when, rec, err)
				}
				told := func(id string) string {
					c := *rec.Told.Patterns[id]
					c.Sum = ""
					data, _ := json.Marshal(c)
					return string(data)
				}
				for _, pl := range places {
					if got, want := told(pl.id), told(never); got != want {
						t.Fatalf("%s: telemetry tells of %s\n%s\nand of a pattern that matched nothing\n%s", when, pl.id, got, want)
					}
					if e := rec.Patterns[pl.id]; e.Matched != uint64(2*sources) {
						t.Fatalf("%s: %s was judged as a rule %d times on the host, want every match: %+v", when, pl.id, e.Matched, e)
					}
				}
				if len(rec.Told.Held) != 0 || len(rec.Told.Noted) != 0 {
					t.Fatalf("%s: held %+v and noted %+v are kept for telemetry", when, rec.Told.Held, rec.Told.Noted)
				}
				return rec
			}
			for round := 0; round < 2; round++ {
				for _, pl := range places {
					for n := 0; n < sources; n++ {
						want(t, s.do("203.0.113."+strconv.Itoa(10+n), pl.req(mark(pl.id))), 200)
					}
				}
				s.advance(time.Minute)
			}
			same("after the matches")
			s.advance(ProbationWindow + time.Minute)
			rec := same("after the window")
			for _, pl := range places {
				// The rule itself has a source to hear of for every match:
				// on the host it is judged as before anything was told.
				e := rec.Patterns[pl.id]
				if len(e.Unanswered) != sources {
					t.Fatalf("%s as a rule, %d sources: %+v", pl.id, sources, e)
				}
			}
			if got := rec.Told.Patterns[never].State; got != ProbationObserve {
				t.Fatalf("a pattern that matched nothing is told as %s", got)
			}
			s.advance(ProbationAge)
			if got := same("after a day").Told.Patterns[places[0].id].State; got != ProbationObserve {
				t.Fatalf("after a day it is told as %s", got)
			}
			s.advance(ProbationQuiet - ProbationAge)
			if got := same("after a week").Told.Patterns[places[0].id].State; got != ProbationRefuse {
				t.Fatalf("after a week it is told as %s", got)
			}
		})
	}
}

// The states and counts kept for telemetry are there while the level is not
// 0: at 0 the record holds the states of the rules and nothing else, also
// when the level was higher before.
func TestToldPartIsNotKeptAtLevelZero(t *testing.T) {
	const id, mark = "auto.sqli-fixture-q", "<fixture|counted>"
	dir := t.TempDir()
	s := newSite(t, nil, func(o *Options) { o.StateDir = dir })
	p := fixturePack(t)
	added := []pack.Pattern{{ID: id, Where: "query", Match: []byte(mark)}}
	p.Rule.Patterns = append(p.Rule.Patterns, added...)
	at := func(level int) *ProbationRecord {
		t.Helper()
		cfg, err := FromPack(p)
		if err != nil {
			t.Fatal(err)
		}
		cfg.SetAuto(1, added)
		cfg.Telemetry = level
		s.cfg = cfg
		s.srv.SetConfig(cfg)
		want(t, s.do(srcA, get("/search?q="+url.QueryEscape(mark))), 200)
		if err := s.srv.SaveState(); err != nil {
			t.Fatal(err)
		}
		rec, err := ReadProbation(dir)
		if err != nil || rec == nil || rec.Patterns[id] == nil {
			t.Fatalf("level %d: %+v, %v", level, rec, err)
		}
		if rec.Patterns[id].Days != nil {
			t.Fatalf("level %d: the record of the rule counts days: %+v", level, rec.Patterns[id])
		}
		return rec
	}
	day := s.now.UTC().Format(time.DateOnly)
	if rec := at(TelemetryOff); rec.Told != nil {
		t.Fatalf("level 0: %+v is kept for telemetry", rec.Told)
	}
	if rec := at(TelemetryKeep); rec.Told == nil || rec.Told.Patterns[id].Days[day] != 1 {
		t.Fatalf("level 1: %+v", rec.Told)
	}
	if rec := at(TelemetryOff); rec.Told != nil || rec.Patterns[id].Matched != 3 {
		t.Fatalf("back at level 0: %+v is kept for telemetry, the rule matched %d", rec.Told, rec.Patterns[id].Matched)
	}
	// And nothing of before comes back with the level.
	if rec := at(TelemetrySend); rec.Told == nil || rec.Told.Patterns[id].Days[day] != 1 || rec.Told.Patterns[id].Matched != 1 {
		t.Fatalf("level 2 again: %+v", rec.Told.Patterns[id])
	}
}

// What a source is forwarded after a refusal is looked at only when the
// refusing pattern matched where this section reads. A match of a pattern
// of the pack in a session cookie, in the authorization header or in a field
// named as a secret refuses the request as anywhere and starts nothing; a
// match in a place that is read does. A pattern of an automated rules
// update that refuses does the same in the places that are never read: the
// request is refused, and nothing starts either.
func TestMissNotAfterARefusalInAPlaceNeverRead(t *testing.T) {
	const (
		packQ, packH = "fixture.read-q", "fixture.read-h"
		autoQ, autoH = "auto.sqli-fixture-rq", "auto.sqli-fixture-rh"
	)
	mark := func(id string) string { return "<fixture|" + id[strings.LastIndexByte(id, '-')+1:] + id[:4] + ">" }
	dir := t.TempDir()
	s := newSite(t, nil, func(o *Options) { o.StateDir = dir })
	p := fixturePack(t)
	own := []pack.Pattern{
		{ID: packQ, Where: "query", Match: []byte(mark(packQ))},
		{ID: packH, Where: "header", Header: pack.AnyHeader, Match: []byte(mark(packH))},
	}
	added := []pack.Pattern{
		{ID: autoQ, Where: "query", Match: []byte(mark(autoQ))},
		{ID: autoH, Where: "header", Header: pack.AnyHeader, Match: []byte(mark(autoH))},
	}
	p.Rule.Patterns = append(append(p.Rule.Patterns, own...), added...)
	cfg, err := FromPack(p)
	if err != nil {
		t.Fatal(err)
	}
	cfg.SetAuto(1, added)
	cfg.Telemetry = TelemetryKeep
	s.cfg = cfg
	s.srv.SetConfig(cfg)

	// The automated patterns match, their source is refused by a pack
	// pattern, a day goes by: they refuse.
	want(t, s.do(srcA, get("/search?q="+url.QueryEscape(mark(autoQ)))), 200)
	want(t, s.do(srcA, get("/search?q=1", "X-Note: "+mark(autoH))), 200)
	want(t, s.do(srcA, get(refusedQuery)), 403)
	s.advance(24 * time.Hour)
	s.srv.Tick()
	for _, id := range []string{autoQ, autoH} {
		if got := s.srv.probation.state(id); got != ProbationRefuse {
			t.Fatalf("%s after a day: %s", id, got)
		}
	}

	n := 0
	status := 403
	step := func(what string, req []byte, record bool) {
		t.Helper()
		n++
		src := from(n)
		before := len(s.records())
		if record {
			want(t, s.do(src, req), 403)
		} else {
			want(t, s.do(src, req), status)
		}
		want(t, s.do(src, search(denseValue(n))), 200)
		if got := len(s.records()) - before; record != (got == 1) {
			t.Fatalf("%s: %d records after the request that was forwarded", what, got)
		}
	}
	for _, pt := range [][2]string{{packQ, packH}, {autoQ, autoH}} {
		q, h := url.QueryEscape(mark(pt[0])), mark(pt[1])
		step(pt[1]+" in the session cookie", get("/search?q=1", "Cookie: sid="+h), false)
		step(pt[1]+" in the authorization header", get("/search?q=1", "Authorization: Bearer "+h), false)
		step(pt[1]+" in a header named as a secret", get("/search?q=1", "X-Api-Key: "+h), false)
		step(pt[0]+" in a field named as a secret", get("/search?page=2&password="+q), false)
		step(pt[0]+" in a field named as a secret, first", get("/search?token="+q+"&page=2"), false)
		step(pt[1]+" in a header that is read", get("/search?q=1", "X-Note: "+h), true)
		step(pt[0]+" in a value that is read", get("/search?q="+q), true)
	}
}

// The dots of a path that are found in the query are a second opinion for
// what telemetry tells only where a field that is read holds them.
func TestToldTakesNoOpinionFromASecretField(t *testing.T) {
	for query, read := range map[string]bool{
		"file=a/.../b": true, "password=a/.../b": false, "page=2&token=a%2f...%2fb": false, "page=2;token=a/.../b": false,
		"pass%77ord=a/.../b": false, "password=x&file=a/.../b": true, "a/.../b": true, "file=a%252f...%252fb": true,
	} {
		if !queryDots(query) {
			t.Fatalf("%q: no dots", query)
		}
		if got := queryDots(readQuery(query)); got != read {
			t.Errorf("%q: read %v, want %v", query, got, read)
		}
	}

	const id = "auto.sqli-fixture-dots"
	s := newSite(t, nil)
	p := fixturePack(t)
	added := []pack.Pattern{{ID: id, Where: "query", Match: []byte("<fixture|dots>")}}
	p.Rule.Patterns = append(p.Rule.Patterns, added...)
	p.Site.Arming[RulePathDots] = cases.Reject
	cfg, err := FromPack(p)
	if err != nil {
		t.Fatal(err)
	}
	cfg.SetAuto(1, added)
	cfg.Telemetry = TelemetrySend
	s.cfg = cfg
	s.srv.SetConfig(cfg)
	opinion := func(tr *probation, src string) bool {
		tr.mu.Lock()
		defer tr.mu.Unlock()
		_, ok := tr.refused[netip.MustParseAddr(src)]
		return ok
	}
	// On the host every such refusal is a second opinion; what is told
	// takes none from a field that is never read.
	want(t, s.do(srcA, get("/search?password=a/.../b")), 403)
	if !opinion(s.srv.probation, srcA) || opinion(s.srv.told, srcA) {
		t.Fatal("dots in a field named as a secret: a second opinion on the host and none for what is told")
	}
	want(t, s.do(srcB, get("/search?file=a/.../b")), 403)
	if !opinion(s.srv.probation, srcB) || !opinion(s.srv.told, srcB) {
		t.Fatal("dots in a field that is read are no second opinion")
	}
}

// toldRecord is a state directory whose probation record holds what a run
// at level 1 kept for telemetry, and counts of a day in the part of the
// rules as an earlier version wrote them. It returns the directory and the
// configuration of that run.
func toldRecord(t *testing.T) (dir string, cfg *Config) {
	t.Helper()
	dir = t.TempDir()
	s := autoMissSite(t, dir)
	want(t, s.do(srcA, search("alice 42 <fixture|auto> OR TRUE")), 200)
	if err := s.srv.SaveState(); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, FileProbation)
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var rec map[string]any
	if err := json.Unmarshal(raw, &rec); err != nil {
		t.Fatal(err)
	}
	rec["patterns"].(map[string]any)[autoQueryID].(map[string]any)["days"] = map[string]uint64{s.now.UTC().Format(time.DateOnly): 1}
	if raw, err = json.Marshal(rec); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	return dir, s.cfg
}

// keptForTelemetry reads the record as it is written: whether it has the
// part telemetry is told from, and whether a pattern of the part of the
// rules has counts of a day.
func keptForTelemetry(t *testing.T, dir string) (told, days bool, matched float64) {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(dir, FileProbation))
	if err != nil {
		t.Fatal(err)
	}
	var rec struct {
		Told     json.RawMessage           `json:"told"`
		Patterns map[string]map[string]any `json:"patterns"`
	}
	if err := json.Unmarshal(raw, &rec); err != nil {
		t.Fatal(err)
	}
	for _, p := range rec.Patterns {
		_, has := p["days"]
		days = days || has
	}
	matched, _ = rec.Patterns[autoQueryID]["matched"].(float64)
	return rec.Told != nil, days, matched
}

// A front door that starts at level 0 takes nothing a run before kept for
// telemetry and writes its record again without it. At any level the part
// of the rules is written without counts of a day.
func TestProbationRecordOfARunBefore(t *testing.T) {
	for _, level := range []int{TelemetryOff, TelemetryKeep} {
		dir, old := toldRecord(t)
		if told, days, _ := keptForTelemetry(t, dir); !told || !days {
			t.Fatalf("the fixture: told %v, days %v", told, days)
		}
		cfg := *old
		cfg.Telemetry = level
		s := newSite(t, nil, func(o *Options) { o.StateDir = dir })
		srv, err := New(&cfg, s.srv.opt)
		if err != nil {
			t.Fatal(err)
		}
		if err := srv.SaveState(); err != nil {
			t.Fatal(err)
		}
		told, days, matched := keptForTelemetry(t, dir)
		if days {
			t.Errorf("level %d: the part of the rules is written with counts of a day", level)
		}
		if told != (level != TelemetryOff) {
			t.Errorf("level %d: the part telemetry is told from is written: %v", level, told)
		}
		if matched != 1 || srv.probation.state(autoQueryID) != ProbationObserve {
			t.Errorf("level %d: the rule lost its record: matched %v, state %q", level, matched, srv.probation.state(autoQueryID))
		}
	}
}

// ForgetTold is what the agent does at level 0 for a front door that does
// not run: the record loses what was kept for telemetry and nothing else,
// stays the front door's file, and nothing is followed.
func TestForgetTold(t *testing.T) {
	dir, _ := toldRecord(t)
	path := filepath.Join(dir, FileProbation)
	before, err := ReadProbation(dir)
	if err != nil || before == nil || before.Told == nil {
		t.Fatalf("the fixture: %+v, %v", before, err)
	}
	changed, err := ForgetTold(dir)
	if err != nil || !changed {
		t.Fatalf("ForgetTold = %v, %v", changed, err)
	}
	if told, days, matched := keptForTelemetry(t, dir); told || days || matched != 1 {
		t.Fatalf("after: told %v, days %v, matched %v", told, days, matched)
	}
	after, err := ReadProbation(dir)
	if err != nil || after == nil {
		t.Fatalf("the record is not read after: %v", err)
	}
	before.Told = nil
	for _, p := range before.Patterns {
		p.Days = nil
	}
	want, _ := json.Marshal(before)
	got, _ := json.Marshal(after)
	if !bytes.Equal(want, got) {
		t.Fatalf("the part of the rules changed:\n%s\nwas\n%s", got, want)
	}
	privateFile(t, path)
	if left, _ := filepath.Glob(path + ".*"); len(left) != 0 {
		t.Fatalf("left beside the record: %v", left)
	}
	// Nothing to take out: nothing is written.
	info, _ := os.Lstat(path)
	if changed, err := ForgetTold(dir); err != nil || changed {
		t.Fatalf("a second time: %v, %v", changed, err)
	}
	if again, _ := os.Lstat(path); !os.SameFile(info, again) {
		t.Fatal("the record was written again with nothing to take out")
	}
	// No record, and a link in its place: nothing is read or written.
	if changed, err := ForgetTold(t.TempDir()); err != nil || changed {
		t.Fatalf("no record: %v, %v", changed, err)
	}
	other, _ := toldRecord(t)
	linked := t.TempDir()
	if err := os.Symlink(filepath.Join(other, FileProbation), filepath.Join(linked, FileProbation)); err != nil {
		t.Skip(err)
	}
	if changed, _ := ForgetTold(linked); changed {
		t.Fatal("a link in the record's place was followed")
	}
	if told, _, _ := keptForTelemetry(t, other); !told {
		t.Fatal("the file a link names was written")
	}
}

// Two automated patterns that refuse: the first matches in the body, where
// it is read, the second in a header that is never read. A request the
// second refuses is refused as a pattern of the pack would refuse it, at
// its head, and is counted for nothing: the second pattern has no count of
// the day and its state does not move, and such a request is in no count of
// the first either, as a request that was never sent is in none. The state
// of the first is the same with and without those requests.
func TestAutomatedCountDoesNotFollowFromAPlaceNeverRead(t *testing.T) {
	const (
		firstID  = "auto.sqli-fixture-first"
		secondID = "auto.sqli-fixture-second"
		first    = "<fixture|first>"
		second   = "<fixture|second>"
		requests = 12
	)
	form := "application/x-www-form-urlencoded"
	run := func(withSecond bool) (count uint64, state string) {
		dir := t.TempDir()
		s := newSite(t, nil, func(o *Options) { o.StateDir = dir })
		p := fixturePack(t)
		added := []pack.Pattern{
			{ID: firstID, Where: "body", Match: []byte(first)},
			{ID: secondID, Where: "header", Header: pack.AnyHeader, Match: []byte(second)},
		}
		p.Rule.Patterns = append(p.Rule.Patterns, added...)
		cfg, err := FromPack(p)
		if err != nil {
			t.Fatal(err)
		}
		cfg.SetAuto(1, added)
		cfg.Telemetry = TelemetrySend
		cfg.RefusedRequests = 5
		s.cfg = cfg
		s.srv.SetConfig(cfg)
		// Each pattern matches once where it is read, its source is
		// refused by a pattern of the pack, and a day goes by: both refuse.
		want(t, s.do(srcA, post("/search", form, []byte("note="+url.QueryEscape(first)))), 200)
		want(t, s.do(srcA, get("/search?q=1", "X-Note: "+second)), 200)
		want(t, s.do(srcA, get(refusedQuery)), 403)
		s.advance(24 * time.Hour)
		s.srv.Tick()
		for _, id := range []string{firstID, secondID} {
			if got := s.srv.probation.state(id); got != ProbationRefuse {
				t.Fatalf("%s after a day: %s", id, got)
			}
		}
		day := s.now.UTC().Format(time.DateOnly)
		if withSecond {
			// More such requests than a source may have refused.
			for i := 0; i < 4*5; i++ {
				want(t, s.do(srcB, get("/search?q=1", "Authorization: Bearer "+second)), 403)
			}
		}
		for i := 0; i < requests; i++ {
			req := post("/search", form, []byte("note="+url.QueryEscape(first)))
			if withSecond {
				req = post("/search", form, []byte("note="+url.QueryEscape(first)), "Authorization: Bearer "+second)
			}
			// Each from a source of its own: the refusals of the first
			// pattern shut none of them out.
			want(t, s.do("203.0.113."+strconv.Itoa(50+i), req), 403)
		}
		if err := s.srv.SaveState(); err != nil {
			t.Fatal(err)
		}
		rec, err := ReadProbation(dir)
		if err != nil || rec == nil || rec.Told == nil {
			t.Fatalf("the probation record: %v", err)
		}
		if withSecond {
			if e := rec.Told.Patterns[secondID]; e.Days[day] != 0 || e.Matched != 1 {
				t.Fatalf("the second pattern has a count for a place that is never read: %+v", e)
			}
			// On this host the pattern is judged for every match.
			if e := rec.Patterns[secondID]; e.Matched <= 1 || e.State != ProbationRefuse {
				t.Fatalf("the second pattern on this host: %+v", e)
			}
		}
		e := rec.Told.Patterns[firstID]
		return e.Days[day], e.State
	}
	plain, plainState := run(false)
	with, withState := run(true)
	if plain != requests {
		t.Fatalf("the first pattern was counted %d times, want %d", plain, requests)
	}
	if with != 0 || withState != plainState {
		t.Fatalf("beside the second pattern in a place never read the first has count %d and state %s; without it %d and %s", with, withState, plain, plainState)
	}
}
