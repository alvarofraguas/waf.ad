package frontdoor

import (
	"bytes"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"web-edge-agent/internal/pack"
)

// The value of SPEC.md section 6.11 and its shape with the fixture pack's
// vocabulary. It is ordinary text to the fixture pack: nothing refuses it.
const (
	passedValue = "x' OR TRUE OR username='y"
	valueShape  = "W' OR TRUE OR W='W"
	// refusedQuery is a request the fixture pack refuses by a pattern.
	refusedQuery = "/search?fixture%20marker=query"
)

// missSite is a front door with the level of "telemetry" in force.
func missSite(t testing.TB, level int, opts ...func(*Options)) *site {
	t.Helper()
	s := newSite(t, nil, opts...)
	s.level(level)
	return s
}

func (s *site) level(level int) {
	cfg := *s.cfg
	cfg.Telemetry = level
	s.cfg = &cfg
	s.srv.SetConfig(&cfg)
}

// records are the day's records, as the file would hold them.
func (s *site) records() []MissRecord {
	f, _ := s.srv.misses.file(s.srv.opt.Now())
	return f.Records
}

func search(value string) []byte { return get("/search?q=" + url.QueryEscape(value)) }

// denseValue is a value whose shape is dense and differs for each i. It is
// made of marks and two words of the keyword list; no rule refuses it.
func denseValue(i int) string {
	marks := []string{"<", ">", "|", "^"}
	var b strings.Builder
	b.WriteString("x")
	for n := 0; n < 5; n++ {
		b.WriteString(marks[i%4])
		i /= 4
	}
	return b.String() + " OR TRUE"
}

func TestMissNearRefusedThenForwarded(t *testing.T) {
	s := missSite(t, TelemetryKeep)
	want(t, s.do(srcA, get(refusedQuery)), 403)
	want(t, s.do(srcA, search(passedValue)), 200)
	recs := s.records()
	if len(recs) != 1 || recs[0] != (MissRecord{TierNear, "fixture", "query", valueShape, 1}) {
		t.Fatalf("records = %+v", recs)
	}
	// The same shape again is the same record, counted.
	want(t, s.do(srcA, search("zz' OR TRUE OR login='qq")), 200)
	if recs = s.records(); len(recs) != 1 || recs[0].N != 2 {
		t.Fatalf("records = %+v", recs)
	}
	// In a body it is its own record, with its place.
	want(t, s.do(srcA, post("/search", "application/x-www-form-urlencoded", []byte("q="+url.QueryEscape(passedValue)))), 200)
	if recs = s.records(); len(recs) != 2 || recs[1] != (MissRecord{TierNear, "fixture", "body", valueShape, 1}) {
		t.Fatalf("records = %+v", recs)
	}
	// A value that is not dense gives nothing.
	want(t, s.do(srcA, search("Thanks, see you on the 3rd!")), 200)
	want(t, s.do(srcA, search("alice@example.org")), 200)
	if recs = s.records(); len(recs) != 2 {
		t.Fatalf("an ordinary value gave a record: %+v", recs)
	}
}

func TestMissNeverRefusedSourceGivesNone(t *testing.T) {
	s := missSite(t, TelemetryKeep)
	// Another source is refused on the path, and this one on another path.
	want(t, s.do(srcA, get(refusedQuery)), 403)
	want(t, s.do(srcB, get("/other?fixture%20marker=query")), 403)
	for i := 0; i < 20; i++ {
		want(t, s.do(srcB, search(denseValue(i))), 200)
		want(t, s.do(srcC, search(passedValue)), 200)
	}
	if recs := s.records(); len(recs) != 0 {
		t.Fatalf("a source that was never refused on the path gave records: %+v", recs)
	}
}

func TestMissOnlyWithinTenMinutes(t *testing.T) {
	s := missSite(t, TelemetryKeep)
	want(t, s.do(srcA, get(refusedQuery)), 403)
	s.advance(missRefusalFor)
	want(t, s.do(srcA, search(passedValue)), 200)
	if recs := s.records(); len(recs) != 0 {
		t.Fatalf("a request ten minutes after the refusal gave a record: %+v", recs)
	}
	want(t, s.do(srcA, get(refusedQuery)), 403)
	s.advance(missRefusalFor - time.Second)
	want(t, s.do(srcA, search(passedValue)), 200)
	if recs := s.records(); len(recs) != 1 {
		t.Fatalf("records = %+v", recs)
	}
}

// A refusal that is not a pattern rule's starts nothing: here the session
// rule of /export.
func TestMissNotAfterASessionRule(t *testing.T) {
	s := missSite(t, TelemetryKeep)
	want(t, s.do(srcA, get("/export?q=1")), 403)
	if n := s.srv.misses.live.Load(); n != 0 {
		t.Fatalf("%d refusals remembered after a session rule", n)
	}
}

func TestMissLevelZeroComputesNothing(t *testing.T) {
	dir := t.TempDir()
	s := missSite(t, TelemetryOff, func(o *Options) { o.StateDir = dir })
	want(t, s.do(srcA, get(refusedQuery)), 403)
	want(t, s.do(srcA, get("/search?q=fixture%20marker=query")), 403)
	want(t, s.do(srcA, search(passedValue)), 200)
	want(t, s.do(srcA, post("/search", "application/json", []byte(`{"q":"`+denseValue(3)+`"}`))), 200)
	if _, err := s.srv.MissPath("fixture", pathFix(t, "/search")); err != nil {
		t.Fatal(err)
	}
	s.srv.Tick()
	m := s.srv.misses
	if n := m.computed.Load(); n != 0 {
		t.Fatalf("%d shapes were computed at level 0", n)
	}
	if len(s.records()) != 0 || len(m.refusals) != 0 || len(m.passed) != 0 || len(m.refused) != 0 || s.srv.rt.Load().vocab != nil {
		t.Fatalf("something was kept at level 0: %+v", m)
	}
	if _, err := os.Stat(filepath.Join(dir, FileMisses)); !os.IsNotExist(err) {
		t.Fatalf("a miss file was written at level 0: %v", err)
	}
	for _, ev := range s.eventsOf("fixture.query-marker") {
		if ev.Detail != "query" {
			t.Fatalf("detail = %q", ev.Detail)
		}
	}
	// Turned on and off again: what was kept goes, also from the file.
	s.level(TelemetryKeep)
	want(t, s.do(srcA, get(refusedQuery)), 403)
	want(t, s.do(srcA, search(passedValue)), 200)
	s.srv.Tick()
	if f, ok, err := ReadMisses(dir); err != nil || !ok || len(f.Records) != 1 {
		t.Fatalf("miss file = %+v, %v, %v", f, ok, err)
	}
	s.level(TelemetryOff)
	s.srv.Tick()
	if f, ok, err := ReadMisses(dir); err != nil || !ok || len(f.Records) != 0 || len(f.Refused) != 0 || len(m.refusals) != 0 || len(m.passed) != 0 {
		t.Fatalf("after level 0: miss file = %+v, %v, %v", f, ok, err)
	}
}

// A path that takes credentials is never recorded, in either tier, and the
// shape of a value refused there is not kept.
func TestMissNeverOnASignInPath(t *testing.T) {
	s := missSite(t, TelemetryKeep)
	want(t, s.do(srcA, get("/login?fixture%20marker=query")), 403)
	want(t, s.do(srcA, get("/login?next="+url.QueryEscape(passedValue))), 200)
	want(t, s.do(srcA, post("/login", "application/x-www-form-urlencoded", []byte("username=u&password="+url.QueryEscape(passedValue)))), 200)
	if n, err := s.srv.MissPath("fixture", pathFix(t, "/login")); err != nil || n != 0 {
		t.Fatalf("proven on a sign-in path: %d, %v", n, err)
	}
	m := s.srv.misses
	if len(s.records()) != 0 || len(m.refusals) != 0 || len(m.passed) != 0 || len(m.refused) != 0 || m.computed.Load() != 0 {
		t.Fatalf("a sign-in path left something: records %+v, computed %d", s.records(), m.computed.Load())
	}
	// A field that is named as a secret is not read on any path.
	want(t, s.do(srcA, get(refusedQuery)), 403)
	want(t, s.do(srcA, get("/search?api_token="+url.QueryEscape(passedValue))), 200)
	if len(s.records()) != 0 {
		t.Fatalf("a secret field gave a record: %+v", s.records())
	}
}

func pathFix(t testing.TB, template string) EdgeFix {
	t.Helper()
	f, err := NewEdgeFix(FixDenyPath, template, "")
	if err != nil {
		t.Fatal(err)
	}
	return f
}

// What is written holds no path, no source, no host and no field name.
func TestMissFileNamesNothing(t *testing.T) {
	dir := t.TempDir()
	s := missSite(t, TelemetryKeep, func(o *Options) { o.StateDir = dir })
	want(t, s.do(srcA, get("/search/orders?fixture%20marker=query")), 403)
	want(t, s.do(srcA, get("/search/orders?customer_note="+url.QueryEscape(passedValue))), 200)
	want(t, s.do(srcB, get("/search/orders?customer_note="+url.QueryEscape(denseValue(1)))), 200)
	if n, err := s.srv.MissPath("fixture", pathFix(t, "/search/orders")); err != nil || n != 2 {
		t.Fatalf("proven: %d, %v", n, err)
	}
	s.srv.Tick()
	data, err := os.ReadFile(filepath.Join(dir, FileMisses))
	if err != nil {
		t.Fatal(err)
	}
	for _, word := range []string{"search", "orders", srcA, srcB, "203.0.113", "fixture.example", "customer_note", "username", "T09", ":00"} {
		if bytes.Contains(data, []byte(word)) {
			t.Fatalf("the miss file holds %q: %s", word, data)
		}
	}
	f, ok, err := ReadMisses(dir)
	if err != nil || !ok || f.Day != "2026-12-06" || len(f.Records) != 3 {
		t.Fatalf("miss file = %+v, %v, %v", f, ok, err)
	}
}

func TestMissCapPerSourceAndPath(t *testing.T) {
	s := missSite(t, TelemetryKeep)
	want(t, s.do(srcA, get(refusedQuery)), 403)
	for i := 0; i < MissPerSourcePath+4; i++ {
		want(t, s.do(srcA, search(denseValue(i))), 200)
	}
	if recs := s.records(); len(recs) != MissPerSourcePath {
		t.Fatalf("%d records for one source and path, want %d", len(recs), MissPerSourcePath)
	}
	// A shape already kept is still counted; a new one is not kept, also
	// after another refusal inside the hour.
	want(t, s.do(srcA, search(denseValue(0))), 200)
	s.advance(20 * time.Minute)
	want(t, s.do(srcA, get(refusedQuery)), 403)
	want(t, s.do(srcA, search(denseValue(100))), 200)
	recs := s.records()
	if len(recs) != MissPerSourcePath || recs[0].N != 2 {
		t.Fatalf("records = %+v", recs)
	}
	// Another path and another source have their own count.
	want(t, s.do(srcA, get("/other?fixture%20marker=query")), 403)
	want(t, s.do(srcA, get("/other?q="+url.QueryEscape(denseValue(101)))), 200)
	want(t, s.do(srcB, get(refusedQuery)), 403)
	want(t, s.do(srcB, search(denseValue(102))), 200)
	if recs = s.records(); len(recs) != MissPerSourcePath+2 {
		t.Fatalf("%d records, want %d", len(recs), MissPerSourcePath+2)
	}
	// The hour over, the source and path can give eight more.
	s.advance(missWindow)
	want(t, s.do(srcA, get(refusedQuery)), 403)
	for i := 0; i < MissPerSourcePath+4; i++ {
		want(t, s.do(srcA, search(denseValue(200+i))), 200)
	}
	if recs = s.records(); len(recs) != 2*MissPerSourcePath+2 {
		t.Fatalf("%d records after the hour, want %d", len(recs), 2*MissPerSourcePath+2)
	}
}

func TestMissCapPerDay(t *testing.T) {
	s := missSite(t, TelemetryKeep)
	n := 0
	for src := 0; n < MissPerDay+16; src++ {
		from := "198.51.100." + strconv.Itoa(1+src)
		want(t, s.do(from, get(refusedQuery)), 403)
		for i := 0; i < MissPerSourcePath; i++ {
			want(t, s.do(from, search(denseValue(n))), 200)
			n++
		}
	}
	if recs := s.records(); len(recs) != MissPerDay {
		t.Fatalf("%d records in a day, want %d", len(recs), MissPerDay)
	}
	if s.srv.misses.dropped.Load() == 0 {
		t.Fatal("no record was counted as left out")
	}
	// A record of the day is still counted.
	want(t, s.do("198.51.100.1", get(refusedQuery)), 403)
	want(t, s.do("198.51.100.1", search(denseValue(0))), 200)
	if recs := s.records(); recs[0].N != 2 {
		t.Fatalf("first record = %+v", recs[0])
	}
	// The next day starts empty.
	s.advance(24 * time.Hour)
	want(t, s.do(srcA, get(refusedQuery)), 403)
	want(t, s.do(srcA, search(denseValue(5000))), 200)
	if recs := s.records(); len(recs) != 1 {
		t.Fatalf("%d records on the next day, want 1", len(recs))
	}
}

func TestMissTablesAreBounded(t *testing.T) {
	m := newMisses()
	now := time.Date(2026, 12, 6, 9, 0, 0, 0, time.UTC)
	for i := 0; i < maxMissSources+500; i++ {
		m.noteRefusal(mustAddr(fmt.Sprintf("2001:db8::%x", i+1)), "/p", "fixture", now)
	}
	if len(m.refusals) != maxMissSources {
		t.Fatalf("%d refusals kept, want %d", len(m.refusals), maxMissSources)
	}
	vocab := productVocabulary()
	q := func(i int) []Field { return []Field{{Name: "q", Value: []byte(denseValue(i))}} }
	for i := 0; i < maxPassedPaths+500; i++ {
		m.forwarded(vocab, mustAddr(srcA), "/p/"+strconv.Itoa(i), q(i), nil, nil, now)
	}
	if len(m.passed) != maxPassedPaths {
		t.Fatalf("%d paths remembered, want %d", len(m.passed), maxPassedPaths)
	}
	for i := 0; i < 3*maxPassedShapes; i++ {
		m.forwarded(vocab, mustAddr(srcA), "/p/0", q(i), nil, nil, now)
	}
	if n := len(m.passed["/p/0"].shapes); n != maxPassedShapes {
		t.Fatalf("%d shapes remembered for a path, want %d", n, maxPassedShapes)
	}
	for i := 0; i < 2*maxRefusedShapes; i++ {
		m.keepRefused("fixture.r", "query", "W<"+strings.Repeat(">", i%200)+strconv.Itoa(i/200))
	}
	if len(m.refused) != maxRefusedShapes {
		t.Fatalf("%d refused shapes kept, want %d", len(m.refused), maxRefusedShapes)
	}
	// Everything expires.
	m.sweep(now.Add(2 * time.Hour))
	if len(m.refusals) != 0 || len(m.passed) != 0 || m.live.Load() != 0 {
		t.Fatalf("after two hours: %d refusals, %d paths", len(m.refusals), len(m.passed))
	}
	// A request with many fields costs a bounded number of shapes.
	var many []Field
	for i := 0; i < 10*maxMissFields; i++ {
		many = append(many, Field{Name: "f", Value: []byte("plain")})
	}
	before := m.computed.Load()
	m.forwarded(vocab, mustAddr(srcA), "/q", many, many, nil, now)
	if n := m.computed.Load() - before; n != 2*maxMissFields {
		t.Fatalf("%d shapes computed for one request, want %d", n, 2*maxMissFields)
	}
}

func TestMissProven(t *testing.T) {
	s := missSite(t, TelemetryKeep)
	// Sources that were never refused: nothing is recorded for them.
	want(t, s.do(srcB, search(passedValue)), 200)
	want(t, s.do(srcC, search(passedValue)), 200)
	want(t, s.do(srcB, get("/search/deep?q="+url.QueryEscape(denseValue(1)))), 200)
	want(t, s.do(srcB, get("/other?q="+url.QueryEscape(denseValue(2)))), 200)
	want(t, s.do(srcB, search("an ordinary value")), 200)
	if len(s.records()) != 0 {
		t.Fatalf("records before the event: %+v", s.records())
	}
	// The agent ties an event to the page.
	n, err := s.srv.MissPath("cmdi", pathFix(t, "/search"))
	recs := s.records()
	if err != nil || n != 1 || len(recs) != 1 || recs[0] != (MissRecord{TierProven, "cmdi", "query", valueShape, 2}) {
		t.Fatalf("proven: %d, %v, %+v", n, err, recs)
	}
	// Once: the memory of the path is empty now.
	if n, _ := s.srv.MissPath("cmdi", pathFix(t, "/search")); n != 0 || len(s.records()) != 1 {
		t.Fatalf("recorded twice: %d, %+v", n, s.records())
	}
	// What passed more than a few minutes before is not recorded.
	s.advance(passedFor)
	if n, _ := s.srv.MissPath("cmdi", pathFix(t, "/other")); n != 0 {
		t.Fatalf("%d shapes recorded after %v", n, passedFor)
	}
	// At most eight for a path in an hour.
	for i := 0; i < MissPerSourcePath+4; i++ {
		want(t, s.do(srcB, get("/other?q="+url.QueryEscape(denseValue(10+i)))), 200)
	}
	if n, _ := s.srv.MissPath("cmdi", pathFix(t, "/other")); n != MissPerSourcePath {
		t.Fatalf("%d shapes recorded for a path, want %d", n, MissPerSourcePath)
	}
	want(t, s.do(srcB, get("/other?q="+url.QueryEscape(denseValue(50)))), 200)
	if n, _ := s.srv.MissPath("cmdi", pathFix(t, "/other")); n != 0 {
		t.Fatalf("%d more shapes recorded for the path inside the hour", n)
	}
	// Not a family, not a path.
	if _, err := s.srv.MissPath("Cmdi.x", pathFix(t, "/other")); err == nil {
		t.Fatal("a family that is none was taken")
	}
	if _, err := s.srv.MissPath("cmdi", EdgeFix{Kind: FixStripHeader, Arg: "server"}); err == nil {
		t.Fatal("a fix that is no path was taken")
	}
}

// The shape of a refused value is kept, and the hit names it. The words of
// a pattern of the host's own pack are not kept: the vocabulary is the
// product's, whatever the pack.
func TestMissRefusedValueShape(t *testing.T) {
	edit := func(p *pack.Pack) {
		p.Rule.Patterns = append(p.Rule.Patterns,
			pack.Pattern{ID: "fixture.value-q", Where: "query", Match: []byte("<fixture|value>")},
			pack.Pattern{ID: "fixture.value-b", Where: "body", Match: []byte("<fixture|body>")})
	}
	s := newSite(t, edit)
	s.level(TelemetryKeep)
	find := func(rule string) (RefusedShape, string) {
		t.Helper()
		ev, ok := s.event(rule)
		where, id := RefusedRef(ev.Detail)
		if !ok || id == "" {
			t.Fatalf("%s: detail %q names no shape", rule, ev.Detail)
		}
		f, _ := s.srv.misses.file(s.srv.opt.Now())
		for _, r := range f.Refused {
			if r.ID == id {
				return r, where
			}
		}
		t.Fatalf("%s: shape %s is not kept", rule, id)
		return RefusedShape{}, ""
	}
	want(t, s.do(srcA, get("/search?page=2&q="+url.QueryEscape("alice 42 <fixture|value> OR TRUE"))), 403)
	if r, where := find("fixture.value-q"); r.Rule != "fixture.value-q" || r.Where != "query" || where != "query" || r.Shape != "W 9 <W|W> W W" {
		t.Fatalf("refused in the query: %+v at %q", r, where)
	}
	want(t, s.do(srcA, post("/search", "application/json", []byte(`{"page":2,"note":"bob <fixture|body> 7"}`))), 403)
	if r, _ := find("fixture.value-b"); r.Where != "body" || r.Shape != "W <W|W> 9" {
		t.Fatalf("refused in the body: %+v", r)
	}
	want(t, s.do(srcA, get("/alice/fixture-marker-path/42")), 403)
	if r, _ := find("fixture.path-marker"); r.Where != "path" || r.Shape != "/W/W-W-W/9" {
		t.Fatalf("refused in the path: %+v", r)
	}
	want(t, s.do(srcA, get("/", "User-Agent: Alice/7 fixture-marker-agent")), 403)
	if r, _ := find("fixture.header-marker"); r.Where != "header" || r.Shape != "W/9 W-W-W" {
		t.Fatalf("refused in a header: %+v", r)
	}
	// A pattern no one value matches by itself keeps no shape.
	want(t, s.do(srcA, get(refusedQuery)), 403)
	if ev, _ := s.event("fixture.query-marker"); ev.Detail != "query" {
		t.Fatalf("detail = %q", ev.Detail)
	}
	if where, id := RefusedRef("query shape=zz"); where != "query" || id != "" {
		t.Fatalf("RefusedRef took %q", id)
	}
}

// A restart keeps the day's records, so the day's cap holds, and forgets
// who was refused.
func TestMissRestart(t *testing.T) {
	dir := t.TempDir()
	var opt Options
	s := missSite(t, TelemetryKeep, func(o *Options) { o.StateDir = dir; opt = *o })
	want(t, s.do(srcA, get(refusedQuery)), 403)
	want(t, s.do(srcA, search(passedValue)), 200)
	want(t, s.do(srcA, search(passedValue)), 200)
	if err := s.srv.Close(); err != nil {
		t.Fatal(err)
	}
	before := s.records()
	s.srv, _ = New(s.cfg, opt)
	if s.srv == nil {
		t.Fatal("no front door after the restart")
	}
	recs := s.records()
	if len(recs) != 1 || recs[0] != before[0] || recs[0].N != 2 {
		t.Fatalf("records after the restart = %+v, before %+v", recs, before)
	}
	// The refusal was in memory only.
	want(t, s.do(srcA, search(denseValue(1))), 200)
	if len(s.records()) != 1 {
		t.Fatalf("a refusal outlived the restart: %+v", s.records())
	}
	// A refusal after the restart counts on the same record.
	want(t, s.do(srcA, get(refusedQuery)), 403)
	want(t, s.do(srcA, search(passedValue)), 200)
	if recs = s.records(); len(recs) != 1 || recs[0].N != 3 {
		t.Fatalf("records = %+v", recs)
	}
	// A file of another day gives no record; one that is not a miss file
	// is not taken and does not keep the front door from starting.
	s.srv.Close()
	s.advance(24 * time.Hour)
	if s.srv, _ = New(s.cfg, opt); s.srv == nil || len(s.records()) != 0 {
		t.Fatal("yesterday's records were taken as today's")
	}
	for _, bad := range []string{`{`, `{"schema":1,"day":"2026-12-07","records":[{"tier":"near","family":"fixture","where":"path","shape":"W","n":1}]}`,
		`{"schema":1,"day":"2026-12-07","records":[{"tier":"near","family":"fixture","where":"query","shape":"café","n":1}]}`,
		`{"schema":1,"day":"2026-12-07","source":"203.0.113.10"}`} {
		if err := os.WriteFile(filepath.Join(dir, FileMisses), []byte(bad), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, ok, err := ReadMisses(dir); ok || err == nil {
			t.Fatalf("%s was read as a miss file", bad)
		}
		if s.srv, _ = New(s.cfg, opt); s.srv == nil || len(s.records()) != 0 {
			t.Fatalf("%s: the front door took it", bad)
		}
	}
	// A front door that starts at level 0 leaves no file behind.
	off := *s.cfg
	off.Telemetry = TelemetryOff
	if _, err := New(&off, opt); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dir, FileMisses)); !os.IsNotExist(err) {
		t.Fatalf("the miss file is still there at level 0: %v", err)
	}
}

func TestReadTelemetry(t *testing.T) {
	dir := t.TempDir()
	if ReadTelemetry(dir) != TelemetryOff || ReadTelemetry("") != TelemetryOff {
		t.Fatal("no file is not level 0")
	}
	for text, level := range map[string]int{
		string(TelemetryFile(0)): 0, string(TelemetryFile(1)): 1, string(TelemetryFile(2)): 2,
		`{"level":3}`: 0, `{"level":-1}`: 0, `{"level":1,"send":true}`: 0, `1`: 0, ``: 0,
		`{"level":2}` + strings.Repeat(" ", maxTelemetryFile): 0,
	} {
		if err := os.WriteFile(filepath.Join(dir, FileTelemetry), []byte(text), 0o644); err != nil {
			t.Fatal(err)
		}
		if got := ReadTelemetry(dir); got != level {
			t.Errorf("%.40q: level %d, want %d", text, got, level)
		}
	}
}

// The whole ordinary corpus, sent by sources that were never refused, gives
// no record, whatever its values look like.
func TestMissBenignCorpusGivesNoRecord(t *testing.T) {
	data, err := os.ReadFile(filepath.Join("..", "..", "packs", "testdata", "benign.txt"))
	if err != nil {
		t.Fatal(err)
	}
	s := missSite(t, TelemetryKeep)
	// Somebody else is refused on every path of the corpus meanwhile.
	sent := 0
	for n, line := range strings.Split(string(data), "\n") {
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		parts := strings.Split(line, "\t")
		method, target, _ := strings.Cut(parts[1], " ")
		path, _, _ := strings.Cut(target, "?")
		var b bytes.Buffer
		b.WriteString(method + " " + target + " HTTP/1.1\r\nHost: www.fixture.example\r\n")
		var body []byte
		for _, part := range parts[2:] {
			if rest, ok := strings.CutPrefix(part, "BODY "); ok {
				body = []byte(rest)
			} else if rest, ok := strings.CutPrefix(part, "BODYESC "); ok {
				un, err := strconv.Unquote(`"` + strings.ReplaceAll(rest, `"`, `\"`) + `"`)
				if err != nil {
					t.Fatalf("benign.txt:%d: %v", n+1, err)
				}
				body = []byte(un)
			} else {
				b.WriteString(part + "\r\n")
			}
		}
		if body != nil || method == "POST" || method == "PUT" {
			b.WriteString("Content-Length: " + strconv.Itoa(len(body)) + "\r\n")
		}
		b.WriteString("\r\n")
		b.Write(body)
		s.do(srcA, get(path+"?fixture%20marker=query"))
		from := "192.0.2." + strconv.Itoa(1+sent%200)
		if r := s.do(from, b.Bytes()); r.Err != nil {
			t.Fatalf("benign.txt:%d: %v", n+1, r.Err)
		}
		sent++
	}
	if sent < 100 {
		t.Fatalf("only %d requests in the corpus", sent)
	}
	if recs := s.records(); len(recs) != 0 {
		t.Fatalf("the ordinary corpus gave %d records: %+v", len(recs), recs)
	}
	if s.srv.misses.live.Load() == 0 {
		t.Fatal("the test refused nobody")
	}
}
