package frontdoor

import (
	"bytes"
	"fmt"
	"net/netip"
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
	f, _, _ := s.srv.misses.file(s.srv.opt.Now())
	if f == nil {
		return nil
	}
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
	if len(recs) != 1 || recs[0] != (MissRecord{TierNear, "other", "query", "", valueShape, 1}) {
		t.Fatalf("records = %+v", recs)
	}
	// The same shape again is the same record, counted.
	want(t, s.do(srcA, search("zz' OR TRUE OR login='qq")), 200)
	if recs = s.records(); len(recs) != 1 || recs[0].N != 2 {
		t.Fatalf("records = %+v", recs)
	}
	// In a body it is its own record, with its place.
	want(t, s.do(srcA, post("/search", "application/x-www-form-urlencoded", []byte("q="+url.QueryEscape(passedValue)))), 200)
	if recs = s.records(); len(recs) != 2 || recs[1] != (MissRecord{TierNear, "other", "body", "form", valueShape, 1}) {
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
	if _, err := s.srv.MissPath("other", pathFix(t, "/search")); err != nil {
		t.Fatal(err)
	}
	s.srv.Tick()
	m := s.srv.misses
	if n := m.computed.Load(); n != 0 {
		t.Fatalf("%d shapes were computed at level 0", n)
	}
	if len(s.records()) != 0 || m.refusals.len() != 0 || m.sent.len() != 0 || len(m.refused) != 0 || s.srv.rt.Load().vocab != nil {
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
	if _, err := os.Stat(filepath.Join(dir, FileMisses)); !os.IsNotExist(err) || m.refusals.len() != 0 || m.sent.len() != 0 || len(m.refused) != 0 {
		t.Fatalf("after level 0 the miss file is still there, or a table is not empty: %v", err)
	}
	// And on again: the file is written again.
	s.level(TelemetryKeep)
	want(t, s.do(srcB, get(refusedQuery)), 403)
	want(t, s.do(srcB, search(passedValue)), 200)
	s.srv.Tick()
	if f, ok, err := ReadMisses(dir); err != nil || !ok || len(f.Records) != 1 {
		t.Fatalf("on again: miss file = %+v, %v, %v", f, ok, err)
	}
}

// A path that takes credentials is never recorded, in either tier, and the
// shape of a value refused there is not kept.
func TestMissNeverOnASignInPath(t *testing.T) {
	s := missSite(t, TelemetryKeep)
	want(t, s.do(srcA, get("/login?fixture%20marker=query")), 403)
	want(t, s.do(srcA, get("/login?next="+url.QueryEscape(passedValue))), 200)
	want(t, s.do(srcA, post("/login", "application/x-www-form-urlencoded", []byte("username=u&password="+url.QueryEscape(passedValue)))), 200)
	if n, err := s.srv.MissPath("other", pathFix(t, "/login")); err != nil || n != 0 {
		t.Fatalf("proven on a sign-in path: %d, %v", n, err)
	}
	m := s.srv.misses
	if len(s.records()) != 0 || m.refusals.len() != 0 || m.sent.len() != 0 || len(m.refused) != 0 || m.computed.Load() != 0 {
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
	s.srv.misses.noteSent(mustAddr(srcB), "/search/orders", s.srv.opt.Now())
	want(t, s.do(srcB, get("/search/orders?customer_note="+url.QueryEscape(denseValue(1)))), 200)
	want(t, s.do(srcB, get("/search/orders?customer_note="+url.QueryEscape(denseValue(2)))), 200)
	if n, err := s.srv.MissPath("other", pathFix(t, "/search/orders")); err != nil || n != 2 {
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
	const nearMost = MissPerDay - missProvenReserve
	n := 0
	for src := 0; n < MissPerDay+16; src++ {
		from := "198.51.100." + strconv.Itoa(1+src)
		want(t, s.do(from, get(refusedQuery)), 403)
		for i := 0; i < MissPerSourcePath; i++ {
			want(t, s.do(from, search(denseValue(n))), 200)
			n++
			if n == 3 {
				// The first record is seen twice.
				want(t, s.do(from, search(denseValue(0))), 200)
			}
		}
	}
	// The near tier leaves a part of the day to the proven one.
	recs := s.records()
	if len(recs) != nearMost {
		t.Fatalf("%d records in a day, want %d", len(recs), nearMost)
	}
	// A new record took the place of the oldest that was seen once; the
	// one seen twice stays.
	shapeOfValue := func(i int) string {
		sh, _, _ := shapeOf(nil, []byte(denseValue(i)), productVocabulary())
		return string(sh)
	}
	if recs[0].Shape != shapeOfValue(0) || recs[0].N != 2 {
		t.Fatalf("first record = %+v", recs[0])
	}
	if last := recs[len(recs)-1]; last.Shape != shapeOfValue(n-1) {
		t.Fatalf("the newest record is %+v, want the shape of the last value", last)
	}
	for _, r := range recs {
		if r.Shape == shapeOfValue(1) {
			t.Fatal("the oldest record seen once is still kept")
		}
	}
	if got := s.srv.misses.replaced.Load(); got != uint64(n-nearMost) {
		t.Fatalf("%d records made room, want %d", got, n-nearMost)
	}
	// A record of the day is still counted.
	want(t, s.do("198.51.100.1", get(refusedQuery)), 403)
	want(t, s.do("198.51.100.1", search(denseValue(0))), 200)
	if recs := s.records(); recs[0].N != 3 {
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

// The day's table: near records leave room for proven ones, a proven record
// takes the place of the least counted near one, and a near record never
// that of a proven one.
func TestMissDayTableRoom(t *testing.T) {
	m := newMisses()
	m.enable()
	now := time.Date(2026, 12, 6, 9, 0, 0, 0, time.UTC)
	near := func(i int) missTableKey {
		return missTableKey{TierNear, "other", "query", "", "<" + strconv.Itoa(i) + ">"}
	}
	proven := func(i int) missTableKey {
		return missTableKey{TierProven, "cmdi", "query", "", "|" + strconv.Itoa(i) + "|"}
	}
	const nearMost = MissPerDay - missProvenReserve
	for i := 0; i < nearMost; i++ {
		if !m.add(near(i), 2+i%3, now) {
			t.Fatalf("near record %d was not kept", i)
		}
	}
	// Every near record was seen more than once: a new one finds no room.
	if m.add(near(1000), 1, now) || m.dropped.Load() != 1 {
		t.Fatal("a near record took the place of one seen more often")
	}
	for i := 0; i < missProvenReserve; i++ {
		if !m.add(proven(i), 1, now) {
			t.Fatalf("proven record %d found no room", i)
		}
	}
	if len(m.today.order) != MissPerDay || m.replaced.Load() != 0 {
		t.Fatalf("%d records, %d replaced", len(m.today.order), m.replaced.Load())
	}
	// The day is full: a proven record takes the place of the least counted
	// near one, the oldest of them.
	if !m.add(proven(1000), 1, now) || m.today.count[near(0)] != 0 || m.today.count[near(1)] == 0 || m.today.near != nearMost-1 {
		t.Fatalf("a proven record did not take the place of the least counted near one: near %d", m.today.near)
	}
	// Until no near record is left; then a proven record is left out.
	for i := 0; i < nearMost-1; i++ {
		if !m.add(proven(2000+i), 1, now) {
			t.Fatalf("proven record %d found no room", i)
		}
	}
	if m.today.near != 0 || len(m.today.order) != MissPerDay || m.add(proven(5000), 1, now) {
		t.Fatalf("near %d, records %d", m.today.near, len(m.today.order))
	}
	if m.add(near(6000), 1, now) {
		t.Fatal("a near record took the place of a proven one")
	}
	// A count has a most.
	m.add(proven(1000), MaxMissCount, now)
	m.add(proven(1000), MaxMissCount, now)
	if m.today.count[proven(1000)] != MaxMissCount {
		t.Fatalf("count = %d", m.today.count[proven(1000)])
	}
}

// One source gives a bounded number of new records in a day, whatever
// paths it uses: a path of its own for each shape does not get it more.
func TestMissCapPerSourceAndDay(t *testing.T) {
	m := newMisses()
	m.enable()
	vocab := productVocabulary()
	now := time.Date(2026, 12, 6, 9, 0, 0, 0, time.UTC)
	q := func(i int) []Field { return []Field{{Name: "q", Value: []byte(denseValue(i))}} }
	send := func(src string, first, n int) {
		for i := first; i < first+n; i++ {
			path := "/p/" + strconv.Itoa(i)
			m.noteRefusal(mustAddr(src), path, "other", false, now)
			m.forwarded(vocab, &Config{}, mustAddr(src), path, passed{query: q(i), body: nil, bodyType: "form"}, now)
		}
	}
	send("2001:db8:1::1", 0, MissPerSourceDay+20)
	if n := len(m.today.order); n != MissPerSourceDay {
		t.Fatalf("%d records from one source in a day, want %d", n, MissPerSourceDay)
	}
	// Another address of the same /64 is the same source.
	m.noteRefusal(mustAddr("2001:db8:1::2"), "/q", "other", false, now)
	m.forwarded(vocab, &Config{}, mustAddr("2001:db8:1::2"), "/q", passed{query: q(900), body: nil, bodyType: "form"}, now)
	if n := len(m.today.order); n != MissPerSourceDay {
		t.Fatalf("%d records, want %d", n, MissPerSourceDay)
	}
	// A record the day already holds is still counted for it.
	m.forwarded(vocab, &Config{}, mustAddr("2001:db8:1::2"), "/q", passed{query: q(0), body: nil, bodyType: "form"}, now)
	if n := m.today.count[m.today.order[0]]; n != 2 {
		t.Fatalf("count = %d, want 2", n)
	}
	// Another source has its own count, and so has the next day.
	send("2001:db8:2::1", 500, 3)
	if n := len(m.today.order); n != MissPerSourceDay+3 {
		t.Fatalf("%d records, want %d", n, MissPerSourceDay+3)
	}
	now = now.Add(24 * time.Hour)
	m.noteRefusal(mustAddr("2001:db8:1::1"), "/q", "other", false, now)
	m.forwarded(vocab, &Config{}, mustAddr("2001:db8:1::1"), "/q", passed{query: q(901), body: nil, bodyType: "form"}, now)
	if n := len(m.today.order); n != 1 {
		t.Fatalf("%d records on the next day, want 1", n)
	}
}

func TestMissTablesAreBounded(t *testing.T) {
	m := newMisses()
	m.enable()
	now := time.Date(2026, 12, 6, 9, 0, 0, 0, time.UTC)
	src := func(i int) netip.Addr { return mustAddr(fmt.Sprintf("2001:db8:%x::1", i+1)) }
	for i := 0; i < maxMissSources+500; i++ {
		m.noteRefusal(src(i), "/p", "other", false, now.Add(time.Duration(i)*time.Millisecond))
	}
	if m.refusals.len() != maxMissSources {
		t.Fatalf("%d refusals kept, want %d", m.refusals.len(), maxMissSources)
	}
	// A full table takes the new refusal and lets the oldest go.
	if _, ok := m.refusals.get(missKey{src(maxMissSources + 499), "/p"}); !ok {
		t.Fatal("the newest refusal is not kept")
	}
	if _, ok := m.refusals.get(missKey{src(0), "/p"}); ok {
		t.Fatal("the oldest refusal is still kept")
	}
	// A refusal that happens again is the newest again.
	m.noteRefusal(src(500), "/p", "other", false, now.Add(time.Minute))
	m.noteRefusal(src(9000), "/p", "other", false, now.Add(time.Minute))
	if _, ok := m.refusals.get(missKey{src(500), "/p"}); !ok {
		t.Fatal("a refusal that happened again made room for a new one")
	}
	vocab := productVocabulary()
	q := func(i int) []Field { return []Field{{Name: "q", Value: []byte(denseValue(i))}} }
	// Only a page that was sent a command pattern has a memory, and only
	// of the source that sent it.
	for i := 0; i < 50; i++ {
		m.forwarded(vocab, &Config{}, mustAddr(srcA), "/p/"+strconv.Itoa(i), passed{query: q(i), body: nil, bodyType: "form"}, now)
	}
	if m.sent.len() != 0 || m.computed.Load() != 0 {
		t.Fatalf("%d pages remembered and %d shapes computed with no pattern sent", m.sent.len(), m.computed.Load())
	}
	for i := 0; i < maxSentPages+500; i++ {
		m.noteSent(mustAddr(srcA), "/p/"+strconv.Itoa(i), now)
	}
	if m.sent.len() != maxSentPages {
		t.Fatalf("%d pages remembered, want %d", m.sent.len(), maxSentPages)
	}
	last := "/p/" + strconv.Itoa(maxSentPages+499)
	for i := 0; i < 3*maxPassedShapes; i++ {
		m.forwarded(vocab, &Config{}, mustAddr(srcA), last, passed{query: q(i), body: nil, bodyType: "form"}, now)
		m.forwarded(vocab, &Config{}, mustAddr(srcB), last, passed{query: q(100 + i), body: nil, bodyType: "form"}, now)
	}
	p, _ := m.sent.get(missKey{mustAddr(srcA), last})
	if n := len(p.shapes); n != maxPassedShapes {
		t.Fatalf("%d shapes remembered for a page, want %d", n, maxPassedShapes)
	}
	for i := 0; i < 2*maxRefusedShapes; i++ {
		m.keepRefused("fixture.r", "query", "W<"+strings.Repeat(">", i%200)+strconv.Itoa(i/200))
	}
	if len(m.refused) != maxRefusedShapes {
		t.Fatalf("%d refused shapes kept, want %d", len(m.refused), maxRefusedShapes)
	}
	// Everything expires, a bounded number of entries at each pass.
	m.sweep(now.Add(2 * time.Hour))
	if got := m.refusals.len(); got != maxMissSources-maxSweep {
		t.Fatalf("one pass left %d refusals, want %d", got, maxMissSources-maxSweep)
	}
	for i := 0; i < maxMissSources/maxSweep; i++ {
		m.sweep(now.Add(2 * time.Hour))
	}
	if m.refusals.len() != 0 || m.sent.len() != 0 || m.live.Load() != 0 {
		t.Fatalf("after two hours: %d refusals, %d pages", m.refusals.len(), m.sent.len())
	}
	// A request with many fields costs a bounded number of shapes: 64
	// values of the query and 64 of the body, whatever stands between them.
	var many []Field
	for i := 0; i < 10*maxMissFields; i++ {
		many = append(many, Field{Name: "k"}, Field{Name: "f", Value: []byte("a <b> c")})
	}
	now = now.Add(3 * time.Hour)
	m.noteRefusal(mustAddr(srcA), "/q", "other", false, now)
	before := m.computed.Load()
	m.forwarded(vocab, &Config{}, mustAddr(srcA), "/q", passed{query: many, body: many, bodyType: "form"}, now)
	if n := m.computed.Load() - before; n != 2*maxMissFields {
		t.Fatalf("%d shapes computed for one request, want %d", n, 2*maxMissFields)
	}
	// A value that cannot have a dense shape costs none.
	plain := []Field{{Name: "a", Value: []byte("alice")}, {Name: "b", Value: []byte("42")}, {Name: "c", Value: []byte("2026-12-06")},
		{Name: "d", Value: []byte("user_4711")}, {Name: "e", Value: []byte("Zo\xc3\xab 7")}}
	before = m.computed.Load()
	m.forwarded(vocab, &Config{}, mustAddr(srcA), "/q", passed{query: plain, body: plain, bodyType: "form"}, now)
	if n := m.computed.Load() - before; n != 0 {
		t.Fatalf("%d shapes computed for plain values", n)
	}
}

func TestMissProven(t *testing.T) {
	edit := func(p *pack.Pack) {
		p.Rule.Patterns = append(p.Rule.Patterns,
			pack.Pattern{ID: "cmdi.fixture-q", Where: "query", Match: []byte("<fixture|command>")})
	}
	s := newSite(t, edit)
	s.level(TelemetryKeep)
	command := func(path string) []byte { return get(path + "?q=" + url.QueryEscape("<fixture|command>")) }
	// What passes before any pattern was sent is not remembered, and costs
	// no shape.
	want(t, s.do(srcB, search(passedValue)), 200)
	if n := s.srv.misses.computed.Load(); n != 0 || s.srv.misses.sent.len() != 0 {
		t.Fatalf("%d shapes computed, %d pages remembered before a pattern was sent", n, s.srv.misses.sent.len())
	}
	if n, _ := s.srv.MissPath("cmdi", pathFix(t, "/search")); n != 0 {
		t.Fatalf("%d shapes recorded with no pattern sent", n)
	}
	// One source sends the page a command pattern. From then on what that
	// source has forwarded to that page is remembered, and nothing else:
	// not another source, not another page.
	want(t, s.do(srcB, command("/search")), 403)
	want(t, s.do(srcB, search(passedValue)), 200)
	want(t, s.do(srcB, search(passedValue)), 200)
	want(t, s.do(srcC, search(denseValue(1))), 200)
	want(t, s.do(srcB, get("/other?q="+url.QueryEscape(denseValue(2)))), 200)
	want(t, s.do(srcB, search("an ordinary value")), 200)
	// The refusal itself gives near records, as any refusal does.
	near := s.records()
	for _, r := range near {
		if r.Tier != TierNear || r.Family != "cmdi" {
			t.Fatalf("records before the event: %+v", near)
		}
	}
	// The agent ties an event to the page.
	n, err := s.srv.MissPath("cmdi", pathFix(t, "/search"))
	recs := s.records()
	if err != nil || n != 1 || len(recs) != len(near)+1 || recs[len(recs)-1] != (MissRecord{TierProven, "cmdi", "query", "", valueShape, 2}) {
		t.Fatalf("proven: %d, %v, %+v", n, err, recs)
	}
	// Once: the memory of the page is empty now.
	if n, _ := s.srv.MissPath("cmdi", pathFix(t, "/search")); n != 0 || len(s.records()) != len(near)+1 {
		t.Fatalf("recorded twice: %d, %+v", n, s.records())
	}
	// What passed more than a few minutes before is not recorded.
	want(t, s.do(srcB, command("/other")), 403)
	want(t, s.do(srcB, get("/other?q="+url.QueryEscape(denseValue(3)))), 200)
	s.advance(passedFor)
	if n, _ := s.srv.MissPath("cmdi", pathFix(t, "/other")); n != 0 {
		t.Fatalf("%d shapes recorded after %v", n, passedFor)
	}
	// At most eight for a page in an hour.
	for i := 0; i < MissPerSourcePath+4; i++ {
		want(t, s.do(srcB, get("/other?q="+url.QueryEscape(denseValue(10+i)))), 200)
	}
	if n, _ := s.srv.MissPath("cmdi", pathFix(t, "/other")); n != MissPerSourcePath {
		t.Fatalf("%d shapes recorded for a page, want %d", n, MissPerSourcePath)
	}
	want(t, s.do(srcB, get("/other?q="+url.QueryEscape(denseValue(50)))), 200)
	if n, _ := s.srv.MissPath("cmdi", pathFix(t, "/other")); n != 0 {
		t.Fatalf("%d more shapes recorded for the page inside the hour", n)
	}
	// An hour after the pattern the page has no memory any more.
	s.advance(sentPageFor)
	want(t, s.do(srcB, search(denseValue(60))), 200)
	if n, _ := s.srv.MissPath("cmdi", pathFix(t, "/search")); n != 0 {
		t.Fatalf("%d shapes recorded an hour after the pattern", n)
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
		f, _, _ := s.srv.misses.file(s.srv.opt.Now())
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
