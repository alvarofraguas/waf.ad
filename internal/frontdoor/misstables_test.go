package frontdoor

import (
	"math/rand"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"web-edge-agent/telemetry/batch"
	"web-edge-agent/telemetry/shape"
)

// A request that began before the level went to 0 adds nothing after it.
func TestMissNothingAddedAfterLevelZero(t *testing.T) {
	dir := t.TempDir()
	s := missSite(t, TelemetryKeep, func(o *Options) { o.StateDir = dir })
	m := s.srv.misses
	now := s.srv.opt.Now()
	// What such a request still holds: the vocabulary of the level before,
	// its source and its fields.
	vocab := s.srv.rt.Load().vocab
	q := []Field{{Name: "q", Value: []byte(passedValue)}}
	m.noteRefusal(mustAddr(srcA), "/search", "other", false, now)
	m.noteSent(mustAddr(srcA), "/search", now)
	s.level(TelemetryOff)
	m.forwarded(vocab, &Config{}, mustAddr(srcA), "/search", passed{query: q, body: nil, bodyType: "form"}, now)
	m.noteRefusal(mustAddr(srcB), "/search", "other", false, now)
	m.noteSent(mustAddr(srcB), "/search", now)
	m.forwarded(vocab, &Config{}, mustAddr(srcB), "/search", passed{query: q, body: nil, bodyType: "form"}, now)
	if id := m.keepRefused("fixture.r", "query", "W<>"); id != "" {
		t.Fatalf("a refused shape was kept at level 0: %s", id)
	}
	if n := m.prove("cmdi", pathFix(t, "/search"), now); n != 0 {
		t.Fatalf("%d proven records at level 0", n)
	}
	if m.refusals.len() != 0 || m.sent.len() != 0 || len(m.today.order) != 0 || len(m.refused) != 0 || m.live.Load() != 0 {
		t.Fatalf("something was added at level 0: %d refusals, %d pages, %d records", m.refusals.len(), m.sent.len(), len(m.today.order))
	}
	s.srv.Tick()
	if _, err := os.Stat(filepath.Join(dir, FileMisses)); !os.IsNotExist(err) {
		t.Fatalf("a miss file at level 0: %v", err)
	}
}

// The file fits its bound with every table full of the longest entries,
// made of the bytes that are longest when written, and is read back whole.
func TestMissFileFitsWithTheLongestEntries(t *testing.T) {
	for _, mark := range []string{"<", ">", "&", `"`, `\`, "\n", "'"} {
		dir := t.TempDir()
		s := missSite(t, TelemetryKeep, func(o *Options) { o.StateDir = dir })
		m := s.srv.misses
		now := s.srv.opt.Now()
		long := func(i int) string {
			n := strconv.Itoa(i)
			return strings.Repeat(mark, shape.Max-len(n)) + n
		}
		family := "secretfile" // the longest a record names
		m.mu.Lock()
		for i := 0; i < MissPerDay; i++ {
			tier := TierProven
			if i < MissPerDay-missProvenReserve {
				tier = TierNear
			}
			if !m.add(missTableKey{tier, family, "query", "", long(i)}, MaxMissCount, now) {
				t.Fatalf("record %d was not kept", i)
			}
		}
		m.mu.Unlock()
		// The day before is as full.
		s.advance(24 * time.Hour)
		now = s.srv.opt.Now()
		m.mu.Lock()
		for i := 0; i < MissPerDay; i++ {
			m.add(missTableKey{TierProven, family, "query", "", long(i)}, MaxMissCount, now)
		}
		m.mu.Unlock()
		rule := strings.Repeat("r", maxRecRule)
		for i := 0; i < maxRefusedShapes; i++ {
			m.keepRefused(rule, "header", long(i))
		}
		s.srv.Tick()
		info, err := os.Stat(filepath.Join(dir, FileMisses))
		if err != nil || info.Size() > MaxMissFile {
			t.Fatalf("%q: the file has %d bytes, the bound is %d: %v", mark, info.Size(), MaxMissFile, err)
		}
		f, ok, err := ReadMisses(dir)
		if err != nil || !ok || len(f.Records) != MissPerDay || len(f.BeforeRecords) != MissPerDay || len(f.Refused) != maxRefusedShapes {
			t.Fatalf("%q: read back %v %v: %d records, %d of the day before, %d refused", mark, ok, err, len(f.Records), len(f.BeforeRecords), len(f.Refused))
		}
		if mark == "<" {
			data, _ := os.ReadFile(filepath.Join(dir, FileMisses))
			if six := `\u00` + "3c"; strings.Contains(string(data), six) {
				t.Fatal(`"<" is written as six bytes`)
			}
		}
	}
	// A file that would still pass the bound loses its oldest entries and
	// not its newest, and is written.
	f := &MissFile{Schema: missSchema, Day: "2026-12-06"}
	for i := 0; i < 3*maxRefusedShapes; i++ {
		f.Refused = append(f.Refused, RefusedShape{ID: strconv.Itoa(i), Rule: strings.Repeat("\x01", maxRecRule), Where: "header", Shape: strings.Repeat("\x01", shape.Max)})
	}
	f.Records = []MissRecord{{TierNear, "other", "query", "", "W<>", 1}}
	data, err := f.encode()
	if err != nil || len(data) > MaxMissFile || len(f.Refused) == 0 || f.Refused[len(f.Refused)-1].ID != strconv.Itoa(3*maxRefusedShapes-1) || len(f.Records) != 1 {
		t.Fatalf("%d bytes, %d refused left, %v", len(data), len(f.Refused), err)
	}
}

// The records of a day are written for a day more, so what was counted in
// its last minutes is not lost to a reader that comes after midnight; a
// restart keeps them too.
func TestMissDayBeforeIsKept(t *testing.T) {
	dir := t.TempDir()
	var opt Options
	s := missSite(t, TelemetryKeep, func(o *Options) { o.StateDir = dir; opt = *o })
	_ = opt
	want(t, s.do(srcA, get(refusedQuery)), 403)
	want(t, s.do(srcA, search(passedValue)), 200)
	s.srv.Tick()
	// The last minutes of the day: counted, and not written before the day
	// ends.
	want(t, s.do(srcA, search(passedValue)), 200)
	s.advance(24 * time.Hour)
	s.srv.Tick()
	f, ok, err := ReadMisses(dir)
	if err != nil || !ok || f.Day != "2026-12-07" || len(f.Records) != 0 || f.Before != "2026-12-06" ||
		len(f.BeforeRecords) != 1 || f.BeforeRecords[0] != (MissRecord{TierNear, "other", "query", "", valueShape, 2}) {
		t.Fatalf("miss file = %+v, %v, %v", f, ok, err)
	}
	// A front door that starts on that day finds them and writes them on.
	m := newMisses()
	m.enable()
	now := s.srv.opt.Now()
	m.restore(f, nil, now)
	m.mu.Lock()
	m.add(missTableKey{TierNear, "other", "query", "", "W<>"}, 1, now)
	m.mu.Unlock()
	again, _, _ := m.file(now)
	if again.Before != "2026-12-06" || len(again.BeforeRecords) != 1 || again.BeforeRecords[0].N != 2 || len(again.Records) != 1 {
		t.Fatalf("after a restart: %+v", again)
	}
	// One that starts on the day itself takes its records as today's.
	m = newMisses()
	m.enable()
	m.restore(&MissFile{Schema: missSchema, Day: "2026-12-06", Records: f.BeforeRecords}, nil, now.Add(-24*time.Hour))
	if today, _, _ := m.file(now.Add(-24 * time.Hour)); len(today.Records) != 1 || today.Before != "" {
		t.Fatalf("on the day itself: %+v", today)
	}
	// A day later they are gone.
	s.advance(24 * time.Hour)
	s.srv.Tick()
	if f, ok, err = ReadMisses(dir); err != nil || !ok || f.Before != "" || len(f.BeforeRecords) != 0 {
		t.Fatalf("two days later: %+v, %v, %v", f, ok, err)
	}
	// A file whose day before is another day is not one a front door writes.
	bad := &MissFile{Schema: missSchema, Day: "2026-12-07", Before: "2026-12-01", BeforeRecords: []MissRecord{{TierNear, "other", "query", "", "W<>", 1}}}
	if bad.check() == nil {
		t.Fatal("a day before that is not the day before was taken")
	}
}

// A value plainValue leaves out never has a dense shape, so leaving it out
// loses no record.
func TestPlainValueIsNeverDense(t *testing.T) {
	vocab := productVocabulary()
	words := shape.Keywords()
	rnd := rand.New(rand.NewSource(20261217))
	const marks = ".,-_@+?! 0123456789"
	plain := 0
	for i := 0; i < 300000; i++ {
		var b strings.Builder
		piece := func() {
			for n := rnd.Intn(4); n > 0; n-- {
				switch rnd.Intn(8) {
				case 0:
					b.WriteString("é")
				default:
					b.WriteByte(marks[rnd.Intn(len(marks))])
				}
			}
		}
		piece()
		switch rnd.Intn(4) {
		case 0:
		case 1:
			b.WriteString(strings.ToUpper(words[rnd.Intn(len(words))]))
		default:
			b.WriteString(words[rnd.Intn(len(words))])
		}
		piece()
		if rnd.Intn(6) == 0 {
			b.WriteString(words[rnd.Intn(len(words))])
			piece()
		}
		v := []byte(b.String())
		if !plainValue(v) {
			continue
		}
		plain++
		if sh, dense, _ := shapeOf(nil, v, vocab); dense {
			t.Fatalf("%q is left out, and its shape %q is dense", v, sh)
		}
	}
	if plain < 50000 {
		t.Fatalf("only %d of the values were plain: the test tests little", plain)
	}
	for _, v := range []string{"alice", "42", "2026-12-06", "user_4711", "Zo\xc3\xab 7", "a.b@c", "+34 600 000 000", ""} {
		if !plainValue([]byte(v)) && strings.Count(v, ".") == 0 {
			t.Errorf("%q is not plain", v)
		}
	}
	for _, v := range []string{"/etc", "__class__", "1..2..3..", "a--", "x;id", "select null", "document.cookie", "a\tb", "x%27", "<", "a=b"} {
		if plainValue([]byte(v)) {
			t.Errorf("%q is plain", v)
		}
	}
}

// A count has one limit, on the front door and in a record of a batch, and
// a count above it in a file is read as the limit: the record is kept.
func TestMissCountAboveTheLimitIsTheLimit(t *testing.T) {
	if MaxMissCount != batch.MaxCount {
		t.Fatalf("a front door counts to %d and a record holds %d", MaxMissCount, batch.MaxCount)
	}
	dir := t.TempDir()
	file := `{"schema":2,"day":"2026-12-07","records":[{"tier":"near","family":"sqli","where":"query","shape":"W' OR W='W","n":1073741824}],` +
		`"before":"2026-12-06","before_records":[{"tier":"proven","family":"cmdi","where":"body","in":"form","shape":"W;whoami","n":4000000000}]}`
	if err := os.WriteFile(filepath.Join(dir, FileMisses), []byte(file), 0o600); err != nil {
		t.Fatal(err)
	}
	f, ok, err := ReadMisses(dir)
	if err != nil || !ok || len(f.Records) != 1 || len(f.BeforeRecords) != 1 {
		t.Fatalf("the file: %+v, %v, %v", f, ok, err)
	}
	if f.Records[0].N != MaxMissCount || f.BeforeRecords[0].N != MaxMissCount {
		t.Fatalf("counts %d and %d, want %d", f.Records[0].N, f.BeforeRecords[0].N, MaxMissCount)
	}
}
