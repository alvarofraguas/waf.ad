package frontdoor

import (
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"testing"
	"time"

	"web-edge-agent/telemetry/batch"
)

// misses is the file of the day as the front door would write it.
func (s *site) missFile(t *testing.T) *MissFile {
	t.Helper()
	f, _, _ := s.srv.misses.file(s.srv.opt.Now())
	if f == nil {
		t.Fatal("no file")
	}
	return f
}

// After a refusal for what stood in a path, the path of what the source is
// forwarded next is recorded wherever it goes, when a word of the published
// lists stands in it. A path of ordinary words gives nothing.
func TestMissInAPath(t *testing.T) {
	s := missSite(t, TelemetryKeep)
	want(t, s.do(srcA, get("/alice/fixture-marker-path/42")), 403)
	want(t, s.do(srcA, get("/members/alice/invoices/2026")), 200)
	if recs := s.records(); len(recs) != 0 {
		t.Fatalf("an ordinary path gave %+v", recs)
	}
	want(t, s.do(srcA, get("/files/boot.ini?page=2")), 200)
	recs := s.records()
	if len(recs) != 1 || recs[0] != (MissRecord{TierNear, "other", "path", "", "/W/boot.ini", 1}) {
		t.Fatalf("records = %+v", recs)
	}
	// The same path from a source that was refused nothing is not read.
	before := s.srv.misses.computed.Load()
	want(t, s.do(srcB, get("/files/boot.ini")), 200)
	if n := s.srv.misses.computed.Load() - before; n != 0 || len(s.records()) != 1 {
		t.Fatalf("%d shapes computed for a source that was not refused", n)
	}
	// A refusal for a value says nothing of another page: there the path
	// is not recorded.
	want(t, s.do(srcC, get(refusedQuery)), 403)
	want(t, s.do(srcC, get("/files/boot.ini")), 200)
	if len(s.records()) != 1 {
		t.Fatalf("records = %+v", s.records())
	}
}

// The value of a header that is read is recorded with the kind of the
// header and never its name; a cookie is read cookie by cookie, and a
// session cookie or one named as a secret is not read. A body says its
// type. A header in normal use gives nothing.
func TestMissInAHeaderAndTheTypeOfABody(t *testing.T) {
	const form = "application/x-www-form-urlencoded"
	steps := []struct {
		what string
		req  []byte
		want []MissRecord
	}{
		{"headers in normal use", get("/search?q=1", "Accept: text/html,application/xhtml+xml;q=0.9,*/*;q=0.8",
			"User-Agent: Mozilla/5.0 (X11; Linux x86_64) Gecko/20100101", "Referer: https://www.fixture.example/search?q=1",
			"Cookie: lang=en-GB; theme=dark"), nil},
		{"a header of any other name", get("/search?q=1", "X-Fixture-Note: "+passedValue),
			[]MissRecord{{TierNear, "other", "header", "other", valueShape, 1}}},
		{"the user agent", get("/search?q=1", "User-Agent: "+passedValue),
			[]MissRecord{{TierNear, "other", "header", "user-agent", valueShape, 1}}},
		{"the referer", get("/search?q=1", "Referer: "+passedValue),
			[]MissRecord{{TierNear, "other", "header", "referer", valueShape, 1}}},
		{"a cookie", get("/search?q=1", "Cookie: lang=en; note="+passedValue),
			[]MissRecord{{TierNear, "other", "header", "cookie", valueShape, 1}}},
		{"a session cookie and a cookie named as a secret", get("/search?q=1", "Cookie: sid="+passedValue+"; csrftoken="+passedValue), nil},
		{"the authorization header", get("/search?q=1", "Authorization: Bearer "+passedValue), nil},
		{"a form", post("/search", form, []byte("note="+passedValue)),
			[]MissRecord{{TierNear, "other", "body", "form", valueShape, 1}}},
		{"a document", post("/search", "application/json; charset=utf-8", []byte(`{"note":"`+passedValue+`"}`)),
			[]MissRecord{{TierNear, "other", "body", "json", valueShape, 1}}},
	}
	for i, step := range steps {
		s := missSite(t, TelemetryKeep)
		src := from(i + 1)
		want(t, s.do(src, get(refusedQuery)), 403)
		want(t, s.do(src, step.req), 200)
		if recs := s.records(); !slices.Equal(recs, step.want) {
			t.Errorf("%s: records = %+v", step.what, recs)
		}
	}
	for _, r := range []struct{ where, in string }{{"header", "x-fixture-note"}, {"header", ""}, {"body", ""}, {"query", "form"}, {"path", "other"}} {
		if placeOK(r.where, r.in) {
			t.Errorf("a record of %q in %q is read", r.where, r.in)
		}
	}
}

// The count of the day of a rule is of its matches where this section
// reads, and of nothing else.
func TestRuleCountsOfTheDay(t *testing.T) {
	s := missSite(t, TelemetryKeep)
	count := func(rule string) RuleCount {
		for _, c := range s.missFile(t).Rules {
			if c.Rule == rule {
				return c
			}
		}
		return RuleCount{}
	}
	want(t, s.do(srcA, get(refusedQuery)), 403)
	want(t, s.do(srcB, get(refusedQuery)), 403)
	if c := count("fixture.query-marker"); c != (RuleCount{"fixture.query-marker", 2, 2}) {
		t.Fatalf("the count: %+v", c)
	}
	// On a path that takes credentials the rule refuses and nothing is
	// counted.
	want(t, s.do(srcC, get("/login?fixture%20marker=query")), 403)
	if c := count("fixture.query-marker"); c.N != 2 {
		t.Fatalf("the count after a match on a path that is never read: %+v", c)
	}
	want(t, s.do(srcC, get("/alice/fixture-marker-path/42")), 403)
	if c := count("fixture.path-marker"); c != (RuleCount{"fixture.path-marker", 1, 1}) {
		t.Fatalf("the count of a rule of the path: %+v", c)
	}
	// Level 0 counts nothing.
	off := missSite(t, TelemetryOff)
	want(t, off.do(srcA, get(refusedQuery)), 403)
	if f, _, _ := off.srv.misses.file(off.srv.opt.Now()); f != nil && len(f.Rules) != 0 {
		t.Fatalf("level 0 counted %+v", f.Rules)
	}
	// The shape rules a message names are the ones this front door has.
	for _, rule := range batch.ShapeRules() {
		if !pathShapeRule(rule) && !slices.Contains([]string{RuleShortName, RuleRootedFile, RuleExternalEntity, RuleAddressChain, RuleQuoteOperator}, rule) {
			t.Errorf("%s is no shape rule of the front door", rule)
		}
	}
	if len(batch.ShapeRules()) != 10 {
		t.Fatalf("%d shape rules", len(batch.ShapeRules()))
	}
}

// refusedValueQuery is a request the fixture pack refuses for the value of
// one field, which so has a shape.
const refusedValueQuery = "/search?q=fixture%20marker%3Dquery"

// likelySite is a site with a visitor signed in from src, whose session
// the front door has forwarded n requests of over the time given.
func likelySite(t *testing.T, src string, n int, over time.Duration) (*site, string) {
	t.Helper()
	s := missSite(t, TelemetryKeep)
	cookie := signIn(t, s, src, "sid-alice-1")
	for i := 0; i < n; i++ {
		want(t, s.do(src, get("/search?q="+strconv.Itoa(i), cookie)), 200)
	}
	s.advance(over)
	return s, cookie
}

func signIn(t *testing.T, s *site, src, sid string) string {
	t.Helper()
	s.web.route("/login", loginSuccess(t, sid))
	want(t, s.do(src, loginRequest(t, "alice", "")), 302)
	return "Cookie: sid=" + sid
}

// A refusal is counted as likely wrong when a session the front door has
// known for a while is refused twice by one rule, for one shape in one
// place on one path, some seconds apart, and no other rule refused the
// session or its source in the day.
func TestRefusalCountedAsLikelyWrong(t *testing.T) {
	likely := func(s *site) []LikelyWrong { return s.missFile(t).Likely }
	refusedShape := func(s *site) string { return s.refusedShape(t, "fixture.query-marker") }

	s, cookie := likelySite(t, srcA, likelyForwarded, likelyKnownFor)
	want(t, s.do(srcA, get(refusedValueQuery, cookie)), 403)
	if got := likely(s); len(got) != 0 {
		t.Fatalf("one refusal: %+v", got)
	}
	s.advance(likelyRetryMin)
	want(t, s.do(srcA, get(refusedValueQuery, cookie)), 403)
	got := likely(s)
	if len(got) != 1 || got[0].Rule != "fixture.query-marker" || got[0].Where != "query" || got[0].Shape != refusedShape(s) {
		t.Fatalf("the second refusal: %+v", got)
	}
	// One session gives one record a day.
	for i := 0; i < 3; i++ {
		s.advance(time.Minute)
		want(t, s.do(srcA, get(refusedValueQuery, cookie)), 403)
	}
	if got := likely(s); len(got) != 1 {
		t.Fatalf("a session gave %d records", len(got))
	}
	// Another rule refuses the source later in the day: what was counted
	// is counted no more.
	want(t, s.do(srcA, get("/alice/fixture-marker-path/42")), 403)
	if got := likely(s); len(got) != 0 {
		t.Fatalf("after a second rule refused the source: %+v", got)
	}

	for what, c := range map[string]struct {
		n     int
		known time.Duration
		retry time.Duration
		edit  func(s *site, cookie string) string
	}{
		"no session":                   {likelyForwarded, likelyKnownFor, 5 * time.Second, func(*site, string) string { return "X-Fixture: 1" }},
		"a session never issued":       {likelyForwarded, likelyKnownFor, 5 * time.Second, func(*site, string) string { return "Cookie: sid=never-issued" }},
		"too few forwarded requests":   {likelyForwarded - 1, likelyKnownFor, 5 * time.Second, nil},
		"a session known a short time": {likelyForwarded, likelyKnownFor - time.Second, 5 * time.Second, nil},
		"twice at once":                {likelyForwarded, likelyKnownFor, likelyRetryMin - time.Millisecond, nil},
		"a long time apart":            {likelyForwarded, likelyKnownFor, likelyRetryMax + time.Second, nil},
		"another rule refused the source before": {likelyForwarded, likelyKnownFor, 5 * time.Second, func(s *site, cookie string) string {
			want(t, s.do(srcA, get("/alice/fixture-marker-path/42")), 403)
			return cookie
		}},
	} {
		s, cookie := likelySite(t, srcA, c.n, c.known)
		if c.edit != nil {
			cookie = c.edit(s, cookie)
		}
		want(t, s.do(srcA, get(refusedValueQuery, cookie)), 403)
		s.advance(c.retry)
		want(t, s.do(srcA, get(refusedValueQuery, cookie)), 403)
		if got := likely(s); len(got) != 0 {
			t.Errorf("%s: %+v", what, got)
		}
	}

	// Another path, or a refusal in a place that has no value to shape,
	// is no second try.
	s, cookie = likelySite(t, srcA, likelyForwarded, likelyKnownFor)
	want(t, s.do(srcA, get(refusedValueQuery, cookie)), 403)
	s.advance(5 * time.Second)
	want(t, s.do(srcA, get("/other?q=fixture%20marker%3Dquery", cookie)), 403)
	if got := likely(s); len(got) != 0 {
		t.Fatalf("another path: %+v", got)
	}
}

// One rule gives LikelyPerRule records a day, whoever is refused.
func TestLikelyWrongPerRule(t *testing.T) {
	s := missSite(t, TelemetryKeep)
	var cookies []string
	for i := 0; i <= LikelyPerRule; i++ {
		src := from(i + 1)
		cookie := signIn(t, s, src, "sid-visitor-"+strconv.Itoa(i))
		cookies = append(cookies, cookie)
		for n := 0; n < likelyForwarded; n++ {
			want(t, s.do(src, get("/search?q="+strconv.Itoa(n), cookie)), 200)
		}
	}
	s.advance(likelyKnownFor)
	for i, cookie := range cookies {
		want(t, s.do(from(i+1), get(refusedValueQuery, cookie)), 403)
	}
	s.advance(5 * time.Second)
	for i, cookie := range cookies {
		want(t, s.do(from(i+1), get(refusedValueQuery, cookie)), 403)
	}
	f := s.missFile(t)
	if len(f.Likely) != LikelyPerRule {
		t.Fatalf("%d records for one rule, want %d", len(f.Likely), LikelyPerRule)
	}
	// The file is read back as it was written.
	data, err := f.encode()
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, FileMisses), data, 0o600); err != nil {
		t.Fatal(err)
	}
	back, _, err := ReadMisses(dir)
	if err != nil || len(back.Likely) != LikelyPerRule || back.Likely[0] != (LikelyWrong{Rule: f.Likely[0].Rule, Where: "query", Shape: f.Likely[0].Shape}) {
		t.Fatalf("read back: %+v, %v", back, err)
	}
}
