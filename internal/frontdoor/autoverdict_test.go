package frontdoor

import (
	"encoding/base64"
	"strconv"
	"strings"
	"testing"
	"time"

	"web-edge-agent/internal/pack"
)

const (
	verdictPackID, verdictPackMark     = "fixture.verdict-body", "fixturepack"
	verdictBodyID, verdictBodyMark     = "auto.sqli-fixture-body", "fixtureacts"
	verdictQueryID, verdictQueryMark   = "auto.sqli-fixture-query", "fixtquerymark"
	verdictSemiID, verdictSemiMark     = "auto.sqli-fixture-semi", "fixt;acts"
	verdictCookieID, verdictCookieMark = "auto.sqli-fixture-cookie", "fixtcookiemark"
)

// verdictSite is a site whose automated patterns all refuse: one for the body,
// two for the query and one for the Cookie header.
func verdictSite(t *testing.T, level int) *site {
	t.Helper()
	s := newSite(t, nil)
	p := fixturePack(t)
	added := []pack.Pattern{
		{ID: verdictBodyID, Where: "body", Match: []byte(verdictBodyMark)},
		{ID: verdictQueryID, Where: "query", Match: []byte(verdictQueryMark)},
		{ID: verdictSemiID, Where: "query", Match: []byte(verdictSemiMark)},
		{ID: verdictCookieID, Where: "header", Header: "cookie", Match: []byte(verdictCookieMark)},
	}
	p.Rule.Patterns = append(p.Rule.Patterns, added...)
	p.Rule.Patterns = append(p.Rule.Patterns, pack.Pattern{ID: verdictPackID, Where: "body", Match: []byte(verdictPackMark)})
	cfg, err := FromPack(p)
	if err != nil {
		t.Fatal(err)
	}
	cfg.SetAuto(1, added)
	cfg.Telemetry = level
	s.cfg = cfg
	s.srv.SetConfig(cfg)
	s.advance(ProbationQuiet + time.Hour)
	s.srv.Tick()
	for _, pt := range added {
		if got := s.srv.probation.state(pt.ID); got != ProbationRefuse {
			t.Fatalf("level %d: %s is in %q", level, pt.ID, got)
		}
	}
	return s
}

// matched is how many matches of an automated pattern the two trackers
// counted: the one that moves the pattern on this host and the one
// telemetry tells of.
func (s *site) matched(id string) (local, told uint64) {
	for i, p := range []*probation{s.srv.probation, s.srv.told} {
		p.mu.Lock()
		if e := p.live[id]; e != nil {
			if i == 0 {
				local = e.Matched
			} else {
				told = e.Matched
			}
		}
		p.mu.Unlock()
	}
	return local, told
}

// An automated pattern that refuses acts exactly as a pattern of the pack
// does: wherever the request holds its match, whatever stands beside it and
// however the body arrives. What a value that is never read holds is
// refused too, and is not counted.
func TestAutomatedPatternActsAsAPublishedOne(t *testing.T) {
	const form = "application/x-www-form-urlencoded"
	b, q, c := verdictBodyMark, verdictQueryMark, verdictCookieMark
	multipart := "--fixture\r\nContent-Disposition: form-data; name=\"doc\"; filename=\"a.txt\"\r\nContent-Type: text/plain\r\n\r\n" +
		b + "\r\n--fixture--\r\n"
	probes := []struct {
		what string
		raw  [][]byte
	}{
		{"a form field named by the pattern beside a field never read", [][]byte{post("/search", form, []byte(b+"=1&password="+b))}},
		{"a query field named by the pattern beside a field never read", [][]byte{get("/search?" + q + "=1&password=" + q)}},
		{"a JSON key beside a key never read", [][]byte{post("/search", "application/json", []byte(`{"`+b+`":1,"password":"`+b+`"}`))}},
		{"a pattern that holds a separator", [][]byte{get("/search?note=fixt;acts&password=fixt%3Bacts")}},
		{"a base64 field beside a field never read", [][]byte{post("/search", form,
			[]byte("blob="+base64.StdEncoding.EncodeToString([]byte(b))+"&password="+b))}},
		{"XML content before a field never read", [][]byte{post("/search", "text/xml", []byte("<a>"+b+"</a>&password="+b))}},
		{"plain text before a field never read", [][]byte{post("/search", "text/plain", []byte(b+"&password="+b))}},
		{"a cookie named by the pattern beside the session cookie", [][]byte{get("/search", "Cookie: "+c+"=1; sid="+c)}},
		{"a quoted cookie beside the session cookie", [][]byte{get("/search", `Cookie: note="fixt\143ookiemark"; sid=`+c)}},
		{"the content of an uploaded file", [][]byte{post("/search", "multipart/form-data; boundary=fixture", []byte(multipart))}},
		{"a field never read, by itself", [][]byte{post("/search", form, []byte("note=1&password="+b))}},
		{"a query field never read, by itself", [][]byte{get("/search?note=1&password=" + q)}},
		{"the session cookie, by itself", [][]byte{get("/search", "Cookie: sid="+c)}},
		{"a body in two writes", func() [][]byte {
			raw := post("/search", form, []byte("password="+b+"&note="+b))
			cut := len(raw) - len("te="+b)
			return [][]byte{raw[:cut], raw[cut:]}
		}()},
		{"a body that is passed on as it arrives", [][]byte{post("/search", form,
			[]byte("password="+b+"&pad="+strings.Repeat("a", 70000)+"&note="+b))}},
		{"a body passed on, the read value last", [][]byte{post("/search", form,
			[]byte("pad="+strings.Repeat("a", 70000)+"&password="+b+"&note="+b))}},
	}
	for _, level := range []int{TelemetryOff, TelemetrySend} {
		s := verdictSite(t, level)
		for i, p := range probes {
			conn := s.connect("203.0.113." + strconv.Itoa(60+i))
			for _, part := range p.raw[:len(p.raw)-1] {
				go conn.conn.Write(part)
				time.Sleep(20 * time.Millisecond)
			}
			if got := conn.send(p.raw[len(p.raw)-1]); got.Status != 403 {
				t.Errorf("level %d, %s: status %d, want 403", level, p.what, got.Status)
			}
			conn.close()
		}
	}
}

// A match that a value which is never read holds is refused, and is a
// match of the pattern on this host as every match is. It is counted
// nowhere in what telemetry tells.
func TestMatchInAValueNeverReadIsRefusedAndNotCounted(t *testing.T) {
	const form = "application/x-www-form-urlencoded"
	s := verdictSite(t, TelemetrySend)
	for i, raw := range [][]byte{
		post("/search", form, []byte("note=1&password="+verdictBodyMark)),
		post("/search", "application/json", []byte(`{"note":1,"password":{"inner":"`+verdictBodyMark+`"}}`)),
		get("/search?note=1&password=" + verdictQueryMark),
		get("/search", "Cookie: sid="+verdictCookieMark),
		get("/search", "Authorization: Bearer "+verdictCookieMark, "Cookie: sid="+verdictCookieMark),
	} {
		want(t, s.do("203.0.113."+strconv.Itoa(80+i), raw), 403)
	}
	for id, n := range map[string]uint64{verdictBodyID: 2, verdictQueryID: 1, verdictCookieID: 2} {
		if local, told := s.matched(id); local != n || told != 0 {
			t.Errorf("%s: %d matches on the host, want %d, and %d counted for telemetry, want 0", id, local, n, told)
		}
	}
	if f, _, _ := s.srv.misses.file(s.srv.opt.Now()); f != nil && (len(f.Rules) != 0 || len(f.Likely) != 0 || len(f.Records) != 0 || len(f.Refused) != 0) {
		t.Errorf("something of the day was kept: %+v", f)
	}
	// The same matches where they are read are counted.
	want(t, s.do("203.0.113.99", post("/search", form, []byte("note="+verdictBodyMark+"&password=x"))), 403)
	want(t, s.do("203.0.113.98", get("/search?note="+verdictQueryMark)), 403)
	want(t, s.do("203.0.113.97", get("/search", "Cookie: note="+verdictCookieMark)), 403)
	for id, n := range map[string]uint64{verdictBodyID: 3, verdictQueryID: 2, verdictCookieID: 3} {
		if local, told := s.matched(id); local != n || told != 1 {
			t.Errorf("%s where it is read: %d on the host, want %d, and %d for telemetry, want 1", id, local, n, told)
		}
	}
}
