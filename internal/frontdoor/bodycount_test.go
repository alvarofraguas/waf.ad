package frontdoor

import (
	"fmt"
	"strconv"
	"strings"
	"testing"
	"time"

	cases "web-edge-agent/internal/case"
	"web-edge-agent/internal/pack"
)

// countSite is verdictSite with the automated patterns in observe, as an
// update leaves them, or moved to refuse.
func countSite(t *testing.T, level int, refuse bool) *site {
	t.Helper()
	s := newSite(t, nil, withH2C)
	p := fixturePack(t)
	added := []pack.Pattern{
		{ID: verdictBodyID, Where: "body", Match: []byte(verdictBodyMark)},
		{ID: verdictQueryID, Where: "query", Match: []byte(verdictQueryMark)},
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
	if refuse {
		s.advance(ProbationQuiet + time.Hour)
		s.srv.Tick()
	}
	want := ProbationObserve
	if refuse {
		want = ProbationRefuse
	}
	for _, pt := range added {
		if got := s.srv.probation.state(pt.ID); got != want {
			t.Fatalf("%s is in %q, want %q", pt.ID, got, want)
		}
	}
	return s
}

// sender sends one request with a body from a source and returns the
// status of the answer.
type sender struct {
	what string
	send func(s *site, src string, contentType string, body []byte) int
}

const formType = "application/x-www-form-urlencoded"

func chunkedPost(path, contentType string, body []byte, headers ...string) []byte {
	var b strings.Builder
	b.WriteString("POST " + path + " HTTP/1.1\r\nHost: www.fixture.example\r\nContent-Type: " + contentType + "\r\nTransfer-Encoding: chunked\r\n")
	for _, h := range headers {
		b.WriteString(h + "\r\n")
	}
	b.WriteString("\r\n")
	for len(body) > 0 {
		n := min(len(body), 3000)
		fmt.Fprintf(&b, "%x\r\n%s\r\n", n, body[:n])
		body = body[n:]
	}
	b.WriteString("0\r\n\r\n")
	return []byte(b.String())
}

// h2Post sends a body on a new HTTP/2 connection. late sends the end of the
// stream in a frame of its own, after the body.
func h2Post(s *site, src, contentType string, body []byte, length, late bool, extra ...string) int {
	c := s.h2connect(src)
	defer c.close()
	kv := append([]string{"content-type", contentType}, extra...)
	if length {
		kv = append(kv, "content-length", strconv.Itoa(len(body)))
	}
	raw := h2Req(1, false, "POST", "/search", kv...)
	if late {
		raw = appendH2Frame(raw, h2Data, 0, 1, body)
		c.write(raw)
		time.Sleep(20 * time.Millisecond)
		c.write(appendH2Frame(nil, h2Data, h2FlagEndStream, 1, nil))
	} else {
		c.write(append(raw, bodyFrames(1, body)...))
	}
	return c.reply(1).Status
}

var bodySenders = []sender{
	{"HTTP/1.1 with its length", func(s *site, src, ct string, body []byte) int { return s.do(src, post("/search", ct, body)).Status }},
	{"HTTP/1.1 in chunks", func(s *site, src, ct string, body []byte) int {
		return s.do(src, chunkedPost("/search", ct, body)).Status
	}},
	{"HTTP/2 with its length", func(s *site, src, ct string, body []byte) int { return h2Post(s, src, ct, body, true, false) }},
	{"HTTP/2 with no length", func(s *site, src, ct string, body []byte) int { return h2Post(s, src, ct, body, false, false) }},
}

// A match in a body that has arrived is counted, however the body came:
// with its length, in chunks or over HTTP/2, in one piece or in several,
// for a pattern that refuses and for one that only observes.
func TestMatchInABodyThatArrivedIsCounted(t *testing.T) {
	pad := strings.Repeat("a", 9000)
	bodies := []struct {
		what, contentType string
		body              func(mark string) string
	}{
		{"a form", formType, func(m string) string { return "note=" + m }},
		{"a form, the match in the last of three pieces", formType, func(m string) string { return "pad=" + pad + "&note=" + m }},
		{"a form, the match in the first of three pieces", formType, func(m string) string { return "note=" + m + "&pad=" + pad }},
		{"JSON", "application/json", func(m string) string { return `{"note":"` + m + `"}` }},
	}
	n := 0
	for _, refuse := range []bool{true, false} {
		s := countSite(t, TelemetrySend, refuse)
		rules := [][2]string{{verdictBodyID, verdictBodyMark}}
		if refuse {
			rules = append(rules, [2]string{verdictPackID, verdictPackMark})
		}
		for _, snd := range bodySenders {
			for _, b := range bodies {
				for _, rule := range rules {
					n++
					what := fmt.Sprintf("%s, %s, %s, refuse %v", snd.what, b.what, rule[0], refuse)
					pack := rule[0] == verdictPackID
					count := func() uint64 {
						if pack {
							return s.ruleCount(rule[0]).N
						}
						_, told := s.matched(rule[0])
						return told
					}
					before := count()
					status := snd.send(s, "203.0.113."+strconv.Itoa(1+n%250), b.contentType, []byte(b.body(rule[1])))
					if want := map[bool]int{true: 403, false: 200}[refuse]; status != want {
						t.Errorf("%s: status %d, want %d", what, status, want)
					}
					if got := count() - before; got != 1 {
						t.Errorf("%s: counted %d times, want 1", what, got)
					}
				}
			}
		}
	}
	// The end of the stream comes after the body, in a frame of its own:
	// a pattern that refuses has refused by then. In a form a value that is
	// complete and holds the match is one that is read whatever follows it,
	// and is counted; a pattern that observes is counted when the body has
	// ended.
	for _, refuse := range []bool{true, false} {
		s := countSite(t, TelemetrySend, refuse)
		_, before := s.matched(verdictBodyID)
		h2Post(s, "203.0.113.7", formType, []byte("note="+verdictBodyMark+"&more=1"), false, true)
		if _, after := s.matched(verdictBodyID); after != before+1 {
			t.Errorf("a form whose end comes later, refuse %v: counted %d times", refuse, after-before)
		}
	}
	s := countSite(t, TelemetrySend, false)
	_, before := s.matched(verdictBodyID)
	if status := h2Post(s, "203.0.113.8", "application/json", []byte(`{"note":"`+verdictBodyMark+`"}`), false, true); status != 200 {
		t.Fatalf("JSON whose end comes later: status %d", status)
	}
	if _, after := s.matched(verdictBodyID); after != before+1 {
		t.Errorf("JSON whose end comes later, observed: counted %d times", after-before)
	}
}

// What a pattern does on the host follows every match of it. Forty sources
// that no other rule refused hold an automated pattern in observe, however
// the bodies came and wherever the match stood in them; what is told of the
// pattern follows the counted matches, and says nothing of the others.
func TestPatternIsHeldOnTheHostForEveryMatch(t *testing.T) {
	cases := []struct {
		what    string
		send    func(s *site, src string) int
		counted bool
	}{
		{"in chunks", func(s *site, src string) int {
			return s.do(src, chunkedPost("/search", formType, []byte("note="+verdictBodyMark))).Status
		}, true},
		{"over HTTP/2", func(s *site, src string) int {
			return h2Post(s, src, formType, []byte("note="+verdictBodyMark), false, false)
		}, true},
		{"compressed", func(s *site, src string) int {
			return s.do(src, post("/search", "application/json", []byte(gzipped(t, `{"note":"`+verdictBodyMark+`"}`)), "Content-Encoding: gzip")).Status
		}, false},
		{"in a field named as a secret", func(s *site, src string) int {
			return s.do(src, post("/search", formType, []byte("note=1&password="+verdictBodyMark))).Status
		}, false},
	}
	for _, level := range []int{TelemetryOff, TelemetrySend} {
		for _, c := range cases {
			s := countSite(t, level, false)
			for i := 0; i < 40; i++ {
				if status := c.send(s, "203.0.113."+strconv.Itoa(1+i)); status != 200 {
					t.Fatalf("level %d, %s: status %d from source %d", level, c.what, status, i)
				}
			}
			s.advance(ProbationWindow + time.Minute)
			s.srv.Tick()
			local, told := s.matched(verdictBodyID)
			if got := s.srv.probation.state(verdictBodyID); got != ProbationHeld || local != 40 {
				t.Errorf("level %d, %s: on the host the pattern is in %q after %d matches, want held after 40", level, c.what, got, local)
			}
			if level == TelemetryOff {
				if told != 0 {
					t.Errorf("level 0, %s: %d matches are kept for telemetry", c.what, told)
				}
				continue
			}
			wantTold, wantState := uint64(0), ProbationObserve
			if c.counted {
				wantTold, wantState = 40, ProbationHeld
			}
			if got := s.srv.told.state(verdictBodyID); told != wantTold || got != wantState {
				t.Errorf("level %d, %s: told %d matches and %q, want %d and %q", level, c.what, told, got, wantTold, wantState)
			}
		}
	}
}

// A match is counted when it stands in what is read whatever the values
// that are never read hold. One that runs across such a value, or is there
// only while the value is empty, is not counted, so a count says nothing of
// the value.
func TestMatchAcrossAValueNeverReadIsNotCounted(t *testing.T) {
	const id, mark = "auto.sqli-fixture-amp", "=&fixturemark=on"
	const besideID, beside = "auto.sqli-fixture-beside", "fixturenote=1&password="
	s := newSite(t, nil)
	p := fixturePack(t)
	added := []pack.Pattern{
		{ID: id, Where: "query", Match: []byte(mark)},
		{ID: besideID, Where: "query", Match: []byte(beside)},
		{ID: verdictBodyID, Where: "body", Match: []byte(mark)},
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
	n := 0
	probe := func(what, rule string, raw []byte, counted bool) {
		t.Helper()
		n++
		localBefore, toldBefore := s.matched(rule)
		want(t, s.do("203.0.113."+strconv.Itoa(n), raw), 200)
		local, told := s.matched(rule)
		if local != localBefore+1 {
			t.Fatalf("%s: the pattern matched %d times on the host, want 1", what, local-localBefore)
		}
		if got := told == toldBefore+1; got != counted || told != toldBefore && !got {
			t.Errorf("%s: counted %d times, want counted %v", what, told-toldBefore, counted)
		}
	}
	probe("the match inside a value that is never read", id, get("/search?password=%3D%26fixturemark%3Don&fixturemark=on"), false)
	probe("the match there only while the value is empty", id, get("/search?password=&fixturemark=on"), false)
	probe("the match after an empty value that is read", id, get("/search?password=abc&note=&fixturemark=on"), true)
	probe("the same in a form", verdictBodyID, post("/search", formType, []byte("password=&fixturemark=on")), false)
	probe("and where it is read", verdictBodyID, post("/search", formType, []byte("password=abc&note=&fixturemark=on")), true)
	probe("the same in a document", verdictBodyID, post("/search", "application/json", []byte(`{"password":"=&fixturemark=on"}`)), false)
	// A match that ends where a value that is never read begins holds
	// nothing of the value: it is counted, and the same whatever the value.
	for _, value := range []string{"", "abc", "%3D%26fixturemark%3Don"} {
		probe("a match that ends where the value "+value+" begins", besideID, get("/search?fixturenote=1&password="+value), true)
	}
}

// The matches of one request are placed up to a number (maxPlaced): the
// patterns past it are matches on the host like the others, and are not
// counted in what is told.
func TestPlacedMatchesOfARequestAreBounded(t *testing.T) {
	s := newSite(t, nil)
	p := fixturePack(t)
	var added []pack.Pattern
	var marks strings.Builder
	for i := 0; i < maxPlaced+20; i++ {
		mark := fmt.Sprintf("<fixture|many%d>", i)
		added = append(added, pack.Pattern{ID: fmt.Sprintf("auto.sqli-fixture-many%d", i), Where: "body", Match: []byte(mark)})
		marks.WriteString(mark)
	}
	p.Rule.Patterns = append(p.Rule.Patterns, added...)
	p.Rule.Patterns = append(p.Rule.Patterns, pack.Pattern{ID: verdictPackID, Where: "body", Match: []byte(verdictPackMark)})
	cfg, err := FromPack(p)
	if err != nil {
		t.Fatal(err)
	}
	cfg.SetAuto(1, added)
	cfg.Telemetry = TelemetrySend
	s.cfg = cfg
	s.srv.SetConfig(cfg)
	// A rule that refuses the request is placed whatever the number of
	// patterns that let it go on: its refusal is counted.
	want(t, s.do(srcB, post("/search", formType, []byte("note="+marks.String()+verdictPackMark))), 403)
	if c := s.ruleCount(verdictPackID); c != (RuleCount{verdictPackID, 1, 1}) {
		t.Fatalf("the rule that refused beside %d patterns: %+v", len(added), c)
	}
	s = newSite(t, nil)
	s.cfg = cfg
	s.srv.SetConfig(cfg)
	want(t, s.do(srcA, post("/search", formType, []byte("note="+marks.String()))), 200)
	counted := 0
	for _, pt := range added {
		local, told := s.matched(pt.ID)
		if local != 1 || told > 1 {
			t.Fatalf("%s: %d matches on the host and %d counted", pt.ID, local, told)
		}
		counted += int(told)
	}
	if counted != maxPlaced {
		t.Fatalf("%d matches of one request were counted, want %d", counted, maxPlaced)
	}
}

// A deferred drive-path rule excused on a non-secret field (e.g. a browser
// C:\fakepath\ upload name) must not be counted or shaped when a secret
// field breaks the excuse.
func TestDeferredDriveRuleDoesNotLeakSecretField(t *testing.T) {
	const ruleID = "traversal.value-drive-c-backslash-body"
	s := newSite(t, nil)
	p := fixturePack(t)
	p.Rule.Patterns = append(p.Rule.Patterns, pack.Pattern{ID: ruleID, Where: "body", Match: []byte(`=c:\`)})
	cfg, err := FromPack(p)
	if err != nil {
		t.Fatal(err)
	}
	cfg.Telemetry = TelemetrySend
	s.cfg = cfg
	s.srv.SetConfig(cfg)
	// With an ordinary password, the personal path in file is excused.
	want(t, s.do(srcA, post("/search", formType, []byte(`file=C%3A%5Cfakepath%5Creport.pdf&password=hunter2`))), 200)
	// With an attack drive path in the secret password field, the request
	// is still refused, but nothing is counted or shaped for ruleID.
	want(t, s.do(srcA, post("/search", formType, []byte(`file=C%3A%5Cfakepath%5Creport.pdf&password=C%3A%5CWindows%5CSystem32%5Ccmd.exe`))), 403)
	if c := s.ruleCount(ruleID); c != (RuleCount{}) {
		t.Fatalf("secret field leaked into RuleCount for %s: %+v", ruleID, c)
	}
	s.srv.misses.mu.Lock()
	refused := len(s.srv.misses.refused)
	s.srv.misses.mu.Unlock()
	if refused != 0 {
		t.Fatalf("secret field leaked into refused shapes for %s: %d", ruleID, refused)
	}
}

// request.path-dots matching only inside a secret query parameter refuses
// the request but must not increment RuleCount.
func TestPathDotsInSecretQueryParamIsNotCounted(t *testing.T) {
	s := newSite(t, nil)
	p := fixturePack(t)
	p.Site.Arming[RulePathDots] = cases.Reject
	cfg, err := FromPack(p)
	if err != nil {
		t.Fatal(err)
	}
	cfg.Telemetry = TelemetrySend
	s.cfg = cfg
	s.srv.SetConfig(cfg)
	want(t, s.do(srcA, get("/search?password=.../secret")), 403)
	if c := s.ruleCount(RulePathDots); c != (RuleCount{}) {
		t.Fatalf("secret query param leaked into RuleCount for %s: %+v", RulePathDots, c)
	}
	// Outside secret parameters, request.path-dots is still counted.
	want(t, s.do(srcB, get("/search?q=.../public")), 403)
	if c := s.ruleCount(RulePathDots); c != (RuleCount{RulePathDots, 1, 1}) {
		t.Fatalf("non-secret query param for %s: %+v", RulePathDots, c)
	}
}

// RuleTokenNoAlg matching inside malformed JSON (where a stray closing brace
// could prematurely pop a secret parent object) must not be counted.
func TestTokenNoAlgInMalformedJSONIsNotCounted(t *testing.T) {
	s := newSite(t, nil)
	s.cfg.Telemetry = TelemetrySend
	s.srv.SetConfig(s.cfg)
	malformed := []byte(`{"password":{"a":},"x":"eyJhbGciOiJub25lIn0.e30."}`)
	want(t, s.do(srcA, post("/search", "application/json", malformed)), 403)
	if c := s.ruleCount(RuleTokenNoAlg); c != (RuleCount{}) {
		t.Fatalf("malformed JSON leaked into RuleCount for %s: %+v", RuleTokenNoAlg, c)
	}
}
