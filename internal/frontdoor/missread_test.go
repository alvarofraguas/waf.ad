package frontdoor

import (
	"fmt"
	"slices"
	"strings"
	"testing"

	"web-edge-agent/internal/pack"
)

// from is a source of its own for each request of a test, so that the many
// refusals of one test do not shut a source out.
func from(i int) string { return fmt.Sprintf("192.0.2.%d", 100+i) }

// lastDetail is the detail of the newest hit of rule.
func (s *site) lastDetail(t *testing.T, rule string) string {
	t.Helper()
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := len(s.events) - 1; i >= 0; i-- {
		if s.events[i].Rule == rule {
			return s.events[i].Detail
		}
	}
	t.Fatalf("no hit of %s", rule)
	return ""
}

// refusedShape is the kept shape the newest hit of rule names, or "" when
// it names none.
func (s *site) refusedShape(t *testing.T, rule string) string {
	t.Helper()
	_, id := RefusedRef(s.lastDetail(t, rule))
	if id == "" {
		return ""
	}
	f, _, _ := s.srv.misses.file(s.srv.opt.Now())
	for _, r := range f.Refused {
		if r.ID == id {
			return r.Shape
		}
	}
	t.Fatalf("%s: shape %s is not kept", rule, id)
	return ""
}

// The headers that sign a visitor in are never read for a shape, and
// neither is a header whose name says it holds a secret. The request is
// refused all the same.
func TestMissHeadersNeverShaped(t *testing.T) {
	edit := func(p *pack.Pack) {
		p.Rule.Patterns = append(p.Rule.Patterns,
			pack.Pattern{ID: "fixture.any-header", Where: "header", Header: pack.AnyHeader, Match: []byte("<fixture|header>")})
	}
	s := newSite(t, edit)
	s.level(TelemetryKeep)
	const value = "x <fixture|header> y"
	src := 0
	for _, name := range []string{
		"Cookie", "cookie", "Authorization", "Proxy-Authorization", "Proxy_Authorization", "Set-Cookie",
		"X-Api-Key", "X-Auth-Token", "X-CSRF-Token", "X-Session-Id",
	} {
		src++
		before := s.srv.misses.computed.Load()
		head := name + ": " + value
		if headerKey(name) == "cookie" {
			// The cookie the pack names as a session, and one named as
			// a secret: neither is read.
			head = name + ": sid=" + value + "; csrftoken=" + value
		}
		want(t, s.do(from(src), get("/", head)), 403)
		if d := s.lastDetail(t, "fixture.any-header"); d != "header" {
			t.Errorf("%s: detail %q, want no shape", name, d)
		}
		if n := s.srv.misses.computed.Load() - before; n != 0 {
			t.Errorf("%s: %d shapes computed, want none", name, n)
		}
	}
	if f, _, _ := s.srv.misses.file(s.srv.opt.Now()); len(f.Refused) != 0 {
		t.Fatalf("kept %+v", f.Refused)
	}
	// Any other cookie is read, and its name is no part of the shape.
	want(t, s.do(from(99), get("/", "Cookie: sid=fixture-session-0001; note="+value)), 403)
	if sh := s.refusedShape(t, "fixture.any-header"); sh != "W <W|W> W" {
		t.Fatalf("shape of a cookie %q", sh)
	}
	// Any other header gives the shape of what was matched. A header that
	// is never read does not hide it.
	want(t, s.do(from(0), get("/", "Cookie: sid=fixture-session-0001", "X-Note: "+value)), 403)
	if sh := s.refusedShape(t, "fixture.any-header"); sh != "W <W|W> W" {
		t.Fatalf("shape %q", sh)
	}
}

// Of a path and of a header value only what the rule matched and the few
// bytes around it give the shape: the rest of the value is one word on
// each side.
func TestMissWindowAroundTheMatch(t *testing.T) {
	s := newSite(t, nil)
	s.level(TelemetryKeep)
	for i, c := range []struct{ name, path, header, rule, shape string }{
		{"short path", "/alice/fixture-marker-path/42", "", "fixture.path-marker", "/W/W-W-W/9"},
		{"long path", "/members/alice-smith/2026/invoices/fixture-marker-path/export/alice-smith/full.pdf?x=1", "",
			"fixture.path-marker", "W/9/W/W-W-W/W/W-W"},
		{"path, match at the start", "/fixture-marker-path/a.b/c.d/e.f/g.h/i.j/k.l/m.n/o.p", "",
			"fixture.path-marker", "/W-W-W/W.W/W.W/W.W/W.W"},
		{"path, match at the end", "/a.b/c.d/e.f/g.h/i.j/k.l/m.n/o.p/fixture-marker-path", "",
			"fixture.path-marker", "W/W.W/W.W/W.W/W.W/W-W-W"},
		{"path, escaped", "/alice;k=v/%66ixture-marker-path/x", "", "fixture.path-marker", "/W;W=W/%L-W-W/W"},
		{"short header", "/", "User-Agent: Alice/7 fixture-marker-agent", "fixture.header-marker", "W/9 W-W-W"},
		{"long header", "/", "User-Agent: Mozilla/5.0 (X11; Linux x86_64) Alice-Browser/7.1 fixture-marker-agent build 20261217 alice@example.org <>|<>|",
			"fixture.header-marker", "W-W/9.9 W-W-W W 9 W"},
	} {
		var req []byte
		if c.header != "" {
			req = get(c.path, c.header)
		} else {
			req = get(c.path)
		}
		want(t, s.do(from(i), req), 403)
		if sh := s.refusedShape(t, c.rule); sh != c.shape {
			t.Errorf("%s: shape %q, want %q", c.name, sh, c.shape)
		}
	}
}

func TestMatchWindow(t *testing.T) {
	has := func(piece string) bool { return strings.Contains(piece, "MARK") }
	pad := strings.Repeat("abcdefgh", 8)
	for _, c := range []struct{ value, want string }{
		{"MARK", "MARK"},
		{"ab MARK cd", "ab MARK cd"},
		{pad + "MARK" + pad, "W" + pad[len(pad)-missAround:] + "MARK" + pad[:missAround] + "W"},
		{pad + "MARK", "W" + pad[len(pad)-missAround:] + "MARK"},
		{"MARK" + pad, "MARK" + pad[:missAround] + "W"},
		// The first match is the one shown.
		{"MARK" + pad + "MARK", "MARK" + pad[:missAround] + "W"},
	} {
		got, ok := matchWindow(c.value, has)
		if !ok || string(got) != c.want {
			t.Errorf("matchWindow(%q) = %q %v, want %q", c.value, got, ok, c.want)
		}
	}
	// A match longer than maxMissMatch is shown from its start.
	long := func(piece string) bool { return strings.Contains(piece, strings.Repeat("M", 200)) }
	got, ok := matchWindow(pad+strings.Repeat("M", 200)+pad, long)
	if !ok || len(got) != 1+missAround+maxMissMatch+missAround+1 {
		t.Errorf("long match: %d bytes %v", len(got), ok)
	}
	// A rule that matches the value but no one piece of it gives nothing:
	// here one that needs both ends.
	ends := func(piece string) bool { return strings.HasPrefix(piece, "a") && strings.HasSuffix(piece, "z") }
	if got, ok := matchWindow("a"+pad+pad+pad+"z", ends); ok && len(got) > 2+2*missAround+maxMissMatch {
		t.Errorf("both ends: %d bytes", len(got))
	}
	if _, ok := matchWindow("nothing here", has); ok {
		t.Error("a value the rule does not match gave a window")
	}
	if _, ok := matchWindow(strings.Repeat("x", maxHeaderWindow)+"MARK", has); ok {
		t.Error("a value past the bound was looked at")
	}
}

// What the splitters say of the fields: every key around a JSON value, and
// the content of an uploaded file.
func TestFieldUnread(t *testing.T) {
	unread := func(body, ct string) string {
		var up []int32
		fields := bodyFieldsUp([]byte(body), ct, &up)
		if len(up) != len(fields) {
			t.Fatalf("%s: %d entries for %d fields", body, len(up), len(fields))
		}
		var b strings.Builder
		for i, f := range fields {
			if len(f.Value) == 0 {
				continue
			}
			if fieldUnread(fields, up, i) {
				b.WriteString("-")
			} else {
				b.WriteString("+")
			}
			b.Write(f.Value)
			b.WriteString(" ")
		}
		return strings.TrimSpace(b.String())
	}
	const js = "application/json"
	for _, c := range []struct{ body, ct, want string }{
		{`{"a":"v1","password":"v2","b":"v3"}`, js, "+v1 -v2 +v3"},
		{`{"password":{"hint":"v1","more":{"deep":"v2"}},"b":"v3"}`, js, "-v1 -v2 +v3"},
		{`{"user":{"name":"v1","credentials":{"value":"v2","list":["v3",{"x":"v4"}]},"city":"v5"},"n":7}`, js,
			"+v1 -v2 -v3 -v4 +v5 +7"},
		{`{"token":["v1",["v2"],{"k":["v3"]}],"after":["v4"]}`, js, "-v1 -v2 -v3 +v4"},
		{`[{"secret":{"a":"v1"}},{"a":"v2"}]`, js, "-v1 +v2"},
		{`{"a":{"b":{"c":"v1"}},"session":{"b":{"c":"v2"}},"d":{"b":{"c":"v3"}}}`, js, "+v1 -v2 +v3"},
		// A document that is not well formed is read the same way.
		{`{"password":{"a":"v1"`, js, "-v1"},
		{`}}]{"a":"v1","pin":{"x":"v2"}}`, js, "+v1 -v2"},
		{`a=v1&password=v2&user[token]=v3`, "application/x-www-form-urlencoded", "+v1 -v2 -v3"},
		{"--b\r\nContent-Disposition: form-data; name=\"note\"\r\n\r\nv1\r\n" +
			"--b\r\nContent-Disposition: form-data; name=\"doc\"; filename=\"v2\"\r\n\r\nv3\r\n" +
			"--b\r\nContent-Disposition: form-data; name=\"passport\"; filename=\"v4\"\r\n\r\nv5\r\n--b--\r\n",
			"multipart/form-data; boundary=b", "+v1 -v3 +v2 -v5 -v4"},
	} {
		if got := unread(c.body, c.ct); got != c.want {
			t.Errorf("%s\n got %s\nwant %s", c.body, got, c.want)
		}
	}
	// Deeper than maxKeyDepth nothing is read, and what follows is.
	deep := strings.Repeat(`{"a":`, maxKeyDepth+8) + `"v1"` + strings.Repeat("}", maxKeyDepth+8)
	if got := unread(`[`+deep+`,{"b":"v2"}]`, js); got != "-v1 +v2" {
		t.Errorf("deep: %s", got)
	}
	// The fields the rules are matched on are the same with and without.
	for _, body := range []string{`{"a":{"b":["x",1,true]},"c":"d"}`, `{"password":{"a":"v1"`, `[[[`} {
		var up []int32
		with, without := jsonFieldsUp([]byte(body), &up), jsonFields([]byte(body))
		if !slices.EqualFunc(with, without, func(a, b Field) bool {
			return a.Name == b.Name && string(a.Value) == string(b.Value) && a.Key == b.Key && a.Bare == b.Bare
		}) {
			t.Errorf("%s: %+v and %+v", body, with, without)
		}
	}
}

// A request that passes gives no record from a value under a key that
// names a secret, however deep, nor from the content of an uploaded file.
func TestMissNestedSecretAndFileAreNotRead(t *testing.T) {
	s := missSite(t, TelemetryKeep)
	want(t, s.do(srcA, get(refusedQuery)), 403)
	js := func(v string) string { return strings.ReplaceAll(v, `"`, `\"`) }
	body := `{"user":{"name":"alice","password":{"hint":"` + js(denseValue(1)) + `","old":["` + js(denseValue(2)) + `"]}},` +
		`"session":[{"note":"` + js(denseValue(3)) + `"}],"note":"` + js(denseValue(4)) + `"}`
	want(t, s.do(srcA, post("/search", "application/json", []byte(body))), 200)
	shapeOfValue := func(v string) string {
		sh, _, _ := shapeOf(nil, []byte(v), productVocabulary())
		return string(sh)
	}
	recs := s.records()
	if len(recs) != 1 || recs[0] != (MissRecord{TierNear, "other", "body", "json", shapeOfValue(denseValue(4)), 1}) {
		t.Fatalf("records = %+v", recs)
	}
	multipart := "--b\r\nContent-Disposition: form-data; name=\"note\"\r\n\r\n" + denseValue(5) + "\r\n" +
		"--b\r\nContent-Disposition: form-data; name=\"doc\"; filename=\"report.txt\"\r\n\r\n" + denseValue(6) + "\r\n--b--\r\n"
	want(t, s.do(srcA, post("/search", "multipart/form-data; boundary=b", []byte(multipart))), 200)
	recs = s.records()
	if len(recs) != 2 || recs[1] != (MissRecord{TierNear, "other", "body", "multipart", shapeOfValue(denseValue(5)), 1}) {
		t.Fatalf("records = %+v", recs)
	}
}

// A value a rule refuses under a key that names a secret keeps no shape.
func TestMissRefusedUnderASecretKeyKeepsNoShape(t *testing.T) {
	edit := func(p *pack.Pack) {
		p.Rule.Patterns = append(p.Rule.Patterns,
			pack.Pattern{ID: "fixture.value-b", Where: "body", Match: []byte("<fixture|body>")})
	}
	s := newSite(t, edit)
	s.level(TelemetryKeep)
	want(t, s.do(from(0), post("/search", "application/json", []byte(`{"login":{"password":{"hint":"bob <fixture|body> 7"}}}`))), 403)
	if d := s.lastDetail(t, "fixture.value-b"); d != "body" {
		t.Fatalf("detail %q, want no shape", d)
	}
	multipart := "--b\r\nContent-Disposition: form-data; name=\"doc\"; filename=\"report.txt\"\r\n\r\nbob <fixture|body> 7\r\n--b--\r\n"
	want(t, s.do(from(1), post("/search", "multipart/form-data; boundary=b", []byte(multipart))), 403)
	if d := s.lastDetail(t, "fixture.value-b"); d != "body" {
		t.Fatalf("file: detail %q, want no shape", d)
	}
	want(t, s.do(from(2), post("/search", "application/json", []byte(`{"login":{"note":{"hint":"bob <fixture|body> 7"}}}`))), 403)
	if sh := s.refusedShape(t, "fixture.value-b"); sh != "W <W|W> 9" {
		t.Fatalf("shape %q", sh)
	}
}
