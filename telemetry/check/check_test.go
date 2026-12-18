package check

import (
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strconv"
	"strings"
	"testing"

	"web-edge-agent/rulematch"
	"web-edge-agent/telemetry/shape"
)

func fixtureRules(t testing.TB) *Rules {
	t.Helper()
	r, err := New([]rulematch.Pattern{
		{ID: "fixture.two-words-query", Where: Query, Match: []byte("fixture marker")},
		{ID: "fixture.two-words-body", Where: Body, Match: []byte("fixture marker")},
		{ID: "fixture.start-query", Where: Query, Match: []byte("=fixture://")},
		{ID: "fixture.start-body", Where: Body, Match: []byte("=fixture://")},
		{ID: "fixture.tail-end", Where: "query-end", Match: []byte(";tail")},
		{ID: "fixture.dir-path", Where: Path, Match: []byte("/fixture.dir/")},
		{ID: "fixture.verb-method", Where: Method, Match: []byte("FIXTURE")},
		{ID: "fixture.name-host", Where: Host, Match: []byte("fixture.invalid")},
		{ID: "fixture.agent-ua", Where: Header, Header: "User-Agent", Match: []byte("fixture-agent/")},
		{ID: "fixture.any-header", Where: Header, Header: rulematch.AnyHeader, Match: []byte("${fixture:")},
	})
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func TestMatchByPlace(t *testing.T) {
	r := fixtureRules(t)
	for _, c := range []struct {
		place, data string
		want        []string
	}{
		{Query, "q=fixture+marker", []string{"fixture.two-words-query"}},
		{Query, "q=FIXTURE%09%0b+Marker&r=1", []string{"fixture.two-words-query"}},
		{Query, "q=fixture%2520marker", []string{"fixture.two-words-query"}},
		{Query, "q=fixture/**/marker", []string{"fixture.two-words-query"}},
		{Query, "q=fixture-marker", nil},
		{Query, "u=fixture://a", []string{"fixture.start-query"}},
		{Query, "u=a+fixture://a", nil},
		{Query, "a=1;tail", []string{"fixture.tail-end"}},
		{Query, "a=1%3Btail&b=2", []string{"fixture.tail-end"}},
		{Query, "a=1;tail2", nil},
		{Query, "", nil},
		{Body, "note=fixture+marker", []string{"fixture.two-words-body"}},
		{Body, `{"note":"fixture MARKER"}`, []string{"fixture.two-words-body"}},
		{Body, "u=fixture://a", []string{"fixture.start-body"}},
		{Body, "a=1%3btail", []string{"fixture.tail-end"}},
		{Body, "a=1;tail&b=2", []string{"fixture.tail-end"}},
		{Body, "nothing here", nil},
		{Path, "/a/fixture.dir/b", []string{"fixture.dir-path"}},
		{Path, "/a/FIXTURE.dir//b", []string{"fixture.dir-path"}},
		{Path, "/a/%2566ixture.dir/b", []string{"fixture.dir-path"}},
		{Path, "/a/fixture.dir", nil},
		{Method, "FIXTURE", []string{"fixture.verb-method"}},
		{Method, "fixture", nil}, // a method is matched as sent
		{Host, "www.fixture.invalid", []string{"fixture.name-host"}},
		{Host, "www.FIXTURE.invalid", nil},
		{Header, "Fixture-Agent/1.0", []string{"fixture.agent-ua"}},
		{Header, "a ${fixture:b}", []string{"fixture.any-header"}},
		{Header, `sid="a\044{fixture:b}"`, []string{"fixture.any-header"}}, // as a quoted cookie is read
		{Header, "fixture marker", nil},                                    // a query pattern is not a header pattern
	} {
		got, err := r.Match(c.place, []byte(c.data))
		if err != nil || !reflect.DeepEqual(got, c.want) {
			t.Errorf("Match(%s, %q) = %v, %v; want %v", c.place, c.data, got, err, c.want)
		}
	}
	if _, err := r.Match("query-end", []byte("a;tail")); err == nil {
		t.Error("query-end is where a pattern looks, not a place of a request")
	}
	if _, err := r.Match("cookie", nil); err == nil {
		t.Error("an unknown place gave an answer")
	}
	if got := r.MatchHeader("user_agent", []byte("fixture-agent/2 ${fixture:x}")); !reflect.DeepEqual(got, []string{"fixture.agent-ua", "fixture.any-header"}) {
		t.Errorf("MatchHeader, the named header: %v", got)
	}
	if got := r.MatchHeader("Referer", []byte("fixture-agent/2 ${fixture:x}")); !reflect.DeepEqual(got, []string{"fixture.any-header"}) {
		t.Errorf("MatchHeader, another header: %v", got)
	}
}

func TestMatchValue(t *testing.T) {
	r := fixtureRules(t)
	for _, c := range []struct {
		place, value string
		want         []string
	}{
		{Query, "a fixture  MARKER b", []string{"fixture.two-words-query"}},
		{Query, "fixture://a", []string{"fixture.start-query"}}, // the "=" of the field is there
		{Query, "x fixture://a", nil},
		{Query, "1;tail", []string{"fixture.tail-end"}},
		{Query, "1;tail ", nil},
		{Query, "fixture%20marker", []string{"fixture.two-words-query"}}, // a value that is itself encoded is decoded once more
		{Query, "W' OR W='W", nil},
		{Body, "a fixture\tmarker b", []string{"fixture.two-words-body"}},
		{Body, "fixture://a", []string{"fixture.start-body"}},
		{Body, "1;tail", []string{"fixture.tail-end"}},
		{Body, "fixture://a;tail", []string{"fixture.start-body", "fixture.tail-end"}},
		{Body, "", nil},
		{Path, "/a/fixture.dir/b", []string{"fixture.dir-path"}},
		{Header, "fixture-agent/1", []string{"fixture.agent-ua"}},
	} {
		got, err := r.MatchValue(c.place, []byte(c.value))
		if err != nil || !reflect.DeepEqual(got, c.want) {
			t.Errorf("MatchValue(%s, %q) = %v, %v; want %v", c.place, c.value, got, err, c.want)
		}
	}
	if _, err := r.MatchValue("field", []byte("x")); err == nil {
		t.Error("an unknown place gave an answer")
	}
	// Every byte of a value comes through the form it is written as.
	all := make([]byte, 256)
	for i := range all {
		all[i] = byte(i)
	}
	if got := rulematch.FormFields(append([]byte("v="), escape(all)...)); len(got) != 1 || string(got[0].Value) != string(all) {
		t.Fatal("a value written as a form is not read back")
	}
}

func TestMatchRequest(t *testing.T) {
	r := fixtureRules(t)
	hits := r.MatchRequest(Request{
		Method: "POST", Host: "www.fixture.example", Path: "/a/Fixture.Dir/b", Query: "q=fixture+marker",
		Headers: []rulematch.Header{{Name: "User-Agent", Value: "fixture-agent/1"}, {Name: "X-HTTP-Method-Override", Value: "fixture"}},
		Body:    []byte("note=Fixture+Marker&u=1;tail"),
	})
	got := map[string]string{}
	for _, h := range hits {
		got[h.ID] = h.Where
	}
	want := map[string]string{
		"fixture.verb-method": Method, "fixture.dir-path": Path, "fixture.two-words-query": Query, "fixture.agent-ua": Header,
		"fixture.two-words-body": Body, "fixture.tail-end": Body,
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("hits %v, want %v", got, want)
	}
	if hits := r.MatchRequest(Request{Method: "GET", Host: "www.fixture.example", Path: "/"}); len(hits) != 0 {
		t.Fatalf("an ordinary request: %v", hits)
	}
}

func TestLoad(t *testing.T) {
	good := `{"patterns":[
	 {"id":"fixture.two-words-query","where":"query","match":"Zml4dHVyZSBtYXJrZXI="},
	 {"id":"fixture.agent-ua","where":"header","header":"User-Agent","match":"Zml4dHVyZS1hZ2VudC8="}]}`
	r, err := Load([]byte(good))
	if err != nil {
		t.Fatal(err)
	}
	if got := r.Patterns(); len(got) != 2 || string(got[0].Match) != "fixture marker" || got[1].Header != "User-Agent" {
		t.Fatalf("patterns %+v", got)
	}
	if got, _ := r.Match(Query, []byte("q=fixture+marker")); len(got) != 1 {
		t.Fatalf("the loaded part matches %v", got)
	}
	// The vocabulary is the words of the patterns and the keyword list; a
	// word of the patterns is kept in a shape only as a function that is
	// called.
	v := r.Vocabulary()
	if !v.Has("fixture") || !v.Has("marker") || !v.Has("agent") || !v.Has("select") || v.Has("alice") {
		t.Fatal("the vocabulary of the part")
	}
	if !shape.Valid([]byte("fixture()' OR W='W"), v) || shape.Valid([]byte("fixture' OR W='W"), v) {
		t.Fatal("a shape with a word of the part is not valid with its vocabulary")
	}
	// A signed part has the fields a signer adds; they are not read.
	signed := `{"sequence":7,"expires":"2100-01-01T00:00:00Z","patterns":[{"id":"a.b-query","where":"query","match":"YWI="}],"profiles":[],"snapshot":[]}`
	if _, err := Load([]byte(signed)); err != nil {
		t.Fatalf("a part with its header: %v", err)
	}
	if r, err := Load([]byte(`{}`)); err != nil || len(r.Patterns()) != 0 {
		t.Fatalf("a part with no pattern: %v", err)
	}
	path := filepath.Join(t.TempDir(), "part.json")
	if err := os.WriteFile(path, []byte(good), 0o600); err != nil {
		t.Fatal(err)
	}
	if r, err := LoadFile(path); err != nil || len(r.Patterns()) != 2 {
		t.Fatalf("LoadFile: %v", err)
	}
	if _, err := LoadFile(filepath.Join(t.TempDir(), "none.json")); err == nil {
		t.Fatal("a file that is not there was loaded")
	}
	pat := func(body string) string { return `{"patterns":[` + body + `]}` }
	for name, text := range map[string]string{
		"not JSON":                      "patterns",
		"a list":                        `[]`,
		"an unknown field":              `{"patterns":[],"notes":"x"}`,
		"an unknown field in a pattern": pat(`{"id":"a.b-query","where":"query","match":"YWI=","regex":"a.*"}`),
		"something after":               `{"patterns":[]} {}`,
		"match not base64":              pat(`{"id":"a.b-query","where":"query","match":"a b"}`),
		"no match":                      pat(`{"id":"a.b-query","where":"query"}`),
		"empty match":                   pat(`{"id":"a.b-query","where":"query","match":""}`),
		"match too long":                pat(`{"id":"a.b-query","where":"query","match":"` + strings.Repeat("YWJj", 342) + `"}`),
		"no id":                         pat(`{"where":"query","match":"YWI="}`),
		"id in upper case":              pat(`{"id":"A.b-query","where":"query","match":"YWI="}`),
		"id twice":                      pat(`{"id":"a.b-query","where":"query","match":"YWI="},{"id":"a.b-query","where":"body","match":"YWI="}`),
		"unknown place":                 pat(`{"id":"a.b-query","where":"cookie","match":"YWI="}`),
		"header with no name":           pat(`{"id":"a.b-ua","where":"header","match":"YWI="}`),
		"name without a header":         pat(`{"id":"a.b-query","where":"query","header":"User-Agent","match":"YWI="}`),
		"header name with a space":      pat(`{"id":"a.b-ua","where":"header","header":"User Agent","match":"YWI="}`),
	} {
		if _, err := Load([]byte(text)); err == nil {
			t.Errorf("%s: loaded", name)
		}
	}
	many := make([]rulematch.Pattern, maxPatterns+1)
	for i := range many {
		many[i] = rulematch.Pattern{ID: "a.n" + strconv.Itoa(i) + "-query", Where: Query, Match: []byte("ab" + strconv.Itoa(i))}
	}
	if _, err := New(many); err == nil {
		t.Error("more patterns than a rule part holds")
	}
	if _, err := New(many[:maxPatterns]); err != nil {
		t.Errorf("as many patterns as a rule part holds: %v", err)
	}
}

const fixtureHost = "www.fixture.example"

type recorded struct {
	line  int
	label string
	req   Request
}

// loadCorpus reads the recorded request lines of packs/testdata (the format
// is at the top of each file) into the parts of each request.
func loadCorpus(t *testing.T, name string) []recorded {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("..", "..", "packs", "testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	var out []recorded
	for n, line := range strings.Split(string(data), "\n") {
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Split(line, "\t")
		if len(fields) < 2 {
			t.Fatalf("%s:%d: want label, request line", name, n+1)
		}
		method, target, ok := strings.Cut(fields[1], " ")
		if !ok {
			t.Fatalf("%s:%d: want METHOD target", name, n+1)
		}
		req := Request{Method: method, Host: fixtureHost}
		req.Path, req.Query, _ = strings.Cut(target, "?")
		for _, f := range fields[2:] {
			if rest, ok := strings.CutPrefix(f, "BODY "); ok {
				req.Body = []byte(rest)
			} else if rest, ok := strings.CutPrefix(f, "BODYESC "); ok {
				if req.Body, err = unescapeBody(rest); err != nil {
					t.Fatalf("%s:%d: %v", name, n+1, err)
				}
			} else {
				hname, value, _ := strings.Cut(f, ":")
				req.Headers = append(req.Headers, rulematch.Header{Name: hname, Value: strings.TrimSpace(value)})
			}
		}
		out = append(out, recorded{line: n + 1, label: fields[0], req: req})
	}
	return out
}

// unescapeBody reads a BODYESC field: \r, \n, \t, \\ and \xHH stand for the
// byte they name.
func unescapeBody(s string) ([]byte, error) {
	var out []byte
	for i := 0; i < len(s); i++ {
		if s[i] != '\\' {
			out = append(out, s[i])
			continue
		}
		i++
		if i == len(s) {
			return nil, fmt.Errorf("BODYESC ends in a backslash")
		}
		switch s[i] {
		case 'r':
			out = append(out, '\r')
		case 'n':
			out = append(out, '\n')
		case 't':
			out = append(out, '\t')
		case '\\':
			out = append(out, '\\')
		case 'x':
			if i+2 >= len(s) {
				return nil, fmt.Errorf("BODYESC: \\x needs two hex digits")
			}
			v, err := strconv.ParseUint(s[i+1:i+3], 16, 8)
			if err != nil {
				return nil, fmt.Errorf("BODYESC: \\x%s is not a byte", s[i+1:i+3])
			}
			out = append(out, byte(v))
			i += 2
		default:
			return nil, fmt.Errorf("BODYESC: unknown escape \\%c", s[i])
		}
	}
	return out, nil
}

func category(id string) string {
	c, _, _ := strings.Cut(id, ".")
	return c
}

func loadCore(t *testing.T) *Rules {
	t.Helper()
	r, err := LoadFile(filepath.Join("..", "..", "packs", "rules", "core.json"))
	if err != nil {
		t.Fatal(err)
	}
	if len(r.Patterns()) < 1000 {
		t.Fatalf("core.json gave %d patterns", len(r.Patterns()))
	}
	return r
}

// byPlace is the hits of a request found one part at a time with Match and
// MatchHeader: what MatchRequest finds, by another way.
func byPlace(t *testing.T, r *Rules, req Request) []string {
	t.Helper()
	seen := map[string]bool{}
	add := func(place string, data []byte) {
		got, err := r.Match(place, data)
		if err != nil {
			t.Fatal(err)
		}
		for _, id := range got {
			seen[id] = true
		}
	}
	add(Method, []byte(req.Method))
	add(Host, []byte(req.Host))
	add(Path, []byte(req.Path))
	add(Query, []byte(req.Query))
	if len(req.Body) > 0 {
		add(Body, req.Body)
	}
	for _, h := range req.Headers {
		for _, id := range r.MatchHeader(h.Name, []byte(h.Value)) {
			seen[id] = true
		}
	}
	var out []string
	for id := range seen {
		out = append(out, id)
	}
	sort.Strings(out)
	return out
}

// The pack's own corpora, through this package: every line of indicators.txt
// is matched by a pattern of the category it names, every line of folded.txt
// by the pattern it names, and no line of benign.txt by any. These are the
// expectations of the pack's own tests (packs/core_test.go), which also
// checks line by line that this package and the front door give the same
// ids.
func TestThePackCorpora(t *testing.T) {
	r := loadCore(t)
	indicators := loadCorpus(t, "indicators.txt")
	if len(indicators) < 50 {
		t.Fatalf("indicators.txt has %d lines", len(indicators))
	}
	for _, rec := range indicators {
		hits := r.MatchRequest(rec.req)
		found := false
		for _, h := range hits {
			found = found || category(h.ID) == rec.label
		}
		if !found {
			t.Errorf("indicators.txt:%d: no %s hit, got %v", rec.line, rec.label, ids(hits))
		}
		if a, b := ids(hits), byPlace(t, r, rec.req); !reflect.DeepEqual(a, b) {
			t.Errorf("indicators.txt:%d: as a request %v, part by part %v", rec.line, a, b)
		}
	}
	benign := loadCorpus(t, "benign.txt")
	if len(benign) < 50 {
		t.Fatalf("benign.txt has %d lines", len(benign))
	}
	for _, rec := range benign {
		if hits := r.MatchRequest(rec.req); len(hits) > 0 {
			t.Errorf("benign.txt:%d (%s): hits %v", rec.line, rec.label, ids(hits))
		}
		if got := byPlace(t, r, rec.req); len(got) > 0 {
			t.Errorf("benign.txt:%d (%s): part by part, hits %v", rec.line, rec.label, got)
		}
	}
	folded := loadCorpus(t, "folded.txt")
	for _, rec := range folded {
		found := false
		for _, h := range r.MatchRequest(rec.req) {
			found = found || h.ID == rec.label
		}
		if !found {
			t.Errorf("folded.txt:%d: no %s hit", rec.line, rec.label)
		}
	}
	t.Logf("indicators %d lines, benign %d, folded %d", len(indicators), len(benign), len(folded))
}

// A shape of a value the rules refuse is itself refused, when what made the
// rules refuse it is syntax and words of the vocabulary: the reducer keeps
// both. And no value of an ordinary request gives a shape the rules refuse.
func TestShapesOfThePackCorpora(t *testing.T) {
	r := loadCore(t)
	v := r.Vocabulary()
	values := func(req Request) (place []string, value [][]byte) {
		for _, f := range rulematch.FormFields([]byte(req.Query)) {
			place, value = append(place, Query), append(value, f.Value)
		}
		for _, f := range rulematch.FormFields(req.Body) {
			place, value = append(place, Body), append(value, f.Value)
		}
		return place, value
	}
	refused, same := 0, 0
	for _, rec := range loadCorpus(t, "indicators.txt") {
		places, vals := values(rec.req)
		for i, val := range vals {
			if got, _ := r.MatchValue(places[i], val); len(got) == 0 {
				continue
			}
			refused++
			s, _, _ := shape.Of(nil, val, v)
			if !shape.Valid(s, v) {
				t.Errorf("indicators.txt:%d: the shape %q is not valid", rec.line, s)
			}
			if got, _ := r.MatchValue(places[i], s); len(got) > 0 {
				same++
			}
		}
	}
	if refused < 30 || same*2 < refused {
		t.Errorf("%d refused values, %d of them with a shape that is refused too", refused, same)
	}
	t.Logf("%d refused values, %d with a shape that is refused too", refused, same)
	for _, rec := range loadCorpus(t, "benign.txt") {
		places, vals := values(rec.req)
		for i, val := range vals {
			s, dense, _ := shape.Of(nil, val, v)
			if !dense {
				continue
			}
			if got, _ := r.MatchValue(places[i], s); len(got) > 0 {
				t.Errorf("benign.txt:%d: the shape %q of an ordinary value matches %v", rec.line, s, got)
			}
		}
	}
}

// A miss in a header names the kind of header and never its name.
// MatchHeaderKind answers for a kind as the front door matches the value it
// made the shape from: one cookie's value for "cookie", the value of the
// header for "user-agent" and "referer", and for "other" every header name
// the patterns give but those three and the ones that are never read.
func TestMatchHeaderKind(t *testing.T) {
	r, err := New([]rulematch.Pattern{
		{ID: "fixture.any", Where: Header, Header: rulematch.AnyHeader, Match: []byte("${fixture:any}")},
		{ID: "fixture.cookie", Where: Header, Header: "Cookie", Match: []byte("${fixture:cookie}")},
		{ID: "fixture.agent", Where: Header, Header: "User-Agent", Match: []byte("${fixture:agent}")},
		{ID: "fixture.referer", Where: Header, Header: "Referer", Match: []byte("${fixture:referer}")},
		{ID: "fixture.note", Where: Header, Header: "X-Note", Match: []byte("${fixture:note}")},
		{ID: "fixture.forwarded", Where: Header, Header: "X-Forwarded-For", Match: []byte("${fixture:forwarded}")},
		{ID: "fixture.authorization", Where: Header, Header: "Authorization", Match: []byte("${fixture:authorization}")},
		{ID: "fixture.query", Where: Query, Match: []byte("${fixture:any}")},
	})
	if err != nil {
		t.Fatal(err)
	}
	const all = "${fixture:any} ${fixture:cookie} ${fixture:agent} ${fixture:referer} ${fixture:note} ${fixture:forwarded} ${fixture:authorization}"
	for kind, want := range map[string][]string{
		"cookie":     {"fixture.any", "fixture.cookie"},
		"user-agent": {"fixture.agent", "fixture.any"},
		"referer":    {"fixture.any", "fixture.referer"},
		"other":      {"fixture.any", "fixture.forwarded", "fixture.note"},
	} {
		got, err := r.MatchHeaderKind(kind, []byte(all))
		if err != nil || !reflect.DeepEqual(got, want) {
			t.Errorf("MatchHeaderKind(%q) = %v, %v; want %v", kind, got, err, want)
		}
		if got, err := r.MatchHeaderKind(kind, []byte("a plain value")); err != nil || len(got) != 0 {
			t.Errorf("MatchHeaderKind(%q) of a plain value = %v, %v", kind, got, err)
		}
	}
	// With no pattern for a header of its own, "other" still asks the
	// patterns for every header.
	only, err := New([]rulematch.Pattern{{ID: "fixture.any", Where: Header, Header: rulematch.AnyHeader, Match: []byte("${fixture:any}")}})
	if err != nil {
		t.Fatal(err)
	}
	if got, err := only.MatchHeaderKind("other", []byte(all)); err != nil || !reflect.DeepEqual(got, []string{"fixture.any"}) {
		t.Errorf("MatchHeaderKind(other) with patterns for every header only = %v, %v", got, err)
	}
	for _, kind := range []string{"", "Cookie", "x-note", "header"} {
		if got, err := r.MatchHeaderKind(kind, []byte(all)); err == nil {
			t.Errorf("MatchHeaderKind(%q) = %v and no error", kind, got)
		}
	}
}
