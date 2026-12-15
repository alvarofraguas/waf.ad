package frontdoor

import (
	"slices"
	"testing"

	"web-edge-agent/internal/pack"
)

func TestCookieUnquoted(t *testing.T) {
	for _, c := range []struct {
		in, want string
		ok       bool
	}{
		{`plain`, "", false},
		{`"quoted"`, "", false},
		{`"a\056b"`, "a.b", true},
		{`"a\.b"`, "a.b", true},
		{`"\141\142\143"`, "abc", true},
		{`"a\\b"`, `a\b`, true},
		{`"a\"b"`, `a"b`, true},
		{`"a\08b"`, "a08b", true},
		{`"a\777"`, "a777", true},
		{`"a\"`, `a\`, true},
		{`a\056b`, "", false},
		{`"`, "", false},
		{``, "", false},
	} {
		got, ok := cookieUnquoted(c.in)
		if got != c.want || ok != c.ok {
			t.Errorf("cookieUnquoted(%q) = %q, %v, want %q, %v", c.in, got, ok, c.want, c.ok)
		}
	}
}

func TestCookieValues(t *testing.T) {
	got := cookieValues([]string{`a=1; b="two"; c="x\056y"`, `d`, `=e`})
	want := []string{"1", "two", `x\056y`, "x.y", ""}
	if !slices.Equal(got, want) {
		t.Fatalf("cookieValues = %q, want %q", got, want)
	}
	// Spaces and tabs around the name and the value are not part of them.
	got = cookieValues([]string{"a = 1; b =\t\"two\" ;c\t= \"x\\056y\"", ` = e`})
	want = []string{"1", "two", `x\056y`, "x.y"}
	if !slices.Equal(got, want) {
		t.Fatalf("cookieValues with spaces = %q, want %q", got, want)
	}
}

// A header pattern is also looked for in a quoted cookie value as a parser
// that reads its escapes hands it to the application.
func TestHeaderPatternInQuotedCookie(t *testing.T) {
	m := NewMatcher([]pack.Pattern{{ID: "marker-header", Where: "header", Header: pack.AnyHeader, Match: []byte("fixture.marker")}})
	hit := func(name, value string) bool {
		req := &Request{Method: "GET", Host: "www.fixture.example", Path: "/", Headers: []Header{{name, value}}}
		return len(m.MatchHead(req)) == 1
	}
	for _, c := range []struct {
		name, value string
		want        bool
	}{
		{"cookie", "a=fixture.marker", true},
		{"cookie", `a="fixture\056marker"`, true},
		{"Cookie", `x=1; a="FIXTURE\056Marker"; y=2`, true},
		{"cookie", `a = "fixture\056marker"`, true},
		{"cookie", "x=1;a\t=\t\"fixture\\056marker\"", true},
		{"cookie", `a="fixture\057marker"`, false},
		{"cookie", `a=fixture\056marker`, false},
		{"x-other", `a="fixture\056marker"`, false},
	} {
		if got := hit(c.name, c.value); got != c.want {
			t.Errorf("%s: %s: hit %v, want %v", c.name, c.value, got, c.want)
		}
	}
}
