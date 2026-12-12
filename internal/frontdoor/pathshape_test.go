package frontdoor

import (
	"strings"
	"testing"

	cases "web-edge-agent/internal/case"
	"web-edge-agent/internal/pack"
)

func TestPathShapes(t *testing.T) {
	long := "/" + strings.Repeat("a", 300)
	for _, c := range []struct {
		name, path, query string
		max               int
		quotes            bool
		want              string
	}{
		{"plain", "/shop/item/42", "q=shoes&page=2", 260, true, ""},
		{"file with dots", "/files/report.v1.2.tar.gz", "", 0, false, ""},
		{"one and two dots", "/a/./b/../c", "", 0, false, ""},
		{"dots in a name", "/notes/wait...what", "", 0, false, ""},
		{"three dots", "/a/.../b", "", 0, false, RulePathDots},
		{"four dots at the end", "/a/....", "", 0, false, RulePathDots},
		{"dots and a backslash", `/a\...\b`, "", 0, false, RulePathDots},
		{"dots, encoded", "/a/%2e%2e%2e/b", "", 0, false, RulePathDots},
		{"dots, encoded twice", "/a/%252e%252e%252e/b", "", 0, false, RulePathDots},
		{"dots and a space", "/a/...%20/b", "", 0, false, RulePathDots},
		{"dots and a parameter", "/a/...;x=1/b", "", 0, false, RulePathDots},
		{"dots that end a sentence", "/search", "q=and+then...", 0, false, ""},
		{"dots as a query value", "/search", "q=...", 0, false, ""},
		{"dots as a segment of a value", "/view", "file=a/.../b", 0, false, RulePathDots},
		{"dots, encoded, in a value", "/view", "file=%2e%2e%2e%5cb", 0, false, RulePathDots},
		{"cookieless session", "/(S(abcdefghij))/default.aspx", "", 0, false, RulePathCookieless},
		{"cookieless, two parts", "/app/(X(1)S(abc))/page.aspx", "", 0, false, RulePathCookieless},
		{"cookieless, encoded", "/%28S%28abc%29%29/page.aspx", "", 0, false, RulePathCookieless},
		{"brackets in a title", "/wiki/Mercury_(planet)", "", 0, false, ""},
		{"a call in a path", "/odata/Orders(1)/Items(2)", "", 0, false, ""},
		{"line separator", "/a%E2%80%A8b", "", 0, false, RulePathSeparator},
		{"paragraph separator", "/a%E2%80%A9b", "", 0, false, RulePathSeparator},
		{"next line", "/a%C2%85b", "", 0, false, RulePathSeparator},
		{"other text", "/caf%C3%A9/%E6%97%A5%E6%9C%AC", "", 0, true, ""},
		{"long, no limit", long, "", 0, false, ""},
		{"long", long, "", 260, false, RulePathLong},
		{"long only while encoded", "/" + strings.Repeat("%61", 200), "", 260, false, ""},
		{"quote, not looked for", "/wiki/It%E2%80%99s", "", 0, false, ""},
		{"quote", "/wiki/It%E2%80%99s", "", 0, true, RulePathQuote},
		{"several", "/(S(a))/.../x%E2%80%A8", "", 0, false, RulePathDots + " " + RulePathCookieless + " " + RulePathSeparator},
	} {
		var got []string
		for _, sh := range pathShapes(c.path, c.query, c.max, c.quotes) {
			got = append(got, sh.rule)
		}
		if g := strings.Join(got, " "); g != c.want {
			t.Errorf("%s: %q, want %q", c.name, g, c.want)
		}
	}
}

func TestPathShapeRules(t *testing.T) {
	// Not armed: reported, and the request goes on.
	off := newSite(t, nil)
	want(t, off.do(srcA, get("/a/.../b")), 200)
	if ev, ok := off.event(RulePathDots); !ok || ev.Action != cases.AlertOnly || ev.Detail != "path" {
		t.Fatalf("request.path-dots = %+v, %v", ev, ok)
	}
	want(t, off.do(srcA, get("/"+strings.Repeat("a", 300))), 200)
	want(t, off.do(srcA, get("/wiki/It%E2%80%99s")), 200)
	if off.count(RulePathLong) != 0 || off.count(RulePathQuote) != 0 {
		t.Fatalf("a rule the site did not ask for was reported: %v", off.rules())
	}

	a := newSite(t, func(p *pack.Pack) {
		for _, r := range []string{RulePathDots, RulePathCookieless, RulePathSeparator, RulePathLong, RulePathQuote} {
			p.Site.Arming[r] = cases.Reject
		}
		p.Site.Thresholds["path-max-bytes"] = 260
	})
	for path, rule := range map[string]string{
		"/a/.../b":                      RulePathDots,
		"/view?file=a/.../b":            RulePathDots,
		"/(S(abcdefghij))/default.aspx": RulePathCookieless,
		"/a%E2%80%A8b":                  RulePathSeparator,
		"/" + strings.Repeat("a", 300):  RulePathLong,
		"/wiki/It%E2%80%99s":            RulePathQuote,
	} {
		want(t, a.do(srcA, get(path)), 403)
		if ev, ok := a.event(rule); !ok || ev.Action != cases.Reject {
			t.Fatalf("%s: %s = %+v, %v", path, rule, ev, ok)
		}
	}
	want(t, a.do(srcA, get("/shop/item/42?q=shoes...")), 200)
	if n := len(a.web.got()); n != 1 {
		t.Fatalf("the web server got %d requests, want the one that was not refused", n)
	}
}
