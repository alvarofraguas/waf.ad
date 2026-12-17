package frontdoor

import (
	"strings"
	"testing"

	cases "web-edge-agent/internal/case"
	"web-edge-agent/internal/pack"
)

// A Location is read as a browser reads it: what names a host for the
// browser names a host for the check.
func TestRedirectHostIsReadAsABrowserReadsIt(t *testing.T) {
	cfg := &Config{
		Hosts:         map[string]bool{"www.fixture.example": true},
		RedirectHosts: map[string]bool{"pay.fixture.example": true, "pay.fixture.example:8443": true},
	}
	req := &Request{Host: "www.fixture.example"}
	const other = "other.example:8443"
	names := map[string]string{
		// Two slashes or more, or backslashes, in any mix.
		"//other.example:8443/":     other,
		"///other.example:8443/":    other,
		"////other.example:8443/":   other,
		`/\other.example:8443/`:     other,
		`\\other.example:8443/`:     other,
		`\/other.example:8443/`:     other,
		`\/\/\other.example:8443/a`: other,
		"//other.example:8443":      other,
		"//other.example:8443?a":    other,
		"//other.example:8443#a":    other,
		`//other.example:8443\a`:    other,
		// A tab or a line break is not there for a browser.
		"/\t/other.example:8443/":      other,
		"/\n/other.example:8443/":      other,
		"/\r\n/other.example:8443/":    other,
		"//other\t.example:8443/":      other,
		"ht\ttps://other.example:8443": other,
		// Spaces and control bytes around the value are not part of it.
		"  //other.example:8443/":       other,
		"\x00\x01//other.example:8443/": other,
		"\x1f //other.example:8443/ ":   other,
		// A scheme of the web is followed by a host however many slashes
		// follow it.
		"https://other.example:8443/":  other,
		"https:other.example:8443/":    other,
		"https:/other.example:8443/":   other,
		"https:///other.example:8443/": other,
		`https:\\other.example:8443/`:  other,
		`https:\other.example:8443/`:   other,
		"HTTPS://other.example:8443/":  other,
		"hTtP://OTHER.example:8443/":   other,
		"ws://other.example:8443/":     other,
		"ftp://other.example:8443/":    other,
		// The part before an "@" is not the host.
		"//a@other.example:8443/":                             other,
		"//www.fixture.example@other.example:8443/":           other,
		"https://a:b@other.example:8443/":                     other,
		"https://www.fixture.example:443@other.example:8443/": other,
		// A percent-encoded byte of a host is that byte.
		"//other%2Eexample:8443/":       other,
		"https://%6fther.example:8443/": other,
		// Another scheme with an authority names a host as well.
		"app://other.example:8443/": other,
	}
	for loc, want := range names {
		if got := redirectHost(cfg, req, loc); got != want {
			t.Errorf("Location %q: host %q, want %q", loc, got, want)
		}
	}
	own := []string{
		"/path", "/path//double", "path", "path/", "?q", "?q=//x", "#f", "/a?next=//x", "/a?next=https://other.example/", "/a#//x",
		"./a", "../a", "/", "", "a//b", "/a\\b", "/a:b", "/@other.example", "/%2F%2Fother.example/", "%2F%2Fother.example",
		"https://www.fixture.example/", "https://www.fixture.example:443/a", "//www.fixture.example/a", "HTTPS://WWW.FIXTURE.EXAMPLE/a", "http://www.fixture.example./a",
		"https://pay.fixture.example/a", "https://pay.fixture.example:8443/a", "//pay.fixture.example/a", `\\pay.fixture.example/a`, "https://a@pay.fixture.example/",
		"mailto:someone@other.example", "tel:+10000000000",
	}
	for _, loc := range own {
		if got := redirectHost(cfg, req, loc); got != "" {
			t.Errorf("Location %q: read as host %q, want the site itself or an allowed host", loc, got)
		}
	}
	// A value that names a host the check cannot read is not the site.
	for _, loc := range []string{"//", "///", "https://", "https:", "//@", "// other.example/", "//other example/", "//[::1/", "//other.example:port/", "//%00other.example/", "//a b@/"} {
		if got := redirectHost(cfg, req, loc); got == "" {
			t.Errorf("Location %q: read as the site itself", loc)
		} else if strings.ContainsAny(got, "\x00\r\n\t") {
			t.Errorf("Location %q: detail %q holds a control byte", loc, got)
		}
	}
}

func TestRefreshHeaderIsARedirect(t *testing.T) {
	cfg := &Config{Hosts: map[string]bool{"www.fixture.example": true}, RedirectHosts: map[string]bool{}}
	req := &Request{Host: "www.fixture.example"}
	hosts := map[string]string{
		"0; url=https://other.example/":      "other.example",
		"0;URL=//other.example/":             "other.example",
		"5, url = ////other.example/":        "other.example",
		`0; url="https://other.example/"`:    "other.example",
		"0;url='/\\other.example/'":          "other.example",
		"0; //other.example/":                "other.example",
		"0;https:other.example":              "other.example",
		"0; url=/next":                       "",
		"0;url=https://www.fixture.example/": "",
		"30":                                 "",
		"0; url=":                            "",
		"":                                   "",
	}
	for v, want := range hosts {
		resp := &Response{Headers: []Header{{"Refresh", v}}}
		got := ""
		for _, f := range checkResponseHeaders(cfg, req, resp) {
			if f.Rule == RuleLocation {
				got = f.Detail
			}
		}
		if got != want {
			t.Errorf("Refresh %q: host %q, want %q", v, got, want)
		}
	}
}

func TestScriptHostIsReadAsABrowserReadsIt(t *testing.T) {
	for tag, want := range map[string]string{
		`<script src="https://cdn.other.example/a.js"`: "cdn.other.example",
		`<script src="//cdn.other.example/a.js"`:       "cdn.other.example",
		`<script src="///cdn.other.example/a.js"`:      "cdn.other.example",
		`<script src="////cdn.other.example/a.js"`:     "cdn.other.example",
		`<script src="/\cdn.other.example/a.js"`:       "cdn.other.example",
		`<script src="https:cdn.other.example/a.js"`:   "cdn.other.example",
		"<script src=\"/\t/cdn.other.example/a.js\"":   "cdn.other.example",
		`<script src="//a@cdn.other.example/a.js"`:     "cdn.other.example",
		`<script src="/js/a.js"`:                       "",
		`<script src="js//a.js"`:                       "",
		`<script src="a.js?from=//cdn.other.example"`:  "",
		`<script`: "",
	} {
		if got := scriptSrcHost([]byte(tag)); got != want {
			t.Errorf("%s: host %q, want %q", tag, got, want)
		}
	}
}

// An armed redirect check refuses each way of writing another host, and
// relays a redirect to a path of the site however the path is written.
func TestArmedRedirectRefusesEveryFormOfAHost(t *testing.T) {
	to := func(header, value string) []byte {
		return []byte("HTTP/1.1 302 Found\r\n" + header + ": " + value + "\r\nContent-Length: 0\r\n\r\n")
	}
	a := newSite(t, func(p *pack.Pack) {
		p.Site.Arming[RuleLocation] = cases.Reject
		p.Site.Allowlists["redirect"] = []string{"pay.fixture.example:8443"}
	})
	refused := map[string][]byte{
		"/r1": to("Location", "https://elsewhere.example:8443/"),
		"/r2": to("Location", "////elsewhere.example:8443/"),
		"/r3": to("Location", `/\elsewhere.example/`),
		"/r4": to("Location", "https:elsewhere.example"),
		"/r5": to("Location", "//a@elsewhere.example/"),
		"/r6": to("Refresh", "0; url=///elsewhere.example/"),
		"/r7": to("Location", "///"),
	}
	relayed := map[string][]byte{
		"/p1": to("Location", "/path"),
		"/p2": to("Location", "/path//double"),
		"/p3": to("Location", "/a?next=//elsewhere.example"),
		"/p4": to("Location", "////pay.fixture.example:8443/"),
		"/p5": to("Location", "?q"),
		"/p6": to("Refresh", "0; url=/next"),
		"/p7": to("Location", "https://www.fixture.example/a"),
	}
	for path, resp := range refused {
		a.web.route(path, resp)
		want(t, a.do(srcA, get(path)), 502)
	}
	for path, resp := range relayed {
		a.web.route(path, resp)
		want(t, a.do(srcA, get(path)), 302)
	}
}
