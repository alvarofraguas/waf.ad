package frontdoor

import (
	"bufio"
	"strings"
	"testing"
)

// S-69: a host or origin entry is stored in the form the front door looks
// up, so an entry written with a port, a trailing dot, capitals, a scheme or
// in another script matches; and a port that is not the web's own is part
// of what is compared.
func TestFromPackNormalizesHostEntries(t *testing.T) {
	p := fixturePack(t)
	al := p.Site.Allowlists
	al["site-hosts"] = []string{"WWW.Fixture.Example.", "shop.fixture.example:8443", "[::1]:443", "bücher.fixture.example"}
	al["cors-origins"] = []string{"https://partner.fixture.example", "api.fixture.example:8443", "*.unreadable.example"}
	al["redirect"] = []string{"https://login.fixture.example/", "Pay.Fixture.Example:8443"}
	al["script-hosts"] = []string{"https://cdn.fixture.example", "cdn2.fixture.example:8443"}
	cfg, err := FromPack(p)
	if err != nil {
		t.Fatal(err)
	}

	// The Host of a request is matched by name, whatever port it carries.
	for _, host := range []string{"www.fixture.example", "WWW.fixture.example.:8080", "shop.fixture.example:8443", "shop.fixture.example",
		"[::1]", "[::1]:8443", "xn--bcher-kva.fixture.example"} {
		req, err := ReadRequest(bufio.NewReader(strings.NewReader("GET / HTTP/1.1\r\nHost: "+host+"\r\n\r\n")), Limits{Hosts: cfg.Hosts, MaxBody: 1 << 20})
		if err != nil || req == nil {
			t.Errorf("Host %q was refused: %v", host, err)
		}
	}
	if _, err := ReadRequest(bufio.NewReader(strings.NewReader("GET / HTTP/1.1\r\nHost: other.example\r\n\r\n")), Limits{Hosts: cfg.Hosts, MaxBody: 1 << 20}); err == nil {
		t.Error("another site's Host was accepted")
	}

	for _, host := range []string{"cdn.fixture.example", "cdn2.fixture.example"} {
		if !cfg.ScriptHosts[host] {
			t.Errorf("script host %q is not listed: %v", host, cfg.ScriptHosts)
		}
	}

	// The request below reached the site as www.fixture.example:8080.
	req := &Request{Method: "POST", Host: "www.fixture.example:8080"}
	for _, c := range []struct {
		location string
		want     string // the host reported, "" when the redirect is the site's or listed
	}{
		{"/next", ""},
		{"https://www.fixture.example/next", ""},
		{"http://www.fixture.example:80/next", ""},
		{"https://www.fixture.example:8080/next", ""}, // the port the request came to
		{"https://shop.fixture.example:8443/", ""},    // a listed port of the site
		{"https://shop.fixture.example/", ""},
		{"https://login.fixture.example/", ""},
		{"https://LOGIN.fixture.example.:443/", ""},
		{"https://pay.fixture.example:8443/", ""},
		{"https://www.fixture.example:9000/", "www.fixture.example:9000"}, // another port of the site's name
		{"https://shop.fixture.example:9000/", "shop.fixture.example:9000"},
		{"https://login.fixture.example:9000/", "login.fixture.example:9000"},
		{"https://pay.fixture.example/", "pay.fixture.example"}, // listed with port 8443 only
		{"https://elsewhere.example/", "elsewhere.example"},
	} {
		if got := redirectHost(cfg, req, c.location); got != c.want {
			t.Errorf("redirect to %q: reported %q, want %q", c.location, got, c.want)
		}
	}

	for _, c := range []struct {
		origin string
		want   string
	}{
		{"https://www.fixture.example", ""},
		{"http://www.fixture.example:8080", ""},
		{"https://partner.fixture.example", ""},
		{"https://PARTNER.fixture.example:443", ""},
		{"https://api.fixture.example:8443", ""},
		{"https://www.fixture.example:9000", "www.fixture.example:9000"},
		{"https://partner.fixture.example:9000", "partner.fixture.example:9000"},
		{"https://api.fixture.example", "api.fixture.example"},
		{"https://x.unreadable.example", "x.unreadable.example"},
		{"https://elsewhere.example", "elsewhere.example"},
	} {
		req.Headers = []Header{{Name: "Origin", Value: c.origin}}
		if got := foreignOrigin(cfg, req); got != c.want {
			t.Errorf("request from %q: reported %q, want %q", c.origin, got, c.want)
		}
		// The same origins, allowed by the web server in a response.
		resp := &Response{Status: 200, Headers: []Header{{Name: "Access-Control-Allow-Origin", Value: c.origin}}}
		reported := ""
		for _, f := range checkResponseHeaders(cfg, req, resp) {
			if f.Rule == RuleCORS {
				reported = f.Detail
			}
		}
		if reported != c.want {
			t.Errorf("response allowing %q: reported %q, want %q", c.origin, reported, c.want)
		}
	}
}
