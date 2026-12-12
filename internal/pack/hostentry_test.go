package pack

import (
	"strconv"
	"strings"
	"testing"
)

func TestHostEntry(t *testing.T) {
	for _, c := range []struct {
		entry      string
		scheme     bool
		name, port string
	}{
		{"www.fixture.example", false, "www.fixture.example", ""},
		{"WWW.Fixture.Example.", false, "www.fixture.example", ""},
		{"www.fixture.example:8443", false, "www.fixture.example", "8443"},
		{"www.fixture.example:08443", false, "www.fixture.example", "8443"},
		{"www.fixture.example:443", false, "www.fixture.example", ""},
		{"www.fixture.example:80", false, "www.fixture.example", ""},
		{"[::1]", false, "[::1]", ""},
		{"[::1]:443", false, "[::1]", ""},
		{"[::1]:8443", false, "[::1]", "8443"},
		{"web_fixture-01", false, "web_fixture-01", ""},
		{"https://partner.fixture.example", true, "partner.fixture.example", ""},
		{"HTTPS://Partner.Fixture.Example/", true, "partner.fixture.example", ""},
		{"http://partner.fixture.example:8080", true, "partner.fixture.example", "8080"},
		{"partner.fixture.example:8080", true, "partner.fixture.example", "8080"},
		// A name in another script is stored in the form a browser sends.
		{"bücher.fixture.example", false, "xn--bcher-kva.fixture.example", ""},
		{"BÜCHER.fixture.example:8443", true, "xn--bcher-kva.fixture.example", "8443"},
		{"例え.fixture.example", false, "xn--r8jz45g.fixture.example", ""},
		{"xn--bcher-kva.fixture.example", false, "xn--bcher-kva.fixture.example", ""},
	} {
		name, port, err := HostEntry(c.entry, c.scheme)
		if err != nil || name != c.name || port != c.port {
			t.Errorf("HostEntry(%q, %v) = %q, %q, %v; want %q, %q", c.entry, c.scheme, name, port, err, c.name, c.port)
		}
	}
	for _, c := range []struct {
		entry  string
		scheme bool
	}{
		{"", false},
		{"bad host/", false},
		{"www.fixture.example:", false},
		{"www.fixture.example:0", false},
		{"www.fixture.example:65536", false},
		{"www.fixture.example:http", false},
		{"[::1", false},
		{"[::1]x", false},
		{"*.fixture.example", true},
		{"https://partner.fixture.example", false},     // a site host is a name, not an origin
		{"https://partner.fixture.example/path", true}, // an origin has no path
		{"https://user@partner.fixture.example", true}, // nor a user
		{"https://partner.fixture.example?x=1", true},  // nor a query
		{"ftp://partner.fixture.example", true},        // not a web origin
		{"https://", true},
		{"é.fixture.example", false}, // a combining mark: write the xn-- form
		{"ａ.fixture.example", false},  // a compatibility letter
		{strings.Repeat("a", 254), false},
	} {
		if name, port, err := HostEntry(c.entry, c.scheme); err == nil {
			t.Errorf("HostEntry(%q, %v) = %q, %q; want a refusal", c.entry, c.scheme, name, port)
		}
	}
}

// S-69: an entry of a host or origin list that the front door cannot bring
// to the form it looks up is a problem, named with its list.
func TestValidateHostAndOriginEntries(t *testing.T) {
	good := siteJSON(t, `{"host": "web-fixture-01", "allowlists": {
		"site-hosts": ["www.fixture.example:8443", "Fixture.Example.", "[::1]:443", "bücher.fixture.example"],
		"cors-origins": ["https://partner.fixture.example", "partner.fixture.example:8443"],
		"redirect": ["https://login.fixture.example/", "pay.fixture.example"],
		"script-hosts": ["https://cdn.fixture.example", "cdn2.fixture.example:8443"]}}`)
	if got := Validate(good, RulePart{}); len(got) != 0 {
		t.Fatalf("good entries were refused: %v", got)
	}
	for list, entry := range map[string]string{
		"site-hosts":   "https://www.fixture.example",
		"cors-origins": "https://partner.fixture.example/app",
		"redirect":     "*.fixture.example",
		"script-hosts": "cdn.fixture.example:99999",
	} {
		site := siteJSON(t, `{"host": "web-fixture-01", "allowlists": {"`+list+`": ["`+entry+`"]}}`)
		got := Validate(site, RulePart{})
		if len(got) != 1 || got[0].Key != "allowlists."+list || !strings.Contains(got[0].Reason, entry) {
			t.Errorf("%s %q: got %v", list, entry, got)
		}
	}
	if got := Validate(siteJSON(t, `{"host": "web fixture"}`), RulePart{}); len(got) != 1 || got[0].Key != "host" {
		t.Errorf("host: got %v", got)
	}
}

// S-70: a request path is decoded, split at / and \, loses ";parameters"
// and has its dot segments resolved before a template is compared with it,
// so a template that holds any of those matches no request.
func TestValidateRefusesTemplatesThatCannotMatch(t *testing.T) {
	const units = `"unit_map": {"fixture-site": ["fixture.service"]}`
	for _, template := range []string{"/a/./b", "/a/../b", "/a/b;x", "/a%20b", "/a/%2e%2e/b", `/a\\b`, "/a/;x/b"} {
		for key, site := range map[string]string{
			"path_marks." + template:                  `"path_marks": {"` + template + `": ["admin"]}`,
			"bindings." + template + "/{id}":          `"bindings": {"` + template + `/{id}": "account"}`,
			"allowlists.forbidden-fields:" + template: `"allowlists": {"forbidden-fields:` + template + `": ["role"]}`,
		} {
			key = strings.ReplaceAll(key, `\\`, `\`)
			got := Validate(siteJSON(t, `{"host": "web-fixture-01", `+units+`, `+site+`}`), fixtureRule)
			found := false
			for _, p := range got {
				if p.Key == key && strings.Contains(p.Reason, "matches no request") && strings.Contains(p.Reason, strings.TrimSuffix(strconv.Quote(strings.ReplaceAll(template, `\\`, `\`)), `"`)) {
					found = true
				}
			}
			if !found {
				t.Errorf("%s: want a problem naming the template; got %v", key, got)
			}
		}
	}
	// What a request path can hold is still a template.
	for _, template := range []string{"/a/b", "/a/{id}/b", "/a/*", "/file.txt", "/a b", "/100%", "/a/.well-known/x", "/a/..b"} {
		site := siteJSON(t, `{"host": "web-fixture-01", "path_marks": {"`+template+`": ["admin"]}}`)
		if got := Validate(site, fixtureRule); len(got) != 0 {
			t.Errorf("%s was refused: %v", template, got)
		}
	}
}
