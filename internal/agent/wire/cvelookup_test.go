package wire_test

import (
	"bytes"
	"errors"
	"fmt"
	"strings"
	"testing"

	"web-edge-agent/internal/agent/wire"
)

func cveLookup() wire.CVELookup {
	return wire.CVELookup{ID: 9, Classes: []string{"CWE-22", "CWE-23"}, Products: []wire.LookupProduct{
		{Vendor: "apache", Name: "http_server", Version: "2.4.71"},
		{Vendor: "nodejs", Name: "node.js", Version: "18.19.0"},
	}}
}

func cveLooked() wire.CVELooked {
	return wire.CVELooked{ID: 9, KEV: true, Products: []wire.LookedProduct{
		{Looked: true, CVEs: []wire.LookedCVE{{ID: "CVE-2026-1111", CWE: "CWE-22", Exploited: true}, {ID: "CVE-2026-2222", CWE: "CWE-23"}}},
		{},
	}}
}

func TestCVELookupRoundTrip(t *testing.T) {
	line, err := wire.EncodeCVELookup(cveLookup())
	if err != nil {
		t.Fatal(err)
	}
	m, err := wire.DecodeFromAgent(bytes.TrimSpace(line))
	q, ok := m.(wire.CVELookup)
	if err != nil || !ok || q.ID != 9 || len(q.Classes) != 2 || len(q.Products) != 2 || q.Products[1].Name != "node.js" {
		t.Fatalf("cvelookup: %+v, %v", m, err)
	}
	if _, err := wire.DecodeFromNotifier(bytes.TrimSpace(line)); !errors.Is(err, wire.ErrDropped) {
		t.Fatalf("the agent took a question for an answer: %v", err)
	}
	// A question cannot carry a member the schema does not have, such as a
	// site or a path.
	for _, extra := range []string{`"site":"fixture-site",`, `"path":"/fixture",`, `"source":"203.0.113.7",`} {
		with := strings.Replace(string(line), `"classes"`, extra+`"classes"`, 1)
		if _, err := wire.DecodeFromAgent([]byte(strings.TrimSpace(with))); !errors.Is(err, wire.ErrDropped) {
			t.Fatalf("a question with %s: %v", extra, err)
		}
	}

	line, err = wire.EncodeCVELooked(cveLooked())
	if err != nil {
		t.Fatal(err)
	}
	m, err = wire.DecodeFromNotifier(bytes.TrimSpace(line))
	r, ok := m.(wire.CVELooked)
	if err != nil || !ok || !r.KEV || len(r.Products) != 2 || !r.Products[0].CVEs[0].Exploited || r.Products[1].Looked {
		t.Fatalf("cvelooked: %+v, %v", m, err)
	}
	if _, err := wire.DecodeFromAgent(bytes.TrimSpace(line)); !errors.Is(err, wire.ErrDropped) {
		t.Fatalf("the notifier took an answer for a question: %v", err)
	}
	named := strings.Replace(string(line), `{"looked":true,`, `{"name":"fixture-extra","looked":true,`, 1)
	if named == string(line) {
		t.Fatal("the answer was not changed")
	}
	if _, err := wire.DecodeFromNotifier([]byte(strings.TrimSpace(named))); !errors.Is(err, wire.ErrDropped) {
		t.Fatalf("an answer that names a product: %v", err)
	}
}

// Every token of a question is checked: a weakness id, a vendor, a product
// name and a version, and nothing that is not one of them.
func TestCVELookupTokens(t *testing.T) {
	bad := map[string]func(*wire.CVELookup){
		"no id":               func(q *wire.CVELookup) { q.ID = 0 },
		"no class":            func(q *wire.CVELookup) { q.Classes = nil },
		"no product":          func(q *wire.CVELookup) { q.Products = nil },
		"a class twice":       func(q *wire.CVELookup) { q.Classes = []string{"CWE-22", "CWE-22"} },
		"a rule for a class":  func(q *wire.CVELookup) { q.Classes[0] = "traversal.short-name" },
		"a CVE for a class":   func(q *wire.CVELookup) { q.Classes[0] = "CVE-2026-1111" },
		"a path for a name":   func(q *wire.CVELookup) { q.Products[0].Name = "/srv/fixture" },
		"a host for a vendor": func(q *wire.CVELookup) { q.Products[0].Vendor = "host.example" + strings.Repeat("x", 48) },
		"an upper-case name":  func(q *wire.CVELookup) { q.Products[0].Name = "HTTP_Server" },
		"a wildcard":          func(q *wire.CVELookup) { q.Products[0].Name = "*" },
		"a colon":             func(q *wire.CVELookup) { q.Products[0].Vendor = "apache:http" },
		"no vendor":           func(q *wire.CVELookup) { q.Products[0].Vendor = "" },
		"a package version":   func(q *wire.CVELookup) { q.Products[0].Version = "2.4.71-1~deb12u1" },
		"an address":          func(q *wire.CVELookup) { q.Products[0].Version = "203.0.113.7:443" },
		"a query":             func(q *wire.CVELookup) { q.Products[0].Version = "1.0&x=1" },
		"a space":             func(q *wire.CVELookup) { q.Products[0].Version = "1.0 1" },
		"too many products": func(q *wire.CVELookup) {
			for len(q.Products) <= wire.MaxLookupProducts {
				q.Products = append(q.Products, q.Products[0])
			}
		},
	}
	for name, change := range bad {
		q := cveLookup()
		change(&q)
		if _, err := wire.EncodeCVELookup(q); !errors.Is(err, wire.ErrDropped) {
			t.Errorf("%s: %v", name, err)
		}
	}
	worse := map[string]func(*wire.CVELooked){
		"an id that is none":                func(r *wire.CVELooked) { r.Products[0].CVEs[0].ID = "CVE-1" },
		"a weakness id that is none":        func(r *wire.CVELooked) { r.Products[0].CVEs[0].CWE = "sqli" },
		"exploited without the list":        func(r *wire.CVELooked) { r.KEV = false },
		"an id for a product not looked up": func(r *wire.CVELooked) { r.Products[0].Looked = false },
		"an id twice":                       func(r *wire.CVELooked) { r.Products[0].CVEs[1].ID = r.Products[0].CVEs[0].ID },
		"no product":                        func(r *wire.CVELooked) { r.Products = nil },
		"too many ids": func(r *wire.CVELooked) {
			for len(r.Products[1].CVEs) <= wire.MaxLookedCVEs {
				r.Products[1].Looked = true
				r.Products[1].CVEs = append(r.Products[1].CVEs, wire.LookedCVE{ID: fmt.Sprintf("CVE-2026-1%04d", len(r.Products[1].CVEs)), CWE: "CWE-22"})
			}
		},
	}
	for name, change := range worse {
		r := cveLooked()
		change(&r)
		if _, err := wire.EncodeCVELooked(r); !errors.Is(err, wire.ErrDropped) {
			t.Errorf("%s: %v", name, err)
		}
	}
}
