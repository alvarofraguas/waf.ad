package wire_test

import (
	"bytes"
	"errors"
	"fmt"
	"strings"
	"testing"

	"web-edge-agent/internal/agent/wire"
)

func advise() wire.Advise {
	return wire.Advise{ID: 7, Distro: "debian", Release: "bookworm", Packages: []wire.AdvisePackage{
		{Name: "apache2", Installed: "2.4.71-1~deb12u1", Candidate: "2.4.72-1~deb12u1"},
		{Name: "glibc", Installed: "2.36-9+deb12u14", Candidate: "2.36-9+deb12u15"},
	}}
}

func advised() wire.Advised {
	return wire.Advised{ID: 7, KEV: true, KEVAt: 1797000000, Packages: []wire.AdvisedPackage{
		{Looked: true, CVEs: []string{"CVE-2026-1111", "CVE-2026-2222"}, Exploited: []string{"CVE-2026-1111"}},
		{},
	}}
}

func TestAdviseRoundTrip(t *testing.T) {
	line, err := wire.EncodeAdvise(advise())
	if err != nil {
		t.Fatal(err)
	}
	m, err := wire.DecodeFromAgent(bytes.TrimSpace(line))
	a, ok := m.(wire.Advise)
	if err != nil || !ok || a.ID != 7 || a.Release != "bookworm" || len(a.Packages) != 2 || a.Packages[1].Name != "glibc" {
		t.Fatalf("advise: %+v, %v", m, err)
	}
	if _, err := wire.DecodeFromNotifier(bytes.TrimSpace(line)); !errors.Is(err, wire.ErrDropped) {
		t.Fatalf("the agent took a question for an answer: %v", err)
	}
	line, err = wire.EncodeAdvised(advised())
	if err != nil {
		t.Fatal(err)
	}
	m, err = wire.DecodeFromNotifier(bytes.TrimSpace(line))
	r, ok := m.(wire.Advised)
	if err != nil || !ok || !r.KEV || len(r.Packages) != 2 || r.Packages[0].Exploited[0] != "CVE-2026-1111" || r.Packages[1].Looked {
		t.Fatalf("advised: %+v, %v", m, err)
	}
	if _, err := wire.DecodeFromAgent(bytes.TrimSpace(line)); !errors.Is(err, wire.ErrDropped) {
		t.Fatalf("the notifier took an answer for a question: %v", err)
	}
	// An answer cannot carry a member the schema does not have, such as
	// the name of a package.
	named := strings.Replace(string(line), `{"looked":true,`, `{"name":"fixture-extra","looked":true,`, 1)
	if named == string(line) {
		t.Fatal("the answer was not changed")
	}
	if _, err := wire.DecodeFromNotifier([]byte(strings.TrimSpace(named))); !errors.Is(err, wire.ErrDropped) {
		t.Fatalf("an answer that names a package: %v", err)
	}
	// A host whose package manager gives the ids names no distribution.
	own := wire.Advise{ID: 8, Packages: []wire.AdvisePackage{{Name: "fixture-tls.x86_64", Installed: "1:3.0.7-25.el9_3", Candidate: "1:3.0.7-28.el9_4", CVEs: []string{"CVE-2026-10001"}}}}
	if _, err := wire.EncodeAdvise(own); err != nil {
		t.Fatal(err)
	}
}

func TestAdviseRefused(t *testing.T) {
	many := func(n int) []wire.AdvisePackage {
		out := make([]wire.AdvisePackage, n)
		for i := range out {
			out[i] = wire.AdvisePackage{Name: fmt.Sprintf("fixture-%d", i), Installed: "1.0-1", Candidate: "1.0-2"}
		}
		return out
	}
	cves := func(n int) []string {
		out := make([]string, n)
		for i := range out {
			out[i] = fmt.Sprintf("CVE-2026-%05d", i)
		}
		return out
	}
	for name, change := range map[string]func(*wire.Advise){
		"no id":                          func(a *wire.Advise) { a.ID = 0 },
		"no package":                     func(a *wire.Advise) { a.Packages = nil },
		"too many packages":              func(a *wire.Advise) { a.Packages = many(wire.MaxAdvisePackages + 1) },
		"an unknown distribution":        func(a *wire.Advise) { a.Distro = "fixtureos" },
		"a distribution with no release": func(a *wire.Advise) { a.Release = "" },
		"a release with no distribution": func(a *wire.Advise) { a.Distro = "" },
		"a release that is a path":       func(a *wire.Advise) { a.Release = "../bookworm" },
		"a name that is an option":       func(a *wire.Advise) { a.Packages[0].Name = "-o" },
		"a name with a space":            func(a *wire.Advise) { a.Packages[0].Name = "apache2 extra" },
		"a name with a slash":            func(a *wire.Advise) { a.Packages[0].Name = "srv/site" },
		"a host name for a version":      func(a *wire.Advise) { a.Packages[0].Installed = "web01.example.test/x" },
		"no candidate":                   func(a *wire.Advise) { a.Packages[0].Candidate = "" },
		"an id that is not a CVE id":     func(a *wire.Advise) { a.Packages[0].CVEs = []string{"DSA-6012-1"} },
		"an id twice":                    func(a *wire.Advise) { a.Packages[0].CVEs = []string{"CVE-2026-1111", "CVE-2026-1111"} },
		"too many ids":                   func(a *wire.Advise) { a.Packages[0].CVEs = cves(wire.MaxAdviseCVEs + 1) },
	} {
		a := advise()
		change(&a)
		if _, err := wire.EncodeAdvise(a); !errors.Is(err, wire.ErrDropped) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if _, err := wire.EncodeAdvise(wire.Advise{ID: 1, Distro: "ubuntu", Release: "jammy", Packages: many(wire.MaxAdvisePackages)}); err != nil {
		t.Errorf("the most packages one question holds: %v", err)
	}
	for name, change := range map[string]func(*wire.Advised){
		"no id":                              func(a *wire.Advised) { a.ID = 0 },
		"no entry":                           func(a *wire.Advised) { a.Packages = nil },
		"too many entries":                   func(a *wire.Advised) { a.Packages = make([]wire.AdvisedPackage, wire.MaxAdvisePackages+1) },
		"an id that is not a CVE id":         func(a *wire.Advised) { a.Packages[0].CVEs[0] = "apt-get install fixture" },
		"an exploited id that is not listed": func(a *wire.Advised) { a.Packages[0].Exploited = []string{"CVE-2026-9999"} },
		"an exploited id without the list":   func(a *wire.Advised) { a.KEV, a.KEVAt = false, 0 },
		"a time without the list": func(a *wire.Advised) {
			a.KEV = false
			a.Packages[0].Exploited = nil
		},
		"ids of a package that was not looked up": func(a *wire.Advised) { a.Packages[0].Looked = false },
		"too many ids for one package":            func(a *wire.Advised) { a.Packages[0].CVEs, a.Packages[0].Exploited = cves(wire.MaxAdviseCVEs+1), nil },
		"too many ids in all": func(a *wire.Advised) {
			a.Packages = make([]wire.AdvisedPackage, wire.MaxAdvisedCVEs/wire.MaxAdviseCVEs+1)
			for i := range a.Packages {
				a.Packages[i] = wire.AdvisedPackage{Looked: true, CVEs: cves(wire.MaxAdviseCVEs)}
			}
		},
	} {
		a := advised()
		change(&a)
		if _, err := wire.EncodeAdvised(a); !errors.Is(err, wire.ErrDropped) {
			t.Errorf("%s: %v", name, err)
		}
	}
}
