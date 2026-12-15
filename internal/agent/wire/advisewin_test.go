package wire_test

import (
	"bytes"
	"errors"
	"testing"

	"web-edge-agent/internal/agent/wire"
)

func windowsAdvise() wire.Advise {
	return wire.Advise{ID: 9, Distro: "windows", Packages: []wire.AdvisePackage{
		{Name: "KB9900101", Installed: "10.0.20348.2801", Candidate: "201"},
		{Name: "KB9900102", Installed: "3", Candidate: "3"},
	}}
}

// A question about a Windows host names KB articles, the build of Windows
// and revision numbers, and nothing else.
func TestAdviseWindows(t *testing.T) {
	line, err := wire.EncodeAdvise(windowsAdvise())
	if err != nil {
		t.Fatal(err)
	}
	m, err := wire.DecodeFromAgent(bytes.TrimSpace(line))
	a, ok := m.(wire.Advise)
	if err != nil || !ok || a.Distro != "windows" || len(a.Packages) != 2 || a.Packages[0].Name != "KB9900101" {
		t.Fatalf("advise: %+v, %v", m, err)
	}
	for name, change := range map[string]func(*wire.Advise){
		"a release":                   func(a *wire.Advise) { a.Release = "server" },
		"a name that is not a KB":     func(a *wire.Advise) { a.Packages[0].Name = "apache2" },
		"an update id for a name":     func(a *wire.Advise) { a.Packages[0].Name = "a1b2c3d4-0001-4000-8000-00000000a001" },
		"a KB in lower case":          func(a *wire.Advise) { a.Packages[1].Name = "kb9900102" },
		"a revision that is a word":   func(a *wire.Advise) { a.Packages[0].Candidate = "latest" },
		"a build that is a version":   func(a *wire.Advise) { a.Packages[0].Installed = "2.4.71-1~deb12u1" },
		"a build of three numbers":    func(a *wire.Advise) { a.Packages[0].Installed = "10.0.20348" },
		"something that is not a CVE": func(a *wire.Advise) { a.Packages[0].CVEs = []string{"KB9900101"} },
	} {
		a := windowsAdvise()
		change(&a)
		if _, err := wire.EncodeAdvise(a); !errors.Is(err, wire.ErrDropped) {
			t.Errorf("%s: %v", name, err)
		}
	}
	// The other distributions do not take a KB article's form for theirs.
	other := windowsAdvise()
	other.Distro = "winnt"
	if _, err := wire.EncodeAdvise(other); !errors.Is(err, wire.ErrDropped) {
		t.Fatalf("an unknown distribution: %v", err)
	}
}
