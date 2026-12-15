package updates

import (
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func fixture(t *testing.T, name string) string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

func names(set []Package) []string {
	out := make([]string, len(set))
	for i, p := range set {
		out[i] = p.Name
	}
	return out
}

func find(t *testing.T, set []Package, name string) Package {
	t.Helper()
	for _, p := range set {
		if p.Name == name {
			return p
		}
	}
	t.Fatalf("%s is not in %v", name, names(set))
	return Package{}
}

// The simulation of an upgrade as a Debian 12 host printed it: 28 packages
// from the security archive, and one kept back.
func TestAptSecurityFromDebian12(t *testing.T) {
	out := fixture(t, "apt-simulate-upgrade-debian12.txt")
	set := AptSecurity(out)
	if len(set) != 28 {
		t.Fatalf("%d security updates: %v", len(set), names(set))
	}
	if p := find(t, set, "apache2"); p.Installed == "" || p.Candidate == "" || p.Installed == p.Candidate {
		t.Fatalf("apache2: %+v", p)
	}
	if p := find(t, set, "libc6"); p.Installed != "2.36-9+deb12u14" || p.Candidate != "2.36-9+deb12u15" {
		t.Fatalf("libc6: %+v", p)
	}
	if p := find(t, set, "bsdutils"); p.Installed != "1:2.38.1-5+deb12u3" || p.Candidate != "1:2.38.1-5+deb12u4" {
		t.Fatalf("bsdutils keeps its epoch: %+v", p)
	}
	for i := 1; i < len(set); i++ {
		if set[i-1].Name >= set[i].Name {
			t.Fatalf("not sorted: %v", names(set))
		}
	}
	if kept := AptKeptBack(out); !reflect.DeepEqual(kept, []string{"linux-image-cloud-amd64"}) {
		t.Fatalf("kept back: %v", kept)
	}
	// The same output is a plan that changes those 28 and nothing else.
	plan := AptPlan(out)
	want := map[string]string{}
	for _, p := range set {
		want[p.Name] = p.Candidate
	}
	if err := plan.Within(want, nil); err != nil || len(plan.Changed) != 28 {
		t.Fatalf("plan: %v, %d changed", err, len(plan.Changed))
	}
	delete(want, "libc6")
	if err := plan.Within(want, nil); !errors.Is(err, ErrOutside) {
		t.Fatalf("a package outside the set: %v", err)
	}
	want["libc6"] = "2.36-9+deb12u99"
	if err := plan.Within(want, nil); !errors.Is(err, ErrOutside) {
		t.Fatalf("another version than the listed one: %v", err)
	}
}

func TestAptLines(t *testing.T) {
	for _, tc := range []struct {
		line     string
		want     AptLine
		security bool
	}{
		{"Inst libc6 [2.36-9+deb12u14] (2.36-9+deb12u15 Debian-Security:12/oldstable-security [amd64])",
			AptLine{"Inst", "libc6", "2.36-9+deb12u14", "2.36-9+deb12u15", []string{"Debian-Security:12/oldstable-security"}}, true},
		{"Inst fixture [1.0-1] (1.0-2 Debian:12.12/oldstable, Debian-Security:12/oldstable-security [all]) []",
			AptLine{"Inst", "fixture", "1.0-1", "1.0-2", []string{"Debian:12.12/oldstable", "Debian-Security:12/oldstable-security"}}, true},
		{"Inst fixture [1.0-1] (1.0-2 Ubuntu:22.04/jammy-security [amd64])",
			AptLine{"Inst", "fixture", "1.0-1", "1.0-2", []string{"Ubuntu:22.04/jammy-security"}}, true},
		{"Inst fixture [1.0-1] (1.0-2 Ubuntu:22.04/jammy-updates [amd64])",
			AptLine{"Inst", "fixture", "1.0-1", "1.0-2", []string{"Ubuntu:22.04/jammy-updates"}}, false},
		{"Inst fixture [1.0-1] (1.0-2 Debian:12.12/oldstable [amd64])",
			AptLine{"Inst", "fixture", "1.0-1", "1.0-2", []string{"Debian:12.12/oldstable"}}, false},
		{"Inst fixture-new (1.1-1 Debian-Security:12/oldstable-security [amd64])",
			AptLine{"Inst", "fixture-new", "", "1.1-1", []string{"Debian-Security:12/oldstable-security"}}, true},
		{"Remv fixture-old [1.0-1]", AptLine{"Remv", "fixture-old", "1.0-1", "", nil}, false},
	} {
		got := ParseApt(tc.line)
		if len(got) != 1 || !reflect.DeepEqual(got[0], tc.want) || got[0].Security() != tc.security {
			t.Errorf("%s:\n got %+v", tc.line, got)
		}
	}
	if got := ParseApt("Conf libc6 (2.36-9+deb12u15 Debian-Security:12/oldstable-security [amd64])\nReading package lists...\n"); len(got) != 0 {
		t.Fatalf("lines that change nothing: %+v", got)
	}
	// A package that is not installed, and a name or version with a
	// character that is not Debian's, are not security updates.
	out := "Inst fixture-new (1.1-1 Debian-Security:12/stable-security [amd64])\n" +
		"Inst -oAPT::Evil=1 [1.0] (1.1 Debian-Security:12/stable-security [amd64])\n" +
		"Inst fixture [1.0] (1.1;reboot Debian-Security:12/stable-security [amd64])\n"
	if set := AptSecurity(out); len(set) != 0 {
		t.Fatalf("not updates: %+v", set)
	}
}

func TestAptPlanRefusesMore(t *testing.T) {
	plan := AptPlan(fixture(t, "apt-simulate-install-second.txt"))
	if !reflect.DeepEqual(plan.Removed, []string{"fixture-old"}) || len(plan.Installed) != 1 || plan.Installed[0].Name != "fixture-extra" || len(plan.Changed) != 1 {
		t.Fatalf("plan: %+v", plan)
	}
	want := map[string]string{"apache2": "2.4.72-1~deb12u1"}
	if err := plan.Within(want, nil); !errors.Is(err, ErrRemoves) {
		t.Fatalf("a removal: %v", err)
	}
	plan.Removed = nil
	if err := plan.Within(want, nil); !errors.Is(err, ErrInstalls) {
		t.Fatalf("a new package: %v", err)
	}
	plan.Installed = nil
	if err := plan.Within(want, nil); err != nil {
		t.Fatalf("the one listed package: %v", err)
	}
	if err := (Plan{}).Within(want, nil); !errors.Is(err, ErrNothing) {
		t.Fatalf("an empty plan: %v", err)
	}
	if err := (Plan{Unknown: []string{"x"}, Changed: plan.Changed}).Within(want, nil); !errors.Is(err, ErrUnknown) {
		t.Fatalf("an unread part: %v", err)
	}
}

func TestAptSourcesAndInstalled(t *testing.T) {
	sources := AptSources("apache2 apache2 2.4.71-1~deb12u1\nlibc6 glibc 2.36-9+deb12u14\nlibc-bin glibc 2.36-9+deb12u14\nbroken line\n$(x) y 1\n")
	set := WithSources([]Package{{Name: "apache2"}, {Name: "libc6"}, {Name: "libc6:i386"}, {Name: "unknown"}}, sources)
	if set[0].Source != "" || set[1].Source != "glibc" || set[2].Source != "glibc" || set[3].Source != "" {
		t.Fatalf("sources: %+v", set)
	}
	installed := AptInstalled("apache2 2.4.72-1~deb12u1\nlibc6:amd64 2.36-9+deb12u15\nlibfixture:amd64 1.0-1\nlibfixture:i386 1.0-2\n")
	if installed["apache2"] != "2.4.72-1~deb12u1" || installed["libc6"] != "2.36-9+deb12u15" || installed["libc6:amd64"] != "2.36-9+deb12u15" {
		t.Fatalf("installed: %v", installed)
	}
	if v, ok := installed["libfixture"]; ok {
		t.Fatalf("two versions of one name answered %q", v)
	}
}

func TestValidNames(t *testing.T) {
	for _, tc := range []struct {
		manager, s string
		name, ver  bool
	}{
		{Apt, "libc6", true, false},
		{Apt, "libstdc++6", true, false},
		{Apt, "libc6:i386", true, false},
		{Apt, "2.36-9+deb12u15", true, true},
		{Apt, "1:2.38.1-5+deb12u4", false, true},
		{Apt, "2.4.72-1~deb12u1", false, true},
		{Apt, "-y", false, false},
		{Apt, "--allow-unauthenticated", false, false},
		{Apt, "Apache2", false, false},
		{Apt, "a b", false, false},
		{Apt, "a;b", false, false},
		{Apt, "a/b", false, false},
		{Apt, "a=b", false, false},
		{Apt, "", false, false},
		{Apt, strings.Repeat("a", 200), false, false},
		{Dnf, "openssl-libs.x86_64", true, true},
		{Dnf, "1:3.0.7-28.el9_4", false, true},
		{Dnf, "2.4.57-11.el9_4.1", true, true},
		{Dnf, "1.0~rc1^git5-1.el9", false, true},
		{Dnf, "-y", false, false},
		{Dnf, "a b", false, false},
		{Dnf, "a$(b)", false, false},
		{"zypper", "libc6", false, false},
	} {
		if got := ValidName(tc.manager, tc.s); got != tc.name {
			t.Errorf("ValidName(%s, %q) = %v", tc.manager, tc.s, got)
		}
		if got := ValidVersion(tc.manager, tc.s); got != tc.ver {
			t.Errorf("ValidVersion(%s, %q) = %v", tc.manager, tc.s, got)
		}
	}
	for s, want := range map[string]bool{"CVE-2026-1111": true, "CVE-2026-123456": true, "CVE-2026-111": false, "cve-2026-1111": false,
		"CVE-2026-1111 ": false, "DSA-6012-1": false, "": false, "CVE-2026-1111\nCVE-2026-2222": false} {
		if ValidCVE(s) != want {
			t.Errorf("ValidCVE(%q) = %v", s, !want)
		}
	}
	if got := AddCVEs([]string{"CVE-2026-1111"}, "CVE-2026-1111", "bad", "CVE-2026-2222"); !reflect.DeepEqual(got, []string{"CVE-2026-1111", "CVE-2026-2222"}) {
		t.Fatalf("AddCVEs: %v", got)
	}
	var many []string
	for i := 0; i < 2*MaxCVEs; i++ {
		many = append(many, "CVE-2026-"+strings.Repeat("0", 3)+string(rune('0'+i/100))+string(rune('0'+i/10%10))+string(rune('0'+i%10)))
	}
	if got := AddCVEs(nil, many...); len(got) != MaxCVEs {
		t.Fatalf("AddCVEs kept %d ids", len(got))
	}
}

func TestHost(t *testing.T) {
	for _, tc := range []struct {
		name, text               string
		manager, distro, release string
	}{
		{"debian 12", "PRETTY_NAME=\"Debian GNU/Linux 12 (bookworm)\"\nID=debian\nVERSION_ID=\"12\"\nVERSION_CODENAME=bookworm\n", Apt, Debian, "bookworm"},
		{"ubuntu 22.04", "ID=ubuntu\nID_LIKE=debian\nVERSION_ID=\"22.04\"\nVERSION=\"22.04.5 LTS (Jammy Jellyfish)\"\nVERSION_CODENAME=jammy\n", Apt, Ubuntu, "jammy"},
		{"debian without a codename", "ID=debian\n", Apt, "", ""},
		{"a codename that is not one", "ID=debian\nVERSION_CODENAME=\"book worm\"\n", Apt, "", ""},
		{"almalinux 9", "ID=\"almalinux\"\nID_LIKE=\"rhel centos fedora\"\nVERSION_ID=\"9.4\"\n", Dnf, "", ""},
		{"rocky 9", "ID=\"rocky\"\nVERSION_ID=\"9.4\"\n", Dnf, "", ""},
		{"a derivative of debian", "ID=fixtureos\nID_LIKE=debian\nVERSION_CODENAME=one\n", Apt, "", ""},
		{"a derivative of rhel", "ID=fixtureos\nID_LIKE=\"rhel fedora\"\n", Dnf, "", ""},
		{"another distribution", "ID=alpine\nVERSION_ID=3.20\n", "", "", ""},
		{"nothing", "", "", "", ""},
	} {
		manager, distro, release := Host(tc.text)
		if manager != tc.manager || distro != tc.distro || release != tc.release {
			t.Errorf("%s: %q %q %q", tc.name, manager, distro, release)
		}
	}
}

// The dnf fixtures are written by hand in the format dnf 4 documents; they
// were not taken from a live host.
func TestDnfSecurity(t *testing.T) {
	set := DnfSecurity(fixture(t, "dnf-updateinfo-security.txt"))
	want := []string{"fixture-httpd.x86_64", "fixture-tls-libs.x86_64", "fixture-tls.x86_64", "kernel-core.x86_64"}
	if !reflect.DeepEqual(names(set), want) {
		t.Fatalf("packages: %v", names(set))
	}
	if p := find(t, set, "fixture-tls-libs.x86_64"); p.Candidate != "1:3.0.7-28.el9_4" || len(p.CVEs) != 0 {
		t.Fatalf("the newest build of two advisories: %+v", p)
	}
	withCVEs := DnfSecurity(fixture(t, "dnf-updateinfo-cves.txt"))
	if p := find(t, withCVEs, "fixture-tls-libs.x86_64"); p.Candidate != "1:3.0.7-28.el9_4" ||
		!reflect.DeepEqual(p.CVEs, []string{"CVE-2026-10001", "CVE-2026-10002", "CVE-2026-09990"}) {
		t.Fatalf("CVE ids: %+v", p)
	}
	installed := DnfInstalled("fixture-tls-libs.x86_64 1:3.0.7-25.el9_3\nfixture-httpd.x86_64 0:2.4.57-8.el9\n" +
		"kernel-core.x86_64 0:5.14.0-427.40.1.el9_4\nkernel-core.x86_64 0:5.14.0-427.35.1.el9_4\npackage fixture-none is not installed\n")
	if installed["fixture-tls-libs.x86_64"] != "1:3.0.7-25.el9_3" || installed["fixture-httpd.x86_64"] != "2.4.57-8.el9" {
		t.Fatalf("installed: %v", installed)
	}
	if _, ok := installed["kernel-core.x86_64"]; ok {
		t.Fatal("a package installed in two versions has one installed version")
	}
}

func TestNEVRA(t *testing.T) {
	for _, tc := range []struct{ nevra, name, version string }{
		{"fixture-tls-libs-1:3.0.7-28.el9_4.x86_64", "fixture-tls-libs.x86_64", "1:3.0.7-28.el9_4"},
		{"fixture-httpd-2.4.57-11.el9_4.1.x86_64", "fixture-httpd.x86_64", "2.4.57-11.el9_4.1"},
		{"fixture-tools-1.0-2.el9.noarch", "fixture-tools.noarch", "1.0-2.el9"},
	} {
		name, version, ok := SplitNEVRA(tc.nevra)
		if !ok || name != tc.name || version != tc.version {
			t.Errorf("SplitNEVRA(%s) = %q %q %v", tc.nevra, name, version, ok)
		}
		if back, ok := NEVRA(name, version); !ok || back != tc.nevra {
			t.Errorf("NEVRA(%s, %s) = %q %v", name, version, back, ok)
		}
	}
	for _, bad := range []string{"", "fixture", "fixture-1.0", "fixture.x86_64", "-y-1.0-1.x86_64", "fixture-1.0-1.x86 64", "fixture-1.0-1."} {
		if name, version, ok := SplitNEVRA(bad); ok {
			t.Errorf("SplitNEVRA(%q) = %q %q", bad, name, version)
		}
	}
	if _, ok := NEVRA("fixture", "1.0-1"); ok {
		t.Error("a name without an architecture made a build name")
	}
	if _, ok := NEVRA("fixture.x86_64", "1.0 1"); ok {
		t.Error("a version with a space made a build name")
	}
}

func TestDnfPlan(t *testing.T) {
	plan := DnfPlan(fixture(t, "dnf-upgrade-assumeno.txt"))
	want := map[string]string{"fixture-httpd.x86_64": "2.4.57-11.el9_4.1", "fixture-tls.x86_64": "1:3.0.7-28.el9_4", "fixture-tls-libs.x86_64": "1:3.0.7-28.el9_4"}
	if err := plan.Within(want, nil); err != nil || len(plan.Changed) != 3 {
		t.Fatalf("plan %+v: %v", plan, err)
	}
	second := DnfPlan(fixture(t, "dnf-upgrade-assumeno-second.txt"))
	if len(second.Installed) != 1 || second.Installed[0].Name != "fixture-httpd-filesystem-with-a-long-name.noarch" {
		t.Fatalf("a dependency on two lines: %+v", second)
	}
	if err := second.Within(want, nil); !errors.Is(err, ErrInstalls) {
		t.Fatalf("a new package: %v", err)
	}
	removing := DnfPlan("Removing:\n fixture-old  x86_64  1.0-1.el9  @baseos  1 k\nUpgrading:\n fixture-httpd  x86_64  2.4.57-11.el9_4.1  appstream  47 k\n\nTransaction Summary\n")
	if err := removing.Within(want, nil); !errors.Is(err, ErrRemoves) {
		t.Fatalf("a removal: %v", err)
	}
	other := DnfPlan("Enabling module streams:\n fixture  x86_64  1  appstream  1 k\n\nTransaction Summary\n")
	if err := other.Within(want, nil); !errors.Is(err, ErrUnknown) {
		t.Fatalf("a heading the parser does not know: %v", err)
	}
}

func TestDebCompare(t *testing.T) {
	for _, tc := range []struct {
		a, b string
		want int
	}{
		{"1.0", "1.0", 0},
		{"1.0", "1.1", -1},
		{"1.10", "1.9", 1},
		{"2.36-9+deb12u14", "2.36-9+deb12u15", -1},
		{"2.36-9+deb12u9", "2.36-9+deb12u10", -1},
		{"2.4.72-1~deb12u1", "2.4.72-1", -1},
		{"2.4.72-1~deb12u1", "2.4.72-1~deb13u1", -1},
		{"1.0~rc1", "1.0", -1},
		{"1.0~rc1", "1.0~rc2", -1},
		{"1.0~~", "1.0~", -1},
		{"1.0~", "1.0", -1},
		{"1.0", "1.0+b1", -1},
		{"1:1.0", "2.0", 1},
		{"1:2.38.1-5+deb12u3", "1:2.38.1-5+deb12u4", -1},
		{"0:1.0", "1.0", 0},
		{"2:1.0", "10:0.1", -1},
		{"1.0-1", "1.0-1.1", -1},
		{"1.0-1", "1.0", 1},
		{"1.0a", "1.0+", -1},
		{"1.0a", "1.0", 1},
		{"1.0.1", "1.0a", 1},
		{"1.2.3-1ubuntu4.19", "1.2.3-1ubuntu4.20", -1},
		{"1.0-1+b2", "1.0-1+b10", -1},
		{"007", "7", 0},
		{"1.0-1-2", "1.0-2-1", -1},
	} {
		if got := DebCompare(tc.a, tc.b); got != tc.want {
			t.Errorf("DebCompare(%q, %q) = %d, want %d", tc.a, tc.b, got, tc.want)
		}
		if got := DebCompare(tc.b, tc.a); got != -tc.want {
			t.Errorf("DebCompare(%q, %q) = %d, want %d", tc.b, tc.a, got, -tc.want)
		}
	}
}

func TestDebianAdvisories(t *testing.T) {
	var a Advisories
	if err := a.Add(fixture(t, "debian-dsa-list.txt")); err != nil {
		t.Fatal(err)
	}
	if err := a.Add(fixture(t, "debian-dla-list.txt")); err != nil {
		t.Fatal(err)
	}
	if a.Count() != 5 {
		t.Fatalf("%d advisories", a.Count())
	}
	for _, tc := range []struct {
		name                                  string
		release, source, installed, candidate string
		want                                  []string
	}{
		{"the advisory that names the candidate", "bookworm", "apache2", "2.4.71-1~deb12u1", "2.4.72-1~deb12u1", []string{"CVE-2026-1111", "CVE-2026-2222"}},
		{"two advisories between installed and candidate", "bookworm", "apache2", "2.4.70-1~deb12u1", "2.4.72-1~deb12u1", []string{"CVE-2026-1111", "CVE-2026-2222", "CVE-2026-0101"}},
		{"a candidate above the fixed version", "bookworm", "glibc", "2.36-9+deb12u14", "2.36-9+deb12u16", []string{"CVE-2026-3333"}},
		{"a fix that is already installed", "bookworm", "glibc", "2.36-9+deb12u15", "2.36-9+deb12u16", nil},
		{"a candidate below the fixed version", "bookworm", "glibc", "2.36-9+deb12u13", "2.36-9+deb12u14", nil},
		{"another release", "trixie", "apache2", "2.4.71-1~deb13u1", "2.4.72-1~deb13u1", []string{"CVE-2026-1111", "CVE-2026-2222"}},
		{"a release the advisory does not name", "trixie", "glibc", "2.36-9+deb12u14", "2.36-9+deb12u15", nil},
		{"another source package", "bookworm", "apache2-bin", "2.4.71-1~deb12u1", "2.4.72-1~deb12u1", nil},
		{"an id that is not one is left out", "bookworm", "util-linux", "2.38.1-5+deb12u3", "2.38.1-5+deb12u4", []string{"CVE-2026-0202"}},
		{"the long-term support list", "bookworm", "dbus", "1.14.10-1~deb12u1", "1.14.10-1~deb12u2", []string{"CVE-2026-4444"}},
	} {
		if got := a.CVEs(tc.release, tc.source, tc.installed, tc.candidate); !reflect.DeepEqual(got, tc.want) {
			t.Errorf("%s: %v", tc.name, got)
		}
	}
	for _, text := range []string{"", "<html><body>Sign in</body></html>", "{\"message\":\"404 Not Found\"}"} {
		var b Advisories
		if err := b.Add(text); !errors.Is(err, ErrFormat) {
			t.Errorf("%q was taken for an advisory list: %v", text, err)
		}
	}
	var none *Advisories
	if none.CVEs("bookworm", "apache2", "1", "2") != nil || none.Count() != 0 {
		t.Error("no list answered")
	}
}

// The notices fixture is written by hand in the shape the Ubuntu security
// API documents; it was not taken from the live service.
func TestUbuntuFixes(t *testing.T) {
	data := []byte(fixture(t, "ubuntu-notices.json"))
	fixes, err := UbuntuFixes(data, "jammy", "apache2")
	if err != nil || len(fixes) != 2 {
		t.Fatalf("fixes %+v: %v", fixes, err)
	}
	if got := FixedCVEs(fixes, "2.4.52-1ubuntu4.19", "2.4.52-1ubuntu4.20"); !reflect.DeepEqual(got, []string{"CVE-2026-1111", "CVE-2026-2222"}) {
		t.Fatalf("the newest notice: %v", got)
	}
	if got := FixedCVEs(fixes, "2.4.52-1ubuntu4.18", "2.4.52-1ubuntu4.20"); len(got) != 3 {
		t.Fatalf("both notices: %v", got)
	}
	if got := FixedCVEs(fixes, "2.4.52-1ubuntu4.20", "2.4.52-1ubuntu4.21"); got != nil {
		t.Fatalf("fixes that are installed: %v", got)
	}
	// A binary package name and another release match nothing.
	if fixes, err := UbuntuFixes(data, "jammy", "apache2-bin"); err != nil || len(fixes) != 0 {
		t.Fatalf("a binary package: %+v %v", fixes, err)
	}
	if fixes, err := UbuntuFixes(data, "focal", "apache2"); err != nil || len(fixes) != 0 {
		t.Fatalf("another release: %+v %v", fixes, err)
	}
	for _, bad := range []string{"", "<html>", "[]", "{}", `{"error": "rate limited"}`} {
		if _, err := UbuntuFixes([]byte(bad), "jammy", "apache2"); !errors.Is(err, ErrFormat) {
			t.Errorf("%q was taken for a reply: %v", bad, err)
		}
	}
	if fixes, err := UbuntuFixes([]byte(`{"notices": []}`), "jammy", "apache2"); err != nil || len(fixes) != 0 {
		t.Fatalf("a reply with no notice: %+v %v", fixes, err)
	}
}

func TestKEV(t *testing.T) {
	ids, err := KEV([]byte(fixture(t, "kev.json")))
	if err != nil || len(ids) != 2 || !ids["CVE-2026-1111"] || !ids["CVE-2026-10001"] {
		t.Fatalf("ids %v: %v", ids, err)
	}
	for _, bad := range []string{"", "<html>", "{}", `{"vulnerabilities": []}`, `{"vulnerabilities": [{"cveID": "x"}]}`} {
		if _, err := KEV([]byte(bad)); !errors.Is(err, ErrFormat) {
			t.Errorf("%q was taken for the list: %v", bad, err)
		}
	}
}

func TestRestartLists(t *testing.T) {
	units, kernel := Needrestart("NEEDRESTART-VER: 3.6\nNEEDRESTART-KCUR: 6.1.0-28-amd64\nNEEDRESTART-KEXP: 6.1.0-31-amd64\nNEEDRESTART-KSTA: 3\n" +
		"NEEDRESTART-SVC: apache2.service\nNEEDRESTART-SVC: dbus.service\n")
	if !kernel || !reflect.DeepEqual(units, []string{"apache2.service", "dbus.service"}) {
		t.Fatalf("needrestart: %v %v", units, kernel)
	}
	if units, kernel := Needrestart("NEEDRESTART-KSTA: 1\n"); kernel || units != nil {
		t.Fatalf("a current kernel: %v %v", units, kernel)
	}
	if got := NeedsRestartingServices("fixture-httpd.service\nfixture-db.service\n\n"); !reflect.DeepEqual(got, []string{"fixture-httpd.service", "fixture-db.service"}) {
		t.Fatalf("needs-restarting -s: %v", got)
	}
	if reboot, known := NeedsRestartingReboot("Core libraries or services have been updated since boot-up:\n  * glibc\n\nReboot is required to fully utilize these updates.\n"); !reboot || !known {
		t.Fatal("a required reboot was not read")
	}
	if reboot, known := NeedsRestartingReboot("No core libraries or services have been updated since boot-up.\nReboot should not be necessary.\n"); reboot || !known {
		t.Fatal("no reboot was not read")
	}
	if _, known := NeedsRestartingReboot(""); known {
		t.Fatal("no output said something")
	}
}

func TestInWindow(t *testing.T) {
	for _, tc := range []struct {
		hour, start, hours int
		want               bool
	}{
		{3, 3, 2, true}, {4, 3, 2, true}, {5, 3, 2, false}, {2, 3, 2, false},
		{23, 23, 2, true}, {0, 23, 2, true}, {1, 23, 2, false}, {22, 23, 2, false},
		{12, 0, 24, true}, {12, 13, 24, true}, {0, 0, 1, true}, {1, 0, 1, false},
		{3, 3, 0, false}, {24, 3, 2, false}, {3, 24, 2, false},
	} {
		if got := InWindow(tc.hour, tc.start, tc.hours); got != tc.want {
			t.Errorf("InWindow(%d, %d, %d) = %v", tc.hour, tc.start, tc.hours, got)
		}
	}
}

func TestNamesAndKey(t *testing.T) {
	set := []Package{{Name: "apache2", Candidate: "2"}, {Name: "libc6", Candidate: "3"}, {Name: "util-linux", Candidate: "4"}}
	if got := Names(set, 100); got != "apache2, libc6, util-linux" {
		t.Fatalf("all names: %q", got)
	}
	if got := Names(set, 24); got != "apache2 and 2 more" {
		t.Fatalf("names within a bound: %q", got)
	}
	if got := Names(set, 4); got != "3 packages" {
		t.Fatalf("no room for a name: %q", got)
	}
	for max := 0; max < 60; max++ {
		if got := Names(set, max); len(got) > max && got != "3 packages" {
			t.Fatalf("Names(%d) is %d bytes: %q", max, len(got), got)
		}
	}
	other := []Package{set[2], set[0], set[1]}
	if Key(set) != Key(other) {
		t.Fatal("the key depends on the order")
	}
	other[0].Candidate = "5"
	if Key(set) == Key(other) {
		t.Fatal("another candidate has the same key")
	}
}

// An upgrade that brings a new package is taken when the new package comes
// from a security archive, and the plan is held to exactly that package at
// exactly that version.
func TestNewPackagesFromTheSecurityArchive(t *testing.T) {
	const sec = "Debian-Security:12/stable-security [amd64])"
	out := "The following NEW packages will be installed:\n  fixture-image-6.1.0-28\nThe following packages will be upgraded:\n  fixture-image\n" +
		"Inst fixture-image-6.1.0-28 (6.1.119-1 " + sec + "\n" +
		"Inst fixture-image [6.1.115-1] (6.1.119-1 " + sec + "\n" +
		"Conf fixture-image-6.1.0-28 (6.1.119-1 " + sec + "\nConf fixture-image (6.1.119-1 " + sec + "\n"
	set, ok := AptSecurityNew(out)
	if !ok || len(set) != 2 || set[0].Name != "fixture-image" || set[0].Installed != "6.1.115-1" ||
		set[1].Name != "fixture-image-6.1.0-28" || set[1].Installed != "" || set[1].Candidate != "6.1.119-1" {
		t.Fatalf("set %+v, ok %v", set, ok)
	}
	fresh := Fresh(set)
	if len(fresh) != 1 || !fresh["fixture-image-6.1.0-28"] {
		t.Fatalf("fresh %v", fresh)
	}
	// A new package from another archive: the whole reading is not taken.
	other := strings.Replace(out, "Inst fixture-image-6.1.0-28 (6.1.119-1 "+sec, "Inst fixture-image-6.1.0-28 (6.1.119-1 Debian:12.9/stable [amd64])", 1)
	if _, ok := AptSecurityNew(other); ok {
		t.Fatal("a new package from another archive was taken")
	}

	want := map[string]string{"fixture-image": "6.1.119-1", "fixture-image-6.1.0-28": "6.1.119-1"}
	plan := AptPlan(out)
	if err := plan.Within(want, fresh); err != nil {
		t.Fatalf("the listed set: %v", err)
	}
	if err := plan.Within(want, nil); !errors.Is(err, ErrInstalls) {
		t.Fatalf("a new package nobody named as new: %v", err)
	}
	if err := plan.Within(map[string]string{"fixture-image": "6.1.119-1", "fixture-image-6.1.0-28": "6.1.120-1"}, fresh); !errors.Is(err, ErrInstalls) {
		t.Fatalf("another version: %v", err)
	}
	extra := AptPlan(out + "Inst fixture-extra (1.0-1 " + sec + "\n")
	if err := extra.Within(want, fresh); !errors.Is(err, ErrInstalls) {
		t.Fatalf("one more new package: %v", err)
	}
	gone := AptPlan(out + "Remv fixture-old [1.0-1]\n")
	if err := gone.Within(want, fresh); !errors.Is(err, ErrRemoves) {
		t.Fatalf("a removal: %v", err)
	}

	// dnf keeps a bounded number of builds of a package it installs beside
	// the others: the oldest build of the same package goes, nothing else.
	dnf := DnfPlan("Installing:\n fixture-kernel  x86_64  5.14.0-427.42.1.el9_4  baseos  5 M\nRemoving:\n fixture-kernel  x86_64  5.14.0-427.31.1.el9_4  @baseos  20 M\n\nTransaction Summary\n")
	wantDnf := map[string]string{"fixture-kernel.x86_64": "5.14.0-427.42.1.el9_4"}
	if err := dnf.Within(wantDnf, map[string]bool{"fixture-kernel.x86_64": true}); err != nil {
		t.Fatalf("an older build of the same package: %v", err)
	}
	if err := dnf.Within(wantDnf, nil); !errors.Is(err, ErrInstalls) {
		t.Fatalf("not named as new: %v", err)
	}
}

func TestSignedKernelHasTheKernelsSource(t *testing.T) {
	set := WithSources([]Package{{Name: "fixture-image-amd64"}, {Name: "fixture-tool"}, {Name: "fixture-lib:i386"}},
		map[string]string{"fixture-image-amd64": "linux-signed-amd64", "fixture-tool": "fixture-tool", "fixture-lib": "fixture-src"})
	if set[0].Source != "linux" || set[1].Source != "" || set[2].Source != "fixture-src" {
		t.Fatalf("sources: %+v", set)
	}
}
