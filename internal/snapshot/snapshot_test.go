package snapshot

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"web-edge-agent/internal/pack"
)

func open(t *testing.T, name string) *os.File {
	t.Helper()
	f, err := os.Open(filepath.Join("testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { f.Close() })
	return f
}

func inventory(t *testing.T, name, installer string) Inventory {
	t.Helper()
	inv, err := ParseInventory(open(t, name), installer, "")
	if err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	if inv.Host == "" {
		inv.Host = strings.TrimSuffix(name, filepath.Ext(name))
	}
	return inv
}

func kev(t *testing.T, name string) []KEVEntry {
	t.Helper()
	entries, err := ParseKEV(open(t, name))
	if err != nil {
		t.Fatal(err)
	}
	return entries
}

func debianBuild(t *testing.T, only []string, files ...string) File {
	t.Helper()
	o := Options{Distro: Distro{Family: "debian", Release: "bookworm", Installer: Apt}, KEV: kev(t, "kev.json"), Only: only}
	for _, f := range files {
		o.Inventories = append(o.Inventories, inventory(t, f, Apt))
	}
	fixes, err := ParseDebianTracker(open(t, "debian.json"), "bookworm", nil)
	if err != nil {
		t.Fatal(err)
	}
	o.Fixes = fixes
	out, err := Build(o)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func packLines(f File) []pack.SnapshotLine {
	var out []pack.SnapshotLine
	for _, l := range f.Lines {
		out = append(out, l.PackLine())
	}
	return out
}

// Debian 12 nginx, php and mariadb: one line per installed package with a
// newer fixed version, the KEV-listed ones first.
func TestDebianBookwormSnapshot(t *testing.T) {
	out := debianBuild(t, nil, "web-01.dpkg", "web-02.dpkg")
	want := []pack.SnapshotLine{
		{Product: "nginx", Package: "nginx", FixedVersion: "1.22.1-9+deb12u2", Installer: "apt"},
		{Product: "nginx", Package: "nginx-common", FixedVersion: "1.22.1-9+deb12u2", Installer: "apt"},
		{Product: "mariadb", Package: "mariadb-server", FixedVersion: "1:10.11.6-0+deb12u1", Installer: "apt"},
		{Product: "php8.2", Package: "php8.2-cli", FixedVersion: "8.2.18-1~deb12u1", Installer: "apt"},
		{Product: "php8.2", Package: "php8.2-fpm", FixedVersion: "8.2.18-1~deb12u1", Installer: "apt"},
	}
	if got := packLines(out); !reflect.DeepEqual(got, want) {
		t.Fatalf("lines:\n got %+v\nwant %+v", got, want)
	}
	nginx := out.Lines[0]
	if !nginx.KEV || !reflect.DeepEqual(nginx.KEVCVEs, []string{"CVE-2023-44487"}) ||
		!reflect.DeepEqual(nginx.CVEs, []string{"CVE-2023-44487", "CVE-2099-0003"}) {
		t.Errorf("nginx line is not flagged from the KEV catalog: %+v", nginx)
	}
	// web-02 already has the fixed nginx; only web-01 is named.
	if !reflect.DeepEqual(nginx.Hosts, []HostVersion{{Host: "web-01", Installed: "1.22.1-9"}}) {
		t.Errorf("nginx hosts: %+v", nginx.Hosts)
	}
	if out.Lines[2].KEV || len(out.Lines[2].Hosts) != 2 {
		t.Errorf("mariadb-server line: %+v", out.Lines[2])
	}
	for i, l := range out.Lines {
		if i > 0 && l.KEV && !out.Lines[i-1].KEV {
			t.Errorf("a KEV line follows one that is not: %+v", out.Lines)
		}
	}
}

// Every fixed version in the output is a string the feed carries. Nothing is
// composed.
func TestNoInventedVersion(t *testing.T) {
	feed, err := os.ReadFile(filepath.Join("testdata", "debian.json"))
	if err != nil {
		t.Fatal(err)
	}
	for _, l := range debianBuild(t, nil, "web-01.dpkg", "web-02.dpkg").Lines {
		if !bytes.Contains(feed, []byte(`"fixed_version": "`+l.FixedVersion+`"`)) {
			t.Errorf("%s: fixed version %s is not in the feed", l.Package, l.FixedVersion)
		}
	}
}

// An advisory without a fixed version gives no line. When the CVE is in the
// KEV catalog the operator is told, and there is still no line.
func TestNoFixedVersionNoLine(t *testing.T) {
	out := debianBuild(t, nil, "web-01.dpkg")
	for _, l := range out.Lines {
		if l.Package == "apache2" {
			t.Errorf("apache2 has only an open advisory and must have no line: %+v", l)
		}
		for _, id := range l.CVEs {
			if id == "CVE-2009-4487" || id == "CVE-2099-0002" || id == "CVE-2099-0004" || id == "CVE-2024-4577" {
				t.Errorf("%s names %s, which has no fixed version for this release", l.Package, id)
			}
		}
		if l.Package == "libssl3" {
			t.Errorf("libssl3 is newer than the fixed version and must have no line")
		}
	}
	want := []Unfixed{{Package: "mariadb-server", CVE: "CVE-2099-0002", Hosts: []string{"web-01"}}}
	if !reflect.DeepEqual(out.KEVWithoutFix, want) {
		t.Errorf("kev_without_fix: got %+v, want %+v", out.KEVWithoutFix, want)
	}
}

// A binary rebuilt on its own (+b1) has a version the tracker does not give.
// The tool says so and writes no line for it.
func TestBinaryVersionNotInFeed(t *testing.T) {
	out := debianBuild(t, nil, "web-01.dpkg")
	for _, l := range out.Lines {
		if l.Package == "libnginx-mod-http-geoip" {
			t.Fatalf("a line was written with a version the feed does not give: %+v", l)
		}
	}
	// One note per CVE the package is behind on.
	if len(out.Notes) != 2 {
		t.Fatalf("notes: %q", out.Notes)
	}
	for _, n := range out.Notes {
		if !strings.Contains(n, "libnginx-mod-http-geoip 1.22.1-9+b1") || !strings.Contains(n, "no line was written") {
			t.Errorf("note: %q", n)
		}
	}
}

func TestOnlyNamedPackages(t *testing.T) {
	out := debianBuild(t, []string{"nginx", "php8.2-fpm"}, "web-01.dpkg")
	if len(out.Lines) != 2 || out.Lines[0].Package != "nginx" || out.Lines[1].Package != "php8.2-fpm" {
		t.Errorf("lines: %+v", packLines(out))
	}
}

func TestDpkgListing(t *testing.T) {
	inv := inventory(t, "web-03.dpkg-l", Apt)
	want := []Installed{{Package: "nginx", Version: "1.22.1-9", Arch: "amd64"}, {Package: "mariadb", Version: "1:10.11.4-1", Arch: "all"}}
	if !reflect.DeepEqual(inv.Packages, want) || inv.HasSource {
		t.Fatalf("packages: %+v", inv.Packages)
	}
	out := debianBuild(t, nil, "web-03.dpkg-l")
	if len(out.Lines) != 2 || len(out.Notes) != 1 || !strings.Contains(out.Notes[0], "no source package columns") {
		t.Errorf("lines %+v notes %q", packLines(out), out.Notes)
	}
}

func TestDebianTrackerFilter(t *testing.T) {
	fixes, err := ParseDebianTracker(open(t, "debian.json"), "bookworm", func(s string) bool { return s == "nginx" })
	if err != nil {
		t.Fatal(err)
	}
	// CVE-2099-0004 is "not affected" and is dropped; the open one is kept unfixed.
	if len(fixes) != 3 {
		t.Fatalf("fixes: %+v", fixes)
	}
	for _, f := range fixes {
		if f.Package != "nginx" || !f.BySource || (f.CVE == "CVE-2009-4487") != (f.Fixed == "") {
			t.Errorf("fix: %+v", f)
		}
	}
	if _, err := ParseDebianTracker(strings.NewReader(`[]`), "bookworm", nil); err == nil {
		t.Error("a tracker file that is not an object was accepted")
	}
}

func TestUbuntuSnapshot(t *testing.T) {
	for _, feed := range []string{"usn-db.json", "usn-notices.json"} {
		fixes, err := ParseUSN(open(t, feed), "jammy")
		if err != nil {
			t.Fatal(err)
		}
		out, err := Build(Options{Distro: Distro{Family: "ubuntu", Release: "jammy", Installer: Apt},
			Inventories: []Inventory{inventory(t, "ubuntu-01.dpkg", Apt)}, Fixes: fixes, KEV: kev(t, "kev.json")})
		if err != nil {
			t.Fatal(err)
		}
		want := []pack.SnapshotLine{{Product: "nginx", Package: "nginx-core", FixedVersion: "1.18.0-6ubuntu14.4", Installer: "apt"}}
		if got := packLines(out); !reflect.DeepEqual(got, want) || !out.Lines[0].KEV || out.Lines[0].Advisories[0] != "USN-9001-1" {
			t.Errorf("%s: got %+v", feed, out.Lines)
		}
	}
}

// S-34: a fix for a package of a module stream carries its release as
// "<n>.module+el9.2.0+<build>+<hash>" (Red Hat) or ".module_el9..." (Rocky).
// It is a build for el9 and is kept; a build for el8 or el90 is not.
func TestCSAFModuleStreamBuilds(t *testing.T) {
	doc := `{
  "document": {"tracking": {"id": "RHSA-2099:0002"}},
  "product_tree": {"branches": [{"branches": [
    {"product": {"product_id": "a", "product_identification_helper": {"purl": "pkg:rpm/redhat/nodejs@18.19.0-1.module%2Bel9.3.0%2B21000%2Babcdef12?arch=x86_64&epoch=1"}}},
    {"product": {"product_id": "b", "product_identification_helper": {"purl": "pkg:rpm/rocky/php-fpm@8.1.27-1.module_el9.3.0%2B49%2B1a2b3c4d?arch=x86_64"}}},
    {"product": {"product_id": "c", "product_identification_helper": {"purl": "pkg:rpm/redhat/nodejs@18.19.0-1.module%2Bel8.9.0%2B21000%2Babcdef12?arch=x86_64"}}},
    {"product": {"product_id": "d", "product_identification_helper": {"purl": "pkg:rpm/redhat/nodejs@18.19.0-1.module%2Bel90.1.0%2B1%2Babc?arch=x86_64"}}},
    {"product": {"product_id": "e", "product_identification_helper": {"purl": "pkg:rpm/redhat/nginx@1.20.1-14.el9_2.1?arch=x86_64"}}}
  ]}]},
  "vulnerabilities": [{"cve": "CVE-2099-0101", "product_status": {"fixed": ["a", "b", "c", "d", "e"]}}]
}`
	fixes, err := ParseCSAF(strings.NewReader(doc), "9")
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, f := range fixes {
		got = append(got, f.Package+" "+f.Fixed)
	}
	want := []string{
		"nodejs 1:18.19.0-1.module+el9.3.0+21000+abcdef12",
		"php-fpm 8.1.27-1.module_el9.3.0+49+1a2b3c4d",
		"nginx 1.20.1-14.el9_2.1",
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("fixes:\n got %q\nwant %q", got, want)
	}
}

func TestRockySnapshot(t *testing.T) {
	fixes, err := ParseCSAF(open(t, "csaf/rhsa-fixture-0001.json"), "9")
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range fixes {
		if f.Arch == "src" || strings.Contains(f.Fixed, ".el8") {
			t.Errorf("a source rpm or a build for another release was kept: %+v", f)
		}
	}
	out, err := Build(Options{Distro: Distro{Family: "rhel", Release: "9", Installer: Dnf},
		Inventories: []Inventory{inventory(t, "rocky-01.rpm", Dnf), inventory(t, "rocky-02.rpm-qa", Dnf)}, Fixes: fixes, KEV: kev(t, "kev.json")})
	if err != nil {
		t.Fatal(err)
	}
	// The agent reads rpm's VERSION-RELEASE, so the line has no epoch.
	want := []pack.SnapshotLine{
		{Product: "nginx", Package: "nginx", FixedVersion: "1.20.1-14.el9_2.1", Installer: "dnf"},
		{Product: "nginx-filesystem", Package: "nginx-filesystem", FixedVersion: "1.20.1-14.el9_2.1", Installer: "dnf"},
		{Product: "php-fpm", Package: "php-fpm", FixedVersion: "8.0.30-1.el9_2", Installer: "dnf"},
	}
	if got := packLines(out); !reflect.DeepEqual(got, want) {
		t.Fatalf("lines:\n got %+v\nwant %+v", got, want)
	}
	if !out.Lines[0].KEV || !out.Lines[1].KEV || out.Lines[2].KEV {
		t.Errorf("KEV flags: %+v", out.Lines)
	}
	if h := out.Lines[0].Hosts; len(h) != 1 || h[0] != (HostVersion{Host: "rocky-01", Installed: "1:1.20.1-14.el9"}) {
		t.Errorf("nginx hosts: %+v", h)
	}
	if h := out.Lines[2].Hosts; len(h) != 1 || h[0].Host != "rocky-02" {
		t.Errorf("php-fpm hosts: %+v", h)
	}
}

func TestParseDistro(t *testing.T) {
	for in, want := range map[string]Distro{
		"debian:12":       {Family: "debian", Release: "bookworm", Installer: Apt},
		"Debian:bookworm": {Family: "debian", Release: "bookworm", Installer: Apt},
		"ubuntu:22.04":    {Family: "ubuntu", Release: "jammy", Installer: Apt},
		"rocky:9.4":       {Family: "rhel", Release: "9", Installer: Dnf},
		"rhel:9":          {Family: "rhel", Release: "9", Installer: Dnf},
	} {
		if got, err := ParseDistro(in); err != nil || got != want {
			t.Errorf("ParseDistro(%q) = %+v, %v", in, got, err)
		}
	}
	for _, in := range []string{"", "debian", "windows:2022", "rocky:nine"} {
		if _, err := ParseDistro(in); err == nil {
			t.Errorf("ParseDistro(%q) was accepted", in)
		}
	}
}

func drafts(t *testing.T, withAdvisory bool) []Draft {
	t.Helper()
	o := DraftOptions{Previous: kev(t, "kev-prev.json"), Advisory: map[string]string{}}
	if withAdvisory {
		text, err := os.ReadFile(filepath.Join("testdata", "advisories", "CVE-2099-0001.txt"))
		if err != nil {
			t.Fatal(err)
		}
		o.Advisory["CVE-2099-0001"] = string(text)
	}
	return Drafts(kev(t, "kev.json"), o)
}

// One draft per new KEV entry for a web-facing product, with patterns built
// only from strings the advisory text carries.
func TestVirtualPatchDraft(t *testing.T) {
	ds := drafts(t, true)
	if len(ds) != 1 || ds[0].CVE != "CVE-2099-0001" {
		t.Fatalf("drafts: %+v", ds)
	}
	d := ds[0]
	if !d.Draft || d.Review != ReviewNotice || d.ReviewedBy != "" {
		t.Errorf("the draft is not marked for review: %+v", d)
	}
	wantInd := []Indicator{
		{Kind: "path", Text: "/wp-content/plugins/example-gallery/upload.php"},
		{Kind: "file", Text: "export.php"},
		{Kind: "parameter", Text: "file_name"},
		{Kind: "parameter", Text: "albumId"},
	}
	if !reflect.DeepEqual(d.Indicators, wantInd) {
		t.Fatalf("indicators:\n got %+v\nwant %+v", d.Indicators, wantInd)
	}
	type pat struct{ id, where, match string }
	want := []pat{
		{"vpatch.cve-2099-0001.1", "path", "/wp-content/plugins/example-gallery/upload.php"},
		{"vpatch.cve-2099-0001.2", "path", "export.php"},
		{"vpatch.cve-2099-0001.3", "query", "file_name="},
		{"vpatch.cve-2099-0001.4", "body", "file_name="},
		{"vpatch.cve-2099-0001.5", "query", "albumId="},
		{"vpatch.cve-2099-0001.6", "body", "albumId="},
	}
	var got []pat
	for _, p := range d.Patterns {
		got = append(got, pat{p.ID, p.Where, string(p.Match)})
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("patterns:\n got %+v\nwant %+v", got, want)
	}
	text, _ := os.ReadFile(filepath.Join("testdata", "advisories", "CVE-2099-0001.txt"))
	for _, ind := range d.Indicators {
		if !bytes.Contains(text, []byte(ind.Text)) {
			t.Errorf("indicator %q is not in the advisory text", ind.Text)
		}
	}
}

func TestDraftSelection(t *testing.T) {
	// Without a previous catalog the PHP entry is new too. Its text has no
	// indicator, so its draft has no pattern: none is made up.
	all := Drafts(kev(t, "kev.json"), DraftOptions{})
	if len(all) != 2 || all[0].CVE != "CVE-2024-4577" || len(all[0].Patterns) != 0 || len(all[0].Indicators) != 0 {
		t.Fatalf("drafts: %+v", all)
	}
	// HTTP/2 (IETF) and the database server are not web-facing products here.
	for _, d := range all {
		if d.CVE == "CVE-2023-44487" || d.CVE == "CVE-2099-0002" {
			t.Errorf("draft for %s", d.CVE)
		}
	}
	if got := Drafts(kev(t, "kev.json"), DraftOptions{Since: "2025-01-01"}); len(got) != 1 || got[0].CVE != "CVE-2099-0001" {
		t.Errorf("-since: %+v", got)
	}
	if got := Drafts(kev(t, "kev.json"), DraftOptions{Since: "2099-01-01", Products: []string{"example database server"}}); len(got) != 2 {
		t.Errorf("extra product word: %+v", got)
	}
	// The KEV entry alone still yields the path from its description, and
	// never the path of a reference link.
	alone := drafts(t, false)
	if len(alone) != 1 || len(alone[0].Patterns) != 1 || string(alone[0].Patterns[0].Match) != "/wp-content/plugins/example-gallery/upload.php" {
		t.Errorf("drafts from the KEV text alone: %+v", alone)
	}
}

func TestIndicators(t *testing.T) {
	for text, want := range map[string][]Indicator{
		"See https://example.org/a/b/details.php and http://example.org/x/y.jsp for more.":        nil,
		"Affects HTTP/2 and TCP/IP stacks, and/or a crafted parameter. Uses ASP.NET and Node.js.": nil,
		"The request parameter is not checked. A malicious parameter may be sent.":                nil,
		"Requests to /manager/html (and '/x') reach admin.jsp.":                                   {{"path", "/manager/html"}, {"file", "admin.jsp"}},
		"the parameter named `redirect` and the 'lang' query parameter":                           {{"parameter", "redirect"}, {"parameter", "lang"}},
	} {
		if got := Indicators(text); !reflect.DeepEqual(got, want) {
			t.Errorf("Indicators(%q) = %+v, want %+v", text, got, want)
		}
	}
}

func webFacingEntry(vendor, product string) bool {
	return webFacing(KEVEntry{Vendor: vendor, Product: product}, WebProducts)
}

func TestWebFacing(t *testing.T) {
	if !webFacingEntry("Apache", "Tomcat") || !webFacingEntry("Microsoft", "Internet Information Services (IIS)") || !webFacingEntry("PHP Group", "PHP") {
		t.Error("a web server product was not recognized")
	}
	if webFacingEntry("Cisco", "IOS XE Diisplay") || webFacingEntry("Apple", "iOS") || webFacingEntry("Example", "Graphplot") {
		t.Error("a product word matched inside another word")
	}
}

func core(t *testing.T) pack.RulePart {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("..", "..", "packs", "rules", "core.json"))
	if err != nil {
		t.Fatal(err)
	}
	var r pack.RulePart
	if err := json.Unmarshal(data, &r); err != nil {
		t.Fatal(err)
	}
	return r
}

func TestMerge(t *testing.T) {
	rule := core(t)
	rule.Snapshot = []pack.SnapshotLine{
		{Product: "nginx", Package: "nginx", FixedVersion: "1.22.1-9+deb12u1", Installer: "apt"},
		{Product: "redis", Package: "redis-server", FixedVersion: "5:7.0.15-1~deb12u1", Installer: "apt"},
	}
	snap := debianBuild(t, nil, "web-01.dpkg")
	out, err := Merge(rule, snap, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(out.Patterns) != len(rule.Patterns) || len(out.Snapshot) != 1+len(snap.Lines) {
		t.Fatalf("patterns %d, snapshot %+v", len(out.Patterns), out.Snapshot)
	}
	// The older nginx line is replaced, the unrelated one is kept.
	if out.Snapshot[0].Package != "redis-server" || out.Snapshot[1] != snap.Lines[0].PackLine() {
		t.Errorf("snapshot: %+v", out.Snapshot)
	}

	// The output is what packsign reads: no unknown field, no sequence, no expiry.
	data, err := json.Marshal(out)
	if err != nil {
		t.Fatal(err)
	}
	var back pack.RulePart
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&back); err != nil || back.Sequence != 0 || !back.Expires.IsZero() {
		t.Fatalf("the merged rule part does not read back as an unsigned part: %v", err)
	}

	signed := rule
	signed.Sequence = 3
	if _, err := Merge(signed, snap, nil); err == nil {
		t.Error("a rule part with a sequence number was accepted")
	}
	if _, err := Merge(rule, File{Format: "other"}, nil); err == nil {
		t.Error("a snapshot file of another format was accepted")
	}
}

func TestMergeTakesOnlyReviewedDrafts(t *testing.T) {
	rule, snap := core(t), debianBuild(t, nil, "web-01.dpkg")
	d := drafts(t, true)[0]
	if _, err := Merge(rule, snap, []Draft{d}); err == nil || !strings.Contains(err.Error(), "still a draft") {
		t.Fatalf("an unreviewed draft was merged: %v", err)
	}
	d.Draft = false
	if _, err := Merge(rule, snap, []Draft{d}); err == nil {
		t.Fatal("a draft with no reviewer was merged")
	}
	d.ReviewedBy = "operator"
	out, err := Merge(rule, snap, []Draft{d})
	if err != nil {
		t.Fatal(err)
	}
	if got := len(out.Patterns) - len(rule.Patterns); got != len(d.Patterns) {
		t.Errorf("%d patterns were added, want %d", got, len(d.Patterns))
	}
	d.Patterns[0].ID = "sqli.union-select-query"
	if _, err := Merge(rule, snap, []Draft{d}); err == nil {
		t.Error("a reviewed file could replace a pattern outside vpatch.<cve>.")
	}
}

// A draft file is not a rule part: the strict reader packsign uses refuses it.
func TestDraftIsNotARulePart(t *testing.T) {
	data, err := json.Marshal(drafts(t, true)[0])
	if err != nil {
		t.Fatal(err)
	}
	var r pack.RulePart
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&r); err == nil {
		t.Fatal("a draft decodes as a rule part and could be signed by mistake")
	}
}

type fixtureTransport struct {
	body   string
	status int
	asked  []string
}

func (f *fixtureTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	f.asked = append(f.asked, req.URL.String())
	return &http.Response{StatusCode: f.status, Status: http.StatusText(f.status), Body: io.NopCloser(strings.NewReader(f.body)), Header: http.Header{}, Request: req}, nil
}

// Fetch is tested against a recorded body. No socket is opened.
func TestFetch(t *testing.T) {
	dest := filepath.Join(t.TempDir(), "kev.json")
	tr := &fixtureTransport{body: `{"vulnerabilities":[]}`, status: 200}
	client := &http.Client{Transport: tr}
	if err := Fetch(context.Background(), client, KEVURL, dest); err != nil {
		t.Fatal(err)
	}
	if got, _ := os.ReadFile(dest); string(got) != tr.body || len(tr.asked) != 1 || tr.asked[0] != KEVURL {
		t.Errorf("saved %q after asking %v", got, tr.asked)
	}
	if err := Fetch(context.Background(), client, "http://feeds.example/kev.json", dest); err == nil {
		t.Error("a feed address without TLS was accepted")
	}
	tr.status = 404
	if err := Fetch(context.Background(), client, KEVURL, dest); err == nil {
		t.Error("a 404 was saved as a feed")
	}
	if got, _ := os.ReadFile(dest); string(got) != tr.body {
		t.Error("a failed download replaced the earlier copy")
	}
	if left, _ := filepath.Glob(filepath.Join(filepath.Dir(dest), ".packsnap-feed-*")); len(left) != 0 {
		t.Errorf("temporary files were left behind: %v", left)
	}
}
