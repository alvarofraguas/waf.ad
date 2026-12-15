package updates

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

// testdata/windows-update-scan.json was written by hand in the shape the
// agent's scan script prints, from the documentation of the Windows Update
// Agent interface. The update ids, the KB numbers and the titles are made
// up. It was not captured from a host.
func windowsFixture(t *testing.T) string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("testdata", "windows-update-scan.json"))
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

// Of what Windows Update offers, the security updates are kept: an update
// filed under the security classification, or one that carries a rating.
// A driver, a preview, an optional update, a feature upgrade, a definition
// update, an update that waits for the restart, one that may ask a
// question, and one the agent cannot name are left to Windows. An update
// that names no product is kept.
func TestWindowsScanKeepsSecurityUpdates(t *testing.T) {
	scan, err := ParseWindowsScan(windowsFixture(t))
	if err != nil {
		t.Fatal(err)
	}
	if scan.Build != "10.0.20348.2801" || scan.Reboot {
		t.Fatalf("scan: %+v", scan)
	}
	var got []string
	for _, u := range scan.Updates {
		got = append(got, u.KBs[0])
	}
	if want := []string{"KB9900101", "KB9900102", "KB9900103", "KB9900111"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("kept %v, want %v", got, want)
	}
	if scan.Others != 7 || scan.Unread != 3 {
		t.Fatalf("others %d, unread %d", scan.Others, scan.Unread)
	}
	first := scan.Updates[0]
	if first.ID != "a1b2c3d4-0001-4000-8000-00000000a001" || first.Revision != 201 || first.Severity != "Critical" || !first.Reboot || !first.Uninstallable || len(first.Products) != 1 {
		t.Fatalf("the first update: %+v", first)
	}
	if scan.Updates[1].Uninstallable || scan.Updates[2].Reboot {
		t.Fatalf("updates: %+v", scan.Updates)
	}

	// The case keeps the id and the revision for the install, and shows
	// and asks about the KB article.
	set := scan.Packages()
	want := Package{Name: "a1b2c3d4-0001-4000-8000-00000000a001", Source: "KB9900101", Label: "KB9900101", Installed: "10.0.20348.2801", Candidate: "201"}
	if len(set) != 4 || !reflect.DeepEqual(set[0], want) {
		t.Fatalf("packages: %+v", set)
	}
	for _, p := range set {
		if !ValidName(WUA, p.Name) || !ValidVersion(WUA, p.Candidate) || !ValidKB(p.Source) {
			t.Fatalf("a package that does not pass its own check: %+v", p)
		}
	}
	if got := Names(set, 96); got != "KB9900101, KB9900102, KB9900103, KB9900111" {
		t.Fatalf("names: %q", got)
	}
}

// A document that is not of the fixed shape is not used at all.
func TestWindowsScanShapeIsFixed(t *testing.T) {
	const one = `{"id":"a1b2c3d4-0001-4000-8000-00000000a001","revision":2,"title":"t (KB9900101)","kbs":["9900101"],"severity":"Low","classes":[],"products":["p"],"type":1,"hidden":false,"browse_only":false,"action":1,"reboot":0,"user_input":false,"pending_reboot":false,"uninstallable":false}`
	good := `{"v":1,"build":"10.0.20348.1","reboot_required":true,"updates":[` + one + `]}`
	if scan, err := ParseWindowsScan(good); err != nil || len(scan.Updates) != 1 || !scan.Reboot {
		t.Fatalf("the plain document: %+v, %v", scan, err)
	}
	for name, out := range map[string]string{
		"empty":                     "",
		"text":                      "Exception calling Search",
		"another version":           strings.Replace(good, `"v":1`, `"v":2`, 1),
		"a field more":              strings.Replace(good, `"v":1`, `"v":1,"run":"x"`, 1),
		"a field more in an update": strings.Replace(good, `"hidden":false`, `"hidden":false,"command":"x"`, 1),
		"text after it":             good + "\n{}",
		"a list":                    "[" + good + "]",
		"a wrong type":              strings.Replace(good, `"revision":2`, `"revision":"2"`, 1),
	} {
		if scan, err := ParseWindowsScan(out); err == nil {
			t.Errorf("%s: taken as %+v", name, scan)
		}
	}
	// A build that is not a build is not kept; the scan is.
	scan, err := ParseWindowsScan(strings.Replace(good, "10.0.20348.1", "10.0; exit", 1))
	if err != nil || scan.Build != "" || len(scan.Updates) != 1 {
		t.Fatalf("a bad build: %+v, %v", scan, err)
	}
	// A title with a control character leaves its update out.
	scan, err = ParseWindowsScan(strings.Replace(good, "t (KB9900101)", `t\u001b[2J`, 1))
	if err != nil || len(scan.Updates) != 0 || scan.Unread != 1 {
		t.Fatalf("a bad title: %+v, %v", scan, err)
	}
}

func TestWindowsNamesAreChecked(t *testing.T) {
	for _, id := range []string{"", "A1B2C3D4-0001-4000-8000-00000000A001", "a1b2c3d4-0001-4000-8000-00000000a00", "a1b2c3d4-0001-4000-8000-00000000a001 ", "-1b2c3d4-0001-4000-8000-00000000a001", "a1b2c3d4000140008000000000000a001", "a1b2c3d4-0001-4000-8000-00000000a001';"} {
		if ValidUpdateID(id) || ValidName(WUA, id) {
			t.Errorf("%q is taken as an update id", id)
		}
	}
	for _, rev := range []string{"", "-1", "1.0", "1 ", "12345678901", "0x1"} {
		if ValidRevision(rev) || ValidVersion(WUA, rev) {
			t.Errorf("%q is taken as a revision", rev)
		}
	}
	for _, kb := range []string{"", "KB", "kb9900101", "9900101", "KB99001", "KB990010100", "KB9900101 ", "KB99O0101"} {
		if ValidKB(kb) {
			t.Errorf("%q is taken as a KB article", kb)
		}
	}
	if !ValidUpdateID("a1b2c3d4-0001-4000-8000-00000000a001") || !ValidRevision("200") || !ValidKB("KB9900101") || !ValidBuild("10.0.20348.2801") {
		t.Fatal("a plain name is refused")
	}
	for _, build := range []string{"", "10.0.20348", "10.0.20348.2801.1", "10.0.20348.x", "v10.0.20348.1", "10.0.203480.1"} {
		if ValidBuild(build) {
			t.Errorf("%q is taken as a build", build)
		}
	}
}

func TestBuildAbove(t *testing.T) {
	for _, c := range []struct {
		a, b string
		want bool
	}{
		{"10.0.20348.2901", "10.0.20348.2801", true},
		{"10.0.20348.2801", "10.0.20348.2801", false},
		{"10.0.20348.999", "10.0.20348.2801", false},
		{"10.0.26100.3000", "10.0.20348.2801", false}, // another Windows
		{"4.8.4772.0", "10.0.20348.2801", false},
		{"10.0.20348.2901", "201", false},
	} {
		if got := BuildAbove(c.a, c.b); got != c.want {
			t.Errorf("BuildAbove(%q, %q) = %v", c.a, c.b, got)
		}
	}
}

// What Windows records after an install or an uninstall. The document is
// written by hand in the shape the agent's state script prints.
func TestWindowsState(t *testing.T) {
	const (
		a = "a1b2c3d4-0001-4000-8000-00000000a001"
		b = "a1b2c3d4-0002-4000-8000-00000000a002"
		c = "a1b2c3d4-0003-4000-8000-00000000a003"
		d = "a1b2c3d4-0004-4000-8000-00000000a004"
	)
	out := `{"v":1,"reboot_required":true,"pending":["` + strings.ToUpper(b) + `","` + c + `"],"history":[` +
		`{"id":"` + a + `","revision":201,"operation":1,"result":2},` +
		`{"id":"` + a + `","revision":201,"operation":1,"result":4},` +
		`{"id":"` + b + `","revision":3,"operation":1,"result":4},` +
		`{"id":"` + d + `","revision":1,"operation":2,"result":2}]}`
	st, err := ParseWindowsState(out)
	if err != nil || !st.Reboot {
		t.Fatalf("state: %+v, %v", st, err)
	}
	// a: its newest entry is an install that succeeded. b: the install
	// failed and it is still offered. c: still offered, no entry. d: taken
	// out again.
	if !st.Installed(a) || st.Installed(b) || st.Installed(c) {
		t.Fatalf("installed: %+v", st)
	}
	if st.Uninstalled(a) || st.Uninstalled(b) || st.Uninstalled(c) || !st.Uninstalled(d) {
		t.Fatalf("uninstalled: %+v", st)
	}
	// An update with no entry that Windows no longer offers is installed;
	// it is not uninstalled.
	const e = "a1b2c3d4-0005-4000-8000-00000000a005"
	if !st.Installed(e) || st.Uninstalled(e) {
		t.Fatal("an update with no entry")
	}
	for name, bad := range map[string]string{
		"an id that is not an id": `{"v":1,"reboot_required":false,"pending":["x"],"history":[]}`,
		"a field more":            `{"v":1,"reboot_required":false,"pending":[],"history":[],"ok":true}`,
		"another version":         `{"v":3,"reboot_required":false,"pending":[],"history":[]}`,
		"text":                    "Access is denied.",
	} {
		if st, err := ParseWindowsState(bad); err == nil {
			t.Errorf("%s: taken as %+v", name, st)
		}
	}
}

// testdata/windows-update-scan-server.json is what the scan script printed
// on Windows Server 2025: the monthly cumulative update and the .NET
// Framework update are filed under "Security Updates" with no rating and no
// product, and the antivirus definitions are not a security update.
func TestWindowsScanOfAServer(t *testing.T) {
	data, err := os.ReadFile(filepath.Join("testdata", "windows-update-scan-server.json"))
	if err != nil {
		t.Fatal(err)
	}
	scan, err := ParseWindowsScan(string(data))
	if err != nil {
		t.Fatal(err)
	}
	if !ValidBuild(scan.Build) || scan.Reboot || len(scan.Updates) != 2 || scan.Others != 1 || scan.Unread != 0 {
		t.Fatalf("scan: %+v", scan)
	}
	if got := Names(scan.Packages(), 96); got != "KB5137282, KB5143580" {
		t.Fatalf("names: %q", got)
	}
	for _, u := range scan.Updates {
		if !u.Reboot || u.Severity != "" {
			t.Fatalf("update: %+v", u)
		}
	}
}
