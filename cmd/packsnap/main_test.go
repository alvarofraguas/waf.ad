package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"web-edge-agent/internal/pack"
	"web-edge-agent/internal/snapshot"
)

const fixtures = "../../internal/snapshot/testdata/"

// refuseNetwork fails the test if a command tries to reach a feed.
type refuseNetwork struct{ t *testing.T }

func (r refuseNetwork) RoundTrip(req *http.Request) (*http.Response, error) {
	r.t.Errorf("unexpected request to %s", req.URL)
	return nil, errors.New("no network in tests")
}

func packsnap(t *testing.T, client *http.Client, args ...string) (int, string, string) {
	t.Helper()
	if client == nil {
		client = &http.Client{Transport: refuseNetwork{t}}
	}
	var stdout, stderr bytes.Buffer
	code := run(args, &stdout, &stderr, client)
	return code, stdout.String(), stderr.String()
}

func buildDebian(t *testing.T, dir string) string {
	t.Helper()
	snap := filepath.Join(dir, "snap.json")
	code, stdout, stderr := packsnap(t, nil, "build", "-distro", "debian:12",
		"-inventory", fixtures+"web-01.dpkg", "-inventory", "web-02="+fixtures+"web-02.dpkg",
		"-kev", fixtures+"kev.json", "-debian", fixtures+"debian.json", "-out", snap)
	if code != 0 {
		t.Fatalf("build: exit %d: %s", code, stderr)
	}
	for _, want := range []string{
		"5 snapshot lines for debian:bookworm",
		"KEV  nginx -> 1.22.1-9+deb12u2 (apt) CVE-2023-44487 CVE-2099-0003",
		"     mariadb-server -> 1:10.11.6-0+deb12u1 (apt) CVE-2023-22084",
		"KEV  mariadb-server: CVE-2099-0002 has no fixed version",
		"note: web-01: libnginx-mod-http-geoip",
	} {
		if !strings.Contains(stdout, want) {
			t.Errorf("build output lacks %q:\n%s", want, stdout)
		}
	}
	return snap
}

// build, merge with the shipped detection pack, and read the result the way
// packsign does.
func TestBuildAndMerge(t *testing.T) {
	dir := t.TempDir()
	snap := buildDebian(t, dir)
	rule := filepath.Join(dir, "rule.json")
	code, stdout, stderr := packsnap(t, nil, "merge", "-rule", "../../packs/rules/core.json", "-snapshot", snap, "-out", rule)
	if code != 0 {
		t.Fatalf("merge: exit %d: %s", code, stderr)
	}
	if !strings.Contains(stdout, "5 snapshot lines") || !strings.Contains(stdout, "unsigned") {
		t.Errorf("merge output: %s", stdout)
	}
	var part pack.RulePart
	if err := readStrict(rule, &part); err != nil {
		t.Fatal(err)
	}
	if part.Sequence != 0 || !part.Expires.IsZero() {
		t.Fatal("the merged part sets sequence or expires; packsign would refuse it")
	}
	part.Sequence, part.Expires = 1, time.Unix(1, 0)
	if err := part.Validate(); err != nil {
		t.Fatal(err)
	}
	if len(part.Patterns) == 0 || len(part.Snapshot) != 5 || part.Snapshot[0] != (pack.SnapshotLine{Product: "nginx", Package: "nginx", FixedVersion: "1.22.1-9+deb12u2", Installer: "apt"}) {
		t.Errorf("merged part: %d patterns, snapshot %+v", len(part.Patterns), part.Snapshot)
	}
	// An output file is never replaced.
	if code, _, _ := packsnap(t, nil, "merge", "-rule", "../../packs/rules/core.json", "-snapshot", snap, "-out", rule); code == 0 {
		t.Error("merge replaced an existing file")
	}
}

func TestBuildRocky(t *testing.T) {
	snap := filepath.Join(t.TempDir(), "snap.json")
	code, stdout, stderr := packsnap(t, nil, "build", "-distro", "rocky:9", "-inventory", fixtures+"rocky-01.rpm",
		"-kev", fixtures+"kev.json", "-csaf", fixtures+"csaf", "-out", snap)
	if code != 0 {
		t.Fatalf("build: exit %d: %s", code, stderr)
	}
	if !strings.Contains(stdout, "KEV  nginx -> 1.20.1-14.el9_2.1 (dnf) CVE-2023-44487") {
		t.Errorf("build output:\n%s", stdout)
	}
}

// S-38: text from an inventory (a host name, a package name) reaches the
// operator's signing terminal escaped: no control sequence, no bidi or line
// separator rune.
func TestOutputIsEscaped(t *testing.T) {
	dir := t.TempDir()
	inv, err := os.ReadFile(fixtures + "web-02.dpkg")
	if err != nil {
		t.Fatal(err)
	}
	inv = append(inv, []byte("evil\x1b]0;owned\x07pkg 1.0\nrtl\u202epkg 2.0\n")...)
	path := filepath.Join(dir, "web-02.dpkg")
	if err := os.WriteFile(path, inv, 0o600); err != nil {
		t.Fatal(err)
	}
	snap := filepath.Join(dir, "snap.json")
	code, stdout, stderr := packsnap(t, nil, "build", "-distro", "debian:12",
		"-inventory", "web\x1b[2J\u2028-01="+fixtures+"web-01.dpkg", "-inventory", "web-02="+path,
		"-kev", fixtures+"kev.json", "-debian", fixtures+"debian.json", "-out", snap)
	if code != 0 {
		t.Fatalf("build: exit %d: %s", code, stderr)
	}
	for _, out := range []string{stdout, stderr} {
		if strings.ContainsAny(out, "\x1b\x07\u202e\u2028") {
			t.Fatalf("control text reached the terminal: %q", out)
		}
	}
	if !strings.Contains(stdout, "web\\x1b[2J\\u2028-01") {
		t.Errorf("the host name is not shown escaped:\n%q", stdout)
	}
	code, _, stderr = packsnap(t, nil, "build", "-distro", "debian:12", "-inventory", "h\x1b[1m="+filepath.Join(dir, "missing\x1b[31m"),
		"-debian", fixtures+"debian.json", "-out", filepath.Join(dir, "x.json"))
	if code == 0 || strings.ContainsAny(stderr, "\x1b") {
		t.Fatalf("an error with control text: exit %d, %q", code, stderr)
	}
}

func TestBuildRefusals(t *testing.T) {
	dir := t.TempDir()
	for name, args := range map[string][]string{
		"no feed":            {"build", "-distro", "debian:12", "-inventory", fixtures + "web-01.dpkg", "-out", filepath.Join(dir, "a.json")},
		"no inventory":       {"build", "-distro", "debian:12", "-debian", fixtures + "debian.json", "-out", filepath.Join(dir, "b.json")},
		"feed of other kind": {"build", "-distro", "rocky:9", "-inventory", fixtures + "rocky-01.rpm", "-debian", fixtures + "debian.json", "-out", filepath.Join(dir, "c.json")},
		"unknown distro":     {"build", "-distro", "plan9:4", "-inventory", fixtures + "web-01.dpkg", "-debian", fixtures + "debian.json", "-out", filepath.Join(dir, "d.json")},
	} {
		if code, _, _ := packsnap(t, nil, args...); code == 0 {
			t.Errorf("%s: build succeeded", name)
		}
	}
	if left, _ := filepath.Glob(filepath.Join(dir, "*.json")); len(left) != 0 {
		t.Errorf("a refused build wrote %v", left)
	}
}

type recorded map[string]string

func (r recorded) RoundTrip(req *http.Request) (*http.Response, error) {
	data, err := os.ReadFile(r[req.URL.String()])
	if err != nil {
		return &http.Response{StatusCode: 404, Status: "404 Not Found", Body: io.NopCloser(strings.NewReader("")), Request: req}, nil
	}
	return &http.Response{StatusCode: 200, Status: "200 OK", Body: io.NopCloser(bytes.NewReader(data)), Request: req}, nil
}

// -fetch saves each named feed, then builds from the saved files. The
// transport serves the recorded fixtures; no socket is opened.
func TestBuildFetch(t *testing.T) {
	dir := t.TempDir()
	client := &http.Client{Transport: recorded{
		snapshot.KEVURL:    fixtures + "kev.json",
		snapshot.DebianURL: fixtures + "debian.json",
	}}
	kev, debian := filepath.Join(dir, "kev.json"), filepath.Join(dir, "debian.json")
	code, stdout, stderr := packsnap(t, client, "build", "-fetch", "-distro", "debian:bookworm", "-inventory", fixtures+"web-01.dpkg",
		"-kev", kev, "-debian", debian, "-out", filepath.Join(dir, "snap.json"))
	if code != 0 {
		t.Fatalf("build -fetch: exit %d: %s", code, stderr)
	}
	want, _ := os.ReadFile(fixtures + "debian.json")
	if got, _ := os.ReadFile(debian); !bytes.Equal(got, want) || !strings.Contains(stdout, "5 snapshot lines") {
		t.Errorf("the feed was not saved as served, or the build did not use it:\n%s", stdout)
	}
}

func TestVpatchDraftsAreNeverSignable(t *testing.T) {
	dir := t.TempDir()
	drafts := filepath.Join(dir, "drafts")
	args := []string{"vpatch", "-kev", fixtures + "kev.json", "-kev-prev", fixtures + "kev-prev.json",
		"-advisory-dir", fixtures + "advisories", "-out-dir", drafts}
	code, stdout, stderr := packsnap(t, nil, args...)
	if code != 0 {
		t.Fatalf("vpatch: exit %d: %s", code, stderr)
	}
	path := filepath.Join(drafts, "vpatch.cve-2099-0001.draft.json")
	if !strings.Contains(stdout, "DRAFT "+path+": 6 candidate patterns from 4 published indicators") {
		t.Errorf("vpatch output:\n%s", stdout)
	}
	if files, _ := os.ReadDir(drafts); len(files) != 1 {
		t.Fatalf("drafts written: %v", files)
	}
	// packsign reads a rule part strictly; the draft is refused there.
	var part pack.RulePart
	if err := readStrict(path, &part); err == nil {
		t.Fatal("the draft reads as a rule part")
	}
	snap := buildDebian(t, dir)
	merged := filepath.Join(dir, "rule.json")
	mergeArgs := []string{"merge", "-rule", "../../packs/rules/core.json", "-snapshot", snap, "-vpatch", path, "-out", merged}
	code, _, stderr = packsnap(t, nil, mergeArgs...)
	if code == 0 || !strings.Contains(stderr, "still a draft") {
		t.Fatalf("merge took an unreviewed draft: exit %d: %s", code, stderr)
	}
	if _, err := os.Stat(merged); err == nil {
		t.Fatal("a refused merge wrote a rule part")
	}

	// The operator reviews the file by hand. A second run leaves it alone.
	var d snapshot.Draft
	if err := readStrict(path, &d); err != nil {
		t.Fatal(err)
	}
	d.Draft, d.ReviewedBy = false, "operator"
	data, _ := json.Marshal(d)
	if err := os.WriteFile(path, data, 0o644); err != nil {
		t.Fatal(err)
	}
	if code, stdout, _ = packsnap(t, nil, args...); code != 0 || !strings.Contains(stdout, "left alone") {
		t.Fatalf("second vpatch run: exit %d: %s", code, stdout)
	}
	if after, _ := os.ReadFile(path); !bytes.Equal(after, data) {
		t.Fatal("a reviewed file was overwritten")
	}
	if code, _, stderr = packsnap(t, nil, mergeArgs...); code != 0 {
		t.Fatalf("merge of a reviewed file: exit %d: %s", code, stderr)
	}
	if err := readStrict(merged, &part); err != nil {
		t.Fatal(err)
	}
	found := 0
	for _, p := range part.Patterns {
		if strings.HasPrefix(p.ID, "vpatch.cve-2099-0001.") {
			found++
		}
	}
	if found != 6 {
		t.Errorf("%d vpatch patterns in the merged part, want 6", found)
	}
}

// packsnap holds no signing code: it must not import the signer or a
// signature package.
func TestNoSigningCode(t *testing.T) {
	for _, dir := range []string{".", "../../internal/snapshot"} {
		files, _ := filepath.Glob(filepath.Join(dir, "*.go"))
		for _, f := range files {
			if strings.HasSuffix(f, "_test.go") {
				continue
			}
			src, err := os.ReadFile(f)
			if err != nil {
				t.Fatal(err)
			}
			for _, word := range []string{"crypto/ed25519", "internal/pack/signer", "PrivateKey"} {
				if bytes.Contains(src, []byte(word)) {
					t.Errorf("%s mentions %s", f, word)
				}
			}
		}
	}
}

func TestUsage(t *testing.T) {
	if code, _, stderr := packsnap(t, nil); code != 2 || !strings.Contains(stderr, "packsnap merge") {
		t.Errorf("no arguments: exit %d", code)
	}
	if code, _, _ := packsnap(t, nil, "sign"); code != 2 {
		t.Errorf("unknown command: exit %d", code)
	}
}

// The Windows build: one msu line for each update a host lacks, and a merge
// that puts them into a rule part packsign would take.
func TestWindows(t *testing.T) {
	dir := t.TempDir()
	snap := filepath.Join(dir, "snap.json")
	code, stdout, stderr := packsnap(t, nil, "windows",
		"-inventory", fixtures+"win-2022.inv", "-inventory", "core="+fixtures+"win-2019-core.inv",
		"-msrc", fixtures+"msrc-2026-dec.json", "-out", snap)
	if code != 0 {
		t.Fatalf("windows: exit %d: %s", code, stderr)
	}
	for _, want := range []string{
		"2 snapshot lines for Windows",
		"KB5137287 -> 4.8.4813.0 (msu, dotnet-framework) on iis-01: CVE-2026-142748",
		"KB5143584 -> 10.0.20348.6019 (msu, windows) on iis-01: CVE-2026-105519",
		"note: KB5137287: Microsoft lists as exploited: CVE-2026-142748",
		"as <KB>.msu",
	} {
		if !strings.Contains(stdout, want) {
			t.Errorf("windows output lacks %q:\n%s", want, stdout)
		}
	}
	rule := filepath.Join(dir, "rule.json")
	if code, _, stderr := packsnap(t, nil, "merge", "-rule", "../../packs/rules/core.json", "-snapshot", snap, "-out", rule); code != 0 {
		t.Fatalf("merge: exit %d: %s", code, stderr)
	}
	var part pack.RulePart
	data, _ := os.ReadFile(rule)
	if err := json.Unmarshal(data, &part); err != nil || len(part.Snapshot) != 2 || part.Snapshot[0].Installer != pack.InstallerMSU {
		t.Fatalf("the merged rule part: %v, %+v", err, part.Snapshot)
	}

	for _, c := range [][]string{
		{"windows", "-msrc", fixtures + "msrc-2026-dec.json", "-out", filepath.Join(dir, "a.json")},
		{"windows", "-inventory", fixtures + "win-2022.inv", "-out", filepath.Join(dir, "b.json")},
		{"windows", "-inventory", fixtures + "web-01.dpkg", "-msrc", fixtures + "msrc-2026-dec.json", "-out", filepath.Join(dir, "c.json")},
		{"windows", "-inventory", fixtures + "win-2022.inv", "-msrc", fixtures + "kev.json", "-out", filepath.Join(dir, "d.json")},
		{"windows", "-inventory", fixtures + "win-2022.inv", "-msrc", fixtures + "msrc-2026-dec.json", "-msrc-month", "2026-Dec", "-out", filepath.Join(dir, "e.json")},
		{"windows", "-fetch", "-inventory", fixtures + "win-2022.inv", "-msrc", filepath.Join(dir, "m.json"), "-msrc-month", "../x", "-out", filepath.Join(dir, "f.json")},
	} {
		if code, _, _ := packsnap(t, nil, c...); code != 1 {
			t.Errorf("%v: exit %d, want 1", c[1:], code)
		}
	}

	// -fetch saves the month's document and builds from it.
	client := &http.Client{Transport: recorded{snapshot.MSRCURL + "2026-Dec": fixtures + "msrc-2026-dec.json"}}
	saved := filepath.Join(dir, "2026-Dec.json")
	code, stdout, stderr = packsnap(t, client, "windows", "-fetch", "-msrc-month", "2026-Dec", "-inventory", fixtures+"win-2022.inv",
		"-msrc", saved, "-kb", "KB5137287", "-out", filepath.Join(dir, "g.json"))
	if code != 0 || !strings.Contains(stdout, "1 snapshot lines for Windows") {
		t.Fatalf("windows -fetch: exit %d: %s%s", code, stdout, stderr)
	}
}
