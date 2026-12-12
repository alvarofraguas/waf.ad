package checks

import (
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"reflect"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"web-edge-agent/internal/attach"
	cases "web-edge-agent/internal/case"
)

var t0 = time.Date(2026, 12, 6, 4, 0, 0, 0, time.UTC)

func fixture(t *testing.T, name string) string {
	t.Helper()
	b, err := os.ReadFile("testdata/" + name)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func fixtureJSON(t *testing.T, name string, v any) {
	t.Helper()
	if err := json.Unmarshal([]byte(fixture(t, name)), v); err != nil {
		t.Fatalf("%s: %v", name, err)
	}
}

func file(name string) func() (string, error) {
	return func() (string, error) {
		b, err := os.ReadFile("testdata/" + name)
		return string(b), err
	}
}

func run(t *testing.T, c Check) []Finding {
	t.Helper()
	f, err := c.Run()
	if err != nil {
		t.Fatalf("%s: %v", c.Name(), err)
	}
	return f
}

func baseline(t *testing.T) Baseline {
	t.Helper()
	var b Baseline
	fixtureJSON(t, "baseline.json", &b)
	return b
}

// --- script hashes ---------------------------------------------------------

func TestRecordMatchesBaselineFixture(t *testing.T) {
	got, err := Record("shop", os.DirFS("testdata/site"))
	if err != nil {
		t.Fatal(err)
	}
	if want := baseline(t); !reflect.DeepEqual(got, want) {
		t.Fatalf("recorded %v, fixture %v", got, want)
	}
	if _, ok := got.Files["static/notes.txt"]; ok {
		t.Fatal("a file that is not a script or page was recorded")
	}
}

func TestScriptsUnchangedIsQuiet(t *testing.T) {
	c := Scripts{Site: "shop", Root: os.DirFS("testdata/site"), Baseline: baseline(t)}
	if f := run(t, c); len(f) != 0 {
		t.Fatalf("unchanged site raised %v", f)
	}
}

func TestScriptChangeOutsideDeployIsAlertOnly(t *testing.T) {
	c := Scripts{Site: "shop", Root: os.DirFS("testdata/site-changed"), Baseline: baseline(t)}
	f := run(t, c)
	if len(f) != 1 {
		t.Fatalf("want one finding, got %v", f)
	}
	got := f[0]
	if got.Path != "js/checkout.js" || got.Rule != RuleScriptHash || got.Action != cases.AlertOnly || got.State != cases.Open || got.Unit != "shop" {
		t.Fatalf("finding %+v", got)
	}
	if len(got.Stops) != 0 {
		t.Fatalf("a script change stops no rule group: %v", got.Stops)
	}
}

func TestScriptChangeQuarantineOnlyWhenArmed(t *testing.T) {
	c := Scripts{Site: "shop", Root: os.DirFS("testdata/site-changed"), Baseline: baseline(t), Armed: true}
	f := run(t, c)
	if len(f) != 1 || f[0].Action != cases.Quarantine {
		t.Fatalf("armed finding %v", f)
	}
	// The check itself moved nothing.
	if _, err := os.Stat("testdata/site-changed/js/checkout.js"); err != nil {
		t.Fatalf("the check touched the file: %v", err)
	}
}

func TestScriptChangeInsideApprovedDeployIsQuiet(t *testing.T) {
	now, err := Record("shop", os.DirFS("testdata/site-changed"))
	if err != nil {
		t.Fatal(err)
	}
	byHash := Scripts{Site: "shop", Root: os.DirFS("testdata/site-changed"), Baseline: baseline(t),
		Deploy: Deploy{Files: map[string]string{"js/checkout.js": now.Files["js/checkout.js"]}}}
	if f := run(t, byHash); len(f) != 0 {
		t.Fatalf("approved hash raised %v", f)
	}
	byUpdater := Scripts{Site: "shop", Root: os.DirFS("testdata/site-changed"), Baseline: baseline(t),
		Deploy: Deploy{ByUpdater: func(p string) bool { return p == "js/checkout.js" }}}
	if f := run(t, byUpdater); len(f) != 0 {
		t.Fatalf("named updater raised %v", f)
	}
	other := Scripts{Site: "shop", Root: os.DirFS("testdata/site-changed"), Baseline: baseline(t),
		Deploy: Deploy{Files: map[string]string{"js/checkout.js": strings.Repeat("0", 64)}, ByUpdater: func(p string) bool { return p == "index.html" }}}
	if f := run(t, other); len(f) != 1 {
		t.Fatalf("a deploy that does not cover the change must not hide it: %v", f)
	}
}

func TestScriptsUnreadableRootIsAnError(t *testing.T) {
	c := Scripts{Site: "shop", Root: os.DirFS("testdata/no-such-site"), Baseline: baseline(t)}
	if _, err := c.Run(); err == nil {
		t.Fatal("a site that cannot be read must not look clean")
	}
}

// --- secret files ----------------------------------------------------------

func paths(fs []Finding) map[string]string {
	out := map[string]string{}
	for _, f := range fs {
		out[f.Path] = f.Rule
	}
	return out
}

func TestSecretFilePathFixture(t *testing.T) {
	f := run(t, Secrets{Site: "shop", Root: os.DirFS("testdata/secrets")})
	want := map[string]string{
		"backup/id_rsa":  RuleSecretFile,
		"conf/.htpasswd": RuleSecretFile,
		"conf/site.pfx":  RuleSecretFile,
	}
	if got := paths(f); !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}
	for _, x := range f {
		if x.Action != cases.AlertOnly || x.State != cases.Open {
			t.Fatalf("finding %+v", x)
		}
	}
}

// The files a repository must not hold (.env, a key file, a private-key
// header) are built here in memory. The header is assembled so that this
// test file holds none.
func TestSecretValueNeverLeavesTheFile(t *testing.T) {
	const value = "fixture-value-7f3a9c"
	dashes := strings.Repeat("-", 5)
	header := dashes + "BEGIN RSA PRIVATE KEY" + dashes
	pad := strings.Repeat("x", scanChunk+scanOverlap-7)
	root := fstest.MapFS{
		"index.html":         {Data: []byte("<title>ok</title>")},
		".env":               {Data: []byte("TOKEN=" + value + "\n")},
		".env.production":    {Data: []byte("TOKEN=" + value + "\n")},
		"certs/site.key":     {Data: []byte(value)},
		"static/dump.txt":    {Data: []byte("log line\n" + header + "\n" + value + "\n")},
		"static/late.bin":    {Data: []byte(pad + header + value)},
		"static/public.pem":  {Data: []byte(dashes + "BEGIN CERTIFICATE" + dashes + "\n" + value)},
		"static/readme.html": {Data: []byte("how to make a PRIVATE KEY: ask the operator")},
	}
	f := run(t, Secrets{Site: "shop", Root: root})
	want := map[string]string{
		".env":            RuleSecretFile,
		".env.production": RuleSecretFile,
		"certs/site.key":  RuleSecretFile,
		"static/dump.txt": RuleKeyHeader,
		"static/late.bin": RuleKeyHeader,
	}
	if got := paths(f); !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}
	book := cases.NewBook()
	rep := (&Schedule{Book: book, Checks: []Check{Secrets{Site: "shop", Root: root}}}).RunOnce(t0)
	if len(rep.Opened) != len(want) {
		t.Fatalf("opened %d cases, want %d", len(rep.Opened), len(want))
	}
	dump, err := json.Marshal(struct {
		R Report
		C []cases.Case
	}{rep, book.List()})
	if err != nil {
		t.Fatal(err)
	}
	for _, leak := range []string{value, "BEGIN RSA", "TOKEN="} {
		if strings.Contains(string(dump), leak) {
			t.Fatalf("the report or a case carries file contents (%q)", leak)
		}
	}
}

// --- exec feed -------------------------------------------------------------

func TestExecFeedFixtures(t *testing.T) {
	for _, tc := range []struct {
		os, file string
		present  bool
	}{
		{"linux", "feed/auditctl-running.txt", true},
		{"linux", "feed/auditctl-stopped.txt", false},
		{"linux", "feed/no-such-file.txt", false},
		{"linux", "feed/sc-sysmon-running.txt", false},
		{"windows", "feed/sc-sysmon-running.txt", true},
		{"windows", "feed/sc-sysmon-stopped.txt", false},
		{"windows", "feed/sc-sysmon-missing.txt", false},
		{"plan9", "feed/auditctl-running.txt", false},
	} {
		f := run(t, ExecFeed{OS: tc.os, Status: file(tc.file)})
		if tc.present {
			if len(f) != 0 {
				t.Errorf("%s %s: feed is there, got %v", tc.os, tc.file, f)
			}
			continue
		}
		if len(f) != 1 || f[0].State != cases.NeedsHelp || f[0].Action != cases.AlertOnly || f[0].Rule != RuleExecFeed {
			t.Errorf("%s %s: want one needs_help finding, got %v", tc.os, tc.file, f)
		}
	}
	if f := run(t, ExecFeed{OS: "linux"}); len(f) != 1 {
		t.Fatalf("no status source must read as a missing feed: %v", f)
	}
}

func TestMissingExecFeedOpensOneCaseAndShellRulesDoNotRun(t *testing.T) {
	book := cases.NewBook()
	s := &Schedule{Book: book, Checks: []Check{ExecFeed{OS: "linux", Status: file("feed/auditctl-stopped.txt")}}}
	first := s.RunOnce(t0)
	second := s.RunOnce(t0.Add(time.Hour))
	if len(first.Opened) != 1 || len(second.Opened) != 0 || len(book.List()) != 1 {
		t.Fatalf("want exactly one case: first %d, second %d, book %d", len(first.Opened), len(second.Opened), len(book.List()))
	}
	c := book.List()[0]
	if c.State != cases.NeedsHelp || c.Action != cases.AlertOnly || !strings.Contains(c.Reason, "blind to shells") {
		t.Fatalf("case %+v", c)
	}
	for _, rep := range []Report{first, second} {
		if rep.Runs(GroupShell) || rep.Runs(GroupConnection) {
			t.Fatal("a shell or connection rule claims to run with no exec feed")
		}
		if !rep.Runs(GroupFrontDoor) {
			t.Fatal("the missing feed stopped a group that does not need it")
		}
	}
	ok := (&Schedule{Book: cases.NewBook(), Checks: []Check{ExecFeed{OS: "linux", Status: file("feed/auditctl-running.txt")}}}).RunOnce(t0)
	if !ok.Runs(GroupShell) || len(ok.Opened) != 0 {
		t.Fatalf("feed present: %+v", ok)
	}
}

// --- attachment drift ------------------------------------------------------

func TestLinuxAttachmentDrift(t *testing.T) {
	record := fixture(t, "attach/nft-record.txt")
	for _, same := range []string{"attach/nft-record.txt", "attach/nft-found-spacing.txt"} {
		if f := run(t, LinuxAttachment{Unit: "shop", Record: record, Found: file(same)}); len(f) != 0 {
			t.Fatalf("%s: no drift expected, got %v", same, f)
		}
	}
	for _, drifted := range []string{"attach/nft-found-drift.txt", "attach/no-such-table.txt"} {
		f := run(t, LinuxAttachment{Unit: "shop", Record: record, Found: file(drifted)})
		if len(f) != 1 || f[0].State != cases.NeedsHelp || f[0].Action != cases.AlertOnly || !reflect.DeepEqual(f[0].Stops, []string{GroupFrontDoor}) {
			t.Fatalf("%s: want one needs_help finding, got %v", drifted, f)
		}
		if !strings.Contains(strings.Join(f[0].Detail, "\n"), "missing: iifname != \"lo\" meta nfproto ipv4 tcp dport 443 tproxy") {
			t.Fatalf("%s: detail does not name the missing rule: %v", drifted, f[0].Detail)
		}
	}
	boom := errors.New("boom")
	if _, err := (LinuxAttachment{Record: record, Found: func() (string, error) { return record, boom }}).Run(); !errors.Is(err, boom) {
		t.Fatalf("a failed read must be an error, not a clean pass: %v", err)
	}
}

func TestWindowsAttachmentDrift(t *testing.T) {
	var record, drifted attach.WindowsRecord
	fixtureJSON(t, "attach/windows-record.json", &record)
	fixtureJSON(t, "attach/windows-found-drift.json", &drifted)
	if err := record.Check(); err != nil {
		t.Fatalf("record fixture: %v", err)
	}
	found := func(r attach.WindowsRecord) func() (attach.WindowsRecord, error) {
		return func() (attach.WindowsRecord, error) { return r, nil }
	}
	if f := run(t, WindowsAttachment{Unit: "Default Web Site", Record: record, Found: found(record)}); len(f) != 0 {
		t.Fatalf("no drift expected, got %v", f)
	}
	f := run(t, WindowsAttachment{Unit: "Default Web Site", Record: record, Found: found(drifted)})
	if len(f) != 1 || f[0].State != cases.NeedsHelp {
		t.Fatalf("want one needs_help finding, got %v", f)
	}
	detail := strings.Join(f[0].Detail, "\n")
	if !strings.Contains(detail, "binding http|*:80:") || !strings.Contains(detail, "sslcert") {
		t.Fatalf("detail must name both the site binding and the SSL certificate binding: %v", f[0].Detail)
	}
	gone := func() (attach.WindowsRecord, error) { return attach.WindowsRecord{}, fs.ErrNotExist }
	if f := run(t, WindowsAttachment{Unit: "Default Web Site", Record: record, Found: gone}); len(f) != 1 {
		t.Fatalf("a missing site is drift: %v", f)
	}
}

func TestDriftIsOneCase(t *testing.T) {
	book := cases.NewBook()
	s := &Schedule{Book: book, Checks: []Check{LinuxAttachment{Unit: "shop", Record: fixture(t, "attach/nft-record.txt"), Found: file("attach/nft-found-drift.txt")}}}
	s.RunOnce(t0)
	rep := s.RunOnce(t0.Add(time.Minute))
	if len(book.List()) != 1 || rep.Runs(GroupFrontDoor) {
		t.Fatalf("cases %d, front door claims to run: %v", len(book.List()), rep.Runs(GroupFrontDoor))
	}
}

// --- persistence -----------------------------------------------------------

func TestNewPersistenceLinux(t *testing.T) {
	base, err := Collect(os.DirFS("testdata/linux-before"), LinuxLayout)
	if err != nil {
		t.Fatal(err)
	}
	kinds := map[Kind]int{}
	for _, i := range base {
		kinds[i.Kind]++
	}
	if kinds[KindUnit] != 1 || kinds[KindCron] != 3 || kinds[KindKey] != 1 {
		t.Fatalf("baseline inventory %v", base)
	}
	if f := run(t, Persistence{Root: os.DirFS("testdata/linux-before"), Layout: LinuxLayout, Baseline: base}); len(f) != 0 {
		t.Fatalf("unchanged host raised %v", f)
	}
	f := run(t, Persistence{Root: os.DirFS("testdata/linux-after"), Layout: LinuxLayout, Baseline: base})
	got := map[string]bool{}
	for _, x := range f {
		if x.Rule != RulePersistence || x.Action != cases.AlertOnly || x.State != cases.Open || len(x.Stops) != 0 {
			t.Fatalf("finding %+v", x)
		}
		got[x.Path+" "+strings.SplitN(x.Reason, " appeared", 2)[0]] = true
	}
	want := map[string]bool{
		"etc/systemd/system/cache-warm.service A new systemd unit":       true,
		"etc/cron.d/sync A new cron file":                                true,
		"home/deploy/.ssh/authorized_keys A new SSH authorized-key line": true,
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}
}

func TestNewPersistenceWindows(t *testing.T) {
	base, err := Collect(os.DirFS("testdata/windows-before"), WindowsLayout)
	if err != nil {
		t.Fatal(err)
	}
	f := run(t, Persistence{Root: os.DirFS("testdata/windows-after"), Layout: WindowsLayout, Baseline: base})
	var got []string
	for _, x := range f {
		got = append(got, strings.SplitN(x.Reason, " appeared", 2)[0]+"|"+x.Path+"|"+strings.Join(x.Detail, ","))
	}
	cfg := "Windows/System32/inetsrv/config/applicationHost.config"
	want := []string{
		"A new IIS module|" + cfg + "|globalModules/FixtureModule",
		"A new IIS module|" + cfg + "|modules/FixtureModule",
		"A new scheduled task|Windows/System32/Tasks/FixtureUpdater|",
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}
}

func TestPersistenceIsNotDeleted(t *testing.T) {
	base, err := Collect(os.DirFS("testdata/linux-before"), LinuxLayout)
	if err != nil {
		t.Fatal(err)
	}
	book := cases.NewBook()
	s := &Schedule{Book: book, Checks: []Check{Persistence{Root: os.DirFS("testdata/linux-after"), Layout: LinuxLayout, Baseline: base}}}
	if rep := s.RunOnce(t0); len(rep.Opened) != 3 || len(rep.Errors) != 0 {
		t.Fatalf("report %+v", rep)
	}
	if rep := s.RunOnce(t0.Add(time.Hour)); len(rep.Opened) != 0 || len(rep.Findings) != 3 {
		t.Fatalf("the items are still there and must not open new cases: %+v", rep)
	}
	for _, p := range []string{"etc/systemd/system/cache-warm.service", "etc/cron.d/sync"} {
		if _, err := os.Stat("testdata/linux-after/" + p); err != nil {
			t.Fatalf("the check removed %s: %v", p, err)
		}
	}
}

func TestAuthorizedKeyIdentity(t *testing.T) {
	blob := "AAAAC3NzaC1lZDI1NTE5AAAAID0c1EtagOLT/PANnHsB0pISZAMXRrCJWQ/t4eqhhVLo"
	a := keyID("ssh-ed25519 " + blob + " one@host")
	b := keyID(`from="10.0.0.1",command="echo ssh-rsa x" ssh-ed25519 ` + blob + " two@host")
	if a == "" || a != b || !strings.HasPrefix(a, "SHA256:") {
		t.Fatalf("the same key must have one identity: %q %q", a, b)
	}
	if keyID("# ssh-ed25519 "+blob) != "" || keyID("   ") != "" {
		t.Fatal("a comment or blank line is not a key")
	}
	if id := keyID("garbage line"); !strings.HasPrefix(id, "line:") {
		t.Fatalf("an unreadable line is still a line: %q", id)
	}
}

func TestBrokenIISConfigIsAnError(t *testing.T) {
	root := fstest.MapFS{"Windows/System32/inetsrv/config/applicationHost.config": {Data: []byte("<configuration><system.webServer><globalModules>")}}
	if _, err := (Persistence{Root: root, Layout: WindowsLayout}).Run(); err == nil {
		t.Fatal("a cut-short configuration must not look like a host with no modules")
	}
}

// --- schedule --------------------------------------------------------------

type failing struct{}

func (failing) Name() string            { return "failing" }
func (failing) Run() ([]Finding, error) { return nil, errors.New("cannot read") }

func TestScheduleReportsAFailedCheck(t *testing.T) {
	book := cases.NewBook()
	s := &Schedule{Book: book, Checks: []Check{failing{}, ExecFeed{OS: "windows", Status: file("feed/sc-sysmon-missing.txt")}}}
	rep := s.RunOnce(t0)
	if len(rep.Errors) != 1 || rep.Errors[0].Check != "failing" {
		t.Fatalf("errors %v", rep.Errors)
	}
	if len(rep.Opened) != 1 {
		t.Fatal("a failed check must not stop the checks after it")
	}
}

func TestEveryFindingIsACatalogCase(t *testing.T) {
	base, _ := Collect(os.DirFS("testdata/linux-before"), LinuxLayout)
	s := &Schedule{Book: cases.NewBook(), Checks: []Check{
		Scripts{Site: "shop", Root: os.DirFS("testdata/site-changed"), Baseline: baseline(t)},
		Secrets{Site: "shop", Root: os.DirFS("testdata/secrets")},
		ExecFeed{OS: "linux", Status: file("feed/auditctl-stopped.txt")},
		LinuxAttachment{Unit: "shop", Record: fixture(t, "attach/nft-record.txt"), Found: file("attach/nft-found-drift.txt")},
		Persistence{Root: os.DirFS("testdata/linux-after"), Layout: LinuxLayout, Baseline: base},
	}}
	rep := s.RunOnce(t0)
	if len(rep.Errors) != 0 {
		t.Fatalf("errors %v", rep.Errors)
	}
	if len(rep.Opened) != 1+3+1+1+3 {
		t.Fatalf("opened %d cases", len(rep.Opened))
	}
	needsHelp := 0
	for _, c := range rep.Opened {
		if c.Action != cases.AlertOnly {
			t.Fatalf("nothing is armed, yet case %+v acts", c)
		}
		if c.State == cases.NeedsHelp {
			needsHelp++
		}
	}
	if needsHelp != 2 {
		t.Fatalf("want two needs_help cases (feed, drift), got %d", needsHelp)
	}
	if want := []string{GroupConnection, GroupFrontDoor, GroupShell}; !reflect.DeepEqual(rep.Stopped, want) {
		t.Fatalf("stopped %v, want %v", rep.Stopped, want)
	}
}
