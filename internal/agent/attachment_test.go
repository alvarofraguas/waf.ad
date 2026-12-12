package agent

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"web-edge-agent/cmd/attach/hostrecord"
	"web-edge-agent/internal/attach"
	cases "web-edge-agent/internal/case"
	"web-edge-agent/internal/checks"
)

func attachFixture(t *testing.T, name string) string {
	t.Helper()
	return string(fixtureFile(t, filepath.Join("attach", name)))
}

func driftCases(a *Agent) []cases.Case {
	var out []cases.Case
	for _, c := range a.Book().List() {
		if c.Rule == checks.RuleAttachDrift {
			out = append(out, c)
		}
	}
	return out
}

func asked(f *fixture, command string) int {
	n := 0
	for _, c := range f.host.asked {
		if c == command {
			n++
		}
	}
	return n
}

const (
	nftList   = "nft list table inet wea_attach"
	nftTables = "nft list tables"
)

// Linux: the recorded rule text is compared with the host's listing on the
// scheduled pass. A changed rule, and a rule that is gone, open one
// needs_help case; the agent runs nothing that changes the host.
func TestLinuxAttachmentDrift(t *testing.T) {
	f := newFixture(t)
	f.addPack(5, nil)
	record := filepath.Join(t.TempDir(), "attach.rule")
	if err := hostrecord.WriteRule(record, attachFixture(t, "nft-list-80-443.txt")); err != nil {
		t.Fatal(err)
	}
	f.cfg.AttachRecords = []string{record}
	// The host prints the same rules with other spacing: not drift.
	f.host.outputs[nftList] = strings.ReplaceAll(attachFixture(t, "nft-list-80-443.txt"), "\t", "  ")
	a := f.open()
	a.Tick(t.Context(), t0, true)
	if asked(f, nftList) != 1 {
		t.Fatalf("the rule was listed %d times: %v", asked(f, nftList), f.host.asked)
	}
	if got := driftCases(a); len(got) != 0 {
		t.Fatalf("a matching rule opened %+v", got)
	}

	// Someone points a port at another listener.
	f.host.outputs[nftList] = attachFixture(t, "nft-list-changed.txt")
	a.Tick(t.Context(), t0.Add(time.Hour), true)
	got := driftCases(a)
	if len(got) != 1 || got[0].State != cases.NeedsHelp || got[0].Action != cases.AlertOnly {
		t.Fatalf("a changed rule: %+v", got)
	}
	// Still drifted on the next passes, and then gone altogether: the
	// same one case.
	a.Tick(t.Context(), t0.Add(2*time.Hour), true)
	delete(f.host.outputs, nftList)
	f.host.outputs[nftTables] = "table ip filter\n"
	a.Tick(t.Context(), t0.Add(3*time.Hour), true)
	if got := driftCases(a); len(got) != 1 {
		t.Fatalf("%d drift cases, want the one", len(got))
	}
	if got := hostChanges(f); len(got) != 0 {
		t.Fatalf("the check changed the host: %v", got)
	}
	if got := a.pending(driftCases(a)[0]); len(got) != 1 || got[0] != "acknowledge" {
		t.Fatalf("the drift case offers %v", got)
	}
}

// A rule that is gone opens the case; a listing that merely failed does
// not, and is reported as a check that could not run.
func TestLinuxAttachmentGoneOrUnreadable(t *testing.T) {
	f := newFixture(t)
	f.addPack(5, nil)
	record := filepath.Join(t.TempDir(), "attach.rule")
	hostrecord.WriteRule(record, attachFixture(t, "nft-list-80-443.txt"))
	f.cfg.AttachRecords = []string{record}
	a := f.open()
	// nft answers nothing at all (not installed, or not permitted).
	a.Tick(t.Context(), t0, true)
	if got := driftCases(a); len(got) != 0 {
		t.Fatalf("an unreadable host opened %+v", got)
	}
	if !strings.Contains(f.host.log.String(), "check "+checks.RuleAttachDrift+" could not run") {
		t.Fatalf("the failed check was not reported: %s", f.host.log.String())
	}
	// The table list still names the table: the listing failed, the rule
	// is not known to be gone.
	f.host.outputs[nftTables] = "table inet wea_attach\n"
	a.Tick(t.Context(), t0.Add(time.Hour), true)
	if got := driftCases(a); len(got) != 0 {
		t.Fatalf("a failed listing opened %+v", got)
	}
	// The table list answers without it: the rule is gone.
	f.host.outputs[nftTables] = "table ip filter\n"
	a.Tick(t.Context(), t0.Add(2*time.Hour), true)
	if got := driftCases(a); len(got) != 1 || got[0].State != cases.NeedsHelp {
		t.Fatalf("a removed rule: %+v", got)
	}
}

// While the supervisor has the host bypassed the redirect is gone on
// purpose: the bypass has its own case and the drift check adds none. A
// table that is there and differs is still drift.
func TestLinuxAttachmentWhileBypassed(t *testing.T) {
	f := newFixture(t)
	f.addPack(5, nil)
	record := filepath.Join(t.TempDir(), "attach.rule")
	hostrecord.WriteRule(record, attachFixture(t, "nft-list-80-443.txt"))
	f.cfg.AttachRecords = []string{record}
	line := `{"at":"2026-12-06T10:00:05Z","state":"bypassed","first_bypass":true,"down":true}` + "\n"
	if err := os.WriteFile(f.cfg.SupervisorLog, []byte(line), 0o640); err != nil {
		t.Fatal(err)
	}
	f.host.outputs[nftTables] = "table ip filter\n"
	a := f.open()
	// A pass that is not a slow pass: the check reads the notices itself.
	a.Tick(t.Context(), t0.Add(time.Minute), false)
	if a.Host().State != HostBypassed {
		t.Fatalf("host state %s", a.Host().State)
	}
	if got := driftCases(a); len(got) != 0 {
		t.Fatalf("the bypass was reported as drift: %+v", got)
	}
	f.host.outputs[nftList] = attachFixture(t, "nft-list-changed.txt")
	a.Tick(t.Context(), t0.Add(time.Hour), false)
	if got := driftCases(a); len(got) != 1 {
		t.Fatalf("a changed table on a bypassed host: %+v", got)
	}
}

// No record: the check cannot compare, says so, and opens nothing. No
// configured record: the host is never asked.
func TestAttachmentWithoutARecord(t *testing.T) {
	f := newFixture(t)
	f.addPack(5, nil)
	a := f.open()
	a.Tick(t.Context(), t0, true)
	if asked(f, nftList) != 0 {
		t.Fatal("the rule was listed with no record configured")
	}

	f = newFixture(t)
	f.addPack(5, nil)
	f.cfg.AttachRecords = []string{filepath.Join(t.TempDir(), "missing.rule")}
	a = f.open()
	a.Tick(t.Context(), t0, true)
	if got := driftCases(a); len(got) != 0 || !strings.Contains(f.host.log.String(), "could not run") {
		t.Fatalf("a missing record: %+v, log %s", got, f.host.log.String())
	}

	bad := &Config{Host: fixtureHost, AttachRecords: []string{"relative.rule"}}
	if err := bad.check(); err == nil {
		t.Fatal("a relative attach record path was accepted")
	}
}

const (
	appcmdList = `C:\Windows\System32\inetsrv\appcmd.exe list site Default Web Site /config /xml`
	netshList  = `C:\Windows\System32\netsh.exe http show sslcert`
)

func windowsFixture(t *testing.T) (*fixture, string) {
	t.Helper()
	f := newFixture(t)
	f.addPack(5, nil)
	record := filepath.Join(t.TempDir(), "record.json")
	if err := os.WriteFile(record, []byte(attachFixture(t, "record-default.json")), 0o600); err != nil {
		t.Fatal(err)
	}
	f.cfg.AttachRecords = []string{record}
	return f, record
}

func (f *fixture) openWindows() *Agent {
	f.t.Helper()
	env := f.host.env()
	env.GOOS = "windows"
	env.Getenv = func(name string) string {
		if name == "SystemRoot" {
			return `C:\Windows`
		}
		return ""
	}
	a, err := Open(f.dir, f.cfg, env)
	if err != nil {
		f.t.Fatal(err)
	}
	f.t.Cleanup(func() { a.Close() })
	return a
}

// hostChanges are the commands that ran against the attachment: anything
// that names the agent's table, appcmd, or netsh. The check must run none;
// it only reads.
func hostChanges(f *fixture) []string {
	var out []string
	for _, c := range f.host.ran {
		line := strings.Join(c.Argv, " ")
		if strings.Contains(line+c.Stdin, attach.Table) || strings.Contains(line, "appcmd") || strings.Contains(line, "netsh") {
			out = append(out, line)
		}
	}
	return out
}

// Windows: the binding record and the move file say what the host should
// have; appcmd and netsh say what it has. A site that is attached matches
// the moved configuration. Bindings back on the public port without a
// bypass, and a certificate binding that is gone, open one needs_help case.
func TestWindowsAttachmentDrift(t *testing.T) {
	f, record := windowsFixture(t)
	if err := os.WriteFile(hostrecord.MovePath(record), hostrecord.EncodeMove(map[uint16]uint16{80: 8080, 443: 8443}), 0o600); err != nil {
		t.Fatal(err)
	}
	f.host.outputs[appcmdList] = attachFixture(t, "appcmd-site-moved.xml")
	f.host.outputs[netshList] = attachFixture(t, "netsh-sslcert-moved.txt")
	a := f.openWindows()
	a.Tick(t.Context(), t0, true)
	if asked(f, appcmdList) != 1 || asked(f, netshList) != 1 {
		t.Fatalf("the host was not read once: %v", f.host.asked)
	}
	if got := driftCases(a); len(got) != 0 {
		t.Fatalf("an attached site that matches opened %+v", got)
	}

	// The certificate binding of the moved https port is removed.
	f.host.outputs[netshList] = attachFixture(t, "netsh-sslcert-none.txt")
	a.Tick(t.Context(), t0.Add(time.Hour), true)
	got := driftCases(a)
	if len(got) != 1 || got[0].State != cases.NeedsHelp || got[0].Unit != "Default Web Site" {
		t.Fatalf("a removed certificate binding: %+v", got)
	}
	// The bindings are also put back on the public ports: the same case.
	f.host.outputs[appcmdList] = attachFixture(t, "appcmd-site-default.xml")
	a.Tick(t.Context(), t0.Add(2*time.Hour), true)
	if got := driftCases(a); len(got) != 1 {
		t.Fatalf("%d drift cases, want the one", len(got))
	}
	if got := hostChanges(f); len(got) != 0 {
		t.Fatalf("the check changed the host: %v", got)
	}
	// The case reaches the notifier: a site name with spaces is a plain
	// notice field.
	link := &captured{}
	connect(t, a, link, t0.Add(3*time.Hour))
	a.Flush(t0.Add(3 * time.Hour))
	found := false
	for _, n := range link.notices(t) {
		found = found || n.Rule == checks.RuleAttachDrift && n.Unit == "Default Web Site" && n.Status == "needs_help"
	}
	if !found {
		t.Fatalf("no notice for the drift case: %s", f.host.log.String())
	}
}

// Not attached (no move file) and bypassed (the supervisor restored the
// record): the host is compared with the record itself.
func TestWindowsAttachmentDetachedAndBypassed(t *testing.T) {
	f, record := windowsFixture(t)
	f.host.outputs[appcmdList] = attachFixture(t, "appcmd-site-default.xml")
	f.host.outputs[netshList] = attachFixture(t, "netsh-sslcert-default.txt")
	a := f.openWindows()
	a.Tick(t.Context(), t0, true)
	if got := driftCases(a); len(got) != 0 {
		t.Fatalf("a site that is not attached and matches its record opened %+v", got)
	}

	// Attached, then bypassed by the supervisor: the record is restored
	// while the move file stays.
	os.WriteFile(hostrecord.MovePath(record), hostrecord.EncodeMove(map[uint16]uint16{80: 8080, 443: 8443}), 0o600)
	line := `{"at":"2026-12-06T10:30:00Z","state":"bypassed","first_bypass":true,"down":true}` + "\n"
	os.WriteFile(f.cfg.SupervisorLog, []byte(line), 0o640)
	a.Tick(t.Context(), t0.Add(time.Hour), false)
	if a.Host().State != HostBypassed {
		t.Fatalf("host state %s", a.Host().State)
	}
	if got := driftCases(a); len(got) != 0 {
		t.Fatalf("the bypass was reported as drift: %+v", got)
	}
	// Back behind the front door, but the bindings were never moved back.
	line += `{"at":"2026-12-06T11:30:00Z","state":"ok","first_bypass":false,"down":false}` + "\n"
	os.WriteFile(f.cfg.SupervisorLog, []byte(line), 0o640)
	a.Tick(t.Context(), t0.Add(2*time.Hour), false)
	if got := driftCases(a); len(got) != 1 {
		t.Fatalf("a host that should be attached and is not: %+v", got)
	}
}

// The site is no longer on the host: that is drift, not a check that could
// not run.
func TestWindowsAttachmentSiteGone(t *testing.T) {
	f, _ := windowsFixture(t)
	f.host.outputs[appcmdList] = "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\r\n<appcmd />\r\n"
	a := f.openWindows()
	a.Tick(t.Context(), t0, true)
	if got := driftCases(a); len(got) != 1 || got[0].Unit != "Default Web Site" {
		t.Fatalf("a removed site: %+v", got)
	}
	// appcmd does not answer: reported, no case.
	f, _ = windowsFixture(t)
	a = f.openWindows()
	a.Tick(t.Context(), t0, true)
	if got := driftCases(a); len(got) != 0 || !strings.Contains(f.host.log.String(), "check "+checks.RuleAttachDrift+" could not run") {
		t.Fatalf("an unreadable host: %+v, log %s", got, f.host.log.String())
	}
}

// otherFixture is a Windows host whose web server is not IIS: the record of
// "attach record-other" names one line of one configuration file.
func otherFixture(t *testing.T) (f *fixture, record, conf string, original, moved []byte) {
	t.Helper()
	f = newFixture(t)
	f.addPack(5, nil)
	dir := t.TempDir()
	conf = filepath.Join(dir, "httpd.conf")
	original = []byte(attachFixture(t, "other-httpd.conf"))
	if err := os.WriteFile(conf, original, 0o644); err != nil {
		t.Fatal(err)
	}
	rec, err := hostrecord.BuildOther("web-01", map[string][]string{"listen-line:80": {conf, "Listen 80", "Apache2.4"}},
		[]hostrecord.PortPair{{Public: 80, Loopback: 8080}}, hostrecord.ReadConfig)
	if err != nil {
		t.Fatal(err)
	}
	if moved, err = rec.Files()[0].ToLoopback(original); err != nil {
		t.Fatal(err)
	}
	data, err := json.Marshal(rec)
	if err != nil {
		t.Fatal(err)
	}
	record = filepath.Join(dir, "record.json")
	if err := os.WriteFile(record, data, 0o600); err != nil {
		t.Fatal(err)
	}
	f.cfg.AttachRecords = []string{record}
	return f, record, conf, original, moved
}

// Windows, a web server that is not IIS: the scheduled check compares the
// configuration file with the record. Attached, the file holds the loopback
// line and nothing else differs. A file changed outside the agent's own
// edit, and a listen line back on the public port without a bypass, open one
// needs_help case that names the file. The check reads only.
func TestOtherAttachmentDrift(t *testing.T) {
	f, record, conf, original, moved := otherFixture(t)
	a := f.openWindows()
	a.Tick(t.Context(), t0, true)
	if got := driftCases(a); len(got) != 0 {
		t.Fatalf("a file that is not attached and matches its record opened %+v", got)
	}

	// Attached.
	os.WriteFile(hostrecord.MovePath(record), hostrecord.EncodeMove(map[uint16]uint16{80: 8080}), 0o600)
	os.WriteFile(conf, moved, 0o644)
	a.Tick(t.Context(), t0.Add(time.Hour), true)
	if got := driftCases(a); len(got) != 0 {
		t.Fatalf("an attached file that matches opened %+v", got)
	}

	// Another line of the file is changed by hand.
	changed := append(bytes.Clone(moved), "ServerTokens Prod\r\n"...)
	os.WriteFile(conf, changed, 0o644)
	a.Tick(t.Context(), t0.Add(2*time.Hour), true)
	got := driftCases(a)
	if len(got) != 1 || got[0].State != cases.NeedsHelp || got[0].Unit != "Apache2.4" {
		t.Fatalf("a changed file: %+v", got)
	}
	// The recorded line is put back by hand without a bypass: the same case.
	os.WriteFile(conf, original, 0o644)
	a.Tick(t.Context(), t0.Add(3*time.Hour), true)
	if got := driftCases(a); len(got) != 1 {
		t.Fatalf("%d drift cases, want the one", len(got))
	}
	// The check changed nothing and ran no program for it.
	if data, _ := os.ReadFile(conf); !bytes.Equal(data, original) {
		t.Fatal("the check edited the file")
	}
	for _, c := range f.host.ran {
		line := strings.Join(c.Argv, " ")
		// The pack's reload is a control request to the front door's own
		// service. It is not the check's and touches no web server.
		if strings.HasPrefix(line, "sc.exe control wea-frontdoor-") && strings.HasSuffix(line, " paramchange") {
			continue
		}
		if strings.Contains(line, "sc.exe") || strings.Contains(line, "appcmd") {
			t.Fatalf("the check ran %s", line)
		}
	}
	if asked(f, appcmdList) != 0 {
		t.Fatal("a listen-line record was compared as an IIS site")
	}
	// The case names the file.
	finding, err := attachmentCheck{a: a, path: record}.compare(t.Context(), false)
	if err != nil || len(finding) != 1 || finding[0].Path != conf || !strings.Contains(finding[0].Reason, conf) ||
		!strings.Contains(strings.Join(finding[0].Detail, "\n"), "as recorded") {
		t.Fatalf("finding %+v, %v", finding, err)
	}
}

// Bypassed: the supervisor wrote the recorded line back while the move file
// stays. That is not drift. A file that is gone is, in any state.
func TestOtherAttachmentBypassed(t *testing.T) {
	f, record, conf, _, _ := otherFixture(t)
	os.WriteFile(hostrecord.MovePath(record), hostrecord.EncodeMove(map[uint16]uint16{80: 8080}), 0o600)
	line := `{"at":"2026-12-06T10:30:00Z","state":"bypassed","first_bypass":true,"down":true}` + "\n"
	os.WriteFile(f.cfg.SupervisorLog, []byte(line), 0o640)
	a := f.openWindows()
	a.Tick(t.Context(), t0, true)
	if a.Host().State != HostBypassed {
		t.Fatalf("host state %s", a.Host().State)
	}
	if got := driftCases(a); len(got) != 0 {
		t.Fatalf("the bypass was reported as drift: %+v", got)
	}
	// The file is missing: drift, in any state.
	os.Remove(conf)
	a.Tick(t.Context(), t0.Add(time.Hour), true)
	if got := driftCases(a); len(got) != 1 {
		t.Fatalf("a missing file: %+v", got)
	}
}
