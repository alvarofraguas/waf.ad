package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"web-edge-agent/internal/attach"
)

const (
	fixtureHash  = "18a2fb489dade69890687b4a2643a91a05a7a7fc"
	fixtureAppID = "{4dc3e181-e14b-4a21-b022-59fc669b0914}"
)

func defaultRecord() attach.WindowsRecord {
	return attach.WindowsRecord{
		Site:     "Default Web Site",
		Bindings: []attach.SiteBinding{{Protocol: "http", Info: "*:80:"}, {Protocol: "https", Info: "*:443:"}},
		SSLCerts: []attach.SSLCert{{IPPort: "0.0.0.0:443", CertHash: fixtureHash, AppID: fixtureAppID, Store: "MY"}},
	}
}

func windowsHost(t *testing.T, site, certs string) *host {
	t.Helper()
	return &host{outputs: map[string]string{"appcmd.exe": fixture(t, site), "netsh.exe": fixture(t, certs)}}
}

func TestParseSite(t *testing.T) {
	name, bindings, err := parseSite([]byte(fixture(t, "appcmd-site-default.xml")), "default web site")
	if err != nil {
		t.Fatal(err)
	}
	if name != "Default Web Site" || !reflect.DeepEqual(bindings, defaultRecord().Bindings) {
		t.Fatalf("site %q: %+v", name, bindings)
	}
	// A byte order mark in front of the document is accepted.
	if _, _, err := parseSite([]byte("\xef\xbb\xbf"+fixture(t, "appcmd-site-default.xml")), "Default Web Site"); err != nil {
		t.Fatal(err)
	}
	// Another protocol's binding is kept as written.
	_, bindings, err = parseSite([]byte(fixture(t, "appcmd-site-http-only.xml")), "Default Web Site")
	want := []attach.SiteBinding{{Protocol: "http", Info: "*:80:"}, {Protocol: "net.tcp", Info: "808:*"}}
	if err != nil || !reflect.DeepEqual(bindings, want) {
		t.Fatalf("http-only site: %+v, %v", bindings, err)
	}

	def := fixture(t, "appcmd-site-default.xml")
	for name, text := range map[string]string{
		"another site":       strings.ReplaceAll(def, "Default Web Site", "Other"),
		"empty list":         `<?xml version="1.0" encoding="UTF-8"?><appcmd />`,
		"no configuration":   `<appcmd><SITE SITE.NAME="Default Web Site" SITE.ID="1" bindings="http/*:80:" state="Started" /></appcmd>`,
		"two sites":          strings.Replace(def, "</appcmd>", `<SITE SITE.NAME="Default Web Site"><site name="Default Web Site"/></SITE></appcmd>`, 1),
		"not XML":            "ERROR ( message:Cannot find SITE object with identifier \"Default Web Site\". )",
		"named sslFlags":     strings.Replace(def, `sslFlags="0"`, `sslFlags="Sni"`, 1),
		"no bindings":        `<appcmd><SITE SITE.NAME="Default Web Site"><site name="Default Web Site"><bindings /></site></SITE></appcmd>`,
		"names do not agree": strings.Replace(def, `<site name="Default Web Site"`, `<site name="Shop"`, 1),
	} {
		if _, got, err := parseSite([]byte(text), "Default Web Site"); err == nil {
			t.Errorf("%s: accepted as %+v", name, got)
		}
	}
}

func TestParseSSLCerts(t *testing.T) {
	got, err := parseSSLCerts(fixture(t, "netsh-sslcert-default.txt"))
	if err != nil || !reflect.DeepEqual(got, defaultRecord().SSLCerts) {
		t.Fatalf("default: %+v, %v", got, err)
	}
	if got, err := parseSSLCerts(fixture(t, "netsh-sslcert-none.txt")); err != nil || len(got) != 0 {
		t.Fatalf("no binding: %+v, %v", got, err)
	}
	// Host name and central store bindings are another HTTP.sys record
	// and are left out; their values do not leak into a neighbour.
	got, err = parseSSLCerts(fixture(t, "netsh-sslcert-mixed.txt"))
	want := []attach.SSLCert{
		{IPPort: "0.0.0.0:443", CertHash: fixtureHash, AppID: fixtureAppID, Store: "MY"},
		{IPPort: "[::]:443", CertHash: fixtureHash, AppID: fixtureAppID, Store: "MY"},
		{IPPort: "192.0.2.10:8444", CertHash: "9f3c1d7e5b2a4c6e8f0a1b3d5c7e9f1a2b4c6d8e", AppID: "{214124cd-d05b-4309-9af9-9caa44b2b74a}", Store: "WebHosting"},
	}
	if err != nil || !reflect.DeepEqual(got, want) {
		t.Fatalf("mixed: %+v, %v", got, err)
	}
	// Line endings do not matter.
	unix := strings.ReplaceAll(fixture(t, "netsh-sslcert-mixed.txt"), "\r\n", "\n")
	if got, err := parseSSLCerts(unix); err != nil || !reflect.DeepEqual(got, want) {
		t.Fatalf("LF endings: %+v, %v", got, err)
	}

	def := fixture(t, "netsh-sslcert-default.txt")
	for name, text := range map[string]string{
		"no hash":     strings.Replace(def, "Certificate Hash  ", "Certificate Hsah  ", 1),
		"bad address": strings.Replace(def, "0.0.0.0:443", "0.0.0.0", 1),
	} {
		if got, err := parseSSLCerts(text); err == nil {
			t.Errorf("%s: accepted as %+v", name, got)
		}
	}
}

func TestRecord(t *testing.T) {
	out := filepath.Join(t.TempDir(), "record.json")
	h := windowsHost(t, "appcmd-site-default.xml", "netsh-sslcert-default.txt")
	if err := run(context.Background(), h.env("windows"), []string{"record", "-site", "Default Web Site", "-out", out}); err != nil {
		t.Fatal(err)
	}
	// The two programs are read from their fixed places, as separate
	// arguments.
	wantReads := [][]string{
		{`C:\Windows\System32\inetsrv\appcmd.exe`, "list", "site", "Default Web Site", "/config", "/xml"},
		{`C:\Windows\System32\netsh.exe`, "http", "show", "sslcert"},
	}
	if !reflect.DeepEqual(h.reads, wantReads) || len(h.cmds) != 0 {
		t.Fatalf("record ran %v and %v", h.reads, h.lines())
	}
	rec, err := loadRecord(out)
	if err != nil || !reflect.DeepEqual(rec, defaultRecord()) {
		t.Fatalf("record: %+v, %v", rec, err)
	}
	// It is the record of the V2 spike, and the file the tests print from.
	var want attach.WindowsRecord
	if err := json.Unmarshal([]byte(fixture(t, "record-default.json")), &want); err != nil || !reflect.DeepEqual(rec, want) {
		t.Fatalf("record-default.json: %+v, %v", want, err)
	}

	// A record is never overwritten: taken while attached it would
	// describe the moved site.
	before, _ := os.ReadFile(out)
	h = windowsHost(t, "appcmd-site-moved.xml", "netsh-sslcert-moved.txt")
	if err := run(context.Background(), h.env("windows"), []string{"record", "-site", "Default Web Site", "-out", out}); err == nil {
		t.Fatal("an existing record was replaced")
	}
	if after, _ := os.ReadFile(out); string(after) != string(before) || len(h.reads) != 0 {
		t.Fatal("the record changed")
	}

	refused := func(name, site, certs, siteName string) {
		t.Helper()
		path := filepath.Join(t.TempDir(), "r.json")
		h := windowsHost(t, site, certs)
		err := run(context.Background(), h.env("windows"), []string{"record", "-site", siteName, "-out", path})
		if err == nil {
			t.Errorf("%s: recorded", name)
		}
		if _, serr := os.Stat(path); serr == nil {
			t.Errorf("%s: a record file was written", name)
		}
	}
	// An https binding with no certificate binding found (other labels,
	// or none on the host) is not recorded as if it had none.
	refused("https without a certificate binding", "appcmd-site-default.xml", "netsh-sslcert-none.txt", "Default Web Site")
	// A site name that could not be one argument is refused before use.
	refused("site name", "appcmd-site-default.xml", "netsh-sslcert-default.txt", `Default" /commit:apphost`)
	h = windowsHost(t, "appcmd-site-default.xml", "netsh-sslcert-default.txt")
	if run(context.Background(), h.env("windows"), []string{"record", "-site", "a/b", "-out", filepath.Join(t.TempDir(), "r")}); len(h.reads) != 0 {
		t.Fatalf("a refused site name reached a program: %v", h.reads)
	}
	// SystemRoot must be a Windows directory.
	e := windowsHost(t, "appcmd-site-default.xml", "netsh-sslcert-default.txt").env("windows")
	e.getenv = func(string) string { return "" }
	if err := run(context.Background(), e, []string{"record", "-site", "Default Web Site", "-out", filepath.Join(t.TempDir(), "r")}); err == nil {
		t.Fatal("recorded with no SystemRoot")
	}
}

func writeRecord(t *testing.T, rec attach.WindowsRecord) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "record.json")
	data, _ := json.Marshal(rec)
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestPrintWindows(t *testing.T) {
	h := &host{}
	err := run(context.Background(), h.env("darwin"), []string{"print", "-record", filepath.Join("testdata", "record-default.json"), "-map", "80:8080,443:8443"})
	if err != nil {
		t.Fatal(err)
	}
	if got, want := h.stdout.String(), fixture(t, "print-windows-default.txt"); got != want {
		t.Fatalf("print:\n%s\nwant:\n%s", got, want)
	}
	if len(h.cmds) != 0 || len(h.reads) != 0 {
		t.Fatal("print started a program")
	}
}

func TestWindowsAttachDetach(t *testing.T) {
	ctx := context.Background()
	path := writeRecord(t, defaultRecord())
	move := attach.WindowsMove{Record: defaultRecord(), Ports: map[uint16]uint16{80: 8080, 443: 8443}}
	resolve := func(cmds []attach.Command) []string {
		var out []string
		for _, c := range cmds {
			s := c.String()
			s = strings.Replace(s, "appcmd.exe", `C:\Windows\System32\inetsrv\appcmd.exe`, 1)
			s = strings.Replace(s, "netsh.exe", `C:\Windows\System32\netsh.exe`, 1)
			out = append(out, s)
		}
		return out
	}
	wantMove, _ := move.MoveCommands()
	wantRestore, _ := move.RestoreCommands()

	// -loopback-port names one port; this site has two public ports.
	h := &host{}
	if err := run(ctx, h.env("windows"), []string{"attach", "-record", path, "-loopback-port", "8080"}); err == nil || len(h.cmds) != 0 {
		t.Fatalf("one loopback port for two public ports: %v", err)
	}
	// Detach before any attach has no port map to restore from.
	if err := run(ctx, h.env("windows"), []string{"detach", "-record", path}); err == nil || len(h.cmds) != 0 {
		t.Fatalf("detach with no port map: %v", err)
	}

	h = &host{}
	if err := run(ctx, h.env("windows"), []string{"attach", "-record", path, "-map", "80:8080,443:8443"}); err != nil {
		t.Fatal(err)
	}
	if got := h.lines(); !reflect.DeepEqual(got, resolve(wantMove)) {
		t.Fatalf("attach ran:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(resolve(wantMove), "\n"))
	}
	// The site name is one argument, spaces and all.
	if h.cmds[0].Argv[3] != "/site.name:Default Web Site" {
		t.Fatalf("site argument: %q", h.cmds[0].Argv)
	}
	if ports, err := loadMove(path); err != nil || !samePorts(ports, move.Ports) {
		t.Fatalf("port map file: %v, %v", ports, err)
	}
	// Attached with one map, a second attach with another is refused.
	h = &host{}
	if err := run(ctx, h.env("windows"), []string{"attach", "-record", path, "-map", "80:9080,443:9443"}); err == nil || len(h.cmds) != 0 {
		t.Fatalf("second attach with another map: %v", err)
	}

	// Detach, and the host is still as moved: drift, exit status 3, and
	// the port map is kept for the next attempt.
	h = windowsHost(t, "appcmd-site-moved.xml", "netsh-sslcert-moved.txt")
	err := run(ctx, h.env("windows"), []string{"detach", "-record", path})
	if !errors.Is(err, errDrift) {
		t.Fatalf("detach on a host that did not restore: %v", err)
	}
	for _, want := range []string{
		"drift: added: binding http|127.0.0.1:8080:|0",
		"drift: missing: binding https|*:443:|0",
		"drift: added: sslcert 127.0.0.1:8443|",
		"drift: missing: sslcert 0.0.0.0:443|",
	} {
		if !strings.Contains(h.stderr.String(), want) {
			t.Errorf("drift report lacks %q:\n%s", want, h.stderr.String())
		}
	}
	if _, err := loadMove(path); err != nil {
		t.Fatalf("the port map was removed on drift: %v", err)
	}

	// Detach, and the host matches the record.
	h = windowsHost(t, "appcmd-site-default.xml", "netsh-sslcert-default.txt")
	if err := run(ctx, h.env("windows"), []string{"detach", "-record", path}); err != nil {
		t.Fatalf("detach: %v\n%s", err, h.stderr.String())
	}
	if got := h.lines(); !reflect.DeepEqual(got, resolve(wantRestore)) {
		t.Fatalf("detach ran:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(resolve(wantRestore), "\n"))
	}
	if len(h.reads) != 2 || !strings.Contains(h.stdout.String(), "matches the record") {
		t.Fatalf("detach compared with %v, said %q", h.reads, h.stdout.String())
	}
	if _, err := os.Stat(movePath(path)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("the port map file is still there: %v", err)
	}

	// A restore command that fails is an error, and nothing is compared.
	h = windowsHost(t, "appcmd-site-default.xml", "netsh-sslcert-default.txt")
	h.fail = map[string]error{`C:\Windows\System32\inetsrv\appcmd.exe`: errors.New("access denied")}
	err = run(ctx, h.env("windows"), []string{"detach", "-record", path, "-map", "80:8080,443:8443"})
	if err == nil || errors.Is(err, errDrift) || len(h.reads) != 0 {
		t.Fatalf("failing restore: %v", err)
	}

	// One public port: -loopback-port is enough.
	single := attach.WindowsRecord{Site: "Shop", Bindings: []attach.SiteBinding{{Protocol: "http", Info: "*:80:"}, {Protocol: "http", Info: "10.0.0.5:80:shop.fixture.example"}}}
	path = writeRecord(t, single)
	h = &host{}
	if err := run(ctx, h.env("windows"), []string{"attach", "-record", path, "-loopback-port", "8080"}); err != nil {
		t.Fatal(err)
	}
	if got := h.lines(); len(got) != 1 || got[0] != `C:\Windows\System32\inetsrv\appcmd.exe set site /site.name:Shop /bindings:http/127.0.0.1:8080:,http/127.0.0.1:8080:shop.fixture.example` {
		t.Fatalf("single port attach ran %v", got)
	}
}

func TestWindowsRefusals(t *testing.T) {
	ctx := context.Background()
	for name, edit := range map[string]func(*attach.WindowsRecord){
		"server name indication":    func(r *attach.WindowsRecord) { r.Bindings[1].SSLFlags = 1 },
		"https with no certificate": func(r *attach.WindowsRecord) { r.SSLCerts = nil },
		"site name":                 func(r *attach.WindowsRecord) { r.Site = `x" /commit:apphost` },
		"certificate hash":          func(r *attach.WindowsRecord) { r.SSLCerts[0].CertHash = "00 && calc" },
	} {
		rec := defaultRecord()
		edit(&rec)
		h := &host{}
		if err := run(ctx, h.env("windows"), []string{"attach", "-record", writeRecord(t, rec), "-map", "80:8080,443:8443"}); err == nil || len(h.cmds) != 0 {
			t.Errorf("%s: attached (%v), ran %v", name, err, h.lines())
		}
	}
	// A record file with a field this build does not know is refused.
	path := filepath.Join(t.TempDir(), "r.json")
	os.WriteFile(path, []byte(`{"site":"Default Web Site","bindings":[{"protocol":"http","info":"*:80:","ssl_flags":0}],"sslcerts":[],"extra":1}`), 0o600)
	h := &host{}
	if err := run(ctx, h.env("windows"), []string{"attach", "-record", path, "-loopback-port", "8080"}); err == nil || len(h.cmds) != 0 {
		t.Fatalf("unknown field: %v", err)
	}
	// Only the two programs of the plan are ever resolved.
	if _, err := programPath(h.env("windows"), "cmd.exe"); err == nil {
		t.Fatal("cmd.exe was resolved")
	}
}

func TestSuperviseWindows(t *testing.T) {
	path := writeRecord(t, defaultRecord())
	// Not attached: there is no port map, so there is nothing to supervise.
	h := &host{}
	if err := run(context.Background(), h.env("windows"), []string{"supervise", "-record", path, "-probe", "127.0.0.1:47100"}); err == nil {
		t.Fatal("supervise started with no port map")
	}
	if err := os.WriteFile(movePath(path), encodeMove(map[uint16]uint16{80: 8080, 443: 8443}), 0o600); err != nil {
		t.Fatal(err)
	}
	// The front door is down: the bypass on Windows is the restore.
	h = &host{}
	lines := superviseUntil(t, h, "windows", []string{"supervise", "-record", path, "-probe", "127.0.0.1:47100", "-start-wait", "0s"}, 1)
	if lines[0].State != "bypassed" || !lines[0].FirstBypass {
		t.Fatalf("notice: %+v", lines[0])
	}
	// Rules a previous run may have left are cleared, then the bindings
	// are restored.
	got := h.lines()
	if len(got) != 5 || got[0] != `C:\Windows\System32\netsh.exe advfirewall firewall delete rule name=wea-bypass-limit` ||
		!strings.Contains(got[2], `appcmd.exe set site /site.name:Default Web Site /bindings:http/*:80:,https/*:443:`) {
		t.Fatalf("the supervisor ran:\n%s", strings.Join(got, "\n"))
	}
	// The port map stays: the host is bypassed, not detached.
	if _, err := loadMove(path); err != nil {
		t.Fatal(err)
	}
}

// seqOutput answers the supervisor's reads of the connection table from a
// list, one reading after another, and repeats the last.
type seqOutput struct {
	mu    sync.Mutex
	texts []string
	reads [][]string
}

func (s *seqOutput) output(_ context.Context, argv []string) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.reads = append(s.reads, argv)
	if len(s.texts) == 0 {
		return "", errors.New("no recorded output")
	}
	text := s.texts[0]
	if len(s.texts) > 1 {
		s.texts = s.texts[1:]
	}
	return text, nil
}

func netstatLines(src string, from, n int) string {
	var b strings.Builder
	b.WriteString("\r\nActive Connections\r\n\r\n  Proto  Local Address          Foreign Address        State\r\n")
	for i := 0; i < n; i++ {
		fmt.Fprintf(&b, "  TCP    192.0.2.10:80          %s:%d     ESTABLISHED\r\n", src, from+i)
	}
	return b.String()
}

// stubRedirect records the order of the redirect's own steps among the
// firewall commands.
type stubRedirect struct{ h *host }

func (r stubRedirect) Remove(ctx context.Context) error {
	return r.h.Run(ctx, attach.Command{Argv: []string{"REMOVE"}})
}
func (r stubRedirect) Restore(ctx context.Context) error {
	return r.h.Run(ctx, attach.Command{Argv: []string{"RESTORE"}})
}

// While a Windows host is bypassed the supervisor keeps the rule set of the
// per-source limit: a source over the limit gets a block rule, the rule goes
// when its time is up, and every rule goes when the redirect returns.
func TestWindowsBypassLimitRules(t *testing.T) {
	const netsh = `C:\Windows\System32\netsh.exe advfirewall firewall `
	h := &host{}
	e := h.env("windows")
	table := &seqOutput{texts: []string{
		netstatLines("198.51.100.7", 1000, 3),  // baseline
		netstatLines("198.51.100.7", 2000, 2),  // inside the limit
		netstatLines("198.51.100.7", 3000, 40), // over it
		netstatLines("203.0.113.9", 4000, 1),
	}}
	e.output = table.output
	l := newLimited(e, stubRedirect{h}, attach.BypassLimit{Rate: 5, Burst: 10}, []uint16{80, 443})
	var _ attach.BypassTicker = l
	ctx := context.Background()
	now := time.Unix(1_800_000_000, 0)

	if err := l.Remove(ctx); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 4; i++ {
		if err := l.BypassTick(ctx, now.Add(time.Duration(i)*time.Second)); err != nil {
			t.Fatal(err)
		}
	}
	// The block runs out.
	if err := l.BypassTick(ctx, now.Add(2*time.Second+attach.BlockTime)); err != nil {
		t.Fatal(err)
	}
	if err := l.Restore(ctx); err != nil {
		t.Fatal(err)
	}
	want := []string{
		netsh + "delete rule name=wea-bypass-limit",
		"REMOVE",
		netsh + "add rule name=wea-bypass-limit dir=in action=block protocol=TCP localport=80,443 remoteip=198.51.100.7",
		netsh + "delete rule name=wea-bypass-limit remoteip=198.51.100.7",
		"RESTORE",
		netsh + "delete rule name=wea-bypass-limit",
	}
	if got := h.lines(); !reflect.DeepEqual(got, want) {
		t.Fatalf("commands:\n%s", strings.Join(got, "\n"))
	}
	// The connection table is only read, with the resolved program.
	for _, r := range table.reads {
		if strings.Join(r, " ") != `C:\Windows\System32\netstat.exe -n` {
			t.Fatalf("read %v", r)
		}
	}

	// A table that cannot be read, or a rule that cannot be added, is an
	// error the supervisor reports.
	e.output = (&seqOutput{}).output
	if err := l.BypassTick(ctx, now); err == nil {
		t.Fatal("an unreadable connection table was not reported")
	}
	h2 := &host{fail: map[string]error{`C:\Windows\System32\netsh.exe`: errors.New("access denied")}}
	e2 := h2.env("windows")
	e2.output = (&seqOutput{texts: []string{netstatLines("198.51.100.7", 1, 1), netstatLines("198.51.100.7", 100, 50)}}).output
	l2 := newLimited(e2, stubRedirect{h2}, attach.BypassLimit{Rate: 5, Burst: 10}, []uint16{80})
	l2.BypassTick(ctx, now)
	if err := l2.BypassTick(ctx, now.Add(time.Second)); err == nil || !strings.Contains(err.Error(), "198.51.100.7") {
		t.Fatalf("a failed block: %v", err)
	}
	// A restore that fails keeps the rules: the limit stays until the
	// filter is back.
	h3 := &host{fail: map[string]error{"RESTORE": errors.New("busy")}}
	l3 := newLimited(h3.env("windows"), stubRedirect{h3}, attach.BypassLimit{}, []uint16{80})
	if err := l3.Restore(ctx); err == nil || len(h3.lines()) != 1 {
		t.Fatalf("failed restore: %v, ran %v", err, h3.lines())
	}
}

// The supervisor on Windows, end to end on recorded output: bypass, then a
// source over the limit is blocked.
func TestSuperviseWindowsBlocks(t *testing.T) {
	path := writeRecord(t, defaultRecord())
	if err := os.WriteFile(movePath(path), encodeMove(map[uint16]uint16{80: 8080, 443: 8443}), 0o600); err != nil {
		t.Fatal(err)
	}
	h := &host{}
	e := h.env("windows")
	e.output = (&seqOutput{texts: []string{netstatLines("198.51.100.7", 1000, 1), netstatLines("198.51.100.7", 2000, 300)}}).output
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- run(ctx, e, []string{"supervise", "-record", path, "-probe", "127.0.0.1:47100", "-start-wait", "0s", "-bypass-rate", "20"})
	}()
	block := `C:\Windows\System32\netsh.exe advfirewall firewall add rule name=wea-bypass-limit dir=in action=block protocol=TCP localport=80,443 remoteip=198.51.100.7`
	deadline := time.Now().Add(10 * time.Second)
	for {
		got := h.lines()
		if len(got) > 0 && got[len(got)-1] == block {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("no block rule; the supervisor ran:\n%s\n%s", strings.Join(got, "\n"), h.stdout.String())
		}
		time.Sleep(5 * time.Millisecond)
	}
	cancel()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	// The limit cannot be turned off.
	if err := run(context.Background(), h.env("windows"), []string{"supervise", "-record", path, "-probe", "127.0.0.1:47100", "-bypass-rate", "0"}); err == nil {
		t.Fatal("-bypass-rate 0 was accepted")
	}
}
