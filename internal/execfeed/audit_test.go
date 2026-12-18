package execfeed

import (
	"fmt"
	"net/netip"
	"os"
	"reflect"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	cases "web-edge-agent/internal/case"
)

var t0 = time.Date(2026, 12, 6, 10, 0, 0, 0, time.UTC)

// procFixture is the recorded /proc of the lab host: the workers are alive,
// the short-lived children are already gone.
func procFixture() fstest.MapFS {
	return fstest.MapFS{
		"2210/cgroup": {Data: []byte("0::/system.slice/apache2.service\n")},
		"2210/comm":   {Data: []byte("apache2\n")},
		"915/cgroup":  {Data: []byte("0::/system.slice/php8.2-fpm.service\n")},
		"915/comm":    {Data: []byte("php-fpm8.2\n")},
		"901/comm":    {Data: []byte("php-fpm8.2\n")},
		"640/cgroup":  {Data: []byte("0::/system.slice/shop-gunicorn.service\n")},
		"640/comm":    {Data: []byte("gunicorn\n")},
	}
}

func classifier() *Classifier {
	return &Classifier{
		Units: []Unit{
			{Name: "apache2.service", Site: "shop", Product: "apache", Root: "/var/www/html"},
			{Name: "php8.2-fpm.service", Site: "shop", Product: "php-fpm", Root: "/var/www/html"},
			{Name: "shop-gunicorn.service", Site: "api", Product: "gunicorn", Root: "/srv/app"},
		},
		Baseline: map[string][]string{"gunicorn": {"python3"}, "apache": {"rotatelogs"}},
	}
}

func fixture(t *testing.T, names ...string) []byte {
	t.Helper()
	var out []byte
	for _, n := range names {
		b, err := os.ReadFile("testdata/" + n)
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, b...)
	}
	return out
}

func auditOver(log []byte) (*Audit, fstest.MapFS) {
	fsys := fstest.MapFS{DefaultAuditLog: {Data: log}}
	return &Audit{FS: fsys, Proc: procFixture(), ReadExisting: true}, fsys
}

func poll(t *testing.T, a *Audit, at time.Time) Report {
	t.Helper()
	rep, err := a.Poll(at)
	if err != nil {
		t.Fatal(err)
	}
	return rep
}

func TestApacheWorkerShellIsShellSignal(t *testing.T) {
	a, _ := auditOver(fixture(t, "audit-shell.log"))
	rep := poll(t, a, t0)
	if len(rep.Events) != 1 || rep.Malformed != 0 || rep.Incomplete != 0 {
		t.Fatalf("report: %+v", rep)
	}
	ev := rep.Events[0]
	want := Event{
		Kind: KindExec, At: time.Unix(1796559000, 101e6).UTC(), ID: 5001, PID: 2305, PPID: 2210,
		Exe: "/usr/bin/dash", ParentExe: "apache2", Argv: []string{"sh", "-c", "id -u"},
		Cwd: "/var/www/html", UID: 33, AUID: -1, Unit: "apache2.service", Key: KeyExec,
	}
	if !reflect.DeepEqual(ev, want) {
		t.Fatalf("event\n got %+v\nwant %+v", ev, want)
	}
	sig, ok := classifier().Classify(ev)
	if !ok || sig.Kind != SignalShell || sig.Class != ClassShell || sig.Unit != "apache2.service" || sig.Site != "shop" {
		t.Fatalf("signal: %+v ok=%v", sig, ok)
	}
	if sig.Source != cases.SourceOS || !sig.MayTrigger(cases.KillChild) || !sig.MayTrigger(cases.HoldService) {
		t.Fatalf("an OS signal must be allowed to trigger OS actions: %+v", sig.Source)
	}
	// The command line stays on the host.
	for _, d := range sig.Detail() {
		if strings.Contains(d, "id -u") || strings.Contains(d, "-c") {
			t.Fatalf("detail carries the command line: %q", d)
		}
	}
	if len(sig.Detail()) != 2 {
		t.Fatalf("detail: %q", sig.Detail())
	}
}

func TestBaselineChildIsNotASignal(t *testing.T) {
	a, _ := auditOver(fixture(t, "audit-baseline.log"))
	rep := poll(t, a, t0)
	if len(rep.Events) != 1 {
		t.Fatalf("report: %+v", rep)
	}
	ev := rep.Events[0]
	if ev.Unit != "shop-gunicorn.service" || ev.Exe != "/usr/bin/python3.11" {
		t.Fatalf("event: %+v", ev)
	}
	c := classifier()
	if sig, ok := c.Classify(ev); ok {
		t.Fatalf("a baseline child opened a signal: %+v", sig)
	}
	if c.Unexpected(ev) {
		t.Fatal("a baseline child is not unexpected")
	}
	// The same child with no baseline entry is the shell rule.
	c.Baseline = nil
	if sig, ok := c.Classify(ev); !ok || sig.Class != ClassInterpreter {
		t.Fatalf("off the baseline: %+v ok=%v", sig, ok)
	}
	// A process outside every site unit is never a signal.
	ev.Unit = "cron.service"
	if _, ok := c.Classify(ev); ok {
		t.Fatal("a unit that is not a site unit opened a signal")
	}
	ev.Unit = ""
	if _, ok := c.Classify(ev); ok {
		t.Fatal("an unplaced process opened a signal")
	}
}

func TestPHPFPMMetadataConnectIsConnectionSignal(t *testing.T) {
	a, _ := auditOver(fixture(t, "audit-connect.log"))
	rep := poll(t, a, t0)
	if len(rep.Events) != 1 {
		t.Fatalf("report: %+v", rep)
	}
	ev := rep.Events[0]
	dest := netip.MustParseAddrPort("169.254.169.254:80")
	if ev.Kind != KindConnect || ev.Dest != dest || ev.Unit != "php8.2-fpm.service" || ev.PID != 915 || ev.Exe != "/usr/sbin/php-fpm8.2" {
		t.Fatalf("event: %+v", ev)
	}
	sig, ok := classifier().Classify(ev)
	if !ok || sig.Kind != SignalConnection || sig.Dest != dest || !sig.Metadata || sig.Loopback || sig.Source != cases.SourceOS {
		t.Fatalf("signal: %+v ok=%v", sig, ok)
	}
	if !sig.MayTrigger(cases.BlockDestination) {
		t.Fatal("a connection signal from the OS may block a destination")
	}
}

func TestOtherRecords(t *testing.T) {
	a, _ := auditOver(fixture(t, "audit-other.log"))
	rep := poll(t, a, t0)
	// The IPv6 connect is reported. The unix socket and the exec that failed
	// are not.
	if len(rep.Events) != 1 || rep.Malformed != 0 {
		t.Fatalf("report: %+v", rep)
	}
	if got := rep.Events[0].Dest; got != netip.MustParseAddrPort("[2001:db8::1]:443") {
		t.Fatalf("dest: %v", got)
	}
}

func TestMultiRecordAssembly(t *testing.T) {
	a, _ := auditOver(fixture(t, "audit-interleaved.log"))
	rep := poll(t, a, t0)
	// The first event closes with its PROCTITLE. The second has no closing
	// record and waits one pass.
	if len(rep.Events) != 1 || rep.Events[0].ID != 5020 {
		t.Fatalf("first pass: %+v", rep)
	}
	wantArg := "echo " + strings.Repeat("A", 40) + strings.Repeat("B", 40) + " done"
	if got := rep.Events[0].Argv; len(got) != 3 || got[2] != wantArg || got[0] != "sh" {
		t.Fatalf("argv pieces not joined: %q", got)
	}
	rep = poll(t, a, t0.Add(time.Second))
	if len(rep.Events) != 1 || rep.Events[0].ID != 5021 || rep.Events[0].Exe != "/usr/bin/perl5.36.0" {
		t.Fatalf("second pass: %+v", rep)
	}
	if !reflect.DeepEqual(rep.Events[0].Argv, []string{"perl", "-v"}) || rep.Events[0].Cwd != "/var/www/html" {
		t.Fatalf("event: %+v", rep.Events[0])
	}
	if sig, ok := classifier().Classify(rep.Events[0]); !ok || sig.Class != ClassInterpreter {
		t.Fatalf("signal: %+v", sig)
	}
	if rep = poll(t, a, t0.Add(2*time.Second)); len(rep.Events) != 0 || len(a.pending) != 0 {
		t.Fatalf("third pass: %+v pending=%d", rep, len(a.pending))
	}
}

func TestMalformedLinesAreSkipped(t *testing.T) {
	a, _ := auditOver(fixture(t, "audit-malformed.log"))
	rep := poll(t, a, t0)
	if len(rep.Events) != 2 || rep.Events[0].ID != 5001 || rep.Events[1].ID != 5010 {
		t.Fatalf("the good events around the bad lines were not read: %+v", rep)
	}
	if rep.Malformed != 7 || rep.Oversize != 1 {
		t.Fatalf("malformed=%d oversize=%d, want 7 and 1", rep.Malformed, rep.Oversize)
	}
	rep = poll(t, a, t0.Add(time.Second))
	if len(rep.Events) != 0 || rep.Incomplete != 2 {
		t.Fatalf("the two records with no usable SYSCALL should end incomplete: %+v", rep)
	}
}

func TestTailReadsOnlyNewCompleteLines(t *testing.T) {
	shell, conn := fixture(t, "audit-shell.log"), fixture(t, "audit-connect.log")
	fsys := fstest.MapFS{DefaultAuditLog: {Data: shell}}
	a := &Audit{FS: fsys, Proc: procFixture()}
	if rep := poll(t, a, t0); len(rep.Events) != 0 || rep.Lines != 0 {
		t.Fatalf("lines written before the agent watched are not new: %+v", rep)
	}
	// Half a line is left for the next pass.
	cut := len(conn) - 40
	fsys[DefaultAuditLog] = &fstest.MapFile{Data: append(append([]byte(nil), shell...), conn[:cut]...)}
	if rep := poll(t, a, t0.Add(time.Second)); len(rep.Events) != 0 {
		t.Fatalf("an event was yielded before its last record: %+v", rep)
	}
	fsys[DefaultAuditLog] = &fstest.MapFile{Data: append(append([]byte(nil), shell...), conn...)}
	rep := poll(t, a, t0.Add(2*time.Second))
	if len(rep.Events) != 1 || rep.Events[0].ID != 5010 || rep.Malformed != 0 {
		t.Fatalf("after the line was completed: %+v", rep)
	}
	if rep = poll(t, a, t0.Add(3*time.Second)); len(rep.Events) != 0 || rep.More {
		t.Fatalf("nothing new: %+v", rep)
	}
}

func TestRotation(t *testing.T) {
	shell, conn, base := fixture(t, "audit-shell.log"), fixture(t, "audit-connect.log"), fixture(t, "audit-baseline.log")
	a, fsys := auditOver(shell)
	if rep := poll(t, a, t0); len(rep.Events) != 1 {
		t.Fatalf("before rotation: %+v", rep)
	}
	// The log gains an event and is then rotated before the next pass. The
	// new log is already longer than the cursor.
	fsys[DefaultAuditLog+".1"] = &fstest.MapFile{Data: append(append([]byte(nil), shell...), conn...)}
	fsys[DefaultAuditLog] = &fstest.MapFile{Data: append(append([]byte(nil), base...), shell...)}
	rep := poll(t, a, t0.Add(time.Second))
	if !rep.Restarted || rep.Lost || !rep.More || len(rep.Events) != 1 || rep.Events[0].ID != 5010 {
		t.Fatalf("the unread end of the rotated log: %+v", rep)
	}
	rep = poll(t, a, t0.Add(2*time.Second))
	if rep.Restarted || rep.More || len(rep.Events) != 2 || rep.Events[0].ID != 5004 || rep.Events[1].ID != 5001 {
		t.Fatalf("the new log from its start: %+v", rep)
	}
	if rep = poll(t, a, t0.Add(3*time.Second)); len(rep.Events) != 0 || rep.Restarted {
		t.Fatalf("settled: %+v", rep)
	}

	// Truncated in place with no rotated copy: reading starts again and the
	// report says events may be missing.
	fsys[DefaultAuditLog] = &fstest.MapFile{Data: conn}
	delete(fsys, DefaultAuditLog+".1")
	rep = poll(t, a, t0.Add(4*time.Second))
	if !rep.Restarted || !rep.Lost || !rep.More {
		t.Fatalf("truncation: %+v", rep)
	}
	if rep = poll(t, a, t0.Add(5*time.Second)); len(rep.Events) != 1 || rep.Events[0].ID != 5010 {
		t.Fatalf("after truncation: %+v", rep)
	}
}

func TestMissingLogIsBlind(t *testing.T) {
	a := &Audit{FS: fstest.MapFS{}}
	rep := poll(t, a, t0)
	if !rep.Blind || len(rep.Events) != 0 {
		t.Fatalf("report: %+v", rep)
	}
	if _, err := (&Audit{}).Poll(t0); err == nil {
		t.Fatal("no file system is an error")
	}
	if _, err := (&Audit{FS: fstest.MapFS{}, Path: "../etc/shadow"}).Poll(t0); err == nil {
		t.Fatal("a path outside the root is an error")
	}
}

// manyExecs writes n complete exec events for the apache2 worker.
func manyExecs(n int, closing bool) []byte {
	var b strings.Builder
	for i := 0; i < n; i++ {
		id := fmt.Sprintf("1796559100.000:%d", 7000+i)
		fmt.Fprintf(&b, "type=SYSCALL msg=audit(%s): arch=c000003e syscall=59 success=yes exit=0 ppid=2210 pid=%d uid=33 comm=\"sh\" exe=\"/usr/bin/dash\" key=\"wea_exec\"\n", id, 3000+i)
		fmt.Fprintf(&b, "type=EXECVE msg=audit(%s): argc=1 a0=\"sh\"\n", id)
		if closing {
			fmt.Fprintf(&b, "type=PROCTITLE msg=audit(%s): proctitle=\"sh\"\n", id)
		}
	}
	return []byte(b.String())
}

func TestPerSecondCapDelaysAndDropsNothing(t *testing.T) {
	a, _ := auditOver(manyExecs(11, true))
	a.MaxPerSecond = 4
	var ids []uint64
	now := t0
	for pass := 0; pass < 10; pass++ {
		rep := poll(t, a, now)
		if len(rep.Events) > 4 {
			t.Fatalf("pass %d yielded %d events over a cap of 4", pass, len(rep.Events))
		}
		for _, ev := range rep.Events {
			ids = append(ids, ev.ID)
		}
		if !rep.More {
			break
		}
		now = now.Add(time.Second)
	}
	if len(ids) != 11 {
		t.Fatalf("read %d of 11 events: %v", len(ids), ids)
	}
	for i, id := range ids {
		if id != uint64(7000+i) {
			t.Fatalf("order or loss at %d: %v", i, ids)
		}
	}
	// A long gap does not build an unbounded allowance.
	p := pace{last: t0}
	if got := p.budget(t0.Add(time.Hour), 4); got != 4*maxBurstSeconds {
		t.Fatalf("budget after an hour: %d", got)
	}
}

func TestMemoryIsBounded(t *testing.T) {
	// Events that never close: the oldest is finished when a new one needs
	// its place.
	a, _ := auditOver(manyExecs(MaxPending+50, false))
	a.MaxPerSecond = 1 << 20
	rep := poll(t, a, t0)
	if len(a.pending) > MaxPending || len(a.order) > MaxPending {
		t.Fatalf("pending grew to %d", len(a.pending))
	}
	if len(rep.Events) != 50 {
		t.Fatalf("events pushed out: %d", len(rep.Events))
	}
	if len(a.procs.m) > MaxTracked {
		t.Fatalf("tracked grew to %d", len(a.procs.m))
	}
	// The command line of one event is cut at the caps.
	var b strings.Builder
	b.WriteString("type=SYSCALL msg=audit(1796559200.000:9000): arch=c000003e syscall=59 success=yes pid=4000 ppid=2210 uid=33 exe=\"/usr/bin/dash\"\n")
	b.WriteString("type=EXECVE msg=audit(1796559200.000:9000): argc=200")
	for i := 0; i < 200; i++ {
		fmt.Fprintf(&b, " a%d=\"%s\"", i, strings.Repeat("x", 50))
	}
	b.WriteString("\n")
	for i := 0; i < 20; i++ {
		fmt.Fprintf(&b, "type=EXECVE msg=audit(1796559200.000:9000): a1[%d]=\"%s\"\n", i, strings.Repeat("y", 1000))
	}
	b.WriteString("type=EOE msg=audit(1796559200.000:9000): \n")
	a, _ = auditOver([]byte(b.String()))
	rep = poll(t, a, t0)
	if len(rep.Events) != 1 {
		t.Fatalf("report: %+v", rep)
	}
	ev := rep.Events[0]
	size := 0
	for _, s := range ev.Argv {
		size += len(s)
	}
	if !ev.ArgvCut || len(ev.Argv) > MaxArgs || size > MaxArgBytes {
		t.Fatalf("argv not cut: cut=%v args=%d bytes=%d", ev.ArgvCut, len(ev.Argv), size)
	}
	// The tracker lets its oldest entry go.
	var tr tracker[int]
	for i := 0; i < MaxTracked+10; i++ {
		tr.put(i, tracked{unit: "u"})
	}
	if _, ok := tr.get(0); ok || len(tr.m) != MaxTracked || len(tr.order) != MaxTracked {
		t.Fatalf("tracker holds %d", len(tr.m))
	}
}

func TestUnitComesFromRecordedCgroupWhenProcessIsGone(t *testing.T) {
	// The shell starts while its parent is alive; later it connects after
	// both are gone from /proc.
	log := append(fixture(t, "audit-shell.log"),
		[]byte("type=SYSCALL msg=audit(1796559001.000:5002): arch=c000003e syscall=42 success=yes exit=0 ppid=2210 pid=2305 uid=33 comm=\"sh\" exe=\"/usr/bin/dash\" key=\"wea_net\"\n"+
			"type=SOCKADDR msg=audit(1796559001.000:5002): saddr=020001BBC0000201\n"+
			"type=PROCTITLE msg=audit(1796559001.000:5002): proctitle=\"sh\"\n")...)
	fsys := fstest.MapFS{DefaultAuditLog: {Data: log[:len(fixture(t, "audit-shell.log"))]}}
	a := &Audit{FS: fsys, Proc: procFixture(), ReadExisting: true}
	poll(t, a, t0)
	a.Proc = fstest.MapFS{}
	fsys[DefaultAuditLog] = &fstest.MapFile{Data: log}
	rep := poll(t, a, t0.Add(time.Second))
	if len(rep.Events) != 1 || rep.Events[0].Unit != "apache2.service" || rep.Events[0].Dest != netip.MustParseAddrPort("192.0.2.1:443") {
		t.Fatalf("report: %+v", rep)
	}
}

func TestUnitFromCgroup(t *testing.T) {
	for text, want := range map[string]string{
		"0::/system.slice/apache2.service\n":                                                "apache2.service",
		"0::/system.slice/system-php\\x2dfpm.slice/php-fpm@www.service\n":                   "php-fpm@www.service",
		"12:pids:/system.slice/nginx.service\n1:name=systemd:/system.slice/nginx.service\n": "nginx.service",
		"0::/user.slice/user-1000.slice/session-3.scope\n":                                  "session-3.scope",
		"0::/system.slice/tomcat10.service/app\n":                                           "tomcat10.service",
		"0::/\n":                                 "",
		"":                                       "",
		"garbage":                                "",
		"0::/system.slice/bad name;rm.service\n": "",
		"3:cpu:/system.slice/onlycontroller.service": "",
	} {
		if got := UnitFromCgroup(text); got != want {
			t.Errorf("UnitFromCgroup(%q) = %q, want %q", text, got, want)
		}
	}
}

func TestAuditRules(t *testing.T) {
	rules := AuditRules(nil)
	want := [][]string{
		{"-a", "always,exit", "-F", "arch=b64", "-S", "execve", "-S", "execveat", "-k", "wea_exec"},
		{"-a", "always,exit", "-F", "arch=b32", "-S", "execve", "-S", "execveat", "-k", "wea_exec"},
		{"-a", "always,exit", "-F", "arch=b64", "-S", "connect", "-k", "wea_net"},
		{"-a", "always,exit", "-F", "arch=b32", "-S", "connect", "-k", "wea_net"},
		{"-a", "always,exit", "-F", "arch=b32", "-S", "socketcall", "-F", "a0=3", "-k", "wea_net"},
	}
	if !reflect.DeepEqual(rules, want) {
		t.Fatalf("rules:\n%v", rules)
	}
	scoped := AuditRules([]int{33, 33, -1, 1001})
	if len(scoped) != 10 {
		t.Fatalf("two users give ten rules, got %d", len(scoped))
	}
	if got := strings.Join(scoped[2], " "); got != "-a always,exit -F arch=b64 -S connect -F uid=33 -k wea_net" {
		t.Fatalf("scoped rule: %s", got)
	}
	text := AuditRulesText(nil)
	if n := strings.Count(text, "\n-a always,exit "); n != 5 || !strings.HasPrefix(text, "#") {
		t.Fatalf("text:\n%s", text)
	}
	for _, r := range append(rules, scoped...) {
		for _, arg := range r {
			if strings.ContainsAny(arg, " \t\n;|&$`") {
				t.Fatalf("argument %q is not one plain argument", arg)
			}
		}
	}
}

func TestFileHook(t *testing.T) {
	c := classifier()
	c.Units = append(c.Units, Unit{Name: `IIS AppPool\DefaultAppPool`, Site: "intranet", Product: "iis", Root: `C:\inetpub\wwwroot`})
	sig, ok := c.File("/var/www/html/uploads/new.php", t0)
	if !ok || sig.Kind != SignalFile || sig.Source != cases.SourceOS || sig.Site != "shop" || sig.Path != "/var/www/html/uploads/new.php" {
		t.Fatalf("signal: %+v ok=%v", sig, ok)
	}
	if !sig.MayTrigger(cases.Quarantine) || len(sig.Detail()) != 1 {
		t.Fatalf("file signal: %+v", sig)
	}
	if sig, ok = c.File(`c:\INETPUB\wwwroot\app\x.aspx`, t0); !ok || sig.Unit != `IIS AppPool\DefaultAppPool` {
		t.Fatalf("windows root: %+v ok=%v", sig, ok)
	}
	for _, p := range []string{"/var/www/html", "/var/www/html-old/x.php", "/var/www/html/../secret", "/etc/passwd", "", `C:\inetpub\wwwroot2\x`} {
		if sig, ok := c.File(p, t0); ok {
			t.Errorf("%q is not under a site root: %+v", p, sig)
		}
	}
}

func TestTransferToolNeedsAWebWorkerParent(t *testing.T) {
	c := classifier()
	ev := Event{Kind: KindExec, Unit: "apache2.service", Exe: "/usr/bin/curl", ParentExe: "/usr/sbin/apache2", PID: 10, PPID: 9}
	if sig, ok := c.Classify(ev); !ok || sig.Class != ClassTransfer {
		t.Fatalf("curl from a web worker: %+v ok=%v", sig, ok)
	}
	ev.ParentExe = "/usr/sbin/logrotate"
	if _, ok := c.Classify(ev); ok {
		t.Fatal("curl from a program that is not a web worker is not the shell rule")
	}
	ev.ParentExe = ""
	if _, ok := c.Classify(ev); !ok {
		t.Fatal("a parent that cannot be named is not taken to be harmless")
	}
	for image, want := range map[string]Class{
		"/bin/bash": ClassShell, "/usr/bin/zsh": ClassShell, `C:\Windows\System32\cmd.exe`: ClassShell,
		`C:\Windows\System32\WindowsPowerShell\v1.0\PowerShell.EXE`: ClassShell, `C:\Program Files\PowerShell\7\pwsh.exe`: ClassShell,
		"/usr/bin/python3": ClassInterpreter, "/usr/bin/perl": ClassInterpreter, "/usr/bin/psql": ClassDBClient,
	} {
		sig, ok := c.Classify(Event{Kind: KindExec, Unit: "apache2.service", Exe: image, ParentExe: "apache2"})
		if !ok || sig.Class != want {
			t.Errorf("%s: %+v ok=%v, want %s", image, sig.Class, ok, want)
		}
	}
	for _, image := range []string{"/usr/bin/rotatelogs", "/usr/sbin/apache2", "/usr/bin/shred", "/usr/bin/bashful"} {
		if sig, ok := c.Classify(Event{Kind: KindExec, Unit: "apache2.service", Exe: image, ParentExe: "apache2"}); ok {
			t.Errorf("%s is not a shell: %+v", image, sig)
		}
	}
}

func TestSurveyToolNeedsAWebWorkerParent(t *testing.T) {
	c := classifier()
	for _, exe := range []string{"/usr/bin/id", "/usr/bin/whoami", "/usr/bin/ps", "/usr/bin/ss", `C:\Windows\System32\net1.exe`} {
		ev := Event{Kind: KindExec, Unit: "apache2.service", Exe: exe, ParentExe: "/usr/lib/jvm/java-17/bin/java", PID: 10, PPID: 9}
		if sig, ok := c.Classify(ev); !ok || sig.Class != ClassSurvey || sig.Kind != SignalShell {
			t.Fatalf("%s from a web worker: %+v ok=%v", exe, sig, ok)
		}
		// Started by a shell, the shell is what the rule is about.
		ev.ParentExe = "/usr/bin/dash"
		if _, ok := c.Classify(ev); ok {
			t.Fatalf("%s from a program that is not a web worker is not the shell rule", exe)
		}
	}
	for _, exe := range []string{"/usr/bin/cat", "/usr/bin/ls", "/usr/bin/hostname", "/usr/bin/identify"} {
		ev := Event{Kind: KindExec, Unit: "apache2.service", Exe: exe, ParentExe: "/usr/sbin/apache2", PID: 10, PPID: 9}
		if _, ok := c.Classify(ev); ok {
			t.Fatalf("%s has no class", exe)
		}
	}
}
