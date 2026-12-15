package agent

import (
	"context"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	cases "web-edge-agent/internal/case"
	"web-edge-agent/internal/checks"
	"web-edge-agent/internal/egress"
	"web-edge-agent/internal/pack"
)

// auditExec is one program start as auditd writes it.
func auditExec(serial, pid, ppid int, auid, exe string) string {
	return fmt.Sprintf("type=SYSCALL msg=audit(1796551300.010:%d): arch=c000003e syscall=59 success=yes exit=0 a0=55d0 a1=55d1 a2=55d2 a3=8 items=2 ppid=%d pid=%d auid=%s uid=33 gid=33 euid=33 comm=\"x\" exe=\"%s\" key=\"wea_exec\"\n"+
		"type=EXECVE msg=audit(1796551300.010:%d): argc=1 a0=\"x\"\n"+
		"type=PROCTITLE msg=audit(1796551300.010:%d): proctitle=78\n", serial, ppid, pid, auid, exe, serial, serial)
}

const noLogin = "4294967295"

// A new script whose name holds a space or a byte outside ASCII is written
// to the audit log as hex. It is still a new script.
func TestNewScriptWithAnEncodedName(t *testing.T) {
	c, log := newFeed(t, nil)
	name := func(s string) string { return strings.ToUpper(hex.EncodeToString([]byte(s))) }
	for i, file := range []string{"uploads/a b.php", "uploads/caf\u00e9.php"} {
		serial := 920 + i
		c.feedLog(t, log, fmt.Sprintf("type=SYSCALL msg=audit(1796551300.010:%d): arch=c000003e syscall=257 success=yes exit=7 a0=ffffff9c a1=7ffd a2=241 a3=1b6 items=2 ppid=100 pid=110 auid=4294967295 uid=33 gid=33 comm=\"w\" exe=\"/usr/sbin/fixture-worker\" key=\"wea_site\"\n"+
			"type=CWD msg=audit(1796551300.010:%d): cwd=\"/var/www/fixture\"\n"+
			"type=PATH msg=audit(1796551300.010:%d): item=1 name=%s inode=912 nametype=CREATE\n"+
			"type=PROCTITLE msg=audit(1796551300.010:%d): proctitle=77\n", serial, serial, serial, name(file), serial))
	}
	c.a.pollFeed(context.Background(), t0.Add(200*time.Second))
	list := casesByRule(c.a)[RuleNewScript]
	if len(list) != 2 {
		t.Fatalf("want a case for each new script, got %+v", c.a.Book().List())
	}
	for i, want := range []string{"a b.php", "caf\u00e9.php"} {
		if key := hashKey("new-file", "fixture-site\x00"+filepath.Join(c.root, "uploads", want)); list[i].Key != key {
			t.Fatalf("case %d is not the case of %q: %+v", i, want, list[i])
		}
	}
}

// A 32-bit program connects through socketcall. The connect is read like
// any other.
func TestSocketcallConnectIsRead(t *testing.T) {
	c, log := newFeed(t, nil)
	c.feedLog(t, log, "type=SYSCALL msg=audit(1796551300.010:930): arch=40000003 syscall=102 success=no exit=-115 a0=3 a1=ffd0 a2=0 a3=0 items=0 ppid=100 pid=110 auid=4294967295 uid=33 gid=33 comm=\"w\" exe=\"/usr/sbin/fixture-worker\" key=\"wea_net\"\n"+
		"type=SOCKADDR msg=audit(1796551300.010:930): saddr=02000050A9FEA9FE0000000000000000\n"+
		"type=PROCTITLE msg=audit(1796551300.010:930): proctitle=77\n")
	c.a.pollFeed(context.Background(), t0.Add(200*time.Second))
	list := c.a.Book().List()
	if len(list) != 1 || list[0].Rule != egress.Rule || list[0].Unit != "fixture.service" {
		t.Fatalf("a socketcall connect: %+v", list)
	}
}

const askUIDs = "ps -e -o uid=,cgroup="

// A shell whose process is gone and whose parent left it to process 1 has
// nothing to place it by but its account. It is one needs_help case that
// names the unit that runs as that account, and nothing is held. A shell of
// a login session is not such a case.
func TestShellLeftToInit(t *testing.T) {
	c, log := newFeed(t, arm(RuleShell, cases.HoldService))
	c.host.outputs[askUIDs] = "    0 0::/init.scope\n   33 0::/system.slice/fixture.service\n   33 0::/system.slice/fixture.service\n 1000 0::/user.slice/user-1000.slice/session-3.scope\n"
	c.feedLog(t, log, auditExec(940, 4321, 1, noLogin, "/usr/bin/dash"), auditExec(941, 4322, 1, "1000", "/usr/bin/dash"))
	c.a.pollFeed(context.Background(), t0.Add(200*time.Second))
	list := otherCases(c.a.Book().List())
	if len(list) != 1 || list[0].Rule != RuleShell || list[0].State != cases.NeedsHelp || list[0].Unit != "fixture.service" || len(c.host.ran) != 0 {
		t.Fatalf("an orphan shell: ran %v, cases %+v", c.host.argvs(), list)
	}
	// The same program again that day is the same case.
	c.feedLog(t, log, auditExec(942, 4323, 1, noLogin, "/usr/bin/dash"))
	c.a.pollFeed(context.Background(), t0.Add(210*time.Second))
	if got := otherCases(c.a.Book().List()); len(got) != 1 {
		t.Fatalf("a second orphan shell: %+v", got)
	}

	// Two site units run as the account: the case names neither.
	d, log := newFeed(t, func(_ *pack.RulePart, s *pack.SitePart) {
		s.UnitMap["fixture-site"] = append(s.UnitMap["fixture-site"], "php8.2-fpm.service")
	})
	d.host.outputs[askUIDs] = "   33 0::/system.slice/fixture.service\n   33 0::/system.slice/php8.2-fpm.service\n"
	d.feedLog(t, log, auditExec(940, 4321, 1, noLogin, "/usr/bin/dash"))
	d.a.pollFeed(context.Background(), t0.Add(200*time.Second))
	if list := otherCases(d.a.Book().List()); len(list) != 1 || list[0].State != cases.NeedsHelp || list[0].Unit != "" {
		t.Fatalf("an account of two units: %+v", list)
	}

	// An account no site unit runs as is not the agent's to report.
	e, log := newFeed(t, nil)
	e.host.outputs[askUIDs] = "   48 0::/system.slice/fixture.service\n"
	e.feedLog(t, log, auditExec(940, 4321, 1, noLogin, "/usr/bin/dash"))
	e.a.pollFeed(context.Background(), t0.Add(200*time.Second))
	if list := otherCases(e.a.Book().List()); len(list) != 0 {
		t.Fatalf("another account: %+v", list)
	}
}

// The shell rule reads one list: the shells, the interpreters, the transfer
// tools and the database clients.
func TestShellRuleHoldsBothLists(t *testing.T) {
	for _, exe := range []string{"/usr/bin/python3.11", "/usr/bin/curl", "/usr/bin/mongosh", "/usr/bin/tcsh", "/usr/bin/sqlite3"} {
		c, log := newFeed(t, nil)
		c.feedLog(t, log, auditExec(950, 120, 110, noLogin, exe))
		c.a.pollFeed(context.Background(), t0.Add(200*time.Second))
		if list := c.a.Book().List(); len(list) != 1 || list[0].Rule != RuleShell || list[0].Unit != "fixture.service" {
			t.Fatalf("%s started by the site unit: %+v", exe, list)
		}
	}
	// A program of no class is no case, and the baseline still names a
	// program by its full path.
	c, log := newFeed(t, func(_ *pack.RulePart, s *pack.SitePart) {
		s.Allowlists[KeyBaseline+"fixture.service"] = []string{"/usr/bin/python3.11"}
	})
	c.feedLog(t, log, auditExec(951, 120, 110, noLogin, "/usr/bin/python3.11"), auditExec(952, 120, 110, noLogin, "/usr/bin/convert"))
	c.a.pollFeed(context.Background(), t0.Add(200*time.Second))
	if list := c.a.Book().List(); len(list) != 0 {
		t.Fatalf("on the baseline: %+v", list)
	}
}

// winProc is one Sysmon process creation.
func winProc(record int, guid, parentGUID string, pid, ppid int, image, line, parentImage, parentLine, user string) string {
	var b strings.Builder
	fmt.Fprintf(&b, "<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System><Provider Name='Microsoft-Windows-Sysmon'/>"+
		"<EventID>1</EventID><TimeCreated SystemTime='2026-12-06T04:00:01.0000000Z'/><EventRecordID>%d</EventRecordID></System><EventData>", record)
	for _, kv := range [][2]string{{"UtcTime", "2026-12-06 04:00:01.000"}, {"ProcessGuid", guid}, {"ProcessId", fmt.Sprint(pid)}, {"Image", image},
		{"CommandLine", line}, {"User", user}, {"ParentProcessGuid", parentGUID}, {"ParentProcessId", fmt.Sprint(ppid)},
		{"ParentImage", parentImage}, {"ParentCommandLine", parentLine}} {
		fmt.Fprintf(&b, "<Data Name='%s'>%s</Data>", kv[0], strings.ReplaceAll(kv[1], "&", "&amp;"))
	}
	b.WriteString("</EventData></Event>")
	return b.String()
}

const (
	winWorker   = `c:\windows\system32\inetsrv\w3wp.exe`
	winShell    = `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`
	otherWorker = `c:\windows\system32\inetsrv\w3wp.exe -ap "Billing" -v "v4.0"`
)

// A process of another application pool starts a program it named like the
// IIS worker, with this site's pool on the command line, and a shell from
// it. Neither is this site's: no case, and the armed hold does not run.
func TestCommandLineDoesNotMoveTheUnit(t *testing.T) {
	c, log := newSysmon(t, "DefaultAppPool.service", "pool", `C:\inetpub\wwwroot`, func(s *pack.SitePart) {
		s.Arming[RuleShell] = cases.HoldService
		s.Thresholds = map[string]uint64{ThresholdHoldSecond: 0}
	})
	billing := `IIS APPPOOL\Billing`
	log.add(
		winProc(1001, "{c}", "{w}", 500, 400, `C:\inetpub\billing\upload\w3wp.exe`, `w3wp.exe -ap "DefaultAppPool"`, winWorker, otherWorker, billing),
		winProc(1002, "{p}", "{c}", 501, 500, winShell, "powershell -nop", `C:\inetpub\billing\upload\w3wp.exe`, `w3wp.exe -ap "DefaultAppPool"`, billing))
	c.a.pollFeed(context.Background(), t0.Add(2*time.Second))
	if list := c.a.Book().List(); len(list) != 0 || len(c.host.ran) != 0 {
		t.Fatalf("another pool's processes: ran %v, cases %+v", c.host.argvs(), list)
	}
	// The site's own pool, by its token: the shell is held as armed.
	log.add(winProc(1003, "{q}", "{v}", 601, 600, winShell, "powershell -nop", winWorker, `w3wp.exe -ap "DefaultAppPool"`, `IIS APPPOOL\DefaultAppPool`))
	c.a.pollFeed(context.Background(), t0.Add(4*time.Second))
	if list := c.a.Book().List(); len(list) != 1 || list[0].State != cases.Held || list[0].Unit != "DefaultAppPool.service" {
		t.Fatalf("the site's own pool: ran %v, cases %+v", c.host.argvs(), list)
	}
}

// With only a command line to place a shell by, the case names no unit and
// the armed hold does not run.
func TestCommandLineAloneHoldsNothing(t *testing.T) {
	c, log := newSysmon(t, "DefaultAppPool.service", "pool", `C:\inetpub\wwwroot`, func(s *pack.SitePart) { s.Arming[RuleShell] = cases.HoldService })
	log.add(winProc(1001, "{p}", "{w}", 501, 400, winShell, "powershell -nop", winWorker, `w3wp.exe -ap "DefaultAppPool"`, `CORP\svc-web`))
	c.a.pollFeed(context.Background(), t0.Add(2*time.Second))
	list := c.a.Book().List()
	if len(list) != 1 || list[0].Rule != RuleShell || list[0].State != cases.NeedsHelp || list[0].Unit != "" || len(c.host.ran) != 0 {
		t.Fatalf("a claimed unit: ran %v, cases %+v", c.host.argvs(), list)
	}
}

// A hash the pack publishes approves the file it names. The same content
// written over another page is a change.
func TestPublishedHashIsForItsFile(t *testing.T) {
	const released = "<?php /* released */ ?>"
	c := newContainAt(t, "linux", func(root string) func(*pack.RulePart, *pack.SitePart) {
		for name, content := range map[string]string{"page.php": "<?php /* page */ ?>", "lib/tool.php": "<?php /* tool */ ?>"} {
			p := filepath.Join(root, filepath.FromSlash(name))
			if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
				t.Fatal(err)
			}
		}
		return func(_ *pack.RulePart, s *pack.SitePart) {
			s.FileHashes = map[string]string{"lib/tool.php": hashOf(released)}
			s.Releases = nil
		}
	})
	ctx := context.Background()
	c.script(t, "lib/tool.php", released, 0o644)
	c.a.runChecks(ctx, t0.Add(time.Minute))
	if list := casesByRule(c.a)[checks.RuleScriptHash]; len(list) != 0 {
		t.Fatalf("the published file: %+v", list)
	}
	c.script(t, "page.php", released, 0o644)
	c.a.runChecks(ctx, t0.Add(2*time.Minute))
	if list := casesByRule(c.a)[checks.RuleScriptHash]; len(list) != 1 {
		t.Fatalf("the same content over another page: %+v", c.a.Book().List())
	}
}

// The file checks run off the agent's pass: the pass returns while they
// read, and a later pass files what they found. A script file of a terabyte
// with no blocks is reported, not read.
func TestFileChecksRunOffThePass(t *testing.T) {
	c := newContain(t, "linux", nil)
	ctx := context.Background()
	c.script(t, "index.php", "<?php echo 1;\n", 0o644)
	big := c.script(t, "big.php", "", 0o644)
	if err := os.Truncate(big, 1<<40); err != nil {
		t.Skipf("no sparse file here: %v", err)
	}
	var held []func()
	c.a.env.Scan = func(job func()) { held = append(held, job) }
	returned := make(chan struct{})
	go func() { defer close(returned); c.a.runChecks(ctx, t0.Add(time.Minute)) }()
	select {
	case <-returned:
	case <-time.After(20 * time.Second):
		t.Fatal("the pass waited for the file checks")
	}
	if len(held) != 1 || c.a.scan == nil || len(casesByRule(c.a)[checks.RuleScriptUnread]) != 0 {
		t.Fatalf("%d passes of the file checks started", len(held))
	}
	// A pass while they still read starts no second one.
	c.a.Tick(ctx, t0.Add(time.Minute+2*time.Second), false)
	if len(held) != 1 {
		t.Fatalf("%d passes of the file checks run at once", len(held))
	}
	finished := make(chan struct{})
	go func() { defer close(finished); held[0]() }()
	select {
	case <-finished:
	case <-time.After(20 * time.Second):
		t.Fatal("the file checks read the whole file")
	}
	c.a.Tick(ctx, t0.Add(time.Minute+4*time.Second), false)
	list := casesByRule(c.a)[checks.RuleScriptUnread]
	if len(list) != 1 || list[0].Unit != "fixture-site" || list[0].Action != cases.AlertOnly || c.a.scan != nil {
		t.Fatalf("the file that was not read: %+v", c.a.Book().List())
	}
}

// A check that cannot run is one needs_help case, which ends when the check
// runs again.
func TestFailedCheckNeedsHelp(t *testing.T) {
	c := newContain(t, "linux", nil)
	ctx := context.Background()
	c.a.runChecks(ctx, t0.Add(time.Minute))
	if list := casesByRule(c.a)[RuleCheckFailed]; len(list) != 0 {
		t.Fatalf("a healthy host: %+v", list)
	}
	moved := c.root + ".away"
	if err := os.Rename(c.root, moved); err != nil {
		t.Fatal(err)
	}
	c.a.runChecks(ctx, t0.Add(2*time.Minute))
	list := casesByRule(c.a)[RuleCheckFailed]
	if len(list) == 0 || list[0].State != cases.NeedsHelp {
		t.Fatalf("a site root that is gone: %+v", c.a.Book().List())
	}
	if err := os.Rename(moved, c.root); err != nil {
		t.Fatal(err)
	}
	c.a.runChecks(ctx, t0.Add(3*time.Minute))
	for _, x := range casesByRule(c.a)[RuleCheckFailed] {
		if x.State != cases.Resolved {
			t.Fatalf("the check runs again: %+v", x)
		}
	}
}

// In steps on Windows: a shell of the site's pool is ended with what it
// started and the pool keeps running. The process id is ended only while
// it still runs the program the feed named; a process that stays stops the
// pool.
func TestWindowsShellIsEndedInSteps(t *testing.T) {
	const list = `C:\Windows\System32\tasklist.exe /FI PID eq 601 /FO CSV /NH`
	const end = `C:\Windows\System32\taskkill.exe /PID 601 /T /F`
	for name, tc := range map[string]struct {
		row        string
		stays      bool
		ran, cases int
		held       bool
	}{
		"running":         {row: `"powershell.exe","601","Services","0","61,204 K"`, ran: 1, cases: 2},
		"gone":            {row: "INFO: No tasks are running which match the specified criteria.", ran: 0, cases: 1},
		"another program": {row: `"notepad.exe","601","Console","1","9,100 K"`, ran: 0, cases: 1},
		"stays":           {row: `"powershell.exe","601","Services","0","61,204 K"`, stays: true, ran: 2, cases: 2, held: true},
	} {
		c, log := newSysmon(t, "DefaultAppPool.service", "pool", `C:\inetpub\wwwroot`, func(s *pack.SitePart) { s.Arming[RuleShell] = cases.HoldService })
		feed := c.a.env.Output
		c.a.env.Output = func(ctx context.Context, argv []string) (string, error) {
			if strings.Join(argv, " ") != list {
				return feed(ctx, argv)
			}
			if !tc.stays && len(c.host.ran) > 0 {
				return "", nil
			}
			return tc.row + "\r\n", nil
		}
		log.add(winProc(1003, "{q}", "{v}", 601, 600, winShell, "powershell -nop", winWorker, `w3wp.exe -ap "DefaultAppPool"`, `IIS APPPOOL\DefaultAppPool`))
		c.a.pollFeed(context.Background(), t0.Add(2*time.Second))
		got := c.host.argvs()
		if len(got) != tc.ran || (tc.ran > 0 && got[0] != end) || len(c.a.Book().List()) != tc.cases || (len(c.byState(cases.Held)) == 1) != tc.held {
			t.Errorf("%s: ran %v, cases %+v", name, got, c.a.Book().List())
		}
	}
}
