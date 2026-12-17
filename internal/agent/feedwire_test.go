package agent

import (
	"context"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"

	"web-edge-agent/internal/agent/wire"
	cases "web-edge-agent/internal/case"
	"web-edge-agent/internal/checks"
	"web-edge-agent/internal/dbaudit"
	"web-edge-agent/internal/egress"
	"web-edge-agent/internal/pack"
)

// The tests in this file run the exec-feed wiring against the captures taken
// on the lab hosts (internal/execfeed/testdata/live). Nothing is run and no
// host is contacted: the captures are answered from memory the way wevtutil
// and the audit log would.

func liveCapture(t testing.TB, name string) []byte {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("..", "execfeed", "testdata", "live", name))
	if err != nil {
		t.Fatal(err)
	}
	return data
}

var (
	reEvent    = regexp.MustCompile(`(?s)<Event[ >].*?</Event>`)
	reRecord   = regexp.MustCompile(`<EventRecordID>(\d+)</EventRecordID>`)
	reAfter    = regexp.MustCompile(`EventRecordID > (\d+)`)
	reEventIDs = regexp.MustCompile(`^/q:\*\[System\[\(EventID=1 or EventID=3 or EventID=11\) and `)
)

func recordOf(t testing.TB, event string) uint64 {
	t.Helper()
	m := reRecord.FindStringSubmatch(event)
	if m == nil {
		t.Fatalf("event without a record id: %.80s", event)
	}
	n, _ := strconv.ParseUint(m[1], 10, 64)
	return n
}

// sysmonLog is a Sysmon log made of recorded events. It answers the two
// wevtutil queries the reader makes: the newest event, and the events after
// a record id, oldest first.
type sysmonLog struct {
	t      *testing.T
	events []string
}

func (l *sysmonLog) add(events ...string) {
	l.events = append(l.events, events...)
	sort.Slice(l.events, func(i, j int) bool { return recordOf(l.t, l.events[i]) < recordOf(l.t, l.events[j]) })
}

func (l *sysmonLog) answer(argv []string) string {
	if argv[1] != "qe" || argv[2] != "Microsoft-Windows-Sysmon/Operational" {
		l.t.Fatalf("unexpected wevtutil call %q", argv)
	}
	if argv[len(argv)-1] == "/rd:true" {
		if len(l.events) == 0 {
			return ""
		}
		return l.events[len(l.events)-1]
	}
	if !reEventIDs.MatchString(argv[3]) {
		l.t.Fatalf("the query does not ask for events 1, 3 and 11: %q", argv[3])
	}
	after, _ := strconv.ParseUint(reAfter.FindStringSubmatch(argv[3])[1], 10, 64)
	n, _ := strconv.Atoi(strings.TrimPrefix(argv[5], "/c:"))
	var b strings.Builder
	for _, e := range l.events {
		if n > 0 && recordOf(l.t, e) > after {
			b.WriteString(e + "\r\n")
			n--
		}
	}
	return b.String()
}

// derived returns a recorded event with a new record id and some of its
// values replaced: what the same host would log for a site unit doing what
// the operator's session did in the capture.
func derived(t *testing.T, event string, record uint64, replace ...string) string {
	t.Helper()
	out := reRecord.ReplaceAllString(event, "<EventRecordID>"+strconv.FormatUint(record, 10)+"</EventRecordID>")
	for i := 0; i+1 < len(replace); i += 2 {
		if !strings.Contains(out, replace[i]) {
			t.Fatalf("the recorded event does not hold %q", replace[i])
		}
		out = strings.ReplaceAll(out, replace[i], replace[i+1])
	}
	return out
}

const scApache = "[SC] QueryServiceConfig SUCCESS\r\n\r\nSERVICE_NAME: Apache2.4\r\n" +
	"        TYPE               : 10  WIN32_OWN_PROCESS \r\n        START_TYPE         : 2   AUTO_START\r\n" +
	"        BINARY_PATH_NAME   : \"C:\\Apache24\\bin\\httpd.exe\" -k runservice\r\n" +
	"        SERVICE_START_NAME : LocalSystem\r\n"

// newSysmon is an agent on a Windows host whose Sysmon log is empty until
// the test adds recorded events.
func newSysmon(t *testing.T, unit, kind, root string, more func(*pack.SitePart)) (*containFixture, *sysmonLog) {
	t.Helper()
	c := newContain(t, "windows", func(_ *pack.RulePart, s *pack.SitePart) {
		s.UnitMap = map[string][]string{"fixture-site": {unit}}
		s.Allowlists = map[string][]string{KeyHoldKind + unit: {kind}}
		s.Releases = nil
		if more != nil {
			more(s)
		}
	})
	log := &sysmonLog{t: t}
	c.host.outputs["sc.exe qc Apache2.4"] = scApache
	c.a.env.Getenv = func(string) string { return "" }
	c.a.env.Output = func(ctx context.Context, argv []string) (string, error) {
		if argv[0] == "wevtutil" {
			return log.answer(argv), nil
		}
		return c.host.Output(ctx, argv)
	}
	// The site root is a Windows path; the configuration check of the test
	// machine would not take it, so it is set on the open agent.
	c.a.cfg.Sites[0].Root = root
	c.a.pollFeed(context.Background(), t0)
	if st := c.a.st.Feed; !st.Started || st.Path != "Microsoft-Windows-Sysmon/Operational" || len(c.a.Book().List()) != 0 {
		t.Fatalf("the first pass: feed %+v, cases %+v", st, c.a.Book().List())
	}
	return c, log
}

func splitCapture(t *testing.T, name string) []string {
	t.Helper()
	events := reEvent.FindAllString(string(liveCapture(t, name)), -1)
	if len(events) < 30 {
		t.Fatalf("%s: %d events", name, len(events))
	}
	return events
}

func eventWith(t *testing.T, events []string, parts ...string) string {
	t.Helper()
next:
	for _, e := range events {
		for _, p := range parts {
			if !strings.Contains(e, p) {
				continue next
			}
		}
		return e
	}
	t.Fatalf("no recorded event holds %q", parts)
	return ""
}

// IIS. The worker of DefaultAppPool starts cmd.exe; that is the one
// shell of the capture. The operator's remote PowerShell sessions, the
// compiler the worker starts, and the file the operator wrote under the site
// are no case.
func TestSysmonCaptureIIS(t *testing.T) {
	ctx := context.Background()
	events := splitCapture(t, "sysmon-iis.xml")
	c, log := newSysmon(t, "DefaultAppPool.service", "pool", `C:\inetpub\wwwroot`, nil)
	log.add(events...)
	c.a.pollFeed(ctx, t0.Add(2*time.Second))
	list := c.a.Book().List()
	if len(list) != 1 || list[0].Rule != RuleShell || list[0].Unit != "DefaultAppPool.service" || list[0].State != cases.Open || len(c.host.ran) != 0 {
		t.Fatalf("the IIS capture: ran %v, cases %+v", c.host.argvs(), list)
	}
	if x := c.a.extras[list[0].ID]; x.Site != "fixture-site" {
		t.Fatalf("the shell case names site %q", x.Site)
	}
	// Read again, and after a restart, nothing is filed twice.
	c.a.pollFeed(ctx, t0.Add(4*time.Second))
	if err := c.a.Save(); err != nil {
		t.Fatal(err)
	}
	c.cfg.Sites[0].Root = c.root // the test machine's configuration check
	again, err := Open(c.dir, c.cfg, c.a.env)
	if err != nil {
		t.Fatal(err)
	}
	defer again.Close()
	again.cfg.Sites[0].Root = `C:\inetpub\wwwroot`
	// What the worker did while the agent was down is read when it is back:
	// a script it wrote under the site, and a connection to the metadata
	// address.
	aspx := eventWith(t, events, "<EventID>11</EventID>", `wea-exec-test.aspx`)
	conn := eventWith(t, events, "<EventID>3</EventID>", `powershell.exe`)
	log.add(
		derived(t, aspx, 101, `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`, `C:\Windows\System32\inetsrv\w3wp.exe`, `wea-exec-test.aspx`, `Uploads\cmd.ASPX`),
		derived(t, conn, 102, `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`, `C:\Windows\System32\inetsrv\w3wp.exe`,
			`<Data Name='DestinationIp'>127.0.0.1</Data>`, `<Data Name='DestinationIp'>169.254.169.254</Data>`,
			`<Data Name='DestinationPort'>8080</Data>`, `<Data Name='DestinationPort'>80</Data>`))
	// Those two events carry no command line. The worker's pool comes from
	// the worker list, by the process id of each event.
	var pids []string
	for _, e := range []string{aspx, conn} {
		pids = append(pids, regexp.MustCompile(`<Data Name='ProcessId'>(\d+)</Data>`).FindStringSubmatch(e)[1])
	}
	c.host.outputs[`C:\Windows\System32\inetsrv\appcmd.exe list wp`] = "WP \"" + pids[0] + "\" (applicationPool:DefaultAppPool)\r\nWP \"" + pids[1] + "\" (applicationPool:DefaultAppPool)\r\n"
	again.pollFeed(ctx, t0.Add(time.Minute))
	got := casesByRule(again)
	if len(again.Book().List()) != 3 || len(got[RuleShell]) != 1 || len(got[RuleNewScript]) != 1 || len(got[egress.Rule]) != 1 {
		t.Fatalf("after the restart: %+v", again.Book().List())
	}
	if script := got[RuleNewScript][0]; script.State != cases.Open || script.Unit != "DefaultAppPool.service" {
		t.Fatalf("the new script: %+v", script)
	}
	if deny := got[egress.Rule][0]; deny.State != cases.Contained || deny.Action != cases.BlockDestination ||
		again.extras[deny.ID].Destination != "169.254.169.254:80" {
		t.Fatalf("the refused connection: %+v", deny)
	}
	if again.st.Feed.Record != 102 {
		t.Fatalf("the reader stopped at record %d", again.st.Feed.Record)
	}
}

// With hold_service armed for the shell rule, the same capture stops the
// pool and opens one case: the held one, with no alert case beside it.
func TestSysmonCaptureIISHold(t *testing.T) {
	c, log := newSysmon(t, "DefaultAppPool.service", "pool", `C:\inetpub\wwwroot`, func(s *pack.SitePart) {
		s.Arming[RuleShell] = cases.HoldService
		s.Thresholds = map[string]uint64{ThresholdHoldSecond: 0}
	})
	log.add(splitCapture(t, "sysmon-iis.xml")...)
	c.a.pollFeed(context.Background(), t0.Add(2*time.Second))
	list := c.a.Book().List()
	if len(list) != 1 || list[0].State != cases.Held || list[0].Action != cases.HoldService || list[0].Unit != "DefaultAppPool.service" {
		t.Fatalf("cases %+v", list)
	}
	if got := c.host.argvs(); len(got) != 1 || got[0] != `C:\Windows\System32\inetsrv\appcmd.exe stop apppool /apppool.name:DefaultAppPool` {
		t.Fatalf("the hold ran %v", got)
	}
}

// Apache httpd as a Windows service, running as LocalSystem. The
// service's program is read from the service manager; httpd starting cmd.exe
// is the one shell. The php file the operator's PowerShell wrote under the
// site root is not a site unit's file; the same file written by httpd is.
func TestSysmonCaptureApacheService(t *testing.T) {
	ctx := context.Background()
	events := splitCapture(t, "sysmon-apache.xml")
	c, log := newSysmon(t, "Apache2.4.service", "service", `C:\Apache24\htdocs`, func(s *pack.SitePart) {
		s.Allowlists[KeyUserStorage+"fixture-site"] = []string{`C:\Apache24\htdocs\files`}
	})
	log.add(events...)
	c.a.pollFeed(ctx, t0.Add(2*time.Second))
	list := c.a.Book().List()
	if len(list) != 1 || list[0].Rule != RuleShell || list[0].Unit != "Apache2.4.service" || list[0].State != cases.Open {
		t.Fatalf("the Apache capture: %+v", list)
	}
	if !inList(c.host.asked, "sc.exe qc Apache2.4") {
		t.Fatalf("the service's program was not asked for: %v", c.host.asked)
	}
	php := eventWith(t, events, "<EventID>11</EventID>", `wea-exec-test.php`)
	byUnit := func(record uint64, name string) string {
		return derived(t, php, record, `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`, `C:\Apache24\bin\httpd.exe`, `wea-exec-test.php`, name)
	}
	// A script in user storage, a file that is no script, and a script
	// outside the site are no case.
	log.add(byUnit(201, `files\upload.php`), byUnit(202, `notes.txt`), byUnit(203, `..\conf\x.php`), byUnit(204, `shell.php`))
	c.a.pollFeed(ctx, t0.Add(4*time.Second))
	got := casesByRule(c.a)
	if len(c.a.Book().List()) != 2 || len(got[RuleNewScript]) != 1 || got[RuleNewScript][0].Unit != "Apache2.4.service" {
		t.Fatalf("after the unit wrote files: %+v", c.a.Book().List())
	}
	// A program on the unit's baseline is no shell.
	d, dlog := newSysmon(t, "Apache2.4.service", "service", `C:\Apache24\htdocs`, func(s *pack.SitePart) {
		s.Allowlists[KeyBaseline+"Apache2.4.service"] = []string{`C:\Windows\System32\cmd.exe`}
	})
	dlog.add(events...)
	d.a.pollFeed(ctx, t0.Add(2*time.Second))
	if len(otherCases(d.a.Book().List())) != 0 {
		t.Fatalf("a baseline program opened %+v", d.a.Book().List())
	}
}

// A Sysmon log that cannot be read is no pass: nothing is filed and the
// position does not move.
func TestSysmonBlind(t *testing.T) {
	c := newContain(t, "windows", nil)
	c.a.pollFeed(context.Background(), t0)
	if c.a.st.Feed.Started || len(c.a.Book().List()) != 0 || len(c.host.ran) != 0 {
		t.Fatalf("a blind pass: feed %+v, cases %+v", c.a.st.Feed, c.a.Book().List())
	}
}

func TestServiceImage(t *testing.T) {
	for out, want := range map[string]string{
		scApache: `C:\Apache24\bin\httpd.exe`,
		"        BINARY_PATH_NAME   : C:\\Program Files\\nginx\\nginx.exe -p x\r\n": `C:\Program Files\nginx\nginx.exe`,
		"        BINARY_PATH_NAME   : C:\\tools\\svc -k\r\n":                        `C:\tools\svc`,
		"[SC] OpenService FAILED 1060:\r\n":                                         "",
	} {
		if got := serviceImage(out); got != want {
			t.Errorf("serviceImage(%q) = %q, want %q", out, got, want)
		}
	}
}

// nginx and PHP-FPM. php-fpm (www-data) runs sh twice; each is a
// shell of the php-fpm unit. The same user's bash started from the
// operator's own session belongs to no site unit and is no case.
const livePS = `      1       0 0::/init.scope
   9700       1 0::/system.slice/php8.2-fpm.service
   9815    9700 0::/system.slice/php8.2-fpm.service
   9816    9700 0::/system.slice/php8.2-fpm.service
  30818   30800 0::/user.slice/user-1000.slice/session-135.scope
`

func newLiveAudit(t *testing.T, more func(*pack.SitePart)) (*containFixture, string) {
	t.Helper()
	c := newContain(t, "linux", func(_ *pack.RulePart, s *pack.SitePart) {
		s.UnitMap["fixture-site"] = append(s.UnitMap["fixture-site"], "php8.2-fpm.service")
		s.Releases = nil
		if more != nil {
			more(s)
		}
	})
	c.host.outputs[askPS] = livePS
	log := filepath.Join(t.TempDir(), "audit.log")
	c.feedLog(t, log, "")
	c.a.cfg.ExecFeed = log
	c.a.pollFeed(context.Background(), t0)
	c.feedLog(t, log, string(liveCapture(t, "audit-php-fpm.log")))
	return c, log
}

func TestAuditCapturePHPFPM(t *testing.T) {
	ctx := context.Background()
	c, _ := newLiveAudit(t, nil)
	c.a.pollFeed(ctx, t0.Add(10*time.Second))
	list := c.a.Book().List()
	// Two shells of one unit are one case that counts them.
	if len(list) != 1 || len(c.host.ran) != 0 || c.a.extras[list[0].ID].Count != 2 {
		t.Fatalf("the capture: ran %v, cases %+v", c.host.argvs(), list)
	}
	for _, shell := range list {
		if shell.Rule != RuleShell || shell.Unit != "php8.2-fpm.service" || shell.State != cases.Open || shell.Action != cases.AlertOnly {
			t.Fatalf("shell case %+v", shell)
		}
	}

	// Armed, the first shell stops the unit; the second finds it held. One
	// case, and it is the held one.
	d, _ := newLiveAudit(t, func(s *pack.SitePart) {
		s.Arming[RuleShell] = cases.HoldService
		s.Thresholds = map[string]uint64{ThresholdHoldSecond: 0}
	})
	d.a.pollFeed(ctx, t0.Add(10*time.Second))
	list = d.a.Book().List()
	if len(list) != 1 || list[0].State != cases.Held || list[0].Unit != "php8.2-fpm.service" {
		t.Fatalf("armed: %+v", list)
	}
	if got := d.host.argvs(); len(got) != 1 || got[0] != "systemctl stop php8.2-fpm.service" {
		t.Fatalf("armed: ran %v", got)
	}
}

// One operating-system event opens one case: with hold_service armed, a new
// script and a shell are each answered by the held case alone, and an owner
// that cannot be mapped is the one needs_help case.
func TestOneEventOneCase(t *testing.T) {
	ctx := context.Background()
	c := newContain(t, "linux", arm(RuleNewScript, cases.HoldService))
	s := newScript(filepath.Join(c.root, "x.php"))
	s.Rule = RuleNewScript
	c.a.Signal(ctx, s, t0)
	if list := c.a.Book().List(); len(list) != 1 || list[0].State != cases.Held {
		t.Fatalf("a new script with hold armed: %+v", list)
	}
	d := newContain(t, "linux", arm(RuleShell, cases.HoldService))
	stranger := child(951, t0)
	stranger.Unit = "stranger.service"
	d.a.Signal(ctx, stranger, t0)
	if list := d.a.Book().List(); len(list) != 1 || list[0].State != cases.NeedsHelp || len(d.host.ran) != 0 {
		t.Fatalf("an unmapped owner: ran %v, %+v", d.host.argvs(), list)
	}
	// Not armed, the shell is the one open case it always was.
	e := newContain(t, "linux", nil)
	e.a.Signal(ctx, child(120, t0), t0)
	if list := e.a.Book().List(); len(list) != 1 || list[0].State != cases.Open {
		t.Fatalf("unarmed: %+v", list)
	}
}

// A connect the deny refused did not succeed. It is still read, and its case
// is contained from the start; the same destination again is the same case.
func TestRefusedConnectionIsContained(t *testing.T) {
	c, log := newFeed(t, nil)
	refused := "type=SYSCALL msg=audit(1796551300.010:900): arch=c000003e syscall=42 success=no exit=-1 a0=9 a1=7ffe a2=10 a3=0 items=0 ppid=100 pid=110 auid=4294967295 uid=33 gid=33 euid=33 suid=33 fsuid=33 egid=33 sgid=33 fsgid=33 tty=(none) ses=4294967295 comm=\"php-fpm\" exe=\"/usr/sbin/php-fpm8.2\" key=\"wea_net\"\n" +
		"type=SOCKADDR msg=audit(1796551300.010:900): saddr=02000050A9FEA9FE0000000000000000\n" +
		"type=PROCTITLE msg=audit(1796551300.010:900): proctitle=\"php-fpm\"\n"
	c.feedLog(t, log, refused, strings.ReplaceAll(refused, ":900)", ":901)"))
	c.a.pollFeed(context.Background(), t0.Add(10*time.Second))
	list := c.a.Book().List()
	if len(list) != 1 || list[0].Rule != egress.Rule || list[0].State != cases.Contained || list[0].Action != cases.BlockDestination ||
		list[0].Unit != "fixture.service" || len(c.host.ran) != 0 {
		t.Fatalf("a refused connection: ran %v, %+v", c.host.argvs(), list)
	}
	if h := list[0].History; len(h) != 1 || h[0].From != cases.Containing || h[0].Cause != cases.CauseActionSucceeded {
		t.Fatalf("history %+v", h)
	}
	if got := c.offer(t, list[0].ID, t0.Add(11*time.Second)); !reflect.DeepEqual(got, []string{"acknowledge"}) {
		t.Fatalf("the notice offers %v", got)
	}
	// A failed program start is still no shell.
	failed := "type=SYSCALL msg=audit(1796551301.010:902): arch=c000003e syscall=59 success=no exit=-13 a0=9 a1=7ffe a2=10 a3=0 items=1 ppid=110 pid=120 auid=4294967295 uid=33 gid=33 comm=\"php-fpm\" exe=\"/usr/bin/dash\" key=\"wea_exec\"\n" +
		"type=PROCTITLE msg=audit(1796551301.010:902): proctitle=\"sh\"\n"
	c.feedLog(t, log, failed)
	c.a.pollFeed(context.Background(), t0.Add(20*time.Second))
	if len(c.a.Book().List()) != 1 {
		t.Fatalf("a failed exec opened a case: %+v", c.a.Book().List())
	}
}

const (
	askRules     = "auditctl -l"
	loadedRules  = "-a always,exit -F arch=b64 -S execve,execveat -F exe!=/usr/local/sbin/wea-agent -F key=wea_exec\n-a always,exit -F arch=b64 -S connect -F exe!=/usr/local/sbin/wea-agent -F key=wea_net\n-w /var/www/site -p wa -k wea_site\n-w /etc/shadow -p r -k wea_read\n"
	askHash      = `reg.exe query HKLM\SYSTEM\CurrentControlSet\Services\SysmonDrv\Parameters /v ConfigHash`
	askSysmon    = "sc.exe query Sysmon64"
	sysmonUp     = "\r\nSERVICE_NAME: Sysmon64 \r\n        TYPE               : 10  WIN32_OWN_PROCESS  \r\n        STATE              : 4  RUNNING \r\n"
	fixtureHash  = "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"
	recordedHash = "\r\nHKEY_LOCAL_MACHINE\\SYSTEM\\CurrentControlSet\\Services\\SysmonDrv\\Parameters\r\n    ConfigHash    REG_SZ    SHA256=9F86D081884C7D659A2FEAA0C55AD015A3BF4F1B2B0B822CD15D6C15B0F00A08\r\n\r\n"
)

func feedCases(a *Agent) []cases.Case { return casesByRule(a)[checks.RuleExecFeed] }

// Review B2: a daemon that runs with a rule missing is one needs_help case
// that names the missing key. When the rule is loaded again the case ends by
// itself with a history entry, and the next time it is missing a new case
// opens.
func TestExecFeedRulesLinux(t *testing.T) {
	f := newFixture(t)
	f.cfg.Sites[0].Root = t.TempDir()
	f.addPack(5, nil)
	f.host.outputs[askRules] = "-a always,exit -F arch=b64 -S execve,execveat -F key=wea-exec\n-w /var/www/site -p wa -k wea_site\n-w /etc/shadow -p r -k wea_read\n"
	a := f.open()
	ctx := context.Background()
	at := func(d time.Duration) time.Time { f.host.now = t0.Add(d); return f.host.now }
	a.Tick(ctx, at(0), true)
	a.Tick(ctx, at(time.Hour), true)
	list := feedCases(a)
	if len(list) != 1 || list[0].State != cases.NeedsHelp || !strings.Contains(list[0].Reason, "the key wea_net.") || len(a.Book().List()) != 1+len(casesByRule(a)[RuleTelemetryOn]) {
		t.Fatalf("a missing connect rule: %+v", a.Book().List())
	}
	for _, c := range f.host.argvs() {
		if strings.Contains(c, "auditctl") || strings.Contains(c, "augenrules") {
			t.Fatalf("the agent ran %q", c)
		}
	}
	f.host.outputs[askRules] = loadedRules
	a.Tick(ctx, at(2*time.Hour), true)
	list = feedCases(a)
	if h := list[0].History; len(list) != 1 || list[0].State != cases.Resolved || len(h) != 1 || h[0].Cause != cases.CauseConditionCleared ||
		h[0].From != cases.NeedsHelp || !h[0].At.Equal(t0.Add(2*time.Hour)) {
		t.Fatalf("the rule is loaded again: %+v", list)
	}
	// The site watch is asked for because a site root is configured.
	f.host.outputs[askRules] = strings.Replace(loadedRules, "wea_site", "other", 1)
	a.Tick(ctx, at(3*time.Hour), true)
	list = feedCases(a)
	if len(list) != 2 || list[1].State != cases.NeedsHelp || !strings.Contains(list[1].Reason, "wea_site") || list[1].Key == list[0].Key {
		t.Fatalf("missing again: %+v", list)
	}
	// The daemon gone is the missing-feed case; the rules case, whose
	// question cannot be asked now, is left as it is.
	delete(f.host.outputs, "auditctl -s")
	a.Tick(ctx, at(4*time.Hour), true)
	if list = feedCases(a); len(list) != 3 || list[2].Key != checks.RuleExecFeed || list[2].State != cases.NeedsHelp || list[1].State != cases.NeedsHelp {
		t.Fatalf("the daemon stopped: %+v", list)
	}
	// Everything back: every feed case ends, and the record survives a
	// restart.
	f.host.outputs["auditctl -s"] = "enabled 1\npid 512\n"
	f.host.outputs[askRules] = loadedRules
	a.Tick(ctx, at(5*time.Hour), true)
	for _, c := range feedCases(a) {
		if c.State != cases.Resolved {
			t.Fatalf("the feed is back: %+v", feedCases(a))
		}
	}
	if err := a.Save(); err != nil {
		t.Fatal(err)
	}
	again, err := Open(f.dir, f.cfg, f.host.env())
	if err != nil {
		t.Fatal(err)
	}
	defer again.Close()
	delete(f.host.outputs, askRules)
	again.Tick(ctx, at(6*time.Hour), true)
	if list = feedCases(again); len(list) != 4 || list[3].State != cases.NeedsHelp {
		t.Fatalf("after a restart: %+v", list)
	}
}

func TestLoadedAuditKeys(t *testing.T) {
	got := LoadedAuditKeys(loadedRules + "No rules\n-a always,exit -S open -k\n-w /etc -p wa -k wea-old key=other\n")
	want := map[string]bool{"wea_exec": true, "wea_net": true, "wea_site": true, "wea_read": true, "wea_old": true, "other": true}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("keys %v", got)
	}
}

// On Windows the check reads the hash of the configuration Sysmon has
// loaded: none is a case, and so is one that is not the configuration the
// host wiring names.
func TestExecFeedConfigWindows(t *testing.T) {
	ctx := context.Background()
	run := func(hashOutput, wired string) (*Agent, *fixture) {
		f := newFixture(t)
		f.cfg.SysmonConfigSHA256 = wired
		f.addPack(5, nil)
		f.host.outputs[askSysmon] = sysmonUp
		if hashOutput != "" {
			f.host.outputs[askHash] = hashOutput
		}
		env := f.host.env()
		env.GOOS = "windows"
		a, err := Open(f.dir, f.cfg, env)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { a.Close() })
		a.Tick(ctx, t0, true)
		return a, f
	}
	for name, tc := range map[string]struct {
		output, wired, reason string
	}{
		"loaded, none wired":      {recordedHash, "", ""},
		"loaded, the wired one":   {recordedHash, strings.ToUpper(fixtureHash), ""},
		"nothing loaded":          {"", "", "no configuration loaded"},
		"no hash in the answer":   {"ERROR: The system was unable to find the specified registry key or value.\r\n", fixtureHash, "no configuration loaded"},
		"another configuration":   {recordedHash, strings.Repeat("ab", 32), "not the one the host wiring names"},
		"a hash that is no value": {strings.Replace(recordedHash, "REG_SZ", "REG_DWORD", 1), "", "no configuration loaded"},
	} {
		a, _ := run(tc.output, tc.wired)
		list := feedCases(a)
		if tc.reason == "" {
			if len(list) != 0 {
				t.Errorf("%s: %+v", name, list)
			}
			continue
		}
		if len(list) != 1 || list[0].State != cases.NeedsHelp || !strings.Contains(list[0].Reason, tc.reason) {
			t.Errorf("%s: %+v", name, list)
		}
	}
	// Where Windows ships Sysmon as a feature the service is named Sysmon:
	// the feed is there under that name too.
	f2 := newFixture(t)
	f2.addPack(5, nil)
	f2.host.outputs["sc.exe query Sysmon"] = strings.ReplaceAll(sysmonUp, "Sysmon64", "Sysmon")
	f2.host.outputs[askHash] = recordedHash
	env2 := f2.host.env()
	env2.GOOS = "windows"
	a2, err := Open(f2.dir, f2.cfg, env2)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { a2.Close() })
	a2.Tick(ctx, t0, true)
	if list := feedCases(a2); len(list) != 0 {
		t.Errorf("Sysmon as a Windows feature: %+v", list)
	}
	// The configuration is loaded: the case ends by itself.
	a, f := run("", "")
	f.host.outputs[askHash] = recordedHash
	a.Tick(ctx, t0.Add(time.Hour), true)
	if list := feedCases(a); len(list) != 1 || list[0].State != cases.Resolved || list[0].History[0].Cause != cases.CauseConditionCleared {
		t.Fatalf("the configuration is loaded: %+v", list)
	}
	if (&Config{Host: "h", SysmonConfigSHA256: "zz"}).check() == nil {
		t.Fatal("a hash that is not hexadecimal was accepted")
	}
}

// The configuration the agent writes for the operator names every site
// root, and the value it prints is the SHA-256 of exactly those bytes.
func TestSysmonConfigForTheHost(t *testing.T) {
	cfg := &Config{Host: "h", Sites: []Site{{Name: "a", Root: `C:\inetpub\wwwroot`}, {Name: "b"}, {Name: "c", Root: `D:\sites\shop\`}}}
	text, sum := SysmonConfig(cfg)
	for _, want := range []string{`<FileCreate onmatch="include">`, `<TargetFilename condition="begin with">C:\inetpub\wwwroot\</TargetFilename>`,
		`<TargetFilename condition="begin with">D:\sites\shop\</TargetFilename>`, `<ProcessCreate onmatch="exclude"/>`} {
		if !strings.Contains(text, want) {
			t.Errorf("the configuration lacks %s:\n%s", want, text)
		}
	}
	if sum != hashOf(text) {
		t.Fatalf("the printed value %s is not the hash of the text", sum)
	}
}

const profileDropIn = "etc/systemd/system/fixture.service.d/50-wea-profile.conf"

// Review B4: with an action armed for the shell rule and a shell-deny
// profile in the pack for the unit, the profile is written when the pack
// takes force, before any shell and without waiting for the feed.
func TestProfileAppliedInAdvance(t *testing.T) {
	ctx := context.Background()
	withProfile := func(action cases.Action) func(*pack.RulePart, *pack.SitePart) {
		return func(r *pack.RulePart, s *pack.SitePart) {
			r.Profiles = []pack.Profile{{ID: "web", WritableDirs: []string{"/var/www/site/uploads"}}}
			s.Allowlists[egress.KeyProfile+"fixture.service"] = []string{"web"}
			if action != "" {
				s.Arming[RuleShell] = action
			}
		}
	}
	for _, action := range []cases.Action{cases.HoldService, cases.KillChild} {
		c := newContain(t, "linux", withProfile(action))
		target := filepath.Join(c.a.env.Root, profileDropIn)
		c.a.Tick(ctx, t0, false)
		text, err := os.ReadFile(target)
		if err != nil || !strings.Contains(string(text), "InaccessiblePaths=-/bin/ash") || !strings.Contains(string(text), "/bin/sh") {
			t.Fatalf("%s: the profile was not written in advance: %v\n%s", action, err, text)
		}
		reloads := func() int {
			n := 0
			for _, argv := range c.host.argvs() {
				if argv == "systemctl daemon-reload" {
					n++
				}
			}
			return n
		}
		if reloads() != 1 {
			t.Fatalf("%s: ran %v", action, c.host.argvs())
		}
		for _, argv := range c.host.argvs() {
			if strings.Contains(argv, "restart") || strings.Contains(argv, "stop") {
				t.Fatalf("%s: applying the profile ran %q", action, argv)
			}
		}
		// The scheduled pass finds the profile in place and writes nothing.
		c.host.now = t0.Add(time.Hour)
		c.a.Tick(ctx, c.host.now, true)
		if reloads() != 1 {
			t.Fatalf("%s: the profile was loaded again: %v", action, c.host.argvs())
		}
		// An edit is replaced.
		os.WriteFile(target, []byte("[Service]\n"), 0o644)
		c.host.now = t0.Add(2 * time.Hour)
		c.a.Tick(ctx, c.host.now, true)
		if again, _ := os.ReadFile(target); string(again) != string(text) || reloads() != 2 {
			t.Fatalf("%s: an edited profile stayed", action)
		}
	}
	// Nothing armed for the shell rule, or not Linux: nothing is written.
	for _, goos := range []string{"linux", "windows"} {
		action := cases.Action("")
		if goos == "windows" {
			action = cases.HoldService
		}
		c := newContain(t, goos, withProfile(action))
		c.a.Tick(ctx, t0, false)
		if _, err := os.Stat(filepath.Join(c.a.env.Root, profileDropIn)); err == nil {
			t.Fatalf("%s, %q: a profile was written", goos, action)
		}
	}
}

func pgLine(user, statement string) string {
	return `2026-12-06 10:00:02.007 UTC [4242] ` + user + `@shop LOG:  AUDIT: SESSION,2,1,READ,SELECT,TABLE,pg_catalog.pg_shadow,"` + statement + `",<not logged>` + "\n"
}

func newStatements(t *testing.T, arming cases.Action, rules ...string) (*containFixture, string) {
	t.Helper()
	log := filepath.Join(t.TempDir(), "postgresql.log")
	if err := os.WriteFile(log, nil, 0o640); err != nil {
		t.Fatal(err)
	}
	c := newContain(t, "linux", func(_ *pack.RulePart, s *pack.SitePart) {
		s.Releases = nil
		s.Allowlists[KeyAudit+"postgresql:fixture.service"] = append([]string{log}, rules...)
		if arming != "" {
			s.Arming[dbaudit.RuleStatement] = arming
		}
	})
	c.a.pollAudit(context.Background(), t0)
	return c, log
}

// db_forbidden_statement can be armed. With hold_service armed and a role
// named in the statement rule, the unit that owns that role is stopped and
// the held case is the only case. Unarmed, or for a rule that names no role,
// or for a line of another role, it stays alert_only.
func TestForbiddenStatementHold(t *testing.T) {
	ctx := context.Background()
	const withRole, noRole = "read_secrets|app|pg_shadow", "read_secrets||pg_shadow"
	write := func(log, line string) {
		t.Helper()
		f, err := os.OpenFile(log, os.O_APPEND|os.O_WRONLY, 0o640)
		if err != nil {
			t.Fatal(err)
		}
		defer f.Close()
		f.WriteString(line)
	}
	statement := pgLine("app", "SELECT usename, passwd FROM pg_shadow")

	c, log := newStatements(t, cases.HoldService, withRole)
	write(log, statement)
	write(log, statement)
	c.a.pollAudit(ctx, t0.Add(10*time.Second))
	list := c.a.Book().List()
	if len(list) != 1 || list[0].State != cases.Held || list[0].Rule != dbaudit.RuleStatement || list[0].Unit != "fixture.service" ||
		list[0].Action != cases.HoldService {
		t.Fatalf("armed, role named: %+v", list)
	}
	if got := c.host.argvs(); len(got) != 1 || got[0] != "systemctl stop fixture.service" {
		t.Fatalf("armed, role named: ran %v", got)
	}
	if strings.Contains(list[0].Reason, "pg_shadow") {
		t.Fatal("the statement text is in the case")
	}
	if err := c.tap(list[0].ID, "release_hold", t0.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}

	for name, tc := range map[string]struct {
		arming cases.Action
		rule   string
		line   string
	}{
		"unarmed":                    {"", withRole, statement},
		"armed alert_only":           {cases.AlertOnly, withRole, statement},
		"the rule names no role":     {cases.HoldService, noRole, statement},
		"armed, another role's rule": {cases.HoldService, noRole + "\x00read_secrets|reports|pg_shadow", statement},
		// S-23: text a visitor wrote, stored in a string, is evidence.
		"armed, the phrase only inside a string": {cases.HoldService, withRole, pgLine("app", "INSERT INTO notes VALUES ('see pg_shadow')")},
	} {
		d, log := newStatements(t, tc.arming, strings.Split(tc.rule, "\x00")...)
		write(log, tc.line)
		d.a.pollAudit(ctx, t0.Add(10*time.Second))
		list := d.a.Book().List()
		if len(list) != 1 || list[0].State != cases.Open || list[0].Action != cases.AlertOnly || list[0].Rule != dbaudit.RuleStatement || len(d.host.ran) != 0 {
			t.Errorf("%s: ran %v, cases %+v", name, d.host.argvs(), list)
		}
	}
}

// A needs_help case whose condition clears ends by itself: a database audit
// entry the next pack makes usable, and an audit log that is there again.
// One the operator already acknowledged is not opened again while the
// condition holds.
func TestAuditConditionsClear(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t)
	missing := filepath.Join(t.TempDir(), "mysql-audit.log")
	f.addPack(5, func(_ *pack.RulePart, s *pack.SitePart) {
		s.Allowlists[KeyAudit+"mysql:fixture-db.service"] = []string{missing, "file_write||into outfile"}
		s.Allowlists[KeyAudit+"postgresql:fixture-db.service"] = []string{"relative.log", "x||drop table"}
	})
	a := f.open()
	a.Tick(ctx, t0, true)
	got := casesByRule(a)
	if len(got[dbaudit.RuleMissing]) != 1 || len(got[RuleAuditPack]) != 1 {
		t.Fatalf("first pass: %+v", a.Book().List())
	}
	unusable, gone := got[RuleAuditPack][0].ID, got[dbaudit.RuleMissing][0].ID
	// The operator acknowledges the missing log; it is still missing.
	if err := a.HandleTap(ctx, wire.Tap{CaseID: gone, Button: "acknowledge"}, t0.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	f.host.now = t0.Add(2 * time.Minute)
	a.Tick(ctx, f.host.now, true)
	if c, _ := a.Book().Get(unusable); c.State != cases.NeedsHelp || len(casesByRule(a)[dbaudit.RuleMissing]) != 1 {
		t.Fatalf("while the conditions hold: %+v", a.Book().List())
	}
	// The next pack names a usable log, and the missing log appears.
	if err := os.WriteFile(missing, nil, 0o640); err != nil {
		t.Fatal(err)
	}
	f.addPack(6, func(_ *pack.RulePart, s *pack.SitePart) {
		s.Allowlists[KeyAudit+"mysql:fixture-db.service"] = []string{missing, "file_write||into outfile"}
	})
	f.host.now = t0.Add(3 * time.Minute)
	a.Tick(ctx, f.host.now, true)
	c, _ := a.Book().Get(unusable)
	if h := c.History; c.State != cases.Resolved || len(h) != 1 || h[0].Cause != cases.CauseConditionCleared || !h[0].At.Equal(f.host.now) {
		t.Fatalf("the entry is usable again: %+v", c)
	}
	if c, _ := a.Book().Get(gone); c.State != cases.Resolved || c.History[0].Cause == cases.CauseConditionCleared {
		t.Fatalf("the acknowledged case: %+v", c)
	}
	// Missing again is a new case, which ends when the log is back.
	if err := os.Remove(missing); err != nil {
		t.Fatal(err)
	}
	f.host.now = t0.Add(4 * time.Minute)
	a.Tick(ctx, f.host.now, true)
	list := casesByRule(a)[dbaudit.RuleMissing]
	if len(list) != 2 || list[1].State != cases.NeedsHelp {
		t.Fatalf("missing again: %+v", list)
	}
	os.WriteFile(missing, nil, 0o640)
	f.host.now = t0.Add(5 * time.Minute)
	a.Tick(ctx, f.host.now, true)
	if c, _ := a.Book().Get(list[1].ID); c.State != cases.Resolved || c.History[0].Cause != cases.CauseConditionCleared {
		t.Fatalf("the log is back: %+v", c)
	}
}

// "agent addpack" puts a pack in force whose entries a reader cannot use;
// the agent names each of them in one needs_help case, which ends when a
// pack without them takes force.
func TestPackProblemsAreNamed(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t)
	f.addPack(5, func(_ *pack.RulePart, s *pack.SitePart) {
		s.Arming["no.such-rule"] = cases.BlockIP
		s.Allowlists[KeyAudit+"postgresql:fixture-db.service"] = []string{"/var/log/postgresql/audit.log", "read-secrets|app|pg_shadow"}
	})
	a := f.open()
	a.Tick(ctx, t0, false)
	list := casesByRule(a)[RulePackProblems]
	if len(list) != 1 || list[0].State != cases.NeedsHelp || list[0].Key != "pack-problems:5" {
		t.Fatalf("cases %+v", a.Book().List())
	}
	for _, want := range []string{"2 entries", "[arming.no.such-rule: ", "[allowlists.db-audit:postgresql:fixture-db.service: ", "read-secrets"} {
		if !strings.Contains(list[0].Reason, want) {
			t.Errorf("the case does not name %q: %s", want, list[0].Reason)
		}
	}
	if sequenceInForce(t, f.dir) != 5 {
		t.Fatal("the pack with problems is not in force")
	}
	// The same pack read again is the same case.
	a.Tick(ctx, t0.Add(time.Hour), true)
	if len(casesByRule(a)[RulePackProblems]) != 1 {
		t.Fatalf("a second case: %+v", a.Book().List())
	}
	f.addPack(6, nil)
	f.host.now = t0.Add(2 * time.Hour)
	a.Tick(ctx, f.host.now, false)
	c, _ := a.Book().Get(list[0].ID)
	if c.State != cases.Resolved || c.History[0].Cause != cases.CauseConditionCleared || len(casesByRule(a)[RulePackProblems]) != 1 {
		t.Fatalf("after a clean pack: %+v", a.Book().List())
	}
	// Many problems are bounded; a clean pack has none.
	var many []pack.Problem
	for i := 0; i < 40; i++ {
		many = append(many, pack.Problem{Key: "arming.r" + strconv.Itoa(i), Reason: strings.Repeat("x", 500) + "\n"})
	}
	if text := problemText(many); len(text) > 12*600 || !strings.Contains(text, "And 28 more") || strings.Contains(text, "\n") {
		t.Fatalf("problem text of %d bytes", len(text))
	}
	if problemText(nil) != "" || PackProblems(nil) != nil {
		t.Fatal("no problems must be no text")
	}
}

// On Windows the deny is a firewall rule per application pool identity and
// per service. A service rule matches only the service's SID, which a
// service without a SID type does not carry: a connection from that service
// to a denied destination was refused by nothing, so its case is an open
// alert, never "contained".
func TestWindowsServiceConnectionIsNotContained(t *testing.T) {
	events := splitCapture(t, "sysmon-apache.xml")
	c, log := newSysmon(t, "Apache2.4.service", "service", `C:\Apache24\htdocs`, nil)
	conn := eventWith(t, events, "<EventID>3</EventID>", `powershell.exe`)
	log.add(derived(t, conn, 301, `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`, `C:\Apache24\bin\httpd.exe`,
		`<Data Name='DestinationIp'>127.0.0.1</Data>`, `<Data Name='DestinationIp'>169.254.169.254</Data>`))
	c.a.pollFeed(context.Background(), t0.Add(2*time.Second))
	list := c.a.Book().List()
	if len(list) != 1 || list[0].Rule != egress.Rule || list[0].State != cases.Open || list[0].Action != cases.AlertOnly ||
		!strings.Contains(list[0].Reason, "not refused") {
		t.Fatalf("a service's connection: %+v", list)
	}
}

// A service whose rule can match (its SID type is restricted) had its
// connection refused by that rule: the case is contained. One with no SID
// type gets a needs_help case that says so and how to fix it.
func TestWindowsServiceEgressNeedsServiceSID(t *testing.T) {
	ctx := context.Background()
	events := splitCapture(t, "sysmon-apache.xml")
	c, log := newSysmon(t, "Apache2.4.service", "service", `C:\Apache24\htdocs`, nil)

	c.host.outputs[sysDir+"sc.exe qsidtype Apache2.4"] = winFixture(t, "sc-qsidtype-none.txt")
	c.a.applyEgress(ctx, t0)
	var help []string
	for _, k := range c.a.Book().List() {
		if k.State == cases.NeedsHelp && k.Rule == egress.Rule {
			help = append(help, k.Key+" "+k.Reason)
		}
	}
	if len(help) != 1 || !strings.Contains(help[0], "egress-service-sid:") || !strings.Contains(help[0], `sc.exe sidtype "Apache2.4" unrestricted`) {
		t.Fatalf("no service SID: %q", help)
	}
	if c.a.egressServices["apache2.4"] {
		t.Fatal("a rule that cannot match is counted as in force")
	}

	// A SID type that cannot be read says nothing: the case stays open.
	delete(c.host.outputs, sysDir+"sc.exe qsidtype Apache2.4")
	c.a.recheckEgressSIDs(ctx, t0.Add(time.Second))
	if c.a.egressServices["apache2.4"] || c.a.Book().List()[len(c.a.Book().List())-1].State != cases.NeedsHelp {
		t.Fatal("an unread SID type ended the case")
	}

	// The operator gives the service a SID: the next slow pass sees it, the
	// rule counts as in force, and the case ends by itself.
	c.host.outputs[sysDir+"sc.exe qsidtype Apache2.4"] = winFixture(t, "sc-qsidtype-restricted.txt")
	c.a.recheckEgressSIDs(ctx, t0.Add(time.Minute))
	if !c.a.egressServices["apache2.4"] {
		t.Fatal("a service with a SID type has no rule in force")
	}
	for _, k := range c.a.Book().List() {
		if strings.HasPrefix(k.Key, "egress-service-sid:") && k.State != cases.Resolved {
			t.Fatalf("the case stayed open after the service got a SID: %+v", k)
		}
	}
	c.a.applyEgress(ctx, t0)
	if !c.a.egressServices["apache2.4"] || len(c.a.egressSIDWait) != 0 {
		t.Fatal("a service with a SID type has no rule in force")
	}
	before := len(c.a.Book().List())
	conn := eventWith(t, events, "<EventID>3</EventID>", `powershell.exe`)
	log.add(derived(t, conn, 301, `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`, `C:\Apache24\bin\httpd.exe`,
		`<Data Name='DestinationIp'>127.0.0.1</Data>`, `<Data Name='DestinationIp'>169.254.169.254</Data>`))
	c.a.pollFeed(ctx, t0.Add(2*time.Second))
	list := c.a.Book().List()
	if len(list) != before+1 {
		t.Fatalf("cases %+v", list)
	}
	got := list[len(list)-1]
	if got.Rule != egress.Rule || got.State != cases.Contained || got.Action != cases.BlockDestination {
		t.Fatalf("a refused service connection: %+v", got)
	}
}

// A case of an earlier pack for a service that has its SID now ends when the
// plan is applied (an agent upgraded after the operator ran sc.exe sidtype).
func TestEgressServiceSIDCaseOfEarlierPackEnds(t *testing.T) {
	ctx := context.Background()
	c, _ := newSysmon(t, "Apache2.4.service", "service", `C:\Apache24\htdocs`, nil)
	c.a.needsHelp("egress-service-sid:1:Apache2.4", egress.Rule, "Apache2.4", "no service SID", t0)
	c.a.needsHelp("egress-service-sid:1:Gone", egress.Rule, "Gone", "no service SID", t0)
	c.host.outputs[sysDir+"sc.exe qsidtype Apache2.4"] = winFixture(t, "sc-qsidtype-restricted.txt")
	c.a.applyEgress(ctx, t0)
	for _, k := range c.a.Book().List() {
		if !strings.HasPrefix(k.Key, "egress-service-sid:") {
			continue
		}
		if k.State != cases.Resolved {
			t.Fatalf("still open: %+v", k)
		}
	}
}

// The Windows egress rules name each pool by the name hold_service stops,
// without ".service", and each service by its name and service SID.
func TestEgressCommandsWindowsPools(t *testing.T) {
	f := newFixture(t)
	raw := seal(t, f.key, 5, func(_ *pack.RulePart, s *pack.SitePart) {
		s.UnitMap = map[string][]string{"fixture-site": {"DefaultAppPool.service", "Apache2.4.service"}}
		s.Allowlists = map[string][]string{KeyHoldKind + "DefaultAppPool.service": {"pool"}, KeyHoldKind + "Apache2.4.service": {"service"}}
	})
	p, err := pack.Open(raw, mustKeys(t, f), fixtureHost)
	if err != nil {
		t.Fatal(err)
	}
	set, err := EgressCommands("windows", p)
	if err != nil {
		t.Fatal(err)
	}
	sid, _ := egress.PoolSID("DefaultAppPool")
	wrong, _ := egress.PoolSID("DefaultAppPool.service")
	svc, _ := egress.ServiceSID("Apache2.4")
	notPool, _ := egress.PoolSID("Apache2.4")
	var text strings.Builder
	for _, cmd := range set.Commands {
		text.WriteString(cmd.String() + "\n" + cmd.Stdin + "\n")
	}
	got := text.String()
	if !strings.Contains(got, sid) || strings.Contains(got, wrong) || !strings.Contains(got, svc) || strings.Contains(got, notPool) ||
		!strings.Contains(got, "-Service 'Apache2.4'") || strings.Contains(got, "Apache2.4.service") {
		t.Fatalf("the Windows rules:\n%s", got)
	}
	if len(set.Services) != 1 || set.Services[0] != "Apache2.4" {
		t.Fatalf("services %v", set.Services)
	}

	// The lab's own form: unit names without ".service", and a named SQL
	// Server instance the pack does not describe. The plan used to be
	// refused as a whole for these names.
	raw = seal(t, f.key, 6, func(_ *pack.RulePart, s *pack.SitePart) {
		s.UnitMap = map[string][]string{"fixture-site": {"Apache2.4", "MSSQL$SQLEXPRESS"}}
		s.Allowlists = map[string][]string{KeyHoldKind + "Apache2.4": {"service"}}
	})
	if p, err = pack.Open(raw, mustKeys(t, f), fixtureHost); err != nil {
		t.Fatal(err)
	}
	if set, err = EgressCommands("windows", p); err != nil {
		t.Fatal(err)
	}
	if strings.Join(set.Services, ",") != "Apache2.4,MSSQL$SQLEXPRESS" || len(set.Commands) != 3 {
		t.Fatalf("services %v, %d commands", set.Services, len(set.Commands))
	}
}

func mustKeys(t *testing.T, f *fixture) *pack.Keyring {
	t.Helper()
	store, err := openStore(f.dir, fixtureHost, cases.NewBook())
	if err != nil {
		t.Fatal(err)
	}
	return store.Keys()
}

// A command line the pack names for the unit ("shells:<unit>") is the
// unit's normal work: no case and no hold. Any other command line of the
// same program is the shell rule as before.
func TestExpectedShellWindows(t *testing.T) {
	ctx := context.Background()
	events := splitCapture(t, "sysmon-iis.xml")
	shell := eventWith(t, events, "<EventID>1</EventID>", `<Data Name='CommandLine'>"cmd.exe" /c whoami</Data>`)
	const line = `<Data Name='CommandLine'>"cmd.exe" /c whoami</Data>`
	with := func(entry string) func(*pack.SitePart) {
		return func(s *pack.SitePart) {
			s.Arming[RuleShell] = cases.HoldService
			s.Allowlists[KeyShells+"DefaultAppPool.service"] = []string{entry}
		}
	}
	const quiet, alert, held = "nothing", "an open case", "the unit held"
	for _, c := range []struct {
		name, entry, cmd, want string
	}{
		{"the named line", "cmd.exe /c ping -n 1 {value}", `"cmd.exe" /c ping -n 1 host-1.example.test`, quiet},
		{"case of the system", "CMD.EXE /C ping -n 1 {value}", `"cmd.exe" /c PING -n 1 192.0.2.7`, quiet},
		// The page run with no value, and a command the pack does not name:
		// a case, and the unit keeps running.
		{"no value", "cmd.exe /c ping -n 1 {value}", `"cmd.exe" /c ping -n 1 `, alert},
		{"another command", "cmd.exe /c ping -n 1 {value}", `"cmd.exe" /c whoami`, alert},
		// The named command with a request's text added: the unit is held.
		{"a second command", "cmd.exe /c ping -n 1 {value}", `"cmd.exe" /c ping -n 1 host&amp;ver`, held},
		{"a second command, spaced", "cmd.exe /c ping -n 1 {value}", `"cmd.exe" /c ping -n 1 host &amp; ver`, held},
		{"an option as the value", "cmd.exe /c ping -n 1 {value}", `"cmd.exe" /c ping -n 1 -t`, held},
	} {
		f, log := newSysmon(t, "DefaultAppPool.service", "pool", `C:\inetpub\wwwroot`, with(c.entry))
		ev := shell
		if c.cmd != `"cmd.exe" /c whoami` {
			ev = derived(t, shell, 101, line, `<Data Name='CommandLine'>`+c.cmd+`</Data>`)
		}
		log.add(ev)
		f.a.pollFeed(ctx, t0.Add(2*time.Second))
		got := "something else"
		switch list := f.a.Book().List(); {
		case len(list) == 0 && len(f.host.ran) == 0:
			got = quiet
		case len(list) == 1 && list[0].State == cases.Open && len(f.host.ran) == 0:
			got = alert
		case len(f.byState(cases.Held)) == 1 && len(f.host.ran) == 1:
			got = held
		}
		if got != c.want {
			t.Errorf("%s: %s, want %s: ran %v, cases %+v", c.name, got, c.want, f.host.argvs(), f.a.Book().List())
		}
	}
}

func TestExpectedShellLinux(t *testing.T) {
	ctx := context.Background()
	armed := func(entries ...string) func(*pack.SitePart) {
		return func(s *pack.SitePart) {
			s.Arming[RuleShell] = cases.HoldService
			s.Allowlists[KeyShells+"php8.2-fpm.service"] = entries
		}
	}
	// The capture's two shells are "sh -c id".
	c, _ := newLiveAudit(t, armed("dash -c id"))
	c.a.pollFeed(ctx, t0.Add(10*time.Second))
	if len(c.a.Book().List()) != 0 || len(c.host.ran) != 0 {
		t.Fatalf("the named line: ran %v, cases %+v", c.host.argvs(), c.a.Book().List())
	}
	// A line the pack does not name is a case, and the unit keeps running.
	c, _ = newLiveAudit(t, armed("dash -c ping -c 1 {value}", "dash -c id -u"))
	c.a.pollFeed(ctx, t0.Add(10*time.Second))
	if len(c.byState(cases.Open)) != 1 || len(c.byState(cases.Held)) != 0 {
		t.Fatalf("another line: ran %v, cases %+v", c.host.argvs(), c.a.Book().List())
	}
}
