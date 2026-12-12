package execfeed

import (
	"context"
	"encoding/hex"
	"fmt"
	"net/netip"
	"strings"
	"testing"
	"time"
)

type procEvent struct {
	id                      uint64
	guid, parentGUID        string
	pid, ppid               int
	image, line             string
	parentImage, parentLine string
	user, original          string
}

// xml writes a process creation the way wevtutil prints one.
func (e procEvent) xml() []byte {
	var b strings.Builder
	fmt.Fprintf(&b, "<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System><Provider Name='Microsoft-Windows-Sysmon'/>"+
		"<EventID>1</EventID><TimeCreated SystemTime='2026-12-06T12:10:00.1010000Z'/><EventRecordID>%d</EventRecordID></System><EventData>", e.id)
	data := func(name, value string) {
		if value != "" {
			fmt.Fprintf(&b, "<Data Name='%s'>%s</Data>", name, strings.NewReplacer("&", "&amp;", "<", "&lt;", "'", "&apos;").Replace(value))
		}
	}
	data("UtcTime", "2026-12-06 12:10:00.101")
	data("ProcessGuid", e.guid)
	data("ProcessId", fmt.Sprint(e.pid))
	data("Image", e.image)
	data("OriginalFileName", e.original)
	data("CommandLine", e.line)
	data("User", e.user)
	data("ParentProcessGuid", e.parentGUID)
	data("ParentProcessId", fmt.Sprint(e.ppid))
	data("ParentImage", e.parentImage)
	data("ParentCommandLine", e.parentLine)
	b.WriteString("</EventData></Event>")
	return []byte(b.String())
}

func pollProcs(t *testing.T, s *Sysmon, events ...procEvent) []Event {
	t.Helper()
	log := &recordedLog{t: t}
	for _, e := range events {
		log.events = append(log.events, e.xml())
	}
	s.Run, s.ReadExisting = log.run, true
	rep, err := s.Poll(context.Background(), t0)
	if err != nil || rep.Malformed != 0 || len(rep.Events) != len(events) {
		t.Fatalf("report %+v, %v", rep, err)
	}
	return rep.Events
}

const (
	realWorker = `c:\windows\system32\inetsrv\w3wp.exe`
	workerLine = `c:\windows\system32\inetsrv\w3wp.exe -ap "DefaultAppPool" -v "v4.0"`
	copyWorker = `C:\inetpub\wwwroot\upload\w3wp.exe`
	copyLine   = `w3wp.exe -ap "Billing"`
	shell      = `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`
	poolUnit   = `IIS AppPool\DefaultAppPool`
)

// A program named like the IIS worker, started from the site's own folder,
// names another pool on its command line. Its unit, and the unit of what it
// starts, is still the pool it runs in: the one its token names.
func TestProcessDoesNotChooseItsUnit(t *testing.T) {
	user := `IIS APPPOOL\DefaultAppPool`
	got := pollProcs(t, &Sysmon{},
		procEvent{id: 1, guid: "{c}", parentGUID: "{w}", pid: 500, ppid: 400, image: copyWorker, line: copyLine,
			parentImage: realWorker, parentLine: workerLine, user: user},
		procEvent{id: 2, guid: "{p}", parentGUID: "{c}", pid: 501, ppid: 500, image: shell, line: "powershell -nop",
			parentImage: copyWorker, parentLine: copyLine, user: user})
	for _, ev := range got {
		if ev.Unit != poolUnit || ev.Claim != "" {
			t.Fatalf("%s is placed in %q (claim %q), want %q", ev.Exe, ev.Unit, ev.Claim, poolUnit)
		}
	}
	// The same events classify as a shell of the pool they came from.
	if sig, ok := winClassifier().Classify(got[1]); !ok || sig.Kind != SignalShell || sig.Site != "intranet" {
		t.Fatalf("signal %+v, %v", sig, ok)
	}
}

// A pool that runs under an account of its own has no pool identity in the
// token. The unit then comes from the process that started it, as an
// earlier event placed it, or from the host's own worker list, never from
// the copy's command line.
func TestUnitComesFromAncestry(t *testing.T) {
	account := `CORP\svc-web`
	// The host's worker list knows the real worker, which started before
	// the reader did.
	host := &Sysmon{OwnerOf: func(pid int, image string) string {
		if pid == 400 {
			return poolUnit
		}
		return ""
	}}
	got := pollProcs(t, host,
		procEvent{id: 1, guid: "{c}", parentGUID: "{w}", pid: 500, ppid: 400, image: copyWorker, line: copyLine,
			parentImage: realWorker, parentLine: workerLine, user: account},
		procEvent{id: 2, guid: "{p}", parentGUID: "{c}", pid: 501, ppid: 500, image: shell, line: "powershell -nop",
			parentImage: copyWorker, parentLine: copyLine, user: account})
	for _, ev := range got {
		if ev.Unit != poolUnit {
			t.Fatalf("%s is placed in %q, want %q", ev.Exe, ev.Unit, poolUnit)
		}
	}
	// The worker itself: the program in the Windows directory, started by
	// the service host. Its -ap argument counts, and its child inherits it.
	got = pollProcs(t, &Sysmon{},
		procEvent{id: 1, guid: "{w}", parentGUID: "{s}", pid: 400, ppid: 80, image: realWorker, line: workerLine,
			parentImage: `C:\Windows\System32\svchost.exe`, parentLine: "svchost.exe -k iissvcs", user: account},
		procEvent{id: 2, guid: "{p}", parentGUID: "{w}", pid: 501, ppid: 400, image: shell, line: "powershell -nop",
			parentImage: realWorker, parentLine: workerLine, user: account})
	if got[0].Unit != poolUnit || got[1].Unit != poolUnit {
		t.Fatalf("worker %q, child %q", got[0].Unit, got[1].Unit)
	}
	// The same program started by anything else does not name its pool.
	got = pollProcs(t, &Sysmon{},
		procEvent{id: 1, guid: "{x}", parentGUID: "{y}", pid: 600, ppid: 601, image: realWorker, line: `w3wp.exe -ap "Billing"`,
			parentImage: `C:\Windows\System32\cmd.exe`, parentLine: "cmd.exe", user: account},
		procEvent{id: 2, guid: "{c}", parentGUID: "{z}", pid: 700, ppid: 701, image: copyWorker, line: copyLine,
			parentImage: `C:\Windows\explorer.exe`, parentLine: "explorer.exe", user: account})
	for _, ev := range got {
		if ev.Unit != "" || ev.Claim != "" {
			t.Fatalf("%s placed itself in %q (claim %q)", ev.Exe, ev.Unit, ev.Claim)
		}
	}
}

// With nothing but a command line to go by, the unit stays empty and the
// name is kept as a claim, which what the process starts inherits.
func TestCommandLineAloneIsAClaim(t *testing.T) {
	got := pollProcs(t, &Sysmon{},
		procEvent{id: 1, guid: "{p}", parentGUID: "{w}", pid: 501, ppid: 400, image: shell, line: "powershell -nop",
			parentImage: realWorker, parentLine: workerLine, user: `CORP\svc-web`},
		procEvent{id: 2, guid: "{q}", parentGUID: "{p}", pid: 502, ppid: 501, image: `C:\Windows\System32\cmd.exe`, line: "cmd /c dir",
			parentImage: shell, parentLine: "powershell -nop", user: `CORP\svc-web`})
	for _, ev := range got {
		if ev.Unit != "" || ev.Claim != poolUnit {
			t.Fatalf("%s: unit %q, claim %q", ev.Exe, ev.Unit, ev.Claim)
		}
	}
	// A service known by its full path places its program and its children.
	// One known by a bare name is a unit only from the service manager.
	s := &Sysmon{Services: map[string]string{`C:\Apache24\bin\httpd.exe`: "Apache2.4", "tomcat9.exe": "Tomcat9"}}
	got = pollProcs(t, s,
		procEvent{id: 1, guid: "{a}", parentGUID: "{b}", pid: 800, ppid: 801, image: `C:\Windows\System32\cmd.exe`, line: "cmd /c dir",
			parentImage: `C:\Apache24\bin\httpd.exe`, parentLine: "httpd.exe -k runservice", user: `NT AUTHORITY\SYSTEM`},
		procEvent{id: 2, guid: "{t}", parentGUID: "{sm}", pid: 810, ppid: 700, image: `D:\tomcat\bin\tomcat9.exe`, line: "tomcat9.exe //RS//Tomcat9",
			parentImage: `C:\Windows\System32\services.exe`, parentLine: "services.exe", user: `NT AUTHORITY\SYSTEM`},
		procEvent{id: 3, guid: "{u}", parentGUID: "{v}", pid: 820, ppid: 821, image: `C:\Apache24\htdocs\upload\tomcat9.exe`, line: "tomcat9.exe",
			parentImage: `C:\Windows\explorer.exe`, parentLine: "explorer.exe", user: `NT AUTHORITY\SYSTEM`})
	if got[0].Unit != "Apache2.4" || got[1].Unit != "Tomcat9" || got[2].Unit != "" || got[2].Claim != "Tomcat9" {
		t.Fatalf("services: %q, %q, %q (claim %q)", got[0].Unit, got[1].Unit, got[2].Unit, got[2].Claim)
	}
}

// A shell under another file name keeps the name it was built with.
func TestRenamedShellKeepsItsClass(t *testing.T) {
	got := pollProcs(t, &Sysmon{},
		procEvent{id: 1, guid: "{p}", parentGUID: "{w}", pid: 501, ppid: 400, image: `C:\inetpub\wwwroot\upload\notes.exe`, line: "notes.exe",
			original: "PowerShell.EXE", parentImage: realWorker, parentLine: workerLine, user: `IIS APPPOOL\DefaultAppPool`})
	sig, ok := winClassifier().Classify(got[0])
	if !ok || sig.Kind != SignalShell || sig.Class != ClassShell {
		t.Fatalf("signal %+v, %v", sig, ok)
	}
	if _, ok := ClassOf(`C:\inetpub\wwwroot\upload\notes.exe`); ok {
		t.Fatal("the file name alone has no class")
	}
}

func auditLines(lines ...string) []byte { return []byte(strings.Join(lines, "\n") + "\n") }

func syscallLine(serial int, arch string, number int, a0 string, pid int, exe, key string) string {
	return fmt.Sprintf(`type=SYSCALL msg=audit(1796559000.101:%d): arch=%s syscall=%d success=yes exit=0 a0=%s a1=7ffe a2=10 a3=0 items=1 ppid=2210 pid=%d auid=4294967295 uid=33 gid=33 euid=33 comm="x" exe=%s key=%s`,
		serial, arch, number, a0, pid, exe, key)
}

// A 32-bit program connects through socketcall, whose first argument names
// the call. Call 3 is a connect; another call is not.
func TestSocketcallConnect(t *testing.T) {
	a := &Audit{}
	rep, used := a.Chunk(auditLines(
		syscallLine(1, "40000003", 102, "3", 2305, `"/usr/bin/app32"`, "(null)"),
		"type=SOCKADDR msg=audit(1796559000.101:1): saddr=02000050A9FEA9FE0000000000000000",
		"type=PROCTITLE msg=audit(1796559000.101:1): proctitle=617070",
		syscallLine(2, "40000003", 102, "2", 2305, `"/usr/bin/app32"`, "(null)"),
		"type=SOCKADDR msg=audit(1796559000.101:2): saddr=02000050A9FEA9FE0000000000000000",
		"type=PROCTITLE msg=audit(1796559000.101:2): proctitle=617070",
	), t0, false)
	if used == 0 || len(rep.Events) != 1 || rep.Events[0].Kind != KindConnect || rep.Events[0].Dest != netip.MustParseAddrPort("169.254.169.254:80") {
		t.Fatalf("events %+v", rep.Events)
	}
}

// The kernel writes a name with a space or a byte outside ASCII as hex. The
// new file is still read by its name.
func TestCreatedFileNames(t *testing.T) {
	name := func(s string) string { return strings.ToUpper(hex.EncodeToString([]byte(s))) }
	a := &Audit{}
	rep, _ := a.Chunk(auditLines(
		syscallLine(1, "c000003e", 257, "ffffff9c", 2305, `"/usr/sbin/php-fpm8.2"`, `"wea_site"`),
		"type=CWD msg=audit(1796559000.101:1): cwd="+name("/var/www/my site"),
		"type=PATH msg=audit(1796559000.101:1): item=0 name="+name("/var/www/my site/uploads")+" inode=5 nametype=PARENT",
		"type=PATH msg=audit(1796559000.101:1): item=1 name="+name("uploads/a b.php")+" inode=6 nametype=CREATE",
		"type=PROCTITLE msg=audit(1796559000.101:1): proctitle=706870",
		syscallLine(2, "c000003e", 257, "ffffff9c", 2305, `"/usr/sbin/php-fpm8.2"`, `"wea_site"`),
		`type=CWD msg=audit(1796559000.101:2): cwd="/var/www/shop"`,
		"type=PATH msg=audit(1796559000.101:2): item=1 name="+name("/var/www/shop/caf\u00e9.php")+" inode=7 nametype=CREATE",
		`type=PATH msg=audit(1796559000.101:2): item=2 name="plain.php" inode=8 nametype=CREATE`,
		"type=PROCTITLE msg=audit(1796559000.101:2): proctitle=706870",
	), t0, false)
	var got []string
	for _, ev := range rep.Events {
		if ev.Kind != KindFile || ev.PID != 2305 || ev.UID != 33 {
			t.Fatalf("event %+v", ev)
		}
		got = append(got, ev.Path)
	}
	want := []string{"/var/www/my site/uploads/a b.php", "/var/www/shop/caf\u00e9.php", "/var/www/shop/plain.php"}
	if strings.Join(got, "|") != strings.Join(want, "|") {
		t.Fatalf("new files %q, want %q", got, want)
	}
}

// The last event of a chunk is left for the next one while it may still be
// growing, and nothing waits in the reader between chunks.
func TestChunkLeavesAGrowingEvent(t *testing.T) {
	exec := func(serial int) []string {
		return []string{
			syscallLine(serial, "c000003e", 59, "55d0", 2300+serial, `"/usr/bin/dash"`, `"wea_exec"`),
			fmt.Sprintf(`type=EXECVE msg=audit(1796559000.101:%d): argc=1 a0="sh"`, serial),
		}
	}
	closed := fmt.Sprintf("type=PROCTITLE msg=audit(1796559000.101:%d): proctitle=7368", 1)
	data := auditLines(append(append(exec(1), closed), exec(2)...)...)
	at := time.Unix(1796559000, 0).Add(time.Second)
	a := &Audit{}
	rep, used := a.Chunk(data, at, false)
	if len(rep.Events) != 1 || !strings.HasPrefix(string(data[used:]), "type=SYSCALL msg=audit(1796559000.101:2)") {
		t.Fatalf("%d events, used %d of %d", len(rep.Events), used, len(data))
	}
	if len(a.pending) != 0 || len(a.order) != 0 {
		t.Fatalf("%d events wait in the reader", len(a.pending))
	}
	// Later, or when the caller cannot read past the chunk, it is an event.
	if rep, used = (&Audit{}).Chunk(data, at.Add(time.Minute), false); len(rep.Events) != 2 || used != len(data) {
		t.Fatalf("an old event: %d events, used %d", len(rep.Events), used)
	}
	if rep, used = (&Audit{}).Chunk(data, at, true); len(rep.Events) != 2 || used != len(data) {
		t.Fatalf("a full chunk: %d events, used %d", len(rep.Events), used)
	}
	// Half a line is not used.
	if _, used = (&Audit{}).Chunk(data[:len(data)-5], at.Add(time.Minute), false); used >= len(data)-5 || data[used-1] != '\n' {
		t.Fatalf("half a line: used %d", used)
	}
}

// Below a unit that manages its own cgroups, a group can carry any name.
// The unit is the first service on the path.
func TestUnitIsTheFirstServiceOnThePath(t *testing.T) {
	for text, want := range map[string]string{
		"0::/system.slice/shop.service/billing.service\n":               "shop.service",
		"0::/system.slice/system-php.slice/php8.2-fpm.service/pool-a\n": "php8.2-fpm.service",
		"0::/user.slice/user-1000.slice/session-3.scope/x.service\n":    "session-3.scope",
	} {
		if got := UnitFromCgroup(text); got != want {
			t.Errorf("UnitFromCgroup(%q) = %q, want %q", text, got, want)
		}
	}
}

// The classes hold the shells of the shell-deny profile and the database
// clients the agent has always watched.
func TestClassesHoldBothLists(t *testing.T) {
	for _, image := range []string{"/bin/ash", "/usr/bin/bash", "/bin/busybox", "/bin/csh", "/usr/bin/dash", "/usr/bin/fish", "/bin/ksh",
		"/bin/sh", "/usr/bin/tcsh", "/usr/bin/zsh", "/usr/bin/mysql", "/usr/bin/mariadb", "/usr/bin/mysqldump", "/usr/bin/psql",
		"/usr/bin/pg_dump", "/usr/bin/sqlite3", "/opt/mssql-tools/bin/sqlcmd", "/usr/bin/sqlplus", "/usr/bin/mongo", "/usr/bin/mongosh",
		"/usr/bin/python3.11", "/usr/bin/perl", "/usr/bin/curl", "/usr/bin/wget", "/usr/bin/nc"} {
		if _, ok := ClassOf(image); !ok {
			t.Errorf("%s has no class", image)
		}
	}
}
