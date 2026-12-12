package execfeed

import (
	"bytes"
	"context"
	"errors"
	"go/parser"
	"go/token"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	cases "web-edge-agent/internal/case"
)

// recordedLog answers the poller's queries from recorded Sysmon XML the way
// wevtutil does: events after the cursor, oldest first, at most /c of them.
type recordedLog struct {
	t      *testing.T
	events [][]byte
	calls  [][]string
	fail   bool
}

var reQuery = regexp.MustCompile(`^/q:\*\[System\[\(EventID=1 or EventID=3 or EventID=11\) and EventRecordID > (\d+)\]\]$`)

func (l *recordedLog) run(_ context.Context, argv []string) ([]byte, error) {
	l.calls = append(l.calls, argv)
	if l.fail {
		return nil, errors.New("the log cannot be read")
	}
	if reflect.DeepEqual(argv, SysmonNewest()) {
		if len(l.events) == 0 {
			return nil, nil
		}
		return l.events[len(l.events)-1], nil
	}
	if len(argv) != 6 || argv[0] != "wevtutil" || argv[1] != "qe" || argv[2] != "Microsoft-Windows-Sysmon/Operational" || argv[4] != "/f:xml" || !strings.HasPrefix(argv[5], "/c:") {
		l.t.Fatalf("unexpected query: %q", argv)
	}
	m := reQuery.FindStringSubmatch(argv[3])
	if m == nil {
		l.t.Fatalf("unexpected filter: %q", argv[3])
	}
	last, _ := strconv.ParseUint(m[1], 10, 64)
	n, _ := strconv.Atoi(strings.TrimPrefix(argv[5], "/c:"))
	var out []byte
	for _, e := range l.events {
		if n > 0 && recordID(e) > last {
			out = append(append(out, e...), "\r\n"...)
			n--
		}
	}
	return out, nil
}

func recorded(t *testing.T) *recordedLog {
	t.Helper()
	chunks, cut := splitEvents(fixture(t, "sysmon.xml"))
	if cut || len(chunks) != 9 {
		t.Fatalf("fixture: %d events, cut=%v", len(chunks), cut)
	}
	return &recordedLog{t: t, events: chunks}
}

func winClassifier() *Classifier {
	return &Classifier{
		Units: []Unit{
			{Name: `IIS AppPool\DefaultAppPool`, Site: "intranet", Product: "iis", Root: `C:\inetpub\wwwroot`},
			{Name: "Apache2.4", Site: "shop", Product: "apache-php", Root: `C:\Apache24\htdocs`},
		},
		Baseline: map[string][]string{"apache-php": {"php-cgi.exe"}},
	}
}

func TestSysmonQueryArguments(t *testing.T) {
	want := []string{"wevtutil", "qe", "Microsoft-Windows-Sysmon/Operational",
		"/q:*[System[(EventID=1 or EventID=3 or EventID=11) and EventRecordID > 4711]]", "/f:xml", "/c:50"}
	if got := SysmonQuery(4711, 50); !reflect.DeepEqual(got, want) {
		t.Fatalf("query: %q", got)
	}
	if got := SysmonQuery(0, 0); got[5] != "/c:"+strconv.Itoa(DefaultBatch) {
		t.Fatalf("default batch: %q", got)
	}
}

func TestSysmonEvents(t *testing.T) {
	log := recorded(t)
	s := &Sysmon{Run: log.run, ReadExisting: true, Services: map[string]string{`C:\Apache24\bin\httpd.exe`: "Apache2.4"}}
	rep, err := s.Poll(context.Background(), t0)
	if err != nil {
		t.Fatal(err)
	}
	if rep.Lines != 9 || rep.Malformed != 1 || len(rep.Events) != 7 || rep.More || s.Cursor() != 108 {
		t.Fatalf("report: lines=%d malformed=%d events=%d more=%v cursor=%d", rep.Lines, rep.Malformed, len(rep.Events), rep.More, s.Cursor())
	}
	pool := `IIS AppPool\DefaultAppPool`
	c := winClassifier()

	// The IIS worker itself starts: placed in its pool, not a shell.
	w3 := rep.Events[0]
	if w3.Kind != KindExec || w3.Unit != pool || w3.PID != 4120 || w3.PPID != 1480 {
		t.Fatalf("w3wp: %+v", w3)
	}
	if _, ok := c.Classify(w3); ok {
		t.Fatal("the worker is not a shell")
	}

	// cmd.exe from the worker is the shell rule, mapped to the pool.
	cmd := rep.Events[1]
	if cmd.Kind != KindExec || cmd.ID != 101 || cmd.Unit != pool || cmd.Exe != `C:\Windows\System32\cmd.exe` ||
		cmd.ParentExe != `c:\windows\system32\inetsrv\w3wp.exe` || cmd.PPID != 4120 || cmd.User != `IIS APPPOOL\DefaultAppPool` ||
		!reflect.DeepEqual(cmd.Argv, []string{`"cmd.exe" /c whoami`}) || !cmd.At.Equal(time.Date(2026, 12, 6, 10, 15, 2, 123e6, time.UTC)) {
		t.Fatalf("cmd: %+v", cmd)
	}
	sig, ok := c.Classify(cmd)
	if !ok || sig.Kind != SignalShell || sig.Class != ClassShell || sig.Site != "intranet" || sig.Source != cases.SourceOS || !sig.MayTrigger(cases.KillChild) {
		t.Fatalf("signal: %+v ok=%v", sig, ok)
	}
	for _, d := range sig.Detail() {
		if strings.Contains(d, "whoami") {
			t.Fatalf("detail carries the command line: %q", d)
		}
	}

	// The worker's own outbound connection is placed by its process record.
	conn := rep.Events[2]
	if conn.Kind != KindConnect || conn.Unit != pool || conn.Dest != netip.MustParseAddrPort("169.254.169.254:80") {
		t.Fatalf("connect: %+v", conn)
	}
	if sig, ok := c.Classify(conn); !ok || sig.Kind != SignalConnection || !sig.Metadata {
		t.Fatalf("signal: %+v ok=%v", sig, ok)
	}

	// Record 103 is an accepted connection and yields nothing. The service
	// image is mapped to its service; its child inherits it and is on the
	// baseline; certutil from that child is the shell rule.
	httpd, php, certutil := rep.Events[3], rep.Events[4], rep.Events[5]
	if httpd.ID != 104 || httpd.Unit != "Apache2.4" || php.Unit != "Apache2.4" || certutil.Unit != "Apache2.4" {
		t.Fatalf("service mapping: %q %q %q", httpd.Unit, php.Unit, certutil.Unit)
	}
	if _, ok := c.Classify(php); ok {
		t.Fatal("a baseline child opened a signal")
	}
	if sig, ok := c.Classify(certutil); !ok || sig.Class != ClassTransfer || sig.Site != "shop" {
		t.Fatalf("certutil: %+v ok=%v", sig, ok)
	}
	if v6 := rep.Events[6]; v6.ID != 108 || v6.Unit != "Apache2.4" || v6.Dest != netip.MustParseAddrPort("[2001:db8::10]:443") {
		t.Fatalf("ipv6 connect: %+v", v6)
	}

	// Nothing new: one query from the cursor, no events.
	rep, _ = s.Poll(context.Background(), t0.Add(time.Second))
	if len(rep.Events) != 0 || rep.Lines != 0 {
		t.Fatalf("second pass: %+v", rep)
	}
	if last := log.calls[len(log.calls)-1]; !strings.Contains(last[3], "EventRecordID > 108]") {
		t.Fatalf("cursor not used: %q", last)
	}
}

func TestSysmonStartsAtTheEndAndIsCapped(t *testing.T) {
	log := recorded(t)
	all := log.events
	log.events = all[:3]
	s := &Sysmon{Run: log.run, MaxPerSecond: 2, Batch: 50}
	rep, _ := s.Poll(context.Background(), t0)
	if len(rep.Events) != 0 || s.Cursor() != 102 {
		t.Fatalf("events logged before the agent watched are not new: %+v cursor=%d", rep, s.Cursor())
	}
	log.events = all
	var ids []uint64
	now := t0
	for pass := 0; pass < 10; pass++ {
		now = now.Add(time.Second)
		rep, _ = s.Poll(context.Background(), now)
		if rep.Lines > 2 {
			t.Fatalf("pass read %d events over a cap of 2", rep.Lines)
		}
		for _, ev := range rep.Events {
			ids = append(ids, ev.ID)
		}
		if !rep.More {
			break
		}
	}
	// 103 is inbound and 107 is malformed; the rest arrive in order. The
	// cmd.exe event (101) was before the start.
	if !reflect.DeepEqual(ids, []uint64{104, 105, 106, 108}) {
		t.Fatalf("ids: %v", ids)
	}
}

func TestSysmonClearedLogAndBlind(t *testing.T) {
	log := recorded(t)
	s := &Sysmon{Run: log.run, ReadExisting: true}
	if rep, _ := s.Poll(context.Background(), t0); len(rep.Events) != 7 {
		t.Fatalf("first pass: %+v", rep)
	}
	// The log is cleared; record ids start again below the cursor.
	log.events = [][]byte{bytes.ReplaceAll(log.events[1], []byte("<EventRecordID>101<"), []byte("<EventRecordID>1<"))}
	restarted := false
	for i := 0; i < probeEvery+1 && !restarted; i++ {
		rep, _ := s.Poll(context.Background(), t0.Add(time.Duration(i+1)*time.Second))
		restarted = rep.Restarted
	}
	if !restarted || s.Cursor() != 0 {
		t.Fatalf("a cleared log was not noticed: cursor=%d", s.Cursor())
	}
	rep, _ := s.Poll(context.Background(), t0.Add(time.Minute))
	if len(rep.Events) != 1 || rep.Events[0].ID != 1 {
		t.Fatalf("after the clear: %+v", rep)
	}

	log.fail = true
	rep, err := s.Poll(context.Background(), t0.Add(2*time.Minute))
	if err != nil || !rep.Blind {
		t.Fatalf("a log that cannot be read is blind: %+v %v", rep, err)
	}
	if rep, _ := (&Sysmon{Run: log.run}).Poll(context.Background(), t0); !rep.Blind {
		t.Fatal("a first pass that cannot find the end of the log is blind")
	}
	if _, err := (&Sysmon{}).Poll(context.Background(), t0); err == nil {
		t.Fatal("no runner is an error")
	}
}

func TestSysmonOutputForms(t *testing.T) {
	raw := fixture(t, "sysmon.xml")
	// UTF-16 output, as "wevtutil /u:true" writes it.
	u16 := []byte{0xff, 0xfe}
	for _, r := range string(raw) {
		u16 = append(u16, byte(r), byte(r>>8))
	}
	if chunks, cut := splitEvents(u16); cut || len(chunks) != 9 {
		t.Fatalf("utf-16: %d events cut=%v", len(chunks), cut)
	}
	// Output that ends inside an event: the whole events are read and the
	// rest is left for the next pass.
	chunks, cut := splitEvents(raw[:len(raw)-200])
	if !cut || len(chunks) != 8 {
		t.Fatalf("truncated: %d events cut=%v", len(chunks), cut)
	}
	// A stray byte does not lose the event.
	bad := bytes.Replace(raw, []byte("whoami"), []byte("who\xffami"), 1)
	s := &Sysmon{Run: func(context.Context, []string) ([]byte, error) { return bad, nil }, ReadExisting: true}
	if rep, _ := s.Poll(context.Background(), t0); len(rep.Events) != 7 {
		t.Fatalf("stray byte: %+v", rep)
	}
	if chunks, _ := splitEvents([]byte("<EventData><EventID>1</EventID></Event> junk <Event")); len(chunks) != 0 {
		t.Fatalf("junk parsed as %d events", len(chunks))
	}
}

func TestAppPool(t *testing.T) {
	for cl, want := range map[string]string{
		`c:\windows\system32\inetsrv\w3wp.exe -ap "DefaultAppPool" -v "v4.0"`: "DefaultAppPool",
		`w3wp.exe -AP shop -v v4.0`:                                      "shop",
		`"C:\Windows\System32\inetsrv\w3wp.exe" -ap "My Site Pool" -m 0`: "My Site Pool",
		`w3wp.exe -v "v4.0"`:                                             "",
		`w3wp.exe -ap`:                                                   "",
		`w3wp.exe -ap "..\..\x"`:                                         "",
		`w3wp.exe -ap "` + strings.Repeat("p", 65) + `"`:                 "",
		``: "",
	} {
		if got := AppPool(cl); got != want {
			t.Errorf("AppPool(%q) = %q, want %q", cl, got, want)
		}
	}
}

func TestSysmonConfig(t *testing.T) {
	cfg := SysmonConfig(nil)
	for _, want := range []string{`<Sysmon schemaversion=`, `<ProcessCreate onmatch="exclude"/>`, `<NetworkConnect onmatch="include">`, `<Image condition="image">w3wp.exe</Image>`} {
		if !strings.Contains(cfg, want) {
			t.Errorf("config lacks %s:\n%s", want, cfg)
		}
	}
	if cfg := SysmonConfig([]string{`a<b>&.exe`}); !strings.Contains(cfg, "a&lt;b&gt;&amp;.exe") || strings.Contains(cfg, "w3wp") {
		t.Fatalf("image not escaped:\n%s", cfg)
	}
}

// TestFeedOnlyReads keeps the readers read-only. The package may not start a
// program, open a socket, or write a file: it cannot load an audit rule,
// install a feed, or reach another host. The agent supplies the runner.
func TestFeedOnlyReads(t *testing.T) {
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	banned := map[string]bool{"os": true, "os/exec": true, "syscall": true, "net": true, "net/http": true, "unsafe": true, "plugin": true}
	checked := 0
	for _, name := range files {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		checked++
		src, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		f, err := parser.ParseFile(token.NewFileSet(), name, src, parser.ImportsOnly)
		if err != nil {
			t.Fatal(err)
		}
		for _, imp := range f.Imports {
			p, _ := strconv.Unquote(imp.Path.Value)
			if banned[p] || strings.HasPrefix(p, "golang.org/x/sys") {
				t.Errorf("%s imports %q; the exec feed only reads", name, p)
			}
		}
		for _, w := range []string{"augenrules", "auditctl -", "sysmon -i", "sysmon64", "apt-get", "msiexec", "systemctl"} {
			if strings.Contains(strings.ToLower(string(src)), w) {
				t.Errorf("%s contains %q; the agent does not load rules and does not install the feed", name, w)
			}
		}
	}
	if checked < 4 {
		t.Fatalf("guard read %d source files; the package has at least 4", checked)
	}
}

func FuzzAuditLine(f *testing.F) {
	for _, name := range []string{"audit-shell.log", "audit-connect.log", "audit-interleaved.log", "audit-malformed.log"} {
		b, err := os.ReadFile("testdata/" + name)
		if err != nil {
			f.Fatal(err)
		}
		for _, line := range strings.Split(string(b), "\n") {
			f.Add(line)
		}
	}
	f.Fuzz(func(t *testing.T, line string) {
		a := &Audit{}
		a.gen = 1
		var rep Report
		a.feed(line, &rep)
		a.feed(line, &rep)
		for _, id := range append([]string(nil), a.order...) {
			a.finish(id, &rep)
		}
		if len(a.pending) != 0 || len(rep.Events) > 2 {
			t.Fatalf("pending=%d events=%d", len(a.pending), len(rep.Events))
		}
		for _, ev := range rep.Events {
			if len(ev.Argv) > MaxArgs {
				t.Fatalf("argv has %d entries", len(ev.Argv))
			}
		}
	})
}

func FuzzSysmonEvent(f *testing.F) {
	b, err := os.ReadFile("testdata/sysmon.xml")
	if err != nil {
		f.Fatal(err)
	}
	chunks, _ := splitEvents(b)
	for _, c := range chunks {
		f.Add(c)
	}
	f.Fuzz(func(t *testing.T, out []byte) {
		s := &Sysmon{ReadExisting: true, Run: func(context.Context, []string) ([]byte, error) { return out, nil }}
		rep, err := s.Poll(context.Background(), t0)
		if err != nil || rep.Malformed > rep.Lines || len(rep.Events) > rep.Lines {
			t.Fatalf("report: %+v err=%v", rep, err)
		}
	})
}

// liveEvents returns a lab capture as the reader gets it: oldest first. The
// captures were taken newest first.
func liveEvents(t *testing.T, name string) *recordedLog {
	t.Helper()
	chunks, cut := splitEvents(fixture(t, "live/"+name))
	if cut || len(chunks) < 30 {
		t.Fatalf("%s: %d events, cut=%v", name, len(chunks), cut)
	}
	for i, j := 0, len(chunks)-1; i < j; i, j = i+1, j-1 {
		chunks[i], chunks[j] = chunks[j], chunks[i]
	}
	for i := 1; i < len(chunks); i++ {
		if recordID(chunks[i]) <= recordID(chunks[i-1]) {
			t.Fatalf("%s: record ids are not in order", name)
		}
	}
	return &recordedLog{t: t, events: chunks}
}

// The captures from the lab hosts (testdata/live). On each, the web worker
// starting cmd.exe is the one shell; the operator's remote PowerShell
// sessions classify as nothing, and the file the operator wrote under the
// site root is a file event of no site unit.
func TestSysmonLiveCaptures(t *testing.T) {
	for name, tc := range map[string]struct {
		services map[string]string
		unit     string
		parent   string
		file     string
	}{
		"sysmon-iis.xml":    {nil, `IIS AppPool\DefaultAppPool`, `C:\Windows\System32\inetsrv\w3wp.exe`, `C:\inetpub\wwwroot\wea-exec-test.aspx`},
		"sysmon-apache.xml": {map[string]string{`C:\Apache24\bin\httpd.exe`: "Apache2.4"}, "Apache2.4", `C:\Apache24\bin\httpd.exe`, `C:\Apache24\htdocs\wea-exec-test.php`},
	} {
		log := liveEvents(t, name)
		s := &Sysmon{Run: log.run, Services: tc.services, ReadExisting: true}
		rep, err := s.Poll(context.Background(), t0)
		if err != nil || rep.Blind || rep.Malformed != 0 || rep.Lines != len(log.events) {
			t.Fatalf("%s: %+v, %v", name, rep, err)
		}
		cl := winClassifier()
		var shells []Signal
		files, operator := 0, 0
		for _, ev := range rep.Events {
			if strings.Contains(ev.User, "Administrator") {
				operator++
				if ev.Unit != "" {
					t.Errorf("%s: the operator's %s is placed in unit %q", name, ev.Exe, ev.Unit)
				}
			}
			if ev.Kind == KindFile {
				files++
				if ev.Path != tc.file || ev.Unit != "" || ev.PID <= 0 {
					t.Errorf("%s: file event %+v", name, ev)
				}
				if sig, ok := cl.File(ev.Path, ev.At); !ok || sig.Kind != SignalFile {
					t.Errorf("%s: %s is not under a site root", name, ev.Path)
				}
				if _, ok := cl.Classify(ev); ok {
					t.Errorf("%s: a file event classified as a shell or a connection", name)
				}
				continue
			}
			if sig, ok := cl.Classify(ev); ok && sig.Kind == SignalShell {
				shells = append(shells, sig)
			}
		}
		if files != 1 || operator < 10 {
			t.Fatalf("%s: %d file events, %d events of the operator", name, files, operator)
		}
		if len(shells) != 1 || shells[0].Unit != tc.unit || shells[0].Class != ClassShell || shells[0].Parent != tc.parent ||
			!strings.EqualFold(winBase(shells[0].Image), "cmd.exe") {
			t.Fatalf("%s: shells %+v", name, shells)
		}
	}
}

// A file event is placed by the process that created it, and a saved cursor
// makes a new reader go on where the last one stopped.
func TestSysmonFileCreateAndResume(t *testing.T) {
	log := liveEvents(t, "sysmon-iis.xml")
	first := &Sysmon{Run: log.run, ReadExisting: true, Batch: 22}
	rep, err := first.Poll(context.Background(), t0)
	if err != nil || len(rep.Events) == 0 || !rep.More {
		t.Fatalf("first reader: %+v, %v", rep, err)
	}
	second := &Sysmon{Run: log.run}
	second.Resume(first.Cursor())
	rep, err = second.Poll(context.Background(), t0.Add(time.Second))
	if err != nil || rep.Lines != len(log.events)-22 || second.Cursor() != recordID(log.events[len(log.events)-1]) {
		t.Fatalf("resumed reader: %d lines, cursor %d, %v", rep.Lines, second.Cursor(), err)
	}
	for _, call := range log.calls {
		if reflect.DeepEqual(call, SysmonNewest()) {
			t.Fatal("a resumed reader asked where the log ends")
		}
	}
	second.Resume(1) // no effect after the first pass
	if second.Cursor() == 1 {
		t.Fatal("Resume moved a reader that had started")
	}

	// The worker's own file: its process was seen starting, so the event is
	// the pool's.
	var worker []byte
	for _, e := range log.events {
		if bytes.Contains(e, []byte("<EventID>1</EventID>")) && bytes.Contains(e, []byte(`w3wp.exe -ap`)) && bytes.Contains(e, []byte(`<Data Name='Image'>C:\Windows\System32\inetsrv\w3wp.exe`)) {
			worker = e
		}
	}
	guid := regexp.MustCompile(`<Data Name='ProcessGuid'>([^<]+)</Data>`).FindSubmatch(worker)
	if guid == nil {
		t.Fatal("the capture has no worker start")
	}
	file := []byte(`<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System><Provider Name='Microsoft-Windows-Sysmon'/><EventID>11</EventID><EventRecordID>900</EventRecordID></System><EventData>` +
		`<Data Name='UtcTime'>2026-12-06 10:00:01.000</Data><Data Name='ProcessGuid'>` + string(guid[1]) + `</Data><Data Name='ProcessId'>4242</Data>` +
		`<Data Name='Image'>C:\Windows\System32\inetsrv\w3wp.exe</Data><Data Name='TargetFilename'>C:\inetpub\wwwroot\up\a.aspx</Data></EventData></Event>`)
	noTarget := bytes.Replace(bytes.Replace(file, []byte("TargetFilename"), []byte("Other"), 1), []byte(">900<"), []byte(">901<"), 1)
	log.events = append(log.events, file, noTarget)
	all := &Sysmon{Run: log.run, ReadExisting: true}
	rep, err = all.Poll(context.Background(), t0)
	if err != nil || rep.Malformed != 1 {
		t.Fatalf("with a file event of the worker: %+v, %v", rep, err)
	}
	last := rep.Events[len(rep.Events)-1]
	if last.Kind != KindFile || last.Unit != `IIS AppPool\DefaultAppPool` || last.Path != `C:\inetpub\wwwroot\up\a.aspx` || last.PID != 4242 || last.ID != 900 {
		t.Fatalf("the worker's file event: %+v", last)
	}
}

func TestSysmonConfigForRoots(t *testing.T) {
	cfg := SysmonConfigFor(nil, []string{`C:\inetpub\wwwroot`, `D:\a&b\`, ``})
	for _, want := range []string{`<FileCreate onmatch="include">`, `<TargetFilename condition="begin with">C:\inetpub\wwwroot\</TargetFilename>`,
		`<TargetFilename condition="begin with">D:\a&amp;b\</TargetFilename>`} {
		if !strings.Contains(cfg, want) {
			t.Errorf("config lacks %s:\n%s", want, cfg)
		}
	}
	if strings.Count(cfg, "<TargetFilename") != 2 || strings.Contains(SysmonConfig(nil), "<TargetFilename") {
		t.Fatalf("file rules:\n%s", cfg)
	}
	if !Under(`C:\Inetpub\wwwroot`, `c:\inetpub\WWWROOT\x\y.aspx`) || Under(`C:\inetpub\wwwroot`, `C:\inetpub\wwwroot2\y.aspx`) || Base(`C:\a\b.php`) != "b.php" {
		t.Fatal("Under or Base")
	}
}
