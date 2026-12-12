package execfeed

import (
	"bytes"
	"context"
	"encoding/xml"
	"errors"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode/utf16"
)

// Sysmon names.
const (
	SysmonChannel  = "Microsoft-Windows-Sysmon/Operational"
	sysmonProvider = "Microsoft-Windows-Sysmon"
	// AppPoolPrefix starts the unit of an IIS application pool: the pool's
	// virtual account, the name the egress rules use.
	AppPoolPrefix = `IIS AppPool\`

	sysmonProcessCreate  = 1
	sysmonNetworkConnect = 3
	sysmonFileCreate     = 11
	// probeEvery is how many empty passes go by before the poller checks
	// that the log was not cleared under its cursor.
	probeEvery = 10
)

var ErrNoRunner = errors.New("execfeed: the Sysmon poller needs a runner")

// Runner runs one read-only query and returns its output. The agent supplies
// it; argv is passed as separate arguments, never through a shell.
type Runner func(ctx context.Context, argv []string) ([]byte, error)

// SysmonQuery returns the wevtutil arguments that read up to n process-create,
// network-connect and file-create events after record id last, oldest first.
func SysmonQuery(last uint64, n int) []string {
	if n <= 0 {
		n = DefaultBatch
	}
	xpath := "*[System[(EventID=" + strconv.Itoa(sysmonProcessCreate) + " or EventID=" + strconv.Itoa(sysmonNetworkConnect) +
		" or EventID=" + strconv.Itoa(sysmonFileCreate) + ") and EventRecordID > " + strconv.FormatUint(last, 10) + "]]"
	return []string{"wevtutil", "qe", SysmonChannel, "/q:" + xpath, "/f:xml", "/c:" + strconv.Itoa(n)}
}

// SysmonNewest returns the wevtutil arguments that read the newest event of
// the log, whatever its kind. The poller uses it to find where the log ends.
func SysmonNewest() []string {
	return []string{"wevtutil", "qe", SysmonChannel, "/f:xml", "/c:1", "/rd:true"}
}

// Sysmon polls the Sysmon operational log. It is not safe for concurrent
// use.
type Sysmon struct {
	// Run runs the queries.
	Run Runner
	// Services maps a service's image, as a full path or a file name, to the
	// service name. Case does not matter.
	Services map[string]string
	// OwnerOf, when set, is asked for the unit of a process: the answer of
	// the host itself, such as the worker list IIS keeps. It places a worker
	// that started before the poller did.
	OwnerOf func(pid int, image string) string
	// Windir is the Windows directory, where the IIS worker and the service
	// hosts are. Empty means C:\Windows.
	Windir string
	// ReadExisting makes the first pass read the events already in the log.
	ReadExisting bool
	// Batch is the number of events asked for in one query. Zero means
	// DefaultBatch.
	Batch int
	// MaxPerSecond caps the events yielded per second. Zero means
	// DefaultPerSecond.
	MaxPerSecond int

	started bool
	last    uint64
	idle    int
	pace    pace
	procs   tracker[string] // by ProcessGuid
}

// Cursor is the record id of the last event read.
func (s *Sysmon) Cursor() uint64 { return s.last }

// Resume makes the first pass read on from record id last, the Cursor a
// caller saved before it stopped, so the events logged while it was down are
// read. A log cleared since then is found by the same probe as always. It
// has no effect once the poller has made a pass.
func (s *Sysmon) Resume(last uint64) {
	if !s.started {
		s.last, s.started = last, true
	}
}

// Poll reads the events logged since the last pass.
func (s *Sysmon) Poll(ctx context.Context, now time.Time) (Report, error) {
	rep := Report{At: now}
	if s.Run == nil {
		return rep, ErrNoRunner
	}
	budget := s.pace.budget(now, s.MaxPerSecond)
	if !s.started {
		if !s.ReadExisting {
			newest, err := s.newest(ctx)
			if err != nil {
				rep.Blind = true
				return rep, nil
			}
			s.last = newest
		}
		s.started = true
	}
	n := s.Batch
	if n <= 0 {
		n = DefaultBatch
	}
	if n > budget {
		n = budget
	}
	out, err := s.Run(ctx, SysmonQuery(s.last, n))
	if err != nil {
		rep.Blind = true
		return rep, nil
	}
	chunks, cut := splitEvents(out)
	rep.More = cut || len(chunks) >= n
	for _, c := range chunks {
		rep.Lines++
		ev, id, ok := s.parse(c)
		if id > s.last {
			s.last = id
		}
		if !ok {
			rep.Malformed++
			continue
		}
		if ev.Kind != "" {
			rep.Events = append(rep.Events, ev)
		}
	}
	if len(chunks) > 0 {
		s.idle = 0
		return rep, nil
	}
	// Nothing new. A cleared log starts its record ids again, below the
	// cursor, and would look empty for ever.
	if s.idle++; s.idle >= probeEvery && s.last > 0 {
		s.idle = 0
		if newest, err := s.newest(ctx); err == nil && newest < s.last {
			s.last = 0
			rep.Restarted, rep.Lost, rep.More = true, true, newest > 0
		}
	}
	return rep, nil
}

// newest returns the record id of the newest event, 0 for an empty log.
func (s *Sysmon) newest(ctx context.Context) (uint64, error) {
	out, err := s.Run(ctx, SysmonNewest())
	if err != nil {
		return 0, err
	}
	chunks, _ := splitEvents(out)
	var top uint64
	for _, c := range chunks {
		if id := recordID(c); id > top {
			top = id
		}
	}
	return top, nil
}

// splitEvents cuts the output into <Event> elements. wevtutil writes them one
// after another with no root. cut is true when output was left unread: it was
// over MaxPollBytes or ended inside an element.
func splitEvents(out []byte) (chunks [][]byte, cut bool) {
	out = toUTF8(out)
	if len(out) > MaxPollBytes {
		out, cut = out[:MaxPollBytes], true
	}
	open, end := []byte("<Event"), []byte("</Event>")
	for {
		i := bytes.Index(out, open)
		if i < 0 {
			return chunks, cut
		}
		out = out[i:]
		// "<Event" must be the element, not "<EventData" or "<EventID".
		if len(out) > len(open) && !strings.ContainsRune(" >\t\r\n", rune(out[len(open)])) {
			out = out[len(open):]
			continue
		}
		j := bytes.Index(out, end)
		if j < 0 {
			return chunks, true
		}
		chunks = append(chunks, out[:j+len(end)])
		out = out[j+len(end):]
	}
}

// toUTF8 accepts the UTF-16 output of "wevtutil /u:true" and makes any other
// output valid UTF-8, so one stray byte does not lose an event.
func toUTF8(b []byte) []byte {
	if len(b) >= 2 && b[0] == 0xff && b[1] == 0xfe {
		b = b[2:]
		u := make([]uint16, 0, len(b)/2)
		for i := 0; i+1 < len(b); i += 2 {
			u = append(u, uint16(b[i])|uint16(b[i+1])<<8)
		}
		return []byte(string(utf16.Decode(u)))
	}
	return bytes.ToValidUTF8(bytes.TrimPrefix(b, []byte("\xef\xbb\xbf")), []byte("?"))
}

var reRecordID = regexp.MustCompile(`<EventRecordID>\s*(\d{1,20})\s*</EventRecordID>`)

// recordID reads the record id without parsing the event, so a malformed
// event still moves the cursor past itself.
func recordID(chunk []byte) uint64 {
	m := reRecordID.FindSubmatch(chunk)
	if m == nil {
		return 0
	}
	id, _ := strconv.ParseUint(string(m[1]), 10, 64)
	return id
}

type xmlEvent struct {
	System struct {
		Provider struct {
			Name string `xml:"Name,attr"`
		} `xml:"Provider"`
		EventID  int    `xml:"EventID"`
		RecordID uint64 `xml:"EventRecordID"`
		Created  struct {
			SystemTime string `xml:"SystemTime,attr"`
		} `xml:"TimeCreated"`
	} `xml:"System"`
	Data []struct {
		Name  string `xml:"Name,attr"`
		Value string `xml:",chardata"`
	} `xml:"EventData>Data"`
}

// parse reads one event. ok is false for an event that cannot be read. An
// event of another kind is read and yields no Event.
func (s *Sysmon) parse(chunk []byte) (ev Event, id uint64, ok bool) {
	id = recordID(chunk)
	var x xmlEvent
	if err := xml.Unmarshal(chunk, &x); err != nil || x.System.RecordID == 0 {
		return ev, id, false
	}
	id = x.System.RecordID
	if x.System.Provider.Name != sysmonProvider {
		return ev, id, false
	}
	d := make(map[string]string, len(x.Data))
	for _, f := range x.Data {
		if _, dup := d[f.Name]; !dup {
			d[f.Name] = strings.TrimSpace(f.Value)
		}
	}
	ev = Event{ID: id, At: eventTime(d["UtcTime"], x.System.Created.SystemTime), UID: -1, PID: -1, PPID: -1}
	pid, err := strconv.Atoi(d["ProcessId"])
	if err != nil || pid < 0 || d["Image"] == "" {
		switch x.System.EventID {
		case sysmonProcessCreate, sysmonNetworkConnect, sysmonFileCreate:
			return Event{}, id, false
		}
		return Event{}, id, true
	}
	ev.PID, ev.Exe, ev.User = pid, d["Image"], d["User"]
	if name := d["OriginalFileName"]; name != "-" && name != "?" {
		ev.OriginalName = name
	}
	guid := d["ProcessGuid"]

	switch x.System.EventID {
	case sysmonProcessCreate:
		ev.Kind = KindExec
		ev.ParentExe = d["ParentImage"]
		if ppid, err := strconv.Atoi(d["ParentProcessId"]); err == nil && ppid >= 0 {
			ev.PPID = ppid
		}
		ev.Cwd = d["CurrentDirectory"]
		if cl := d["CommandLine"]; cl != "" {
			if len(cl) > MaxArgBytes {
				cl, ev.ArgvCut = cl[:MaxArgBytes], true
			}
			ev.Argv = []string{cl}
		}
		s.placeExec(&ev, d)
		if guid != "" {
			s.procs.put(guid, tracked{unit: ev.Unit, exe: ev.Exe, claim: ev.Claim})
		}
	case sysmonNetworkConnect:
		if !strings.EqualFold(d["Initiated"], "true") {
			return Event{}, id, true // an accepted connection, not one this host made
		}
		addr, aerr := netip.ParseAddr(d["DestinationIp"])
		port, perr := strconv.ParseUint(d["DestinationPort"], 10, 16)
		if aerr != nil || perr != nil {
			return Event{}, id, false
		}
		ev.Kind = KindConnect
		ev.Dest = netip.AddrPortFrom(addr.Unmap().WithZone(""), uint16(port))
		s.place(&ev, guid)
	case sysmonFileCreate:
		if d["TargetFilename"] == "" {
			return Event{}, id, false
		}
		ev.Kind, ev.Path = KindFile, d["TargetFilename"]
		s.place(&ev, guid)
	default:
		return Event{}, id, true
	}
	return ev, id, true
}

// A process is placed in a unit by what it cannot choose, in this order:
// the account of its token, when that is an application pool identity; the
// unit of the process that started it, as an earlier event placed it; the
// host's own answer (OwnerOf); the full path of a service's program, the
// parent's before its own. An IIS worker's -ap argument counts when the
// worker is the program in the Windows directory and the service host
// started it, and a service's bare file name when the service manager
// started it. Anything less is a file name or a command line that the
// process, or the one that started it, chose. That is a claim: it is kept as
// Event.Claim and names no unit, so it cannot aim a signal or a containment
// at another site.

// placeExec places a process that was just created.
func (s *Sysmon) placeExec(ev *Event, d map[string]string) {
	parent, seen := tracked{}, false
	if g := d["ParentProcessGuid"]; g != "" {
		parent, seen = s.procs.get(g)
	}
	own, parentLine := d["CommandLine"], d["ParentCommandLine"]
	ev.Unit = poolOfUser(ev.User)
	if ev.Unit == "" {
		ev.Unit = parent.unit
	}
	if ev.Unit == "" && s.OwnerOf != nil {
		if ev.Unit = s.OwnerOf(ev.PID, ev.Exe); ev.Unit == "" && ev.PPID >= 0 {
			ev.Unit = s.OwnerOf(ev.PPID, ev.ParentExe)
		}
	}
	if ev.Unit == "" {
		ev.Unit = s.service(ev.ParentExe, false)
	}
	if ev.Unit == "" {
		ev.Unit = s.service(ev.Exe, false)
	}
	if ev.Unit == "" && s.inWindows(ev.Exe, `inetsrv\w3wp.exe`) && s.inWindows(ev.ParentExe, "svchost.exe") {
		if pool := AppPool(own); pool != "" {
			ev.Unit = AppPoolPrefix + pool
		}
	}
	if ev.Unit == "" && s.inWindows(ev.ParentExe, "services.exe") {
		ev.Unit = s.service(ev.Exe, true)
	}
	if ev.Unit != "" {
		return
	}
	ev.Claim = parent.claim
	if ev.Claim == "" {
		ev.Claim = s.service(ev.Exe, true)
	}
	if ev.Claim == "" {
		ev.Claim = s.service(ev.ParentExe, true)
	}
	// The parent's own command line is read only for a parent no event
	// showed starting: one that was seen was placed, or not, by then.
	if ev.Claim == "" && !seen && s.inWindows(ev.ParentExe, `inetsrv\w3wp.exe`) {
		if pool := AppPool(parentLine); pool != "" {
			ev.Claim = AppPoolPrefix + pool
		}
	}
}

// place places the process of a connection or a file creation.
func (s *Sysmon) place(ev *Event, guid string) {
	t := tracked{}
	if guid != "" {
		t, _ = s.procs.get(guid)
	}
	ev.Unit = poolOfUser(ev.User)
	if ev.Unit == "" {
		ev.Unit = t.unit
	}
	if ev.Unit == "" && s.OwnerOf != nil {
		ev.Unit = s.OwnerOf(ev.PID, ev.Exe)
	}
	if ev.Unit == "" {
		ev.Unit = s.service(ev.Exe, false)
	}
	if ev.Unit != "" {
		return
	}
	if ev.Claim = t.claim; ev.Claim == "" {
		ev.Claim = s.service(ev.Exe, true)
	}
}

// poolIdentity starts the account name of an application pool identity.
const poolIdentity = `IIS APPPOOL\`

// poolOfUser returns the unit of an application pool from the account of a
// process's token, or "" when the account is not a pool identity. The
// account comes from the token: the process does not choose it.
func poolOfUser(user string) string {
	if len(user) <= len(poolIdentity) || !strings.EqualFold(user[:len(poolIdentity)], poolIdentity) {
		return ""
	}
	if name := user[len(poolIdentity):]; poolName(name) {
		return AppPoolPrefix + name
	}
	return ""
}

func poolName(name string) bool {
	return name != "" && len(name) <= 64 && !strings.ContainsAny(name, "\\/\"<>|:*?\x00\r\n\t")
}

// inWindows reports whether image is the named program of the Windows
// system directory, 64-bit or 32-bit.
func (s *Sysmon) inWindows(image, name string) bool {
	windir := strings.TrimRight(s.Windir, `\/`)
	if windir == "" {
		windir = `C:\Windows`
	}
	for _, dir := range []string{`\System32\`, `\SysWOW64\`} {
		if strings.EqualFold(image, windir+dir+name) {
			return true
		}
	}
	return false
}

// service names the service whose program an image is. A service known by
// its full path matches that path. One known only by a file name matches
// any image of that name, which is what byName asks for.
func (s *Sysmon) service(image string, byName bool) string {
	if image == "" {
		return ""
	}
	for k, name := range s.Services {
		if strings.ContainsAny(k, `\/`) == byName {
			continue
		}
		if strings.EqualFold(k, image) || byName && strings.EqualFold(k, winBase(image)) {
			return name
		}
	}
	return ""
}

// AppPool returns the application pool named by the -ap argument of an IIS
// worker's command line, or "" when there is none.
func AppPool(commandLine string) string {
	f := winFields(commandLine)
	for i := 1; i+1 < len(f); i++ {
		if strings.EqualFold(f[i], "-ap") {
			if name := f[i+1]; poolName(name) {
				return name
			}
			return ""
		}
	}
	return ""
}

// winFields splits a command line on spaces outside double quotes.
func winFields(s string) []string {
	var out []string
	var cur strings.Builder
	in, has := false, false
	for _, r := range s {
		switch {
		case r == '"':
			in, has = !in, true
		case (r == ' ' || r == '\t') && !in:
			if has {
				out = append(out, cur.String())
				cur.Reset()
				has = false
			}
		default:
			cur.WriteRune(r)
			has = true
		}
	}
	if has {
		out = append(out, cur.String())
	}
	return out
}

// Base returns the file name of a Windows or POSIX path.
func Base(p string) string { return winBase(p) }

func winBase(p string) string {
	if i := strings.LastIndexAny(p, `\/`); i >= 0 {
		return p[i+1:]
	}
	return p
}

func eventTime(utc, system string) time.Time {
	if t, err := time.Parse("2006-01-02 15:04:05.000", utc); err == nil {
		return t.UTC()
	}
	if t, err := time.Parse(time.RFC3339Nano, system); err == nil {
		return t.UTC()
	}
	return time.Time{}
}

// DefaultSysmonImages are the programs whose outbound connections the
// installer's Sysmon configuration logs: web workers, and what a web worker
// has no business starting.
var DefaultSysmonImages = []string{
	"w3wp.exe", "httpd.exe", "nginx.exe", "php.exe", "php-cgi.exe", "node.exe", "java.exe", "python.exe", "dotnet.exe",
	"cmd.exe", "powershell.exe", "pwsh.exe", "certutil.exe", "bitsadmin.exe", "curl.exe", "wget.exe",
}

// SysmonConfig returns a minimal Sysmon configuration for the installer: every
// process creation, and the outbound connections of the named images. With no
// images, DefaultSysmonImages is used. The agent never installs Sysmon and
// never loads this itself.
func SysmonConfig(images []string) string { return SysmonConfigFor(images, nil) }

// SysmonConfigFor is SysmonConfig with the file creations under the named
// site roots logged as well (event 11), which the new-script rule reads.
// With no roots no file creation is logged.
func SysmonConfigFor(images, roots []string) string {
	if len(images) == 0 {
		images = DefaultSysmonImages
	}
	var b strings.Builder
	b.WriteString("<!-- web_agent exec feed. Installed by the operator: sysmon -c <this file>. -->\n")
	b.WriteString("<Sysmon schemaversion=\"4.50\">\n  <EventFiltering>\n")
	b.WriteString("    <RuleGroup name=\"wea_exec\" groupRelation=\"or\">\n      <ProcessCreate onmatch=\"exclude\"/>\n    </RuleGroup>\n")
	b.WriteString("    <RuleGroup name=\"wea_net\" groupRelation=\"or\">\n      <NetworkConnect onmatch=\"include\">\n")
	for _, img := range images {
		b.WriteString("        <Image condition=\"image\">")
		_ = xml.EscapeText(&b, []byte(img))
		b.WriteString("</Image>\n")
	}
	b.WriteString("      </NetworkConnect>\n    </RuleGroup>\n")
	b.WriteString("    <RuleGroup name=\"wea_file\" groupRelation=\"or\">\n      <FileCreate onmatch=\"include\">\n")
	for _, root := range roots {
		if root = strings.TrimRight(root, `\/`); root == "" {
			continue
		}
		b.WriteString("        <TargetFilename condition=\"begin with\">")
		_ = xml.EscapeText(&b, []byte(root+`\`))
		b.WriteString("</TargetFilename>\n")
	}
	b.WriteString("      </FileCreate>\n    </RuleGroup>\n")
	for _, quiet := range []string{"ProcessTerminate", "FileCreateTime", "DriverLoad"} {
		b.WriteString("    <" + quiet + " onmatch=\"include\"/>\n")
	}
	b.WriteString("  </EventFiltering>\n</Sysmon>\n")
	return b.String()
}
