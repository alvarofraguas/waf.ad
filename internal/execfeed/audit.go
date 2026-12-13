package execfeed

import (
	"bytes"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/netip"
	"path"
	"strconv"
	"strings"
	"time"
)

// Audit rule keys. The installer's rules log under these, and the reader
// recognises a connect by KeyNet.
const (
	KeyExec = "wea_exec"
	KeyNet  = "wea_net"
	// KeyRead is the key of the rules that log a read of a key file or a
	// system secret by an account other than root.
	KeyRead = "wea_read"
)

// DefaultAuditLog is the audit log, relative to the root file system.
const DefaultAuditLog = "var/log/audit/audit.log"

// headLen is how much of the log's start identifies it. An audit line starts
// with its record type, time and serial, so the first bytes of a log do not
// repeat in the log that replaces it.
const headLen = 64

var ErrNoFS = errors.New("execfeed: the audit reader needs a file system")

// Audit follows the audit log and assembles its records into events. It is
// not safe for concurrent use.
type Audit struct {
	// FS is the read-only view the log is opened from.
	FS fs.FS
	// Path is the log inside FS. Empty means DefaultAuditLog.
	Path string
	// Proc is the read-only view of /proc: "<pid>/cgroup", "<pid>/exe" and
	// "<pid>/comm" are read from it at event time. Nil means the unit comes
	// only from what earlier events recorded.
	Proc fs.FS
	// ReadExisting makes the first pass read the lines already in the log.
	// By default the first pass only notes where the log ends.
	ReadExisting bool
	// MaxPerSecond caps the events yielded per second. Zero means
	// DefaultPerSecond.
	MaxPerSecond int

	started bool
	offset  int64
	head    string
	skip    bool // the rest of an oversize line is still to be passed over
	gen     int
	pace    pace
	pending map[string]*partial
	order   []string
	procs   tracker[int]
}

// partial is one audit event whose records are still arriving.
type partial struct {
	id      string
	serial  uint64
	at      time.Time
	gen     int
	syscall bool
	execve  bool
	sock    bool
	success bool
	arch    string
	number  int
	pid     int
	ppid    int
	uid     int
	auid    int
	a0      string
	exe     string
	created []string
	named   []string
	key     string
	cwd     string
	args    map[int]string
	argSize int
	argCut  bool
	dest    netip.AddrPort
}

func (a *Audit) path() string {
	if a.Path == "" {
		return DefaultAuditLog
	}
	return a.Path
}

// Poll reads the records added to the log since the last pass.
func (a *Audit) Poll(now time.Time) (Report, error) {
	rep := Report{At: now}
	if a.FS == nil {
		return rep, ErrNoFS
	}
	if !fs.ValidPath(a.path()) || a.path() == "." {
		return rep, fmt.Errorf("execfeed: %q is not a usable log path", a.path())
	}
	a.gen++
	budget := a.pace.budget(now, a.MaxPerSecond)

	data, atEnd, next, err := a.read(&rep)
	if err != nil {
		// Missing, unreadable, or not a file: the host is blind either way.
		rep.Blind = true
		return rep, nil
	}
	used, stopped := a.scan(data, budget, &rep)
	a.offset += int64(used)
	if next != nil && !stopped {
		// The rotated log is read to its end, or cannot be found. Move to
		// the new log; the next pass reads it from its start.
		a.offset, a.head, a.skip = 0, *next, false
		rep.More = true
	}
	if stopped || !atEnd {
		rep.More = true
	}
	if !rep.More {
		// An event that gained no record in this pass is as complete as it
		// will get: older kernels write no closing record.
		for _, id := range append([]string(nil), a.order...) {
			if p := a.pending[id]; p != nil && p.gen < a.gen {
				a.finish(id, &rep)
			}
		}
	}
	return rep, nil
}

// Settle is how long the last event of a chunk may still be growing: its
// records are written one at a time.
const Settle = 2 * time.Second

// Chunk assembles the events in data: bytes of the audit log that the caller
// read itself, from a cursor it keeps. Only whole lines are used; used is
// how many bytes they were. The last event is left for the next chunk, and
// used stops before it, when it may still be growing: it has no closing
// record, it is recent, and nothing follows it. all says the caller could
// not read past data, so nothing is left. Every other event is closed at
// the end of the chunk, so that no event waits in memory for a cursor that
// was saved past it. A reader is used through Chunk or through Poll, not
// both.
func (a *Audit) Chunk(data []byte, now time.Time, all bool) (rep Report, used int) {
	rep = Report{At: now}
	a.gen++
	end := bytes.LastIndexByte(data, '\n') + 1
	first := map[string]int{}
	lastID, mixed := "", false
	for off := 0; off < end; {
		nl := bytes.IndexByte(data[off:end], '\n')
		line, start := data[off:off+nl], off
		off += nl + 1
		rep.Lines++
		if len(line) > MaxLine {
			rep.Oversize++
			continue
		}
		id, ok := a.record(string(bytes.TrimRight(line, "\r")), &rep)
		if !ok {
			rep.Malformed++
		}
		if id == "" {
			continue
		}
		if _, seen := first[id]; !seen {
			first[id] = start
			mixed = false
		} else if id != lastID {
			mixed = true
		}
		lastID = id
	}
	used = end
	if p := a.pending[lastID]; p != nil && !all && !mixed && now.Sub(p.at) < Settle {
		a.drop(lastID)
		used = first[lastID]
	}
	for len(a.order) > 0 {
		a.finish(a.order[0], &rep)
	}
	return rep, used
}

// drop forgets one pending event without yielding it.
func (a *Audit) drop(id string) {
	delete(a.pending, id)
	for i, o := range a.order {
		if o == id {
			a.order = append(a.order[:i], a.order[i+1:]...)
			break
		}
	}
}

// read returns the unread bytes, at most MaxPollBytes, and whether they reach
// the end of the log they came from. After a rotation the bytes are the
// unread end of the rotated log, and next is the head of the new log to move
// to once they are used.
func (a *Audit) read(rep *Report) (data []byte, atEnd bool, next *string, err error) {
	f, size, head, err := a.open(a.path())
	if err != nil {
		return nil, false, nil, err
	}
	defer f.Close()
	if !a.started {
		a.started = true
		a.head = head
		if !a.ReadExisting {
			a.offset = size
		}
	}
	if size < a.offset || (a.head != "" && head != a.head) {
		rep.Restarted = true
		data, done, ok := a.readRotated()
		if ok && !done {
			return data, false, nil, nil
		}
		if !ok && a.offset > 0 {
			rep.Lost = true
		}
		return data, true, &head, nil
	}
	if a.head == "" {
		a.head = head
	}
	data, atEnd, err = a.readFrom(f, size)
	return data, atEnd, nil, err
}

// readRotated reads the unread end of the log that was rotated away. ok is
// false when that log cannot be identified.
func (a *Audit) readRotated() (data []byte, done, ok bool) {
	if a.head == "" {
		return nil, true, false
	}
	f, size, head, err := a.open(a.path() + ".1")
	if err != nil {
		return nil, true, false
	}
	defer f.Close()
	if head != a.head || size < a.offset {
		return nil, true, false
	}
	data, done, err = a.readFrom(f, size)
	if err != nil {
		return nil, true, false
	}
	if done && len(data) > 0 && !bytes.HasSuffix(data, []byte("\n")) {
		// The rotated log gains no more bytes, so its last line is whole.
		data = append(data, '\n')
	}
	return data, done, true
}

// open returns the log positioned at its start, its size and its head.
func (a *Audit) open(name string) (fs.File, int64, string, error) {
	head := ""
	if h, err := a.FS.Open(name); err == nil {
		buf := make([]byte, headLen)
		if _, err := io.ReadFull(h, buf); err == nil {
			head = string(buf)
		}
		h.Close()
	}
	f, err := a.FS.Open(name)
	if err != nil {
		return nil, 0, "", err
	}
	st, err := f.Stat()
	if err != nil || !st.Mode().IsRegular() {
		f.Close()
		return nil, 0, "", fmt.Errorf("execfeed: %s is not a readable regular file", name)
	}
	if st.Size() < headLen {
		head = ""
	}
	return f, st.Size(), head, nil
}

// readFrom reads from the cursor to the end of f, at most MaxPollBytes.
func (a *Audit) readFrom(f fs.File, size int64) ([]byte, bool, error) {
	if size <= a.offset {
		return nil, true, nil
	}
	if s, ok := f.(io.Seeker); ok {
		if _, err := s.Seek(a.offset, io.SeekStart); err != nil {
			return nil, false, err
		}
	} else if _, err := io.CopyN(io.Discard, f, a.offset); err != nil {
		return nil, false, err
	}
	want := size - a.offset
	atEnd := true
	if want > MaxPollBytes {
		want, atEnd = MaxPollBytes, false
	}
	buf := make([]byte, want)
	n, err := io.ReadFull(f, buf)
	if err != nil && !errors.Is(err, io.ErrUnexpectedEOF) && !errors.Is(err, io.EOF) {
		return nil, false, err
	}
	return buf[:n], atEnd, nil
}

// scan feeds complete lines to the assembler. It returns the bytes used and
// whether it stopped at the event budget.
func (a *Audit) scan(data []byte, budget int, rep *Report) (used int, stopped bool) {
	for len(data) > 0 {
		if len(rep.Events) >= budget {
			return used, true
		}
		i := bytes.IndexByte(data, '\n')
		if i < 0 {
			if len(data) > MaxLine {
				// A line with no end in sight: pass over what is here and
				// the rest of it when it arrives.
				rep.Oversize++
				a.skip = true
				used += len(data)
			}
			return used, false
		}
		line := data[:i]
		data = data[i+1:]
		used += i + 1
		if a.skip {
			a.skip = false
			continue
		}
		rep.Lines++
		if len(line) > MaxLine {
			rep.Oversize++
			continue
		}
		if !a.feed(string(bytes.TrimRight(line, "\r")), rep) {
			rep.Malformed++
		}
	}
	return used, false
}

// feed adds one record to its event. It reports false for a line that is not
// an audit record.
func (a *Audit) feed(line string, rep *Report) bool {
	_, ok := a.record(line, rep)
	return ok
}

// record is feed that also names the event the record belongs to. id is
// empty for a line that is not an audit record.
func (a *Audit) record(line string, rep *Report) (id string, good bool) {
	typ, id, at, serial, rest, ok := splitRecord(line)
	if !ok {
		return "", false
	}
	switch typ {
	case "SYSCALL", "EXECVE", "CWD", "SOCKADDR", "PATH", "PROCTITLE", "EOE":
	default:
		// Some other record type. It is a well-formed line the reader has no
		// use for.
		return id, true
	}
	p := a.pending[id]
	if p == nil {
		if typ == "EOE" || typ == "PROCTITLE" {
			return id, true
		}
		if a.pending == nil {
			a.pending = map[string]*partial{}
		}
		for len(a.order) >= MaxPending {
			a.finish(a.order[0], rep)
		}
		p = &partial{id: id, serial: serial, at: at, pid: -1, ppid: -1, uid: -1, auid: -1}
		a.pending[id] = p
		a.order = append(a.order, id)
	}
	p.gen = a.gen
	good = true
	switch typ {
	case "SYSCALL":
		good = p.addSyscall(rest)
	case "EXECVE":
		p.addExecve(rest)
	case "CWD":
		eachField(rest, func(k, v string, quoted bool) {
			if k == "cwd" {
				p.cwd = decode(v, quoted)
			}
		})
	case "SOCKADDR":
		good = p.addSockaddr(rest)
	case "PATH":
		p.addPath(rest)
	case "PROCTITLE", "EOE":
		// The kernel writes these last.
		a.finish(id, rep)
	}
	return id, good
}

// finish closes one pending event and yields it when it is an exec or a
// connect.
func (a *Audit) finish(id string, rep *Report) {
	p := a.pending[id]
	if p == nil {
		return
	}
	delete(a.pending, id)
	for i, o := range a.order {
		if o == id {
			a.order = append(a.order[:i], a.order[i+1:]...)
			break
		}
	}
	if !p.syscall {
		rep.Incomplete++
		return
	}
	ev := Event{At: p.at, ID: p.serial, PID: p.pid, PPID: p.ppid, Exe: p.exe, Cwd: p.cwd, UID: p.uid, AUID: p.auid, Key: p.key}
	switch {
	case p.execve || isExec(p.arch, p.number):
		if !p.success {
			return // the program did not start
		}
		ev.Kind = KindExec
		ev.Argv, ev.ArgvCut = p.argv()
	case p.sock:
		if !p.dest.IsValid() || !(hasKey(p.key, KeyNet) || isConnect(p.arch, p.number, p.a0)) {
			return
		}
		// A connect that has not finished yet reports failure; the attempt
		// is the event either way.
		ev.Kind = KindConnect
		ev.Dest = p.dest
	case hasKey(p.key, KeyRead) && len(p.named) > 0:
		// A read the system refused is an event too: the process tried.
		ev.Kind, ev.Failed = KindRead, !p.success
		a.attribute(&ev)
		for _, name := range p.named {
			if !path.IsAbs(name) {
				if p.cwd == "" {
					continue
				}
				name = path.Join(p.cwd, name)
			}
			file := ev
			file.Path = path.Clean(name)
			rep.Events = append(rep.Events, file)
		}
		return
	case p.success && len(p.created) > 0:
		// A file that was not created is no event. One event per file.
		ev.Kind = KindFile
		a.attribute(&ev)
		for _, name := range p.created {
			if !path.IsAbs(name) {
				if p.cwd == "" {
					continue
				}
				name = path.Join(p.cwd, name)
			}
			file := ev
			file.Path = path.Clean(name)
			rep.Events = append(rep.Events, file)
		}
		return
	default:
		return
	}
	a.attribute(&ev)
	rep.Events = append(rep.Events, ev)
}

// attribute sets the unit and the parent image. The live cgroup is the
// authority; what earlier events recorded is used when the process is gone.
func (a *Audit) attribute(ev *Event) {
	type source func() (string, bool)
	live := func(pid int) source { return func() (string, bool) { return a.cgroup(pid) } }
	seen := func(pid int) source {
		return func() (string, bool) {
			t, ok := a.procs.get(pid)
			return t.unit, ok
		}
	}
	// A child starts in its parent's cgroup, so a program that is already
	// gone is placed by its parent. A connect comes from a process that an
	// earlier exec may have recorded.
	order := []source{live(ev.PID), live(ev.PPID), seen(ev.PID), seen(ev.PPID)}
	if ev.Kind == KindConnect {
		order = []source{live(ev.PID), seen(ev.PID), live(ev.PPID), seen(ev.PPID)}
	}
	for _, src := range order {
		if unit, ok := src(); ok {
			ev.Unit = unit
			break
		}
	}
	ev.ParentExe = a.image(ev.PPID)
	if ev.Kind == KindExec {
		a.procs.put(ev.PID, tracked{unit: ev.Unit, exe: ev.Exe})
	} else if ev.Kind == KindConnect && ev.Exe == "" {
		if t, ok := a.procs.get(ev.PID); ok {
			ev.Exe = t.exe
		}
	}
}

// cgroup reads the unit of a live process. known is false when the process
// cannot be read.
func (a *Audit) cgroup(pid int) (unit string, known bool) {
	if a.Proc == nil || pid <= 0 {
		return "", false
	}
	b, err := readSmall(a.Proc, strconv.Itoa(pid)+"/cgroup")
	if err != nil {
		return "", false
	}
	return UnitFromCgroup(string(b)), true
}

// image returns the image of a process: the live link, else the live short
// name, else what an earlier exec recorded.
func (a *Audit) image(pid int) string {
	if pid <= 0 {
		return ""
	}
	if a.Proc != nil {
		if exe, err := fs.ReadLink(a.Proc, strconv.Itoa(pid)+"/exe"); err == nil && exe != "" {
			return strings.TrimSuffix(exe, " (deleted)")
		}
		if b, err := readSmall(a.Proc, strconv.Itoa(pid)+"/comm"); err == nil {
			if s := strings.TrimSpace(string(b)); s != "" {
				return s
			}
		}
	}
	if t, ok := a.procs.get(pid); ok {
		return t.exe
	}
	return ""
}

func readSmall(fsys fs.FS, name string) ([]byte, error) {
	f, err := fsys.Open(name)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return io.ReadAll(io.LimitReader(f, 16<<10))
}

// UnitFromCgroup returns the systemd unit named by the text of
// /proc/<pid>/cgroup: the service the process runs in, else its scope. It is
// empty when the text names neither. The service is the first one on the
// path: below it a unit that manages its own cgroups (Delegate=) can make a
// group with any name, another unit's included.
func UnitFromCgroup(text string) string {
	scope := ""
	for _, line := range strings.Split(text, "\n") {
		// hierarchy-id:controllers:path
		parts := strings.SplitN(strings.TrimSpace(line), ":", 3)
		if len(parts) != 3 {
			continue
		}
		if parts[1] != "" && parts[1] != "name=systemd" {
			continue
		}
		for _, s := range strings.Split(parts[2], "/") {
			if strings.HasSuffix(s, ".service") && validUnit(s) {
				return s
			}
			if strings.HasSuffix(s, ".scope") && validUnit(s) {
				scope = s
				break
			}
		}
	}
	return scope
}

func validUnit(s string) bool {
	if len(s) < 2 || len(s) > 255 {
		return false
	}
	for _, r := range s {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9':
		case strings.ContainsRune(":-_.\\@", r): // \x2d escapes stay as systemd writes them
		default:
			return false
		}
	}
	return true
}

// splitRecord splits "type=T msg=audit(SEC.MS:SERIAL): rest".
func splitRecord(line string) (typ, id string, at time.Time, serial uint64, rest string, ok bool) {
	i := strings.Index(line, "type=")
	if i < 0 || (i > 0 && line[i-1] != ' ') {
		return
	}
	s := line[i+len("type="):]
	sp := strings.IndexByte(s, ' ')
	if sp <= 0 {
		return
	}
	typ = s[:sp]
	s = s[sp+1:]
	const m = "msg=audit("
	if !strings.HasPrefix(s, m) {
		return
	}
	s = s[len(m):]
	end := strings.Index(s, "):")
	if end < 0 {
		return
	}
	id = s[:end]
	rest = strings.TrimLeft(s[end+2:], " ")
	stamp, ser, found := strings.Cut(id, ":")
	if !found {
		return
	}
	serial, err := strconv.ParseUint(ser, 10, 64)
	if err != nil {
		return
	}
	secs, frac, _ := strings.Cut(stamp, ".")
	sec, err := strconv.ParseInt(secs, 10, 64)
	if err != nil || sec < 0 {
		return
	}
	var ms int64
	if frac != "" {
		if ms, err = strconv.ParseInt(frac, 10, 64); err != nil || ms < 0 || ms > 999 {
			return
		}
	}
	return typ, id, time.Unix(sec, ms*int64(time.Millisecond)).UTC(), serial, rest, true
}

// eachField walks "key=value" fields. A value is a quoted string, a braced
// group, or a bare token. The enriched half of a record follows a group
// separator and is walked the same way.
func eachField(s string, fn func(key, value string, quoted bool)) {
	for {
		s = strings.TrimLeft(s, " \x1d")
		if s == "" {
			return
		}
		eq := strings.IndexByte(s, '=')
		sp := strings.IndexAny(s, " \x1d")
		if eq < 0 || (sp >= 0 && sp < eq) {
			// A token with no value.
			if sp < 0 {
				return
			}
			s = s[sp:]
			continue
		}
		key := s[:eq]
		s = s[eq+1:]
		switch {
		case strings.HasPrefix(s, `"`):
			end := strings.IndexByte(s[1:], '"')
			if end < 0 {
				fn(key, s[1:], true)
				return
			}
			fn(key, s[1:1+end], true)
			s = s[end+2:]
		case strings.HasPrefix(s, "{"):
			end := strings.IndexByte(s, '}')
			if end < 0 {
				return
			}
			fn(key, s[:end+1], false)
			s = s[end+1:]
		default:
			end := strings.IndexAny(s, " \x1d")
			if end < 0 {
				fn(key, s, false)
				return
			}
			fn(key, s[:end], false)
			s = s[end:]
		}
	}
}

// decode returns the text of a field. The kernel quotes a plain string and
// writes any other as hex.
func decode(v string, quoted bool) string {
	if quoted {
		return v
	}
	if v == "(null)" {
		return ""
	}
	if len(v)%2 == 0 && len(v) > 0 {
		if b, err := hex.DecodeString(v); err == nil {
			return string(b)
		}
	}
	return v
}

func (p *partial) addSyscall(rest string) bool {
	good := true
	num := func(v string, into *int) {
		n, err := strconv.ParseInt(v, 10, 64)
		if err != nil || n < 0 || n > 1<<31-1 {
			// 4294967295 is "unset" for a user id.
			if u, uerr := strconv.ParseUint(v, 10, 32); uerr == nil && u == 1<<32-1 {
				*into = -1
				return
			}
			good = false
			return
		}
		*into = int(n)
	}
	eachField(rest, func(k, v string, quoted bool) {
		switch k {
		case "arch":
			p.arch = strings.ToLower(v)
		case "syscall":
			num(v, &p.number)
		case "success":
			p.success = v == "yes"
		case "pid":
			num(v, &p.pid)
		case "ppid":
			num(v, &p.ppid)
		case "uid":
			num(v, &p.uid)
		case "auid":
			num(v, &p.auid)
		case "a0":
			p.a0 = strings.TrimLeft(strings.ToLower(v), "0")
		case "exe":
			p.exe = decode(v, quoted)
		case "key":
			p.key = decode(v, quoted)
		}
	})
	if good && p.pid > 0 {
		p.syscall = true
	}
	return good && p.pid > 0
}

// addExecve adds arguments. A long argument arrives in pieces named
// a0[0], a0[1], which may span several EXECVE records.
func (p *partial) addExecve(rest string) {
	p.execve = true
	eachField(rest, func(k, v string, quoted bool) {
		if len(k) < 2 || k[0] != 'a' || k == "argc" || strings.HasSuffix(k, "_len") {
			return
		}
		name := k[1:]
		if i := strings.IndexByte(name, '['); i >= 0 {
			name = name[:i]
		}
		n, err := strconv.Atoi(name)
		if err != nil || n < 0 {
			return
		}
		if n >= MaxArgs {
			p.argCut = true
			return
		}
		text := decode(v, quoted)
		if room := MaxArgBytes - p.argSize; len(text) > room {
			text = text[:room]
			p.argCut = true
		}
		if p.args == nil {
			p.args = map[int]string{}
		}
		p.args[n] += text
		p.argSize += len(text)
	})
}

// maxCreated bounds the new files kept for one event.
const maxCreated = 16

// addPath keeps the name of a file the system call created, and the name of
// a file it opened without creating it. The kernel
// writes a name with a space, a quote or a byte outside ASCII as hex; it is
// decoded like any other field.
func (p *partial) addPath(rest string) {
	name, create, normal := "", false, false
	eachField(rest, func(k, v string, quoted bool) {
		switch k {
		case "name":
			name = decode(v, quoted)
		case "nametype":
			create, normal = v == "CREATE", v == "NORMAL"
		}
	})
	if create && name != "" && len(p.created) < maxCreated {
		p.created = append(p.created, name)
	}
	if normal && name != "" && len(p.named) < maxCreated {
		p.named = append(p.named, name)
	}
}

func (p *partial) argv() ([]string, bool) {
	top := -1
	for n := range p.args {
		if n > top {
			top = n
		}
	}
	out := make([]string, top+1)
	for n, s := range p.args {
		out[n] = s
	}
	return out, p.argCut
}

const (
	afInet  = 2
	afInet6 = 10
)

// addSockaddr decodes the socket address the kernel logged as hex. A family
// that is not an internet family is not a connection this reader reports.
func (p *partial) addSockaddr(rest string) bool {
	good := true
	eachField(rest, func(k, v string, quoted bool) {
		if k != "saddr" || quoted {
			return
		}
		b, err := hex.DecodeString(v)
		if err != nil || len(b) < 2 {
			good = false
			return
		}
		p.sock = true
		fam := int(b[0]) | int(b[1])<<8
		if fam > 0xff {
			fam = int(b[1]) | int(b[0])<<8 // a big-endian host
		}
		switch {
		case fam == afInet && len(b) >= 8:
			addr := netip.AddrFrom4([4]byte(b[4:8]))
			p.dest = netip.AddrPortFrom(addr, uint16(b[2])<<8|uint16(b[3]))
		case fam == afInet6 && len(b) >= 24:
			addr := netip.AddrFrom16([16]byte(b[8:24])).Unmap()
			p.dest = netip.AddrPortFrom(addr, uint16(b[2])<<8|uint16(b[3]))
		default:
			return
		}
		if p.dest.Addr().IsUnspecified() && p.dest.Port() == 0 {
			p.dest = netip.AddrPort{}
		}
	})
	return good
}

// hasKey reports whether a record's key field names key. A record logged by
// several rules carries their keys separated by \x01.
func hasKey(field, key string) bool {
	for _, k := range strings.Split(field, "\x01") {
		if k == key {
			return true
		}
	}
	return false
}

// isConnect reports whether the system call is connect on that
// architecture, for logs whose rule was not keyed by the installer. A 32-bit
// program may also connect through socketcall, whose first argument (a0)
// names the call: 3 is connect.
func isConnect(arch string, number int, a0 string) bool {
	switch arch {
	case "c000003e": // x86_64
		return number == 42
	case "c00000b7": // aarch64
		return number == 203
	case "40000003": // i386
		return number == 362 || number == 102 && a0 == "3"
	}
	return false
}

// isExec reports whether the system call is execve or execveat on that
// architecture, for an event whose EXECVE record is missing.
func isExec(arch string, number int) bool {
	switch arch {
	case "c000003e":
		return number == 59 || number == 322
	case "c00000b7":
		return number == 221 || number == 281
	case "40000003":
		return number == 11 || number == 358
	}
	return false
}

// AuditRules returns the audit rules the operator installs, one auditctl
// argument list per rule. With uids, only those users are logged: the users
// the site units run as. With none, every exec and connect on the host is
// logged. The agent never loads these itself.
func AuditRules(uids []int) [][]string {
	scopes := [][]string{nil}
	if len(uids) > 0 {
		scopes = nil
		seen := map[int]bool{}
		for _, u := range uids {
			if u < 0 || seen[u] {
				continue
			}
			seen[u] = true
			scopes = append(scopes, []string{"-F", "uid=" + strconv.Itoa(u)})
		}
	}
	var rules [][]string
	rule := func(arch string, scope []string, key string, match ...string) {
		r := []string{"-a", "always,exit", "-F", "arch=" + arch}
		r = append(r, match...)
		r = append(r, scope...)
		rules = append(rules, append(r, "-k", key))
	}
	for _, scope := range scopes {
		for _, arch := range []string{"b64", "b32"} {
			rule(arch, scope, KeyExec, "-S", "execve", "-S", "execveat")
		}
		rule("b64", scope, KeyNet, "-S", "connect")
		rule("b32", scope, KeyNet, "-S", "connect")
		// A 32-bit program may connect through socketcall; call 3 is connect.
		rule("b32", scope, KeyNet, "-S", "socketcall", "-F", "a0=3")
	}
	return rules
}

// AuditRulesText is AuditRules as a rules file for the installer.
func AuditRulesText(uids []int) string {
	var b strings.Builder
	b.WriteString("# web_agent exec feed. Installed by the operator, for example as\n")
	b.WriteString("# /etc/audit/rules.d/wea.rules. The agent reads the audit log and never\n")
	b.WriteString("# loads a rule itself.\n")
	for _, r := range AuditRules(uids) {
		b.WriteString(strings.Join(r, " "))
		b.WriteByte('\n')
	}
	return b.String()
}
