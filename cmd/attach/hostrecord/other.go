package hostrecord

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"unicode/utf16"

	"web-edge-agent/internal/attach"
)

// A Windows web server that is not HTTP.sys (Apache httpd, nginx, Tomcat and
// the like) is attached by a recorded edit of one line (SPEC.md section
// 6.2). The site part of the signed pack names, per public port, the file,
// the line that sets the listen address, and the Windows service. This file
// holds the record of that, the edit and its reverse, and the comparison the
// agent's scheduled check makes. It runs on any platform: it reads and
// writes the named file and nothing else.
//
// The record keeps the file's SHA-256 from before the move and the line as
// the file held it. The attached file is the recorded file with that one
// line replaced, so a file is in one of three states and no fourth:
//
//	recorded  its hash is the recorded hash
//	moved     putting the recorded lines back gives the recorded hash
//	drift     anything else; nothing is edited
const (
	// KindOther marks the record of a listen-line attachment.
	KindOther = "other"
	// ScExe is the service control program. Like the other programs it is
	// resolved under the Windows directory.
	ScExe = "sc.exe"
	// ListenLinePrefix is the allowlist name in the site part of the pack:
	// "listen-line:<port>" = [file path, exact line, Windows service name].
	ListenLinePrefix = "listen-line:"

	// maxConfig bounds a web server configuration file.
	maxConfig = 16 << 20
	maxPorts  = 64
)

// ErrFileDrift is returned when a named file is neither as recorded nor as
// the agent's own edit left it. Nothing is edited.
var ErrFileDrift = errors.New("the file changed since the record outside the agent's own edit")

// ErrLineCount is returned when a file does not hold a line exactly once.
var ErrLineCount = errors.New("the line is not present exactly once")

// OtherPort is the record of one public port.
type OtherPort struct {
	Public uint16 `json:"public"`
	// File is the absolute path of the configuration file.
	File string `json:"file"`
	// SHA256 is the hash of the whole file before the move.
	SHA256 string `json:"sha256"`
	// Line is the line as the file held it, without its line ending.
	Line    string `json:"line"`
	Service string `json:"service"`
	// Loopback is the address the line names while attached.
	Loopback string `json:"loopback"`
}

// OtherRecord is what "attach record-other" writes.
type OtherRecord struct {
	Kind  string      `json:"kind"`
	Host  string      `json:"host"`
	Ports []OtherPort `json:"ports"`
}

var (
	reSHA256  = regexp.MustCompile(`^[0-9a-f]{64}$`)
	reService = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9 ._-]{0,255}$`)
	reDrive   = regexp.MustCompile(`^[A-Za-z]:\\`)

	// "Listen 80", "Listen 0.0.0.0:80 https" (Apache httpd) and
	// "    listen 80;", "listen [::]:443 ssl;" (nginx).
	reDirective = regexp.MustCompile(`^([ \t]*(?i:listen)[ \t]+)([^ \t;]+)(.*)$`)
	// `<Connector port="8080" protocol="HTTP/1.1" .. />` (Tomcat and other
	// servers configured by XML attributes).
	rePortAttr    = regexp.MustCompile(`(?:^|[ \t])port[ \t]*=[ \t]*(?:"([0-9]+)"|'([0-9]+)')`)
	reAddressAttr = regexp.MustCompile(`(?:^|[ \t])address[ \t]*=[ \t]*(?:"([^"']*)"|'([^"']*)')`)
)

func checkLine(line string) error {
	if strings.TrimSpace(line) == "" || len(line) > 1024 || strings.ContainsAny(line, "\r\n\x00") {
		return fmt.Errorf("%w: the listen line must be one non-empty line of at most 1024 bytes", attach.ErrNotAttachable)
	}
	return nil
}

func checkFilePath(path string) error {
	local := (reDrive.MatchString(path) || filepath.IsAbs(path)) &&
		!strings.HasPrefix(path, `\\`) && !strings.HasPrefix(path, "//")
	if !local || len(path) > 1024 || strings.ContainsAny(path, "\"\r\n\x00") {
		return fmt.Errorf("%w: %q is not an absolute path of a file on this host", attach.ErrNotAttachable, path)
	}
	return nil
}

func checkService(name string) error {
	if !reService.MatchString(name) || strings.HasSuffix(name, " ") {
		return fmt.Errorf("%w: %q is not a Windows service name", attach.ErrNotAttachable, name)
	}
	return nil
}

// listenToken reads the address of a listen directive: a port, "*:port", or
// an address and port.
func listenToken(token string) (netip.AddrPort, bool) {
	if rest, ok := strings.CutPrefix(token, "*:"); ok {
		token = rest
	}
	if port, err := parsePort(token); err == nil {
		return netip.AddrPortFrom(netip.IPv4Unspecified(), port), true
	}
	ap, err := netip.ParseAddrPort(token)
	if err != nil || ap.Port() == 0 || ap.Addr().Zone() != "" {
		return netip.AddrPort{}, false
	}
	return ap, true
}

// ListenLine plans the move of one recorded line: the line while attached,
// and the address to set and to restore. The replacement keeps the line's
// own syntax, so "Listen 80" becomes "Listen 127.0.0.1:8080", "listen 80;"
// becomes "listen 127.0.0.1:8080;", and a port attribute keeps its element
// and gains address="127.0.0.1". A line in no known shape is refused.
func ListenLine(line string, public uint16, service string, loopbackPort uint16) (string, attach.ListenMove, error) {
	if err := checkLine(line); err != nil {
		return "", attach.ListenMove{}, err
	}
	refuse := func(why string) (string, attach.ListenMove, error) {
		return "", attach.ListenMove{}, fmt.Errorf("%w: service %q, port %d: the line %q %s",
			attach.ErrNotAttachable, service, public, line, why)
	}
	if m := reDirective.FindStringSubmatch(line); m != nil {
		recorded, ok := listenToken(m[2])
		if !ok {
			return refuse("names a listen address this build does not move")
		}
		if recorded.Addr().IsLoopback() {
			return refuse("is already on loopback")
		}
		move, err := attach.PlanOther(attach.OtherListener{Process: service, Port: public, Listen: recorded}, loopbackPort)
		if err != nil {
			return "", attach.ListenMove{}, err
		}
		return m[1] + move.Loopback.String() + m[3], move, nil
	}

	ports := rePortAttr.FindAllStringSubmatchIndex(line, -1)
	if len(ports) != 1 {
		return refuse("is neither a listen directive nor a line with one port attribute")
	}
	p := ports[0]
	valueAt := func(m []int) (int, int) {
		if m[2] >= 0 {
			return m[2], m[3]
		}
		return m[4], m[5]
	}
	ps, pe := valueAt(p)
	port, err := parsePort(line[ps:pe])
	if err != nil {
		return refuse("has a port attribute that is not a port")
	}
	recorded := netip.AddrPortFrom(netip.IPv4Unspecified(), port)
	addrs := reAddressAttr.FindAllStringSubmatchIndex(line, -1)
	if len(addrs) > 1 {
		return refuse("has two address attributes")
	}
	as, ae := -1, -1
	if len(addrs) == 1 {
		as, ae = valueAt(addrs[0])
		addr, err := netip.ParseAddr(line[as:ae])
		if err != nil || addr.Zone() != "" {
			return refuse("has an address attribute that is not an address")
		}
		if addr.IsLoopback() {
			return refuse("is already on loopback")
		}
		recorded = netip.AddrPortFrom(addr, port)
	}
	move, err := attach.PlanOther(attach.OtherListener{Process: service, Port: public, Listen: recorded}, loopbackPort)
	if err != nil {
		return "", attach.ListenMove{}, err
	}
	loPort := strconv.Itoa(int(move.Loopback.Port()))
	loAddr := move.Loopback.Addr().String()
	switch {
	case as < 0:
		// The attribute ends one quote after its value.
		return line[:ps] + loPort + line[pe:pe+1] + ` address="` + loAddr + `"` + line[pe+1:], move, nil
	case as < ps:
		return line[:as] + loAddr + line[ae:ps] + loPort + line[pe:], move, nil
	}
	return line[:ps] + loPort + line[pe:as] + loAddr + line[ae:], move, nil
}

// plan is the port's moved line and addresses, from the record alone.
func (p OtherPort) plan() (string, attach.ListenMove, error) {
	lo, err := netip.ParseAddrPort(p.Loopback)
	if err != nil || !lo.Addr().IsLoopback() || lo.Port() == 0 || lo.String() != p.Loopback {
		return "", attach.ListenMove{}, fmt.Errorf("%w: port %d: %q is not a loopback address and port", attach.ErrNotAttachable, p.Public, p.Loopback)
	}
	moved, move, err := ListenLine(p.Line, p.Public, p.Service, lo.Port())
	if err != nil {
		return "", attach.ListenMove{}, err
	}
	if move.Loopback != lo {
		return "", attach.ListenMove{}, fmt.Errorf("%w: port %d: the record names %s, the line moves to %s", attach.ErrNotAttachable, p.Public, lo, move.Loopback)
	}
	return moved, move, nil
}

// MovedLine is the line the file holds while attached.
func (p OtherPort) MovedLine() (string, error) {
	moved, _, err := p.plan()
	return moved, err
}

// Move is the address the service listens on while attached and the one it
// listens on as recorded.
func (p OtherPort) Move() (attach.ListenMove, error) {
	_, move, err := p.plan()
	return move, err
}

// Check validates every value of the record before any of it is used.
func (r OtherRecord) Check() error {
	bad := func(format string, args ...any) error {
		return fmt.Errorf("%w: %s", attach.ErrNotAttachable, fmt.Sprintf(format, args...))
	}
	if r.Kind != KindOther {
		return bad("record kind %q", r.Kind)
	}
	if len(r.Ports) == 0 || len(r.Ports) > maxPorts {
		return bad("the record names %d ports", len(r.Ports))
	}
	public, loopback := map[uint16]bool{}, map[uint16]bool{}
	type fileFacts struct {
		sha, service string
		lines        map[string]bool
	}
	files := map[string]*fileFacts{}
	for _, p := range r.Ports {
		if err := checkFilePath(p.File); err != nil {
			return err
		}
		if err := checkService(p.Service); err != nil {
			return err
		}
		if !reSHA256.MatchString(p.SHA256) {
			return bad("port %d: the recorded hash is not 64 lowercase hex digits", p.Public)
		}
		moved, move, err := p.plan()
		if err != nil {
			return err
		}
		if p.Public == 0 || public[p.Public] || loopback[move.Loopback.Port()] {
			return bad("port %d is named twice", p.Public)
		}
		public[p.Public], loopback[move.Loopback.Port()] = true, true
		f := files[p.File]
		if f == nil {
			f = &fileFacts{sha: p.SHA256, service: p.Service, lines: map[string]bool{}}
			files[p.File] = f
		}
		if f.sha != p.SHA256 || f.service != p.Service {
			return bad("%s is recorded with two hashes or two services", p.File)
		}
		if f.lines[p.Line] || f.lines[moved] {
			return bad("%s: a line is named for two ports", p.File)
		}
		f.lines[p.Line], f.lines[moved] = true, true
	}
	for port := range loopback {
		if public[port] {
			return bad("port %d is both public and loopback", port)
		}
	}
	return nil
}

// PortMap is the record's public port to loopback port map, as the move
// file holds it.
func (r OtherRecord) PortMap() map[uint16]uint16 {
	out := map[uint16]uint16{}
	for _, p := range r.Ports {
		if lo, err := netip.ParseAddrPort(p.Loopback); err == nil {
			out[p.Public] = lo.Port()
		}
	}
	return out
}

// OtherFile is one configuration file of the record with the ports whose
// lines it holds. A file is read, edited and written once, whatever the
// number of its ports.
type OtherFile struct {
	Path    string
	SHA256  string
	Service string
	Ports   []OtherPort
}

// Files groups the record's ports by file, in the record's order.
func (r OtherRecord) Files() []OtherFile {
	var out []OtherFile
	at := map[string]int{}
	for _, p := range r.Ports {
		i, ok := at[p.File]
		if !ok {
			i = len(out)
			at[p.File] = i
			out = append(out, OtherFile{Path: p.File, SHA256: p.SHA256, Service: p.Service})
		}
		out[i].Ports = append(out[i].Ports, p)
	}
	return out
}

// SumHex is the SHA-256 of data in lowercase hex.
func SumHex(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

// encoding is how a file's text is stored: UTF-8, or UTF-16 when the file
// starts with that byte order mark.
type encoding struct {
	unit int // bytes per code unit
	big  bool
	bom  int // bytes of the byte order mark
}

func detect(data []byte) encoding {
	switch {
	case bytes.HasPrefix(data, []byte{0xff, 0xfe}):
		return encoding{unit: 2, bom: 2}
	case bytes.HasPrefix(data, []byte{0xfe, 0xff}):
		return encoding{unit: 2, big: true, bom: 2}
	case bytes.HasPrefix(data, []byte{0xef, 0xbb, 0xbf}):
		return encoding{unit: 1, bom: 3}
	}
	return encoding{unit: 1}
}

func (e encoding) unitAt(data []byte, i int) uint16 {
	if e.unit == 1 {
		return uint16(data[i])
	}
	if e.big {
		return uint16(data[i])<<8 | uint16(data[i+1])
	}
	return uint16(data[i+1])<<8 | uint16(data[i])
}

func (e encoding) encode(s string) []byte {
	if e.unit == 1 {
		return []byte(s)
	}
	units := utf16.Encode([]rune(s))
	out := make([]byte, 0, 2*len(units))
	for _, u := range units {
		if e.big {
			out = append(out, byte(u>>8), byte(u))
		} else {
			out = append(out, byte(u), byte(u>>8))
		}
	}
	return out
}

func (e encoding) decode(data []byte) string {
	if e.unit == 1 {
		return string(data)
	}
	units := make([]uint16, len(data)/2)
	for i := range units {
		units[i] = e.unitAt(data, 2*i)
	}
	return string(utf16.Decode(units))
}

// span is one line of a file: the bytes between line endings. The line
// ending (LF or CRLF) and the byte order mark are outside it.
type span struct{ start, end int }

func (e encoding) lines(data []byte) ([]span, error) {
	if len(data)%e.unit != 0 {
		return nil, errors.New("the file is UTF-16 with an odd number of bytes")
	}
	var out []span
	start := e.bom
	for i := e.bom; i <= len(data); i += e.unit {
		if i < len(data) && e.unitAt(data, i) != '\n' {
			continue
		}
		end := i
		if end-e.unit >= start && e.unitAt(data, end-e.unit) == '\r' {
			end -= e.unit
		}
		if i < len(data) || end > start {
			out = append(out, span{start, end})
		}
		start = i + e.unit
	}
	return out, nil
}

func trimLine(s string) string { return strings.Trim(s, " \t") }

// find returns the lines of data equal to line. With trim, spaces and tabs
// at either end of both are not compared: the pack cannot carry a tab, and a
// configuration line is often indented with one.
func find(data []byte, line string, trim bool) ([]span, encoding, error) {
	enc := detect(data)
	spans, err := enc.lines(data)
	if err != nil {
		return nil, enc, err
	}
	if trim {
		line = trimLine(line)
	}
	var out []span
	for _, s := range spans {
		text := enc.decode(data[s.start:s.end])
		if trim {
			text = trimLine(text)
		}
		if text == line {
			out = append(out, s)
		}
	}
	return out, enc, nil
}

// replaceLine rewrites the one line equal to from. The replacement is
// written in the file's encoding; the line ending and every other byte stay.
func replaceLine(data []byte, from, to string) ([]byte, error) {
	found, enc, err := find(data, from, false)
	if err != nil {
		return nil, err
	}
	if len(found) != 1 {
		return nil, fmt.Errorf("%w: %q is present %d times", ErrLineCount, from, len(found))
	}
	s := found[0]
	out := make([]byte, 0, len(data)+len(to))
	out = append(out, data[:s.start]...)
	out = append(out, enc.encode(to)...)
	return append(out, data[s.end:]...), nil
}

func (f OtherFile) rewrite(data []byte, toLoopback bool) ([]byte, error) {
	for _, p := range f.Ports {
		moved, err := p.MovedLine()
		if err != nil {
			return nil, err
		}
		from, to := p.Line, moved
		if !toLoopback {
			from, to = moved, p.Line
		}
		if data, err = replaceLine(data, from, to); err != nil {
			return nil, fmt.Errorf("%s: %w", f.Path, err)
		}
	}
	return data, nil
}

// Moved reports the state of the file's content: false when it is as
// recorded, true when it is the recorded file with the agent's own edit. Any
// other content is ErrFileDrift.
func (f OtherFile) Moved(data []byte) (bool, error) {
	if SumHex(data) == f.SHA256 {
		return false, nil
	}
	if back, err := f.rewrite(data, false); err == nil && SumHex(back) == f.SHA256 {
		return true, nil
	}
	return false, fmt.Errorf("%w: %s (sha256 %s, recorded %s)", ErrFileDrift, f.Path, SumHex(data), f.SHA256)
}

// ToLoopback is the recorded content with each recorded line replaced by
// its loopback line. The result must go back to the recorded bytes, or
// nothing is returned.
func (f OtherFile) ToLoopback(data []byte) ([]byte, error) {
	if SumHex(data) != f.SHA256 {
		return nil, fmt.Errorf("%w: %s", ErrFileDrift, f.Path)
	}
	moved, err := f.rewrite(data, true)
	if err != nil {
		return nil, err
	}
	back, err := f.rewrite(moved, false)
	if errors.Is(err, ErrLineCount) {
		// The loopback line was already in the file.
		return nil, err
	}
	if err != nil || !bytes.Equal(back, data) {
		return nil, fmt.Errorf("%w: %s: the edit of the listen line could not be taken back byte for byte", attach.ErrNotAttachable, f.Path)
	}
	return moved, nil
}

// ToRecorded is the attached content with the recorded lines back. It
// hashes to the recorded value or nothing is returned.
func (f OtherFile) ToRecorded(data []byte) ([]byte, error) {
	back, err := f.rewrite(data, false)
	if err != nil || SumHex(back) != f.SHA256 {
		return nil, fmt.Errorf("%w: %s", ErrFileDrift, f.Path)
	}
	return back, nil
}

// ReadConfig reads a configuration file, bounded.
func ReadConfig(path string) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxConfig+1))
	if err != nil {
		return nil, err
	}
	if len(data) > maxConfig {
		return nil, errors.New(path + " is too large to be a web server configuration file")
	}
	return data, nil
}

// WriteConfig replaces the file atomically: the content is written beside
// it, synced, and renamed over it. The file keeps its mode.
func WriteConfig(path string, data []byte) error {
	info, err := os.Stat(path)
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() {
		return errors.New(path + " is not a regular file")
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".wea-listen*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err = tmp.Write(data); err == nil {
		err = tmp.Sync()
	}
	if cerr := tmp.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = os.Chmod(tmp.Name(), info.Mode().Perm())
	}
	if err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}

// PortPair is one public port and the loopback port it moves to.
type PortPair struct{ Public, Loopback uint16 }

// BuildOther makes the record from the pack's allowlists and the files as
// they are now. lists is the site part's allowlists; each mapped port needs
// "listen-line:<port>" = [file, line, service]. The pack's line is compared
// with spaces and tabs at either end left out, and must be present exactly
// once; the record keeps the line as the file holds it. Nothing is edited.
func BuildOther(host string, lists map[string][]string, pairs []PortPair, read func(string) ([]byte, error)) (OtherRecord, error) {
	rec := OtherRecord{Kind: KindOther, Host: host}
	content := map[string][]byte{}
	for _, pair := range pairs {
		name := ListenLinePrefix + strconv.Itoa(int(pair.Public))
		entry, ok := lists[name]
		if !ok {
			return rec, fmt.Errorf("%w: the pack names no listen line for port %d (allowlist %q); the port stays where it is",
				attach.ErrNotAttachable, pair.Public, name)
		}
		if len(entry) != 3 {
			return rec, fmt.Errorf("%w: allowlist %q must be [file path, exact line, service name], not %d values",
				attach.ErrNotAttachable, name, len(entry))
		}
		file, line, service := entry[0], entry[1], entry[2]
		if err := checkFilePath(file); err != nil {
			return rec, err
		}
		if err := checkLine(line); err != nil {
			return rec, err
		}
		if err := checkService(service); err != nil {
			return rec, err
		}
		data, ok := content[file]
		if !ok {
			var err error
			if data, err = read(file); err != nil {
				return rec, fmt.Errorf("%w: %v", attach.ErrNotAttachable, err)
			}
			content[file] = data
		}
		found, enc, err := find(data, line, true)
		if err != nil {
			return rec, fmt.Errorf("%w: %s: %v", attach.ErrNotAttachable, file, err)
		}
		if len(found) != 1 {
			return rec, fmt.Errorf("%w: %s: %w: %q is present %d times",
				attach.ErrNotAttachable, file, ErrLineCount, line, len(found))
		}
		held := enc.decode(data[found[0].start:found[0].end])
		_, move, err := ListenLine(held, pair.Public, service, pair.Loopback)
		if err != nil {
			return rec, err
		}
		rec.Ports = append(rec.Ports, OtherPort{
			Public: pair.Public, File: file, SHA256: SumHex(data), Line: held,
			Service: service, Loopback: move.Loopback.String(),
		})
	}
	if err := rec.Check(); err != nil {
		return rec, err
	}
	// The whole edit is tried in memory: every line and its loopback line
	// exactly once, and the way back byte for byte.
	for _, f := range rec.Files() {
		if _, err := f.ToLoopback(content[f.Path]); err != nil {
			if errors.Is(err, attach.ErrNotAttachable) {
				return rec, err
			}
			return rec, fmt.Errorf("%w: %w", attach.ErrNotAttachable, err)
		}
	}
	return rec, nil
}

// IsOther reports whether the record file is a listen-line record. The
// other kind is the HTTP.sys record of "attach record".
func IsOther(path string) (bool, error) {
	data, err := readBounded(path)
	if err != nil {
		return false, err
	}
	var head struct {
		Kind string `json:"kind"`
	}
	if err := json.Unmarshal(data, &head); err != nil {
		return false, fmt.Errorf("%s: %w", path, err)
	}
	return head.Kind == KindOther, nil
}

// LoadOther reads a record written by "attach record-other" and checks it.
func LoadOther(path string) (OtherRecord, error) {
	var rec OtherRecord
	data, err := readBounded(path)
	if err != nil {
		return rec, err
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&rec); err != nil {
		return rec, fmt.Errorf("%s: %w", path, err)
	}
	if err := rec.Check(); err != nil {
		return rec, fmt.Errorf("%s: %w", path, err)
	}
	return rec, nil
}

// OtherAttached reports whether the move file beside the record exists: the
// host is then attached and its files should hold the loopback lines.
func OtherAttached(recordPath string) (bool, error) {
	_, err := os.Lstat(MovePath(recordPath))
	if errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}
	return err == nil, err
}

func stateText(f OtherFile, state string) string {
	return fmt.Sprintf("listen line of service %s in %s: %s\n", f.Service, f.Path, state)
}

const (
	stateRecorded = "as recorded"
	stateMoved    = "on loopback"
)

// OtherStates describes, one line per file, the state the record expects
// (the loopback lines while attached, the recorded file otherwise) and the
// state found now. The two texts are equal when nothing drifted; the first
// file that differs is returned for the case to name. It only reads.
func OtherStates(rec OtherRecord, attached bool, read func(string) ([]byte, error)) (expected, found, file string) {
	var want, have strings.Builder
	for _, f := range rec.Files() {
		state := stateRecorded
		if attached {
			state = stateMoved
		}
		want.WriteString(stateText(f, state))
		got := stateRecorded
		data, err := read(f.Path)
		switch {
		case errors.Is(err, fs.ErrNotExist):
			got = "the file is missing"
		case err != nil:
			got = "the file could not be read"
		default:
			moved, err := f.Moved(data)
			switch {
			case err != nil:
				got = "changed outside the agent, sha256 " + SumHex(data) + " (recorded " + f.SHA256 + ")"
			case moved:
				got = stateMoved
			}
		}
		have.WriteString(stateText(f, got))
		if got != state && file == "" {
			file = f.Path
		}
	}
	return want.String(), have.String(), file
}

// Rehash is one file whose recorded hash a re-record changed.
type Rehash struct {
	File     string
	From, To string
	// Moved is true when the file held the loopback lines: the new hash is
	// that of the file with the recorded lines put back.
	Moved bool
}

// Rerecord takes the files as they are now as the recorded files. It is for
// an operator who changed a configuration file on purpose while the host
// was attached (SPEC.md section 6.2): the record pins the whole file, so any
// such change is drift until the record is taken again.
//
// Only the hashes change. Each file must hold each of its recorded lines,
// or each of their loopback lines, exactly once and nothing in between, and
// the edit must still go to loopback and back byte for byte. A file whose
// listen line itself changed is refused: that is a new attachment, taken by
// detaching and running record-other again. Nothing is written here.
func (r OtherRecord) Rerecord(read func(string) ([]byte, error)) (OtherRecord, []Rehash, error) {
	out := r
	out.Ports = append([]OtherPort(nil), r.Ports...)
	var changed []Rehash
	for _, f := range r.Files() {
		data, err := read(f.Path)
		if err != nil {
			return r, nil, fmt.Errorf("%w: %v", attach.ErrNotAttachable, err)
		}
		recorded, moved := data, false
		if back, err := f.rewrite(data, false); err == nil {
			recorded, moved = back, true
		} else if !errors.Is(err, ErrLineCount) {
			return r, nil, fmt.Errorf("%w: %v", attach.ErrNotAttachable, err)
		}
		g := f
		g.SHA256 = SumHex(recorded)
		next, err := g.ToLoopback(recorded)
		if err != nil {
			return r, nil, fmt.Errorf("%w: %s: the file does not hold each recorded listen line, or each loopback line, exactly once; "+
				"a changed listen line is a new attachment (detach, then record-other): %v", attach.ErrNotAttachable, f.Path, err)
		}
		if moved && !bytes.Equal(next, data) {
			return r, nil, fmt.Errorf("%w: %s: the loopback lines do not go back to the recorded lines byte for byte", attach.ErrNotAttachable, f.Path)
		}
		if g.SHA256 == f.SHA256 {
			continue
		}
		changed = append(changed, Rehash{File: f.Path, From: f.SHA256, To: g.SHA256, Moved: moved})
		for i := range out.Ports {
			if out.Ports[i].File == f.Path {
				out.Ports[i].SHA256 = g.SHA256
			}
		}
	}
	if err := out.Check(); err != nil {
		return r, nil, err
	}
	return out, changed, nil
}

// SameLines reports whether two records name the same ports, files, lines,
// services and loopback addresses. They may differ in their hashes only.
func (r OtherRecord) SameLines(s OtherRecord) bool {
	if r.Kind != s.Kind || r.Host != s.Host || len(r.Ports) != len(s.Ports) {
		return false
	}
	for i, p := range r.Ports {
		q := s.Ports[i]
		q.SHA256 = p.SHA256
		if p != q {
			return false
		}
	}
	return true
}

// ReplaceOther writes a record over an existing one: the new text is
// written beside it, synced, and renamed over it, so a reader sees the old
// record or the new one and never a part.
func ReplaceOther(path string, rec OtherRecord) error {
	if err := rec.Check(); err != nil {
		return err
	}
	data, err := json.MarshalIndent(rec, "", "  ")
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".wea-record*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err = tmp.Write(append(data, '\n')); err == nil {
		err = tmp.Sync()
	}
	if cerr := tmp.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = os.Chmod(tmp.Name(), 0o600)
	}
	if err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}
