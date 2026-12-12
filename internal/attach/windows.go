package attach

import (
	"context"
	"fmt"
	"net/netip"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

// The Windows binding move for an HTTP.sys listener, including a normal IIS
// site (section 6.2, V2). The agent records the site bindings and the
// HTTP.sys SSL certificate bindings, moves the public binding to a loopback
// port, and restores both from the record alone on removal.
//
// This file only builds commands and compares records. It runs on any
// platform and is tested on generated configuration.

const (
	// AppCmd and Netsh are the two programs the plan names. The agent's
	// runner resolves them under the Windows directory.
	AppCmd = "appcmd.exe"
	Netsh  = "netsh.exe"
)

// SiteBinding is one binding of the site: protocol, and the binding
// information "address:port:host name".
type SiteBinding struct {
	Protocol string `json:"protocol"`
	Info     string `json:"info"`
	SSLFlags int    `json:"ssl_flags"`
}

// SSLCert is one HTTP.sys SSL certificate binding, keyed by address and port.
type SSLCert struct {
	IPPort   string `json:"ipport"`
	CertHash string `json:"certificate_hash"`
	AppID    string `json:"application_id"`
	Store    string `json:"store"`
}

// WindowsRecord is what the agent records before the move. Removal restores
// from it, and the scheduled check compares the host with it.
type WindowsRecord struct {
	Site     string        `json:"site"`
	Bindings []SiteBinding `json:"bindings"`
	SSLCerts []SSLCert     `json:"sslcerts"`
}

var (
	reHost  = regexp.MustCompile(`^[A-Za-z0-9*._-]{0,253}$`)
	reHash  = regexp.MustCompile(`^[0-9a-fA-F]{40}$`)
	reAppID = regexp.MustCompile(`^\{[0-9a-fA-F]{8}(-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}\}$`)
	reStore = regexp.MustCompile(`^[A-Za-z0-9]{1,64}$`)
	reProto = regexp.MustCompile(`^[a-z][a-z0-9.]{0,15}$`)
)

type bindingInfo struct {
	addr string // "*" or an address; IPv6 in brackets
	port uint16
	host string
}

func parseInfo(info string) (bindingInfo, error) {
	bad := fmt.Errorf("%w: binding %q", ErrNotAttachable, info)
	i := strings.LastIndexByte(info, ':')
	if i < 0 {
		return bindingInfo{}, bad
	}
	host, rest := info[i+1:], info[:i]
	j := strings.LastIndexByte(rest, ':')
	if j < 0 {
		return bindingInfo{}, bad
	}
	addr, portText := rest[:j], rest[j+1:]
	port, err := strconv.ParseUint(portText, 10, 16)
	if err != nil || port == 0 || strconv.FormatUint(port, 10) != portText || !reHost.MatchString(host) {
		return bindingInfo{}, bad
	}
	if addr != "*" {
		lit := addr
		if strings.HasPrefix(lit, "[") && strings.HasSuffix(lit, "]") {
			lit = lit[1 : len(lit)-1]
		}
		a, err := netip.ParseAddr(lit)
		if err != nil || a.Zone() != "" || (a.Is6() != (lit != addr)) {
			return bindingInfo{}, bad
		}
	}
	return bindingInfo{addr: addr, port: uint16(port), host: host}, nil
}

func (b bindingInfo) loopback() bool {
	if b.addr == "*" {
		return false
	}
	a, err := netip.ParseAddr(strings.Trim(b.addr, "[]"))
	return err == nil && a.IsLoopback()
}

func web(protocol string) bool { return protocol == "http" || protocol == "https" }

// Check validates every value of the record before any of it is used as a
// command argument. A record with a shape this build does not move is
// refused, and the port stays where it is.
func (r WindowsRecord) Check() error {
	if r.Site == "" || len(r.Site) > 260 || strings.ContainsAny(r.Site, "\"/\\[]:|<>+=;,?*@&") {
		return fmt.Errorf("%w: site name", ErrNotAttachable)
	}
	for _, c := range r.Site {
		if c < 0x20 || c == 0x7f {
			return fmt.Errorf("%w: site name", ErrNotAttachable)
		}
	}
	if len(r.Bindings) == 0 {
		return fmt.Errorf("%w: site %q has no binding", ErrNotAttachable, r.Site)
	}
	for _, b := range r.Bindings {
		if !reProto.MatchString(b.Protocol) {
			return fmt.Errorf("%w: binding protocol %q", ErrNotAttachable, b.Protocol)
		}
		if !web(b.Protocol) {
			// Another protocol's binding is kept as written; it must
			// still be safe to write back.
			if b.Info == "" || strings.ContainsAny(b.Info, ",\"\r\n\x00") {
				return fmt.Errorf("%w: binding %q", ErrNotAttachable, b.Info)
			}
			continue
		}
		if _, err := parseInfo(b.Info); err != nil {
			return err
		}
		if b.SSLFlags != 0 {
			// Server Name Indication and central-store bindings use a
			// different HTTP.sys record that this build does not move.
			return fmt.Errorf("%w: binding %q has sslFlags %d", ErrNotAttachable, b.Info, b.SSLFlags)
		}
	}
	seen := map[string]bool{}
	for _, c := range r.SSLCerts {
		ap, err := netip.ParseAddrPort(c.IPPort)
		if err != nil || ap.Port() == 0 || ap.String() != c.IPPort {
			return fmt.Errorf("%w: sslcert address %q", ErrNotAttachable, c.IPPort)
		}
		if !reHash.MatchString(c.CertHash) || !reAppID.MatchString(c.AppID) || !reStore.MatchString(c.Store) {
			return fmt.Errorf("%w: sslcert %s", ErrNotAttachable, c.IPPort)
		}
		if seen[c.IPPort] {
			return fmt.Errorf("%w: sslcert %s is recorded twice", ErrNotAttachable, c.IPPort)
		}
		seen[c.IPPort] = true
	}
	return nil
}

// WindowsMove is a record and the loopback port each public port moves to.
type WindowsMove struct {
	Record WindowsRecord
	// Ports maps a public web port to its loopback port.
	Ports map[uint16]uint16
}

func (m WindowsMove) check() error {
	if err := m.Record.Check(); err != nil {
		return err
	}
	if len(m.Ports) == 0 {
		return fmt.Errorf("%w: no port to move", ErrNotAttachable)
	}
	targets := map[uint16]bool{}
	for from, to := range m.Ports {
		if from == 0 || to == 0 || targets[to] {
			return fmt.Errorf("%w: port map %d to %d", ErrNotAttachable, from, to)
		}
		if _, clash := m.Ports[to]; clash {
			return fmt.Errorf("%w: port %d is both public and loopback", ErrNotAttachable, to)
		}
		targets[to] = true
	}
	moved := map[uint16]bool{}
	for _, b := range m.Record.Bindings {
		if !web(b.Protocol) {
			continue
		}
		info, _ := parseInfo(b.Info)
		if targets[info.port] {
			return fmt.Errorf("%w: loopback port %d is already bound by the site", ErrNotAttachable, info.port)
		}
		if _, ok := m.Ports[info.port]; ok && !info.loopback() {
			moved[info.port] = true
		}
	}
	for from := range m.Ports {
		if !moved[from] {
			return fmt.Errorf("%w: the site has no public binding on port %d", ErrNotAttachable, from)
		}
	}
	for _, c := range m.Record.SSLCerts {
		ap := netip.MustParseAddrPort(c.IPPort)
		if targets[ap.Port()] {
			return fmt.Errorf("%w: sslcert %s is on a loopback port of the move", ErrNotAttachable, c.IPPort)
		}
	}
	return nil
}

func loopbackFor(addr string) string {
	if strings.HasPrefix(addr, "[") {
		return "[::1]"
	}
	return "127.0.0.1"
}

// Moved is the configuration the host has while attached: every public web
// binding on a mapped port is on loopback at the mapped port, and so is its
// certificate binding. The scheduled check compares the host with it.
func (m WindowsMove) Moved() (WindowsRecord, error) {
	if err := m.check(); err != nil {
		return WindowsRecord{}, err
	}
	out := WindowsRecord{Site: m.Record.Site}
	seen := map[SiteBinding]bool{}
	for _, b := range m.Record.Bindings {
		if web(b.Protocol) {
			info, _ := parseInfo(b.Info)
			if to, ok := m.Ports[info.port]; ok && !info.loopback() {
				b.Info = fmt.Sprintf("%s:%d:%s", loopbackFor(info.addr), to, info.host)
			}
		}
		if !seen[b] {
			// "*:80:" and "10.0.0.1:80:" become the same loopback binding.
			seen[b] = true
			out.Bindings = append(out.Bindings, b)
		}
	}
	certs := map[string]bool{}
	for _, c := range m.Record.SSLCerts {
		ap := netip.MustParseAddrPort(c.IPPort)
		if to, ok := m.Ports[ap.Port()]; ok && !ap.Addr().IsLoopback() {
			lo := netip.MustParseAddr("127.0.0.1")
			if ap.Addr().Is6() {
				lo = netip.IPv6Loopback()
			}
			c.IPPort = netip.AddrPortFrom(lo, to).String()
		}
		if certs[c.IPPort] {
			return WindowsRecord{}, fmt.Errorf("%w: two certificate bindings would share %s", ErrNotAttachable, c.IPPort)
		}
		certs[c.IPPort] = true
		out.SSLCerts = append(out.SSLCerts, c)
	}
	return out, nil
}

func bindingsArg(bs []SiteBinding) string {
	parts := make([]string, len(bs))
	for i, b := range bs {
		parts[i] = b.Protocol + "/" + b.Info
	}
	return "/bindings:" + strings.Join(parts, ",")
}

func setBindings(site string, bs []SiteBinding) Command {
	return Command{Argv: []string{AppCmd, "set", "site", "/site.name:" + site, bindingsArg(bs)}}
}

func delCert(ipport string, mayFail bool) Command {
	return Command{Argv: []string{Netsh, "http", "delete", "sslcert", "ipport=" + ipport}, MayFail: mayFail}
}

func addCert(c SSLCert) Command {
	return Command{Argv: []string{Netsh, "http", "add", "sslcert", "ipport=" + c.IPPort,
		"certhash=" + strings.ToLower(c.CertHash), "appid=" + c.AppID, "certstorename=" + c.Store}}
}

// certChanges pairs each certificate binding that differs between two
// records, in a fixed order.
func certChanges(from, to []SSLCert) (remove, add []SSLCert) {
	have := map[SSLCert]bool{}
	for _, c := range to {
		have[c] = true
	}
	want := map[SSLCert]bool{}
	for _, c := range from {
		want[c] = true
		if !have[c] {
			remove = append(remove, c)
		}
	}
	for _, c := range to {
		if !want[c] {
			add = append(add, c)
		}
	}
	return remove, add
}

// MoveCommands move the site to loopback. The site bindings go first, so
// HTTP.sys gives up the public port before the certificate binding moves.
func (m WindowsMove) MoveCommands() ([]Command, error) {
	moved, err := m.Moved()
	if err != nil {
		return nil, err
	}
	cmds := []Command{setBindings(m.Record.Site, moved.Bindings)}
	remove, add := certChanges(m.Record.SSLCerts, moved.SSLCerts)
	for _, c := range remove {
		// Absent when the move runs a second time. A binding that could
		// not be deleted shows up as drift in the scheduled check.
		cmds = append(cmds, delCert(c.IPPort, true))
	}
	for _, c := range add {
		cmds = append(cmds, delCert(c.IPPort, true)) // a leftover from an earlier move
		cmds = append(cmds, addCert(c))
	}
	return cmds, nil
}

// RestoreCommands put back the recorded bindings and the recorded
// certificate bindings. They use the record alone, so they also repair a
// host found half moved.
func (m WindowsMove) RestoreCommands() ([]Command, error) {
	moved, err := m.Moved()
	if err != nil {
		return nil, err
	}
	var cmds []Command
	remove, add := certChanges(moved.SSLCerts, m.Record.SSLCerts)
	for _, c := range remove {
		cmds = append(cmds, delCert(c.IPPort, true))
	}
	cmds = append(cmds, setBindings(m.Record.Site, m.Record.Bindings))
	for _, c := range add {
		cmds = append(cmds, delCert(c.IPPort, true))
		cmds = append(cmds, addCert(c))
	}
	return cmds, nil
}

// Snapshot is the record as fixed text, for hashing and comparison.
func (r WindowsRecord) Snapshot() string {
	var lines []string
	for _, b := range r.Bindings {
		lines = append(lines, fmt.Sprintf("binding %s|%s|%d", b.Protocol, b.Info, b.SSLFlags))
	}
	for _, c := range r.SSLCerts {
		lines = append(lines, fmt.Sprintf("sslcert %s|%s|%s|%s", c.IPPort, strings.ToLower(c.CertHash), strings.ToLower(c.AppID), c.Store))
	}
	sort.Strings(lines)
	return "site " + r.Site + "\n" + strings.Join(lines, "\n") + "\n"
}

// Drift lists what differs between the configuration the agent expects and
// the one found on the host. Empty means no drift. Any drift is one
// needs_help case; the agent does not repair it on its own.
func Drift(expected, found WindowsRecord) []string {
	if expected.Site != found.Site {
		return []string{fmt.Sprintf("site %q, expected %q", found.Site, expected.Site)}
	}
	want := map[string]bool{}
	for _, l := range strings.Split(strings.TrimSpace(expected.Snapshot()), "\n")[1:] {
		want[l] = true
	}
	var out []string
	for _, l := range strings.Split(strings.TrimSpace(found.Snapshot()), "\n")[1:] {
		if !want[l] {
			out = append(out, "added: "+l)
		}
		delete(want, l)
	}
	for l := range want {
		out = append(out, "missing: "+l)
	}
	sort.Strings(out)
	return out
}

// Windows drives the move through a Runner. For the supervisor, removing the
// redirect is restoring the bindings, and restoring it is the move.
type Windows struct {
	Move   WindowsMove
	Runner Runner
}

// Attach moves the site to loopback.
func (w *Windows) Attach(ctx context.Context) error {
	cmds, err := w.Move.MoveCommands()
	if err != nil {
		return err
	}
	return runAll(ctx, w.Runner, cmds)
}

// Detach restores the record.
func (w *Windows) Detach(ctx context.Context) error {
	cmds, err := w.Move.RestoreCommands()
	if err != nil {
		return err
	}
	return runAll(ctx, w.Runner, cmds)
}

// Remove is the bypass: the bindings are restored.
func (w *Windows) Remove(ctx context.Context) error { return w.Detach(ctx) }

// Restore puts the site back behind the front door.
func (w *Windows) Restore(ctx context.Context) error { return w.Attach(ctx) }

// OtherListener is a Windows web server that is not HTTP.sys. The agent does
// not edit its files, load a module into it, or install a driver.
type OtherListener struct {
	Process string
	Port    uint16
	// Listen is the restorable listen address the site part of the pack
	// names, or the zero value when it names none.
	Listen netip.AddrPort
}

// ListenMove is the address to set and the address to restore.
type ListenMove struct {
	Recorded netip.AddrPort
	Loopback netip.AddrPort
}

// PlanOther decides what happens to a listener that is not HTTP.sys. With a
// restorable listen address it returns the move. Without one the port stays
// where it is and the error names the process and the port for the one
// needs_help case; process, file, and version rules still run.
func PlanOther(o OtherListener, loopbackPort uint16) (ListenMove, error) {
	if !o.Listen.IsValid() {
		return ListenMove{}, fmt.Errorf("%w: process %q on port %d has no restorable listen address in the pack",
			ErrNotAttachable, o.Process, o.Port)
	}
	if o.Listen.Port() != o.Port || loopbackPort == 0 || loopbackPort == o.Port {
		return ListenMove{}, fmt.Errorf("%w: process %q on port %d: listen address %s does not fit",
			ErrNotAttachable, o.Process, o.Port, o.Listen)
	}
	lo := netip.MustParseAddr("127.0.0.1")
	if o.Listen.Addr().Is6() && !o.Listen.Addr().Is4In6() {
		lo = netip.IPv6Loopback()
	}
	return ListenMove{Recorded: o.Listen, Loopback: netip.AddrPortFrom(lo, loopbackPort)}, nil
}
