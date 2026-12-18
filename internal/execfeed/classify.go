package execfeed

import (
	"net/netip"
	"path"
	"strconv"
	"strings"
	"time"

	cases "web-edge-agent/internal/case"
	"web-edge-agent/internal/egress"
)

// SignalKind is what a signal says happened.
type SignalKind string

const (
	// SignalShell is a site unit starting a shell, an interpreter, a
	// transfer tool or a database client that is not on its baseline.
	SignalShell SignalKind = "shell"
	// SignalFile is a new file under a site root.
	SignalFile SignalKind = "file"
	// SignalConnection is a connection made from a site unit.
	SignalConnection SignalKind = "connection"
)

// Class says why an image counts for the shell rule.
type Class string

const (
	ClassShell       Class = "shell"
	ClassInterpreter Class = "interpreter"
	// ClassTransfer is a download or relay tool. It counts when a web worker
	// starts it.
	ClassTransfer Class = "transfer"
	ClassDBClient Class = "database_client"
	// ClassSurvey is a tool that tells who the process is and what the host
	// runs: the first thing asked of a service that was made to run a
	// command. Like a transfer tool, it counts when a web worker starts it.
	ClassSurvey Class = "host_survey"
)

// classes is keyed by image name as imageName returns it: lower case, no
// .exe, no version suffix.
var classes = map[string]Class{
	"sh": ClassShell, "bash": ClassShell, "dash": ClassShell, "zsh": ClassShell, "ksh": ClassShell,
	"ash": ClassShell, "busybox": ClassShell, "cmd": ClassShell, "powershell": ClassShell, "pwsh": ClassShell,
	"csh": ClassShell, "tcsh": ClassShell, "fish": ClassShell,
	"python": ClassInterpreter, "perl": ClassInterpreter, "wscript": ClassInterpreter, "cscript": ClassInterpreter,
	"nc": ClassTransfer, "ncat": ClassTransfer, "netcat": ClassTransfer, "nc.openbsd": ClassTransfer, "nc.traditional": ClassTransfer,
	"curl": ClassTransfer, "wget": ClassTransfer, "certutil": ClassTransfer, "bitsadmin": ClassTransfer,
	"mysql": ClassDBClient, "mariadb": ClassDBClient, "psql": ClassDBClient, "sqlcmd": ClassDBClient,
	"sqlite": ClassDBClient, "sqlplus": ClassDBClient, "mysqldump": ClassDBClient, "pg_dump": ClassDBClient,
	"mongo": ClassDBClient, "mongosh": ClassDBClient,
	"id": ClassSurvey, "whoami": ClassSurvey, "uname": ClassSurvey, "ps": ClassSurvey, "ss": ClassSurvey,
	"netstat": ClassSurvey, "ifconfig": ClassSurvey, "getent": ClassSurvey, "last": ClassSurvey,
	"lastlog": ClassSurvey, "systeminfo": ClassSurvey, "ipconfig": ClassSurvey, "tasklist": ClassSurvey,
	"quser": ClassSurvey, "nltest": ClassSurvey, "net": ClassSurvey,
}

// ClassOf returns the class of an image for the shell rule, if it has one.
func ClassOf(image string) (Class, bool) {
	c, ok := classes[imageName(image)]
	return c, ok
}

// classOf is ClassOf for an event: the image, or else the name the program
// was built with, so that a renamed copy keeps its class.
func classOf(ev Event) (Class, bool) {
	if c, ok := ClassOf(ev.Exe); ok {
		return c, true
	}
	if ev.OriginalName == "" {
		return "", false
	}
	return ClassOf(ev.OriginalName)
}

// workers are the images that serve web requests.
var workers = map[string]bool{
	"apache": true, "httpd": true, "nginx": true, "caddy": true, "w3wp": true,
	"php-fpm": true, "php-cgi": true, "php": true, "node": true, "nodejs": true,
	"java": true, "tomcat": true, "python": true, "gunicorn": true, "uwsgi": true,
	"ruby": true, "puma": true, "dotnet": true,
}

// Unit is one site unit of the unit map.
type Unit struct {
	// Name is the unit as the feed names it: "apache2.service",
	// `IIS AppPool\DefaultAppPool`, or a Windows service name.
	Name string
	Site string
	// Product keys the baseline.
	Product string
	// Root is the site root. Empty means the unit has none to watch.
	Root string
	// Workers names further images that serve requests in this unit.
	Workers []string
}

// Signal is one classified event. Its source is always the operating system.
type Signal struct {
	Kind    SignalKind
	Source  cases.Source
	Unit    string
	Site    string
	Product string
	At      time.Time
	// Class is set for a shell signal.
	Class Class
	// Image and Parent are the program and the program that started it.
	Image  string
	Parent string
	PID    int
	PPID   int
	// Dest is set for a connection signal. Metadata is true when it is an
	// address the agent always denies; Loopback when it stays on the host.
	Dest     netip.AddrPort
	Metadata bool
	Loopback bool
	// Path is set for a file signal.
	Path string
	// Event is the event behind the signal. Its Argv stays on the host.
	Event Event
}

// MayTrigger reports whether this signal may trigger the action.
func (s Signal) MayTrigger(a cases.Action) bool { return cases.MayTrigger(s.Source, a) }

// Detail is the evidence for a case. It names the program, never its command
// line.
func (s Signal) Detail() []string {
	var d []string
	switch s.Kind {
	case SignalShell:
		d = append(d, "started "+clip(s.Image)+" ("+string(s.Class)+"), pid "+strconv.Itoa(s.PID))
		if s.Parent != "" {
			d = append(d, "started by "+clip(s.Parent)+", pid "+strconv.Itoa(s.PPID))
		}
	case SignalConnection:
		d = append(d, "connection to "+s.Dest.String())
		if s.Image != "" {
			d = append(d, "made by "+clip(s.Image)+", pid "+strconv.Itoa(s.PID))
		}
		if s.Metadata {
			d = append(d, "the destination is a metadata address")
		}
	case SignalFile:
		d = append(d, "new file "+clip(s.Path))
	}
	return d
}

func clip(s string) string {
	s = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return '?'
		}
		return r
	}, s)
	if len(s) > 256 {
		s = s[:256]
	}
	return s
}

// Classifier turns events into signals.
type Classifier struct {
	Units []Unit
	// Baseline lists, per product, the child processes the unit starts in
	// normal use: image names or full paths. It comes from the pack.
	Baseline map[string][]string
}

func (c *Classifier) unit(name string) (Unit, bool) {
	if name == "" {
		return Unit{}, false
	}
	for _, u := range c.Units {
		if u.Name == name {
			return u, true
		}
	}
	for _, u := range c.Units {
		if strings.EqualFold(u.Name, name) {
			return u, true
		}
	}
	return Unit{}, false
}

// OnBaseline reports whether the image is an expected child of the product.
func (c *Classifier) OnBaseline(product, image string) bool {
	for _, b := range c.Baseline[product] {
		if strings.ContainsAny(b, `/\`) {
			if b == image || (strings.Contains(b, `\`) && strings.EqualFold(b, image)) {
				return true
			}
			continue
		}
		if imageName(b) == imageName(image) {
			return true
		}
	}
	return false
}

// Classify returns the signal an event is, if it is one. An event from a
// process outside every site unit is none.
func (c *Classifier) Classify(ev Event) (Signal, bool) {
	u, ok := c.unit(ev.Unit)
	if !ok {
		return Signal{}, false
	}
	sig := Signal{
		Source: cases.SourceOS, Unit: u.Name, Site: u.Site, Product: u.Product, At: ev.At,
		Image: ev.Exe, Parent: ev.ParentExe, PID: ev.PID, PPID: ev.PPID, Event: ev,
	}
	switch ev.Kind {
	case KindExec:
		class, ok := classOf(ev)
		if !ok || c.OnBaseline(u.Product, ev.Exe) {
			return Signal{}, false
		}
		// A transfer tool or a host survey tool counts when a web worker
		// starts it. A parent that can no longer be named is not taken to
		// be harmless.
		if (class == ClassTransfer || class == ClassSurvey) && ev.ParentExe != "" && !u.worker(ev.ParentExe) {
			return Signal{}, false
		}
		sig.Kind, sig.Class = SignalShell, class
	case KindConnect:
		if !ev.Dest.IsValid() {
			return Signal{}, false
		}
		addr := ev.Dest.Addr()
		sig.Kind, sig.Dest, sig.Loopback = SignalConnection, ev.Dest, addr.IsLoopback()
		for _, m := range egress.Metadata() {
			if m == addr {
				sig.Metadata = true
			}
		}
	default:
		return Signal{}, false
	}
	return sig, true
}

// Unexpected reports whether an exec is a child of a site unit that is not on
// the unit's baseline, whatever its image. Classify is the shell rule; this
// is the wider question the new-process rule asks.
func (c *Classifier) Unexpected(ev Event) bool {
	u, ok := c.unit(ev.Unit)
	return ok && ev.Kind == KindExec && !c.OnBaseline(u.Product, ev.Exe)
}

// File is the hook for a new file: it returns a file signal when the path is
// under the root of a site unit. The caller reports the file from the
// operating system's own record of it.
func (c *Classifier) File(name string, at time.Time) (Signal, bool) {
	var best Unit
	bestLen := -1
	for _, u := range c.Units {
		if u.Root == "" {
			continue
		}
		if under(u.Root, name) && len(u.Root) > bestLen {
			best, bestLen = u, len(u.Root)
		}
	}
	if bestLen < 0 {
		return Signal{}, false
	}
	return Signal{
		Kind: SignalFile, Source: cases.SourceOS, Unit: best.Name, Site: best.Site, Product: best.Product,
		At: at, Path: name, PID: -1, PPID: -1,
	}, true
}

func (u Unit) worker(image string) bool {
	n := imageName(image)
	if workers[n] {
		return true
	}
	for _, w := range u.Workers {
		if imageName(w) == n {
			return true
		}
	}
	return false
}

// Under reports whether name is inside root, by the rule the classifier
// uses: a Windows root is compared without regard to case or to the
// direction of its slashes.
func Under(root, name string) bool { return under(root, name) }

// under reports whether name is inside root. A Windows root is compared
// without regard to case.
func under(root, name string) bool {
	windows := strings.Contains(root, `\`) || (len(root) > 1 && root[1] == ':')
	norm := func(p string) string {
		if windows {
			p = strings.ToLower(strings.ReplaceAll(p, `\`, "/"))
		}
		return path.Clean(p)
	}
	r, n := norm(root), norm(name)
	if r == "/" || r == "." {
		return false
	}
	return strings.HasPrefix(n, r+"/")
}

// imageName reduces an image to the name the tables use: the file name in
// lower case, without .exe and without a version suffix, so python3.11 is
// python and php-fpm8.2 is php-fpm.
func imageName(image string) string {
	n := strings.ToLower(winBase(image))
	n = strings.TrimSuffix(n, ".exe")
	if t := strings.TrimRight(n, "0123456789."); t != "" {
		n = strings.TrimRight(t, "-")
		if n == "" {
			n = t
		}
	}
	return n
}
