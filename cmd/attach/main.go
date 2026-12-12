// Command attach puts the front door in front of the site's web port, takes
// it out again, and runs the bypass supervisor of SPEC.md section 6.4. It
// wires internal/attach to the host; every decision is made there.
//
// Linux (one nftables table the agent owns, no web server file edited):
//
//	attach attach    -map PUBLIC:FRONTDOOR[,..] [-fail-closed] [-ipv6] [-record FILE]
//	attach detach    -map PUBLIC:FRONTDOOR[,..] [-ipv6] [-record FILE]
//	attach print     -map PUBLIC:FRONTDOOR[,..] [-fail-closed] [-ipv6] [-bypass-rate N] [-bypass-burst N]
//	attach supervise -map PUBLIC:FRONTDOOR[,..] -probe 127.0.0.1:PORT[,..] [-fail-closed] [-ipv6] [-bypass-rate N] [-bypass-burst N]
//
// With -record, attach writes the loaded table as the host lists it ("nft
// list table inet wea_attach") to FILE, and detach removes FILE. The agent's
// scheduled check compares the host with that text (package hostrecord).
//
// Windows (an HTTP.sys site such as IIS; the public binding moves to
// loopback and the record taken before the move is what removal restores):
//
//	attach record    -site NAME -out FILE
//	attach attach    -record FILE -loopback-port N | -map PUBLIC:LOOPBACK[,..]
//	attach detach    -record FILE
//	attach print     -record FILE -loopback-port N | -map PUBLIC:LOOPBACK[,..]
//	attach supervise -record FILE -probe 127.0.0.1:PORT[,..] [-fail-closed]
//
// Windows (any other web server, such as Apache httpd, nginx or Tomcat; the
// one line of its configuration that sets the listen address is rewritten to
// loopback and its service restarted; the file, the line and the service
// come from the signed pack, never from a flag):
//
//	attach record-other -pack FILE -pub FILE -host NAME -map PUBLIC:LOOPBACK[,..] -out FILE
//	attach attach|detach|print -record FILE
//	attach supervise -record FILE -probe 127.0.0.1:PORT[,..] [-fail-closed]
//
// Any platform (the installers ask it which fail mode the signed pack sets:
// fail closed when the site part arms hold_service for any rule, fail open
// otherwise; -override is the operator's flag and is written to the record):
//
//	attach fail-mode -pack FILE -pub FILE -host NAME [-override open|closed] [-out FILE]
//
// A fail-closed Linux host and the boot (guard.go): the redirect table does
// not survive a reboot, so install.sh has the table "wea_attach_guard" loaded
// before the network comes up and orders the redirect before the units of
// the pack's unit_map. attach removes the guard in the transaction that
// loads the redirect; an attach that fails with -fail-closed loads it, so
// the port is closed and not open; detach removes it.
//
//	attach guard      -map PUBLIC:FRONTDOOR[,..] -fail-closed   (prints the guard table; runs nothing)
//	attach site-units -pack FILE -pub FILE -host NAME           (prints the service units of unit_map)
//
// The supervisor's probe is a completed health exchange with the front
// door's -health listener: the fixed request, answered with the fixed
// response. An accepted connection alone is a missed probe. It probes once a
// second; three misses in a row mean the front door is down. Fail open then
// removes the redirect and keeps a limit on new connections per source
// (-bypass-rate per second, -bypass-burst at once): a meter in the nftables
// table "wea_attach_bypass" on Linux, block rules named "wea-bypass-limit" in
// Windows Firewall on Windows. The redirect returns after the front door has
// stayed up for the bypass time; each further failure doubles that time, up
// to ten minutes. Each Notice is one JSON line on standard output.
//
// Every program is started directly with separate arguments. Nothing goes
// through a shell.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"os/signal"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"web-edge-agent/internal/attach"
	"web-edge-agent/internal/service"
)

// errDrift is returned by the Windows detach when the host does not match
// the record after the restore. The program then exits with status 3.
var errDrift = errors.New("the host does not match the record")

const (
	// commandTime bounds one command of attach and detach.
	commandTime = 30 * time.Second
	// probeTime bounds one probe, the whole health exchange. The
	// supervisor probes every second.
	probeTime = attach.ProbeTime
)

func main() {
	os.Exit(service.Main("attach", os.Args[1:], os.Stderr, serve))
}

// serve is the program under package service: "supervise" as a Windows
// service, or any command started directly. With a leading -log-file its
// messages are kept in that capped file.
func serve(ctx context.Context, args []string, stderr io.Writer, _ <-chan struct{}) int {
	ctx, stop := signal.NotifyContext(ctx, os.Interrupt, syscall.SIGTERM)
	defer stop()
	e := hostEnv()
	e.stderr = stderr
	err := run(ctx, e, args)
	switch {
	case err == nil:
		return 0
	case errors.Is(err, flag.ErrHelp):
		return 2
	case errors.Is(err, errDrift):
		fmt.Fprintln(stderr, "attach:", err)
		return 3
	}
	fmt.Fprintln(stderr, "attach:", err)
	return 1
}

// supervisorLogCap is the cap of "supervise -log": 2 MiB on disk, the file
// and the one before it. The agent reads the end of the file at every check.
const supervisorLogCap = 2 << 20

// env is the host as the program sees it. Tests replace every part of it.
type env struct {
	goos           string
	stdout, stderr io.Writer
	// runner runs a command that changes the host.
	runner attach.Runner
	// output runs a command that only reads the host and returns what it
	// printed.
	output func(ctx context.Context, argv []string) (string, error)
	// connect makes one health request to addr and reports whether the
	// front door answered it in full. An accepted connection is not enough.
	connect func(ctx context.Context, addr attach.HealthAddr) bool
	// accepts reports whether a plain TCP connection to addr is accepted. It
	// checks that a web server listens; the web server does not speak the
	// front door's health exchange, so connect cannot be used for it.
	accepts func(ctx context.Context, addr netip.AddrPort) bool
	// probeEvery is the time between probes. Zero means one second.
	probeEvery time.Duration
	getenv     func(string) string
	// serviceWait is how long a restarted service is given to stop and to
	// listen again. Zero means serviceTime.
	serviceWait time.Duration
}

func hostEnv() *env {
	return &env{
		goos:   runtime.GOOS,
		stdout: os.Stdout,
		stderr: os.Stderr,
		runner: attach.Exec{},
		output: func(ctx context.Context, argv []string) (string, error) {
			if len(argv) == 0 {
				return "", errors.New("empty command")
			}
			// Like the runner: a bare name from the system directories,
			// never through PATH (S-56).
			path, err := attach.SystemProgram(argv[0])
			if err != nil {
				return "", err
			}
			out, err := exec.CommandContext(ctx, path, argv[1:]...).Output()
			return string(out), err
		},
		connect: func(ctx context.Context, addr attach.HealthAddr) bool {
			return attach.ProbeHealthAt(ctx, addr, probeTime)
		},
		accepts: func(ctx context.Context, addr netip.AddrPort) bool {
			d := net.Dialer{Timeout: probeTime}
			c, err := d.DialContext(ctx, "tcp", addr.String())
			if err != nil {
				return false
			}
			c.Close()
			return true
		},
		getenv: os.Getenv,
	}
}

const usage = `usage:
  Any:     attach fail-mode -pack FILE -pub FILE -host NAME [-override open|closed] [-out FILE]
             (prints "closed" when the signed pack arms hold_service, "open" otherwise)
           attach site-units -pack FILE -pub FILE -host NAME
             (prints the service units of the pack's unit_map, one per line)
           attach guard -map PUBLIC:FRONTDOOR[,..] -fail-closed
             (prints the nftables table that keeps a fail-closed host's ports closed at boot)
  Linux:   attach attach|detach|print -map PUBLIC:FRONTDOOR[,..] [-fail-closed] [-ipv6]
           attach attach|detach -map .. -record FILE   (the rule text the agent's drift check compares)
           attach supervise -map PUBLIC:FRONTDOOR[,..] -probe 127.0.0.1:PORT[,..] [-fail-closed] [-ipv6]
             [-bypass-rate N] [-bypass-burst N]   (new connections per source while bypassed)
  Windows: attach record -site NAME -out FILE
           attach attach|print -record FILE -loopback-port N | -map PUBLIC:LOOPBACK[,..]
           attach detach -record FILE
           attach supervise -record FILE -probe 127.0.0.1:PORT[,..] [-fail-closed] [-bypass-rate N] [-bypass-burst N]
           attach record-other -pack FILE -pub FILE -host NAME -map PUBLIC:LOOPBACK[,..] -out FILE
             (a web server that is not IIS; then attach|detach|print|supervise -record FILE)
           attach rerecord-other -record FILE
             (takes a configuration file the operator changed on purpose as recorded; only the hashes change)
`

func run(ctx context.Context, e *env, args []string) error {
	if len(args) == 0 {
		fmt.Fprint(e.stderr, usage)
		return flag.ErrHelp
	}
	verb, rest := args[0], args[1:]
	switch verb {
	case "attach", "detach", "print", "supervise", "record", "record-other", "rerecord-other":
	case "fail-mode":
		// Reads the pack and decides; it changes nothing on the host.
		return failModeCommand(e, rest)
	case "site-units":
		// Reads the pack as well.
		return siteUnitsCommand(e, rest)
	case "guard":
		// Prints the guard table of a fail-closed boot; it runs nothing.
		return guardCommand(e, rest)
	default:
		fmt.Fprint(e.stderr, usage)
		return fmt.Errorf("unknown command %q", verb)
	}
	// print runs nothing, so it works on any platform: a Windows plan when
	// it is given a record, a Linux plan otherwise.
	if verb == "print" {
		if hasFlag(rest, "record") {
			return windowsCommand(ctx, e, verb, rest)
		}
		return linuxCommand(ctx, e, verb, rest)
	}
	switch e.goos {
	case "linux":
		if verb == "record" || verb == "record-other" || verb == "rerecord-other" {
			return errors.New(verb + " is a Windows command; on Linux nothing is recorded because no web server file is edited")
		}
		return linuxCommand(ctx, e, verb, rest)
	case "windows":
		switch verb {
		case "record-other":
			return otherRecordCommand(e, rest)
		case "rerecord-other":
			return otherRerecordCommand(e, rest)
		}
		return windowsCommand(ctx, e, verb, rest)
	}
	return fmt.Errorf("%s needs Linux or Windows, not %s; print works anywhere", verb, e.goos)
}

func hasFlag(args []string, name string) bool {
	for _, a := range args {
		if a == "--" {
			return false
		}
		a = strings.TrimLeft(a, "-")
		if a == name || strings.HasPrefix(a, name+"=") {
			return true
		}
	}
	return false
}

func newFlags(e *env, name string) *flag.FlagSet {
	fs := flag.NewFlagSet("attach "+name, flag.ContinueOnError)
	fs.SetOutput(e.stderr)
	return fs
}

func parseFlags(fs *flag.FlagSet, args []string) error {
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 0 {
		return fmt.Errorf("unexpected argument %q", fs.Arg(0))
	}
	return nil
}

// portPair is one entry of -map: the public web port and the loopback port
// that goes with it.
type portPair struct{ Public, Loopback uint16 }

func parsePort(text string) (uint16, error) {
	n, err := strconv.ParseUint(text, 10, 16)
	if err != nil || n == 0 || strconv.FormatUint(n, 10) != text {
		return 0, fmt.Errorf("port %q is not a number from 1 to 65535", text)
	}
	return uint16(n), nil
}

// parseMap reads "PUBLIC:LOOPBACK[,PUBLIC:LOOPBACK..]". The entries keep
// their order. A port may appear once.
func parseMap(text string) ([]portPair, error) {
	if text == "" {
		return nil, errors.New("-map is required: PUBLIC:FRONTDOOR[,PUBLIC:FRONTDOOR..]")
	}
	var out []portPair
	seen := map[uint16]bool{}
	for _, entry := range strings.Split(text, ",") {
		public, loopback, ok := strings.Cut(entry, ":")
		if !ok {
			return nil, fmt.Errorf("-map entry %q is not PUBLIC:FRONTDOOR", entry)
		}
		p, err := parsePort(public)
		if err != nil {
			return nil, fmt.Errorf("-map entry %q: %w", entry, err)
		}
		l, err := parsePort(loopback)
		if err != nil {
			return nil, fmt.Errorf("-map entry %q: %w", entry, err)
		}
		if p == l || seen[p] || seen[l] {
			return nil, fmt.Errorf("-map entry %q: a port is named twice", entry)
		}
		seen[p], seen[l] = true, true
		out = append(out, portPair{p, l})
	}
	return out, nil
}

// parseProbes reads the supervisor's probe addresses. Each is a loopback
// address and port, or the path of a front door's health socket (S-16: on
// Linux the socket is reachable by the supervisor only); the front door is
// up when every one answers.
func parseProbes(text string) ([]attach.HealthAddr, error) {
	if text == "" {
		return nil, errors.New("-probe is required: 127.0.0.1:PORT[,127.0.0.1:PORT..] or /run/wea-frontdoor/INSTANCE/health.sock[,..]")
	}
	var out []attach.HealthAddr
	for _, entry := range strings.Split(text, ",") {
		addr, ok := attach.ParseHealthAddr(entry)
		if !ok {
			return nil, fmt.Errorf("-probe %q is not a loopback address and port or a socket path", entry)
		}
		out = append(out, addr)
	}
	return out, nil
}

// timed gives each command its own time limit.
type timed struct {
	next  attach.Runner
	limit time.Duration
}

func (t timed) Run(ctx context.Context, c attach.Command) error {
	ctx, cancel := context.WithTimeout(ctx, t.limit)
	defer cancel()
	return t.next.Run(ctx, c)
}

func quoteArg(a string) string {
	if a == "" || strings.ContainsAny(a, " \t\"'") {
		return strconv.Quote(a)
	}
	return a
}

// printCommands writes one command per line, as separate arguments, and the
// standard input of a command under it.
func printCommands(w io.Writer, title string, cmds []attach.Command) {
	fmt.Fprintf(w, "# %s\n", title)
	for _, c := range cmds {
		parts := make([]string, len(c.Argv))
		for i, a := range c.Argv {
			parts[i] = quoteArg(a)
		}
		line := strings.Join(parts, " ")
		if c.MayFail {
			line += "    # may fail"
		}
		fmt.Fprintln(w, line)
		if c.Stdin != "" {
			for _, l := range strings.Split(strings.TrimRight(c.Stdin, "\n"), "\n") {
				fmt.Fprintf(w, "    | %s\n", l)
			}
		}
	}
}

// noticeLine is one supervisor Notice as it is logged.
type noticeLine struct {
	At          string `json:"at"`
	State       string `json:"state"`
	FirstBypass bool   `json:"first_bypass"`
	Down        bool   `json:"down"`
	// ReturnAfterSeconds is the steady running asked for before the
	// redirect returns, on notices of a bypassed host.
	ReturnAfterSeconds float64 `json:"return_after_seconds,omitempty"`
	Error              string  `json:"error,omitempty"`
}

func encodeNotice(n attach.Notice) []byte {
	line := noticeLine{At: n.At.UTC().Format(time.RFC3339Nano), State: string(n.State), FirstBypass: n.FirstBypass, Down: n.Down,
		ReturnAfterSeconds: n.ReturnAfter.Seconds()}
	if n.Err != nil {
		line.Error = n.Err.Error()
	}
	data, _ := json.Marshal(line)
	return append(data, '\n')
}

type superviseOptions struct {
	probes     []attach.HealthAddr
	failClosed bool
	// startWait is how long the front door is given to appear before the
	// first observation, so a host that starts both at once does not begin
	// bypassed.
	startWait time.Duration
	// logPath also receives the JSON lines. A Windows service has no
	// standard output to keep. The file is capped at supervisorLogCap.
	logPath string
	// limit is the per-source limit while bypassed.
	limit attach.BypassLimit
}

// limitFlags are -bypass-rate and -bypass-burst.
func limitFlags(fs *flag.FlagSet, limit *attach.BypassLimit) {
	fs.IntVar(&limit.Rate, "bypass-rate", attach.DefaultBypassRate, "new connections per second one source may open while the host is bypassed")
	fs.IntVar(&limit.Burst, "bypass-burst", 0, "new connections one source may open at once while bypassed (default: twice the rate)")
}

// checkLimit refuses a limit that is not one. Zero is not "no limit".
func checkLimit(limit attach.BypassLimit) (attach.BypassLimit, error) {
	if limit.Rate < 1 || limit.Burst < 0 {
		return limit, fmt.Errorf("-bypass-rate and -bypass-burst are numbers from 1 to %d; the limit cannot be turned off", attach.MaxBypassRate)
	}
	return limit.Norm()
}

func superviseFlags(fs *flag.FlagSet) (probe *string, o *superviseOptions) {
	o = &superviseOptions{}
	probe = fs.String("probe", "", "socket path or loopback address and port of a front door's -health listener; several are separated by commas and all must answer the health request")
	limitFlags(fs, &o.limit)
	fs.DurationVar(&o.startWait, "start-wait", attach.BypassTime, "time the front door is given to appear before the first observation")
	fs.StringVar(&o.logPath, "log", "", "file that also receives each JSON line; capped at 2 MiB with the file before it (FILE.1)")
	return probe, o
}

// supervise runs the section 6.4 supervisor until ctx ends. It probes every
// second and writes each Notice as one JSON line.
func supervise(ctx context.Context, e *env, redirect attach.Redirect, o *superviseOptions) error {
	out := e.stdout
	if o.logPath != "" {
		// The file has a size cap (package service): a host that flaps for
		// months does not fill the disk. A standard output that cannot be
		// written (a Windows service has none) does not keep a line from
		// the file.
		f, err := service.OpenLog(o.logPath, supervisorLogCap)
		if err != nil {
			return err
		}
		defer f.Close()
		out = service.Tee(e.stdout, f)
	}
	var mu sync.Mutex
	probe := func(ctx context.Context) bool {
		for _, addr := range o.probes {
			if !e.connect(ctx, addr) {
				return false
			}
		}
		return true
	}
	deadline := time.Now().Add(o.startWait)
	for !probe(ctx) && time.Now().Before(deadline) {
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(200 * time.Millisecond):
		}
	}
	s := &attach.Supervisor{
		Redirect:   redirect,
		FailClosed: o.failClosed,
		Interval:   e.probeEvery,
		Notify: func(n attach.Notice) {
			mu.Lock()
			defer mu.Unlock()
			out.Write(encodeNotice(n))
		},
	}
	s.Run(ctx, probe)
	return nil
}

// limited is a Windows Redirect with the per-source limit of the bypass
// around it: the block rules exist only while the host is bypassed. The
// supervisor calls BypassTick at every probe in that time.
type limited struct {
	next attach.Redirect
	e    *env
	run  attach.Runner
	lim  *attach.WindowsLimiter
}

func newLimited(e *env, next attach.Redirect, limit attach.BypassLimit, ports []uint16) *limited {
	return &limited{next: next, e: e, run: resolved{e, timed{e.runner, attach.BypassTime}},
		lim: &attach.WindowsLimiter{Limit: limit, Ports: ports}}
}

// Remove is the bypass. Rules left by an earlier run are cleared first, and
// the first reading after it is the baseline.
func (l *limited) Remove(ctx context.Context) error {
	l.lim.Reset()
	l.run.Run(ctx, attach.ClearCommand())
	return l.next.Remove(ctx)
}

// Restore puts the site back behind the front door, then removes the rules:
// the limit is in force until the filter is.
func (l *limited) Restore(ctx context.Context) error {
	if err := l.next.Restore(ctx); err != nil {
		return err
	}
	l.lim.Reset()
	l.run.Run(ctx, attach.ClearCommand())
	return nil
}

// BypassTick reads the connection table and adds or removes block rules.
func (l *limited) BypassTick(ctx context.Context, now time.Time) error {
	argv := attach.NetstatCommand()
	path, err := programPath(l.e, argv[0])
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, probeTime)
	defer cancel()
	text, err := l.e.output(ctx, append([]string{path}, argv[1:]...))
	if err != nil {
		return fmt.Errorf("the connection table could not be read: %w", err)
	}
	block, release := l.lim.Sample(attach.ParseNetstat(text, l.lim.Ports), now)
	for _, src := range release {
		l.run.Run(ctx, attach.ReleaseCommand(src))
	}
	var first error
	for _, src := range block {
		c, err := l.lim.BlockCommand(src)
		if err == nil {
			err = l.run.Run(ctx, c)
		}
		if err != nil && first == nil {
			first = fmt.Errorf("source %s is over the limit and was not blocked: %w", src, err)
		}
	}
	return first
}
