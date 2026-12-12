package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"sort"

	"web-edge-agent/cmd/attach/hostrecord"
	"web-edge-agent/internal/attach"
)

// The readers of the host and of the record live in package hostrecord, so
// the agent's drift check reads both exactly as this command does.
var (
	parseSite     = hostrecord.ParseSite
	parseSSLCerts = hostrecord.ParseSSLCerts
	bindingPort   = hostrecord.BindingPort
	buildRecord   = hostrecord.Build
	checkRecorded = hostrecord.CheckRecorded
	movePath      = hostrecord.MovePath
	encodeMove    = hostrecord.EncodeMove
	loadMove      = hostrecord.LoadMove
)

func programPath(e *env, name string) (string, error) {
	return hostrecord.ProgramPath(e.getenv, name)
}

func readHost(ctx context.Context, e *env, site string) (attach.WindowsRecord, error) {
	return hostrecord.ReadHost(ctx, e.output, e.getenv, site)
}

func loadRecord(path string) (attach.WindowsRecord, error) {
	if path == "" {
		return attach.WindowsRecord{}, errors.New("-record is required")
	}
	return hostrecord.Load(path)
}

// resolved runs a plan's commands with the program resolved.
type resolved struct {
	e    *env
	next attach.Runner
}

func (r resolved) Run(ctx context.Context, c attach.Command) error {
	if len(c.Argv) == 0 {
		return errors.New("empty command")
	}
	path, err := programPath(r.e, c.Argv[0])
	if err != nil {
		return err
	}
	c.Argv = append([]string{path}, c.Argv[1:]...)
	return r.next.Run(ctx, c)
}

// publicPorts are the ports of the record's web bindings that are not on
// loopback.
func publicPorts(rec attach.WindowsRecord) []uint16 {
	seen := map[uint16]bool{}
	var out []uint16
	for _, b := range rec.Bindings {
		if b.Protocol != "http" && b.Protocol != "https" {
			continue
		}
		port, loopback, err := bindingPort(b.Info)
		if err == nil && !loopback && !seen[port] {
			seen[port] = true
			out = append(out, port)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i] < out[j] })
	return out
}

// portsFromFlags turns -loopback-port or -map into the port map of the move.
// It returns nil when neither is given.
func portsFromFlags(rec attach.WindowsRecord, loopbackPort int, mapText string) (map[uint16]uint16, error) {
	switch {
	case loopbackPort != 0 && mapText != "":
		return nil, errors.New("-loopback-port and -map do not go together")
	case mapText != "":
		pairs, err := parseMap(mapText)
		if err != nil {
			return nil, err
		}
		ports := map[uint16]uint16{}
		for _, p := range pairs {
			ports[p.Public] = p.Loopback
		}
		return ports, nil
	case loopbackPort != 0:
		if loopbackPort < 1 || loopbackPort > 65535 {
			return nil, fmt.Errorf("-loopback-port %d is not a port", loopbackPort)
		}
		public := publicPorts(rec)
		if len(public) != 1 {
			return nil, fmt.Errorf("the site has %d public web ports %v; name each with -map PUBLIC:LOOPBACK[,..]", len(public), public)
		}
		return map[uint16]uint16{public[0]: uint16(loopbackPort)}, nil
	}
	return nil, nil
}

func samePorts(a, b map[uint16]uint16) bool {
	if len(a) != len(b) {
		return false
	}
	for k, v := range a {
		if b[k] != v {
			return false
		}
	}
	return true
}

func windowsCommand(ctx context.Context, e *env, verb string, args []string) error {
	fs := newFlags(e, verb)
	var site, out, recordPath, mapText *string
	var loopbackPort *int
	var failClosed *bool
	var probeText *string
	var sup *superviseOptions
	if verb == "record" {
		site = fs.String("site", "", "name of the site")
		out = fs.String("out", "", "file the record is written to; an existing record is never overwritten")
	} else {
		recordPath = fs.String("record", "", "record file written by 'attach record'")
		loopbackPort = fs.Int("loopback-port", 0, "loopback port the site's one public web port moves to")
		mapText = fs.String("map", "", "PUBLIC:LOOPBACK[,..] when the site has several public web ports")
	}
	if verb == "supervise" {
		probeText, sup = superviseFlags(fs)
		failClosed = fs.Bool("fail-closed", false, "keep the site on loopback while the front door is down; it is unreachable until the front door restarts")
	}
	if err := parseFlags(fs, args); err != nil {
		return err
	}

	if verb == "record" {
		return windowsRecord(context.WithoutCancel(ctx), e, *site, *out)
	}
	// A listen-line record (a web server that is not HTTP.sys) has its own
	// move: one line of one file, and a service restart.
	if *recordPath != "" {
		isOther, err := hostrecord.IsOther(*recordPath)
		if err != nil {
			return err
		}
		if isOther {
			o := otherOptions{verb: verb, recordPath: *recordPath, loopbackPort: *loopbackPort, mapText: *mapText, sup: sup}
			if verb == "supervise" {
				o.probeText, o.failClosed = *probeText, *failClosed
			}
			return otherCommand(ctx, e, o)
		}
	}
	rec, err := loadRecord(*recordPath)
	if err != nil {
		return err
	}
	ports, err := portsFromFlags(rec, *loopbackPort, *mapText)
	if err != nil {
		return err
	}
	saved, savedErr := loadMove(*recordPath)
	if savedErr != nil && !errors.Is(savedErr, os.ErrNotExist) {
		return savedErr
	}
	if ports != nil && saved != nil && !samePorts(ports, saved) {
		return fmt.Errorf("%s says the site is attached with another port map; detach first", movePath(*recordPath))
	}
	if ports == nil {
		ports = saved
	}
	if ports == nil {
		if verb == "attach" || verb == "print" {
			return errors.New("-loopback-port or -map is required")
		}
		return fmt.Errorf("%s is missing, so the port map of the move is not known; pass -loopback-port or -map", movePath(*recordPath))
	}
	move := attach.WindowsMove{Record: rec, Ports: ports}
	// The move is checked before anything runs.
	moveCmds, err := move.MoveCommands()
	if err != nil {
		return err
	}
	restoreCmds, err := move.RestoreCommands()
	if err != nil {
		return err
	}

	switch verb {
	case "print":
		printCommands(e.stdout, "attach", moveCmds)
		printCommands(e.stdout, "detach", restoreCmds)
		return nil
	case "attach":
		// The port map is written first: a host found half moved can
		// then be restored from the two files alone.
		if err := os.WriteFile(movePath(*recordPath), encodeMove(ports), 0o600); err != nil {
			return err
		}
		w := &attach.Windows{Move: move, Runner: resolved{e, timed{e.runner, commandTime}}}
		return w.Attach(context.WithoutCancel(ctx))
	case "detach":
		ctx = context.WithoutCancel(ctx)
		w := &attach.Windows{Move: move, Runner: resolved{e, timed{e.runner, commandTime}}}
		if err := w.Detach(ctx); err != nil {
			return err
		}
		found, err := readHost(ctx, e, rec.Site)
		if err != nil {
			return fmt.Errorf("the restore ran, but the host could not be compared with the record: %w", err)
		}
		if drift := attach.Drift(rec, found); len(drift) != 0 {
			for _, d := range drift {
				fmt.Fprintln(e.stderr, "drift:", d)
			}
			return fmt.Errorf("%w: %d differences after the restore", errDrift, len(drift))
		}
		if err := os.Remove(movePath(*recordPath)); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		fmt.Fprintf(e.stdout, "site %q matches the record\n", rec.Site)
		return nil
	case "supervise":
		if sup.probes, err = parseProbes(*probeText); err != nil {
			return err
		}
		sup.failClosed = *failClosed
		if sup.limit, err = checkLimit(sup.limit); err != nil {
			return err
		}
		public := make([]uint16, 0, len(ports))
		for p := range ports {
			public = append(public, p)
		}
		sort.Slice(public, func(i, j int) bool { return public[i] < public[j] })
		w := &attach.Windows{Move: move, Runner: resolved{e, timed{e.runner, attach.BypassTime}}}
		return supervise(ctx, e, newLimited(e, w, sup.limit, public), sup)
	}
	return fmt.Errorf("unknown command %q", verb)
}

// windowsRecord records the site before the move. It refuses to replace a
// record: taken while the site is attached, a second record would describe
// the moved bindings and removal would restore those.
func windowsRecord(ctx context.Context, e *env, site, out string) error {
	if site == "" || out == "" {
		return errors.New("-site and -out are required")
	}
	if _, err := os.Lstat(out); err == nil {
		return fmt.Errorf("%s exists; a record is not overwritten. Detach with it, or move it away", out)
	}
	rec, err := readHost(ctx, e, site)
	if err != nil {
		return err
	}
	if err := checkRecorded(rec); err != nil {
		return err
	}
	data, err := json.MarshalIndent(rec, "", "  ")
	if err != nil {
		return err
	}
	f, err := os.OpenFile(out, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(append(data, '\n')); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	fmt.Fprintf(e.stdout, "recorded site %q: %d bindings, %d certificate bindings\n", rec.Site, len(rec.Bindings), len(rec.SSLCerts))
	return nil
}
