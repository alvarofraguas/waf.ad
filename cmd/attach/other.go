package main

import (
	"context"
	"crypto/ed25519"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"regexp"
	"sort"
	"strconv"
	"time"

	"web-edge-agent/cmd/attach/hostrecord"
	"web-edge-agent/internal/attach"
	"web-edge-agent/internal/pack"
)

// The attachment of a Windows web server that is not HTTP.sys (SPEC.md
// section 6.2): one recorded line of one configuration file is rewritten to
// loopback and the server's service is restarted. The file, the line and the
// service come from the site part of the signed pack. Package hostrecord
// holds the record and the edit; this file reads the pack, writes the file
// and restarts the service.

// serviceTime is how long a restarted service is given to stop, and then to
// listen again.
const serviceTime = 60 * time.Second

func readPublicKey(path string) (ed25519.PublicKey, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	block, _ := pem.Decode(data)
	if block == nil || block.Type != "PUBLIC KEY" {
		return nil, fmt.Errorf("%s: not a PEM public key", path)
	}
	parsed, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	pub, ok := parsed.(ed25519.PublicKey)
	if !ok {
		return nil, fmt.Errorf("%s: not an ed25519 public key", path)
	}
	return pub, nil
}

// openPack returns the pack only when it verifies under the operator key and
// its site part names host.
func openPack(packPath, pubPath, host string) (*pack.Pack, error) {
	pub, err := readPublicKey(pubPath)
	if err != nil {
		return nil, err
	}
	keys, err := pack.NewKeyring(pub)
	if err != nil {
		return nil, err
	}
	f, err := os.Open(packPath)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, pack.MaxSize+1))
	if err != nil {
		return nil, err
	}
	p, err := pack.Open(raw, keys, host)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", packPath, err)
	}
	return p, nil
}

// needsHelp marks a refusal that an operator has to look at. Nothing was
// edited when it is returned.
func needsHelp(err error) error {
	return fmt.Errorf("needs_help: %w; nothing was edited", err)
}

// otherRecordCommand is "attach record-other": it reads the listen lines
// from the signed pack, checks each against its file, and writes the record.
// It edits nothing.
func otherRecordCommand(e *env, args []string) error {
	fs := newFlags(e, "record-other")
	packPath := fs.String("pack", "", "signed pack for this host; its site part names the listen lines")
	pubPath := fs.String("pub", "", "operator public key the pack is verified with")
	host := fs.String("host", "", "host name the pack's site part is for")
	mapText := fs.String("map", "", "PUBLIC:LOOPBACK[,..]: each public web port and the free loopback port its server moves to")
	out := fs.String("out", "", "file the record is written to; an existing record is never overwritten")
	if err := parseFlags(fs, args); err != nil {
		return err
	}
	if *packPath == "" || *pubPath == "" || *host == "" || *out == "" {
		return errors.New("-pack, -pub, -host, -map and -out are required")
	}
	pairs, err := parseMap(*mapText)
	if err != nil {
		return err
	}
	if _, err := os.Lstat(*out); err == nil {
		return fmt.Errorf("%s exists; a record is not overwritten. Detach with it, or move it away", *out)
	}
	p, err := openPack(*packPath, *pubPath, *host)
	if err != nil {
		return err
	}
	ports := make([]hostrecord.PortPair, len(pairs))
	for i, pair := range pairs {
		ports[i] = hostrecord.PortPair{Public: pair.Public, Loopback: pair.Loopback}
	}
	rec, err := hostrecord.BuildOther(p.Site.Host, p.Site.Allowlists, ports, hostrecord.ReadConfig)
	if err != nil {
		return needsHelp(err)
	}
	data, err := json.MarshalIndent(rec, "", "  ")
	if err != nil {
		return err
	}
	f, err := os.OpenFile(*out, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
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
	for _, port := range rec.Ports {
		fmt.Fprintf(e.stdout, "recorded port %d: service %q, %s (sha256 %s), line %q, loopback %s\n",
			port.Public, port.Service, port.File, port.SHA256, port.Line, port.Loopback)
	}
	return nil
}

// otherRerecordCommand is "attach rerecord-other": the operator changed a
// configuration file of the record on purpose, and the files as they are now
// become the recorded files. Only the hashes in the record change; the
// listen lines, services and ports stay. It edits no configuration file and
// restarts nothing. The agent's next check, and the supervisor's next edit,
// read the new record.
func otherRerecordCommand(e *env, args []string) error {
	fs := newFlags(e, "rerecord-other")
	recordPath := fs.String("record", "", "the record written by record-other")
	if err := parseFlags(fs, args); err != nil {
		return err
	}
	if *recordPath == "" {
		return errors.New("-record is required")
	}
	rec, err := hostrecord.LoadOther(*recordPath)
	if err != nil {
		return err
	}
	next, changed, err := rec.Rerecord(hostrecord.ReadConfig)
	if err != nil {
		return needsHelp(err)
	}
	if len(changed) == 0 {
		for _, f := range rec.Files() {
			fmt.Fprintf(e.stdout, "%s matches the record (sha256 %s); nothing to record\n", f.Path, f.SHA256)
		}
		return nil
	}
	if err := hostrecord.ReplaceOther(*recordPath, next); err != nil {
		return err
	}
	for _, c := range changed {
		state := "as recorded"
		if c.Moved {
			state = "on loopback"
		}
		fmt.Fprintf(e.stdout, "re-recorded %s (%s): sha256 %s, was %s\n", c.File, state, c.To, c.From)
	}
	return nil
}

type otherOptions struct {
	verb         string
	recordPath   string
	loopbackPort int
	mapText      string
	sup          *superviseOptions
	probeText    string
	failClosed   bool
}

func otherCommand(ctx context.Context, e *env, opt otherOptions) error {
	rec, err := hostrecord.LoadOther(opt.recordPath)
	if err != nil {
		return err
	}
	// The map is in the record. A map given again must be the same one.
	if opt.loopbackPort != 0 {
		return errors.New("-loopback-port does not go with this record; the port map is in the record")
	}
	if opt.mapText != "" {
		pairs, err := parseMap(opt.mapText)
		if err != nil {
			return err
		}
		given := map[uint16]uint16{}
		for _, p := range pairs {
			given[p.Public] = p.Loopback
		}
		if !samePorts(given, rec.PortMap()) {
			return fmt.Errorf("-map %s is not the port map of the record %s", opt.mapText, opt.recordPath)
		}
	}
	o := &other{e: e, path: opt.recordPath, rec: rec, run: resolved{e, timed{e.runner, commandTime}}}
	switch opt.verb {
	case "print":
		return o.print()
	case "attach":
		ctx = context.WithoutCancel(ctx)
		// Drift is refused before anything is written, the move file
		// included.
		if _, err := o.read(); err != nil {
			return err
		}
		// Written before the edit, as for an HTTP.sys site: it says the
		// host is meant to be attached.
		if err := os.WriteFile(movePath(o.path), encodeMove(rec.PortMap()), 0o600); err != nil {
			return err
		}
		err := o.toLoopback(ctx)
		if err != nil && o.allRecorded() {
			// The move was taken back, so the host is not attached.
			os.Remove(movePath(o.path))
		}
		return err
	case "detach":
		ctx = context.WithoutCancel(ctx)
		if err := o.toRecorded(ctx); err != nil {
			return err
		}
		if err := os.Remove(movePath(o.path)); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		for _, f := range rec.Files() {
			fmt.Fprintf(e.stdout, "%s matches the record (sha256 %s)\n", f.Path, f.SHA256)
		}
		return nil
	case "supervise":
		if opt.sup.probes, err = parseProbes(opt.probeText); err != nil {
			return err
		}
		opt.sup.failClosed = opt.failClosed
		if opt.sup.limit, err = checkLimit(opt.sup.limit); err != nil {
			return err
		}
		var public []uint16
		for p := range rec.PortMap() {
			public = append(public, p)
		}
		sort.Slice(public, func(i, j int) bool { return public[i] < public[j] })
		return supervise(ctx, e, newLimited(e, o, opt.sup.limit, public), opt.sup)
	}
	return fmt.Errorf("unknown command %q", opt.verb)
}

// other drives the listen-line move. For the supervisor, removing the
// redirect is writing the recorded line back, and restoring it is the move.
type other struct {
	e    *env
	path string
	rec  hostrecord.OtherRecord
	run  attach.Runner
}

func (o *other) Remove(ctx context.Context) error  { return o.toRecorded(ctx) }
func (o *other) Restore(ctx context.Context) error { return o.toLoopback(ctx) }

// heldFile is one file of the record as it is now.
type heldFile struct {
	hostrecord.OtherFile
	data  []byte
	moved bool
}

// read reads every file of the record and tells its state. A file that is
// neither as recorded nor as the agent's own edit left it is drift: the
// error is returned before anything is edited.
func (o *other) read() ([]heldFile, error) {
	if err := o.reload(); err != nil {
		return nil, err
	}
	var out []heldFile
	for _, f := range o.rec.Files() {
		data, err := hostrecord.ReadConfig(f.Path)
		if err != nil {
			return nil, needsHelp(fmt.Errorf("%w: %v", errDrift, err))
		}
		moved, err := f.Moved(data)
		if err != nil {
			return nil, needsHelp(fmt.Errorf("%w: %v", errDrift, err))
		}
		out = append(out, heldFile{OtherFile: f, data: data, moved: moved})
	}
	return out, nil
}

// reload reads the record again before the files are compared with it, so
// a supervisor that runs for weeks uses the hashes "rerecord-other" wrote.
// A record that now names other lines is refused: that is a new attachment,
// and the supervisor is started again for it.
func (o *other) reload() error {
	rec, err := hostrecord.LoadOther(o.path)
	if err != nil {
		return needsHelp(fmt.Errorf("%w: %v", errDrift, err))
	}
	if !rec.SameLines(o.rec) {
		return needsHelp(fmt.Errorf("%w: %s now names other listen lines; start the supervisor again with it", errDrift, o.path))
	}
	o.rec = rec
	return nil
}

// allRecorded reports whether every file is as recorded now.
func (o *other) allRecorded() bool {
	files, err := o.read()
	if err != nil {
		return false
	}
	for _, f := range files {
		if f.moved {
			return false
		}
	}
	return true
}

func (o *other) until(ctx context.Context, check func(context.Context) (bool, error)) (bool, error) {
	limit := o.e.serviceWait
	if limit <= 0 {
		limit = serviceTime
	}
	step := min(max(limit/100, time.Millisecond), 250*time.Millisecond)
	deadline := time.Now().Add(limit)
	for {
		ok, err := check(ctx)
		if ok || err != nil {
			return ok, err
		}
		if !time.Now().Before(deadline) {
			return false, nil
		}
		select {
		case <-ctx.Done():
			return false, ctx.Err()
		case <-time.After(step):
		}
	}
}

// reState reads the state number of "sc.exe query NAME": the one line whose
// value is a single digit and a state name. The label in front of it is not
// read.
var reState = regexp.MustCompile(`(?m)^[ \t]+\S+[ \t]*:[ \t]*([1-7])[ \t]+[A-Z_]+[ \t\r]*$`)

const serviceStopped = 1

func serviceState(text string) int {
	m := reState.FindStringSubmatch(text)
	if m == nil {
		return 0
	}
	n, _ := strconv.Atoi(m[1])
	return n
}

func restartCommands(service string) (stop, start attach.Command) {
	return attach.Command{Argv: []string{hostrecord.ScExe, "stop", service}, MayFail: true},
		attach.Command{Argv: []string{hostrecord.ScExe, "start", service}}
}

// restart stops the service, waits until the service manager reports it
// stopped, and starts it. A stopped service holds no port, so the public
// port is free of it before it starts again.
func (o *other) restart(ctx context.Context, service string) error {
	stop, start := restartCommands(service)
	// The stop fails when the service is already stopped; the query below
	// is what decides.
	_ = o.run.Run(ctx, stop)
	query, err := programPath(o.e, hostrecord.ScExe)
	if err != nil {
		return err
	}
	stopped, err := o.until(ctx, func(ctx context.Context) (bool, error) {
		ctx, cancel := context.WithTimeout(ctx, commandTime)
		defer cancel()
		text, err := o.e.output(ctx, []string{query, "query", service})
		if err != nil {
			return false, fmt.Errorf("service %q could not be queried: %w", service, err)
		}
		return serviceState(text) == serviceStopped, nil
	})
	if err != nil {
		return err
	}
	if !stopped {
		return fmt.Errorf("service %q did not stop", service)
	}
	if err := o.run.Run(ctx, start); err != nil {
		return fmt.Errorf("attach: %s: %w", start, err)
	}
	return nil
}

// restartAll restarts each service of the files once, in the record's order.
func (o *other) restartAll(ctx context.Context, files []heldFile) error {
	seen := map[string]bool{}
	for _, f := range files {
		if seen[f.Service] {
			continue
		}
		seen[f.Service] = true
		if err := o.restart(ctx, f.Service); err != nil {
			return err
		}
	}
	return nil
}

// waitListening waits until every port of the files accepts: on its loopback
// address when loopback is true, on its recorded address otherwise.
func (o *other) waitListening(ctx context.Context, files []heldFile, loopback bool) error {
	for _, f := range files {
		for _, p := range f.Ports {
			move, err := p.Move()
			if err != nil {
				return err
			}
			addr := move.Loopback
			if !loopback {
				addr = move.Recorded
				if addr.Addr().IsUnspecified() {
					lo := netip.MustParseAddr("127.0.0.1")
					if addr.Addr().Is6() && !addr.Addr().Is4In6() {
						lo = netip.IPv6Loopback()
					}
					addr = netip.AddrPortFrom(lo, addr.Port())
				}
			}
			ok, err := o.until(ctx, func(ctx context.Context) (bool, error) { return o.e.accepts(ctx, addr), nil })
			if err != nil {
				return err
			}
			if !ok {
				return fmt.Errorf("service %q does not listen on %s after the restart", p.Service, addr)
			}
		}
	}
	return nil
}

// toLoopback is the move. Every file is read and checked before any is
// written. A service that does not come up on loopback gets its recorded
// file back.
func (o *other) toLoopback(ctx context.Context) error {
	files, err := o.read()
	if err != nil {
		return err
	}
	var changed []heldFile
	var next [][]byte
	for _, f := range files {
		if f.moved {
			continue
		}
		data, err := f.ToLoopback(f.data)
		if err != nil {
			return needsHelp(err)
		}
		changed = append(changed, f)
		next = append(next, data)
	}
	if len(changed) == 0 {
		return nil
	}
	back := func(written int, cause error) error {
		var failed error
		for _, f := range changed[:written] {
			if err := hostrecord.WriteConfig(f.Path, f.data); err != nil {
				failed = errors.Join(failed, err)
			}
		}
		if failed == nil {
			failed = o.restartAll(ctx, changed[:written])
		}
		if failed != nil {
			return fmt.Errorf("needs_help: %w; the recorded file could not be put back: %v", cause, failed)
		}
		return fmt.Errorf("needs_help: %w; the recorded line was written back and the service restarted", cause)
	}
	for i, f := range changed {
		if err := hostrecord.WriteConfig(f.Path, next[i]); err != nil {
			return back(i, err)
		}
	}
	if err := o.restartAll(ctx, changed); err != nil {
		return back(len(changed), err)
	}
	if err := o.waitListening(ctx, changed, true); err != nil {
		return back(len(changed), err)
	}
	return nil
}

// toRecorded writes the recorded lines back, restarts the services, waits
// for the public ports, and verifies that every file hashes to the recorded
// value. It is detach, and the supervisor's bypass.
func (o *other) toRecorded(ctx context.Context) error {
	files, err := o.read()
	if err != nil {
		return err
	}
	var changed []heldFile
	var next [][]byte
	for _, f := range files {
		if !f.moved {
			continue
		}
		data, err := f.ToRecorded(f.data)
		if err != nil {
			return needsHelp(fmt.Errorf("%w: %v", errDrift, err))
		}
		changed = append(changed, f)
		next = append(next, data)
	}
	for i, f := range changed {
		if err := hostrecord.WriteConfig(f.Path, next[i]); err != nil {
			return err
		}
	}
	var failed error
	if len(changed) > 0 {
		if failed = o.restartAll(ctx, changed); failed == nil {
			failed = o.waitListening(ctx, changed, false)
		}
	}
	for _, f := range files {
		data, err := hostrecord.ReadConfig(f.Path)
		if err != nil {
			return fmt.Errorf("%w: %v", errDrift, err)
		}
		if sum := hostrecord.SumHex(data); sum != f.SHA256 {
			return fmt.Errorf("%w: %s hashes to %s after the restore, recorded %s", errDrift, f.Path, sum, f.SHA256)
		}
	}
	return failed
}

func (o *other) print() error {
	w := o.e.stdout
	var cmds []attach.Command
	seen := map[string]bool{}
	for _, f := range o.rec.Files() {
		if !seen[f.Service] {
			seen[f.Service] = true
			stop, start := restartCommands(f.Service)
			cmds = append(cmds, stop, start)
		}
	}
	for _, title := range []string{"attach", "detach"} {
		fmt.Fprintf(w, "# %s\n", title)
		for _, p := range o.rec.Ports {
			moved, err := p.MovedLine()
			if err != nil {
				return err
			}
			from, to := p.Line, moved
			if title == "detach" {
				from, to = moved, p.Line
			}
			fmt.Fprintf(w, "edit %s: the line %q becomes %q\n", quoteArg(p.File), from, to)
		}
		printCommands(w, title+": restart, then wait for the listener", cmds)
	}
	return nil
}
