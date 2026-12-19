package agent

import (
	"context"
	"regexp"
	"strconv"
	"strings"
	"time"

	cases "web-edge-agent/internal/case"
	"web-edge-agent/internal/checks"
	"web-edge-agent/internal/egress"
	"web-edge-agent/internal/execfeed"
	"web-edge-agent/internal/pack"
)

// The exec feed on Windows (SPEC.md sections 6.7 and 9). The feed is the
// Sysmon operational log, read through internal/execfeed: process creation
// (event 1), network connection (event 3) and file creation (event 11). The
// agent reads it with wevtutil and installs nothing. An event counts only
// when the process belongs to a unit of the signed unit map: the IIS
// application pool its token or its ancestry names, or the Windows service
// whose image the service manager reports. A unit that only a command line
// names is not acted on. An operator's remote PowerShell session belongs to
// no site unit and is no signal.
//
// Latency. The feed is polled on every pass of the agent (tickEvery, two
// seconds). A shell a site unit starts is therefore seen, and an armed
// hold_service or kill_child started, within one pass plus the time of the
// query and of the command: a few seconds, not zero. What stops the shell
// before it runs is the permission profile, which is applied in advance
// (applyProfiles) on Linux; Windows has no shell-deny profile (SPEC.md
// section 3).

const (
	// winUnitsEvery is how often the service images are read again.
	winUnitsEvery = 10 * time.Minute
	// maxSysmonQueries bounds the queries of one pass.
	maxSysmonQueries = 5
	sysmonCursor     = execfeed.SysmonChannel
)

// winFeed is the Sysmon reader and what it needs to place a process.
type winFeed struct {
	reader *execfeed.Sysmon
	// units maps the unit name the feed gives, in lower case, to the unit
	// of the pack's unit map.
	units map[string]string
	seq   uint64
	built time.Time
	// pools is the worker process table of one pass: process id to pool.
	pools map[int]string
	// ctx is the context of the pass in progress.
	ctx context.Context
}

var (
	binaryPathRE = regexp.MustCompile(`(?im)^\s*BINARY_PATH_NAME\s*:\s*(.+?)\s*$`)
	workerRE     = regexp.MustCompile(`(?m)^WP "([0-9]{1,10})" \(applicationPool:([^)\r\n]{1,64})\)\s*$`)
)

// serviceImage reads the program of a service from recorded "sc qc" output.
func serviceImage(out string) string {
	m := binaryPathRE.FindStringSubmatch(out)
	if m == nil {
		return ""
	}
	v := m[1]
	if strings.HasPrefix(v, `"`) {
		if end := strings.IndexByte(v[1:], '"'); end > 0 {
			return v[1 : end+1]
		}
		return ""
	}
	if i := strings.Index(strings.ToLower(v), ".exe"); i > 0 {
		return v[:i+4]
	}
	if f := strings.Fields(v); len(f) > 0 {
		return f[0]
	}
	return ""
}

func (a *Agent) appcmd() string { return appcmdPath(a.env) }

// appcmdPath is the IIS administration program.
func appcmdPath(e *Env) string {
	windir := e.getenv("windir")
	if windir == "" {
		windir = `C:\Windows`
	}
	return windir + `\System32\inetsrv\appcmd.exe`
}

// winUnits reads, for every unit of the unit map, the name the feed will
// give its processes. A unit the pack calls a pool is an application pool;
// one it calls a service is a Windows service; one it does not describe is
// tried as both. Every name asked of the service manager is a unit of the
// signed pack, passed as one argument.
func (a *Agent) winUnits(ctx context.Context, p *pack.Pack) (units, services map[string]string) {
	units, services = map[string]string{}, map[string]string{}
	for unit := range siteUnits(p) {
		name := strings.TrimSuffix(unit, ".service")
		kind := ""
		if kinds := p.Site.Allowlists[KeyHoldKind+unit]; len(kinds) == 1 {
			kind = kinds[0]
		}
		if kind != holdService {
			units[strings.ToLower(execfeed.AppPoolPrefix+name)] = unit
		}
		if kind == holdPool || !windowsNameRE.MatchString(name) {
			continue
		}
		out, err := a.env.Output(ctx, []string{"sc.exe", "qc", name})
		if err != nil {
			continue
		}
		if image := serviceImage(out); image != "" {
			services[image] = name
			units[strings.ToLower(name)] = unit
		}
	}
	return units, services
}

// poolOf returns the application pool of an IIS worker that started before
// the reader did, from the worker list of this pass.
func (a *Agent) poolOf(ctx context.Context, w *winFeed, pid int, image string) string {
	if !strings.EqualFold(execfeed.Base(image), "w3wp.exe") {
		return ""
	}
	if w.pools == nil {
		w.pools = map[int]string{}
		if out, err := a.env.Output(ctx, []string{a.appcmd(), "list", "wp"}); err == nil {
			for _, m := range workerRE.FindAllStringSubmatch(out, 512) {
				if n, err := strconv.Atoi(m[1]); err == nil && windowsNameRE.MatchString(m[2]) {
					w.pools[n] = m[2]
				}
			}
		}
	}
	if pool := w.pools[pid]; pool != "" {
		return execfeed.AppPoolPrefix + pool
	}
	return ""
}

// winReader returns the Sysmon reader, built on the first pass and given the
// service images again when the pack changes or they are old.
func (a *Agent) winReader(ctx context.Context, p *pack.Pack, now time.Time) *winFeed {
	w := a.sysmon
	if w == nil {
		w = &winFeed{reader: &execfeed.Sysmon{Windir: a.env.getenv("windir")}}
		w.reader.Run = func(ctx context.Context, argv []string) ([]byte, error) {
			out, err := a.env.Output(ctx, argv)
			return []byte(out), err
		}
		w.reader.OwnerOf = func(pid int, image string) string { return a.poolOf(w.ctx, w, pid, image) }
		if st := a.st.Feed; st.Started && st.Path == sysmonCursor {
			w.reader.Resume(st.Record)
		}
		a.sysmon = w
	}
	if w.units == nil || w.seq != p.Sequence || now.Sub(w.built) >= winUnitsEvery {
		w.units, w.reader.Services = a.winUnits(ctx, p)
		w.seq, w.built = p.Sequence, now
	}
	return w
}

// siteOfFile returns the site whose root holds a file the feed named. The
// comparison is the feed's own, so a Windows path is compared without
// regard to case.
func (a *Agent) siteOfFile(name string) (Site, bool) {
	var best Site
	found := false
	for _, s := range a.cfg.Sites {
		if s.Root != "" && execfeed.Under(s.Root, name) && len(s.Root) > len(best.Root) {
			best, found = s, true
		}
	}
	return best, found
}

// sysmonSignals turns one Sysmon event into the agent's signals.
func (a *Agent) sysmonSignals(p *pack.Pack, w *winFeed, cl *execfeed.Classifier, plan *egress.Plan, ev execfeed.Event, now time.Time) []Signal {
	unit, mapped := w.units[strings.ToLower(ev.Unit)]
	if !mapped || ev.Unit == "" {
		// Only a file name or a command line names a unit for this process.
		// What it would have raised there is one needs_help case that names
		// no unit, and no containment.
		if _, claimed := w.units[strings.ToLower(ev.Claim)]; claimed && ev.Unit == "" && ev.Claim != "" {
			as := ev
			as.Unit, as.Claim = ev.Claim, ""
			if len(a.sysmonSignals(p, w, cl, plan, as, now)) > 0 {
				a.unplaced("claim:"+strings.ToLower(ev.Claim), strings.ToLower(ev.Exe), "", reasonClaimedShell, now, now)
			}
		}
		return nil
	}
	at := ev.At
	if at.IsZero() {
		at = now
	}
	base := Signal{From: cases.SourceOS, At: at, PID: ev.PID, Unit: unit, Site: siteUnits(p)[unit]}
	switch ev.Kind {
	case execfeed.KindExec:
		if sig, ok := cl.Classify(ev); ok && sig.Kind == execfeed.SignalShell {
			if a.expectedShell(p, unit, &ev, true) {
				return nil
			}
			base.Kind, base.Rule, base.Image = SignalProcess, RuleShell, execfeed.Base(ev.Exe)
			base.Extended = extendedShell(p, unit, &ev, true)
			return []Signal{base}
		}
	case execfeed.KindConnect:
		if plan.Armed && plan.Denied(ev.Dest) {
			base.Kind, base.Rule, base.Dest = SignalConnection, egress.Rule, ev.Dest
			// The Windows deny is a firewall rule per application pool
			// identity and per service whose SID it can match, and
			// Windows Firewall does not filter loopback.
			pool := len(ev.Unit) > len(execfeed.AppPoolPrefix) && strings.EqualFold(ev.Unit[:len(execfeed.AppPoolPrefix)], execfeed.AppPoolPrefix)
			service := !pool && a.egressServices[strings.ToLower(ev.Unit)]
			base.NotRefused = !pool && !service || ev.Dest.Addr().IsLoopback()
			return []Signal{base}
		}
	case execfeed.KindFile:
		site, ok := a.siteOfFile(ev.Path)
		if !ok || !checks.IsScript(execfeed.Base(ev.Path)) {
			return nil
		}
		for _, dir := range p.Site.Allowlists[KeyUserStorage+site.Name] {
			if execfeed.Under(dir, ev.Path) {
				return nil
			}
		}
		base.Kind, base.Rule, base.Site, base.Path = SignalFile, RuleNewScript, site.Name, ev.Path
		return []Signal{base}
	}
	return nil
}

// pollSysmon reads what Sysmon logged since the last pass and runs each
// event's signals. The first pass of a new installation starts at the end of
// the log; after that the agent reads on from the record it stopped at, so
// what happened while it was down is still read.
func (a *Agent) pollSysmon(ctx context.Context, now time.Time) {
	p := a.store.Current()
	if p == nil {
		return
	}
	w := a.winReader(ctx, p, now)
	w.pools, w.ctx = nil, ctx
	plan, err := egress.FromPack(p)
	if err != nil {
		plan = egress.Plan{}
	}
	cl := &execfeed.Classifier{Baseline: map[string][]string{}}
	for feedName, unit := range w.units {
		cl.Units = append(cl.Units, execfeed.Unit{Name: feedName, Site: siteUnits(p)[unit], Product: unit})
		cl.Baseline[unit] = p.Site.Allowlists[KeyBaseline+unit]
	}
	sent := 0
	for query := 0; query < maxSysmonQueries; query++ {
		rep, err := w.reader.Poll(ctx, now)
		if err != nil || rep.Blind {
			// The scheduled check says the feed is missing; nothing here
			// claims a rule ran.
			return
		}
		if rep.Lost {
			a.logf("exec feed: the Sysmon log was cleared; events before the clear may not have been read")
		}
		if st := (feedState{Path: sysmonCursor, Record: w.reader.Cursor(), Started: true}); a.st.Feed != st {
			initial := !a.st.Feed.Started
			a.st.Feed = st
			if initial || rep.Lost {
				a.dirty = true
			} else {
				a.counted = true
			}
		}
		for _, ev := range rep.Events {
			for _, s := range a.sysmonSignals(p, w, cl, &plan, ev, now) {
				if sent++; sent > maxFeedSignals {
					a.logf("exec feed: more than %d signals in one pass, the rest were not acted on", maxFeedSignals)
					return
				}
				a.Signal(ctx, s, now)
			}
		}
		if !rep.More {
			return
		}
	}
}
