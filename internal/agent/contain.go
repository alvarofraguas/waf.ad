package agent

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"sort"
	"strconv"
	"strings"
	"time"

	"web-edge-agent/internal/attach"
	cases "web-edge-agent/internal/case"
	"web-edge-agent/internal/pack"
)

// Real-time containment (SPEC.md sections 7 and 9). The agent runs block_ip,
// quarantine, kill_child and hold_service by itself, at once, when two things
// hold: the signed pack arms that action for the rule, and the signal came
// from a source the trust table lets trigger it (cases.MayTrigger; today the
// operating system only). Text an attacker can write never reaches this
// file as anything but evidence: a signal is typed values the agent read
// from the operating system.
//
// Every action is built from operating-system values and typed pack fields
// as separate arguments, is recorded on its case, and has an undo the
// operator's button runs: unblock, restore the file, release the hold. A
// killed process cannot be put back; kill_child has none.

// Rule ids of the signals the agent reads from the operating system, and of
// the needs_help case of a spent block_ip budget. The operator arms an
// action for a rule under these ids in the site part of the pack.
const (
	RuleShell     = "unit.shell"
	RuleNewScript = "site.new-script"
	// RuleSecretRead: a site unit opened a key file or a system secret.
	RuleSecretRead  = "unit.secret-read"
	RuleBlockBudget = "block-ip.budget"
	// RuleBlockNotRun is the needs_help case of a rule for which the pack
	// arms block_ip but whose signal the trust table does not let trigger
	// it: the front door's own hits (SPEC.md section 5).
	RuleBlockNotRun = "block-ip.not-run"
)

// Pack keys of containment.
const (
	// ThresholdBlockPerHour is the most block_ip actions in one hour.
	ThresholdBlockPerHour = "block_ip_per_hour"
	// ThresholdBlockMax is the most addresses blocked at one time.
	ThresholdBlockMax = "block_ip_max"
	// KeyBaseline is the allowlist key prefix of a unit's baseline:
	// "baseline:<unit>" lists the programs that unit starts in normal use.
	KeyBaseline = "baseline:"
	// KeyUserStorage is the allowlist key prefix of a site's user storage:
	// "user-storage:<site>" lists directories exempt from the new-script
	// rule.
	KeyUserStorage = "user-storage:"
	// KeyShells is the allowlist key prefix of the command lines a unit
	// runs in its normal work: "shells:<unit>" lists their shapes
	// (pack.ShellShape).
	KeyShells = "shells:"
	// KeyReads is the allowlist key prefix of the watched files and
	// directories a unit reads in normal use: "reads:<unit>".
	KeyReads = "reads:"
	// KeyHoldKind is the allowlist key prefix that says, on Windows, what a
	// unit of the unit map is: "hold-kind:<unit>" holds "pool" (an IIS
	// application pool) or "service" (a Windows service).
	KeyHoldKind = "hold-kind:"
)

const (
	defaultBlockPerHour = 20
	defaultBlockMax     = 256
	// maxRecorded bounds the commands kept on one case.
	maxRecorded = 16
)

// SignalKind says what a signal names.
type SignalKind string

const (
	// SignalSource names a remote source address.
	SignalSource SignalKind = "source"
	// SignalProcess names a child process a site unit started off its
	// baseline.
	SignalProcess SignalKind = "process"
	// SignalFile names a new or changed script file under a site.
	SignalFile SignalKind = "file"
	// SignalConnection is a connection from a site unit to a destination the
	// egress plan denies.
	SignalConnection SignalKind = "connection"
	// SignalRead names a key file or a system secret a site unit opened.
	// NotRefused is false when the system refused the read.
	SignalRead SignalKind = "read"
)

// Signal is one typed observation. Every field is a value the agent read
// itself; none is text copied from a request or a log message.
type Signal struct {
	Kind SignalKind
	// From is where the signal came from. It decides, with the arming map,
	// the strongest action the signal may trigger.
	From cases.Source
	Rule string
	At   time.Time
	Site string
	// Unit is the service unit the operating system names as the owner.
	Unit string
	PID  int
	// Image is the file name of the program of a process signal, where the
	// feed gives it.
	Image string
	// Extended is true for a shell whose command line is one the pack
	// names for the unit with a request's own text added.
	Extended bool
	Path     string
	Addr     netip.Addr
	// Dest is the destination of a connection signal. NotRefused is true
	// when no deny was in force for the unit and destination: on Windows
	// the deny covers application pools only, and not loopback.
	Dest       netip.AddrPort
	NotRefused bool
	// Filed is true when the producer already opened the alert case.
	Filed bool
}

// containment is what an action changed, and what its undo needs.
type containment struct {
	// Commands are the programs the action ran, in order.
	Commands []string `json:"commands,omitempty"`

	// block_ip: the web port, the end of the block, whether the front door
	// also refuses the source, and whether the block was lifted.
	Port    uint16    `json:"port,omitempty"`
	Until   time.Time `json:"until,omitzero"`
	Door    bool      `json:"door,omitempty"`
	Removed bool      `json:"removed,omitempty"`

	// quarantine: where the file was, where it is, and what it was.
	Path     string `json:"path,omitempty"`
	Stored   string `json:"stored,omitempty"`
	SHA256   string `json:"sha256,omitempty"`
	Mode     uint32 `json:"mode,omitempty"`
	UID      int    `json:"uid,omitempty"`
	GID      int    `json:"gid,omitempty"`
	Size     int64  `json:"size,omitempty"`
	Restored bool   `json:"restored,omitempty"`
	// SD is, on Windows, the owner, group and access list the file had, as
	// SDDL: the held file is the agent's, and these come back on restore.
	SD string `json:"sd,omitempty"`

	// kill_child: the child the feed named, when, and what was killed.
	PID    int       `json:"pid,omitempty"`
	At     time.Time `json:"at,omitzero"`
	Killed []int     `json:"killed,omitempty"`
	// Ended is true for the case of processes that were ended as the first
	// answer to a shell, with hold_service armed (ladder.go).
	Ended bool `json:"ended,omitempty"`

	// hold_service: the unit, what kind of unit it is, when the hold began,
	// the armed releases seen false since then, and how it ended.
	HoldUnit string    `json:"hold_unit,omitempty"`
	HoldKind string    `json:"hold_kind,omitempty"`
	HeldAt   time.Time `json:"held_at,omitzero"`
	// RunningAt is when a held unit was first seen running again without a
	// release of the agent (startedOnHost).
	RunningAt   time.Time              `json:"running_at,omitzero"`
	Waiting     map[cases.Release]bool `json:"waiting,omitempty"`
	Released    string                 `json:"released,omitempty"`
	StartFailed bool                   `json:"start_failed,omitempty"`
	// A hold of kind "path" stops nothing: these are the pages the front
	// doors of these sites refuse while it stands.
	HoldPaths []string `json:"hold_paths,omitempty"`
	HoldSites []string `json:"hold_sites,omitempty"`
}

// block is one block_ip entry in force.
type block struct {
	CaseID uint64    `json:"case_id"`
	Site   string    `json:"site"`
	Addr   string    `json:"addr"`
	Port   uint16    `json:"port"`
	Until  time.Time `json:"until"`
}

// armed returns the action the pack arms for the signal's rule, when the
// signal's source may trigger it. Everything else is alert_only.
func (a *Agent) armed(s Signal) cases.Action {
	p := a.store.Current()
	if p == nil {
		return cases.AlertOnly
	}
	action, ok := p.Site.Arming[s.Rule]
	if !ok || !cases.MayTrigger(s.From, action) {
		return cases.AlertOnly
	}
	return action
}

// Signal takes one observation and runs the action the pack arms for it.
// With nothing armed it changes nothing on the host.
func (a *Agent) Signal(ctx context.Context, s Signal, now time.Time) {
	if !ruleRE.MatchString(s.Rule) {
		return
	}
	action := a.armed(s)
	switch s.Kind {
	case SignalSource:
		if action == cases.BlockIP {
			a.blockIP(ctx, s, now)
		} else if a.blockNotRun(s) {
			a.noteBlockNotRun(s, now)
		}
	case SignalProcess:
		// A shell of a site unit: what passed to the pages it is tied
		// to is recorded (misses.go).
		a.missProven(ctx, s, now)
		// One event opens one case. With hold_service armed the held case
		// (or the needs_help case of an owner that cannot be mapped) stands
		// for the shell; no alert case opens beside it.
		// The shell is contained first and the unit is stopped on evidence
		// of a breach (ladder.go).
		if action == cases.HoldService && a.shellHold(ctx, s, now) {
			return
		}
		// An off-baseline shell is a case from the first signal and stays
		// open until an operator acknowledges it (SPEC.md section 6.7).
		a.shellAlert(s, now)
		if action == cases.KillChild {
			a.watchChild(ctx, s, now)
		}
	case SignalFile:
		a.missProven(ctx, s, now)
		a.second(ctx, s, now)
		switch {
		case action == cases.Quarantine:
			a.quarantine(s, now)
		case action == cases.HoldService && a.hold(ctx, s, now):
		default:
			a.alertFile(s, now)
		}
	case SignalRead:
		if action == cases.HoldService && s.NotRefused && a.hold(ctx, s, now) {
			return
		}
		a.readAlert(s, now)
	case SignalConnection:
		a.second(ctx, s, now)
		// A connection the deny refused was contained by the deny. It
		// stops the unit by itself only where a shell alone does, or when
		// nothing refused it; beside a shell it is the second signal, and
		// second has stopped the unit.
		if action == cases.HoldService && (a.holdAlone() || s.NotRefused) && a.hold(ctx, s, now) {
			return
		}
		a.refused(s, now)
	}
}

// refused records a connection a site unit tried to a destination the egress
// deny covers. The deny was loaded when the pack was applied, so the attempt
// was already refused when the feed reported it: the case is contained, not
// open. Where no deny covers the unit (a Windows service, a loopback port on
// Windows) the connection was not refused and the case is an open alert.
// One case stands for a unit and a destination, however many attempts
// follow.
func (a *Agent) refused(s Signal, now time.Time) {
	if s.Filed || s.Unit == "" || !s.Dest.IsValid() {
		return
	}
	dst := netip.AddrPortFrom(s.Dest.Addr().Unmap().WithZone(""), s.Dest.Port())
	spec := cases.Spec{Key: s.Rule + "|" + s.Unit + "|" + dst.String(), Rule: s.Rule, Unit: s.Unit,
		Action: cases.BlockDestination, State: cases.Containing,
		Reason: "A site unit tried a destination the egress deny covers. The deny was in force and refused the connection."}
	if s.NotRefused {
		// Nothing refused it: the case says so and stays open.
		spec.Action, spec.State = cases.AlertOnly, cases.Open
		spec.Reason = "A site unit connected to a destination the egress plan denies. No deny is in force for this unit and destination on this platform; the connection was not refused."
	}
	c, created, err := a.book.OpenOnce(spec, now)
	if err != nil || !created {
		return
	}
	x := a.extra(c.ID)
	x.Site, x.Destination = s.Site, dst.String()
	if s.NotRefused {
		return
	}
	if _, err := a.book.Move(c.ID, cases.Contained, cases.CauseActionSucceeded, now); err != nil {
		a.logf("case %d: %v", c.ID, err)
	}
}

// shellAlert files one off-baseline shell nothing held: a new case, or one
// more of the open case that stands for its unit. A page that is driven to
// start a shell on every request is then one case with a count, and the
// operator hears of it again once per duplicate window, not once per shell.
func (a *Agent) shellAlert(s Signal, now time.Time) {
	if s.Filed {
		return
	}
	unit := s.Unit
	if unit == "" {
		unit = s.Site
	}
	key := "shell:" + unit + ":" + s.Rule
	if w, ok := a.st.Windows[key]; ok {
		if c, found := a.book.Get(w.CaseID); found && c.State == cases.Open {
			x := a.extra(c.ID)
			x.Count++
			x.LastAt = now
			if now.Before(w.Until) {
				a.counted = true
				return
			}
			a.st.Windows[key] = window{CaseID: c.ID, Until: now.Add(a.duplicateWindow())}
			x.Detail = strconv.FormatUint(x.Count, 10) + " shells from this unit since the case opened."
			x.Sent, a.dirty = "", true
			return
		}
	}
	c, err := a.book.Open(cases.Spec{Rule: s.Rule, Unit: unit, Action: cases.AlertOnly, State: cases.Open,
		Reason: "A site unit started a shell or a database client that is not on its baseline."}, now)
	if err != nil {
		a.logf("shell case not opened: %v", err)
		return
	}
	x := a.extra(c.ID)
	x.Site, x.Count, x.LastAt, x.Fold = s.Site, 1, now, key
	if a.st.Windows == nil {
		a.st.Windows = map[string]window{}
	}
	a.st.Windows[key] = window{CaseID: c.ID, Until: now.Add(a.duplicateWindow())}
}

// alert opens the one open case of a keyed signal.
func (a *Agent) alert(key string, s Signal, reason string, now time.Time) {
	if s.Filed {
		return
	}
	unit := s.Unit
	if unit == "" {
		unit = s.Site
	}
	c, created, err := a.book.OpenOnce(cases.Spec{Key: key, Rule: s.Rule, Unit: unit, Action: cases.AlertOnly,
		State: cases.Open, Reason: reason}, now)
	if err == nil && created {
		a.extra(c.ID).Site = s.Site
	}
}

// readAlert opens the case of a key file or a system secret a site unit
// opened. One case stands for a unit and a file for an hour, however many
// reads follow, so a loop of reads is one case and a later one is told
// again. The case names the file, never what is in it.
func (a *Agent) readAlert(s Signal, now time.Time) {
	if s.Filed || s.Unit == "" || s.Path == "" {
		return
	}
	reason := "A site unit read a key file or a system secret that its work does not need."
	if !s.NotRefused {
		reason = "A site unit tried to read a key file or a system secret. The system refused the read."
	}
	key := hashKey("secret-read", s.Unit+"\x00"+s.Path+"\x00"+strconv.FormatBool(s.NotRefused)+"\x00"+strconv.FormatInt(now.Unix()/3600, 10))
	c, created, err := a.book.OpenOnce(cases.Spec{Key: key, Rule: s.Rule, Unit: s.Unit, Action: cases.AlertOnly,
		State: cases.Open, Reason: reason}, now)
	if err == nil && created {
		x := a.extra(c.ID)
		x.Site, x.Path = s.Site, s.Path
	}
}

func (a *Agent) alertFile(s Signal, now time.Time) {
	a.alert(hashKey("new-file", s.Site+"\x00"+s.Path), s, "A new script file appeared under the site.", now)
}

// failed moves a case whose command failed to needs_help.
func (a *Agent) failed(c cases.Case, err error, now time.Time) {
	a.logf("case %d: %s did not finish: %v", c.ID, c.Action, err)
	if _, merr := a.book.Move(c.ID, cases.NeedsHelp, cases.CauseCommandFailed, now); merr != nil {
		a.logf("case %d: %v", c.ID, merr)
	}
	a.dirty = true
}

// runRecorded runs commands and records each on the case.
func (a *Agent) runRecorded(ctx context.Context, k *containment, cmds []attach.Command) error {
	for _, c := range cmds {
		if len(k.Commands) < maxRecorded {
			k.Commands = append(k.Commands, c.String())
		}
		if err := a.env.Runner.Run(ctx, c); err != nil && !c.MayFail {
			return fmt.Errorf("%s: %w", c.Argv[0], err)
		}
	}
	return nil
}

func threshold(p *pack.Pack, name string, fallback int) int {
	if v, ok := p.Site.Thresholds[name]; ok {
		return int(min(v, 1<<20))
	}
	return fallback
}

// protectedUnit reports a unit no web rule ever stops or kills in: sshd, the
// service manager, the agent and the front door (SPEC.md section 7).
func protectedUnit(unit string) bool {
	for _, prefix := range []string{"ssh", "wea-", "systemd-", "dbus", "init"} {
		if strings.HasPrefix(unit, prefix) {
			return true
		}
	}
	return false
}

// siteUnits returns the site of every unit in the pack's unit map, without
// the units no web rule touches. A unit in two sites belongs to the first
// by name.
func siteUnits(p *pack.Pack) map[string]string {
	out := map[string]string{}
	var sites []string
	for site := range p.Site.UnitMap {
		sites = append(sites, site)
	}
	sort.Strings(sites)
	for _, site := range sites {
		for _, u := range p.Site.UnitMap[site] {
			if _, ok := out[u]; !ok && !protectedUnit(u) {
				out[u] = site
			}
		}
	}
	return out
}

// ---- block_ip ---------------------------------------------------------------

// blockNotRun reports whether the pack arms block_ip for the signal's rule
// and the trust table does not let the signal's source trigger it, so the
// armed action does not run.
func (a *Agent) blockNotRun(s Signal) bool {
	p := a.store.Current()
	return p != nil && p.Site.Arming[s.Rule] == cases.BlockIP && !cases.MayTrigger(s.From, cases.BlockIP)
}

func blockNotRunKey(rule string) string { return "block-ip-not-run:" + rule }

// noteBlockNotRun holds one needs_help case per rule for an armed block_ip
// that a signal asked for and that did not run: the operator armed an action
// that this rule's signals can never trigger. The case ends by itself when a
// pack no longer arms block_ip for the rule.
func (a *Agent) noteBlockNotRun(s Signal, now time.Time) {
	from := "a source the trust table does not name"
	switch s.From {
	case cases.SourceFrontDoor:
		from = "the front door's hits"
	case cases.SourcePackPattern:
		from = "pack patterns matched at the front door"
	}
	a.needsHelp(a.condKey(blockNotRunKey(s.Rule)), RuleBlockNotRun, s.Site,
		"The pack arms block_ip for rule "+s.Rule+", but that rule's signals come from "+from+
			", which the trust table (SPEC.md section 5) does not let trigger a firewall block. No source was blocked for it. "+
			"The front door still refuses what its rules refuse. Arm reject or reject_auth for this rule, or arm block_ip only for a rule the operating system reports.", now)
}

// settleBlockNotRun ends the needs_help case of each rule the pack in force
// no longer arms block_ip for.
func (a *Agent) settleBlockNotRun(now time.Time) {
	holding := map[string]bool{}
	if p := a.store.Current(); p != nil {
		for rule, action := range p.Site.Arming {
			if action == cases.BlockIP {
				holding[a.condKey(blockNotRunKey(rule))] = true
			}
		}
	}
	a.settle(RuleBlockNotRun, holding, now)
}

func blockKey(site string, addr netip.Addr) string { return site + "|" + addr.String() }

// blockable reports whether addr may be dropped at the firewall: a real
// remote address that is on no trusted hop and no trusted network.
func blockable(p *pack.Pack, addr netip.Addr) bool {
	if !addr.IsValid() || addr.IsLoopback() || addr.IsUnspecified() || addr.IsMulticast() || addr.IsLinkLocalUnicast() {
		return false
	}
	for _, list := range [][]netip.Prefix{p.Site.TrustedHops, p.Site.TrustedNetworks} {
		for _, n := range list {
			if n.Contains(addr) {
				return false
			}
		}
	}
	return true
}

// blockIP drops one source on the site's web port for one hour: the
// firewall first, then the front door's own refusal. The budget of the pack
// bounds how many run in an hour and how many addresses are blocked at once;
// past it one needs_help case opens and nothing is added.
func (a *Agent) blockIP(ctx context.Context, s Signal, now time.Time) {
	p := a.store.Current()
	site, ok := a.site(s.Site)
	addr := s.Addr.Unmap().WithZone("")
	if p == nil || !ok || !blockable(p, addr) {
		return
	}
	a.noteWatchSource(addr, s.Rule, 1, true)
	key := blockKey(site.Name, addr)
	if b, ok := a.st.Blocks[key]; ok && now.Before(b.Until) {
		return
	}
	recent := a.st.BlockTimes[:0]
	for _, t := range a.st.BlockTimes {
		if now.Sub(t) < time.Hour {
			recent = append(recent, t)
		}
	}
	a.st.BlockTimes = recent
	active := 0
	for _, b := range a.st.Blocks {
		if now.Before(b.Until) {
			active++
		}
	}
	if len(recent) >= threshold(p, ThresholdBlockPerHour, defaultBlockPerHour) || active >= threshold(p, ThresholdBlockMax, defaultBlockMax) {
		a.needsHelp(fmt.Sprintf("block-budget:%s:%d", site.Name, now.Unix()/3600), RuleBlockBudget, site.Name,
			"The block_ip budget of the pack is spent. No further source is blocked until it frees.", now)
		return
	}
	length := time.Hour
	if entry, ok := cases.Lookup(cases.BlockIP); ok && entry.Duration > 0 {
		length = entry.Duration
	}
	c, err := a.book.Open(cases.Spec{Rule: s.Rule, Unit: site.Name, Action: cases.BlockIP, State: cases.Containing,
		Reason: "The pack arms block_ip for this rule. The source is dropped on the web port for one hour."}, now)
	if err != nil {
		a.logf("block_ip case not opened: %v", err)
		return
	}
	x := a.extra(c.ID)
	k := &containment{Port: site.Port, Until: now.Add(length)}
	x.Site, x.Source, x.Contain = site.Name, addr.String(), k
	cmds := BlockCommands(a.env.GOOS, addr, site.Port, length)
	if cmds == nil {
		a.failed(c, errors.New("no firewall on this platform"), now)
		return
	}
	if err := a.runRecorded(ctx, k, cmds); err != nil {
		a.failed(c, err, now)
		return
	}
	if a.env.Refuse != nil {
		if err := a.doorAnswered(site, a.env.Refuse(ctx, site, addr.String(), true)); err != nil {
			a.logf("case %d: the firewall drops the source; the front door was not told: %v", c.ID, err)
		} else {
			k.Door = true
		}
	}
	a.st.Blocks[key] = block{CaseID: c.ID, Site: site.Name, Addr: addr.String(), Port: site.Port, Until: k.Until}
	a.st.BlockTimes = append(a.st.BlockTimes, now)
	if _, err := a.book.Move(c.ID, cases.Contained, cases.CauseActionSucceeded, now); err != nil {
		a.logf("case %d: %v", c.ID, err)
	}
}

// lift removes one block from the firewall and the front door.
func (a *Agent) lift(ctx context.Context, b block, k *containment) error {
	addr, err := netip.ParseAddr(b.Addr)
	if err != nil {
		return errors.New("the block names no address")
	}
	cmds := UnblockCommands(a.env.GOOS, addr, b.Port)
	if k != nil {
		err = a.runRecorded(ctx, k, cmds)
	} else {
		err = a.run(ctx, cmds)
	}
	if err != nil {
		return err
	}
	if site, ok := a.site(b.Site); ok && a.env.Refuse != nil {
		if err := a.doorAnswered(site, a.env.Refuse(ctx, site, b.Addr, false)); err != nil {
			a.logf("block of %s lifted at the firewall; the front door was not told: %v", b.Addr, err)
		}
	}
	return nil
}

// unblock is the operator button that lifts a block_ip before its hour.
func (a *Agent) unblock(ctx context.Context, c cases.Case, now time.Time) error {
	x := a.extra(c.ID)
	k := x.Contain
	if k == nil || x.Source == "" {
		return errors.New("the case names no block")
	}
	if err := a.lift(ctx, block{Site: x.Site, Addr: x.Source, Port: k.Port}, k); err != nil {
		return err
	}
	k.Removed = true
	delete(a.st.Blocks, x.Site+"|"+x.Source)
	_, err := a.book.Move(c.ID, cases.Resolved, cases.CauseOperatorAcknowledged, now)
	return err
}

// endBlocks forgets the blocks whose hour ran out. On Linux the set element
// carries its own timeout; on Windows the agent removes the rule.
func (a *Agent) endBlocks(ctx context.Context, now time.Time) {
	for key, b := range a.st.Blocks {
		if now.Before(b.Until) {
			continue
		}
		if a.env.GOOS == "windows" {
			if err := a.lift(ctx, b, nil); err != nil {
				a.logf("expired block of %s not removed, trying again: %v", b.Addr, err)
				continue
			}
		}
		if x := a.extras[b.CaseID]; x != nil && x.Contain != nil {
			x.Contain.Removed = true
		}
		delete(a.st.Blocks, key)
		a.dirty = true
	}
}

// reapplyBlocks loads the blocks in force again with the time each has
// left. The table does not survive a reboot.
func (a *Agent) reapplyBlocks(ctx context.Context, now time.Time) {
	for _, b := range a.st.Blocks {
		addr, err := netip.ParseAddr(b.Addr)
		if left := b.Until.Sub(now); err == nil && left >= time.Second {
			if err := a.run(ctx, BlockCommands(a.env.GOOS, addr, b.Port, left)); err != nil {
				a.logf("block of %s not loaded again: %v", b.Addr, err)
			}
		}
	}
}

// ---- kill_child: the two-signal rule ----------------------------------------

func near(x, y time.Time) bool {
	d := x.Sub(y)
	return d <= cases.AttributionWindow && d >= -cases.AttributionWindow
}

// watchChild opens the watching case of an off-baseline child. kill_child
// waits for a second signal from the same unit inside the attribution
// window: a new file or a forbidden connection (SPEC.md section 7).
func (a *Agent) watchChild(ctx context.Context, s Signal, now time.Time) {
	c, created, err := a.book.OpenOnce(cases.Spec{Key: fmt.Sprintf("kill:%s:%d:%d", s.Unit, s.PID, s.At.Unix()),
		Rule: s.Rule, Unit: s.Unit, Action: cases.KillChild, State: cases.Watching,
		Reason: "An off-baseline child of a site unit, with a new file or a forbidden connection from the same unit inside the attribution window."}, now)
	if err != nil || !created {
		return
	}
	x := a.extra(c.ID)
	x.Site, x.Contain = s.Site, &containment{PID: s.PID, At: s.At}
	if t, ok := a.seconds[s.Unit]; ok && near(t, s.At) {
		a.kill(ctx, c, now)
	}
}

// ThresholdHoldSecond is the site threshold that says what hold_service
// does for a shell. 1, the default, contains the shell and stops the unit
// only on evidence of a breach (ladder.go). 0 stops the unit on the shell
// alone.
const ThresholdHoldSecond = "hold-second-signal"

// holdAlone reports whether a shell alone stops its unit.
func (a *Agent) holdAlone() bool {
	p := a.store.Current()
	return p == nil || threshold(p, ThresholdHoldSecond, 1) == 0
}

// second records a second signal of a unit and runs the kill_child cases of
// that unit that were waiting for it, and the hold a shell of that unit
// waits for.
func (a *Agent) second(ctx context.Context, s Signal, now time.Time) {
	if s.Unit == "" {
		return
	}
	if a.seconds == nil {
		a.seconds = map[string]time.Time{}
	}
	a.seconds[s.Unit] = s.At
	if shell, ok := a.holds[s.Unit]; ok {
		delete(a.holds, s.Unit)
		if near(shell.At, s.At) && a.armed(shell) == cases.HoldService {
			a.hold(ctx, shell, now)
		}
	}
	for _, c := range a.book.List() {
		x := a.extras[c.ID]
		if c.State == cases.Watching && c.Action == cases.KillChild && c.Unit == s.Unit && x != nil && x.Contain != nil && near(x.Contain.At, s.At) {
			a.kill(ctx, c, now)
		}
	}
}

// expireWatching closes, silently, the kill_child cases whose second signal
// did not arrive inside the attribution window (SPEC.md section 15).
func (a *Agent) expireWatching(now time.Time) {
	for _, c := range a.book.List() {
		if c.State != cases.Watching || c.Action != cases.KillChild {
			continue
		}
		if a.book.CloseSilently(c.ID, now) == nil {
			delete(a.extras, c.ID)
			a.dirty = true
		}
	}
	for unit, t := range a.seconds {
		if now.Sub(t) > time.Hour {
			delete(a.seconds, unit)
		}
	}
	for unit, shell := range a.holds {
		if now.Sub(shell.At) > cases.AttributionWindow {
			delete(a.holds, unit)
		}
	}
}
