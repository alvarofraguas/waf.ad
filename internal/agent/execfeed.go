package agent

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	cases "web-edge-agent/internal/case"
	"web-edge-agent/internal/checks"
	"web-edge-agent/internal/egress"
	"web-edge-agent/internal/execfeed"
	"web-edge-agent/internal/pack"
)

// The exec feed reader (SPEC.md sections 6.7 and 9). There is one path per
// operating system: this file on Linux, sysmonfeed.go on Windows. Both read
// through internal/execfeed, which holds the one parser of audit records and
// the one of Sysmon events. On Linux the feed is
// the log auditd already writes; the agent reads it and installs nothing.
// From each audit event it takes numbers and paths the kernel recorded: the
// process, its parent, the program, a created file, a destination address.
// The owner unit is then read from the live process table, never from the
// log. A line that is not an audit record is skipped: nothing in this file
// reads a word of a line as an instruction.
//
// Latency. The log is read on every pass of the agent (tickEvery, two
// seconds), and the last event of a pass may wait one more pass while its
// records are still being written (feedSettle). An armed hold_service or
// kill_child therefore starts a few seconds after the shell did, not before
// it. Prevention with no delay is the shell-deny permission profile, which
// applyProfiles writes in advance when the pack arms an action for the
// shell rule.

const (
	// maxFeedChunk bounds what one pass reads.
	maxFeedChunk = 1 << 20
	// maxFeedSignals bounds the signals of one pass.
	maxFeedSignals = 256
	// feedSettle is how long the last event of a chunk may still be growing.
	feedSettle = 2 * time.Second
)

const feedHeadSize = 512

// feedState is where the reader stopped.
type feedState struct {
	// Path is the audit log on Linux and the Sysmon channel on Windows.
	Path   string `json:"path,omitempty"`
	Offset int64  `json:"offset,omitempty"`
	// Record is the id of the last Sysmon event read.
	Record  uint64 `json:"record,omitempty"`
	Started bool   `json:"started,omitempty"`
	// Inode is the file's inode (Linux) or file index (Windows). Zero when
	// the platform does not expose one.
	Inode uint64 `json:"inode,omitempty"`
	// HeadHash is the SHA-256 of the first HeadLen bytes: feedHeadSize of
	// them, or all the bytes the file had when it was shorter. It detects a
	// rotation that reuses the inode. The same file is compared over the
	// same bytes, so a file that grew past its first bytes is not taken for
	// another one.
	HeadHash string `json:"head_hash,omitempty"`
	HeadLen  int    `json:"head_len,omitempty"`
}

// feedReader caches, for one pass, what several events ask for.
type feedReader struct {
	rows map[int]procRow
	// rowsErr is true when the process table could not be read.
	rowsErr bool
	// uids maps a user id to the site units that run a process as it.
	uids map[int][]string
	plan *egress.Plan
	// now is the time of the pass.
	now time.Time
	// classes classifies an exec against the unit map of this pass.
	classes *execfeed.Classifier
}

// auditReader is the one reader of audit records: internal/execfeed's. The
// agent keeps the cursor, in its state file, and hands the reader the bytes
// it read; the reader assembles the records into events.
func (a *Agent) auditReader() *execfeed.Audit {
	if a.audit == nil {
		a.audit = &execfeed.Audit{}
	}
	return a.audit
}

func inList(list []string, v string) bool {
	for _, x := range list {
		if x == v {
			return true
		}
	}
	return false
}

// psUIDArgv lists the user and the control group of every process.
var psUIDArgv = []string{"ps", "-e", "-o", "uid=,cgroup="}

// rows returns the process table of this pass.
func (a *Agent) rows(ctx context.Context) map[int]procRow {
	if a.feed.rows == nil {
		rows, err := a.processes(ctx)
		if err != nil {
			rows, a.feed.rowsErr = map[int]procRow{}, true
		}
		a.feed.rows = rows
	}
	return a.feed.rows
}

// owner returns the site unit that owns an event: the unit of the process,
// or of its parent when the process has already exited, as the process
// table lists them now.
func (a *Agent) owner(ctx context.Context, units map[string]string, ev *execfeed.Event) (string, bool) {
	rows := a.rows(ctx)
	for _, pid := range []int{ev.PID, ev.PPID} {
		if row, ok := rows[pid]; ok && row.unit != "" {
			_, mapped := units[row.unit]
			return row.unit, mapped
		}
	}
	return "", false
}

// orphan reports whether nothing is left to place an event by: its process
// is gone and so is the one that started it, which left it to process 1. A
// process a login session started is no orphan of a service: the kernel
// recorded who logged in.
func (a *Agent) orphan(ctx context.Context, ev *execfeed.Event) bool {
	rows := a.rows(ctx)
	if a.feed.rowsErr || ev.UID <= 0 || ev.AUID >= 0 || ev.PPID > 1 {
		return false
	}
	_, alive := rows[ev.PID]
	return !alive
}

// unitsOfUID returns the site units that run a process as uid now.
func (a *Agent) unitsOfUID(ctx context.Context, units map[string]string, uid int) []string {
	if a.feed.uids == nil {
		a.feed.uids = map[int][]string{}
		out, err := a.env.Output(ctx, psUIDArgv)
		if err != nil {
			return nil
		}
		for _, line := range strings.Split(out, "\n") {
			f := strings.Fields(line)
			if len(f) < 2 {
				continue
			}
			id, err := strconv.Atoi(f[0])
			unit := unitOfCgroup(f[1])
			if _, mapped := units[unit]; err != nil || !mapped || inList(a.feed.uids[id], unit) {
				continue
			}
			a.feed.uids[id] = append(a.feed.uids[id], unit)
		}
	}
	return a.feed.uids[uid]
}

// unplaced opens the one needs_help case, per program and day, of a shell
// that no unit can be named for. Nothing is held for it: a containment acts
// on a unit, and this event names none that the agent can stand behind. unit
// is only what the operator is told, and is empty when there is a doubt.
func (a *Agent) unplaced(what, exe, unit, reason string, at, now time.Time) {
	a.needsHelp(hashKey("shell-unplaced", fmt.Sprintf("%s\x00%s\x00%d", what, exe, at.Unix()/86400)), RuleShell, unit, reason, now)
}

const (
	reasonOrphanShell = "A shell, a tool or a database client was started under the account of a site unit by a process that had already exited. " +
		"It could not be placed in a unit, so nothing was held."
	reasonClaimedShell = "A program could be placed in a site unit only by a file name or a command line that it chose. " +
		"The unit was not taken from it, so nothing was held."
)

// classifier returns the shell classifier of this pass. The baseline is
// compared by full path here, so the classifier holds none.
func (a *Agent) classifier(units map[string]string) *execfeed.Classifier {
	if a.feed.classes == nil {
		cl := &execfeed.Classifier{}
		for unit, site := range units {
			cl.Units = append(cl.Units, execfeed.Unit{Name: unit, Site: site, Product: unit})
		}
		a.feed.classes = cl
	}
	return a.feed.classes
}

// signalsOf turns one audit event into signals.
func (a *Agent) signalsOf(ctx context.Context, p *pack.Pack, units map[string]string, ev *execfeed.Event) []Signal {
	if ev.PID <= 1 {
		return nil
	}
	base := Signal{From: cases.SourceOS, At: ev.At, PID: ev.PID}
	switch ev.Kind {
	case execfeed.KindExec:
		// A shell, an interpreter, a transfer tool or a database client
		// that a site unit starts off its baseline is the shell rule.
		if _, ok := execfeed.ClassOf(ev.Exe); !ok {
			return nil
		}
		unit, mapped := a.owner(ctx, units, ev)
		if unit == "" && a.orphan(ctx, ev) {
			// A double fork leaves the shell to process 1 with nothing to
			// place it by but its account.
			if of := a.unitsOfUID(ctx, units, ev.UID); len(of) > 0 {
				told := ""
				if len(of) == 1 {
					told = of[0]
				}
				a.unplaced("uid:"+strconv.Itoa(ev.UID), ev.Exe, told, reasonOrphanShell, ev.At, a.feed.now)
			}
			return nil
		}
		if !mapped || inList(p.Site.Allowlists[KeyBaseline+unit], ev.Exe) {
			return nil
		}
		placed := *ev
		placed.Unit = unit
		if sig, ok := a.classifier(units).Classify(placed); !ok || sig.Kind != execfeed.SignalShell {
			return nil
		}
		if a.expectedShell(p, unit, ev, false) {
			return nil
		}
		s := base
		s.Extended = extendedShell(p, unit, ev, false)
		s.Kind, s.Rule, s.Unit, s.Site = SignalProcess, RuleShell, unit, units[unit]
		return []Signal{s}
	case execfeed.KindFile:
		name := filepath.Clean(ev.Path)
		site, ok := a.siteOfPath(name)
		if !ok || !checks.IsScript(filepath.Base(name)) {
			return nil
		}
		for _, dir := range p.Site.Allowlists[KeyUserStorage+site.Name] {
			if filepath.IsAbs(dir) && within(dir, name) {
				return nil
			}
		}
		unit, mapped := a.owner(ctx, units, ev)
		if !mapped {
			return nil
		}
		s := base
		s.Kind, s.Rule, s.Unit, s.Site, s.Path = SignalFile, RuleNewScript, unit, site.Name, name
		return []Signal{s}
	case execfeed.KindRead:
		// The read rules log every account but root; only a site unit is
		// a case, and not for a file the pack says it reads.
		// The audit log is Linux's: its names are slash paths whatever
		// system reads them.
		name := path.Clean(ev.Path)
		unit, mapped := a.owner(ctx, units, ev)
		if !mapped || !path.IsAbs(name) {
			return nil
		}
		for _, allowed := range p.Site.Allowlists[KeyReads+unit] {
			allowed = path.Clean(allowed)
			if path.IsAbs(allowed) && (allowed == name || strings.HasPrefix(name, strings.TrimSuffix(allowed, "/")+"/")) {
				return nil
			}
		}
		s := base
		s.Kind, s.Rule, s.Unit, s.Site, s.Path, s.NotRefused = SignalRead, RuleSecretRead, unit, units[unit], name, !ev.Failed
		return []Signal{s}
	case execfeed.KindConnect:
		// A connection the deny refused did not succeed, and one that is
		// still being made has not succeeded yet: a connect counts either
		// way.
		if !ev.Dest.IsValid() {
			return nil
		}
		if a.feed.plan == nil {
			plan, err := egress.FromPack(p)
			if err != nil {
				plan = egress.Plan{}
			}
			a.feed.plan = &plan
		}
		if !a.feed.plan.Armed || !a.feed.plan.Denied(ev.Dest) {
			return nil
		}
		if unit, ok := a.owner(ctx, units, ev); ok {
			s := base
			s.Kind, s.Rule, s.Unit, s.Site, s.Dest = SignalConnection, egress.Rule, unit, units[unit], ev.Dest
			return []Signal{s}
		}
	}
	return nil
}

// pollFeed reads what the exec feed wrote since the last pass and runs each
// event's signals: the audit log on Linux, the Sysmon log on Windows.
func (a *Agent) pollFeed(ctx context.Context, now time.Time) {
	switch a.env.GOOS {
	case "linux":
		a.pollAuditLog(ctx, now)
	case "windows":
		a.pollSysmon(ctx, now)
	}
}

// feedHeadHash returns the SHA-256 hex of the first size bytes of f, and how
// many bytes that was when the file is shorter.
func feedHeadHash(f *os.File, size int) (string, int) {
	buf := make([]byte, size)
	n, _ := f.ReadAt(buf, 0)
	if n == 0 {
		return "", 0
	}
	h := sha256.Sum256(buf[:n])
	return hex.EncodeToString(h[:]), n
}

// feedRotated reports whether the file identity changed since the offset was
// saved: a different inode, or a different first-bytes hash when the inode
// is unavailable or the same (the inode may be reused after unlink+create).
// The hash is taken over the bytes the saved one covered. A state saved
// without that count is not compared by hash.
func feedRotated(st *feedState, info os.FileInfo, f *os.File) bool {
	ino := fileInode(info)
	if ino != 0 && st.Inode != 0 && ino != st.Inode {
		return true
	}
	if st.HeadHash == "" || st.HeadLen <= 0 {
		return false
	}
	hh, n := feedHeadHash(f, st.HeadLen)
	return n < st.HeadLen || hh != st.HeadHash
}

// feedIdentity records the current file's identity in the state.
func feedIdentity(st *feedState, info os.FileInfo, f *os.File) {
	st.Inode = fileInode(info)
	st.HeadHash, st.HeadLen = feedHeadHash(f, feedHeadSize)
}

// pollAuditLog is the Linux path. The first pass starts at the end of the
// log: what happened before the agent ran is not acted on.
func (a *Agent) pollAuditLog(ctx context.Context, now time.Time) {
	p := a.store.Current()
	if a.cfg.ExecFeed == "" || p == nil {
		return
	}
	f, err := os.Open(a.cfg.ExecFeed)
	if err != nil {
		return
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return
	}
	st := &a.st.Feed
	if !st.Started || st.Path != a.cfg.ExecFeed {
		*st = feedState{Path: a.cfg.ExecFeed, Offset: info.Size(), Started: true}
		feedIdentity(st, info, f)
		a.dirty = true
		return
	}

	rotated := feedRotated(st, info, f)
	if !rotated && info.Size() < st.Offset {
		rotated = true
	}

	if rotated {
		skipped := a.finishRotated(ctx, now, st)
		if skipped > 0 {
			a.logf("exec feed: rotation detected, %d bytes in the old file were not read", skipped)
			a.feedHealthCase(ctx, now, fmt.Sprintf("rotation: %d bytes skipped in the old file", skipped))
		}
		st.Offset = 0
		feedIdentity(st, info, f)
		a.dirty = true
	}

	if info.Size() == st.Offset {
		return
	}
	buf := make([]byte, min(info.Size()-st.Offset, maxFeedChunk))
	n, err := f.ReadAt(buf, st.Offset)
	if err != nil && err != io.EOF {
		return
	}
	full := n == maxFeedChunk
	rep, used := a.auditReader().Chunk(buf[:n], now, full)
	events := rep.Events
	if used == 0 && full {
		used = n // one line longer than a chunk is not an audit record
	}
	if used > 0 {
		st.Offset += int64(used)
		feedIdentity(st, info, f)
		a.counted = true
	}
	a.feed = feedReader{now: now}
	units := siteUnits(p)
	sent := 0
	for i := range events {
		for _, s := range a.signalsOf(ctx, p, units, &events[i]) {
			if sent++; sent > maxFeedSignals {
				a.logf("exec feed: more than %d signals in one pass, the rest were not acted on", maxFeedSignals)
				return
			}
			a.Signal(ctx, s, now)
		}
	}
}

// finishRotated reads the remainder of the rotated file (the old log
// renamed to .1) from the saved offset and processes its events. It
// returns the number of bytes that could not be read (skipped).
func (a *Agent) finishRotated(ctx context.Context, now time.Time, st *feedState) int64 {
	rotPath := st.Path + ".1"
	rf, err := os.Open(rotPath)
	if err != nil {
		return 0
	}
	defer rf.Close()
	rinfo, err := rf.Stat()
	if err != nil || rinfo.Size() <= st.Offset {
		return 0
	}
	remaining := rinfo.Size() - st.Offset
	buf := make([]byte, min(remaining, maxFeedChunk))
	n, err := rf.ReadAt(buf, st.Offset)
	if err != nil && err != io.EOF {
		return remaining
	}
	full := n == int(min(remaining, maxFeedChunk))
	rep, used := a.auditReader().Chunk(buf[:n], now, full)
	events := rep.Events
	if used == 0 && full {
		used = n
	}
	skipped := remaining - int64(used)
	if remaining > maxFeedChunk {
		skipped = remaining - int64(n)
	}
	p := a.store.Current()
	if p == nil {
		return max(skipped, 0)
	}
	a.feed = feedReader{now: now}
	units := siteUnits(p)
	for i := range events {
		for _, s := range a.signalsOf(ctx, p, units, &events[i]) {
			a.Signal(ctx, s, now)
		}
	}
	return max(skipped, 0)
}

// feedHealthCase opens a needs_help case for feed health when bytes are
// skipped during rotation.
func (a *Agent) feedHealthCase(_ context.Context, now time.Time, detail string) {
	a.needsHelp("feed_rotation_skipped", checks.RuleExecFeed, "", detail, now)
}

// expectedShell reports a program start that the pack names as part of the
// unit's normal work: its command line has the shape of an entry of
// "shells:<unit>". It raises no signal. The agent's log says so once an
// hour for a unit and an entry, with the number of starts, and never holds
// the command line.
func (a *Agent) expectedShell(p *pack.Pack, unit string, ev *execfeed.Event, fold bool) bool {
	list := p.Site.Allowlists[KeyShells+unit]
	if len(list) == 0 || ev.ArgvCut {
		return false
	}
	program := execfeed.Base(ev.Exe)
	for _, entry := range list {
		shape, err := pack.ParseShellShape(entry)
		if err != nil || !shape.Match(program, ev.Argv, fold) {
			continue
		}
		if a.expected == nil {
			a.expected = map[string]*expectedCount{}
		}
		at := ev.At
		if at.IsZero() {
			at = a.env.Now()
		}
		key := unit + "\x00" + entry
		c := a.expected[key]
		if c == nil {
			c = &expectedCount{}
			a.expected[key] = c
		}
		c.n++
		if at.Sub(c.told) >= time.Hour {
			a.logf("unit %s: %d program start(s) with the shape %q, which the pack names for it; no case", unit, c.n, entry)
			c.told, c.n = at, 0
		}
		return true
	}
	return false
}

// expectedCount counts the expected starts of one unit and entry since the
// log last said so.
type expectedCount struct {
	n    int
	told time.Time
}

// extendedShell reports a start that is a command the pack names for the
// unit with a request's own text added to it (pack.ShellShape.Extended).
func extendedShell(p *pack.Pack, unit string, ev *execfeed.Event, fold bool) bool {
	if ev.ArgvCut {
		return false
	}
	program := execfeed.Base(ev.Exe)
	for _, entry := range p.Site.Allowlists[KeyShells+unit] {
		if shape, err := pack.ParseShellShape(entry); err == nil && shape.Extended(program, ev.Argv, fold) {
			return true
		}
	}
	return false
}
