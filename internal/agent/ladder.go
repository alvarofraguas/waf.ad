package agent

import (
	"context"
	"encoding/csv"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	cases "web-edge-agent/internal/case"
)

// A shell from a site unit shows that a page ran a program. It does not
// show a breach: a page may do that in its normal work, and stopping the
// unit takes the whole site away. With hold_service armed for the shell rule
// the agent therefore answers in steps.
//
// The shell alone is contained. The process is ended, with everything it
// started. The pages that were sent command patterns before it are refused
// at the front door and looked at for a code fix (pagehold.go). The unit
// keeps running and serves every other page.
//
// The unit is stopped when a second fact says the shell was not the page's
// own work:
//
//   - the command line is one the pack names for the unit with a request's
//     own text added to it: a command was injected;
//   - a new script under the site, or a connection to a destination the
//     egress plan denies, from the same unit inside the attribution window;
//   - another shell after the pages were closed: there is a second way in;
//   - the process could not be ended.
//
// The site threshold "hold-second-signal" set to 0 stops the unit on the
// shell alone, as before.

// shellHold answers a shell of a unit whose pack arms hold_service. It
// reports whether a case stands for the shell; false leaves the shell to
// the alert case.
func (a *Agent) shellHold(ctx context.Context, s Signal, now time.Time) bool {
	if a.holdAlone() || s.Unit == "" {
		return a.holdPages(ctx, s, now) || a.hold(ctx, s, now)
	}
	if s.Extended {
		return a.hold(ctx, s, now)
	}
	if t, ok := a.seconds[s.Unit]; ok && near(t, s.At) {
		return a.hold(ctx, s, now)
	}
	if _, k, ok := a.pageHold(s.Unit); ok && s.At.Sub(k.HeldAt) > pageHoldGrace {
		return a.hold(ctx, s, now)
	}
	if a.endChild(ctx, s, now) {
		return a.hold(ctx, s, now)
	}
	// Kept for second: a new script or a denied connection of this unit
	// inside the attribution window stops the unit.
	if a.holds == nil {
		a.holds = map[string]Signal{}
	}
	a.holds[s.Unit] = s
	return a.holdPages(ctx, s, now)
}

// endedFor is how long one case counts the ended processes of a unit.
const endedFor = time.Hour

// endChild ends the process of a shell signal and everything it started.
// It reports true only when the process was found and could not be ended.
// A process that already exited, as a short command has by the time the
// feed is read, is nothing to end and opens no case.
func (a *Agent) endChild(ctx context.Context, s Signal, now time.Time) (failed bool) {
	p := a.store.Current()
	if p == nil || s.PID <= 1 {
		return false
	}
	var argv []string
	var tree []int
	var alive func() error
	switch a.env.GOOS {
	case "linux":
		var err error
		if tree, err = a.killPlan(ctx, p, s.Unit, s.PID); err != nil {
			if !errors.Is(err, errGone) {
				a.logf("unit %s: process %d was not ended: %v", s.Unit, s.PID, err)
			}
			return false
		}
		argv = []string{"kill", "-KILL"}
		for _, pid := range tree {
			argv = append(argv, strconv.Itoa(pid))
		}
		alive = func() error {
			after, err := a.processes(ctx)
			if err != nil {
				return err
			}
			for _, pid := range tree {
				if row, ok := after[pid]; ok && row.unit == s.Unit {
					return fmt.Errorf("process %d is still running", pid)
				}
			}
			return nil
		}
	case "windows":
		// The process id is checked against the program the feed named:
		// an id is used again once its process is gone.
		if s.Image == "" || s.PID <= 4 || s.PID == a.env.pid() || !a.winRunning(ctx, s.PID, s.Image) {
			return false
		}
		tree = []int{s.PID}
		argv = []string{system32(a.env, "taskkill.exe"), "/PID", strconv.Itoa(s.PID), "/T", "/F"}
		alive = func() error {
			if a.winRunning(ctx, s.PID, s.Image) {
				return fmt.Errorf("process %d is still running", s.PID)
			}
			return nil
		}
	default:
		return false
	}
	cmds := cmdList(argv)
	// The command reports a failure when a process exited by itself in the
	// meantime, so the process table decides.
	cmds[0].MayFail = true

	// One case counts the processes ended for a unit in an hour.
	for _, c := range a.book.List() {
		x := a.extras[c.ID]
		if c.State == cases.Contained && c.Action == cases.KillChild && c.Unit == s.Unit && x != nil && x.Contain != nil &&
			x.Contain.Ended && now.Sub(x.Contain.At) < endedFor {
			a.runRecorded(ctx, x.Contain, cmds)
			if err := alive(); err != nil {
				a.logf("unit %s: %v", s.Unit, err)
				return true
			}
			x.Count++
			x.LastAt, a.dirty = now, true
			return false
		}
	}
	c, err := a.book.Open(cases.Spec{Rule: s.Rule, Unit: s.Unit, Action: cases.KillChild, State: cases.Containing,
		Reason: "A site unit started a program that the pack does not name for it. The process was ended and the unit keeps running. The unit is stopped if a new script, a denied connection or another shell follows."}, now)
	if err != nil {
		a.logf("case not opened for an ended process: %v", err)
		return false
	}
	x := a.extra(c.ID)
	k := &containment{PID: s.PID, At: s.At, Ended: true}
	x.Site, x.Contain, x.Count = s.Site, k, 1
	a.runRecorded(ctx, k, cmds)
	if err := alive(); err != nil {
		a.failed(c, err, now)
		return true
	}
	k.Killed = tree
	if _, err := a.book.Move(c.ID, cases.Contained, cases.CauseActionSucceeded, now); err != nil {
		a.logf("case %d: %v", c.ID, err)
	}
	a.dirty = true
	return false
}

// winRunning reports whether the process with that id runs that program
// now, as tasklist names it.
func (a *Agent) winRunning(ctx context.Context, pid int, image string) bool {
	out, err := a.env.Output(ctx, []string{system32(a.env, "tasklist.exe"), "/FI", "PID eq " + strconv.Itoa(pid), "/FO", "CSV", "/NH"})
	if err != nil {
		return false
	}
	rows, err := csv.NewReader(strings.NewReader(out)).ReadAll()
	if err != nil {
		return false
	}
	for _, row := range rows {
		if len(row) >= 2 && strings.EqualFold(row[0], image) && strings.TrimSpace(row[1]) == strconv.Itoa(pid) {
			return true
		}
	}
	return false
}
