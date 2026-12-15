package agent

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"

	"web-edge-agent/internal/attach"
	cases "web-edge-agent/internal/case"
	"web-edge-agent/internal/updates"
	"web-edge-agent/internal/updates/wua"
)

// Security updates of a Windows host (SPEC.md section 11.4). The source is
// Windows Update itself: the Windows Update Agent of the host, asked
// through its own interface (Microsoft.Update.Session) from PowerShell. It
// searches, downloads and installs from the update source the host is
// configured for, Microsoft Update or the organisation's own server. The
// agent downloads nothing, and changes neither the update policy of the
// host nor its update source.
//
// The case, its record, the thresholds, the buttons and the messages to the
// notifier are those of secupdates.go. What differs is here:
//
//   - the scan: the updates Windows offers that are not installed, of which
//     the security updates are kept (updates.ParseWindowsScan);
//   - the install: exactly the update ids of the case at their revisions,
//     after a check that Windows still offers each of them;
//   - the rollback: an uninstall of exactly those ids, where Windows says an
//     update can be uninstalled, and never a claim Windows did not record;
//   - the restart of the host: shutdown.exe, and the question whether one is
//     needed is put to Windows.
//
// The winget and update-package installs of winpatch.go are not changed.
//
// The command lines are those of internal/updates/wua: fixed scripts for
// Windows PowerShell that hold nothing of the host or the pack but the
// update ids and revisions of a job, each checked as a GUID and as digits.

var (
	errWinNotOffered = errors.New("Windows Update no longer offers every update of the set at its revision")
	errWinNoState    = errors.New("Windows Update did not say what is installed after the operation")
)

// winRemoved is the result of an uninstall that did not take every update
// out again.
type winRemoved struct {
	removed, total int
	cause          error
}

func (w *winRemoved) Error() string {
	text := fmt.Sprintf("Windows recorded the uninstall of %d of %d updates", w.removed, w.total)
	if w.cause != nil {
		text += ": " + w.cause.Error()
	}
	return text
}

// hostRebootArgv is the command that restarts this host.
func hostRebootArgv(e *Env) []string {
	if e.GOOS == "windows" {
		return wua.ShutdownArgv(system32(e, wua.Shutdown))
	}
	return rebootArgv
}

// winPowerShell is the full path of Windows PowerShell on this host.
func winPowerShell(e *Env) string { return system32(e, wua.PowerShell) }

// updatesHost reports whether the agent scans a host of that system for
// security updates.
func updatesHost(goos string) bool { return goos == "linux" || goos == "windows" }

// updatesFrom names what lists the pending updates of this host, for the
// text of a case.
func updatesFrom(e *Env) string {
	if e.GOOS == "windows" {
		return "Windows Update"
	}
	return "The host's package manager"
}

var bootNumberRE = regexp.MustCompile(`^[0-9]{6,20}$`)

// winBootID is bootID for a Windows host. A boot cannot change while the
// agent runs, so Windows is asked once and the answer is kept; an answer
// that could not be read is asked for again.
func winBootID(e *Env) string {
	if e.boot != "" || e.Output == nil {
		return e.boot
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	out, err := e.Output(ctx, wua.BootArgv(winPowerShell(e)))
	if id := strings.TrimSpace(out); err == nil && bootNumberRE.MatchString(id) {
		e.boot = id
	}
	return e.boot
}

// winRebootRequired asks Windows whether the host must restart to finish an
// update. No answer is taken as no.
func winRebootRequired(ctx context.Context, e *Env) bool {
	out, err := e.Output(ctx, wua.RestartArgv(winPowerShell(e)))
	return err == nil && strings.TrimSpace(out) == wua.RestartRequired
}

// scanWindows asks Windows Update for the pending security updates.
func scanWindows(ctx context.Context, e *Env) updateScan {
	s := updateScan{manager: updates.WUA, distro: updates.Windows}
	out, err := e.Output(ctx, wua.ScanArgv(winPowerShell(e)))
	if err != nil {
		s.err = fmt.Errorf("Windows Update: %w", err)
		return s
	}
	scan, err := updates.ParseWindowsScan(out)
	if err != nil {
		s.err = fmt.Errorf("Windows Update: %w", err)
		return s
	}
	s.set, s.reboot = scan.Packages(), scan.Reboot
	return s
}

// winExit reads the exit of the install or the uninstall script.
func winExit(err error) (reboot bool, _ error) {
	if err == nil {
		return false, nil
	}
	var exit exitCoder
	if !errors.As(err, &exit) {
		return false, err
	}
	switch exit.ExitCode() {
	case wua.ExitReboot:
		return true, nil
	case wua.ExitNotOffered:
		return false, errWinNotOffered
	case wua.ExitDownload:
		return false, fmt.Errorf("Windows Update did not download the updates: %w", err)
	case wua.ExitNone:
		return false, errors.New("Windows says none of the updates can be uninstalled")
	}
	return false, err
}

// changeWindows is one install or one uninstall of exactly the updates of
// the job. The exit of the script alone settles nothing: what counts is
// what Windows records afterwards.
func changeWindows(ctx context.Context, e *Env, job updateJob) updateDone {
	d := updateDone{caseID: job.caseID, rollback: job.rollback}
	targets, err := wua.Targets(job.versions)
	if err != nil {
		d.err = fmt.Errorf("%w: %v", errBadPackage, err)
		return d
	}
	ps := winPowerShell(e)
	argv, err := wua.InstallArgv(ps, targets)
	if job.rollback {
		argv, err = wua.UninstallArgv(ps, targets)
	}
	ask, askErr := wua.StateArgv(ps, targets)
	if err != nil || askErr != nil {
		d.err = errBadPackage
		return d
	}
	// From here the next scan says what is pending, whatever comes of it.
	d.ran = true
	reboot, runErr := winExit(e.Runner.Run(ctx, attach.Command{Argv: argv}))
	if runErr != nil && !job.rollback {
		d.err = runErr
		return d
	}
	var state updates.WindowsState
	out, err := e.Output(ctx, ask)
	if err == nil {
		state, err = updates.ParseWindowsState(out)
	}
	if err != nil {
		state, err = updates.WindowsState{}, fmt.Errorf("%w: %v", errWinNoState, err)
	}
	d.reboot = reboot || state.Reboot
	if job.rollback {
		removed := 0
		for _, t := range targets {
			if state.Uninstalled(t.ID) {
				removed++
			}
		}
		if removed != len(targets) {
			if runErr == nil {
				runErr = err
			}
			d.err = &winRemoved{removed: removed, total: len(targets), cause: runErr}
		}
		return d
	}
	if err != nil {
		d.err = err
		return d
	}
	d.prev = map[string]string{}
	for _, t := range targets {
		if !state.Installed(t.ID) {
			d.err = errNotUpgraded
			return d
		}
		// What was installed: the uninstall after a failing probe names
		// exactly these.
		d.prev[t.ID] = t.Revision
	}
	return d
}

// winRolledBack records the result of the uninstall after a failing health
// probe. It says that updates were uninstalled only for those Windows
// recorded as uninstalled.
func (a *Agent) winRolledBack(c cases.Case, x *extra, d updateDone, now time.Time) {
	rec := x.Updates
	const probe = "A health probe the notifier ran for the agent failed after the install of security updates. "
	restart := ""
	if d.reboot {
		restart = " Windows needs a restart of the host to finish."
	}
	var part *winRemoved
	switch {
	case d.err == nil:
		rec.Note = "A health probe failed after the install; the updates were uninstalled."
		a.updateHelp(keyUpdRolledBack, probe+"The updates were uninstalled through Windows Update; they are pending again and are not installed again without a tap."+restart, now)
	case errors.As(d.err, &part) && part.removed > 0:
		a.logf("case %d: the uninstall of the security updates did not finish: %v", c.ID, d.err)
		rec.Note = fmt.Sprintf("A health probe failed after the install; %d of the %d updates were uninstalled and the others stay installed.", part.removed, part.total)
		a.updateHelp(keyUpdRolledBack, probe+fmt.Sprintf("Windows uninstalled %d of the %d updates. The others cannot be uninstalled, or their uninstall failed: they stay installed.", part.removed, part.total)+restart, now)
	default:
		a.logf("case %d: the security updates were not uninstalled: %v", c.ID, d.err)
		rec.Note = "A health probe failed after the install and the updates could not be uninstalled. They stay installed."
		a.updateHelp(keyUpdRolledBack, probe+"The updates could not be uninstalled: Windows says they cannot be, or the uninstall failed. Nothing was rolled back and the updates stay installed."+restart, now)
	}
	a.describe(x)
}

// rollingBackText is what the case says while a rollback runs.
func rollingBackText(rec *updateRecord) string {
	if rec.Manager == updates.WUA {
		return "The updates are being uninstalled."
	}
	return "The previous versions are being installed again."
}
