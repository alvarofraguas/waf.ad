package agent

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"
	"time"

	"web-edge-agent/internal/agent/wire"
	"web-edge-agent/internal/attach"
	cases "web-edge-agent/internal/case"
	"web-edge-agent/internal/pack"
	"web-edge-agent/internal/telegram"
	"web-edge-agent/internal/updates"
)

// Security updates from the package manager (SPEC.md section 11). On Linux
// the host's own package manager says which security updates are pending:
// apt-get's simulation of an upgrade, or dnf's advisory list. The agent
// keeps one patching case for the pending set and installs exactly the
// packages and versions the package manager listed, after a simulation that
// removes nothing, installs nothing new and changes nothing outside the
// set.
//
// Which CVE ids the set fixes, and whether any of them is known to be
// exploited, is asked of the notifier (wire.Advise): the agent makes no
// outbound call. The answer is data about the listed packages. It can make
// an install start sooner; it cannot add a package or a command.
//
// The package manager runs for longer than a pass of the agent may take, so
// a scan, an install and a rollback run beside the pass, and their results
// are collected on a later one. Such a job reads and changes the host only
// through the Env and holds no state of the agent.
//
// On a Windows host the same case is kept from what Windows Update lists:
// winupdates.go has what differs there.

// RuleUpdates is the rule of the one case that names the pending security
// updates of the host, and of the needs_help cases about them.
const RuleUpdates = "version.security-updates"

// The pack thresholds of the security updates.
const (
	// ThresholdSecurityUpdates: 0 turns the scan off, 1 (the default) turns
	// it on, 2 also starts the install of a set that holds an exploited CVE
	// without a tap.
	ThresholdSecurityUpdates = "security-updates"
	// ThresholdRebootPreapproved: 1 lets the agent restart the host to
	// finish security updates without a tap. The default is 0.
	ThresholdRebootPreapproved = "reboot-preapproved"
	// ThresholdRebootWindowStart and ThresholdRebootWindowHours name the
	// hours of the day, in the host's local time, in which a pre-approved
	// restart for a set with no exploited CVE may run. The defaults are 3
	// and 2: from 03:00 to 05:00.
	ThresholdRebootWindowStart = "reboot-window-start-hour"
	ThresholdRebootWindowHours = "reboot-window-hours"
)

const (
	// updatesEvery is the least time between two scans, updatesFirst the
	// wait before the first one after the agent started, and updatesRetry
	// the wait after a scan the package manager did not answer.
	updatesEvery = 6 * time.Hour
	updatesFirst = 2 * time.Minute
	updatesRetry = time.Hour
	// refreshTime bounds the refresh of the package lists.
	refreshTime = 5 * time.Minute
	// updatesRelist is the least time between two listings that a moved
	// set asked for.
	updatesRelist = time.Hour
	// adviseWait is how long the answer to an advise request is waited
	// for. After it the set is taken as not checked.
	adviseWait = 6 * time.Minute
	// updateProbeWait is how long the answer to the health probes is
	// waited for.
	updateProbeWait = 2 * time.Minute
	// rebootNoticeWait is how long a restart waits for its notice to reach
	// the operator, rebootGrace how long the host may take to go down, and
	// rebootEvery the least time between two restarts the agent starts by
	// itself.
	rebootNoticeWait = time.Minute
	rebootGrace      = 15 * time.Minute
	rebootEvery      = 20 * time.Hour
	// bootedWait is how long the health probes after a restart wait for a
	// notifier.
	bootedWait = 5 * time.Minute
	// maxRestarts bounds the units restarted after one install.
	maxRestarts = 64
)

// The keys of the cases. The patching case and each needs_help condition
// carry the count of how often they ended (condKey).
const (
	keyUpdates       = "security-updates"
	keyUpdSimulation = "security-updates-simulation"
	keyUpdFailed     = "security-updates-failed"
	keyUpdRolledBack = "security-updates-rolled-back"
	keyUpdReboot     = "security-updates-reboot"
)

// updatesItem is the item the install button of the case names. The
// packages themselves are in the case detail.
const updatesItem = "security updates"

// The stages of the case. The list is closed.
const (
	updPending     = "pending"      // the set is listed; an install waits for its start
	updInstalling  = "installing"   // the install runs beside the pass
	updProbing     = "probing"      // installed; the health probes are asked
	updReboot      = "reboot"       // the host needs a restart
	updRebooting   = "rebooting"    // the restart was announced or started
	updBooted      = "booted"       // the host is back; the health probes are asked
	updRollingBack = "rolling_back" // the previous versions are installed again
	updAttention   = "attention"    // ended badly; waits for the operator
)

// updateRecord is what the agent keeps beside the security-updates case.
type updateRecord struct {
	Stage   string `json:"stage"`
	Manager string `json:"manager,omitempty"`
	// Distro and Release name the security data of the distribution
	// (Debian or Ubuntu and the release codename). Empty for dnf.
	Distro  string `json:"distro,omitempty"`
	Release string `json:"release,omitempty"`
	// Relist is set while a set that had moved waits to be listed again;
	// nothing is installed from it meanwhile.
	Relist bool `json:"relist,omitempty"`
	// Packages is the pending set as the package manager listed it.
	Packages []updates.Package `json:"packages,omitempty"`
	// KeptBack counts the packages the package manager would not upgrade
	// without installing a new one.
	KeptBack int `json:"kept_back,omitempty"`
	// OwnCVEs is true when the package manager gave the CVE ids itself.
	OwnCVEs bool `json:"own_cves,omitempty"`
	// SetAt is when this set was first listed.
	SetAt time.Time `json:"set_at,omitzero"`

	// AdviseID is the advise request in flight. Advised is true once the
	// request was answered or given up; Checked says the exploited check
	// ran for every package, Unlooked counts the packages it did not run
	// for, and Exploited holds the known exploited CVE ids of the set.
	AdviseID  uint64    `json:"advise_id,omitempty"`
	AdviseAt  time.Time `json:"advise_at,omitzero"`
	Advised   bool      `json:"advised,omitempty"`
	Checked   bool      `json:"checked,omitempty"`
	Unlooked  int       `json:"unlooked,omitempty"`
	KEVAt     time.Time `json:"kev_at,omitzero"`
	Exploited []string  `json:"exploited,omitempty"`

	// Auto is true when the install started without a tap. Failed is true
	// when an install of this set was refused or failed: it is not started
	// again without a tap.
	Auto   bool `json:"auto,omitempty"`
	Failed bool `json:"failed,omitempty"`
	// Prev holds the version each package had before the install.
	Prev map[string]string `json:"prev,omitempty"`
	// Restarted are the units restarted after the install, and Skipped
	// counts those that still run the old code and were left alone.
	Restarted []string `json:"restarted,omitempty"`
	Skipped   int      `json:"skipped,omitempty"`
	// NeedsReboot is true when the host must restart to finish.
	NeedsReboot bool `json:"needs_reboot,omitempty"`

	// ProbeID is the health probe in flight, ProbeN the addresses asked.
	ProbeID uint64    `json:"probe_id,omitempty"`
	ProbeAt time.Time `json:"probe_at,omitzero"`
	ProbeN  int       `json:"probe_n,omitempty"`

	// Boot is the boot id of the host when the restart became pending.
	// RebootAt is when the restart was announced, RebootRun whether its
	// command ran, and BootedAt when the agent saw the next boot.
	Boot      string    `json:"boot,omitempty"`
	RebootAt  time.Time `json:"reboot_at,omitzero"`
	RebootRun bool      `json:"reboot_run,omitempty"`
	BootedAt  time.Time `json:"booted_at,omitzero"`
	// Note is a fixed sentence the case detail ends with.
	Note string `json:"note,omitempty"`
}

// updateHost is what the agent keeps about security updates for the host
// as a whole.
type updateHost struct {
	// RebootAt is when the agent last restarted the host.
	RebootAt time.Time `json:"reboot_at,omitzero"`
	// Failed is the set (updates.Key) whose install was rolled back. The
	// same set is not installed again without a tap.
	Failed string `json:"failed,omitempty"`
}

// updateScan is what one scan of the host found.
type updateScan struct {
	manager, distro, release string
	set                      []updates.Package
	kept                     []string
	ownCVEs                  bool
	reboot                   bool
	// refresh is why the package lists could not be refreshed; the scan
	// goes on with the lists the host has.
	refresh error
	err     error
}

// updateDone is the result of one install or rollback.
type updateDone struct {
	caseID    uint64
	rollback  bool
	prev      map[string]string
	restarted []string
	skipped   int
	reboot    bool
	// ran is true once the command that changes packages was started.
	ran bool
	err error
}

// updateResults is where a job that ran beside the pass leaves its result
// for the agent's own goroutine.
type updateResults struct {
	mu    sync.Mutex
	scans []updateScan
	done  []updateDone
}

func (r *updateResults) scanned(s updateScan) {
	r.mu.Lock()
	r.scans = append(r.scans, s)
	r.mu.Unlock()
}

func (r *updateResults) finished(d updateDone) {
	r.mu.Lock()
	r.done = append(r.done, d)
	r.mu.Unlock()
}

func (r *updateResults) take() ([]updateScan, []updateDone) {
	r.mu.Lock()
	defer r.mu.Unlock()
	scans, done := r.scans, r.done
	r.scans, r.done = nil, nil
	return scans, done
}

var (
	errNoManager   = errors.New("the host's distribution has no package manager the agent asks")
	errRefusedPlan = errors.New("the simulation of the security updates was not accepted")
	errBadPackage  = errors.New("a package name or version holds a character its package manager does not use")
	errNotUpgraded = errors.New("a listed version is not installed after the install")
	errStaleSet    = errors.New("the pending security updates changed since they were listed")
)

// ---- command lines ----------------------------------------------------------

// Every command line below is a fixed template. The only parts that vary
// are package names and versions the package manager itself printed, each
// checked by updates.ValidName and updates.ValidVersion before it is used,
// and each one argument.

var (
	aptRefreshArgv = []string{"apt-get", "-q", "update"}
	aptUpgradeArgv = []string{"env", "LC_ALL=C", "apt-get", "-s", "upgrade"}
	// aptUpgradeNewArgv also takes the upgrades that bring a new package (a
	// kernel). apt-get never removes a package for it.
	aptUpgradeNewArgv = []string{"env", "LC_ALL=C", "apt-get", "-s", "upgrade", "--with-new-pkgs"}
	dpkgSourcesArgv   = []string{"dpkg-query", "-W", "-f=${Package} ${source:Package} ${Version}\n"}
	dnfCVEArgv        = []string{"dnf", "-q", "updateinfo", "list", "--updates", "--security", "--with-cve"}
	needrestartArgv   = []string{"needrestart", "-b"}
	dnfRebootArgv     = []string{"needs-restarting", "-r"}
	dnfServicesArgv   = []string{"needs-restarting", "-s"}
	rebootArgv        = []string{"systemctl", "reboot"}
)

// dnfPlanArgv is "dnf upgrade --security" for every pending security
// update, as a simulation or for real. Weak dependencies are left out: they
// are packages no update needs.
func dnfPlanArgv(simulate bool) []string {
	argv := []string{"env", "LC_ALL=C", "dnf", "upgrade", "--security", "--setopt=install_weak_deps=False"}
	if simulate {
		return append(argv, "--assumeno")
	}
	return append(argv, "-y")
}

func dpkgVersionsArgv(names []string) []string {
	return append([]string{"dpkg-query", "-W", "-f=${binary:Package} ${Version}\n"}, names...)
}

func rpmVersionsArgv(names []string) []string {
	return append([]string{"rpm", "-q", "--qf", "%{NAME}.%{ARCH} %{EPOCHNUM}:%{VERSION}-%{RELEASE}\n"}, names...)
}

// updateTargets returns the arguments that name each package at one exact
// version: "name=version" for apt, the full build name for dnf.
func updateTargets(manager string, versions map[string]string) ([]string, error) {
	names := make([]string, 0, len(versions))
	for name := range versions {
		names = append(names, name)
	}
	sort.Strings(names)
	targets := make([]string, 0, len(names))
	for _, name := range names {
		version := versions[name]
		if !updates.ValidName(manager, name) || !updates.ValidVersion(manager, version) {
			return nil, errBadPackage
		}
		switch manager {
		case updates.Apt:
			targets = append(targets, name+"="+version)
		case updates.Dnf:
			nevra, ok := updates.NEVRA(name, version)
			if !ok {
				return nil, errBadPackage
			}
			targets = append(targets, nevra)
		case updates.WUA:
			targets = append(targets, name)
		default:
			return nil, errNoManager
		}
	}
	if len(targets) == 0 || len(targets) > updates.MaxPackages {
		return nil, errBadPackage
	}
	return targets, nil
}

// A package manager's install runs the scripts of the packages, and a script
// may write where the agent's own service may not: a kernel package makes a
// directory for its modules, another sets a kernel parameter. So the install
// and the rollback run in a transient unit of their own, which has none of
// the limits of the agent's unit. systemd-run waits for it, hands its output
// through and returns its exit status. The simulations change nothing and
// stay in the agent's unit.
var underSystemd = func() bool {
	if runtime.GOOS != "linux" || os.Getenv("INVOCATION_ID") == "" {
		return false
	}
	_, err := exec.LookPath("systemd-run")
	return err == nil
}

func ownUnit(argv []string) []string {
	if !underSystemd() {
		return argv
	}
	return append([]string{"systemd-run", "--quiet", "--wait", "--collect", "--pipe", "--service-type=exec", "--"}, argv...)
}

// updateArgv is the install of the listed packages at the listed versions,
// or its simulation. A rollback is the same for the previous versions.
func updateArgv(manager string, targets []string, rollback, simulate, fresh bool) []string {
	var argv []string
	switch {
	case manager == updates.Dnf && !rollback:
		// dnf chooses the builds: the simulation is held to the set of
		// the case, package by package, before the same command runs.
		return dnfPlanArgv(simulate)
	case manager == updates.Dnf:
		argv = []string{"dnf", "downgrade"}
		if simulate {
			argv = append(argv, "--assumeno")
		} else {
			argv = append(argv, "-y")
		}
	default:
		// The simulation is read in the C locale. The install answers no
		// question and leaves the restart of services to the agent.
		argv = []string{"env", "LC_ALL=C", "apt-get", "install"}
		if !simulate {
			argv = []string{"env", "DEBIAN_FRONTEND=noninteractive", "NEEDRESTART_SUSPEND=1", "apt-get", "install"}
		}
		switch {
		case rollback:
			argv = append(argv, "--allow-downgrades")
		case !fresh:
			// With a package that comes new in the set, the exact names
			// and versions and the check of the simulation bound the
			// install instead.
			argv = append(argv, "--only-upgrade")
		}
		argv = append(argv, "--no-install-recommends", "-o", "Dpkg::Options::=--force-confold")
		if simulate {
			argv = append(argv, "-s")
		} else {
			argv = append(argv, "-y")
		}
	}
	return append(argv, targets...)
}

// ---- the jobs ---------------------------------------------------------------

func readHostFile(e *Env, name string) string {
	data, err := os.ReadFile(filepath.Join(e.root(), filepath.FromSlash(name)))
	if err != nil || len(data) > 64<<10 {
		return ""
	}
	return string(data)
}

// bootID is the id the kernel gives each boot.
func bootID(e *Env) string {
	if e.GOOS == "windows" {
		return winBootID(e)
	}
	id := strings.TrimSpace(readHostFile(e, "proc/sys/kernel/random/boot_id"))
	if len(id) > 64 || strings.ContainsAny(id, " \t\n") {
		return ""
	}
	return id
}

// rebootRequired reports whether the host says it must restart to finish
// an update: the marker file of Debian and Ubuntu, or the answer of
// needs-restarting where dnf is the package manager.
func rebootRequired(ctx context.Context, e *Env, manager string) bool {
	if manager == updates.WUA {
		return winRebootRequired(ctx, e)
	}
	if manager == updates.Dnf {
		out, _ := e.Output(ctx, dnfRebootArgv)
		reboot, _ := updates.NeedsRestartingReboot(out)
		return reboot
	}
	if _, err := os.Stat(filepath.Join(e.root(), "run", "reboot-required")); err == nil {
		return true
	}
	return newerKernel(e)
}

// newerKernel reports a kernel installed under /boot that is newer than the
// one that runs. A host says a restart is required through a file only when
// a tool for it is installed; the kernels themselves are always there.
func newerKernel(e *Env) bool {
	running := strings.TrimSpace(readHostFile(e, "proc/sys/kernel/osrelease"))
	if !updates.ValidVersion(updates.Apt, running) {
		return false
	}
	entries, err := os.ReadDir(filepath.Join(e.root(), "boot"))
	if err != nil {
		return false
	}
	for _, entry := range entries {
		version, ok := strings.CutPrefix(entry.Name(), "vmlinuz-")
		if !ok || !entry.Type().IsRegular() || !updates.ValidVersion(updates.Apt, version) {
			continue
		}
		if updates.DebCompare(version, running) > 0 {
			return true
		}
	}
	return false
}

// scanHost asks the package manager for the pending security updates.
func scanHost(ctx context.Context, e *Env) updateScan {
	if e.GOOS == "windows" {
		return scanWindows(ctx, e)
	}
	var s updateScan
	s.manager, s.distro, s.release = updates.Host(readHostFile(e, "etc/os-release"))
	switch s.manager {
	case updates.Apt:
		refresh, cancel := context.WithTimeout(ctx, refreshTime)
		_, s.refresh = e.Output(refresh, aptRefreshArgv)
		cancel()
		out, err := e.Output(ctx, aptUpgradeArgv)
		if err != nil {
			s.err = fmt.Errorf("apt-get: %w", err)
			return s
		}
		s.set, s.kept = updates.AptSecurity(out), updates.AptKeptBack(out)
		if len(s.kept) > 0 {
			// Some upgrades bring a new package. They are taken when every
			// new package comes from a security archive.
			if more, err := e.Output(ctx, aptUpgradeNewArgv); err == nil {
				if set, ok := updates.AptSecurityNew(more); ok {
					s.set, s.kept = set, updates.AptKeptBack(more)
				}
			}
		}
		if len(s.set) > 0 {
			if out, err := e.Output(ctx, dpkgSourcesArgv); err == nil {
				s.set = updates.WithSources(s.set, updates.AptSources(out))
			}
		}
	case updates.Dnf:
		// The set is what dnf itself would do for "upgrade --security":
		// the builds its repositories hold now. An advisory can name a
		// build the repository has since replaced, so the advisory list
		// gives the CVE ids and not the versions. dnf ends a simulation
		// with a non-zero status; what it printed is what is read.
		out, _ := e.Output(ctx, dnfPlanArgv(true))
		if !updates.DnfAnswered(out) {
			s.err = errors.New("dnf: the simulation of the security updates gave no answer")
			return s
		}
		plan := updates.DnfPlan(out)
		if len(plan.Unknown) > 0 {
			s.err = fmt.Errorf("dnf: %w", updates.ErrUnknown)
			return s
		}
		cves := map[string][]string{}
		if out, err := e.Output(ctx, dnfCVEArgv); err == nil {
			s.ownCVEs = true
			for _, p := range updates.DnfSecurity(out) {
				cves[p.Name] = p.CVEs
			}
		}
		var names []string
		for _, c := range plan.Changed {
			names = append(names, c.Name)
		}
		installed := map[string]string{}
		if len(names) > 0 {
			// rpm exits non-zero when one name is not installed; what it
			// printed for the others is still read.
			out, _ := e.Output(ctx, rpmVersionsArgv(names))
			installed = updates.DnfInstalled(out)
		}
		for _, c := range plan.Changed {
			if !updates.ValidName(updates.Dnf, c.Name) || !updates.ValidVersion(updates.Dnf, c.To) || installed[c.Name] == "" {
				s.kept = append(s.kept, c.Name)
				continue
			}
			s.set = append(s.set, updates.Package{Name: c.Name, Installed: installed[c.Name], Candidate: c.To, CVEs: updates.AddCVEs(nil, cves[c.Name]...)})
		}
		// A build that comes beside the installed ones (a kernel) and a
		// package an update needs are in the set as new.
		for _, c := range plan.Installed {
			if !updates.ValidName(updates.Dnf, c.Name) || !updates.ValidVersion(updates.Dnf, c.To) {
				s.kept = append(s.kept, c.Name)
				continue
			}
			s.set = append(s.set, updates.Package{Name: c.Name, Candidate: c.To, CVEs: updates.AddCVEs(nil, cves[c.Name]...)})
		}
		s.set = updates.Bounded(s.set)
	default:
		s.err = errNoManager
		return s
	}
	s.reboot = rebootRequired(ctx, e, s.manager)
	return s
}

// installedVersions asks the package database for the version of each
// named package.
func installedVersions(ctx context.Context, e *Env, manager string, names []string) map[string]string {
	if manager == updates.Dnf {
		out, _ := e.Output(ctx, rpmVersionsArgv(names))
		return updates.DnfInstalled(out)
	}
	out, _ := e.Output(ctx, dpkgVersionsArgv(names))
	return updates.AptInstalled(out)
}

// keptRunning are units a restart of which ends logins or the network of
// the host. Like the protected units they are never restarted here; the
// restart of the host is what renews them.
var keptRunning = []string{"user@", "getty@", "serial-getty@", "networking", "NetworkManager", "network-manager", "emergency", "rescue"}

// restartable reports whether a unit may be restarted after an install.
func restartable(unit string, held map[string]bool) bool {
	if !unitRE.MatchString(unit) || protectedUnit(unit) || held[unit] {
		return false
	}
	for _, prefix := range keptRunning {
		if strings.HasPrefix(unit, prefix) {
			return false
		}
	}
	return true
}

// updateJob is what an install or a rollback is given: values, no state of
// the agent.
type updateJob struct {
	caseID   uint64
	manager  string
	versions map[string]string
	// fresh are the packages of versions that are not installed yet.
	fresh    map[string]bool
	rollback bool
	// siteUnits are the units of the pack's unit map: what is restarted
	// when the host has no tool that says which services run old code.
	siteUnits []string
	// units, when set, are the units to restart (a rollback restarts what
	// the install restarted).
	units []string
	// held are the units a hold_service keeps stopped.
	held map[string]bool
}

// changePackages is one install or rollback, from its simulation to the
// restart of services. The simulation must remove nothing, install nothing
// new, and change only the listed packages to the listed versions;
// otherwise nothing is run.
func changePackages(ctx context.Context, e *Env, job updateJob) updateDone {
	if job.manager == updates.WUA {
		return changeWindows(ctx, e, job)
	}
	d := updateDone{caseID: job.caseID, rollback: job.rollback}
	targets, err := updateTargets(job.manager, job.versions)
	if err != nil {
		d.err = err
		return d
	}
	names := make([]string, 0, len(job.versions))
	for name := range job.versions {
		names = append(names, name)
	}
	sort.Strings(names)

	out, _ := e.Output(ctx, updateArgv(job.manager, targets, job.rollback, true, len(job.fresh) > 0))
	plan := updates.AptPlan(out)
	if job.manager == updates.Dnf {
		plan = updates.DnfPlan(out)
	}
	// dnf chooses the builds itself, so its plan can differ from the set
	// of the case when the repositories moved since the scan: a package
	// more, a package less, another build. Nothing is installed then and
	// the set is listed again.
	moved := job.manager == updates.Dnf && !job.rollback
	if err := plan.Within(job.versions, job.fresh); err != nil {
		if moved && (errors.Is(err, updates.ErrOutside) || errors.Is(err, updates.ErrInstalls) || errors.Is(err, updates.ErrNothing)) {
			d.err = fmt.Errorf("%w: %v", errStaleSet, err)
			return d
		}
		d.err = fmt.Errorf("%w: %v", errRefusedPlan, err)
		return d
	}
	if moved && len(plan.Changed)+len(plan.Installed) != len(job.versions) {
		d.err = errStaleSet
		return d
	}
	d.prev = map[string]string{}
	before := installedVersions(ctx, e, job.manager, names)
	for _, c := range plan.Changed {
		from := c.From
		if from == "" {
			from = before[c.Name]
		}
		if !updates.ValidVersion(job.manager, from) {
			d.err = fmt.Errorf("%w: the installed version of a listed package is not known", errRefusedPlan)
			return d
		}
		d.prev[c.Name] = from
	}

	d.ran = true
	if err := e.Runner.Run(ctx, attach.Command{Argv: ownUnit(updateArgv(job.manager, targets, job.rollback, false, len(job.fresh) > 0))}); err != nil {
		d.err = err
		return d
	}
	after := installedVersions(ctx, e, job.manager, names)
	var marked []string
	for _, name := range names {
		version := job.versions[name]
		if job.fresh[name] && job.manager == updates.Dnf {
			// Installed beside the other builds: the database is asked
			// for exactly this one.
			nevra, _ := updates.NEVRA(name, version)
			if _, err := e.Output(ctx, []string{"rpm", "-q", nevra}); err != nil {
				d.err = errNotUpgraded
				return d
			}
			continue
		}
		if after[name] != version {
			d.err = errNotUpgraded
			return d
		}
		if job.fresh[name] {
			marked = append(marked, name)
		}
	}
	if len(marked) > 0 {
		// A package that came in for another stays one the package manager
		// may clean up with it. A failure here changes nothing installed.
		_ = e.Runner.Run(ctx, attach.Command{Argv: ownUnit(append([]string{"apt-mark", "auto"}, marked...)), MayFail: true})
	}

	// What still runs the old code is restarted, never a protected unit
	// and never a unit a hold keeps stopped. try-restart leaves a stopped
	// unit stopped.
	units, kernel := job.units, false
	if units == nil {
		var err error
		if job.manager == updates.Dnf {
			var out string
			if out, err = e.Output(ctx, dnfServicesArgv); err == nil {
				units = updates.NeedsRestartingServices(out)
			}
		} else {
			var out string
			if out, err = e.Output(ctx, needrestartArgv); err == nil {
				units, kernel = updates.Needrestart(out)
			}
		}
		if err != nil {
			units = job.siteUnits
		}
	}
	seen := map[string]bool{}
	for _, unit := range units {
		switch {
		case seen[unit]:
		case !restartable(unit, job.held) || len(d.restarted) >= maxRestarts:
			seen[unit] = true
			d.skipped++
		default:
			seen[unit] = true
			if err := e.Runner.Run(ctx, attach.Command{Argv: []string{"systemctl", "try-restart", unit}}); err != nil {
				d.skipped++
				continue
			}
			d.restarted = append(d.restarted, unit)
		}
	}
	d.reboot = kernel || rebootRequired(ctx, e, job.manager)
	return d
}

// background starts a job off the agent's pass.
func (a *Agent) background(job func()) {
	if a.env.Background != nil {
		a.env.Background(job)
		return
	}
	go job()
}

// ---- thresholds -------------------------------------------------------------

// updatesMode is the "security-updates" threshold of the pack in force: 0
// off, 1 on, 2 on and an exploited set installs without a tap.
func (a *Agent) updatesMode() int {
	p := a.store.Current()
	if p == nil || !updatesHost(a.env.GOOS) {
		return 0
	}
	return min(a.setting(p, ThresholdSecurityUpdates, 1), 2)
}

func (a *Agent) rebootPreapproved() bool {
	p := a.store.Current()
	return p != nil && a.setting(p, ThresholdRebootPreapproved, 0) == 1
}

// inRebootWindow reports whether now, in the host's local time, is inside
// the window the pack names for a pre-approved restart.
func (a *Agent) inRebootWindow(now time.Time) bool {
	p := a.store.Current()
	if p == nil {
		return false
	}
	loc := a.env.Local
	if loc == nil {
		loc = time.Local
	}
	return updates.InWindow(now.In(loc).Hour(), a.setting(p, ThresholdRebootWindowStart, 3), max(a.setting(p, ThresholdRebootWindowHours, 2), 1))
}

// ---- the case ---------------------------------------------------------------

// updateCase returns the open security-updates case. A case that ended
// (resolved by the agent or acknowledged) is counted, so the next pending
// set opens a new one.
func (a *Agent) updateCase() (cases.Case, *extra, bool) {
	c, ok := a.book.ByKey(a.condKey(keyUpdates))
	if !ok {
		return cases.Case{}, nil, false
	}
	if c.State != cases.Patching {
		if a.st.Cleared == nil {
			a.st.Cleared = map[string]int{}
		}
		a.st.Cleared[keyUpdates]++
		a.dirty = true
		return cases.Case{}, nil, false
	}
	x := a.extra(c.ID)
	if x.Updates == nil {
		x.Updates = &updateRecord{Stage: updPending}
	}
	return c, x, true
}

// openUpdateCase opens the case of a pending set or a pending restart.
func (a *Agent) openUpdateCase(now time.Time) (cases.Case, *extra, bool) {
	c, created, err := a.book.OpenOnce(cases.Spec{Key: a.condKey(keyUpdates), Rule: RuleUpdates, Action: cases.UpgradePackage,
		State: cases.Patching, Reason: updatesFrom(a.env) + " lists security updates that are not installed, or the host must restart to finish some."}, now)
	if err != nil || !created {
		return cases.Case{}, nil, false
	}
	x := a.extra(c.ID)
	x.Item, x.Updates = updatesItem, &updateRecord{Stage: updPending, SetAt: now}
	a.dirty = true
	return c, x, true
}

// exploitedIDs returns the CVE ids of the set that count as exploited.
// There are two signals: the list of known exploited vulnerabilities as the
// notifier matched it against the set, and the attacks this host itself
// sees (cvematch.go): an id of the set whose kind of attack the front door
// refuses here.
func (a *Agent) exploitedIDs(rec *updateRecord) []string { return a.withOwnHits(rec) }

// updateHelp opens the needs_help case of one condition of the updates.
func (a *Agent) updateHelp(base, reason string, now time.Time) {
	a.needsHelp(a.condKey(base), RuleUpdates, "", reason, now)
}

// settleUpdates ends the needs_help cases whose condition is over: all but
// those named.
func (a *Agent) settleUpdates(now time.Time, keep ...string) {
	holding := map[string]bool{}
	for _, base := range keep {
		holding[a.condKey(base)] = true
	}
	// The patching case itself is not a condition that clears.
	holding[a.condKey(keyUpdates)] = true
	a.settle(RuleUpdates, holding, now)
}

func idList(ids []string, max int) string {
	if len(ids) <= max {
		return strings.Join(ids, ", ")
	}
	return strings.Join(ids[:max], ", ") + fmt.Sprintf(" and %d more", len(ids)-max)
}

func countUpdates(n int) string {
	if n == 1 {
		return "1 security update"
	}
	return fmt.Sprintf("%d security updates", n)
}

// describe writes the detail of the case: what is pending or was done, in
// fixed words and names the package manager printed.
func (a *Agent) describe(x *extra) {
	rec := x.Updates
	n := len(rec.Packages)
	var b strings.Builder
	exploited := a.exploitedIDs(rec)
	switch rec.Stage {
	case updPending:
		b.WriteString(countUpdates(n) + " pending: " + updates.Names(rec.Packages, 96) + ".")
		b.WriteString(a.exploitedWords(rec, " Known exploited: ", 3))
		switch {
		case !rec.Advised:
		case !rec.Checked && rec.Unlooked > 0 && rec.Unlooked < n:
			b.WriteString(fmt.Sprintf(" The exploited check did not run for %d of them.", rec.Unlooked))
		case !rec.Checked:
			b.WriteString(" The exploited check did not run.")
		}
		if rec.KeptBack > 0 {
			b.WriteString(fmt.Sprintf(" %d more need a new package and are left to the operator.", rec.KeptBack))
		}
	case updInstalling:
		b.WriteString("Installing " + countUpdates(n) + ": " + updates.Names(rec.Packages, 120) + ".")
	case updRollingBack:
		b.WriteString("A health probe failed after " + countUpdates(n) + ". " + rollingBackText(rec))
	case updRebooting:
		b.WriteString("The host is restarting to finish security updates.")
	case updAttention:
		if n > 0 {
			b.WriteString(countUpdates(n) + ": " + updates.Names(rec.Packages, 80) + ".")
		}
	default:
		if n > 0 {
			b.WriteString("Installed " + countUpdates(n) + ": " + updates.Names(rec.Packages, 80) + ".")
			b.WriteString(a.exploitedWords(rec, " Fixes known exploited ", 2))
			if len(rec.Restarted) > 0 {
				b.WriteString(fmt.Sprintf(" Restarted %d services.", len(rec.Restarted)))
			}
		}
		if rec.Stage == updReboot {
			b.WriteString(" The host needs a restart to finish.")
			switch {
			case !a.rebootPreapproved():
			case len(exploited) > 0:
				b.WriteString(" It restarts by itself.")
			default:
				b.WriteString(" It restarts by itself inside the window the pack names.")
			}
		}
	}
	if rec.Note != "" {
		b.WriteString(" " + rec.Note)
	}
	if detail := clip(strings.TrimSpace(b.String())); detail != x.Detail {
		x.Detail, a.dirty = detail, true
	}
}

// pendingUpdates are the buttons the case offers in its stage.
func (a *Agent) pendingUpdates(x *extra) []telegram.Kind {
	rec := x.Updates
	switch rec.Stage {
	case updPending:
		if len(rec.Packages) == 0 || !rec.Failed && a.updatesMode() != 0 && a.unitSitesAuto("") {
			// Nothing to install, or the install starts by itself.
			return nil
		}
		return []telegram.Kind{telegram.ApproveInstall}
	case updReboot:
		if !a.rebootPreapproved() && hostSettingsAllowed(a.store.Current()) {
			return []telegram.Kind{telegram.RebootHost, telegram.PreapproveReboot}
		}
		return []telegram.Kind{telegram.RebootHost}
	case updAttention:
		return []telegram.Kind{telegram.Acknowledge}
	}
	return nil
}

// ---- the scan ---------------------------------------------------------------

// scanUpdates starts a scan when one is due: once shortly after the agent
// started, then at most every 6 hours. Nothing is scanned while the open
// case has an install, a rollback or probes in flight.
func (a *Agent) scanUpdates(ctx context.Context, now time.Time) {
	if a.updatesMode() == 0 {
		return
	}
	if a.updNext.IsZero() {
		a.updNext = now.Add(updatesFirst)
	}
	if a.updScanning || now.Before(a.updNext) {
		return
	}
	if _, x, ok := a.updateCase(); ok && x.Updates.Stage != updPending && x.Updates.Stage != updReboot {
		return
	}
	a.startUpdateScan(ctx, now)
}

func (a *Agent) startUpdateScan(ctx context.Context, now time.Time) {
	a.updScanning, a.updNext = true, now.Add(updatesEvery)
	e := a.env
	jobCtx := longCommands(context.WithoutCancel(ctx))
	a.background(func() { a.upd.scanned(scanHost(jobCtx, e)) })
}

// collectUpdates takes the results of the jobs that finished and moves the
// case on: the advise request, the start of an install, the probes and the
// restart of the host.
func (a *Agent) collectUpdates(ctx context.Context, now time.Time) {
	if !updatesHost(a.env.GOOS) {
		return
	}
	scans, done := a.upd.take()
	for _, s := range scans {
		a.updScanning = false
		a.updatesScanned(s, now)
	}
	for _, d := range done {
		a.updateFinished(ctx, d, now)
	}
	a.driveUpdates(ctx, now)
}

// updatesScanned records what a scan found: it opens the case of a pending
// set, changes the set of the open case, or ends a case nothing is pending
// for.
func (a *Agent) updatesScanned(s updateScan, now time.Time) {
	if s.err != nil {
		if !errors.Is(s.err, errNoManager) {
			a.logf("security updates: the package manager did not answer: %v", s.err)
			a.updNext = now.Add(updatesRetry)
		}
		return
	}
	if s.refresh != nil {
		a.logf("security updates: the package lists were not refreshed, the scan used the lists the host has: %v", s.refresh)
	}
	if a.updatesMode() == 0 {
		return
	}
	c, x, open := a.updateCase()
	if open && x.Updates.Stage != updPending && x.Updates.Stage != updReboot {
		return
	}
	if len(s.set) == 0 {
		switch {
		case !s.reboot && open:
			x.Updates.Note = "Nothing is pending any more."
			a.resolveUpdates(c, x, now)
		case s.reboot && !open:
			// The host already needed a restart when the scan ran.
			if _, x, ok := a.openUpdateCase(now); ok {
				rec := x.Updates
				rec.Manager, rec.Stage, rec.NeedsReboot, rec.Boot = s.manager, updReboot, true, bootID(a.env)
				rec.Note = "Updates installed earlier wait for a restart of the host."
				a.describe(x)
			}
		case s.reboot && x.Updates.Stage == updPending:
			rec := x.Updates
			rec.Packages, rec.Stage, rec.NeedsReboot, rec.Boot = nil, updReboot, true, bootID(a.env)
			a.describe(x)
		}
		return
	}
	if !open {
		if c, x, open = a.openUpdateCase(now); !open {
			return
		}
	}
	rec := x.Updates
	if updates.Key(rec.Packages) != updates.Key(s.set) {
		// Another set: what was known of the old one does not carry over.
		rec.Exploited, rec.Checked, rec.Unlooked, rec.Failed, rec.Auto, rec.SetAt = nil, false, 0, false, false, now
		rec.Prev, rec.Restarted, rec.Skipped, rec.Note = nil, nil, 0, ""
		a.settleUpdates(now, keyUpdRolledBack, keyUpdReboot)
	}
	rec.Stage, rec.Relist, rec.Manager, rec.Distro, rec.Release = updPending, false, s.manager, s.distro, s.release
	rec.Packages, rec.KeptBack, rec.OwnCVEs, rec.NeedsReboot = s.set, len(s.kept), s.ownCVEs, s.reboot
	// Each scan asks again: the list of exploited vulnerabilities grows.
	rec.Advised, rec.AdviseID, a.dirty = false, 0, true
	a.describe(x)
}

// resolveUpdates ends the case: the versions match and no restart waits.
func (a *Agent) resolveUpdates(c cases.Case, x *extra, now time.Time) {
	a.describe(x)
	if _, err := a.book.Move(c.ID, cases.Resolved, cases.CauseVersionMatched, now); err != nil {
		a.logf("case %d: %v", c.ID, err)
		return
	}
	a.settleUpdates(now, keyUpdRolledBack)
	a.dirty = true
}

// ---- the question to the notifier -------------------------------------------

// sendAdvise asks the notifier which CVE ids the set fixes and which are
// exploited. Without an answer inside adviseWait the set is taken as not
// checked: nothing in it counts as exploited, and the case says so.
func (a *Agent) sendAdvise(x *extra, now time.Time) {
	rec := x.Updates
	if rec.Advised || len(rec.Packages) == 0 {
		return
	}
	giveUp := func() {
		rec.Advised, rec.Checked, rec.AdviseID, rec.Unlooked, a.dirty = true, false, 0, len(rec.Packages), true
		a.describe(x)
	}
	if rec.AdviseID != 0 {
		if now.Sub(rec.AdviseAt) >= adviseWait {
			giveUp()
		}
		return
	}
	if a.link == nil || !a.greeted {
		if now.Sub(rec.SetAt) >= adviseWait {
			giveUp()
		}
		return
	}
	m := wire.Advise{ID: a.nextRequest(), Distro: rec.Distro, Release: rec.Release}
	for _, p := range rec.Packages {
		name := p.Source
		if name == "" {
			name = p.Name
		}
		installed := p.Installed
		if installed == "" {
			// A package that comes new has no version to compare from; the
			// package that brings it carries the fixes.
			installed = p.Candidate
		}
		m.Packages = append(m.Packages, wire.AdvisePackage{Name: name, Installed: installed, Candidate: p.Candidate, CVEs: p.CVEs})
	}
	line, err := wire.EncodeAdvise(m)
	if err != nil {
		a.logf("security updates: the exploited check was not asked: %v", err)
		giveUp()
		return
	}
	if _, err := a.link.Write(line); err != nil {
		return
	}
	rec.AdviseID, rec.AdviseAt, a.dirty = m.ID, now, true
}

// handleAdvised takes the notifier's answer about the pending set. It is
// taken only as the answer to the agent's own question: its id, and one
// entry for each package asked about. The ids in it were checked against
// the CVE pattern by the wire. What it can change is when an install of the
// listed packages starts, and what the case says.
func (a *Agent) handleAdvised(ctx context.Context, m wire.Advised, now time.Time) {
	c, x, ok := a.updateCase()
	if !ok || x.Updates.AdviseID != m.ID || x.Updates.Stage != updPending {
		a.Dropped++
		return
	}
	rec := x.Updates
	rec.AdviseID, a.dirty = 0, true
	if len(m.Packages) != len(rec.Packages) {
		a.logf("case %d: the advise answer holds %d entries for %d packages; it is not taken", c.ID, len(m.Packages), len(rec.Packages))
		a.Dropped++
		rec.Advised, rec.Checked, rec.Unlooked, rec.Exploited = true, false, len(rec.Packages), nil
		a.describe(x)
		return
	}
	var exploited []string
	unlooked := 0
	for i, p := range m.Packages {
		// A package whose CVE ids the package manager gave was looked up
		// on the host, whatever the answer says of it.
		if !p.Looked && !(rec.OwnCVEs && rec.Manager == updates.Dnf) {
			unlooked++
		}
		rec.Packages[i].CVEs = updates.AddCVEs(nil, p.CVEs...)
		for _, id := range p.Exploited {
			if !listed(exploited, id) && len(exploited) < updates.MaxCVEs {
				exploited = append(exploited, id)
			}
		}
	}
	sort.Strings(exploited)
	rec.Advised, rec.Checked, rec.Unlooked, rec.Exploited = true, m.KEV && unlooked == 0, unlooked, exploited
	if !m.KEV {
		rec.Unlooked = len(rec.Packages)
	}
	rec.KEVAt = time.Time{}
	if m.KEV && m.KEVAt > 0 {
		rec.KEVAt = time.Unix(m.KEVAt, 0).UTC()
	}
	a.describe(x)
	a.decideUpdates(ctx, c, x, now)
}

// ---- the install ------------------------------------------------------------

// decideUpdates starts the install of the pending set when it may start
// without a tap: every site of the pack is in auto mode (SPEC.md section
// 11, "Auto mode"), or the threshold is 2 and the set holds an exploited
// CVE. A set whose install was refused, failed or was rolled back waits for
// the operator's button.
func (a *Agent) decideUpdates(ctx context.Context, c cases.Case, x *extra, now time.Time) {
	rec := x.Updates
	if rec.Stage != updPending || !rec.Advised || len(rec.Packages) == 0 || rec.Failed || a.updJob != 0 {
		return
	}
	if a.st.Updates.Failed != "" && a.st.Updates.Failed == updates.Key(rec.Packages) {
		rec.Failed, a.dirty = true, true
		return
	}
	mode := a.updatesMode()
	if mode == 0 || !(a.unitSitesAuto("") || mode == 2 && len(a.exploitedIDs(rec)) > 0) {
		return
	}
	rec.Auto = true
	if err := a.startUpdateInstall(ctx, c, x, now); err != nil {
		a.logf("case %d: the install of the security updates did not start: %v", c.ID, err)
	}
}

// installUpdatesTapped is the operator's install button on the case.
func (a *Agent) installUpdatesTapped(ctx context.Context, c cases.Case, now time.Time) error {
	x := a.extra(c.ID)
	if x.Updates == nil || x.Updates.Stage != updPending {
		return ErrNotPending
	}
	x.Updates.Auto = false
	return a.startUpdateInstall(ctx, c, x, now)
}

// siteUnitList returns the units of the pack's unit map, sorted.
func siteUnitList(p *pack.Pack) []string {
	var units []string
	for unit := range siteUnits(p) {
		units = append(units, unit)
	}
	sort.Strings(units)
	return units
}

// heldUnits are the units a hold_service keeps stopped now.
func (a *Agent) heldUnits() map[string]bool {
	held := map[string]bool{}
	for _, c := range a.book.List() {
		if x := a.extras[c.ID]; (c.State == cases.Held || c.State == cases.Containing) && x != nil && x.Contain != nil && x.Contain.HoldUnit != "" && x.Contain.HoldKind != holdKindPath {
			held[x.Contain.HoldUnit] = true
		}
	}
	return held
}

// startUpdateInstall starts the install of exactly the listed packages at
// the listed versions. The result is read by collectUpdates.
func (a *Agent) startUpdateInstall(ctx context.Context, c cases.Case, x *extra, now time.Time) error {
	rec := x.Updates
	p := a.store.Current()
	switch {
	case a.updJob != 0:
		return errInstallRunning
	case p == nil || a.updatesMode() == 0:
		return errors.New("the pack in force turns security updates off")
	case rec.Stage != updPending || len(rec.Packages) == 0 || rec.Relist:
		return ErrNotPending
	}
	job := updateJob{caseID: c.ID, manager: rec.Manager, versions: map[string]string{}, siteUnits: siteUnitList(p), held: a.heldUnits()}
	for _, pkg := range rec.Packages {
		job.versions[pkg.Name] = pkg.Candidate
	}
	job.fresh = updates.Fresh(rec.Packages)
	if _, err := updateTargets(job.manager, job.versions); err != nil {
		rec.Failed = true
		a.updateHelp(keyUpdSimulation, "A pending security update has a name or a version the package manager's own rules do not allow. Nothing was installed.", now)
		return err
	}
	rec.Stage, rec.Note, a.updJob, a.dirty = updInstalling, "", c.ID, true
	a.describe(x)
	a.runUpdateJob(ctx, job)
	return nil
}

func (a *Agent) runUpdateJob(ctx context.Context, job updateJob) {
	e := a.env
	// The job outlives the tap or the pass that started it.
	jobCtx := longCommands(context.WithoutCancel(ctx))
	a.background(func() { a.upd.finished(changePackages(jobCtx, e, job)) })
}

// updateProbeURLs are the health probes of the sites of the pack: the first
// probe of each.
func (a *Agent) updateProbeURLs() []string {
	p := a.store.Current()
	if p == nil {
		return nil
	}
	sites := make([]string, 0, len(p.Site.UnitMap))
	for site := range p.Site.UnitMap {
		sites = append(sites, site)
	}
	sort.Strings(sites)
	var urls []string
	for _, site := range sites {
		if s, ok := a.site(site); ok && len(s.Probes) > 0 && len(urls) < wire.MaxProbes {
			urls = append(urls, s.Probes[0])
		}
	}
	return urls
}

// askHealth sends the sites' health probes for the case. It reports false
// when none could be sent.
func (a *Agent) askHealth(rec *updateRecord, now time.Time) bool {
	urls := a.updateProbeURLs()
	id := a.probe(urls)
	if id == 0 {
		return false
	}
	rec.ProbeID, rec.ProbeAt, rec.ProbeN, a.dirty = id, now, len(urls), true
	return true
}

// updateFinished records the result of an install or a rollback.
func (a *Agent) updateFinished(ctx context.Context, d updateDone, now time.Time) {
	if a.updJob == d.caseID {
		a.updJob = 0
	}
	c, ok := a.book.Get(d.caseID)
	x := a.extras[d.caseID]
	if !ok || c.State != cases.Patching || x == nil || x.Updates == nil {
		return
	}
	rec := x.Updates
	a.dirty = true
	if d.rollback {
		if rec.Stage != updRollingBack {
			return
		}
		rec.Stage, rec.Failed = updAttention, true
		a.st.Updates.Failed = updates.Key(rec.Packages)
		if rec.Manager == updates.WUA {
			a.winRolledBack(c, x, d, now)
			return
		}
		if d.err != nil {
			a.logf("case %d: the rollback of the security updates did not finish: %v", c.ID, d.err)
			rec.Note = "A health probe failed after the install and the previous versions could not be installed again."
			a.updateHelp(keyUpdRolledBack, "A health probe the notifier ran for the agent failed after the install of security updates, and the previous versions could not be installed again: the simulation of the rollback would change another package, or its install failed. The new versions stay.", now)
		} else {
			rec.Note = "A health probe failed after the install; the previous versions were installed again."
			a.updateHelp(keyUpdRolledBack, "A health probe the notifier ran for the agent failed after the install of security updates. The previous versions were installed again; the updates are pending and are not installed again without a tap.", now)
		}
		a.describe(x)
		return
	}
	if rec.Stage != updInstalling {
		return
	}
	switch {
	case errors.Is(d.err, errStaleSet) && now.Sub(a.updRelisted) >= updatesRelist:
		// Listed again at once, and at most once in a while: a set that
		// still differs after that is a plan that is not accepted.
		a.logf("case %d: %v; they are listed again", c.ID, d.err)
		rec.Stage, rec.Relist, a.updNext, a.updRelisted, a.dirty = updPending, true, now, now, true
		a.describe(x)
		return
	case errors.Is(d.err, errRefusedPlan), errors.Is(d.err, errStaleSet):
		a.logf("case %d: %v", c.ID, d.err)
		rec.Stage, rec.Failed = updPending, true
		a.updateHelp(keyUpdSimulation, "The package manager's simulation of the security updates would remove a package, install one that is not installed, or change a package outside the listed set. Nothing was installed.", now)
		a.describe(x)
		return
	case d.err != nil:
		a.logf("case %d: the install of the security updates did not finish: %v", c.ID, d.err)
		rec.Stage, rec.Failed = updPending, true
		a.updateHelp(keyUpdFailed, "The install of the security updates failed, or a listed version is not installed after it.", now)
		if d.ran {
			// Some of the set may be installed: the next scan lists what
			// is still pending.
			a.updNext = now
		}
		a.describe(x)
		return
	}
	rec.Prev, rec.Restarted, rec.Skipped, rec.NeedsReboot = d.prev, d.restarted, d.skipped, d.reboot
	a.st.Updates.Failed = ""
	a.settleUpdates(now, keyUpdRolledBack, keyUpdReboot)
	if a.askHealth(rec, now) {
		rec.Stage = updProbing
		a.describe(x)
		return
	}
	if len(a.updateProbeURLs()) > 0 {
		rec.Note = "The sites' health probes were not sent: no notifier is connected."
	}
	a.updatesHealthy(c, x, now)
}

// updatesHealthy ends an install whose probes did not fail: the case waits
// for the restart of the host when one is needed, and is resolved
// otherwise.
func (a *Agent) updatesHealthy(c cases.Case, x *extra, now time.Time) {
	rec := x.Updates
	rec.ProbeID, a.dirty = 0, true
	if rec.NeedsReboot {
		rec.Stage, rec.Boot = updReboot, bootID(a.env)
		a.describe(x)
		return
	}
	rec.Stage = ""
	a.resolveUpdates(c, x, now)
}

// handleUpdateProbed takes a probe answer for the security-updates case.
// After an install a failing probe starts the rollback to the versions the
// package database reported before it, under the same simulation rule.
// After a restart of the host there is nothing to roll back: a failing
// probe is needs_help.
func (a *Agent) handleUpdateProbed(ctx context.Context, m wire.Probed, now time.Time) bool {
	c, x, ok := a.updateCase()
	if !ok || x.Updates.ProbeID == 0 || x.Updates.ProbeID != m.ID {
		return false
	}
	rec := x.Updates
	rec.ProbeID, a.dirty = 0, true
	failed := false
	if len(m.Status) != rec.ProbeN {
		a.logf("case %d: the probe answer holds %d statuses for %d addresses; it is not taken", c.ID, len(m.Status), rec.ProbeN)
		a.Dropped++
		rec.Note = "The sites' health probes were not answered."
	} else {
		for _, s := range m.Status {
			failed = failed || failing(s)
		}
	}
	switch {
	case rec.Stage == updProbing && failed:
		a.startRollback(ctx, c, x, now)
	case rec.Stage == updProbing:
		a.updatesHealthy(c, x, now)
	case rec.Stage == updBooted && failed:
		rec.Stage = updAttention
		rec.Note = "The host restarted; a health probe of a site failed after it."
		a.updateHelp(keyUpdReboot, "The host restarted to finish security updates, and a health probe the notifier ran for the agent failed after it. Nothing was rolled back.", now)
		a.describe(x)
	case rec.Stage == updBooted:
		a.booted(c, x, now)
	}
	return true
}

// startRollback installs the previous versions again.
func (a *Agent) startRollback(ctx context.Context, c cases.Case, x *extra, now time.Time) {
	rec := x.Updates
	p := a.store.Current()
	if len(rec.Prev) == 0 || p == nil || a.updJob != 0 {
		rec.Stage, rec.Failed = updAttention, true
		a.st.Updates.Failed = updates.Key(rec.Packages)
		rec.Note = "A health probe failed after the install and no previous versions are recorded."
		a.updateHelp(keyUpdRolledBack, "A health probe the notifier ran for the agent failed after the install of security updates, and the previous versions are not recorded. The new versions stay.", now)
		a.describe(x)
		return
	}
	a.logf("case %d: a health probe failed after the security updates; installing the previous versions again", c.ID)
	job := updateJob{caseID: c.ID, manager: rec.Manager, versions: rec.Prev, rollback: true, units: append([]string{}, rec.Restarted...), held: a.heldUnits()}
	rec.Stage, a.updJob, a.dirty = updRollingBack, c.ID, true
	a.describe(x)
	a.runUpdateJob(ctx, job)
}

// ---- the restart of the host ------------------------------------------------

// rebootTapped is the operator's restart button: the host restarts at once.
func (a *Agent) rebootTapped(c cases.Case, now time.Time) error {
	x := a.extra(c.ID)
	if x.Updates == nil || x.Updates.Stage != updReboot {
		return ErrNotPending
	}
	a.announceReboot(x, now)
	return nil
}

// preapproveTapped is the operator's "restart by itself from now on": the
// host setting reboot-preapproved becomes 1. The restart of this case then
// follows the rule of a pre-approved one, at once for a set that fixed a
// known exploited id and inside the window otherwise.
func (a *Agent) preapproveTapped(c cases.Case, now time.Time) error {
	x := a.extra(c.ID)
	if x.Updates == nil || x.Updates.Stage != updReboot {
		return ErrNotPending
	}
	if err := a.setByOperator(ThresholdRebootPreapproved, 1); err != nil {
		return err
	}
	a.describe(x)
	return nil
}

// announceReboot is the first half of a restart: the case says the host is
// restarting, so the operator is told before it goes down. The command runs
// on a later pass (runReboot).
func (a *Agent) announceReboot(x *extra, now time.Time) {
	rec := x.Updates
	rec.Stage, rec.RebootAt, rec.RebootRun, rec.Note, a.dirty = updRebooting, now, false, "", true
	if rec.Boot == "" {
		rec.Boot = bootID(a.env)
	}
	a.describe(x)
}

// noticeWaits reports whether the notice of a case still waits in the
// queue, or was never queued.
func (a *Agent) noticeWaits(id uint64, x *extra) bool {
	if x.Sent == "" || !strings.HasSuffix(x.Sent, "@"+x.Detail) {
		return true
	}
	for _, e := range a.out.Entries {
		if e.Kind == kindCase && e.Notice != nil && e.Notice.CaseID == id {
			return true
		}
	}
	return false
}

// runReboot is the second half: the state is saved, then the host is told
// to restart.
func (a *Agent) runReboot(ctx context.Context, c cases.Case, x *extra, now time.Time) {
	rec := x.Updates
	rec.RebootRun, rec.RebootAt, a.st.Updates.RebootAt, a.dirty = true, now, now, true
	fail := func(reason string, err error) {
		a.logf("case %d: the host was not restarted: %v", c.ID, err)
		rec.Stage, rec.RebootRun = updAttention, false
		rec.Note = "The restart of the host did not start."
		a.updateHelp(keyUpdReboot, reason, now)
		a.describe(x)
	}
	if err := a.save(now, true); err != nil {
		fail("The host needs a restart to finish security updates, but the agent could not save its state before it. The host was not restarted.", err)
		return
	}
	if err := a.saveOutbox(); err != nil {
		a.logf("outbox not saved before the restart: %v", err)
	}
	if err := a.run(ctx, cmdList(hostRebootArgv(a.env))); err != nil {
		fail("The host needs a restart to finish security updates, and the restart command failed.", err)
	}
}

// booted is called once the host is on a new boot: the marker must be gone
// and the sites' health probes must answer before the case is resolved.
func (a *Agent) booted(c cases.Case, x *extra, now time.Time) {
	rec := x.Updates
	rec.Stage, rec.NeedsReboot = "", false
	if rec.Note == "" {
		rec.Note = "The host restarted."
	}
	a.settleUpdates(now, keyUpdRolledBack)
	a.resolveUpdates(c, x, now)
}

// driveUpdates moves the open case on where a pass, not a result, does it:
// the question to the notifier, the start of an install, a probe that was
// not answered, and the restart of the host.
func (a *Agent) driveUpdates(ctx context.Context, now time.Time) {
	c, x, ok := a.updateCase()
	if !ok {
		return
	}
	rec := x.Updates
	switch rec.Stage {
	case updPending:
		a.sendAdvise(x, now)
		a.decideUpdates(ctx, c, x, now)
	case updInstalling, updRollingBack:
		if a.updJob == c.ID {
			return
		}
		// The agent stopped while the job ran.
		if rec.Stage == updInstalling {
			rec.Stage, rec.Failed, a.updNext = updPending, true, now
			a.updateHelp(keyUpdFailed, "The agent stopped while an install of security updates ran. The next scan lists what is still pending; it is not installed again without a tap.", now)
		} else {
			rec.Stage, rec.Failed = updAttention, true
			a.st.Updates.Failed = updates.Key(rec.Packages)
			rec.Note = "The agent stopped while the previous versions were being installed again."
			a.updateHelp(keyUpdRolledBack, "The agent stopped while it installed the previous versions again after a failed health probe. The package database says which versions are installed.", now)
		}
		a.dirty = true
		a.describe(x)
	case updProbing:
		if now.Sub(rec.ProbeAt) >= updateProbeWait {
			rec.Note = "The sites' health probes were not answered."
			a.updatesHealthy(c, x, now)
		}
	case updReboot:
		if id := bootID(a.env); id != "" && rec.Boot != "" && id != rec.Boot {
			// The operator restarted the host.
			a.afterBoot(ctx, c, x, now)
			return
		}
		if !a.rebootPreapproved() {
			return
		}
		last := a.st.Updates.RebootAt
		if !last.IsZero() && !now.Before(last) && now.Sub(last) < rebootEvery {
			return
		}
		if len(a.exploitedIDs(rec)) > 0 || a.inRebootWindow(now) {
			rec.Auto = true
			a.announceReboot(x, now)
		}
	case updRebooting:
		id := bootID(a.env)
		switch {
		case id != "" && rec.Boot != "" && id != rec.Boot:
			a.afterBoot(ctx, c, x, now)
		case !rec.RebootRun:
			if !a.noticeWaits(c.ID, x) || now.Sub(rec.RebootAt) >= rebootNoticeWait {
				a.runReboot(ctx, c, x, now)
			}
		case now.Sub(rec.RebootAt) >= rebootGrace:
			rec.Stage, rec.RebootRun, a.dirty = updAttention, false, true
			rec.Note = "The host was told to restart and is still on the same boot."
			a.updateHelp(keyUpdReboot, "The host was told to restart to finish security updates and did not: it is still on the same boot.", now)
			a.describe(x)
		}
	case updBooted:
		switch {
		case rec.ProbeID != 0 && now.Sub(rec.ProbeAt) >= updateProbeWait,
			rec.ProbeID == 0 && now.Sub(rec.BootedAt) >= bootedWait:
			rec.ProbeID, rec.Note = 0, "The host restarted; the sites' health probes were not answered."
			a.booted(c, x, now)
		case rec.ProbeID == 0:
			if len(a.updateProbeURLs()) == 0 {
				a.booted(c, x, now)
			} else {
				a.askHealth(rec, now)
			}
		}
	}
}

// afterBoot is the first pass on a new boot of a host that needed a
// restart.
func (a *Agent) afterBoot(ctx context.Context, c cases.Case, x *extra, now time.Time) {
	rec := x.Updates
	rec.Boot, rec.RebootRun, rec.BootedAt, rec.ProbeID, a.dirty = bootID(a.env), false, now, 0, true
	if rebootRequired(ctx, a.env, rec.Manager) {
		rec.Stage = updAttention
		rec.Note = "The host restarted and still says it needs a restart."
		a.updateHelp(keyUpdReboot, "The host restarted to finish security updates and still says it needs a restart.", now)
		a.describe(x)
		return
	}
	rec.Stage, rec.Note = updBooted, ""
	a.describe(x)
}
