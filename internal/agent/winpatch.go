package agent

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"web-edge-agent/internal/attach"
	cases "web-edge-agent/internal/case"
	"web-edge-agent/internal/pack"
)

// The Windows installer kinds (SPEC.md section 11, review A3).
//
// winget: the snapshot names a package id and a version. The agent upgrades
// that one package to that version and nothing else: a package that is not
// installed is never installed fresh, a newer one is never taken back, and
// the installer is told to leave dependencies alone. The simulation is the
// manifest of that exact version as the winget source shows it: a manifest
// that names a dependency is a second package, the case is needs_help and
// nothing is installed.
//
// msu: the snapshot names one KB article. The operator puts the downloaded
// package in the agent's updates directory; the agent downloads nothing.
// Before the install the agent checks that the package's signature is valid
// and that the package holds that one KB and no second update, and wusa.exe
// itself installs nothing when the update does not apply to this Windows.
// A missing package, a second update or an update that does not apply is
// needs_help and nothing is installed.
//
// A reboot is never automatic: wusa.exe is always given /norestart and
// winget is never given --allow-reboot. When Windows asks for a restart to
// finish an update, one needs_help case says so and the operator restarts
// the host.
//
// A Windows install can run for longer than a pass of the agent may take, so
// it runs beside the pass and its result is collected on a later one. Until
// then the case offers no install button.

var (
	errNotApplicable  = errors.New("the update or package version does not apply to this host")
	errNoPackage      = errors.New("the update package is not in the updates directory, or its signature is not valid")
	errInstallRunning = errors.New("the install of this case is already running, or Windows waits for a restart to finish it")
	errNoWinget       = errors.New("the winget client is not installed where the agent looks for it")
)

const (
	reasonSecondPackage = "A fixed version is known, but the installer's check names a second package or update beside the named one. Nothing was installed."
	reasonNoPackage     = "The snapshot names an update that is not installed, but its package is not in the agent's updates directory as <KB>.msu, or its signature is not valid. Nothing was installed."
	reasonNotApplicable = "A fixed version is known, but the installer does not offer the named package version or update for this host. Nothing was installed."
	reasonNoWinget      = "The snapshot names a winget package, but the winget client is not installed for all users on this host (App Installer, below Program Files\\WindowsApps). The agent starts no winget found through the search path. Nothing was installed."
)

// keyNoWinget is the key of the one case a host without the winget client
// has.
const keyNoWinget = "patch-no-winget"

// msuAbsent is what installedVersion answers for an update that is not on
// the host. It is not a plain name, so no snapshot line can equal it.
const msuAbsent = "(not installed)"

const (
	appInstallerPrefix = "Microsoft.DesktopAppInstaller_"
	appInstallerSuffix = "_x64__8wekyb3d8bbwe"
)

// wingetProgram is the full path of the winget client. The agent runs as
// LocalSystem, which has no per-user alias for it, so the program is looked
// for where the App Installer package keeps it, a directory only Windows
// writes. Of several installed versions the highest is taken, compared as
// versions. The name is never left to the search path: ok is false when the
// package is not there, and no winget is started.
func wingetProgram(e *Env) (program string, ok bool) {
	pf := e.getenv("ProgramFiles")
	if pf == "" || !filepath.IsAbs(pf) {
		return "", false
	}
	found, _ := filepath.Glob(filepath.Join(pf, "WindowsApps", appInstallerPrefix+"*"+appInstallerSuffix, "winget.exe"))
	best := ""
	for _, file := range found {
		if info, err := os.Stat(file); err != nil || !info.Mode().IsRegular() {
			continue
		}
		v := appInstallerVersion(file)
		if program == "" || versionLess(best, v) {
			program, best = file, v
		}
	}
	return program, program != ""
}

// appInstallerVersion is the version in the name of the directory a winget
// program is in.
func appInstallerVersion(file string) string {
	name := filepath.Base(filepath.Dir(file))
	return strings.TrimSuffix(strings.TrimPrefix(name, appInstallerPrefix), appInstallerSuffix)
}

var wingetCommon = []string{"--exact", "--source", "winget", "--accept-source-agreements", "--disable-interactivity"}

// The winget command lines. Each is nil when the client is not installed.

func wingetArgv(e *Env, args ...string) []string {
	program, ok := wingetProgram(e)
	if !ok {
		return nil
	}
	return append(append([]string{program}, args...), wingetCommon...)
}

func wingetListArgv(e *Env, id string) []string {
	return wingetArgv(e, "list", "--id", id)
}

func wingetShowArgv(e *Env, id, version string) []string {
	return wingetArgv(e, "show", "--id", id, "--version", version)
}

func wingetUpgradeArgv(e *Env, id, version string) []string {
	argv := wingetArgv(e, "upgrade", "--id", id, "--version", version)
	if argv == nil {
		return nil
	}
	return append(argv, "--silent", "--skip-dependencies", "--accept-package-agreements")
}

// lastDraw drops what a progress indicator drew on a line before it
// returned the carriage.
func lastDraw(line string) string {
	line = strings.TrimRight(line, "\r")
	if i := strings.LastIndexByte(line, '\r'); i >= 0 {
		line = line[i+1:]
	}
	return line
}

// wingetListed reads the version of one package from "winget list": the
// row whose id column is exactly the id, and the column after it. A version
// winget could not map (it prints "< 1.2" or "Unknown") is not a version.
func wingetListed(out, id string) (string, bool) {
	for _, line := range strings.Split(out, "\n") {
		f := strings.Fields(lastDraw(line))
		for i := 1; i+1 < len(f); i++ {
			if f[i] != id {
				continue
			}
			if v := f[i+1]; v != "" && v[0] >= '0' && v[0] <= '9' {
				return v, true
			}
			return "", false
		}
	}
	return "", false
}

// wingetManifest reads "winget show" for one id and version. found is true
// when the source has that id at that version. second holds what the
// manifest lists under its dependencies: each is another package or Windows
// feature the install would change.
//
// winget prints its headings in the language of Windows. The English
// heading "Dependencies:" is read by name. A manifest without the English
// "Installer:" heading is in another language, and there the dependencies
// are found by their place instead: they are the only block winget prints
// below a heading that is itself below another heading. Anything of that
// shape is taken for a dependency list, so a host in another language can
// refuse an install an English one would make, and never the reverse.
func wingetManifest(out, id, version string) (found bool, second []string) {
	hasID, hasVersion := false, false
	depth := -1
	english := false
	for _, raw := range strings.Split(out, "\n") {
		if strings.TrimRight(lastDraw(raw), " \t") == "Installer:" {
			english = true
		}
	}
	for _, raw := range strings.Split(out, "\n") {
		line := strings.TrimRight(lastDraw(raw), " \t")
		text := strings.TrimSpace(line)
		if text == "" {
			continue
		}
		indent := len(line) - len(strings.TrimLeft(line, " \t"))
		if depth >= 0 {
			if indent > depth {
				// A heading such as "Package Dependencies:" names a kind;
				// every other line below is one dependency.
				if !strings.HasSuffix(text, ":") {
					second = append(second, strings.TrimSpace(strings.TrimPrefix(text, "-")))
				}
				continue
			}
			depth = -1
		}
		switch {
		case strings.HasSuffix(text, "["+id+"]"):
			hasID = true
		case strings.HasPrefix(text, "Dependencies:"):
			depth = indent
			if rest := strings.TrimSpace(strings.TrimPrefix(text, "Dependencies:")); rest != "" {
				second = append(second, rest)
			}
		case !english && indent > 0 && strings.HasSuffix(text, ":") && !strings.Contains(text, ": "):
			depth = indent
		default:
			if _, value, ok := strings.Cut(text, ": "); ok && indent == 0 && strings.TrimSpace(value) == version {
				hasVersion = true
			}
		}
	}
	return hasID && hasVersion, second
}

// wingetSimulate accepts the install of one package version only when the
// source has it and its manifest names no second package.
func wingetSimulate(ctx context.Context, e *Env, id, version string) error {
	argv := wingetShowArgv(e, id, version)
	if argv == nil {
		return errNoWinget
	}
	out, _ := e.Output(ctx, argv)
	found, second := wingetManifest(out, id, version)
	if !found {
		return errNotApplicable
	}
	if len(second) > 0 {
		return errSimulation
	}
	return nil
}

// versionLess compares two dotted versions part by part: numbers as
// numbers, anything else as text. It answers false when they are equal.
func versionLess(a, b string) bool {
	split := func(s string) []string {
		return strings.FieldsFunc(s, func(r rune) bool { return r == '.' || r == '-' || r == '+' || r == '_' })
	}
	x, y := split(a), split(b)
	for i := 0; i < len(x) || i < len(y); i++ {
		p, q := "0", "0"
		if i < len(x) {
			p = x[i]
		}
		if i < len(y) {
			q = y[i]
		}
		m, errM := strconv.ParseUint(p, 10, 64)
		n, errN := strconv.ParseUint(q, 10, 64)
		switch {
		case errM == nil && errN == nil && m != n:
			return m < n
		case errM == nil && errN == nil:
		case p != q:
			return p < q
		}
	}
	return false
}

// The msu kind uses three plain programs, each with separate arguments:
// systeminfo.exe lists the installed updates, expand.exe lists what a
// package file holds, and wusa.exe installs it with /quiet /norestart.

// DirUpdates is the directory of the agent's data directory where the
// operator puts the update package of a KB the snapshot names, as
// "<KB>.msu". The agent downloads nothing.
const DirUpdates = "updates"

// wusa.exe exit codes the agent reads.
const (
	wusaRebootRequired  = 3010
	wusaRestartRequired = 3011
	wusaAlreadyThere    = 0x00240006
	wusaNotApplicable   = 0x80240017
)

var (
	hotfixLineRE = regexp.MustCompile(`^\[[0-9]{1,4}\]:\s*(KB[0-9]{6,8})$`)
	expandLineRE = regexp.MustCompile(`^.*\.msu:\s+(\S.*)$`)
)

func systeminfoArgv(e *Env) []string { return []string{system32(e, "systeminfo.exe")} }

func expandListArgv(e *Env, file string) []string {
	return []string{system32(e, "expand.exe"), "-D", file}
}

func wusaArgv(e *Env, file string) []string {
	return []string{system32(e, "wusa.exe"), file, "/quiet", "/norestart"}
}

// msuFile is where the package of a KB is looked for.
func msuFile(dir, kb string) string { return filepath.Join(dir, DirUpdates, kb+".msu") }

// hotfixList reads the installed updates from systeminfo.exe: the numbered
// lines that hold one KB article each.
func hotfixList(out string) map[string]bool {
	list := map[string]bool{}
	for _, line := range strings.Split(out, "\n") {
		if m := hotfixLineRE.FindStringSubmatch(strings.TrimSpace(line)); m != nil {
			list[m[1]] = true
		}
	}
	return list
}

// packageNames reads "expand.exe -D": the files a package holds.
func packageNames(out string) []string {
	var names []string
	for _, line := range strings.Split(out, "\n") {
		if m := expandLineRE.FindStringSubmatch(strings.TrimSpace(line)); m != nil {
			names = append(names, strings.TrimSpace(m[1]))
		}
	}
	return names
}

// onePackage is the one-package rule for an update package: beside the scan
// catalogue it must hold exactly one cabinet, and that cabinet is the named
// KB. A package that also carries a servicing stack or a second update is a
// second package.
func onePackage(names []string, kb string) error {
	var cabs []string
	for _, n := range names {
		lower := strings.ToLower(n)
		switch {
		case lower == "wsusscan.cab":
		case strings.HasSuffix(lower, ".cab"), strings.HasSuffix(lower, ".psf"), strings.HasSuffix(lower, ".wim"), strings.HasSuffix(lower, ".msu"):
			cabs = append(cabs, lower)
		}
	}
	if len(cabs) == 0 {
		return errNotApplicable
	}
	if len(cabs) != 1 || !strings.Contains(cabs[0], "-"+strings.ToLower(kb)+"-") || !strings.HasSuffix(cabs[0], ".cab") {
		return errSimulation
	}
	return nil
}

// msuCheck is the check before an update install: the package is in the
// updates directory, its signature is valid, and it holds the named KB and
// nothing else. Whether the update applies to this Windows is wusa's own
// answer, which installs nothing when it does not.
func msuCheck(ctx context.Context, e *Env, dir, kb string) (file string, err error) {
	if pack.KBNumber(kb) == "" {
		return "", errNotApplicable
	}
	file = msuFile(dir, kb)
	if info, err := os.Stat(file); err != nil || !info.Mode().IsRegular() {
		return "", errNoPackage
	}
	if e.Signed == nil {
		return "", errors.New("package signatures cannot be checked on this platform")
	}
	if err := e.Signed(file); err != nil {
		return "", fmt.Errorf("%w: %v", errNoPackage, err)
	}
	out, _ := e.Output(ctx, expandListArgv(e, file))
	return file, onePackage(packageNames(out), kb)
}

type exitCoder interface{ ExitCode() int }

// wusaResult reads the exit of wusa.exe.
func wusaResult(err error) (reboot bool, _ error) {
	if err == nil {
		return false, nil
	}
	var exit exitCoder
	if !errors.As(err, &exit) {
		return false, err
	}
	switch uint32(exit.ExitCode()) {
	case wusaRebootRequired, wusaRestartRequired:
		return true, nil
	case wusaAlreadyThere:
		return false, nil
	case wusaNotApplicable:
		return false, errNotApplicable
	}
	return false, err
}

// hotfixes is the list of installed updates, kept for a minute so one pass
// asks systeminfo.exe once.
type hotfixes struct {
	at   time.Time
	list map[string]bool
}

func (a *Agent) hotfixInstalled(ctx context.Context, kb string) (present, known bool) {
	now := a.env.Now()
	if a.hotfix.list == nil || now.Before(a.hotfix.at) || now.Sub(a.hotfix.at) >= time.Minute {
		out, err := a.env.Output(ctx, systeminfoArgv(a.env))
		if err != nil || strings.TrimSpace(out) == "" {
			a.hotfix.list = nil
			return false, false
		}
		a.hotfix = hotfixes{at: now, list: hotfixList(out)}
	}
	return a.hotfix.list[kb], true
}

// windowsInstalled is installedVersion for the Windows kinds.
func (a *Agent) windowsInstalled(ctx context.Context, kind, pkg, fixed string) (string, bool) {
	switch kind {
	case pack.InstallerWinget:
		argv := wingetListArgv(a.env, pkg)
		if argv == nil {
			// One case for the host, whatever the number of lines.
			a.needsHelp(keyNoWinget, RulePatch, "", reasonNoWinget, a.env.Now())
			return "", false
		}
		out, _ := a.env.Output(ctx, argv)
		return wingetListed(out, pkg)
	case pack.InstallerMSU:
		if pack.KBNumber(pkg) == "" {
			return "", false
		}
		present, known := a.hotfixInstalled(ctx, pkg)
		switch {
		case !known:
			return "", false
		case present:
			return fixed, true
		}
		return msuAbsent, true
	}
	return "", false
}

// windowsInstall is one install of a Windows kind, from its check to the
// installer's exit. It reads and changes the host only through e and holds
// no state of the agent, so it can run beside the agent's pass. reboot is
// true when the installer says Windows must restart to finish.
func windowsInstall(ctx context.Context, e *Env, dir, kind, pkg, version string) (reboot bool, err error) {
	switch kind {
	case pack.InstallerWinget:
		list, upgrade := wingetListArgv(e, pkg), wingetUpgradeArgv(e, pkg, version)
		if list == nil || upgrade == nil {
			return false, errNoWinget
		}
		out, _ := e.Output(ctx, list)
		installed, ok := wingetListed(out, pkg)
		if !ok || !versionLess(installed, version) {
			// Not installed, or not older: nothing to upgrade.
			return false, errNotApplicable
		}
		if err := wingetSimulate(ctx, e, pkg, version); err != nil {
			return false, err
		}
		return false, e.Runner.Run(ctx, attach.Command{Argv: upgrade})
	case pack.InstallerMSU:
		file, err := msuCheck(ctx, e, dir, pkg)
		if err != nil {
			return false, err
		}
		return wusaResult(e.Runner.Run(ctx, attach.Command{Argv: wusaArgv(e, file)}))
	}
	return false, fmt.Errorf("installer kind %q is not a Windows kind", kind)
}

type installResult struct {
	caseID uint64
	reboot bool
	err    error
}

// installResults is where an install that ran beside the pass leaves its
// result for the agent's own goroutine.
type installResults struct {
	mu   sync.Mutex
	done []installResult
}

func (r *installResults) add(res installResult) {
	r.mu.Lock()
	r.done = append(r.done, res)
	r.mu.Unlock()
}

func (r *installResults) take() []installResult {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := r.done
	r.done = nil
	return out
}

// startInstall starts the one Windows install a patching case names. The
// result is read by collectInstalls.
func (a *Agent) startInstall(ctx context.Context, c cases.Case) error {
	x := a.extra(c.ID)
	if x.Running || x.Reboot {
		return errInstallRunning
	}
	if err := pack.WindowsLine(pack.SnapshotLine{Product: x.Item, Package: x.Item, FixedVersion: x.Version, Installer: x.Installer}); err != nil {
		return err
	}
	x.Running, a.dirty = true, true
	e, dir, id, kind, pkg, version := a.env, a.dir, c.ID, x.Installer, x.Item, x.Version
	// The install outlives the tap or the pass that started it.
	jobCtx := longCommands(context.WithoutCancel(ctx))
	job := func() {
		reboot, err := windowsInstall(jobCtx, e, dir, kind, pkg, version)
		a.installs.add(installResult{caseID: id, reboot: reboot, err: err})
	}
	if e.Background != nil {
		e.Background(job)
	} else {
		go job()
	}
	return nil
}

// collectInstalls records the Windows installs that finished. The installer's
// exit alone settles nothing: the case moves only when the package database
// shows the fixed version.
func (a *Agent) collectInstalls(ctx context.Context, now time.Time) {
	for _, res := range a.installs.take() {
		x := a.extra(res.caseID)
		x.Running, a.dirty = false, true
		a.hotfix.list = nil // the list of installed updates is read again
		c, ok := a.book.Get(res.caseID)
		if !ok || c.State != cases.Patching || x.Item == "" {
			continue
		}
		line := pack.SnapshotLine{Package: x.Item, FixedVersion: x.Version}
		if res.err == nil && res.reboot {
			a.needsHelp(patchKey("patch-reboot", line), RulePatch, "",
				"The named update was installed and Windows asks for a restart to finish it. The agent does not restart Windows: the operator chooses when.", now)
		}
		installed, known := a.installedVersion(ctx, x.Installer, x.Item, x.Version)
		switch {
		case known && installed == x.Version:
			a.versionMatched(c, now)
			if x.AutoInstalled {
				a.probeAfterInstall(c, x, now)
			}
		case res.err == nil && res.reboot:
			// The update shows as installed after the operator's restart.
			x.Reboot = true
		case errors.Is(res.err, errSimulation):
			a.needsHelp(patchKey("patch-simulation", line), RulePatch, "", reasonSecondPackage, now)
		case errors.Is(res.err, errNoPackage):
			a.needsHelp(patchKey("patch-package", line), RulePatch, "", reasonNoPackage, now)
		case errors.Is(res.err, errNotApplicable):
			a.needsHelp(patchKey("patch-not-applicable", line), RulePatch, "", reasonNotApplicable, now)
		case errors.Is(res.err, errNoWinget):
			a.needsHelp(keyNoWinget, RulePatch, "", reasonNoWinget, now)
		default:
			if res.err != nil {
				a.logf("case %d: install of %s did not finish: %v", c.ID, x.Item, res.err)
			}
			a.needsHelp(patchKey("patch-failed", line), RulePatch, "",
				"The install of the named package failed, or the fixed version is not installed after it.", now)
		}
	}
}

// simulateFailed opens the needs_help case of a check that refused an
// install before it started.
func (a *Agent) simulateFailed(s pack.SnapshotLine, err error, now time.Time) {
	switch {
	case errors.Is(err, errNoPackage):
		a.logf("update %s: no validly signed package at %s: %v", s.Package, msuFile(a.dir, s.Package), err)
		a.needsHelp(patchKey("patch-package", s), RulePatch, "", reasonNoPackage, now)
	case errors.Is(err, errNotApplicable):
		a.needsHelp(patchKey("patch-not-applicable", s), RulePatch, "", reasonNotApplicable, now)
	case errors.Is(err, errNoWinget):
		a.needsHelp(keyNoWinget, RulePatch, "", reasonNoWinget, now)
	case pack.WindowsInstaller(s.Installer):
		a.needsHelp(patchKey("patch-simulation", s), RulePatch, "", reasonSecondPackage, now)
	default:
		a.needsHelp(patchKey("patch-simulation", s), RulePatch, "",
			"A fixed version is known, but the installer simulation would change a package other than the named one. Nothing was installed.", now)
	}
}
