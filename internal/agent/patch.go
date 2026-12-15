package agent

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"web-edge-agent/internal/agent/wire"
	"web-edge-agent/internal/attach"
	cases "web-edge-agent/internal/case"
	"web-edge-agent/internal/pack"
)

// Versions and patches (SPEC.md section 11). The snapshot in the signed pack
// names the package, the fixed version and the installer kind. The installer
// kinds are the fixed list below: each is one argument template, and the
// pack supplies only the package name and the version. Before an install the
// agent runs the installer's simulation; if it would change any package but
// the named one, nothing is installed. apt and dnf are the Linux kinds;
// winget and msu are the Windows kinds (winpatch.go).

// KeyRestart is the allowlist key prefix that names the one site unit to
// restart after a package's install: "restart:<package>" holds one unit of
// the unit map. The restart waits for its own operator button.
const KeyRestart = "restart:"

var errSimulation = errors.New("the installer simulation would change a package other than the named one")

func cmdList(argvs ...[]string) []attach.Command {
	out := make([]attach.Command, len(argvs))
	for i, argv := range argvs {
		out[i] = attach.Command{Argv: argv}
	}
	return out
}

// installerHere reports whether this host runs installs of that kind.
func (a *Agent) installerHere(kind string) bool {
	switch a.env.GOOS {
	case "linux":
		return kind == "apt" || kind == "dnf"
	case "windows":
		return pack.WindowsInstaller(kind)
	}
	return false
}

// installedVersion asks the package database. ok is false when the package
// is not installed. fixed is the snapshot's fixed version: a Windows update
// has no version of its own, so one that is present answers with it.
func (a *Agent) installedVersion(ctx context.Context, kind, pkg, fixed string) (string, bool) {
	if pack.WindowsInstaller(kind) {
		return a.windowsInstalled(ctx, kind, pkg, fixed)
	}
	argv := []string{"dpkg-query", "-W", "-f=${Version}", pkg}
	if kind == "dnf" {
		argv = []string{"rpm", "-q", "--qf", "%{VERSION}-%{RELEASE}", pkg}
	}
	out, err := a.env.Output(ctx, argv)
	out = strings.TrimSpace(out)
	if err != nil || out == "" || strings.ContainsAny(out, " \t\n") {
		return "", false
	}
	return out, true
}

// older reports whether the installed version is older than the fixed one.
// dpkg compares the two; for rpm any other version than the fixed one is
// reported, and the simulation decides whether an install is possible.
func (a *Agent) older(ctx context.Context, kind, installed, fixed string) bool {
	if installed == fixed {
		return false
	}
	if kind == pack.InstallerWinget {
		return versionLess(installed, fixed)
	}
	if kind == "apt" {
		_, err := a.env.Output(ctx, []string{"dpkg", "--compare-versions", installed, "lt", fixed})
		return err == nil
	}
	return true
}

func installArgv(kind, pkg, version string, simulate bool) []string {
	if kind == "dnf" {
		if simulate {
			return []string{"dnf", "install", "--assumeno", pkg + "-" + version}
		}
		return []string{"dnf", "install", "-y", pkg + "-" + version}
	}
	argv := []string{"apt-get", "install", "--no-install-recommends", "--only-upgrade", "-o", "Dpkg::Options::=--force-confold"}
	if simulate {
		argv = append(argv, "--simulate")
	} else {
		argv = append(argv, "-y")
	}
	return append(argv, pkg+"="+version)
}

func downgradeArgv(kind, pkg, version string, simulate bool) []string {
	if kind == "dnf" {
		if simulate {
			return []string{"dnf", "downgrade", "--assumeno", pkg + "-" + version}
		}
		return []string{"dnf", "downgrade", "-y", pkg + "-" + version}
	}
	argv := []string{"apt-get", "install", "--no-install-recommends", "--allow-downgrades",
		"-o", "Dpkg::Options::=--force-confold"}
	if simulate {
		argv = append(argv, "--simulate")
	} else {
		argv = append(argv, "-y")
	}
	return append(argv, pkg+"="+version)
}

// simulateDowngrade runs the installer's simulation of a rollback and
// accepts it only when the one package it would change is the named one, as
// simulate does for an install.
func (a *Agent) simulateDowngrade(ctx context.Context, kind, pkg, version string) error {
	out, _ := a.env.Output(ctx, downgradeArgv(kind, pkg, version, true))
	names := simulationNames(kind, out)
	if len(names) == 0 {
		return errSimulation
	}
	for _, n := range names {
		if n != pkg {
			return errSimulation
		}
	}
	return nil
}

// simulationNames returns the packages a simulation would change.
func simulationNames(kind, out string) []string {
	var names []string
	section := false
	for _, line := range strings.Split(out, "\n") {
		f := strings.Fields(line)
		if kind == "apt" {
			if len(f) >= 2 && (f[0] == "Inst" || f[0] == "Remv" || f[0] == "Conf" || f[0] == "Purg") {
				names = append(names, f[1])
			}
			continue
		}
		// dnf prints a table: a heading such as "Upgrading:", then one
		// indented row per package, up to "Transaction Summary".
		switch {
		case strings.HasPrefix(line, "Transaction Summary"):
			section = false
		case len(f) > 0 && !strings.HasPrefix(line, " ") && strings.HasSuffix(strings.TrimSpace(line), ":"):
			section = true
		case section && len(f) > 0 && strings.HasPrefix(line, " "):
			names = append(names, f[0])
		}
	}
	return names
}

// simulate runs the installer's simulation and accepts it only when the one
// package it would change is the named one.
func (a *Agent) simulate(ctx context.Context, kind, pkg, version string) error {
	switch kind {
	case pack.InstallerWinget:
		return wingetSimulate(ctx, a.env, pkg, version)
	case pack.InstallerMSU:
		_, err := msuCheck(ctx, a.env, a.dir, pkg)
		return err
	}
	out, _ := a.env.Output(ctx, installArgv(kind, pkg, version, true))
	names := simulationNames(kind, out)
	if len(names) == 0 {
		return errSimulation
	}
	for _, n := range names {
		if n != pkg {
			return errSimulation
		}
	}
	return nil
}

func snapshotLine(p *pack.Pack, pkg, version, kind string) bool {
	if p == nil {
		return false
	}
	for _, s := range p.Rule.Snapshot {
		if s.Package == pkg && s.FixedVersion == version && s.Installer == kind {
			return true
		}
	}
	return false
}

// restartUnit returns the unit the pack names for a restart after pkg's
// install. sshd, the service manager, the agent and the front door are never
// touched by a web rule.
func restartUnit(p *pack.Pack, pkg string) string {
	list := p.Site.Allowlists[KeyRestart+pkg]
	if len(list) != 1 || !unitRE.MatchString(list[0]) {
		return ""
	}
	unit := list[0]
	for _, prefix := range []string{"ssh", "wea-", "systemd-", "dbus"} {
		if strings.HasPrefix(unit, prefix) {
			return ""
		}
	}
	for _, units := range p.Site.UnitMap {
		for _, u := range units {
			if u == unit {
				return unit
			}
		}
	}
	return ""
}

func patchKey(kind string, s pack.SnapshotLine) string {
	return kind + ":" + s.Package + ":" + s.FixedVersion
}

// scanVersions compares each snapshot line with the package database. A
// package older than its fixed version opens one patching case that names
// the package. With vendor_patch armed that one install is pre-authorized;
// otherwise it waits for the operator's button.
func (a *Agent) scanVersions(ctx context.Context, now time.Time) {
	p := a.store.Current()
	if p == nil {
		return
	}
	a.collectInstalls(ctx, now)
	armed := false
	for _, r := range p.Site.Releases {
		armed = armed || r == cases.VendorPatch
	}
	for _, s := range p.Rule.Snapshot {
		if !a.installerHere(s.Installer) {
			continue
		}
		if err := pack.WindowsLine(s); err != nil {
			a.needsHelp(patchKey("patch-line", s), RulePatch, "",
				"A snapshot line of the pack in force names a Windows package or update the agent cannot ask the installer for. Nothing was installed for it.", now)
			continue
		}
		installed, ok := a.installedVersion(ctx, s.Installer, s.Package, s.FixedVersion)
		if !ok {
			continue
		}
		key := patchKey("patch", s)
		if existing, found := a.book.ByKey(key); found {
			if existing.State == cases.Patching && installed == s.FixedVersion {
				a.versionMatched(existing, now)
			}
			continue
		}
		if !a.older(ctx, s.Installer, installed, s.FixedVersion) {
			continue
		}
		if err := a.simulate(ctx, s.Installer, s.Package, s.FixedVersion); err != nil {
			a.simulateFailed(s, err, now)
			continue
		}
		unit := restartUnit(p, s.Package)
		c, created, err := a.book.OpenOnce(cases.Spec{Key: key, Rule: RulePatch, Unit: unit, Action: cases.UpgradePackage,
			State: cases.Patching, Reason: "The installed package is older than the fixed version in the snapshot."}, now)
		if err != nil || !created {
			continue
		}
		x := a.extra(c.ID)
		x.Item, x.Version, x.Installer, x.Restart, x.PrevVersion = s.Package, s.FixedVersion, s.Installer, unit, installed
		autoInstall := a.unitSitesAuto(unit)
		if armed || autoInstall {
			x.AutoInstalled = autoInstall
			if err := a.install(ctx, c, now); err != nil {
				a.logf("case %d: pre-authorized install did not finish: %v", c.ID, err)
			}
		}
	}
}

// versionMatched records that the named package is at the fixed version. The
// case resolves unless it names a restart that still waits for its button, or
// a previous version is recorded (the operator may undo the install).
func (a *Agent) versionMatched(c cases.Case, now time.Time) {
	x := a.extra(c.ID)
	x.Installed, x.Reboot, a.dirty = true, false, true
	if x.Restart == "" && x.PrevVersion == "" {
		a.book.Move(c.ID, cases.Resolved, cases.CauseVersionMatched, now)
	}
}

// install runs the one install a patching case names: the package, version
// and installer kind recorded when the case opened, and only while the pack
// in force still has that snapshot line.
func (a *Agent) install(ctx context.Context, c cases.Case, now time.Time) error {
	x := a.extra(c.ID)
	if x.Updates != nil {
		// The case of the package manager's security updates.
		return a.installUpdatesTapped(ctx, c, now)
	}
	line := pack.SnapshotLine{Package: x.Item, FixedVersion: x.Version}
	if !a.installerHere(x.Installer) || !snapshotLine(a.store.Current(), x.Item, x.Version, x.Installer) {
		return errors.New("the pack in force no longer names this install")
	}
	if pack.WindowsInstaller(x.Installer) {
		return a.startInstall(ctx, c)
	}
	if err := a.simulate(ctx, x.Installer, x.Item, x.Version); err != nil {
		a.needsHelp(patchKey("patch-simulation", line), RulePatch, "",
			"A fixed version is known, but the installer simulation would change a package other than the named one. Nothing was installed.", now)
		return err
	}
	err := a.run(ctx, cmdList(ownUnit(installArgv(x.Installer, x.Item, x.Version, false))))
	if installed, ok := a.installedVersion(ctx, x.Installer, x.Item, x.Version); err == nil && (!ok || installed != x.Version) {
		err = fmt.Errorf("the installed version is not %s after the install", x.Version)
	}
	if err != nil {
		a.needsHelp(patchKey("patch-failed", line), RulePatch, "",
			"The install of the named package failed, or the fixed version is not installed after it.", now)
		return err
	}
	a.versionMatched(c, now)
	if x.AutoInstalled && x.Restart != "" && a.unitSitesAuto(x.Restart) {
		if err := a.restart(ctx, c, now); err != nil {
			a.logf("case %d: auto restart did not finish: %v", c.ID, err)
		}
	}
	if x.AutoInstalled {
		a.probeAfterInstall(c, x, now)
	}
	return nil
}

// restart restarts the one unit a patching case names, after its install.
func (a *Agent) restart(ctx context.Context, c cases.Case, now time.Time) error {
	x := a.extra(c.ID)
	p := a.store.Current()
	if p == nil || x.Restart == "" || restartUnit(p, x.Item) != x.Restart {
		return errors.New("the pack in force no longer names this restart")
	}
	var cmds []attach.Command
	switch a.env.GOOS {
	case "linux":
		cmds = cmdList([]string{"systemctl", "restart", x.Restart})
	case "windows":
		// The application pool or the service the pack says the unit is:
		// stopped, then started. Windows itself is never restarted.
		kind, name, ok := a.holdTarget(p, x.Restart)
		if !ok {
			return errors.New("the pack in force does not say what kind of unit this restart names")
		}
		cmds = append(a.HoldCommands(kind, name, false), a.HoldCommands(kind, name, true)...)
	default:
		return errors.New("the pack in force no longer names this restart")
	}
	if err := a.run(ctx, cmds); err != nil {
		a.needsHelp("restart-failed:"+x.Restart, RulePatch, x.Restart, "The approved restart of the unit failed.", now)
		return err
	}
	x.Restart = ""
	a.dirty = true
	if x.PrevVersion == "" {
		_, err := a.book.Move(c.ID, cases.Resolved, cases.CauseVersionMatched, now)
		return err
	}
	return nil
}

// undoInstall reinstalls the previous version of the package a patching case
// names. When the previous version cannot be installed, the case moves to
// needs_help with Acknowledge.
func (a *Agent) undoInstall(ctx context.Context, c cases.Case, now time.Time) error {
	x := a.extra(c.ID)
	if x.PrevVersion == "" {
		return errors.New("no previous version recorded")
	}
	p := a.store.Current()
	if p == nil {
		return errors.New("no pack in force")
	}
	var err error
	switch {
	case x.Installer == "apt" || x.Installer == "dnf":
		// The rollback is an install too: its simulation must change the
		// named package and nothing else.
		if err := a.simulateDowngrade(ctx, x.Installer, x.Item, x.PrevVersion); err != nil {
			a.needsHelp("undo-install-simulation:"+x.Item, RulePatch, "",
				"The installer simulation of the rollback would change a package other than the named one. Nothing was downgraded; the installed version stays.", now)
			return err
		}
		argv := downgradeArgv(x.Installer, x.Item, x.PrevVersion, false)
		err = a.run(ctx, cmdList(argv))
		if err == nil {
			if v, ok := a.installedVersion(ctx, x.Installer, x.Item, x.PrevVersion); !ok || v != x.PrevVersion {
				err = fmt.Errorf("the installed version is not %s after the rollback", x.PrevVersion)
			}
		}
	case x.Installer == pack.InstallerWinget:
		argv := []string{"winget", "install", "--id", x.Item, "--version", x.PrevVersion, "--exact", "--accept-source-agreements", "--accept-package-agreements", "--silent"}
		err = a.run(ctx, cmdList(argv))
	case x.Installer == pack.InstallerMSU:
		kb := pack.KBNumber(x.Item)
		if kb == "" {
			err = fmt.Errorf("no KB number in %q", x.Item)
		} else {
			argv := []string{"wusa", "/uninstall", "/kb:" + kb, "/quiet", "/norestart"}
			err = a.run(ctx, cmdList(argv))
		}
	default:
		err = fmt.Errorf("installer %q does not support undo", x.Installer)
	}
	if err != nil {
		a.needsHelp("undo-install-failed:"+x.Item, RulePatch, "",
			"The undo of a package install failed: the previous version could not be reinstalled.", now)
		return err
	}
	x.PrevVersion = ""
	a.dirty = true
	_, err = a.book.Move(c.ID, cases.Resolved, cases.CauseOperatorAcknowledged, now)
	return err
}

// probeAfterInstall sends a health probe for each site whose unit was
// auto-installed. When the probe answer says the site is unhealthy,
// handleInstallProbed rolls back to the previous version.
func (a *Agent) probeAfterInstall(c cases.Case, x *extra, now time.Time) {
	urls := a.installProbeURLs(c, x)
	if len(urls) == 0 {
		return
	}
	id := a.probe(urls)
	if id == 0 {
		return
	}
	x.InstallProbeID, x.InstallProbeAt = id, now
	a.dirty = true
}

// installProbeURLs are the health probes of the sites whose unit an install
// names: the unit it restarted, or the unit of its case.
func (a *Agent) installProbeURLs(c cases.Case, x *extra) []string {
	p := a.store.Current()
	if p == nil {
		return nil
	}
	var urls []string
	unit := x.Restart
	if unit == "" {
		unit = c.Unit
	}
	sites := make([]string, 0, len(p.Site.UnitMap))
	for site := range p.Site.UnitMap {
		sites = append(sites, site)
	}
	sort.Strings(sites)
	for _, site := range sites {
		for _, u := range p.Site.UnitMap[site] {
			if u == unit {
				if s, ok := a.site(site); ok && len(s.Probes) > 0 {
					urls = append(urls, s.Probes[0])
				}
			}
		}
	}
	return urls
}

// handleInstallProbed processes a probe answer for an auto-installed package.
// A failing probe rolls back to the previous version.
//
// The answer comes from the notifier, which runs the probe for the agent.
// It is taken only as an answer to the agent's own probe: its id, and one
// status for each address the agent asked about. The rollback it can start
// is bounded the way an install is: only to the version the package
// database reported before the install, and only when the installer's
// simulation changes that one package.
func (a *Agent) handleInstallProbed(ctx context.Context, m wire.Probed, now time.Time) bool {
	for _, c := range a.book.List() {
		if c.State != cases.Patching {
			continue
		}
		x := a.extras[c.ID]
		if x == nil || x.InstallProbeID != m.ID {
			continue
		}
		x.InstallProbeID, a.dirty = 0, true
		if want := len(a.installProbeURLs(c, x)); len(m.Status) != want {
			a.logf("case %d: the probe answer holds %d statuses for %d addresses; it is not taken", c.ID, len(m.Status), want)
			a.Dropped++
			return true
		}
		for _, s := range m.Status {
			if failing(s) {
				prev := x.PrevVersion
				a.logf("case %d: health probe failed after auto install, rolling back to %s", c.ID, prev)
				if err := a.undoInstall(ctx, c, now); err != nil {
					a.logf("case %d: auto rollback failed: %v", c.ID, err)
				} else {
					a.needsHelp("auto-install-rollback:"+x.Item, RulePatch, c.Unit,
						"The health probe the notifier ran for the agent failed after an automatic package install; rolled back to "+prev+".", now)
				}
				return true
			}
		}
		return true
	}
	return false
}
