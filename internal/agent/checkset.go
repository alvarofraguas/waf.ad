package agent

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"sort"
	"strings"
	"time"

	cases "web-edge-agent/internal/case"
	"web-edge-agent/internal/checks"
	"web-edge-agent/internal/dbaudit"
	"web-edge-agent/internal/pack"
)

// Rule ids of the cases the agent itself opens.
const (
	RuleBypassed  = "frontdoor.bypassed"
	RulePackCopy  = "pack.front-door-copy"
	RulePatch     = "version.fixed-available"
	RuleAuditPack = "db_audit_entry_unusable"
)

// KeyAudit is the allowlist key prefix that names a database audit log in
// the site part of the pack: "db-audit:<engine>:<unit>". The first value is
// the absolute path of the log that engine already writes on this host. Each
// further value is one forbidden statement as "name|role|phrase"; role may
// be empty.
const KeyAudit = "db-audit:"

// baseline is the record made on first start (SPEC.md section 12).
type baseline struct {
	Scripts     map[string]checks.Baseline `json:"scripts"`
	Persistence checks.Inventory           `json:"persistence"`
	// Recorded is true once the persistence items were collected.
	Recorded bool `json:"recorded"`
}

func (a *Agent) hostRoot() string { return hostRootFor(a.cfg, a.env.GOOS) }

func hostRootFor(cfg *Config, goos string) string {
	switch {
	case cfg.HostRoot != "":
		return cfg.HostRoot
	case goos == "windows":
		drive := os.Getenv("SystemDrive")
		if drive == "" {
			drive = "C:"
		}
		return drive + `\`
	}
	return "/"
}

func persistenceLayout(goos string) (checks.Layout, bool) {
	switch goos {
	case "linux":
		return checks.LinuxLayout, true
	case "windows":
		return checks.WindowsLayout, true
	}
	return checks.Layout{}, false
}

// AcceptBaseline is "agent baseline -accept": the operator says the
// persistence items on the host now (services, timers, cron entries,
// authorized keys, scheduled tasks, IIS modules) are the host as it should
// be. It records them as the persistence baseline, keeping the recorded
// script hashes, and returns how many items it recorded. The running agent
// reads the record on its next scheduled pass: a finding for an item now in
// the record ends, and an item that appears later is found again.
func AcceptBaseline(dir string, cfg *Config, env *Env) (int, error) {
	layout, ok := persistenceLayout(env.GOOS)
	if !ok {
		return 0, errors.New("no persistence check on this platform")
	}
	path := filepath.Join(dir, FileBaseline)
	var b baseline
	if _, err := readJSON(path, &b); err != nil {
		return 0, fmt.Errorf("%s: %w; move it aside to record a new one", path, err)
	}
	root := hostRootFor(cfg, env.GOOS)
	inv, err := checks.CollectFiles(os.DirFS(root), hostFiles{root}, layout)
	if err != nil {
		return 0, err
	}
	b.Persistence, b.Recorded = inv, true
	if b.Scripts == nil {
		b.Scripts = map[string]checks.Baseline{}
	}
	if err := writeJSON(path, &b); err != nil {
		return 0, err
	}
	return len(inv), nil
}

func (a *Agent) feedCommand() []string {
	if a.env.GOOS == "windows" {
		return []string{"sc.exe", "query", "Sysmon64"}
	}
	return []string{"auditctl", "-s"}
}

// sysmonFeature asks for Sysmon under the name it has where Windows ships
// it as a feature of its own (Windows Server 2025): the service is Sysmon
// there, and Sysmon64 where the 64-bit program of the download installed it.
var sysmonFeature = []string{"sc.exe", "query", "Sysmon"}

// feedStatus returns the status text of the exec feed. On Windows it is the
// answer for the first of Sysmon's two service names that runs.
func (a *Agent) feedStatus(ctx context.Context) (string, error) {
	out, err := a.env.Output(ctx, a.feedCommand())
	if a.env.GOOS != "windows" || err == nil && checks.SysmonRunning(out) {
		return out, err
	}
	if other, otherErr := a.env.Output(ctx, sysmonFeature); otherErr == nil && checks.SysmonRunning(other) {
		return other, nil
	}
	return out, err
}

// buildChecks assembles the scheduled checks and the audit readers from the
// configuration and the pack in force. Every check only reads. The agent
// does not install the exec feed, an audit log or an engine.
func (a *Agent) buildChecks(now time.Time) {
	if a.baseline == nil {
		a.baseline = &baseline{}
		if _, err := readJSON(filepath.Join(a.dir, FileBaseline), a.baseline); err != nil {
			a.logf("baseline not read, recording it again: %v", err)
			a.baseline = &baseline{}
		}
		if a.baseline.Scripts == nil {
			a.baseline.Scripts = map[string]checks.Baseline{}
		}
		a.baselineStamp = fileStamp(filepath.Join(a.dir, FileBaseline))
	}
	p := a.store.Current()
	changed := false
	var list []checks.Check
	if a.env.GOOS == "linux" || a.env.GOOS == "windows" {
		// The daemon and its rules: a feed that runs with no rule loaded
		// writes nothing the rules can read.
		list = append(list, feedCheck{a: a})
	}
	// The checks that read site and home files are not in this list: they
	// run off the pass (filechecks.go). A site with no record yet gets an
	// open one, which the first pass of those checks fills.
	record := false
	for _, s := range a.cfg.Sites {
		if s.Root == "" {
			continue
		}
		base, ok := a.baseline.Scripts[s.Name]
		if !ok {
			base = checks.Baseline{Site: s.Name, Files: map[string]string{}, Open: true}
			a.baseline.Scripts[s.Name], changed = base, true
		}
		record = record || base.Open
	}
	if _, ok := persistenceLayout(a.env.GOOS); ok && !a.baseline.Recorded {
		record = true
	}
	if a.env.GOOS == "linux" || a.env.GOOS == "windows" {
		for _, path := range a.cfg.AttachRecords {
			list = append(list, attachmentCheck{a: a, path: path})
		}
	}
	if changed {
		a.saveBaseline()
	}
	a.schedule = &checks.Schedule{Book: a.book, Checks: list, Every: a.cfg.checksEvery()}
	a.buildWatchers(p, now)
	if record {
		a.startScan(now)
		a.takeBaseline()
	}
}

// AuditSources reads the database audit logs the pack names. An entry that
// cannot be used is returned by key; the caller opens one needs_help case
// for it and that reader does not pretend to run.
func AuditSources(p *pack.Pack) (sources []dbaudit.Source, paths []string, bad []string) {
	if p == nil {
		return nil, nil, nil
	}
	units := map[string]bool{}
	for _, list := range p.Site.UnitMap {
		for _, u := range list {
			units[u] = true
		}
	}
	var keys []string
	for key := range p.Site.Allowlists {
		if strings.HasPrefix(key, KeyAudit) {
			keys = append(keys, key)
		}
	}
	sort.Strings(keys)
	for _, key := range keys {
		engine, unit, _ := strings.Cut(strings.TrimPrefix(key, KeyAudit), ":")
		values := p.Site.Allowlists[key]
		src := dbaudit.Source{Engine: dbaudit.Engine(engine), Unit: unit}
		ok := dbaudit.ValidEngine(src.Engine) && units[unit] && len(values) >= 2 && filepath.IsAbs(values[0])
		for _, v := range values[min(1, len(values)):] {
			parts := strings.Split(v, "|")
			if len(parts) != 3 {
				ok = false
				break
			}
			src.Forbid = append(src.Forbid, dbaudit.Forbid{Name: parts[0], Role: parts[1], Phrase: parts[2]})
		}
		if !ok {
			bad = append(bad, key)
			continue
		}
		sources = append(sources, src)
		paths = append(paths, values[0])
	}
	return sources, paths, bad
}

func hashKey(prefix, text string) string {
	sum := sha256.Sum256([]byte(text))
	return prefix + ":" + hex.EncodeToString(sum[:])[:24]
}

// buildWatchers keeps one reader per audit log the pack names. A reader
// whose entry did not change keeps its position in the log.
func (a *Agent) buildWatchers(p *pack.Pack, now time.Time) {
	sources, paths, bad := AuditSources(p)
	a.badAudit = map[string]bool{}
	for _, key := range bad {
		k := a.condKey(hashKey(RuleAuditPack, key))
		a.badAudit[k] = true
		a.needsHelp(k, RuleAuditPack, "",
			"A database audit entry in the pack cannot be used. That statement rule is not running.", now)
	}
	var next []*dbaudit.Watcher
	for i, src := range sources {
		// The log is opened through a read-only view of its volume.
		volume := filepath.VolumeName(paths[i]) + string(filepath.Separator)
		rel, err := filepath.Rel(volume, paths[i])
		if err != nil {
			continue
		}
		src.Path = filepath.ToSlash(rel)
		var w *dbaudit.Watcher
		for _, old := range a.watchers {
			if reflect.DeepEqual(old.Source, src) {
				w = old
			}
		}
		if w == nil {
			w = &dbaudit.Watcher{FS: os.DirFS(volume), Book: a.book, Source: src}
		}
		next = append(next, w)
	}
	a.watchers = next
}

// statementHold holds the site unit of a database audit entry for one
// forbidden statement. It acts only when the pack arms hold_service for the
// statement rule and the statement rule that matched names a database role,
// the role the audit line names: the unit that owns that role is stopped, so
// the role reads nothing more. Unarmed, or for a rule that names no role,
// the statement stays an alert_only case. covered is true when a held case
// stands for the statement.
func (a *Agent) statementHold(ctx context.Context, src dbaudit.Source, m dbaudit.Match, now time.Time) (covered bool) {
	s := Signal{From: cases.SourceOS, Rule: dbaudit.RuleStatement, Unit: src.Unit, At: now}
	if a.armed(s) != cases.HoldService || m.Record.User == "" || !m.InCode {
		return false
	}
	named := false
	for _, f := range src.Forbid {
		named = named || f.Name == m.Rule && f.Role != "" && strings.EqualFold(f.Role, m.Record.User)
	}
	return named && a.hold(ctx, s, now)
}

// pollAudit reads the new lines of every audit log. A matching line opens a
// case in the book; the statement text stays in the log on the host. Each
// reader files into a book of its own for the pass and the agent copies
// what it opened into the case book, so a statement that an armed
// hold_service answers is one held case and not an alert beside it.
func (a *Agent) pollAudit(ctx context.Context, now time.Time) {
	unusable := map[string]bool{}
	for k := range a.badAudit {
		unusable[k] = true
	}
	missing := map[string]bool{}
	// inCode holds, per unit, the cases of the statements this pass read
	// that are code and not text the application stored.
	inCode := map[string][]uint64{}
	for _, w := range a.watchers {
		w.Book = cases.NewBook()
		id := string(w.Source.Engine) + "\x00" + w.Source.Path
		rep, err := w.Poll(now)
		if err != nil {
			k := a.condKey(hashKey(RuleAuditPack, id))
			unusable[k] = true
			a.needsHelp(k, RuleAuditPack, w.Source.Unit,
				"A database audit entry in the pack cannot be used. That statement rule is not running.", now)
			continue
		}
		matches := map[uint64]dbaudit.Match{}
		for _, m := range rep.Matches {
			matches[m.CaseID] = m
		}
		for _, c := range rep.Opened {
			spec := cases.Spec{Rule: c.Rule, Unit: c.Unit, Action: c.Action, State: c.State, Reason: c.Reason}
			switch c.Rule {
			case dbaudit.RuleMissing:
				spec.Key = a.condKey(hashKey(dbaudit.RuleMissing, id))
				missing[spec.Key] = true
				if _, created, err := a.book.OpenOnce(spec, now); err == nil && created {
					a.dirty = true
				}
				continue
			case dbaudit.RuleStatement:
				if m, ok := matches[c.ID]; ok {
					if a.statementHold(ctx, w.Source, m, now) {
						a.dirty = true
						continue
					}
					// One case stands for the unit and the statement rule.
					if id, filed := a.statement(m, spec, now); filed && m.InCode {
						if !slices.Contains(inCode[c.Unit], id) {
							inCode[c.Unit] = append(inCode[c.Unit], id)
						}
					}
					continue
				}
			}
			if _, err := a.book.Open(spec, now); err != nil {
				a.logf("audit case not opened: %v", err)
			}
			a.dirty = true
		}
	}
	// The statements of this pass ran since the pass before it.
	if !a.auditAt.IsZero() {
		for unit, ids := range inCode {
			a.statementSource(ctx, unit, ids, a.auditAt, now)
		}
	}
	a.auditAt = now
	// An entry that is usable again, and a log that is readable again, end
	// their needs_help cases.
	a.settle(RuleAuditPack, unusable, now)
	a.settle(dbaudit.RuleMissing, missing, now)
	a.auditDown = len(unusable)+len(missing) > 0
}

// runChecks is one scheduled pass: the read-only checks, the pack expiry,
// the service list, the egress table, and the version snapshot.
func (a *Agent) runChecks(ctx context.Context, now time.Time) {
	// "agent baseline -accept" wrote a new record: read it, and end the
	// persistence findings it now holds.
	if a.baseline != nil && fileStamp(filepath.Join(a.dir, FileBaseline)) != a.baselineStamp {
		a.logf("the baseline was recorded again; the persistence check reads the new record")
		a.baseline, a.scanAccepted = nil, true
		a.buildChecks(now)
	}
	rep := a.schedule.RunOnce(now)
	// The file checks run off this pass: take the one that ended, start the
	// next, and take it too when it is already back.
	a.collectScan(ctx, now)
	a.startScan(now)
	a.collectScan(ctx, now)
	// The feed and its rules are back: the case that said they were missing
	// ends by itself.
	holding := map[string]bool{}
	for _, f := range rep.Findings {
		holding[f.Key] = true
	}
	// With the daemon gone the rules cannot be listed: the case that said a
	// rule was missing is not judged in this pass.
	if holding[a.condKey(checks.RuleExecFeed)] {
		holding[a.condKey(checks.RuleExecFeed+feedRulesSuffix)] = true
	}
	a.settle(checks.RuleExecFeed, holding, now)
	a.feedDown = holding[a.condKey(checks.RuleExecFeed)]
	a.rulesDown = holding[a.condKey(checks.RuleExecFeed+feedRulesSuffix)]
	a.attachDrift = false
	for _, f := range rep.Findings {
		a.attachDrift = a.attachDrift || f.Rule == checks.RuleAttachDrift
	}
	var failed []string
	for _, e := range rep.Errors {
		a.logf("check %s could not run: %v", e.Check, e.Err)
		failed = append(failed, e.Check)
	}
	a.checkTrouble("pass", failed, now)
	if len(rep.Stopped) > 0 {
		a.logf("rule groups not running: %s", strings.Join(rep.Stopped, ", "))
	}
	a.runPosture(ctx, now)
	a.checkIntegrity(ctx, now)
	a.reapplyBlocks(ctx, now)
	a.store.CheckExpiry(now)
	if a.env.GOOS == "linux" {
		if out, err := a.env.Output(ctx, []string{"systemctl", "list-units", "--type=service", "--state=running", "--no-legend", "--plain"}); err == nil {
			a.host.Services = nil
			for _, line := range strings.Split(out, "\n") {
				if f := strings.Fields(line); len(f) > 0 && unitRE.MatchString(f[0]) && len(a.host.Services) < 512 {
					a.host.Services = append(a.host.Services, f[0])
				}
			}
		}
	}
	a.SyncPack(ctx, now, true)
	a.scanVersions(ctx, now)
	a.lastPass = now
	a.dirty = true
}

// endAcceptedPersistence resolves, as acknowledged by the operator who ran
// "agent baseline -accept" on the host, each open persistence case whose
// item is in the record now: the pass under the new record no longer finds
// it.
func (a *Agent) endAcceptedPersistence(rep checks.Report, now time.Time) {
	found := map[string]bool{}
	for _, f := range rep.Findings {
		found[f.Key] = true
	}
	for _, c := range a.book.List() {
		if c.Rule != checks.RulePersistence || c.State != cases.Open || found[c.Key] {
			continue
		}
		if _, err := a.book.Move(c.ID, cases.Resolved, cases.CauseOperatorAcknowledged, now); err == nil {
			a.dirty = true
		}
	}
}

// superviseLine is one notice of "attach supervise", as cmd/attach writes it.
type superviseLine struct {
	At          time.Time `json:"at"`
	State       string    `json:"state"`
	FirstBypass bool      `json:"first_bypass"`
	Down        bool      `json:"down"`
	Error       string    `json:"error,omitempty"`
}

const (
	supervisorUnit = "wea-attach.service"
	// supervisorService is the Windows service install.ps1 registers.
	supervisorService = "wea-attach-supervise"
	maxSupervisor     = 64 << 10
)

// supervisorOutput returns the supervisor's recent notices: the tail of its
// log file, or on Linux the tail of its journal.
func (a *Agent) supervisorOutput(ctx context.Context) (string, error) {
	if a.cfg.SupervisorLog != "" {
		data, err := os.ReadFile(a.cfg.SupervisorLog)
		if err != nil {
			return "", err
		}
		if len(data) > maxSupervisor {
			data = data[len(data)-maxSupervisor:]
		}
		return string(data), nil
	}
	if a.env.GOOS != "linux" {
		return "", errors.New("no supervisor log is configured")
	}
	return a.env.Output(ctx, []string{"journalctl", "-u", supervisorUnit, "-o", "cat", "-n", "100", "--no-pager"})
}

// readSupervisor marks the host bypassed or ok from the supervisor's
// notices and opens the one needs_help case of each bypass (SPEC.md section
// 6.4). The supervisor acts on its own; the agent only records.
func (a *Agent) readSupervisor(ctx context.Context) {
	out, err := a.supervisorOutput(ctx)
	if err != nil {
		return
	}
	for _, text := range strings.Split(out, "\n") {
		var line superviseLine
		if json.Unmarshal([]byte(strings.TrimSpace(text)), &line) != nil || !line.At.After(a.st.SupervisorAt) {
			continue
		}
		a.st.SupervisorAt, a.dirty = line.At, true
		if line.State == "ok" {
			a.host.State = HostOK
			// The front door is back in the request path: the case that
			// said the host was bypassed ends by itself.
			for _, c := range a.book.List() {
				if c.Rule != RuleBypassed || c.State != cases.NeedsHelp {
					continue
				}
				if _, err := a.book.Move(c.ID, cases.Resolved, cases.CauseConditionCleared, line.At); err == nil {
					a.extra(c.ID).Held = false
				}
			}
			continue
		}
		if line.State != "bypassed" && line.State != "bypassed_until_operator" {
			continue
		}
		a.host.State = HostBypassed
		var open uint64
		for _, c := range a.book.List() {
			if c.Rule == RuleBypassed && c.State == cases.NeedsHelp {
				open = c.ID
			}
		}
		if line.FirstBypass || open == 0 {
			a.host.BypassCount++
			c, err := a.book.Open(cases.Spec{Rule: RuleBypassed, Action: cases.AlertOnly, State: cases.NeedsHelp,
				Reason: "The front door stopped and the redirect was removed. The site is served unfiltered."}, line.At)
			if err != nil {
				continue
			}
			open = c.ID
		}
		if line.State == "bypassed_until_operator" {
			a.extra(open).Held = true
		}
	}
}

// returnHost is the operator button that puts a bypassed host back behind
// the front door. The supervisor owns the redirect; its operator path is a
// restart of the supervisor, which attaches again and gives the front door
// the bypass time to answer.
func (a *Agent) returnHost(ctx context.Context, c cases.Case, now time.Time) error {
	var err error
	switch a.env.GOOS {
	case "linux":
		err = a.run(ctx, cmdList([]string{"systemctl", "restart", supervisorUnit}))
	case "windows":
		// The supervisor is a Windows service. "net stop" returns when it
		// has stopped, so the start that follows finds it stopped.
		cmds := cmdList([]string{"net.exe", "stop", supervisorService}, []string{"net.exe", "start", supervisorService})
		cmds[0].MayFail = true
		err = a.run(ctx, cmds)
	default:
		err = errors.New("no supervisor on this platform")
	}
	if err != nil {
		return err
	}
	a.host.State, a.host.BypassCount = HostOK, 0
	a.extra(c.ID).Held = false
	_, err = a.book.Move(c.ID, cases.Resolved, cases.CauseOperatorActed, now)
	return err
}
