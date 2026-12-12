package agent

import (
	"context"
	"fmt"
	"io/fs"
	"maps"
	"os"
	"path"
	"path/filepath"
	"sort"
	"time"

	cases "web-edge-agent/internal/case"
	"web-edge-agent/internal/checks"
	"web-edge-agent/internal/pack"
	"web-edge-agent/internal/sitefs"
)

// The checks that read files the site's account or a host user owns (the
// script hashes, the secret scan, the persistence items) run off the
// agent's pass. What is under a site root is chosen by the account the
// agent watches; how long the agent's one loop stands still is not. The
// pass starts them and goes on; a later pass files what they found. Each
// file is opened without following a link and without waiting, is read only
// when it is a regular file, and is bounded in size and time
// (checks.Limits). A pass of a check that reaches its budget stops, and the
// next one reads on from where it stopped.

// RuleCheckFailed is the needs_help case of a scheduled check that could
// not run. A check that fails is said, never counted as a clean pass.
const RuleCheckFailed = "check_not_run"

// scanLate is how long a pass of the file checks may run before the agent
// says that it has not come back.
const scanLate = 30 * time.Minute

// scanNotes bounds the lines one pass of the file checks may log.
const scanNotes = 64

// scanResult is what one pass of the file checks hands back to the agent's
// loop. Only the goroutine of the pass writes it, and the loop reads it
// after the pass ended.
type scanResult struct {
	rep checks.Report
	// scripts holds, per site, what the script check read.
	scripts map[string]scriptPass
	// inventory is set when the pass recorded the persistence items.
	inventory checks.Inventory
	recorded  bool
	notes     []string
}

type scriptPass struct {
	now      checks.Baseline
	complete bool
}

func (r *scanResult) note(format string, args ...any) {
	if len(r.notes) < scanNotes {
		r.notes = append(r.notes, fmt.Sprintf(format, args...))
	}
}

// scanJob is a pass of the file checks that is running.
type scanJob struct {
	done    chan *scanResult
	started time.Time
	// accepted is true when the pass reads a baseline the operator just
	// recorded again.
	accepted bool
	// baseline is true when the pass is recording a part of the baseline,
	// and recorded when it added to it.
	baseline bool
	recorded bool
	// hashes holds, per site, the recorded hashes the pass compares with: a
	// copy, because the loop records a new hash when it applies a code fix.
	hashes map[string]map[string]string
}

// hostFiles opens a file of the host by name for the persistence check. The
// last element is not followed when it is a link, and the open does not
// wait: an authorized-keys file belongs to the user whose home it is in.
type hostFiles struct{ root string }

func (h hostFiles) Open(name string) (fs.File, error) {
	if !fs.ValidPath(name) {
		return nil, &fs.PathError{Op: "open", Path: name, Err: fs.ErrInvalid}
	}
	f, _, err := sitefs.Path(filepath.Join(h.root, filepath.FromSlash(name)), os.O_RDONLY)
	if err != nil {
		return nil, err
	}
	return f, nil
}

// persistenceRecord records the persistence items of the host as the
// baseline. It files nothing: what is there on first start is the host.
type persistenceRecord struct {
	root, files fs.FS
	layout      checks.Layout
	into        *scanResult
}

func (r persistenceRecord) Name() string { return checks.RulePersistence }

func (r persistenceRecord) Run() ([]checks.Finding, error) {
	inv, err := checks.CollectFiles(r.root, r.files, r.layout)
	if err != nil {
		return nil, err
	}
	r.into.inventory, r.into.recorded = inv, true
	return nil, nil
}

// deployFor is the approved deploy of one site: each hash the pack
// publishes, for the file it publishes it for.
func deployFor(p *pack.Pack, site Site, goos string) checks.Deploy {
	d := checks.Deploy{Files: map[string]string{}, Fold: goos == "windows"}
	if p == nil {
		return d
	}
	for name, sum := range p.Site.FileHashes {
		if filepath.IsAbs(name) {
			rel, err := sitefs.Rel(site.Root, name)
			if err != nil {
				continue // a file of another site
			}
			name = rel
		}
		d.Files[path.Clean(filepath.ToSlash(name))] = sum
	}
	return d
}

func (a *Agent) cursor(name string) *checks.Cursor {
	if a.cursors == nil {
		a.cursors = map[string]*checks.Cursor{}
	}
	if a.cursors[name] == nil {
		a.cursors[name] = &checks.Cursor{}
	}
	return a.cursors[name]
}

// fileChecks assembles the checks of one pass. It runs on the agent's loop,
// before the pass starts; the checks then run off it and write only to res.
func (a *Agent) fileChecks(res *scanResult) (list []checks.Check, baseline bool, hashes map[string]map[string]string) {
	if a.baseline == nil {
		return nil, false, nil
	}
	hashes = map[string]map[string]string{}
	p := a.store.Current()
	for _, s := range a.cfg.Sites {
		if s.Root == "" {
			continue
		}
		// A tree that is read by handle: it does not leave the site through
		// a link and does not wait on a FIFO put in a file's place.
		root := sitefs.Dir(s.Root)
		name := s.Name
		base := a.baseline.Scripts[name]
		baseline = baseline || base.Open
		base.Files = maps.Clone(base.Files)
		hashes[name] = base.Files
		list = append(list,
			// The check's case is the alert. An armed quarantine is carried
			// out when the pass is filed and is a case of its own.
			checks.Scripts{Site: name, Root: root, Baseline: base, Deploy: deployFor(p, s, a.env.GOOS), Cursor: a.cursor("scripts:" + name),
				Recorded: func(now checks.Baseline, complete bool) {
					res.scripts[name] = scriptPass{now: now, complete: complete}
					if !complete {
						res.note("site %s: the script check read %d files and stopped at its budget; the next pass reads on", name, len(now.Files)+len(now.Unread))
					}
				}},
			checks.Secrets{Site: name, Root: root, Cursor: a.cursor("secrets:" + name),
				Scanned: func(partly int, complete bool) {
					if partly > 0 {
						res.note("site %s: %d files are larger than the secret scan reads; only their start was scanned", name, partly)
					}
					if !complete {
						res.note("site %s: the secret scan stopped at its budget; the next pass reads on", name)
					}
				}})
	}
	if layout, ok := persistenceLayout(a.env.GOOS); ok {
		root, files := os.DirFS(a.hostRoot()), hostFiles{a.hostRoot()}
		if a.baseline.Recorded {
			list = append(list, checks.Persistence{Root: root, Files: files, Layout: layout, Baseline: a.baseline.Persistence})
		} else {
			baseline = true
			list = append(list, persistenceRecord{root: root, files: files, layout: layout, into: res})
		}
	}
	return list, baseline, hashes
}

// startScan starts a pass of the file checks unless one is running.
func (a *Agent) startScan(now time.Time) {
	if a.scan != nil {
		return
	}
	res := &scanResult{scripts: map[string]scriptPass{}}
	list, baseline, hashes := a.fileChecks(res)
	if len(list) == 0 {
		return
	}
	job := &scanJob{done: make(chan *scanResult, 1), started: now, accepted: a.scanAccepted, baseline: baseline, hashes: hashes}
	a.scan, a.scanAccepted = job, false
	run := func() {
		// No case book: the loop files the findings when it takes the pass.
		res.rep = (&checks.Schedule{Checks: list}).RunOnce(now)
		job.done <- res
	}
	if a.env.Scan != nil {
		a.env.Scan(run)
	} else {
		go run()
	}
}

// collectScan files a pass of the file checks that ended. It does not wait
// for one that is still running.
func (a *Agent) collectScan(ctx context.Context, now time.Time) {
	job := a.scan
	if job == nil {
		return
	}
	var res *scanResult
	select {
	case res = <-job.done:
	default:
		if now.Sub(job.started) >= scanLate {
			a.checkTrouble("late", []string{"file checks"}, now)
		}
		return
	}
	a.scan = nil
	a.checkTrouble("late", nil, now)
	for _, line := range res.notes {
		a.logf("%s", line)
	}
	var failed []string
	for _, e := range res.rep.Errors {
		a.logf("check %s could not run: %v", e.Check, e.Err)
		failed = append(failed, e.Check)
	}
	a.checkTrouble("files", failed, now)
	if a.mergeBaseline(res) {
		job.recorded = true
	}

	opened := map[string]bool{}
	for _, f := range res.rep.Findings {
		// A hash the loop recorded while the pass was reading (an applied
		// code fix) is judged by the next pass, against the new record.
		if f.Rule == checks.RuleScriptHash && a.baseline != nil && a.baseline.Scripts[f.Unit].Files[f.Path] != job.hashes[f.Unit][f.Path] {
			continue
		}
		_, created, err := a.book.OpenOnce(cases.Spec{Key: f.Key, Rule: f.Rule, Unit: f.Unit,
			Action: f.Action, State: f.State, Reason: f.Reason}, now)
		if err != nil {
			a.logf("check case not opened: %v", err)
			continue
		}
		if created {
			opened[f.Key], a.dirty = true, true
		}
	}
	if job.accepted {
		a.endAcceptedPersistence(res.rep, now)
	}
	// A script the site already served changed outside an approved deploy:
	// with quarantine armed for that rule, the file is moved aside now.
	for _, f := range res.rep.Findings {
		site, ok := a.site(f.Unit)
		if f.Rule != checks.RuleScriptHash || !opened[f.Key] || !ok || site.Root == "" {
			continue
		}
		a.Signal(ctx, Signal{Kind: SignalFile, From: cases.SourceOS, Rule: f.Rule, Site: site.Name, At: now, Filed: true,
			Path: filepath.Join(site.Root, filepath.FromSlash(f.Path))}, now)
	}
	if job.baseline && job.recorded {
		// The record is made, or a part more of it: the pass that compares
		// with it, or records the next part, does not wait for the next
		// scheduled one. A record that could not be added to waits for it.
		a.startScan(now)
	}
}

// takeBaseline puts what a pass that already ended recorded into the
// baseline, and leaves the pass to be filed by collectScan. It does not
// wait for a pass that is still running.
func (a *Agent) takeBaseline() {
	if a.scan == nil {
		return
	}
	select {
	case res := <-a.scan.done:
		if a.mergeBaseline(res) {
			a.scan.recorded = true
		}
		a.scan.done <- res
	default:
	}
}

// mergeBaseline adds what a pass recorded to the baseline: the script
// hashes of a site whose record is still open, and the persistence items of
// a host that had none. It reports whether it added anything.
func (a *Agent) mergeBaseline(res *scanResult) (changed bool) {
	if a.baseline == nil {
		return false
	}
	for site, got := range res.scripts {
		base, ok := a.baseline.Scripts[site]
		if !ok || !base.Open {
			continue
		}
		if base.Files == nil {
			base.Files = map[string]string{}
		}
		for name, sum := range got.now.Files {
			if _, had := base.Files[name]; !had {
				base.Files[name] = sum
			}
		}
		for name, size := range got.now.Unread {
			if base.Unread == nil {
				base.Unread = map[string]int64{}
			}
			base.Unread[name] = size
		}
		base.Open = !got.complete
		a.baseline.Scripts[site], changed = base, true
	}
	if res.recorded && !a.baseline.Recorded {
		a.baseline.Persistence, a.baseline.Recorded, changed = res.inventory, true, true
	}
	if changed {
		a.saveBaseline()
	}
	return changed
}

func (a *Agent) saveBaseline() {
	if err := writeJSON(filepath.Join(a.dir, FileBaseline), a.baseline); err != nil {
		a.logf("baseline not saved: %v", err)
	}
	a.baselineStamp = fileStamp(filepath.Join(a.dir, FileBaseline))
}

// checkTrouble keeps one needs_help case for each check of a source that
// could not run, and ends the case of one that runs again.
func (a *Agent) checkTrouble(source string, failed []string, now time.Time) {
	if a.checkErrs == nil {
		a.checkErrs = map[string][]string{}
	}
	a.checkErrs[source] = failed
	holding := map[string]bool{}
	var sources []string
	for s := range a.checkErrs {
		sources = append(sources, s)
	}
	sort.Strings(sources)
	for _, s := range sources {
		for _, name := range a.checkErrs[s] {
			k := a.condKey(RuleCheckFailed + ":" + name)
			if !holding[k] {
				holding[k] = true
				a.needsHelp(k, RuleCheckFailed, "", "A scheduled check could not run ("+name+"). What it looks for is not being looked for.", now)
			}
		}
	}
	a.settle(RuleCheckFailed, holding, now)
}
