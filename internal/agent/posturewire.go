package agent

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"web-edge-agent/cmd/frontdoor/operator"
	cases "web-edge-agent/internal/case"
	"web-edge-agent/internal/codefix"
	"web-edge-agent/internal/frontdoor"
	"web-edge-agent/internal/posture"
	"web-edge-agent/internal/telegram"
)

// The posture scan runs with the scheduled checks, once per site
// (internal/posture). A finding becomes at most one case per tier:
//
//	auto     the plans are applied at once: a front-door rule (deny-path,
//	         strip-header, add-header), world-write taken away, a secret
//	         file made owner-only. The case says what was changed and
//	         offers Undo.
//	approve  the plans wait: the case offers Apply, and after it Undo.
//	report   a finding with no plan is an alert.
//
// Every plan records the state it found, so its undo puts that state back.
// The plans come from the scan of the disk, never from request text, and a
// tap carries none of them: the agent applies what the case already holds.
const (
	// PostureRulePrefix is the prefix of the rule id of a posture case; the
	// finding kind follows it.
	PostureRulePrefix = "posture."
	// RuleRootService is the case of a web server service that runs as
	// root or LocalSystem. Nothing is changed for it.
	RuleRootService = "posture.service_runs_as_root"

	tierAuto    = "auto"
	tierApprove = "approve"
	tierReport  = "report"

	// maxPostureCases bounds the posture cases one pass opens for a site.
	// The rest open on later passes.
	maxPostureCases = 20
)

// postureRecord is what the agent keeps for one finding and tier.
type postureRecord struct {
	CaseID uint64 `json:"case_id"`
	Site   string `json:"site"`
	Tier   string `json:"tier"`
	// Plans are the plans of the tier as the scan built them. Applied are
	// the ones in force, in the order they were applied.
	Plans   []posture.Plan `json:"plans,omitempty"`
	Applied []posture.Plan `json:"applied,omitempty"`
	// Undone is true once the operator put an applied plan back. The plan
	// is not applied again while the finding stands.
	Undone bool `json:"undone,omitempty"`
	// AutoApplied is true when the plan was applied automatically because
	// the site is in auto mode.
	AutoApplied bool `json:"auto_applied,omitempty"`
}

// postureTarget builds the scan target of one site from the host wiring.
func (a *Agent) postureTarget(s Site) posture.Target {
	t := posture.Target{Site: s.Name, Root: s.Root, DocRoot: s.DocRoot, URLBase: s.URLBase, Service: s.Service, HTTPS: s.HTTPS}
	for _, c := range s.Configs {
		t.Configs = append(t.Configs, posture.Config{Kind: posture.ConfigKind(c.Kind), Path: c.Path, Service: c.Service})
	}
	if s.TLSKey != "" {
		t.TLSKeys = []string{s.TLSKey}
	}
	switch {
	case len(s.WebSIDs) > 0:
		t.Web = posture.Account{Known: true, SIDs: s.WebSIDs}
	case s.WebUser != "" && a.env.LookupUser != nil:
		if uid, gids, err := a.env.LookupUser(s.WebUser); err == nil {
			t.Web = posture.Account{Known: true, UID: uid, GIDs: gids}
		} else {
			a.logf("site %s: web account %s not found; the checks that need it are left out", s.Name, s.WebUser)
		}
	}
	return t
}

// planText says what a plan changes, in fixed words and values the scan read
// from the disk: a path template, a header name, permission bits, a line
// number. It never holds a line of a file.
func planText(p posture.Plan) string {
	switch {
	case p.Edge != nil:
		verb, _, arg, value, err := edgeRequest(*p.Edge)
		if err != nil {
			return "front door rule (" + string(p.Edge.Op) + ")"
		}
		return strings.TrimSpace(string(verb) + " " + arg + " " + value)
	case p.Perm != nil:
		c := p.Perm
		text := "chmod " + c.Prior.Mode.String() + " -> " + c.New.Mode.String()
		if c.Prior.UID != c.New.UID || c.Prior.GID != c.New.GID {
			text += fmt.Sprintf(", owner %d:%d -> %d:%d", c.Prior.UID, c.Prior.GID, c.New.UID, c.New.GID)
		}
		return text
	case p.ACL != nil:
		return "access list: write taken from broad accounts"
	case p.Edit != nil:
		text := "edit line " + strconv.Itoa(p.Edit.LineNo) + " of " + filepath.Base(p.Edit.File)
		if p.Edit.Service != "" {
			text += ", reload " + p.Edit.Service
		}
		return text
	}
	return "plan"
}

func plansText(plans []posture.Plan) string {
	var parts []string
	for _, p := range plans {
		parts = append(parts, planText(p))
	}
	return strings.Join(parts, "; ")
}

// errNoExtRule: the front door's path templates have no way to say "names
// with these endings below this directory".
var errNoExtRule = errors.New("the front door cannot narrow a path rule to file endings")

// edgeRequest turns a posture edge fix into the one request of the front
// door's operator entry that carries it.
func edgeRequest(e posture.EdgeFix) (verb operator.Verb, kind, arg, value string, err error) {
	switch e.Op {
	case posture.EdgeDenyPath:
		if len(e.Ext) > 0 {
			return "", "", "", "", errNoExtRule
		}
		verb, kind, arg = operator.DenyPath, frontdoor.FixDenyPath, e.Path
		if e.Prefix {
			arg = strings.TrimSuffix(arg, "/") + "/*"
		}
		if e.Remove {
			verb = operator.RemoveDenyPath
		}
	case posture.EdgeStripHeader:
		verb, kind, arg = operator.StripHeader, frontdoor.FixStripHeader, e.Header
		if e.Remove {
			verb = operator.RemoveStripHeader
		}
	case posture.EdgeAddHeader:
		verb, kind, arg, value = operator.AddHeader, frontdoor.FixAddHeader, e.Header, e.Value
		if e.Remove {
			verb, value = operator.RemoveAddHeader, ""
		}
	default:
		return "", "", "", "", fmt.Errorf("unknown edge fix %q", e.Op)
	}
	// The front door would refuse what its own check refuses: say so here.
	if _, err := operator.EncodeFix(verb, kind, arg, value); err != nil {
		return "", "", "", "", fmt.Errorf("the front door does not take this rule: %w", err)
	}
	return verb, kind, arg, value, nil
}

// applier applies plans for one site: front-door rules through the
// operator entry, a reload through the service manager.
func (a *Agent) applier(ctx context.Context, site Site) posture.Applier {
	return posture.Applier{
		Root: site.Root,
		Edge: func(e posture.EdgeFix) error {
			if a.env.EdgeFix == nil {
				return fmt.Errorf("%w: no front door entry", posture.ErrUnsupported)
			}
			verb, kind, arg, value, err := edgeRequest(e)
			if err != nil {
				return err
			}
			return a.doorAnswered(site, a.env.EdgeFix(ctx, site, verb, kind, arg, value))
		},
		Reload: func(service string) error {
			if !a.reloadable(service) {
				return fmt.Errorf("%w: %q cannot be reloaded from here", posture.ErrUnsupported, service)
			}
			return a.run(ctx, cmdList([]string{"systemctl", "reload", service}))
		},
	}
}

// reloadable reports whether the agent reloads that unit: a systemd unit
// that is not one no web rule touches (SPEC.md section 7).
func (a *Agent) reloadable(service string) bool {
	return a.env.GOOS == "linux" && unitRE.MatchString(service) && !protectedUnit(service)
}

// applyOne applies one plan. An edit whose service cannot be reloaded is
// not started, and an edit whose reload failed is taken out again, so "not
// applied" always means the file is as it was. ok is true when the plan is
// in force.
func (a *Agent) applyOne(ap posture.Applier, p posture.Plan) (ok bool, err error) {
	if p.Edit != nil && p.Edit.Service != "" && !a.reloadable(p.Edit.Service) {
		return false, fmt.Errorf("%w: %q cannot be reloaded from here", posture.ErrUnsupported, p.Edit.Service)
	}
	if err = ap.Apply(p); err == nil {
		return true, nil
	}
	if p.Edit == nil {
		return false, err
	}
	if sum, _, herr := hashNamed(ap.Root, p.Edit.File); herr != nil || sum != p.Edit.AfterSHA256 {
		return false, err
	}
	// The line was replaced and the reload failed.
	quiet := posture.Applier{Root: ap.Root, Reload: func(string) error { return nil }}
	if quiet.Apply(p.Undo()) != nil {
		// It could not be put back: the edit is in force and has its Undo.
		return true, err
	}
	return false, err
}

// applyPlans applies plans in order and returns the ones that are now in
// force. A plan whose recorded state no longer holds is left out when an
// earlier plan of the list was applied (two plans of one finding may name
// the same path; the next scan plans the rest again).
func (a *Agent) applyPlans(ctx context.Context, site Site, plans []posture.Plan) (applied []posture.Plan, err error) {
	ap := a.applier(ctx, site)
	for _, p := range plans {
		ok, e := a.applyOne(ap, p)
		if e != nil && err == nil {
			err = fmt.Errorf("%s: %w", planText(p), e)
		}
		if ok {
			applied = append(applied, p)
		}
	}
	if len(applied) > 0 && errors.Is(err, posture.ErrChanged) {
		err = nil
	}
	return applied, err
}

func postureKey(site, finding, tier string) string {
	return hashKey("posture", site+"\x00"+finding) + ":" + tier
}

// runPosture is the posture pass of the scheduled checks.
func (a *Agent) runPosture(ctx context.Context, now time.Time) {
	seen := map[string]bool{}
	scanned := map[string]bool{}
	for _, site := range a.cfg.Sites {
		if site.Root == "" {
			continue
		}
		rep, err := posture.Scan(a.postureTarget(site))
		if err != nil {
			a.logf("site %s: posture scan did not run: %v", site.Name, err)
			continue
		}
		scanned[site.Name] = true
		opened := 0
		for _, f := range rep.Findings {
			opened += a.finding(ctx, site, f, seen, opened, now)
		}
		if n := len(rep.Dropped); n > 0 || rep.Unread > 0 {
			a.logf("site %s: posture scan left out findings of %d kinds over the limit and could not read %d paths", site.Name, n, rep.Unread)
		}
	}
	a.serviceAccounts(ctx, now)
	// A finding that is gone: its waiting case ends by itself, and its
	// record is dropped once nothing of it is in force.
	for key, rec := range a.st.Posture {
		if seen[key] || !scanned[rec.Site] {
			continue
		}
		c, ok := a.book.Get(rec.CaseID)
		if ok && c.State == cases.NeedsHelp && len(rec.Applied) == 0 {
			if _, err := a.book.Move(c.ID, cases.Resolved, cases.CauseConditionCleared, now); err == nil {
				c.State = cases.Resolved
			}
		}
		if !ok || c.State == cases.Resolved {
			delete(a.st.Posture, key)
			a.dirty = true
		}
	}
}

// finding files one finding: one case per tier that has something to say.
// It returns the number of cases it opened.
func (a *Agent) finding(ctx context.Context, site Site, f posture.Finding, seen map[string]bool, opened int, now time.Time) int {
	var auto, approve []posture.Plan
	for _, p := range f.Plans {
		if p.Risk == posture.RiskAuto {
			auto = append(auto, p)
		} else {
			approve = append(approve, p)
		}
	}
	rule := PostureRulePrefix + string(f.Kind)
	if !ruleRE.MatchString(rule) {
		return 0
	}
	n := 0
	open := func(tier string, plans []posture.Plan) {
		key := postureKey(site.Name, f.Key, tier)
		seen[key] = true
		if a.st.Posture[key] != nil || opened+n >= maxPostureCases {
			return
		}
		rec := &postureRecord{Site: site.Name, Tier: tier, Plans: plans}
		spec := cases.Spec{Rule: rule, Unit: site.Name, Action: cases.AlertOnly, State: cases.Open, Reason: f.Reason}
		detail := f.What
		switch tier {
		case tierAuto:
			applied, err := a.applyPlans(ctx, site, plans)
			rec.Applied = applied
			switch {
			case len(applied) > 0:
				detail = "applied: " + plansText(applied) + ". Undo puts it back."
			case err != nil:
				a.logf("site %s: %s: plan not applied: %v", site.Name, rule, err)
				detail = "not applied (" + plansText(plans) + "): " + reasonOf(err)
			}
		case tierApprove:
			if a.isAutoSite(site.Name) {
				applied, err := a.applyPlans(ctx, site, plans)
				rec.Applied, rec.AutoApplied = applied, len(applied) > 0
				switch {
				case len(applied) > 0:
					detail = "applied automatically, auto mode: " + plansText(applied) + ". Undo puts it back."
				case err != nil:
					a.logf("site %s: %s: plan not applied (auto mode): %v", site.Name, rule, err)
					spec.State = cases.NeedsHelp
					detail = "not applied (" + plansText(plans) + "): " + reasonOf(err)
				}
			} else {
				spec.State = cases.NeedsHelp
				detail = "proposed: " + plansText(plans) + ". Apply runs it; nothing is changed until then."
			}
		}
		c, err := a.book.Open(spec, now)
		if err != nil {
			a.logf("posture case not opened: %v", err)
			return
		}
		rec.CaseID = c.ID
		x := a.extra(c.ID)
		x.Site, x.Path, x.Detail, x.Posture = site.Name, f.Path, detail, key
		a.st.Posture[key] = rec
		n++
		// A finding that names a code file and has no plan of its own is a
		// candidate for a code fix. A key file is never one.
		if tier == tierReport && f.Kind != posture.KindTLSKey {
			var want codefix.Template
			if f.Kind == posture.KindDebug {
				want = codefix.TemplateDebug
			}
			a.fixCandidate(site, f.Path, rule, site.Name, string(f.Kind), want, now)
		}
	}
	if len(auto) > 0 {
		open(tierAuto, auto)
	}
	if len(approve) > 0 {
		open(tierApprove, approve)
	}
	if len(f.Plans) == 0 {
		open(tierReport, nil)
	}
	return n
}

// reasonOf is the fixed text of an error the operator is told about. The
// error itself, which may hold a path, stays in the local log.
func reasonOf(err error) string {
	switch {
	case errors.Is(err, errNoExtRule):
		return errNoExtRule.Error()
	case errors.Is(err, posture.ErrChanged):
		return "the state on disk is no longer the one the plan recorded"
	case errors.Is(err, posture.ErrUnsupported):
		return "this host cannot apply this type of plan"
	}
	return "the change did not finish; see the agent's log"
}

func (a *Agent) postureOf(c cases.Case) (*postureRecord, Site, error) {
	x := a.extras[c.ID]
	if x == nil || x.Posture == "" || a.st.Posture[x.Posture] == nil || a.st.Posture[x.Posture].CaseID != c.ID {
		return nil, Site{}, errors.New("the case holds no posture plan")
	}
	rec := a.st.Posture[x.Posture]
	site, ok := a.site(rec.Site)
	if !ok {
		return nil, Site{}, fmt.Errorf("site %q of the case is not in the configuration", rec.Site)
	}
	return rec, site, nil
}

// applyPlanTap is the operator's Apply on an approve-tier case.
func (a *Agent) applyPlanTap(ctx context.Context, c cases.Case, now time.Time) error {
	rec, site, err := a.postureOf(c)
	if err != nil {
		return err
	}
	applied, err := a.applyPlans(ctx, site, rec.Plans)
	x := a.extra(c.ID)
	if len(applied) == 0 {
		if err == nil {
			err = errors.New("the case holds no plan")
		}
		x.Detail = "not applied (" + plansText(rec.Plans) + "): " + reasonOf(err)
		return err
	}
	rec.Applied = applied
	x.Detail = "applied: " + plansText(applied) + ". Undo puts it back."
	_, err = a.book.Move(c.ID, cases.Contained, cases.CauseOperatorActed, now)
	return err
}

// undoPlanTap puts back every applied plan of the case, the last one first.
func (a *Agent) undoPlanTap(ctx context.Context, c cases.Case, now time.Time) error {
	rec, site, err := a.postureOf(c)
	if err != nil {
		return err
	}
	ap := a.applier(ctx, site)
	x := a.extra(c.ID)
	for len(rec.Applied) > 0 {
		p := rec.Applied[len(rec.Applied)-1]
		if err := ap.Apply(p.Undo()); err != nil {
			x.Detail = "not put back (" + planText(p) + "): " + reasonOf(err)
			return fmt.Errorf("%s: %w", planText(p), err)
		}
		rec.Applied = rec.Applied[:len(rec.Applied)-1]
	}
	rec.Undone = true
	x.Detail = "put back: " + plansText(rec.Plans) + ". It is not applied again."
	_, err = a.book.Move(c.ID, cases.Resolved, cases.CauseOperatorAcknowledged, now)
	return err
}

// pendingFix returns the buttons of a case that holds a posture plan or a
// code fix. ok is false for every other case.
func (a *Agent) pendingFix(c cases.Case, x *extra) ([]telegram.Kind, bool) {
	if x.Posture != "" {
		rec := a.st.Posture[x.Posture]
		if rec == nil || rec.CaseID != c.ID {
			return nil, false
		}
		switch {
		case (c.State == cases.Open || c.State == cases.Contained) && len(rec.Applied) > 0:
			return []telegram.Kind{telegram.UndoPlan, telegram.Acknowledge}, true
		case c.State == cases.NeedsHelp && rec.Tier == tierApprove && len(rec.Applied) == 0:
			return []telegram.Kind{telegram.ApplyPlan, telegram.Acknowledge}, true
		}
		return nil, false
	}
	if f := x.Fix; f != nil {
		switch {
		case c.State == cases.NeedsHelp && f.Stage == fixOffered:
			return []telegram.Kind{telegram.ApplyFix, telegram.DiscardFix}, true
		case c.State == cases.NeedsHelp && f.Stage == fixRefused:
			return []telegram.Kind{telegram.QuarantineFile, telegram.Acknowledge}, true
		case (c.State == cases.Open || c.State == cases.Contained) && (f.Stage == fixApplied || f.Stage == fixKept):
			return []telegram.Kind{telegram.UndoFix, telegram.Acknowledge}, true
		}
	}
	return nil, false
}

// ---- the account a web server service runs as --------------------------------

var psAccounts = []string{"ps", "-e", "-o", "uid=,cgroup="}

// rootUnits returns the units whose every process runs as root. A server
// that keeps a root master and unprivileged workers is not one of them.
func rootUnits(out string) map[string]bool {
	all, other := map[string]bool{}, map[string]bool{}
	for _, line := range strings.Split(out, "\n") {
		f := strings.Fields(line)
		if len(f) < 2 {
			continue
		}
		unit := unitOfCgroup(f[len(f)-1])
		if unit == "" {
			continue
		}
		all[unit] = true
		if f[0] != "0" {
			other[unit] = true
		}
	}
	for unit := range other {
		delete(all, unit)
	}
	return all
}

// systemAccount reports whether the output of "sc.exe qc" or of appcmd names
// LocalSystem as the account.
func systemAccount(out string) bool {
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimSpace(line)
		if name, ok := strings.CutPrefix(line, "SERVICE_START_NAME"); ok {
			line = strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(name), ":"))
		}
		if strings.EqualFold(line, "LocalSystem") || strings.EqualFold(line, `NT AUTHORITY\SYSTEM`) {
			return true
		}
	}
	return false
}

// serviceAccounts reports each site unit of the pack whose service runs as
// root (Linux) or LocalSystem (Windows). It is a report only: the agent
// does not change the account of a service.
func (a *Agent) serviceAccounts(ctx context.Context, now time.Time) {
	p := a.store.Current()
	if p == nil || a.env.Output == nil {
		return
	}
	var units []string
	for unit, site := range siteUnits(p) {
		if _, ok := a.site(site); ok {
			units = append(units, unit)
		}
	}
	sort.Strings(units)
	var roots map[string]bool
	if a.env.GOOS == "linux" && len(units) > 0 {
		out, err := a.env.Output(ctx, psAccounts)
		if err != nil {
			return
		}
		roots = rootUnits(out)
	}
	for _, unit := range units {
		as := ""
		switch a.env.GOOS {
		case "linux":
			if roots[unit] {
				as = "root"
			}
		case "windows":
			kind, name, ok := a.holdTarget(p, unit)
			if !ok {
				continue
			}
			argv := []string{"sc.exe", "qc", name}
			if kind == holdPool {
				windir := a.env.getenv("windir")
				if windir == "" {
					windir = `C:\Windows`
				}
				argv = []string{windir + `\System32\inetsrv\appcmd.exe`, "list", "apppool", "/apppool.name:" + name, "/text:processModel.identityType"}
			}
			if out, err := a.env.Output(ctx, argv); err == nil && systemAccount(out) {
				as = "LocalSystem"
			}
		}
		if as == "" {
			continue
		}
		c, created, err := a.book.OpenOnce(cases.Spec{Key: hashKey(RuleRootService, unit), Rule: RuleRootService, Unit: unit,
			Action: cases.AlertOnly, State: cases.Open,
			Reason: "A web server service runs with the highest privilege of the host. A flaw in the site is then a flaw in the host."}, now)
		if err == nil && created {
			x := a.extra(c.ID)
			x.Site = siteUnits(p)[unit]
			x.Detail = "the service runs as " + as + ". Nothing was changed: give it an account of its own."
		}
	}
}

// pageOf maps the path of a request to the file of the site that serves it,
// when there is one: a regular file below the served directory.
func pageOf(site Site, urlPath string) (string, bool) {
	if site.Root == "" || urlPath == "" {
		return "", false
	}
	if i := strings.IndexAny(urlPath, "?#"); i >= 0 {
		urlPath = urlPath[:i]
	}
	base := "/" + strings.Trim(site.URLBase, "/")
	if base != "/" {
		rest, ok := strings.CutPrefix(urlPath, base)
		if !ok || rest != "" && rest[0] != '/' {
			return "", false
		}
		urlPath = rest
	}
	// A URL path is cleaned by URL rules. filepath.Clean on Windows reads a
	// leading "//" as a network share and keeps the ".." after it, which led
	// above the site (CI finding 2026-12-07). A backslash or a colon is a
	// separator or a drive there, never part of a page name: refused.
	if strings.ContainsAny(urlPath, `\:`) {
		return "", false
	}
	rel := filepath.FromSlash(strings.TrimPrefix(path.Clean("/"+urlPath), "/"))
	if rel == "" || rel == "." {
		return "", false
	}
	if _, ok := codefix.LangFor(rel); !ok {
		return "", false
	}
	docRoot := filepath.Join(site.Root, filepath.FromSlash(site.DocRoot))
	page := filepath.Join(docRoot, spelled(docRoot, rel))
	if !within(docRoot, page) {
		return "", false
	}
	return page, true
}

// maxRouteFiles bounds how many of a site's files are read to find the one
// that declares a route.
const maxRouteFiles = 400

// pageFor finds the file that answers a request path, and the site it
// belongs to. It looks in three places, in this order:
//
//  1. the file the path names below the site that took the request;
//  2. the same below another site of this host, for an application the
//     first one hands the request on to;
//  3. for a path that names no file (a route of an application), the one
//     file of the site's first-start baseline that holds the path as a
//     quoted string: where a framework declares the route.
//
// The request path only selects a file. Whether that file is sent for a fix
// is decided on its content and its hash, as for any other candidate.
func (a *Agent) pageFor(site Site, urlPath string) (Site, string, bool) {
	isFile := func(p string) bool {
		info, err := os.Lstat(p)
		return err == nil && info.Mode().IsRegular()
	}
	first, named := pageOf(site, urlPath)
	if named && isFile(first) {
		return site, first, true
	}
	for _, other := range a.cfg.Sites {
		if other.Name == site.Name || other.Root == "" || other.Root == site.Root && other.DocRoot == site.DocRoot && other.URLBase == site.URLBase {
			continue
		}
		if p, ok := pageOf(other, urlPath); ok && isFile(p) {
			return other, p, true
		}
	}
	if named {
		// The path names a file that is not there. It is still the
		// candidate, as before: reading it finds nothing.
		return site, first, true
	}
	if p, ok := a.routeFile(site, urlPath); ok {
		return site, p, true
	}
	return site, "", false
}

// routeFile returns the one file of the site's baseline that holds the
// request path as a quoted string. The path is text a visitor chose: it is
// looked for only when it is made of plain segments, and it selects a file
// only when exactly one holds it.
func (a *Agent) routeFile(site Site, urlPath string) (string, bool) {
	if a.baseline == nil || site.Root == "" {
		return "", false
	}
	if i := strings.IndexAny(urlPath, "?#"); i >= 0 {
		urlPath = urlPath[:i]
	}
	if strings.ContainsAny(urlPath, `\:`) {
		return "", false
	}
	route := path.Clean("/" + urlPath)
	if len(route) < 4 || len(route) > 128 {
		return "", false
	}
	for i := 0; i < len(route); i++ {
		c := route[i]
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '/' || c == '.' || c == '_' || c == '~' || c == '-') {
			return "", false
		}
	}
	key := site.Name + "\x00" + route
	if p, ok := a.routes[key]; ok {
		return p, p != ""
	}
	names := make([]string, 0, len(a.baseline.Scripts[site.Name].Files))
	for name := range a.baseline.Scripts[site.Name].Files {
		if _, ok := codefix.LangFor(name); ok {
			names = append(names, name)
		}
	}
	sort.Strings(names)
	if len(names) > maxRouteFiles {
		names = names[:maxRouteFiles]
	}
	found := ""
	for _, name := range names {
		file := filepath.Join(site.Root, filepath.FromSlash(name))
		src, err := readSite(site.Root, file)
		if err != nil {
			continue
		}
		if bytes.Contains(src, []byte(`'`+route+`'`)) || bytes.Contains(src, []byte(`"`+route+`"`)) {
			if found != "" {
				found = ""
				break
			}
			found = file
		}
	}
	if a.routes == nil || len(a.routes) >= 512 {
		a.routes = map[string]string{}
	}
	a.routes[key] = found
	return found, found != ""
}

// spelled returns rel, a path below dir, with each name written as its
// directory writes it. A file system that does not tell upper case from
// lower serves a page under any spelling a visitor types, while the
// first-start baseline, an approved deploy and a fix in force name the page
// once, the way it is stored. Where a name is not found, or the file system
// does tell the two apart, rel comes back as it was.
func spelled(dir, rel string) string {
	segs := strings.Split(rel, string(filepath.Separator))
	for i, seg := range segs {
		want, err := os.Lstat(filepath.Join(dir, seg))
		if err != nil {
			return rel
		}
		entries, err := os.ReadDir(dir)
		if err != nil {
			return rel
		}
		name := ""
		for _, e := range entries {
			if e.Name() == seg {
				name = seg
				break
			}
			if name == "" && strings.EqualFold(e.Name(), seg) {
				if got, err := e.Info(); err == nil && os.SameFile(want, got) {
					name = e.Name()
				}
			}
		}
		if name == "" {
			return rel
		}
		segs[i] = name
		dir = filepath.Join(dir, name)
	}
	return strings.Join(segs, string(filepath.Separator))
}
