package agent

import (
	"context"
	"encoding/binary"
	"errors"
	"path"
	"slices"
	"sort"
	"strings"
	"time"

	"web-edge-agent/cmd/frontdoor/operator"
	cases "web-edge-agent/internal/case"
	"web-edge-agent/internal/codefix"
	"web-edge-agent/internal/frontdoor"
	"web-edge-agent/internal/pack"
)

// A shell from a site unit means a request got past the front door. With
// hold_service armed the agent first tries the narrow answer: the pages
// that were sent command patterns shortly before the shell are refused at
// the front door, each is made a candidate for a code fix, and the unit
// keeps serving every other page. The unit itself is stopped when no such
// page is known, when the front door does not take the rule, or when another
// shell starts after the pages were closed.

const (
	// ThresholdPageHold controls whether a shell first attempts a narrow
	// front-door path hold (1, default) or immediately stops the entire
	// service (0, strict/banking fail-closed mode).
	ThresholdPageHold = "page-hold"
	// holdKindPath is the HoldKind of a hold that refuses pages at the
	// front door and leaves the unit running.
	holdKindPath = "path"
	// suspectWindow is how long a page that was sent a command pattern
	// stays a suspect for a shell of its unit.
	suspectWindow = time.Hour
	// ringCorrelateWindow is how far back in the front-door request ring
	// holdPages looks for a triggering request when no prior command-rule
	// hit was recorded (e.g. a front-door bypass).
	ringCorrelateWindow = 10 * time.Second
	ringCorrelateTail   = 256
	maxRingBytes        = 256 << 20
	// maxHeldPages bounds the pages one hold refuses, and the suspects
	// kept for a site.
	maxHeldPages = 8
	// pageHoldGrace is how long after the pages were closed a shell is
	// still laid at the door of a request that was already in progress.
	pageHoldGrace = 5 * time.Second
)

// suspectPage is a page that was sent a command pattern: the path as a
// template the front door takes, the rule that matched and when.
type suspectPage struct {
	path, rule string
	at         time.Time
}

// pageTemplate turns the path of a request into a front-door path template
// that names that page and nothing else: lower case, cleaned, and made only
// of segments of letters, digits, ".", "_", "~" and "-". The path is text a
// visitor chose, so a path with any other byte gives no template: it could
// be read as a wildcard or a parameter. Where a leading part of the path is
// a page of the site, the template is that page, so a request that adds a
// trailing part to the page's name is covered too.
func pageTemplate(site Site, urlPath string) (string, bool) {
	if i := strings.IndexAny(urlPath, "?#"); i >= 0 {
		urlPath = urlPath[:i]
	}
	if urlPath == "" || strings.ContainsAny(urlPath, `\:`) {
		return "", false
	}
	segs := strings.Split(strings.Trim(path.Clean("/"+strings.ToLower(urlPath)), "/"), "/")
	if len(segs) == 0 || len(segs) > 8 || segs[0] == "" {
		return "", false
	}
	for _, s := range segs {
		if s == "." || s == ".." {
			return "", false
		}
		for i := 0; i < len(s); i++ {
			c := s[i]
			if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '.' || c == '_' || c == '~' || c == '-') {
				return "", false
			}
		}
	}
	for n := len(segs); n >= 1; n-- {
		if _, ok := pageOf(site, "/"+strings.Join(segs[:n], "/")); ok {
			segs = segs[:n]
			break
		}
	}
	t := "/" + strings.Join(segs, "/")
	if _, err := frontdoor.NewEdgeFix(frontdoor.FixDenyPath, t, ""); err != nil {
		return "", false
	}
	return t, true
}

// noteSuspect remembers the page a command pattern was sent to. Only the
// agent's memory holds it: after a restart no page is a suspect, and a shell
// stops the unit as before.
func (a *Agent) noteSuspect(site Site, rec *frontdoor.Record) {
	if t, ok := codefix.FixFor(rec.Rule); !ok || t != codefix.TemplateCommand {
		return
	}
	tmpl, ok := pageTemplate(site, rec.Path)
	if !ok {
		return
	}
	if a.suspects == nil {
		a.suspects = map[string][]suspectPage{}
	}
	list := a.suspects[site.Name]
	list = slices.DeleteFunc(list, func(s suspectPage) bool { return s.path == tmpl })
	list = append([]suspectPage{{tmpl, rec.Rule, rec.Time}}, list...)
	if len(list) > maxHeldPages {
		list = list[:maxHeldPages]
	}
	a.suspects[site.Name] = list
}

// sitesOfUnit returns the sites of the unit map that name the unit, by
// name. One application pool or service may stand behind several front
// doors.
func (a *Agent) sitesOfUnit(p *pack.Pack, unit string) []Site {
	var out []Site
	for name, units := range p.Site.UnitMap {
		if !slices.Contains(units, unit) {
			continue
		}
		if s, ok := a.site(name); ok {
			out = append(out, s)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

// pageHold returns the open page hold of a unit, if there is one.
func (a *Agent) pageHold(unit string) (cases.Case, *containment, bool) {
	for _, c := range a.book.List() {
		x := a.extras[c.ID]
		if c.State == cases.Held && x != nil && x.Contain != nil && x.Contain.HoldKind == holdKindPath &&
			x.Contain.HoldUnit == unit && x.Contain.Released == "" {
			return c, x.Contain, true
		}
	}
	return cases.Case{}, nil, false
}

// holdPages is the narrow hold for a shell of a site unit. It reports
// whether the shell is covered: false sends the caller on to hold.
func (a *Agent) holdPages(ctx context.Context, s Signal, now time.Time) bool {
	p := a.store.Current()
	if p == nil || a.env.EdgeFix == nil || s.Unit == "" {
		return false
	}
	if threshold(p, ThresholdPageHold, 1) == 0 {
		return false
	}
	if c, k, ok := a.pageHold(s.Unit); ok {
		// A request that was in progress when the pages were closed may
		// still start its shell. A shell after that came another way.
		if s.At.Sub(k.HeldAt) <= pageHoldGrace {
			a.extra(c.ID).Count++
			a.dirty = true
			return true
		}
		return false
	}
	sites := a.sitesOfUnit(p, s.Unit)
	var pages []suspectPage
	for _, site := range sites {
		for _, sp := range a.suspects[site.Name] {
			// A page that already has its fix is not how this shell came.
			if s.At.Sub(sp.at) > suspectWindow || a.pageFixed(site, sp.path) ||
				slices.ContainsFunc(pages, func(o suspectPage) bool { return o.path == sp.path }) {
				continue
			}
			pages = append(pages, sp)
		}
	}
	sort.SliceStable(pages, func(i, j int) bool { return pages[i].at.After(pages[j].at) })
	if len(pages) > maxHeldPages {
		pages = pages[:maxHeldPages]
	}
	if len(pages) == 0 {
		// No prior command-pattern hit was recorded (e.g. a bypass that
		// passed the front door). Correlate the shell timestamp against
		// recent non-static requests in each site's front-door ring.
		for _, site := range sites {
			for _, sp := range a.ringSuspects(site, s.At) {
				if a.pageFixed(site, sp.path) ||
					slices.ContainsFunc(pages, func(o suspectPage) bool { return o.path == sp.path }) {
					continue
				}
				pages = append(pages, sp)
			}
		}
		sort.SliceStable(pages, func(i, j int) bool { return pages[i].at.After(pages[j].at) })
		if len(pages) > maxHeldPages {
			pages = pages[:maxHeldPages]
		}
	}
	if len(pages) == 0 {
		return false
	}
	type denied struct {
		site Site
		path string
	}
	var done []denied
	for _, site := range sites {
		for _, sp := range pages {
			err := a.doorAnswered(site, a.env.EdgeFix(ctx, site, operator.DenyPath, frontdoor.FixDenyPath, sp.path, ""))
			if err == nil {
				done = append(done, denied{site, sp.path})
				continue
			}
			a.logf("site %s: page %s not refused at the front door, the unit is held instead: %v", site.Name, sp.path, err)
			for _, d := range done {
				if err := a.env.EdgeFix(ctx, d.site, operator.RemoveDenyPath, frontdoor.FixDenyPath, d.path, ""); err != nil {
					a.logf("site %s: page %s is still refused at the front door: %v", d.site.Name, d.path, err)
				}
			}
			return false
		}
	}
	c, err := a.book.Open(cases.Spec{Rule: s.Rule, Unit: s.Unit, Action: cases.HoldService, State: cases.Containing,
		Reason: "A shell started from this unit. The pages that were sent command patterns before it are refused at the front door, and each is looked at for a code fix. The unit keeps running. The pages are served again when their fix is applied or an operator releases them. Another shell from this unit stops the unit."}, now)
	if err != nil {
		a.logf("page hold case not opened: %v", err)
		return true
	}
	k := &containment{HoldUnit: s.Unit, HoldKind: holdKindPath, HeldAt: now}
	for _, site := range sites {
		k.HoldSites = append(k.HoldSites, site.Name)
	}
	for _, sp := range pages {
		k.HoldPaths = append(k.HoldPaths, sp.path)
	}
	x := a.extra(c.ID)
	x.Site, x.Contain, x.Count = siteUnits(p)[s.Unit], k, 1
	x.Detail = "Refused at the front door: " + strings.Join(k.HoldPaths, ", ")
	if _, err := a.book.Move(c.ID, cases.Held, cases.CauseServiceHeld, now); err != nil {
		a.logf("case %d: %v", c.ID, err)
		return true
	}
	a.dirty = true
	for _, site := range sites {
		for _, sp := range pages {
			if file, ok := pageOf(site, sp.path); ok {
				a.fixCandidate(site, file, sp.rule, s.Unit, "", codefix.TemplateCommand, now)
			}
		}
	}
	return true
}

// pageFixed reports whether a page has its code fix in place: the file is
// the one an applied fix of the guard-command kind left.
func (a *Agent) pageFixed(site Site, page string) bool {
	file, ok := pageOf(site, page)
	if !ok {
		return false
	}
	for _, x := range a.extras {
		f := x.Fix
		if f == nil || f.Applied == nil || f.Applied.Path != file || f.Template != string(codefix.TemplateCommand) ||
			f.Stage != fixApplied && f.Stage != fixKept {
			continue
		}
		if sum, err := hashRelease(site.Root, file); err == nil && sum == f.Applied.Patched {
			return true
		}
	}
	return false
}

// pagesFixed reports whether every page of a page hold has its code fix in
// place.
func (a *Agent) pagesFixed(k *containment) bool {
	if len(k.HoldPaths) == 0 {
		return false
	}
	for _, page := range k.HoldPaths {
		fixed := false
		for _, name := range k.HoldSites {
			if site, ok := a.site(name); ok && a.pageFixed(site, page) {
				fixed = true
				break
			}
		}
		if !fixed {
			return false
		}
	}
	return true
}

// releasePages ends a page hold: the pages are served again.
func (a *Agent) releasePages(ctx context.Context, c cases.Case, k *containment, by string, now time.Time) error {
	if a.env.EdgeFix == nil {
		return errors.New("this host has no front door entry")
	}
	var failed error
	for _, name := range k.HoldSites {
		site, ok := a.site(name)
		if !ok {
			continue
		}
		for _, page := range k.HoldPaths {
			if err := a.doorAnswered(site, a.env.EdgeFix(ctx, site, operator.RemoveDenyPath, frontdoor.FixDenyPath, page, "")); err != nil && failed == nil {
				failed = err
			}
		}
	}
	if failed != nil {
		return failed
	}
	if by == "" {
		by = "operator"
	}
	k.Released = by
	// The pages are no longer suspects: a shell after this came another
	// way, and stops the unit.
	for _, name := range k.HoldSites {
		if a.suspects == nil {
			break
		}
		a.suspects[name] = slices.DeleteFunc(a.suspects[name], func(s suspectPage) bool { return slices.Contains(k.HoldPaths, s.path) })
	}
	_, err := a.book.Move(c.ID, cases.Resolved, cases.CauseReleaseTrue, now)
	return err
}

var staticAssetExts = map[string]bool{
	".css": true, ".js": true, ".mjs": true, ".map": true,
	".png": true, ".jpg": true, ".jpeg": true, ".gif": true, ".webp": true, ".svg": true, ".ico": true,
	".woff": true, ".woff2": true, ".ttf": true, ".eot": true, ".otf": true,
}

func isStaticAssetPath(urlPath string) bool {
	if i := strings.IndexAny(urlPath, "?#"); i >= 0 {
		urlPath = urlPath[:i]
	}
	if urlPath == "" || urlPath == "/" {
		return true
	}
	ext := strings.ToLower(path.Ext(urlPath))
	return staticAssetExts[ext]
}

// ringSuspects reads the tail of a site's front-door request ring and returns
// non-rejected, non-static request paths that arrived within
// ringCorrelateWindow before at.
func (a *Agent) ringSuspects(site Site, at time.Time) []suspectPage {
	if site.Ring == "" && site.HitQueue == "" {
		return nil
	}
	sf, err := openShared(ringPath(site), maxRingBytes)
	if err != nil {
		return nil
	}
	defer sf.Close()
	head := make([]byte, queueHeader)
	if readAtFull(sf.f, head, 0) != nil || string(head[:8]) != queueMagic {
		return nil
	}
	written := binary.LittleEndian.Uint64(head[offNext:])
	if written == 0 {
		return nil
	}
	start := uint64(0)
	if written > ringCorrelateTail {
		start = written - ringCorrelateTail
	}
	recs, _, _, err := readQueue(sf.f, sf.size, start, ringCorrelateTail)
	if err != nil {
		return nil
	}
	earliest := at.Add(-ringCorrelateWindow)
	latest := at.Add(time.Second)
	var out []suspectPage
	for i := len(recs) - 1; i >= 0; i-- {
		rec := recs[i]
		if rec.Flags&frontdoor.FlagRejected != 0 {
			continue
		}
		if rec.Time.Before(earliest) || rec.Time.After(latest) {
			continue
		}
		if isStaticAssetPath(rec.Path) {
			continue
		}
		tmpl, ok := pageTemplate(site, rec.Path)
		if !ok || slices.ContainsFunc(out, func(o suspectPage) bool { return o.path == tmpl }) {
			continue
		}
		out = append(out, suspectPage{path: tmpl, rule: RuleShell, at: rec.Time})
		if len(out) >= maxHeldPages {
			break
		}
	}
	return out
}
