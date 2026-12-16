package agent

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"time"

	"web-edge-agent/internal/agent/wire"
	cases "web-edge-agent/internal/case"
	"web-edge-agent/internal/frontdoor"
	"web-edge-agent/internal/pack"
	"web-edge-agent/internal/updates"
)

// From the attacks this host sees to the known vulnerabilities of what it
// runs (SPEC.md section 11.3).
//
// The front door refuses requests under rules whose family names a kind of
// attack. The agent counts those refusals per site and kind, and when a
// kind was refused often enough in the last day it asks the notifier one
// typed question (wire.CVELookup): which known vulnerabilities of that kind
// do the products that serve the host have at their installed version. The
// agent makes no outbound call and sends nothing of a request: the question
// holds product names, versions and weakness ids.
//
// What the answer can do is bounded. It opens one case per site and kind
// that names the vulnerabilities, and a vulnerability that a pending
// security update fixes then counts as exploited for the install and
// restart rules of section 11.2, as an entry of the list of known exploited
// vulnerabilities does. It names no package and starts no command by
// itself. With no vulnerability to name, nothing is said.
//
// A distribution that carries fixes back into the version it ships (Debian,
// Ubuntu, the RHEL family) says nothing certain by its version alone. For a
// package of such a host a vulnerability is named only when the
// distribution's own security data, as read for the pending updates, says
// that a pending update fixes it.

// RuleAttackedCVE is the rule of the case that names the known
// vulnerabilities of a kind of attack the front door refuses.
const RuleAttackedCVE = "version.attacked-cve"

// ThresholdCVELookup: 0 turns the question to the notifier off, 1 (the
// default) turns it on.
const ThresholdCVELookup = "cve-lookup"

const (
	// attackWindow is how far back refused requests count, and
	// attackMinimum how many of one kind a site must have refused in it:
	// one stray request is not an attack.
	attackWindow  = 24 * time.Hour
	attackMinimum = 3
	// cveEvery is the least time between two questions about the same
	// products and kinds, cveWait how long an answer is waited for, and
	// cveRetry the wait after a question that was not answered or not for
	// every product.
	cveEvery = 6 * time.Hour
	cveWait  = 10 * time.Minute
	cveRetry = 30 * time.Minute
	// maxCVEFound bounds the vulnerabilities kept of one answer.
	maxCVEFound = 256
	// keyAttackedCVE starts the key of a case: then the site and the kind.
	keyAttackedCVE = "attacked-cve:"
)

// hourCount is the refused requests of one kind on one site in one hour.
type hourCount struct {
	Hour int64  `json:"h"`
	N    uint64 `json:"n"`
}

// cveProduct is one product of a question: the package it was read from,
// and what the question says of it.
type cveProduct struct {
	Package string `json:"package"`
	Vendor  string `json:"vendor"`
	Name    string `json:"name"`
	Version string `json:"version"`
	// Backports is true for a package of a distribution that carries fixes
	// back: its version alone names no vulnerability.
	Backports bool `json:"backports,omitempty"`
}

func (p cveProduct) key() string { return p.Vendor + ":" + p.Name + ":" + p.Version }

// cveFound is one vulnerability of an answer, with the product it was
// asked for.
type cveFound struct {
	cveProduct
	ID        string `json:"id"`
	CWE       string `json:"cwe"`
	Exploited bool   `json:"exploited,omitempty"`
}

// cveState is what the agent keeps of the refused attacks and of the
// question about them.
type cveState struct {
	// Refused holds, per "site|kind", the refused requests of the last
	// day by hour.
	Refused map[string][]hourCount `json:"refused,omitempty"`
	// AskID is the question in flight, Asked its products in the order
	// asked, AskClasses its weakness ids and AskKey what names it.
	AskID      uint64       `json:"ask_id,omitempty"`
	AskAt      time.Time    `json:"ask_at,omitzero"`
	AskKey     string       `json:"ask_key,omitempty"`
	Asked      []cveProduct `json:"asked,omitempty"`
	AskClasses []string     `json:"ask_classes,omitempty"`
	// Key names the question last answered, AnsweredAt is when, and Found
	// what the answer held. FailedAt is when a question was last given up.
	Key        string     `json:"key,omitempty"`
	AnsweredAt time.Time  `json:"answered_at,omitzero"`
	FailedAt   time.Time  `json:"failed_at,omitzero"`
	Found      []cveFound `json:"found,omitempty"`
	// Own are the CVE ids of the pending security updates whose kind of
	// attack this host refuses, and OwnSet the set (updates.Key) they
	// belong to.
	Own    []string `json:"own,omitempty"`
	OwnSet string   `json:"own_set,omitempty"`
}

// cveMemory is kept in memory only: the products of the snapshot of a
// Windows host and when they were read.
type cveMemory struct {
	at       time.Time
	products []cveProduct
}

func (a *Agent) cveLookupOn() bool {
	p := a.store.Current()
	return p != nil && a.setting(p, ThresholdCVELookup, 1) == 1
}

// ---- what was refused -------------------------------------------------------

func refusedKey(site, class string) string { return site + "|" + class }

// noteRefused counts one hit record when the front door refused its request
// under a rule that names a kind of attack. Only the rule, the time and the
// count of the record are read.
func (a *Agent) noteRefused(site Site, rec *frontdoor.Record) {
	if cases.Action(rec.Action) != cases.Reject || rec.Time.IsZero() {
		return
	}
	class, ok := updates.ClassOf(rec.Rule)
	if !ok {
		return
	}
	st := &a.st.CVE
	if st.Refused == nil {
		st.Refused = map[string][]hourCount{}
	}
	key, hour := refusedKey(site.Name, class.Name), rec.Time.Unix()/3600
	hours := st.Refused[key]
	n := uint64(max(rec.Count, 1))
	for i := range hours {
		if hours[i].Hour == hour {
			hours[i].N += n
			a.counted = true
			return
		}
	}
	st.Refused[key] = append(hours, hourCount{Hour: hour, N: n})
	a.counted = true
}

// attacked returns, per site and kind, the requests refused in the window,
// for the kinds that reached the minimum. Hours that left the window are
// dropped.
func (a *Agent) attacked(now time.Time) map[string]map[string]uint64 {
	st := &a.st.CVE
	first, last := now.Add(-attackWindow).Unix()/3600, now.Unix()/3600
	out := map[string]map[string]uint64{}
	for key, hours := range st.Refused {
		kept := hours[:0]
		var n uint64
		for _, h := range hours {
			if h.Hour > first && h.Hour <= last+1 {
				kept = append(kept, h)
				n += h.N
			}
		}
		if len(kept) != len(hours) {
			a.counted = true
		}
		if len(kept) == 0 {
			delete(st.Refused, key)
			continue
		}
		st.Refused[key] = kept
		site, class, _ := strings.Cut(key, "|")
		if _, known := a.site(site); !known || n < attackMinimum {
			continue
		}
		if out[site] == nil {
			out[site] = map[string]uint64{}
		}
		out[site][class] = n
	}
	return out
}

// ---- what serves the host ---------------------------------------------------

// pendingRecord returns the security-updates case while its set waits for
// the install.
func (a *Agent) pendingRecord() (*extra, bool) {
	c, ok := a.book.ByKey(a.condKey(keyUpdates))
	if !ok || c.State != cases.Patching {
		return nil, false
	}
	x := a.extras[c.ID]
	return x, x != nil && x.Updates != nil
}

// cveProducts returns the products a question may name, and for those of a
// distribution that carries fixes back the CVE ids its own security data
// says a pending update fixes. Nothing new is read of the host for them:
//
//   - the packages of the pending security updates, as the package manager
//     listed them, each with the version installed (secupdates.go). A
//     package no CVE id is known for is left out: nothing could be named
//     for it.
//   - on Windows, the packages of the pack's snapshot the Windows package
//     manager installs, with the version it lists (patch.go).
//
// Only a package of the fixed product table (updates.CPEs) is a product.
func (a *Agent) cveProducts(ctx context.Context, now time.Time) ([]cveProduct, map[string]map[string]bool) {
	var products []cveProduct
	fixes := map[string]map[string]bool{}
	seen := map[string]bool{}
	add := func(p cveProduct) {
		if !seen[p.key()] && updates.ValidCPE(p.Vendor) && updates.ValidCPE(p.Name) {
			seen[p.key()] = true
			products = append(products, p)
		}
	}
	if x, ok := a.pendingRecord(); ok && x.Updates.Stage == updPending {
		for _, pkg := range x.Updates.Packages {
			name := pkg.Source
			cpes := updates.CPEs(name)
			if cpes == nil {
				name, cpes = pkg.Name, updates.CPEs(pkg.Name)
			}
			version := updates.Upstream(pkg.Installed)
			if cpes == nil || version == "" || len(pkg.CVEs) == 0 {
				continue
			}
			for _, cpe := range cpes {
				p := cveProduct{Package: name, Vendor: cpe.Vendor, Name: cpe.Product, Version: version, Backports: true}
				add(p)
				if fixes[p.key()] == nil {
					fixes[p.key()] = map[string]bool{}
				}
				for _, id := range pkg.CVEs {
					fixes[p.key()][id] = true
				}
			}
		}
	}
	for _, p := range a.snapshotProducts(ctx, now) {
		add(p)
	}
	sort.Slice(products, func(i, j int) bool { return products[i].key() < products[j].key() })
	if len(products) > wire.MaxLookupProducts {
		products = products[:wire.MaxLookupProducts]
	}
	return products, fixes
}

// snapshotProducts are the products of the snapshot of a Windows host: a
// line the Windows package manager installs, with the version it lists.
// That version is the publisher's own. The list is read at most once in
// cveEvery.
func (a *Agent) snapshotProducts(ctx context.Context, now time.Time) []cveProduct {
	p := a.store.Current()
	if p == nil || a.env.GOOS != "windows" {
		return nil
	}
	if m := &a.cve; !m.at.IsZero() && !now.Before(m.at) && now.Sub(m.at) < cveEvery {
		return m.products
	}
	var products []cveProduct
	for _, s := range p.Rule.Snapshot {
		cpes := updates.CPEs(s.Package)
		if s.Installer != pack.InstallerWinget || cpes == nil || pack.WindowsLine(s) != nil {
			continue
		}
		installed, ok := a.installedVersion(ctx, s.Installer, s.Package, s.FixedVersion)
		version := updates.Upstream(installed)
		if !ok || version == "" {
			continue
		}
		for _, cpe := range cpes {
			products = append(products, cveProduct{Package: s.Product, Vendor: cpe.Vendor, Name: cpe.Product, Version: version})
		}
	}
	a.cve = cveMemory{at: now, products: products}
	return products
}

// ---- the question to the notifier -------------------------------------------

// matchCVEs is the pass of this file: it asks the notifier when what is
// refused or what is installed changed, gives up a question that was not
// answered, and brings the cases in line with what is known.
func (a *Agent) matchCVEs(ctx context.Context, now time.Time) {
	st := &a.st.CVE
	attacked := a.attacked(now)
	if !a.cveLookupOn() {
		if st.AskID != 0 || len(st.Found) > 0 || st.Key != "" {
			st.AskID, st.AskKey, st.Asked, st.AskClasses, st.Key, st.Found, a.dirty = 0, "", nil, nil, "", nil, true
		}
		a.judgeCVEs(nil, nil, nil, now)
		return
	}
	products, fixes := a.cveProducts(ctx, now)
	var classes []string
	for _, kinds := range attacked {
		for kind := range kinds {
			if class, ok := updates.ClassNamed(kind); ok {
				for _, cwe := range class.CWEs {
					if !listed(classes, cwe) {
						classes = append(classes, cwe)
					}
				}
			}
		}
	}
	sort.Strings(classes)
	if st.AskID != 0 && now.Sub(st.AskAt) >= cveWait {
		// Not answered: what is known stays, and the question is asked
		// again later.
		st.AskID, st.FailedAt, a.dirty = 0, now, true
	}
	if len(products) > 0 && len(classes) > 0 && len(classes) <= wire.MaxLookupClasses {
		key := questionKey(products, classes)
		due := key != st.Key || now.Sub(st.AnsweredAt) >= cveEvery || now.Before(st.AnsweredAt)
		if retry := now.Sub(st.FailedAt); due && st.AskID == 0 && (st.FailedAt.IsZero() || retry >= cveRetry || retry < 0) {
			a.askCVEs(key, products, classes, now)
		}
	}
	a.judgeCVEs(attacked, products, fixes, now)
}

// questionKey names a question by what it asks.
func questionKey(products []cveProduct, classes []string) string {
	var b strings.Builder
	for _, p := range products {
		b.WriteString(p.key() + " ")
	}
	return sumOf([]byte(b.String() + "| " + strings.Join(classes, " ")))
}

// askCVEs sends the question. Product names of the fixed table, versions
// and weakness ids are all it holds.
func (a *Agent) askCVEs(key string, products []cveProduct, classes []string, now time.Time) {
	if a.link == nil || !a.greeted {
		return
	}
	m := wire.CVELookup{ID: a.nextRequest(), Classes: classes}
	for _, p := range products {
		m.Products = append(m.Products, wire.LookupProduct{Vendor: p.Vendor, Name: p.Name, Version: p.Version})
	}
	line, err := wire.EncodeCVELookup(m)
	if err != nil {
		a.logf("known vulnerabilities: the question was not asked: %v", err)
		a.st.CVE.FailedAt, a.dirty = now, true
		return
	}
	if _, err := a.link.Write(line); err != nil {
		return
	}
	st := &a.st.CVE
	st.AskID, st.AskAt, st.AskKey, st.Asked, st.AskClasses, a.dirty = m.ID, now, key, products, classes, true
}

// handleCVELooked takes the notifier's answer. It is taken only as the
// answer to the agent's own question: its id, one entry for each product
// asked about, and only ids filed under a weakness id that was asked. The
// ids were checked against the CVE pattern by the wire.
func (a *Agent) handleCVELooked(ctx context.Context, m wire.CVELooked, now time.Time) {
	st := &a.st.CVE
	if st.AskID == 0 || st.AskID != m.ID {
		a.Dropped++
		return
	}
	st.AskID, a.dirty = 0, true
	if len(m.Products) != len(st.Asked) {
		a.logf("known vulnerabilities: the answer holds %d entries for %d products; it is not taken", len(m.Products), len(st.Asked))
		a.Dropped++
		st.FailedAt = now
		return
	}
	var found []cveFound
	unlooked := 0
	for i, p := range m.Products {
		if !p.Looked {
			unlooked++
			continue
		}
		for _, c := range p.CVEs {
			if listed(st.AskClasses, c.CWE) && len(found) < maxCVEFound {
				found = append(found, cveFound{cveProduct: st.Asked[i], ID: c.ID, CWE: c.CWE, Exploited: c.Exploited && m.KEV})
			}
		}
	}
	st.Key, st.AnsweredAt, st.Found = st.AskKey, now, found
	if unlooked > 0 {
		a.logf("known vulnerabilities: %d of %d products could not be looked up", unlooked, len(st.Asked))
		st.FailedAt = now
		// Asked again after cveRetry, not after cveEvery.
		st.Key = ""
	}
	a.matchCVEs(ctx, now)
}

// ---- what the answer does ---------------------------------------------------

// judgeCVEs brings the cases in line with what is known: one needs_help
// case per site and kind that has a vulnerability to name, none for the
// others, and the ids of the pending security updates that count as
// exploited because their kind of attack is refused here.
func (a *Agent) judgeCVEs(attacked map[string]map[string]uint64, products []cveProduct, fixes map[string]map[string]bool, now time.Time) {
	st := &a.st.CVE
	current := map[string]bool{}
	for _, p := range products {
		current[p.key()] = true
	}
	sites := make([]string, 0, len(attacked))
	for site := range attacked {
		sites = append(sites, site)
	}
	sort.Strings(sites)
	holding := map[string]bool{}
	var own []string
	for _, site := range sites {
		for _, kind := range updates.ClassNames() {
			n, hit := attacked[site][kind]
			class, _ := updates.ClassNamed(kind)
			if !hit {
				continue
			}
			var rows []cveFound
			for _, f := range st.Found {
				switch {
				case !current[f.key()] || !class.Has(f.CWE):
				case f.Backports && !fixes[f.key()][f.ID]:
					// The version alone does not say this host has it.
				default:
					rows = append(rows, f)
					if fixes[f.key()][f.ID] && !listed(own, f.ID) {
						own = append(own, f.ID)
					}
				}
			}
			if len(rows) == 0 {
				continue
			}
			key := a.condKey(keyAttackedCVE + site + ":" + kind)
			holding[key] = true
			a.needsHelp(key, RuleAttackedCVE, site,
				"The front door refused requests of one kind of attack for this site, and a product on the host has known vulnerabilities of that kind at the version installed.", now)
			if c, ok := a.book.ByKey(key); ok && c.State == cases.NeedsHelp {
				x := a.extra(c.ID)
				// The count is that of the first telling: a changed count
				// alone does not have the operator told again.
				if named := namedCVEs(rows); x.Site != site || !strings.HasSuffix(x.Detail, named) {
					x.Site, a.dirty = site, true
					x.Detail = clip(fmt.Sprintf("Requests of class %s were refused %d times in 24 hours. %s", class.Words, n, named))
				}
			}
		}
	}
	a.settle(RuleAttackedCVE, holding, now)

	// The ids that count as exploited belong to one pending set. They are
	// judged while the set waits for its install, and kept as they were
	// while it is installed and the host waits for its restart.
	x, open := a.pendingRecord()
	switch {
	case !open:
		if len(st.Own) > 0 || st.OwnSet != "" {
			st.Own, st.OwnSet, a.dirty = nil, "", true
		}
	case x.Updates.Stage == updPending:
		sort.Strings(own)
		if set := updates.Key(x.Updates.Packages); set != st.OwnSet || strings.Join(own, " ") != strings.Join(st.Own, " ") {
			st.Own, st.OwnSet, a.dirty = own, set, true
			a.describe(x)
		}
	}
}

// namedCVEs writes the vulnerabilities of one case: per product its name
// and version, the ids (as many as fit) with those marked that are on the
// list of known exploited vulnerabilities, and whether a pending security
// update fixes them. The words are fixed; the names are those of the
// package manager and the ids matched the CVE pattern.
func namedCVEs(rows []cveFound) string {
	type group struct {
		first cveFound
		ids   []string
	}
	var groups []*group
	byProduct := map[string]*group{}
	for _, f := range rows {
		k := f.Package + " " + f.Version
		g := byProduct[k]
		if g == nil {
			g = &group{first: f}
			byProduct[k] = g
			groups = append(groups, g)
		}
		id := f.ID
		if f.Exploited {
			id += " (known exploited)"
		}
		if !listed(g.ids, id) {
			g.ids = append(g.ids, id)
		}
	}
	var b strings.Builder
	for i, g := range groups {
		if i == 2 {
			b.WriteString(fmt.Sprintf(" %d more products are affected.", len(groups)-2))
			break
		}
		if i > 0 {
			b.WriteString(" ")
		}
		// The exploited ids come first.
		sort.SliceStable(g.ids, func(x, y int) bool {
			return strings.HasSuffix(g.ids[x], ")") && !strings.HasSuffix(g.ids[y], ")")
		})
		b.WriteString(fmt.Sprintf("%s %s has known vulnerabilities of that class: %s.", g.first.Package, g.first.Version, idList(g.ids, 3)))
		if g.first.Backports {
			b.WriteString(" A pending security update fixes them.")
		} else {
			b.WriteString(" They are named by the version alone.")
		}
	}
	return b.String()
}

// ownHits returns the CVE ids of the set that count as exploited because
// their kind of attack is refused on this host.
func (a *Agent) ownHits(rec *updateRecord) []string {
	st := &a.st.CVE
	if len(st.Own) == 0 || st.OwnSet != updates.Key(rec.Packages) {
		return nil
	}
	return st.Own
}

// withOwnHits returns the ids of the set that count as exploited: those on
// the list of known exploited vulnerabilities, and those whose kind of
// attack is refused on this host.
func (a *Agent) withOwnHits(rec *updateRecord) []string {
	own := a.ownHits(rec)
	if len(own) == 0 {
		return rec.Exploited
	}
	ids := append([]string{}, rec.Exploited...)
	for _, id := range own {
		if !listed(ids, id) {
			ids = append(ids, id)
		}
	}
	sort.Strings(ids)
	return ids
}

// exploitedWords says why ids of the set count as exploited: lead and the
// ids on the list of known exploited vulnerabilities, then the ids whose
// kind of attack is refused on this host. An id that is both is in both.
func (a *Agent) exploitedWords(rec *updateRecord, lead string, max int) string {
	var b strings.Builder
	if len(rec.Exploited) > 0 {
		b.WriteString(lead + idList(rec.Exploited, max) + ".")
	}
	if own := a.ownHits(rec); len(own) > 0 {
		b.WriteString(" Of a kind of attack refused on this host: " + idList(own, max) + ".")
	}
	return b.String()
}
