package notify

import (
	"context"
	"errors"
	"sort"
	"time"

	"web-edge-agent/internal/agent/wire"
	"web-edge-agent/internal/updates"
)

// The CVE ids of a Windows update (SPEC.md section 11.4). The source is the
// Microsoft Security Response Center and no other: its monthly documents
// (CVRF, as JSON) name, for each CVE, the KB article of the update that
// fixes it, the build of Windows that update brings and the KB articles it
// replaces. A document is a plain download named by its month; nothing
// about the host is sent.
//
// An update of Windows itself is cumulative: this month's carries the fixes
// of the months before. So for a KB article that brings a build of the
// host's Windows above the build the host runs, the articles it replaces
// are followed, each as far as its build is still above the host's, and
// their ids are added. Which of the ids are known to be exploited is the
// same catalogue as for the other hosts.
const (
	msrcAddress = updates.MSRCAddress

	// msrcMonths is how many monthly documents are read at most, newest
	// first. An update published before them is answered as not looked up.
	msrcMonths = 12
	// maxMSRC bounds one document, in bytes, and msrcTime its download.
	maxMSRC  = 96 << 20
	msrcTime = 2 * time.Minute
	// msrcSteps bounds the articles followed for one update.
	msrcSteps = 64
)

// msrcKB is what the documents say of one KB article.
type msrcKB = updates.KBFixes

// keptMonth is one monthly document as it is kept: by KB article.
type keptMonth struct {
	at  time.Time
	kbs map[string]*msrcKB
}

// msrcAdvice holds the documents the notifier downloaded, in memory only.
type msrcAdvice struct {
	// address is where the documents are. Empty means msrcAddress; tests
	// point it at their own server.
	address string
	months  map[string]keptMonth
}

func addOnce(list []string, s string) []string {
	if s == "" {
		return list
	}
	for _, v := range list {
		if v == s {
			return list
		}
	}
	return append(list, s)
}

// monthIDs returns the ids of the n monthly documents up to the month of
// now, newest first, such as "2026-Dec".
func monthIDs(now time.Time, n int) []string {
	now = now.UTC()
	ids := make([]string, 0, n)
	for i := 0; i < n; i++ {
		ids = append(ids, time.Date(now.Year(), now.Month()-time.Month(i), 1, 0, 0, 0, 0, time.UTC).Format("2006-Jan"))
	}
	return ids
}

// msrcMonth returns one monthly document by KB article.
func (n *Notifier) msrcMonth(ctx context.Context, id string) (map[string]*msrcKB, error) {
	a, now := &n.advice.msrc, n.cfg.Now()
	if kept, ok := a.months[id]; ok && fresh(kept.at, now) {
		return kept.kbs, nil
	}
	if !updates.MSRCMonth(id) {
		return nil, errors.New("not the id of a monthly document")
	}
	address := a.address
	if address == "" {
		address = msrcAddress
	}
	data, err := n.fetch(ctx, address+id, maxMSRC, msrcTime)
	if err != nil {
		return nil, err
	}
	got, kbs, err := updates.MSRC(data)
	if err != nil {
		return nil, err
	}
	if got != id {
		return nil, errors.New("the document is not the one of the month asked for")
	}
	if a.months == nil || len(a.months) >= 2*msrcMonths {
		a.months = map[string]keptMonth{}
	}
	a.months[id] = keptMonth{at: now, kbs: kbs}
	return kbs, nil
}

// above reports whether the article brings a build of the host's Windows
// above the build the host runs.
func above(kb *msrcKB, installed string) bool {
	for _, build := range kb.Builds {
		if updates.BuildAbove(build, installed) {
			return true
		}
	}
	return false
}

// windowsFixes returns the CVE ids the update of one KB article fixes on a
// host that runs the installed build, from the documents read so far. found
// is false when no document read names the article. more is true when an
// article it replaces is in none of them yet: an older document may add
// ids.
func windowsFixes(known map[string]*msrcKB, name, installed string) (ids []string, found, more bool) {
	first := known[name]
	if first == nil {
		return nil, false, true
	}
	seen := map[string]bool{name: true}
	queue := []*msrcKB{first}
	for steps := 0; len(queue) > 0 && steps < msrcSteps; steps++ {
		kb := queue[0]
		queue = queue[1:]
		for _, id := range kb.CVEs {
			ids = addOnce(ids, id)
		}
		if !above(kb, installed) {
			// Not an update of the host's Windows, or the host has it.
			continue
		}
		for _, old := range kb.Replaces {
			if seen[old] {
				continue
			}
			seen[old] = true
			switch next := known[old]; {
			case next == nil:
				more = true
			case above(next, installed):
				queue = append(queue, next)
			}
		}
	}
	sort.Strings(ids)
	return ids, true, more
}

// adviseWindows answers a question about a Windows host: for each KB
// article the CVE ids its update fixes. The documents are read newest
// first, as many as the question needs and at most msrcMonths. The document
// of the month at hand may not be published yet: it is passed over. After
// any other document that cannot be read the reading stops, and an article
// found in none is answered as not looked up.
//
// One entry carries at most wire.MaxAdviseCVEs ids. The ids of exploited
// come first, so the bound never drops one of those for another.
func (n *Notifier) adviseWindows(ctx context.Context, m wire.Advise, exploited map[string]bool, out []wire.AdvisedPackage) {
	known := map[string]*msrcKB{}
	answer := func() (open bool) {
		for i, p := range m.Packages {
			ids, found, more := windowsFixes(known, p.Name, p.Installed)
			open = open || more
			var first, rest []string
			for _, id := range ids {
				if exploited[id] {
					first = append(first, id)
				} else {
					rest = append(rest, id)
				}
			}
			if ids = append(first, rest...); len(ids) > wire.MaxAdviseCVEs {
				ids = ids[:wire.MaxAdviseCVEs]
			}
			out[i].Looked, out[i].CVEs = found, ids
		}
		return open
	}
	for i, id := range monthIDs(n.cfg.Now(), msrcMonths) {
		kbs, err := n.msrcMonth(ctx, id)
		if err != nil {
			if i == 0 {
				continue
			}
			n.logf("advise %d: the Microsoft Security Response Center document of %s was not read: %v", m.ID, id, err)
			break
		}
		for name, kb := range kbs {
			have := known[name]
			if have == nil {
				// The documents that are kept are not changed.
				have = &msrcKB{}
				known[name] = have
			}
			for _, id := range kb.CVEs {
				have.CVEs = addOnce(have.CVEs, id)
			}
			for _, build := range kb.Builds {
				have.Builds = addOnce(have.Builds, build)
			}
			for _, old := range kb.Replaces {
				have.Replaces = addOnce(have.Replaces, old)
			}
		}
		if !answer() {
			return
		}
	}
	answer()
}
