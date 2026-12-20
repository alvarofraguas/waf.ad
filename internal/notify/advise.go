package notify

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sync"
	"time"

	"web-edge-agent/internal/agent/wire"
	"web-edge-agent/internal/updates"
)

// The notifier's part of the security updates of SPEC.md section 11. The
// root agent makes no outbound call, so the notifier reads the public
// security data for it and answers one question: which CVE ids do the
// pending updates fix, and which of those are known to be exploited. It
// decides nothing and names nothing: the answer follows the order of the
// question, and the agent installs only what its own package manager
// listed.
//
// The sources are the vendors' own and no other:
//
//   - Debian: the security team's advisory lists (DSA, and DLA for a release
//     in long-term support). They are plain file downloads; nothing about
//     the host is sent.
//   - Ubuntu: the security notices API, asked by release codename and source
//     package name.
//   - A host whose package manager gives the CVE ids itself (dnf, from the
//     repository's signed metadata): nothing is looked up.
//   - Windows: the monthly documents of the Microsoft Security Response
//     Center (msrc.go). They are plain file downloads named by their month.
//   - Exploited: the Known Exploited Vulnerabilities catalogue of CISA, a
//     plain file download.
//
// Only source package names and a release codename ever leave, and only to
// the Ubuntu service: no host name, address, site name or path. Every reply
// is untrusted input: read up to a bound, parsed by internal/updates, each
// id checked against the CVE pattern.
const (
	kevAddress    = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
	dsaAddress    = "https://salsa.debian.org/security-tracker-team/security-tracker/-/raw/master/data/DSA/list"
	dlaAddress    = "https://salsa.debian.org/security-tracker-team/security-tracker/-/raw/master/data/DLA/list"
	ubuntuAddress = "https://ubuntu.com/security/notices.json"

	// adviceKept is how long a downloaded list or reply is used.
	adviceKept = 12 * time.Hour
	// adviseTime bounds the whole answer to one question, listTime one list
	// download and noticeTime one call of the notices API.
	adviseTime = 5 * time.Minute
	listTime   = 90 * time.Second
	noticeTime = 20 * time.Second
	// maxList bounds one downloaded list and maxNotices one reply of the
	// notices API, in bytes.
	maxList    = 16 << 20
	maxNotices = 4 << 20
	// maxNoticeCalls bounds the calls of the notices API for one question;
	// the packages beyond it are answered as not looked up. maxNoticesKept
	// bounds the replies kept.
	maxNoticeCalls = 64
	maxNoticesKept = 2048
	// noticesPerCall is how many notices one call asks for, newest first.
	noticesPerCall = "20"
)

var errNotHTTPS = errors.New("the address is not an https address")

// keptFixes is one kept reply of the notices API.
type keptFixes struct {
	at    time.Time
	fixes []updates.Fix
}

// advice holds the security data the notifier downloaded, in memory only.
type advice struct {
	// mu makes the answers one at a time.
	mu sync.Mutex
	// The addresses. Tests point them at their own servers.
	kev, dsa, dla, ubuntu string
	// rulesOwn and rules are where the published rules update is read:
	// the project's own name first, then the repository (rules.go).
	rulesOwn, rules string
	// rulesAuto is where the published automated rules update is read.
	rulesAuto string
	// rulesPro and rulesProAuto are the optional real-time Pro subscriber
	// rules endpoints used when WEA_RULES_TOKEN is set.
	rulesPro, rulesProAuto string
	// telemetry is where a sealed telemetry message is posted
	// (telemetry.go).
	telemetry string

	kevIDs map[string]bool
	kevAt  time.Time

	debian   *updates.Advisories
	debianAt time.Time

	notices map[string]keptFixes

	// msrc holds the documents read for Windows hosts (msrc.go).
	msrc msrcAdvice
}

func newAdvice() advice {
	return advice{kev: kevAddress, dsa: dsaAddress, dla: dlaAddress, ubuntu: ubuntuAddress, rulesOwn: rulesOwnAddress, rules: rulesAddress, rulesAuto: rulesAutoAddress, rulesPro: rulesProAddress, rulesProAuto: rulesProAutoAddress, telemetry: telemetryAddress, notices: map[string]keptFixes{}}
}

func fresh(at, now time.Time) bool {
	return !at.IsZero() && !now.Before(at) && now.Sub(at) < adviceKept
}

// fetch downloads one address over HTTPS and returns at most max bytes; a
// longer body is an error, not a cut one.
func (n *Notifier) fetch(ctx context.Context, address string, max int64, limit time.Duration) ([]byte, error) {
	return n.fetchWithAuth(ctx, address, "", max, limit)
}

func (n *Notifier) fetchWithAuth(ctx context.Context, address, bearer string, max int64, limit time.Duration) ([]byte, error) {
	u, err := url.Parse(address)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil {
		return nil, errNotHTTPS
	}
	ctx, cancel := context.WithTimeout(ctx, limit)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/json, text/plain")
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	resp, err := n.http.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
		return nil, statusError(resp.StatusCode)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, max+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > max {
		return nil, fmt.Errorf("the reply is longer than %d bytes", max)
	}
	return data, nil
}

// kevList returns the known exploited CVE ids and when they were read.
func (n *Notifier) kevList(ctx context.Context) (map[string]bool, time.Time, error) {
	a, now := &n.advice, n.cfg.Now()
	if a.kevIDs != nil && fresh(a.kevAt, now) {
		return a.kevIDs, a.kevAt, nil
	}
	data, err := n.fetch(ctx, a.kev, maxList, listTime)
	if err != nil {
		return nil, time.Time{}, err
	}
	ids, err := updates.KEV(data)
	if err != nil {
		return nil, time.Time{}, err
	}
	a.kevIDs, a.kevAt = ids, now
	return ids, now, nil
}

// debianLists returns the advisories of the Debian security team: both
// lists, or an error. One list alone could miss the advisory of an update.
func (n *Notifier) debianLists(ctx context.Context) (*updates.Advisories, error) {
	a, now := &n.advice, n.cfg.Now()
	if a.debian != nil && fresh(a.debianAt, now) {
		return a.debian, nil
	}
	lists := &updates.Advisories{}
	for _, address := range []string{a.dsa, a.dla} {
		data, err := n.fetch(ctx, address, maxList, listTime)
		if err != nil {
			return nil, err
		}
		if err := lists.Add(string(data)); err != nil {
			return nil, err
		}
	}
	a.debian, a.debianAt = lists, now
	return lists, nil
}

// ubuntuFixes asks the Ubuntu security notices API for the notices of one
// source package in one release. calls counts the calls made for the
// question at hand.
func (n *Notifier) ubuntuFixes(ctx context.Context, release, source string, calls *int) ([]updates.Fix, error) {
	a, now := &n.advice, n.cfg.Now()
	key := release + "\x00" + source
	if kept, ok := a.notices[key]; ok && fresh(kept.at, now) {
		return kept.fixes, nil
	}
	if *calls >= maxNoticeCalls {
		return nil, errors.New("the bound on calls for one question is reached")
	}
	*calls++
	query := url.Values{"release": {release}, "details": {source}, "limit": {noticesPerCall}, "order": {"newest"}}
	data, err := n.fetch(ctx, a.ubuntu+"?"+query.Encode(), maxNotices, noticeTime)
	if err != nil {
		return nil, err
	}
	fixes, err := updates.UbuntuFixes(data, release, source)
	if err != nil {
		return nil, err
	}
	if len(a.notices) >= maxNoticesKept {
		a.notices = map[string]keptFixes{}
	}
	a.notices[key] = keptFixes{at: now, fixes: fixes}
	return fixes, nil
}

// advised answers one question about pending updates. A source that cannot
// be read is said in the answer (kev false, or a package not looked up) and
// in the log; the log names the source and never quotes a reply.
func (n *Notifier) advised(ctx context.Context, m wire.Advise) []byte {
	n.advice.mu.Lock()
	defer n.advice.mu.Unlock()
	ctx, cancel := context.WithTimeout(ctx, adviseTime)
	defer cancel()

	reply := wire.Advised{ID: m.ID, Packages: make([]wire.AdvisedPackage, len(m.Packages))}
	kev, kevAt, err := n.kevList(ctx)
	if err != nil {
		n.logf("advise %d: the list of known exploited vulnerabilities was not read: %v", m.ID, err)
	} else {
		reply.KEV, reply.KEVAt = true, kevAt.Unix()
	}

	var debian *updates.Advisories
	debianTried, calls, missed := false, 0, 0
	if m.Distro == updates.Windows {
		n.adviseWindows(ctx, m, kev, reply.Packages)
	}
	for i, p := range m.Packages {
		out := &reply.Packages[i]
		switch {
		case m.Distro == updates.Windows:
			// Answered above, from the documents of the vendor.
		case len(p.CVEs) > 0:
			out.Looked, out.CVEs = true, updates.AddCVEs(nil, p.CVEs...)
		case !updates.ValidName(updates.Apt, p.Name) || !updates.ValidVersion(updates.Apt, p.Installed) || !updates.ValidVersion(updates.Apt, p.Candidate):
			// Not a Debian or Ubuntu package: nothing to look it up in.
		case m.Distro == updates.Debian:
			if !debianTried {
				debianTried = true
				if debian, err = n.debianLists(ctx); err != nil {
					n.logf("advise %d: the Debian advisory lists were not read: %v", m.ID, err)
				}
			}
			if debian != nil {
				out.Looked, out.CVEs = true, debian.CVEs(m.Release, p.Name, p.Installed, p.Candidate)
			}
		case m.Distro == updates.Ubuntu:
			fixes, err := n.ubuntuFixes(ctx, m.Release, p.Name, &calls)
			if err != nil {
				if missed++; missed == 1 {
					n.logf("advise %d: the Ubuntu security notices were not read: %v", m.ID, err)
				}
				break
			}
			out.Looked, out.CVEs = true, updates.FixedCVEs(fixes, p.Installed, p.Candidate)
		}
	}

	// Which of the ids are on the list, within the bound of one answer.
	// The exploited ids of a package are kept before its others.
	total := 0
	for i := range reply.Packages {
		out := &reply.Packages[i]
		var exploited, others []string
		for _, id := range out.CVEs {
			if reply.KEV && kev[id] {
				exploited = append(exploited, id)
			} else {
				others = append(others, id)
			}
		}
		ids := append(exploited, others...)
		if room := wire.MaxAdvisedCVEs - total; len(ids) > room {
			ids = ids[:room]
			if len(exploited) > room {
				exploited = exploited[:room]
			}
		}
		total += len(ids)
		out.CVEs, out.Exploited = ids, exploited
	}
	line, err := wire.EncodeAdvised(reply)
	if err != nil {
		// An answer that cannot be sent is answered as nothing known.
		line, err = wire.EncodeAdvised(wire.Advised{ID: m.ID, Packages: make([]wire.AdvisedPackage, len(m.Packages))})
		if err != nil {
			return nil
		}
	}
	return line
}
