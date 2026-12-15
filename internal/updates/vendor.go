package updates

import (
	"encoding/json"
	"errors"
	"strings"
)

// The vendors' own security data, as text. The notifier downloads it; what
// is read here is untrusted input: every id is checked, every count is
// bounded, and nothing in it can name a package to install. It only says
// which CVE ids an update the host's package manager already listed fixes.

// Bounds on one downloaded list.
const (
	maxAdvisories   = 200000
	maxAdvisoryCVEs = 512
	maxKEV          = 200000
)

// ErrFormat is returned for a download that is not the list it should be.
var ErrFormat = errors.New("the security data is not in the expected format")

// ---- Debian versions --------------------------------------------------------

// DebCompare compares two Debian package versions the way dpkg does
// (Debian Policy, section 5.6.12) and returns -1, 0 or 1. An epoch is a
// number before the first colon; the revision is what follows the last
// hyphen. In each part, runs of non-digits and runs of digits alternate:
// non-digits compare by character, where "~" sorts before everything, even
// the end of the part, and a letter sorts before any other character;
// digits compare as numbers.
func DebCompare(a, b string) int {
	ea, ua, ra := debSplit(a)
	eb, ub, rb := debSplit(b)
	if c := debNumbers(ea, eb); c != 0 {
		return c
	}
	if c := debPart(ua, ub); c != 0 {
		return c
	}
	return debPart(ra, rb)
}

func debSplit(v string) (epoch, upstream, revision string) {
	if i := strings.IndexByte(v, ':'); i >= 0 {
		epoch, v = v[:i], v[i+1:]
	}
	if i := strings.LastIndexByte(v, '-'); i >= 0 {
		return epoch, v[:i], v[i+1:]
	}
	return epoch, v, ""
}

func isDigit(c byte) bool { return c >= '0' && c <= '9' }

// debOrder is the sort weight of one character of a non-digit run.
func debOrder(c byte) int {
	switch {
	case c == '~':
		return -1
	case c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z':
		return int(c)
	}
	return int(c) + 256
}

// debNumbers compares two runs of digits as numbers of any length.
func debNumbers(a, b string) int {
	a, b = strings.TrimLeft(a, "0"), strings.TrimLeft(b, "0")
	switch {
	case len(a) != len(b):
		if len(a) < len(b) {
			return -1
		}
		return 1
	case a < b:
		return -1
	case a > b:
		return 1
	}
	return 0
}

func debPart(a, b string) int {
	for a != "" || b != "" {
		// The non-digit runs, character by character. The end of a run
		// weighs 0: above "~", below every other character.
		for a != "" && !isDigit(a[0]) || b != "" && !isDigit(b[0]) {
			x, y := 0, 0
			if a != "" && !isDigit(a[0]) {
				x, a = debOrder(a[0]), a[1:]
			}
			if b != "" && !isDigit(b[0]) {
				y, b = debOrder(b[0]), b[1:]
			}
			if x != y {
				if x < y {
					return -1
				}
				return 1
			}
		}
		i, j := 0, 0
		for i < len(a) && isDigit(a[i]) {
			i++
		}
		for j < len(b) && isDigit(b[j]) {
			j++
		}
		if c := debNumbers(a[:i], b[:j]); c != 0 {
			return c
		}
		a, b = a[i:], b[j:]
	}
	return 0
}

// Fixes reports whether an advisory that names fixed as the fixed version
// is what moves a package from installed to candidate: fixed is above the
// installed version and at or below the candidate.
func Fixes(installed, candidate, fixed string) bool {
	return DebCompare(installed, fixed) < 0 && DebCompare(fixed, candidate) <= 0
}

// ---- Debian advisory lists --------------------------------------------------

// Fix is one line of a vendor's advisory: the version of a source package
// that fixes the advisory's CVE ids in one release.
type Fix struct {
	Version string
	CVEs    []string
}

// Advisories holds the fixes of advisory lists by release and source
// package.
type Advisories struct {
	fixes map[string][]Fix
	count int
}

func advisoryKey(release, source string) string { return release + "\x00" + source }

// Count is the number of advisories read.
func (a *Advisories) Count() int {
	if a == nil {
		return 0
	}
	return a.count
}

// CVEs returns the CVE ids of every advisory that fixes the source package
// in that release at a version above installed and at or below candidate.
func (a *Advisories) CVEs(release, source, installed, candidate string) []string {
	if a == nil {
		return nil
	}
	var ids []string
	for _, f := range a.fixes[advisoryKey(release, source)] {
		if Fixes(installed, candidate, f.Version) {
			ids = AddCVEs(ids, f.CVEs...)
		}
	}
	return ids
}

// Add reads one advisory list of the Debian security team (the files
// data/DSA/list and data/DLA/list of its security tracker) into a. An
// advisory is a header line and indented lines below it:
//
//	[14 Dec 2026] DSA-6012-1 apache2 - security update
//		{CVE-2026-1111 CVE-2026-2222}
//		[bookworm] - apache2 2.4.72-1~deb12u1
//
// The CVE ids are those in the braces. Each release line names a release
// codename, a source package and the version that fixes it there. A line
// that is none of these (a note) is passed over. A text with no advisory
// in it is not such a list.
func (a *Advisories) Add(text string) error {
	if a.fixes == nil {
		a.fixes = map[string][]Fix{}
	}
	var cves []string
	found, open := 0, false
	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimRight(line, "\r")
		if line == "" {
			continue
		}
		if line[0] != '\t' && line[0] != ' ' {
			// A header: "[date] ID package - text".
			f := strings.Fields(line)
			open = strings.HasPrefix(line, "[") && len(f) >= 5 && (strings.HasPrefix(f[3], "DSA-") || strings.HasPrefix(f[3], "DLA-"))
			cves = nil
			if open {
				if found++; a.count+found > maxAdvisories {
					return ErrFormat
				}
			}
			continue
		}
		if !open {
			continue
		}
		body := strings.TrimSpace(line)
		switch {
		case strings.HasPrefix(body, "{") && strings.HasSuffix(body, "}"):
			for _, id := range strings.Fields(body[1 : len(body)-1]) {
				if ValidCVE(id) && len(cves) < maxAdvisoryCVEs && !contains(cves, id) {
					cves = append(cves, id)
				}
			}
		case strings.HasPrefix(body, "["):
			// "[release] - source version", perhaps with a remark after.
			f := strings.Fields(body)
			if len(f) < 4 || f[1] != "-" || !strings.HasSuffix(f[0], "]") {
				continue
			}
			release := f[0][1 : len(f[0])-1]
			if !ValidRelease(release) || !ValidName(Apt, f[2]) || !ValidVersion(Apt, f[3]) || len(cves) == 0 {
				continue
			}
			key := advisoryKey(release, f[2])
			a.fixes[key] = append(a.fixes[key], Fix{Version: f[3], CVEs: cves})
		}
	}
	if found == 0 {
		return ErrFormat
	}
	a.count += found
	return nil
}

// ---- Ubuntu security notices ------------------------------------------------

// The shape below is the one the Ubuntu security API documents for
// GET /security/notices.json. It was written from that documentation and
// has not been checked against a live Ubuntu host or the live service.

type ubuntuNotices struct {
	Notices []struct {
		ID      string   `json:"id"`
		CVEsIDs []string `json:"cves_ids"`
		// ReleasePackages holds, per release codename, the packages the
		// notice fixes there and the fixed version of each.
		ReleasePackages map[string][]struct {
			Name     string `json:"name"`
			Version  string `json:"version"`
			IsSource bool   `json:"is_source"`
		} `json:"release_packages"`
	} `json:"notices"`
}

// UbuntuFixes reads one reply of the Ubuntu security notices API and
// returns, for one release and one source package, the fixed version and
// the CVE ids of each notice that names that source package there.
func UbuntuFixes(data []byte, release, source string) ([]Fix, error) {
	var reply ubuntuNotices
	if err := json.Unmarshal(data, &reply); err != nil || reply.Notices == nil {
		return nil, ErrFormat
	}
	var fixes []Fix
	for _, n := range reply.Notices {
		if len(fixes) >= maxAdvisoryCVEs {
			break
		}
		for _, p := range n.ReleasePackages[release] {
			if !p.IsSource || p.Name != source || !ValidVersion(Apt, p.Version) {
				continue
			}
			var cves []string
			for _, id := range n.CVEsIDs {
				if ValidCVE(id) && len(cves) < maxAdvisoryCVEs && !contains(cves, id) {
					cves = append(cves, id)
				}
			}
			if len(cves) > 0 {
				fixes = append(fixes, Fix{Version: p.Version, CVEs: cves})
			}
			break
		}
	}
	return fixes, nil
}

// FixedCVEs returns the CVE ids of the fixes that move a package from
// installed to candidate.
func FixedCVEs(fixes []Fix, installed, candidate string) []string {
	var ids []string
	for _, f := range fixes {
		if Fixes(installed, candidate, f.Version) {
			ids = AddCVEs(ids, f.CVEs...)
		}
	}
	return ids
}

// ---- the Known Exploited Vulnerabilities list -------------------------------

// KEV reads the catalogue CISA publishes as JSON and returns the CVE ids
// in it. Every other field is passed over.
func KEV(data []byte) (map[string]bool, error) {
	var list struct {
		Vulnerabilities []struct {
			ID string `json:"cveID"`
		} `json:"vulnerabilities"`
	}
	if err := json.Unmarshal(data, &list); err != nil || len(list.Vulnerabilities) == 0 || len(list.Vulnerabilities) > maxKEV {
		return nil, ErrFormat
	}
	ids := make(map[string]bool, len(list.Vulnerabilities))
	for _, v := range list.Vulnerabilities {
		if ValidCVE(v.ID) {
			ids[v.ID] = true
		}
	}
	if len(ids) == 0 {
		return nil, ErrFormat
	}
	return ids, nil
}
