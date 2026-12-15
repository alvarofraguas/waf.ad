package wire

import (
	"web-edge-agent/internal/updates"
)

// The messages below carry the question the agent asks about the pending
// security updates of the host (SPEC.md section 11, "Security updates from
// the package manager"). The root agent makes no outbound call, so the
// notifier reads the public security data for it:
//
//	advise   agent -> notifier   the distribution and release, and for each
//	                             pending update the source package, the
//	                             installed version and the candidate version
//	advised  notifier -> agent   for each of them, in the same order, the CVE
//	                             ids the update fixes and which of those are
//	                             on the list of known exploited ones
//
// The answer is data about packages the agent's own package manager listed.
// It names no package and no command: an entry is told apart only by its
// place in the list, and the agent installs nothing the package manager did
// not list.
const (
	TypeAdvise  = "advise"
	TypeAdvised = "advised"

	// MaxAdvisePackages bounds the packages of one question.
	MaxAdvisePackages = updates.MaxPackages
	// MaxAdviseCVEs bounds the CVE ids of one package.
	MaxAdviseCVEs = updates.MaxCVEs
	// MaxAdvisedCVEs bounds the CVE ids of one whole answer.
	MaxAdvisedCVEs = 4096
)

// AdvisePackage is one pending update. Name is the source package as the
// package database names it.
type AdvisePackage struct {
	Name      string `json:"name"`
	Installed string `json:"installed"`
	Candidate string `json:"candidate"`
	// CVEs are the ids the host's package manager already gave (dnf reads
	// them from the repository's own metadata). The notifier looks up
	// nothing for a package that carries any.
	CVEs []string `json:"cves,omitempty"`
}

// Advise asks which CVE ids the pending updates fix and which of them are
// known to be exploited. Distro and Release name the distribution whose
// security data to read (Debian or Ubuntu, and the release codename); both
// are empty for a host whose package manager gives the ids itself.
type Advise struct {
	Type     string          `json:"type"`
	V        int             `json:"v"`
	ID       uint64          `json:"id"`
	Distro   string          `json:"distro,omitempty"`
	Release  string          `json:"release,omitempty"`
	Packages []AdvisePackage `json:"packages"`
}

// AdvisedPackage answers one AdvisePackage. Looked is false when the CVE
// ids of the package could not be looked up; it then has none.
type AdvisedPackage struct {
	Looked    bool     `json:"looked,omitempty"`
	CVEs      []string `json:"cves,omitempty"`
	Exploited []string `json:"exploited,omitempty"`
}

// Advised answers an Advise: one entry per package, in the order asked. KEV
// is false when the list of known exploited vulnerabilities could not be
// read; nothing is then marked exploited. KEVAt is when the list was read,
// in Unix seconds.
type Advised struct {
	Type     string           `json:"type"`
	V        int              `json:"v"`
	ID       uint64           `json:"id"`
	KEV      bool             `json:"kev,omitempty"`
	KEVAt    int64            `json:"kev_at,omitempty"`
	Packages []AdvisedPackage `json:"packages"`
}

func cveList(ids []string) bool {
	if len(ids) > MaxAdviseCVEs {
		return false
	}
	for i, id := range ids {
		if !updates.ValidCVE(id) || listedBefore(ids[:i], id) {
			return false
		}
	}
	return true
}

func listedBefore(list []string, s string) bool {
	for _, v := range list {
		if v == s {
			return true
		}
	}
	return false
}

func (a Advise) check() error {
	if a.Type != TypeAdvise || a.V != Version || a.ID == 0 || len(a.Packages) == 0 || len(a.Packages) > MaxAdvisePackages {
		return drop("not a version %d advise request", Version)
	}
	switch {
	case a.Distro == "" && a.Release == "":
	case oneOf(a.Distro, updates.Debian, updates.Ubuntu) && updates.ValidRelease(a.Release):
	case a.Distro == updates.Windows && a.Release == "" && windowsAdvise(a):
	default:
		return drop("the request names no known distribution and release")
	}
	for _, p := range a.Packages {
		if !updates.Token(p.Name) || !updates.Token(p.Installed) || !updates.Token(p.Candidate) {
			return drop("a package name or version holds a character no package manager uses")
		}
		if !cveList(p.CVEs) {
			return drop("a package carries something that is not a CVE id")
		}
	}
	return nil
}

func (a Advised) check() error {
	if a.Type != TypeAdvised || a.V != Version || a.ID == 0 || len(a.Packages) == 0 || len(a.Packages) > MaxAdvisePackages {
		return drop("not a version %d advise reply", Version)
	}
	if a.KEVAt < 0 || !a.KEV && a.KEVAt != 0 {
		return drop("the reply gives a time for a list it did not read")
	}
	total := 0
	for _, p := range a.Packages {
		if !cveList(p.CVEs) || !cveList(p.Exploited) {
			return drop("the reply carries something that is not a CVE id")
		}
		if (!p.Looked && len(p.CVEs) > 0) || (!a.KEV && len(p.Exploited) > 0) {
			return drop("the reply marks an id it did not look up")
		}
		for _, id := range p.Exploited {
			if !listedBefore(p.CVEs, id) {
				return drop("an exploited id is not among the ids of its package")
			}
		}
		if total += len(p.CVEs); total > MaxAdvisedCVEs {
			return drop("the reply carries too many CVE ids")
		}
	}
	return nil
}

// EncodeAdvise returns the line that asks about the pending updates.
func EncodeAdvise(a Advise) ([]byte, error) {
	a.Type, a.V = TypeAdvise, Version
	if err := a.check(); err != nil {
		return nil, err
	}
	return encodeBig(a)
}

// EncodeAdvised returns the answer to an advise request.
func EncodeAdvised(a Advised) ([]byte, error) {
	a.Type, a.V = TypeAdvised, Version
	if err := a.check(); err != nil {
		return nil, err
	}
	return encodeBig(a)
}
