package wire

import (
	"web-edge-agent/internal/updates"
)

// The messages below carry the question the agent asks about the products
// that serve its sites (SPEC.md section 11.3): which known vulnerabilities
// of the kinds of attack the front door refuses do they have at the version
// installed. The root agent makes no outbound call, so the notifier reads
// the public vulnerability data for it:
//
//	cvelookup  agent -> notifier   the weakness ids (CWE) of the kinds of
//	                               attack, and for each product its vendor,
//	                               its name and its version
//	cvelooked  notifier -> agent   for each product, in the same order, the
//	                               CVE ids that name the version as
//	                               vulnerable and are filed under one of the
//	                               weakness ids, and which of those are on
//	                               the list of known exploited ones
//
// The question holds nothing else: no site, no path, no address, nothing of
// a request. The answer is data about products the agent named. It names no
// product, no package and no command: an entry is told apart only by its
// place in the list.
const (
	TypeCVELookup = "cvelookup"
	TypeCVELooked = "cvelooked"

	// MaxLookupProducts bounds the products of one question and
	// MaxLookupClasses its weakness ids.
	MaxLookupProducts = 32
	MaxLookupClasses  = 32
	// MaxLookedCVEs bounds the CVE ids of one product in an answer.
	MaxLookedCVEs = updates.MaxCVEs
)

// LookupProduct is one product: its vendor and name as the NVD product
// dictionary writes them, and the version its publisher gave it.
type LookupProduct struct {
	Vendor  string `json:"vendor"`
	Name    string `json:"name"`
	Version string `json:"version"`
}

// CVELookup asks which known vulnerabilities of the classes the products
// have.
type CVELookup struct {
	Type     string          `json:"type"`
	V        int             `json:"v"`
	ID       uint64          `json:"id"`
	Classes  []string        `json:"classes"`
	Products []LookupProduct `json:"products"`
}

// LookedCVE is one vulnerability of a product. CWE is the asked weakness id
// it is filed under. Exploited is true when it is on the list of known
// exploited vulnerabilities.
type LookedCVE struct {
	ID        string `json:"id"`
	CWE       string `json:"cwe"`
	Exploited bool   `json:"exploited,omitempty"`
}

// LookedProduct answers one LookupProduct. Looked is false when the product
// could not be looked up; it then has no entries.
type LookedProduct struct {
	Looked bool        `json:"looked,omitempty"`
	CVEs   []LookedCVE `json:"cves,omitempty"`
}

// CVELooked answers a CVELookup: one entry per product, in the order asked.
// KEV is false when the list of known exploited vulnerabilities could not
// be read; nothing is then marked exploited.
type CVELooked struct {
	Type     string          `json:"type"`
	V        int             `json:"v"`
	ID       uint64          `json:"id"`
	KEV      bool            `json:"kev,omitempty"`
	Products []LookedProduct `json:"products"`
}

func (q CVELookup) check() error {
	if q.Type != TypeCVELookup || q.V != Version || q.ID == 0 || len(q.Products) == 0 || len(q.Products) > MaxLookupProducts ||
		len(q.Classes) == 0 || len(q.Classes) > MaxLookupClasses {
		return drop("not a version %d cvelookup request", Version)
	}
	for i, class := range q.Classes {
		if !updates.ValidCWE(class) || listedBefore(q.Classes[:i], class) {
			return drop("the request names something that is not a weakness id")
		}
	}
	for _, p := range q.Products {
		if !updates.ValidCPE(p.Vendor) || !updates.ValidCPE(p.Name) || !updates.ValidUpstream(p.Version) {
			return drop("a product's vendor, name or version holds a character the product dictionary does not use")
		}
	}
	return nil
}

func (r CVELooked) check() error {
	if r.Type != TypeCVELooked || r.V != Version || r.ID == 0 || len(r.Products) == 0 || len(r.Products) > MaxLookupProducts {
		return drop("not a version %d cvelookup reply", Version)
	}
	for _, p := range r.Products {
		if len(p.CVEs) > MaxLookedCVEs || !p.Looked && len(p.CVEs) > 0 {
			return drop("the reply marks an id it did not look up")
		}
		for i, c := range p.CVEs {
			if !updates.ValidCVE(c.ID) || !updates.ValidCWE(c.CWE) {
				return drop("the reply carries something that is not a CVE id with its weakness id")
			}
			if c.Exploited && !r.KEV {
				return drop("the reply marks an id exploited without the list")
			}
			for _, before := range p.CVEs[:i] {
				if before.ID == c.ID {
					return drop("the reply names an id twice for one product")
				}
			}
		}
	}
	return nil
}

// EncodeCVELookup returns the line that asks about the products.
func EncodeCVELookup(q CVELookup) ([]byte, error) {
	q.Type, q.V = TypeCVELookup, Version
	if err := q.check(); err != nil {
		return nil, err
	}
	return encodeBig(q)
}

// EncodeCVELooked returns the answer to a cvelookup request.
func EncodeCVELooked(r CVELooked) ([]byte, error) {
	r.Type, r.V = TypeCVELooked, Version
	if err := r.check(); err != nil {
		return nil, err
	}
	return encodeBig(r)
}
