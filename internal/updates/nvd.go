package updates

import (
	"encoding/json"
	"strings"
)

// ---- the National Vulnerability Database ------------------------------------

// The reply of the NVD CVE API 2.0 is read for three things and nothing
// else: the id of each vulnerability, the weakness ids it is filed under,
// and the products and versions it says are vulnerable. Every other field
// is passed over. A reply is untrusted input: each id must match its
// pattern, and what does not is left out.

const (
	// maxNVDPage bounds the vulnerabilities of one page, maxNVDRanges the
	// product ranges kept of one vulnerability and maxNVDCWEs its weakness
	// ids.
	maxNVDPage   = 2000
	maxNVDRanges = 512
	maxNVDCWEs   = 16
)

// NVDRange is one statement that a product is vulnerable: one version, or
// the versions between two bounds.
type NVDRange struct {
	Vendor, Product string
	// Version is the one version named, or "*" for the bounds below.
	Version string
	// Update is the update part of the name ("rc1", "sp2"); "*" or "-" for
	// the plain version.
	Update                                 string
	StartIncl, StartExcl, EndIncl, EndExcl string
}

// NVDCVE is one vulnerability of a page.
type NVDCVE struct {
	ID     string
	CWEs   []string
	Ranges []NVDRange
}

// cpeFields cuts a product name of the dictionary ("cpe:2.3:a:vendor:
// product:version:update:...") at its colons. A colon after a backslash is
// part of a field.
func cpeFields(s string) []string {
	var fields []string
	start := 0
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '\\':
			i++
		case ':':
			fields = append(fields, s[start:i])
			start = i + 1
		}
	}
	return append(fields, s[start:])
}

// versionField reports whether s may stand where a version is compared.
func versionField(s string) bool {
	if s == "" || len(s) > 64 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !(isDigit(c) || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c == '.' || c == '_' || c == '-' || c == '+' || c == '~') {
			return false
		}
	}
	return true
}

// NVDPage reads one page of the CVE API. total is the number of
// vulnerabilities the whole answer holds, over all its pages. A rejected
// entry and an entry without a valid id are left out.
func NVDPage(data []byte) (cves []NVDCVE, total int, err error) {
	var page struct {
		Format          string `json:"format"`
		TotalResults    *int   `json:"totalResults"`
		Vulnerabilities []struct {
			CVE struct {
				ID         string `json:"id"`
				Status     string `json:"vulnStatus"`
				Weaknesses []struct {
					Description []struct {
						Value string `json:"value"`
					} `json:"description"`
				} `json:"weaknesses"`
				Configurations []struct {
					Nodes []struct {
						Match []struct {
							Vulnerable bool   `json:"vulnerable"`
							Criteria   string `json:"criteria"`
							StartIncl  string `json:"versionStartIncluding"`
							StartExcl  string `json:"versionStartExcluding"`
							EndIncl    string `json:"versionEndIncluding"`
							EndExcl    string `json:"versionEndExcluding"`
						} `json:"cpeMatch"`
					} `json:"nodes"`
				} `json:"configurations"`
			} `json:"cve"`
		} `json:"vulnerabilities"`
	}
	if err := json.Unmarshal(data, &page); err != nil || page.Format != "NVD_CVE" || page.TotalResults == nil ||
		*page.TotalResults < 0 || len(page.Vulnerabilities) > maxNVDPage || len(page.Vulnerabilities) > *page.TotalResults {
		return nil, 0, ErrFormat
	}
	for _, v := range page.Vulnerabilities {
		c := NVDCVE{ID: v.CVE.ID}
		if !ValidCVE(c.ID) || strings.EqualFold(v.CVE.Status, "Rejected") {
			continue
		}
		for _, w := range v.CVE.Weaknesses {
			for _, d := range w.Description {
				if ValidCWE(d.Value) && !contains(c.CWEs, d.Value) && len(c.CWEs) < maxNVDCWEs {
					c.CWEs = append(c.CWEs, d.Value)
				}
			}
		}
		for _, conf := range v.CVE.Configurations {
			for _, node := range conf.Nodes {
				for _, m := range node.Match {
					f := cpeFields(m.Criteria)
					if !m.Vulnerable || len(f) < 7 || f[0] != "cpe" || f[1] != "2.3" || len(c.Ranges) >= maxNVDRanges {
						continue
					}
					c.Ranges = append(c.Ranges, NVDRange{Vendor: f[3], Product: f[4], Version: f[5], Update: f[6],
						StartIncl: m.StartIncl, StartExcl: m.StartExcl, EndIncl: m.EndIncl, EndExcl: m.EndExcl})
				}
			}
		}
		cves = append(cves, c)
	}
	return cves, *page.TotalResults, nil
}

// holds reports whether the range names the version.
func (r NVDRange) holds(version string) bool {
	switch r.Version {
	case "-", "":
		return false
	case "*":
	default:
		// One version. A name with an update part is another build of it
		// (a release candidate, a service pack) and not the plain version.
		return (r.Update == "*" || r.Update == "-" || r.Update == "") && versionField(r.Version) && CompareUpstream(version, r.Version) == 0
	}
	for _, bound := range []struct {
		value string
		ok    func(c int) bool
	}{
		{r.StartIncl, func(c int) bool { return c >= 0 }},
		{r.StartExcl, func(c int) bool { return c > 0 }},
		{r.EndIncl, func(c int) bool { return c <= 0 }},
		{r.EndExcl, func(c int) bool { return c < 0 }},
	} {
		if bound.value == "" {
			continue
		}
		if !versionField(bound.value) || !bound.ok(CompareUpstream(version, bound.value)) {
			return false
		}
	}
	return true
}

// Affects reports whether the vulnerability names the product as
// vulnerable at that version. The conditions the entry puts beside it (the
// platform it runs on, another product it runs with) are not read: the
// answer is "this version of the product is in a vulnerable range", not
// "this host is vulnerable".
func (c NVDCVE) Affects(product CPE, version string) bool {
	if !ValidUpstream(version) {
		return false
	}
	for _, r := range c.Ranges {
		if r.Vendor == product.Vendor && r.Product == product.Product && r.holds(version) {
			return true
		}
	}
	return false
}
