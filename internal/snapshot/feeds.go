package snapshot

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"regexp"
	"sort"
	"strings"
)

var cveRE = regexp.MustCompile(`^CVE-[0-9]{4}-[0-9]{4,}$`)

// KEVEntry is one entry of the CISA Known Exploited Vulnerabilities catalog.
type KEVEntry struct {
	CVE              string `json:"cveID"`
	Vendor           string `json:"vendorProject"`
	Product          string `json:"product"`
	Name             string `json:"vulnerabilityName"`
	DateAdded        string `json:"dateAdded"`
	ShortDescription string `json:"shortDescription"`
	RequiredAction   string `json:"requiredAction"`
	Notes            string `json:"notes"`
}

// ParseKEV reads the CISA KEV catalog JSON.
func ParseKEV(r io.Reader) ([]KEVEntry, error) {
	var doc struct {
		Vulnerabilities []KEVEntry `json:"vulnerabilities"`
	}
	if err := json.NewDecoder(r).Decode(&doc); err != nil {
		return nil, fmt.Errorf("KEV catalog: %v", err)
	}
	if len(doc.Vulnerabilities) == 0 {
		return nil, errors.New("KEV catalog: no vulnerabilities array")
	}
	for _, e := range doc.Vulnerabilities {
		if !cveRE.MatchString(e.CVE) {
			return nil, fmt.Errorf("KEV catalog: %q is not a CVE id", e.CVE)
		}
	}
	return doc.Vulnerabilities, nil
}

// Fix is what one advisory says about one package: the version that fixes a
// CVE, or no version at all.
type Fix struct {
	CVE      string
	Advisory string // feed or notice the statement comes from
	Package  string
	BySource bool   // Package is a source package name
	Fixed    string // full fixed version; "" when the advisory names none
	Arch     string // "" when the statement is for every architecture
}

// ParseDebianTracker reads the Debian Security Tracker JSON
// (package -> CVE -> releases -> release) for one release. want limits the
// source packages kept; the full file is large. An entry the tracker marks
// as not affected (fixed_version "0") is dropped. An entry with no fixed
// version is kept with Fixed empty.
func ParseDebianTracker(r io.Reader, release string, want func(source string) bool) ([]Fix, error) {
	dec := json.NewDecoder(r)
	if t, err := dec.Token(); err != nil || t != json.Delim('{') {
		return nil, errors.New("Debian tracker: expected a JSON object of packages")
	}
	type rel struct {
		Status       string `json:"status"`
		FixedVersion string `json:"fixed_version"`
	}
	type entry struct {
		Releases map[string]rel `json:"releases"`
	}
	var fixes []Fix
	for dec.More() {
		t, err := dec.Token()
		if err != nil {
			return nil, fmt.Errorf("Debian tracker: %v", err)
		}
		source, _ := t.(string)
		if want != nil && !want(source) {
			var skip json.RawMessage
			if err := dec.Decode(&skip); err != nil {
				return nil, fmt.Errorf("Debian tracker: %s: %v", source, err)
			}
			continue
		}
		var cves map[string]entry
		if err := dec.Decode(&cves); err != nil {
			return nil, fmt.Errorf("Debian tracker: %s: %v", source, err)
		}
		ids := make([]string, 0, len(cves))
		for id := range cves {
			ids = append(ids, id)
		}
		sort.Strings(ids)
		for _, id := range ids {
			rl, ok := cves[id].Releases[release]
			if !ok || !cveRE.MatchString(id) || rl.FixedVersion == "0" {
				continue
			}
			f := Fix{CVE: id, Advisory: "debian-security-tracker", Package: source, BySource: true}
			if rl.Status == "resolved" {
				f.Fixed = rl.FixedVersion
			}
			fixes = append(fixes, f)
		}
	}
	return fixes, nil
}

// ParseUSN reads Ubuntu Security Notices for one release. It takes the USN
// database (an object keyed by notice id, each with cves and
// releases.<release>.binaries) and the notices list (a "notices" array, each
// with cves_ids and release_packages.<release>). Only binary package
// versions are used: they are what apt installs.
func ParseUSN(r io.Reader, release string) ([]Fix, error) {
	var raw map[string]json.RawMessage
	if err := json.NewDecoder(r).Decode(&raw); err != nil {
		return nil, fmt.Errorf("USN feed: %v", err)
	}
	var fixes []Fix
	add := func(notice string, cves []string, pkg, version string) {
		for _, id := range cves {
			if cveRE.MatchString(id) && pkg != "" && version != "" {
				fixes = append(fixes, Fix{CVE: id, Advisory: notice, Package: pkg, Fixed: version})
			}
		}
	}
	if list, ok := raw["notices"]; ok {
		var notices []struct {
			ID       string   `json:"id"`
			CVEs     []string `json:"cves_ids"`
			Packages map[string][]struct {
				Name     string `json:"name"`
				Version  string `json:"version"`
				IsSource bool   `json:"is_source"`
			} `json:"release_packages"`
		}
		if err := json.Unmarshal(list, &notices); err != nil {
			return nil, fmt.Errorf("USN feed: notices: %v", err)
		}
		for _, n := range notices {
			for _, p := range n.Packages[release] {
				if !p.IsSource {
					add(n.ID, n.CVEs, p.Name, p.Version)
				}
			}
		}
		return fixes, nil
	}
	ids := make([]string, 0, len(raw))
	for id := range raw {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	for _, id := range ids {
		var n struct {
			CVEs     []string `json:"cves"`
			Releases map[string]struct {
				Binaries map[string]struct {
					Version string `json:"version"`
				} `json:"binaries"`
			} `json:"releases"`
		}
		if err := json.Unmarshal(raw[id], &n); err != nil {
			return nil, fmt.Errorf("USN feed: notice %s: %v", id, err)
		}
		names := make([]string, 0, len(n.Releases[release].Binaries))
		for name := range n.Releases[release].Binaries {
			names = append(names, name)
		}
		sort.Strings(names)
		for _, name := range names {
			add("USN-"+strings.TrimPrefix(id, "USN-"), n.CVEs, name, n.Releases[release].Binaries[name].Version)
		}
	}
	return fixes, nil
}

type csafBranch struct {
	Branches []csafBranch `json:"branches"`
	Product  *struct {
		ID     string `json:"product_id"`
		Helper struct {
			PURL string `json:"purl"`
		} `json:"product_identification_helper"`
	} `json:"product"`
}

type rpmRef struct{ name, evr, arch string }

// ParseCSAF reads one CSAF advisory (a Red Hat or Rocky erratum) and returns
// the packages it lists as fixed for the given major release. A package is
// identified by the rpm purl in the product tree; a product with no purl, a
// source rpm, and a build for another major release are dropped.
func ParseCSAF(r io.Reader, major string) ([]Fix, error) {
	var doc struct {
		Document struct {
			Tracking struct {
				ID string `json:"id"`
			} `json:"tracking"`
		} `json:"document"`
		ProductTree struct {
			Branches      []csafBranch `json:"branches"`
			Relationships []struct {
				Reference string `json:"product_reference"`
				Full      struct {
					ID string `json:"product_id"`
				} `json:"full_product_name"`
			} `json:"relationships"`
		} `json:"product_tree"`
		Vulnerabilities []struct {
			CVE    string `json:"cve"`
			Status struct {
				Fixed []string `json:"fixed"`
			} `json:"product_status"`
		} `json:"vulnerabilities"`
	}
	if err := json.NewDecoder(r).Decode(&doc); err != nil {
		return nil, fmt.Errorf("CSAF advisory: %v", err)
	}
	if doc.Document.Tracking.ID == "" {
		return nil, errors.New("CSAF advisory: document.tracking.id is missing")
	}
	byID := map[string]rpmRef{}
	var walk func(depth int, list []csafBranch)
	walk = func(depth int, list []csafBranch) {
		if depth > 32 {
			return
		}
		for _, b := range list {
			if b.Product != nil {
				if ref, ok := parseRPMPurl(b.Product.Helper.PURL); ok {
					byID[b.Product.ID] = ref
				}
			}
			walk(depth+1, b.Branches)
		}
	}
	walk(0, doc.ProductTree.Branches)
	for _, rel := range doc.ProductTree.Relationships {
		if ref, ok := byID[rel.Reference]; ok {
			byID[rel.Full.ID] = ref
		}
	}
	seen := map[string]bool{}
	var fixes []Fix
	for _, v := range doc.Vulnerabilities {
		if !cveRE.MatchString(v.CVE) {
			continue
		}
		for _, id := range v.Status.Fixed {
			ref, ok := byID[id]
			if !ok || ref.arch == "src" {
				continue
			}
			if _, _, release := SplitRPM(ref.evr); !buildFor(release, major) {
				continue
			}
			key := v.CVE + " " + ref.name + " " + ref.evr + " " + ref.arch
			if seen[key] {
				continue
			}
			seen[key] = true
			fixes = append(fixes, Fix{CVE: v.CVE, Advisory: doc.Document.Tracking.ID, Package: ref.name, Fixed: ref.evr, Arch: ref.arch})
		}
	}
	return fixes, nil
}

// buildFor reports whether an rpm release is a build for the major release:
// it carries the tag "el<major>" after a ".", a "+" or a "_", and no digit
// follows the tag. A plain build is "14.el9_2.1"; a build of a module
// stream is "1.module+el9.3.0+21000+abcdef12" (Red Hat, Rocky) or
// "1.module_el9.3.0+49+1a2b3c4d" (AlmaLinux).
func buildFor(release, major string) bool {
	tag := "el" + major
	for i := 0; ; {
		j := strings.Index(release[i:], tag)
		if j < 0 {
			return false
		}
		at := i + j
		end := at + len(tag)
		if at > 0 && strings.IndexByte(".+_", release[at-1]) >= 0 && (end == len(release) || !isDigit(release[end])) {
			return true
		}
		i = at + 1
	}
}

// parseRPMPurl reads pkg:rpm/<namespace>/<name>@<version>-<release>?arch=..&epoch=..
func parseRPMPurl(purl string) (rpmRef, bool) {
	rest, ok := strings.CutPrefix(purl, "pkg:rpm/")
	if !ok {
		return rpmRef{}, false
	}
	rest, query, _ := strings.Cut(rest, "?")
	rest, _, _ = strings.Cut(rest, "#")
	if i := strings.LastIndexByte(rest, '/'); i >= 0 {
		rest = rest[i+1:]
	}
	name, version, ok := strings.Cut(rest, "@")
	if !ok {
		return rpmRef{}, false
	}
	name, err1 := url.PathUnescape(name)
	version, err2 := url.PathUnescape(version)
	q, err3 := url.ParseQuery(query)
	if err1 != nil || err2 != nil || err3 != nil || name == "" || !strings.Contains(version, "-") {
		return rpmRef{}, false
	}
	ref := rpmRef{name: name, evr: version, arch: q.Get("arch")}
	if e := q.Get("epoch"); e != "" && e != "0" {
		ref.evr = e + ":" + version
	}
	return ref, true
}
