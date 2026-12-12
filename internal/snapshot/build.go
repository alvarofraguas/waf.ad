package snapshot

import (
	"fmt"
	"sort"
	"strings"
	"time"

	"web-edge-agent/internal/pack"
)

// FileFormat marks a snapshot file written by Build.
const FileFormat = "wea-snapshot-1"

// HostVersion is the version one host has installed.
type HostVersion struct {
	Host      string `json:"host"`
	Installed string `json:"installed"`
}

// Line is one snapshot line with the evidence it was built from. The first
// four fields are the pack.SnapshotLine; the rest stay on the workstation.
type Line struct {
	Product      string        `json:"product"`
	FixedVersion string        `json:"fixed_version"`
	Package      string        `json:"package"`
	Installer    string        `json:"installer"`
	KEV          bool          `json:"kev"`
	KEVCVEs      []string      `json:"kev_cves,omitempty"`
	CVEs         []string      `json:"cves"`
	Advisories   []string      `json:"advisories"`
	Hosts        []HostVersion `json:"hosts"`
}

// PackLine returns the part of the line that goes into the rule part.
func (l Line) PackLine() pack.SnapshotLine {
	return pack.SnapshotLine{Product: l.Product, FixedVersion: l.FixedVersion, Package: l.Package, Installer: l.Installer}
}

// Unfixed is a KEV-listed CVE in an installed package for which no feed
// names a fixed version. It gets no snapshot line (SPEC.md section 11: the
// product stays a case and nothing is installed).
type Unfixed struct {
	Package string   `json:"package"`
	CVE     string   `json:"cve"`
	Hosts   []string `json:"hosts"`
}

// File is the snapshot file: lines ordered with KEV-listed ones first.
type File struct {
	Format        string    `json:"format"`
	Distro        string    `json:"distro"`
	Lines         []Line    `json:"lines"`
	KEVWithoutFix []Unfixed `json:"kev_without_fix,omitempty"`
	Notes         []string  `json:"notes,omitempty"`
}

// Options are the inputs of one build. Every inventory is for the same
// distro release; hosts on another release get their own snapshot.
type Options struct {
	Distro      Distro
	Inventories []Inventory
	Fixes       []Fix
	KEV         []KEVEntry
	// Only, when not empty, limits the lines to these package names.
	Only []string
}

func (d Distro) String() string { return d.Family + ":" + d.Release }

func (d Distro) compare(a, b string) int {
	if d.Installer == Dnf {
		return CompareRPM(a, b)
	}
	return CompareDpkg(a, b)
}

type candidate struct {
	line  Line
	fixed string // full fixed version, with the epoch
	cves  map[string]bool
	advs  map[string]bool
	hosts map[string]string
}

// Build compares each host's installed packages with the advisories. A line
// is emitted for a package only when an advisory names a fixed version and
// that version is newer than the installed one. When several advisories
// apply, the line carries the newest fixed version any of them names.
func Build(o Options) (File, error) {
	out := File{Format: FileFormat, Distro: o.Distro.String(), Lines: []Line{}}
	if len(o.Inventories) == 0 {
		return out, fmt.Errorf("no inventory was given")
	}
	kev := map[string]bool{}
	for _, e := range o.KEV {
		kev[e.CVE] = true
	}
	only := map[string]bool{}
	for _, p := range o.Only {
		only[p] = true
	}
	bySource, byBinary := map[string][]Fix{}, map[string][]Fix{}
	for _, f := range o.Fixes {
		if f.BySource {
			bySource[f.Package] = append(bySource[f.Package], f)
		} else {
			byBinary[f.Package] = append(byBinary[f.Package], f)
		}
	}
	notes := map[string]bool{}
	cands := map[string]*candidate{}
	unfixed := map[string]map[string]bool{}

	for _, inv := range o.Inventories {
		if o.Distro.Installer == Apt && len(bySource) > 0 && !inv.HasSource {
			notes[fmt.Sprintf("%s: the inventory has no source package columns, so only packages named like their source package were checked. Save it with: %s", inv.Host, DpkgInventoryFormat)] = true
		}
		for _, p := range inv.Packages {
			if len(only) > 0 && !only[p.Package] {
				continue
			}
			source, sourceVersion := p.Source, p.SourceVersion
			if source == "" {
				source, sourceVersion = p.Package, p.Version
			}
			consider := func(f Fix, installed string) {
				if f.Arch != "" && p.Arch != "" && f.Arch != "noarch" && p.Arch != "noarch" && f.Arch != p.Arch {
					return
				}
				if f.Fixed == "" {
					if kev[f.CVE] {
						key := p.Package + " " + f.CVE
						if unfixed[key] == nil {
							unfixed[key] = map[string]bool{}
						}
						unfixed[key][inv.Host] = true
					}
					return
				}
				if o.Distro.compare(installed, f.Fixed) >= 0 {
					return
				}
				if f.BySource && p.Version != sourceVersion {
					notes[fmt.Sprintf("%s: %s %s is built from %s %s; %s is fixed in source version %s, and the feed does not give the binary version, so no line was written", inv.Host, p.Package, p.Version, source, sourceVersion, f.CVE, f.Fixed)] = true
					return
				}
				c := cands[p.Package]
				if c == nil {
					c = &candidate{cves: map[string]bool{}, advs: map[string]bool{}, hosts: map[string]string{}}
					c.line = Line{Product: source, Package: p.Package, Installer: o.Distro.Installer}
					cands[p.Package] = c
				}
				if c.fixed == "" || o.Distro.compare(c.fixed, f.Fixed) < 0 {
					c.fixed = f.Fixed
				}
				c.cves[f.CVE], c.advs[f.Advisory], c.hosts[inv.Host] = true, true, p.Version
			}
			for _, f := range bySource[source] {
				consider(f, sourceVersion)
			}
			for _, f := range byBinary[p.Package] {
				consider(f, p.Version)
			}
		}
	}

	for _, c := range cands {
		l := c.line
		l.FixedVersion = c.fixed
		if l.Installer == Dnf {
			// The agent compares with rpm's VERSION-RELEASE and passes the
			// same string to dnf; neither carries the epoch.
			_, v, r := SplitRPM(c.fixed)
			l.FixedVersion = v + "-" + r
		}
		probe := pack.RulePart{Sequence: 1, Expires: time.Unix(1, 0), Snapshot: []pack.SnapshotLine{l.PackLine()}}
		if err := probe.Validate(); err != nil {
			notes[fmt.Sprintf("%s: the feed's fixed version %q cannot go into a pack (%v); no line was written", l.Package, c.fixed, err)] = true
			continue
		}
		l.CVEs, l.Advisories = keys(c.cves), keys(c.advs)
		for _, id := range l.CVEs {
			if kev[id] {
				l.KEV = true
				l.KEVCVEs = append(l.KEVCVEs, id)
			}
		}
		for _, h := range keys(c.hosts) {
			l.Hosts = append(l.Hosts, HostVersion{Host: h, Installed: c.hosts[h]})
		}
		out.Lines = append(out.Lines, l)
	}
	sort.Slice(out.Lines, func(i, j int) bool {
		a, b := out.Lines[i], out.Lines[j]
		if a.KEV != b.KEV {
			return a.KEV
		}
		return a.Package < b.Package
	})
	for _, key := range keys(unfixed) {
		pkg, cve, _ := strings.Cut(key, " ")
		out.KEVWithoutFix = append(out.KEVWithoutFix, Unfixed{Package: pkg, CVE: cve, Hosts: keys(unfixed[key])})
	}
	out.Notes = keys(notes)
	return out, nil
}

func keys[V any](m map[string]V) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
