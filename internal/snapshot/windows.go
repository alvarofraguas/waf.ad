package snapshot

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"web-edge-agent/internal/pack"
)

// Windows hosts. The feed is the Microsoft Security Response Center's
// monthly document (CVRF, as JSON): for each CVE it names the products
// affected and, per product, the update that fixes it as a KB article. A
// snapshot line of the msu kind names one KB article a host does not have.
// The agent installs it from a package the operator puts in its updates
// directory (SPEC.md section 11); nothing here downloads an update.

// MSRCURL is where the monthly documents are; a document's id, such as
// "2026-Dec", follows it.
const MSRCURL = "https://api.msrc.microsoft.com/cvrf/v3.0/cvrf/"

var msrcMonthRE = regexp.MustCompile(`^20[0-9]{2}-(Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)$`)

// MSRCMonth reports whether s is the id of a monthly document.
func MSRCMonth(s string) bool { return msrcMonthRE.MatchString(s) }

// WindowsDistro is what a Windows snapshot file names as its distro.
const WindowsDistro = "windows"

// The products of a Windows snapshot line.
const (
	ProductWindows = "windows"
	ProductDotNet  = "dotnet-framework"
)

// MSRCFix is one update of one document: the KB article that fixes a CVE in
// the named products.
type MSRCFix struct {
	CVE        string
	KB         string // "KB" and its number
	Products   []string
	FixedBuild string
	// Supersedes are the KB articles this update replaces: a host that has
	// this one does not need them.
	Supersedes []string
	// Exploited is Microsoft's own statement that the CVE is exploited.
	Exploited bool
}

// MSRCDoc is one monthly document.
type MSRCDoc struct {
	ID    string
	Fixes []MSRCFix
	// Unfixed are the CVEs with affected products no update is named for.
	Unfixed []MSRCFix
}

type msrcText struct {
	Value string `json:"Value"`
}

type msrcFile struct {
	DocumentTracking struct {
		Identification struct {
			ID msrcText `json:"ID"`
		} `json:"Identification"`
	} `json:"DocumentTracking"`
	ProductTree struct {
		FullProductName []struct {
			ProductID string `json:"ProductID"`
			Value     string `json:"Value"`
		} `json:"FullProductName"`
	} `json:"ProductTree"`
	Vulnerability []struct {
		CVE             string `json:"CVE"`
		ProductStatuses []struct {
			ProductID []string `json:"ProductID"`
			Type      int      `json:"Type"`
		} `json:"ProductStatuses"`
		Threats []struct {
			Description msrcText `json:"Description"`
			Type        int      `json:"Type"`
		} `json:"Threats"`
		Remediations []struct {
			Description  msrcText `json:"Description"`
			ProductID    []string `json:"ProductID"`
			Type         int      `json:"Type"`
			SubType      string   `json:"SubType"`
			FixedBuild   string   `json:"FixedBuild"`
			Supercedence string   `json:"Supercedence"`
		} `json:"Remediations"`
	} `json:"Vulnerability"`
}

// The CVRF numbers this reader uses.
const (
	msrcKnownAffected = 3 // ProductStatuses.Type
	msrcExploitStatus = 1 // Threats.Type
	msrcVendorFix     = 2 // Remediations.Type
)

// msrcUpdateKinds are the remediations that are an update a host installs
// from one package. A hotpatch is for hosts enrolled in hotpatching, and a
// servicing stack update fixes no CVE of its own.
var msrcUpdateKinds = map[string]bool{"Security Update": true, "Monthly Rollup": true}

var (
	kbDigitsRE = regexp.MustCompile(`[0-9]{6,8}`)
	buildRE    = regexp.MustCompile(`^[0-9]+(\.[0-9]+){1,3}$`)
)

// ParseMSRC reads one monthly document.
func ParseMSRC(r io.Reader) (MSRCDoc, error) {
	var f msrcFile
	if err := json.NewDecoder(r).Decode(&f); err != nil {
		return MSRCDoc{}, fmt.Errorf("MSRC document: %v", err)
	}
	if len(f.ProductTree.FullProductName) == 0 || len(f.Vulnerability) == 0 {
		return MSRCDoc{}, errors.New("MSRC document: no products or no vulnerabilities (is it the JSON form of a monthly CVRF document?)")
	}
	names := map[string]string{}
	for _, p := range f.ProductTree.FullProductName {
		names[p.ProductID] = p.Value
	}
	doc := MSRCDoc{ID: f.DocumentTracking.Identification.ID.Value}
	for _, v := range f.Vulnerability {
		if !cveRE.MatchString(v.CVE) {
			continue
		}
		exploited := false
		for _, t := range v.Threats {
			if t.Type == msrcExploitStatus && strings.Contains(t.Description.Value, "Exploited:Yes") {
				exploited = true
			}
		}
		fixed := map[string]bool{}
		for _, rem := range v.Remediations {
			digits := strings.TrimSpace(rem.Description.Value)
			if rem.Type != msrcVendorFix || !msrcUpdateKinds[rem.SubType] || !kbDigitsRE.MatchString(digits) || kbDigitsRE.FindString(digits) != digits {
				continue
			}
			fix := MSRCFix{CVE: v.CVE, KB: "KB" + digits, FixedBuild: strings.TrimSpace(rem.FixedBuild), Exploited: exploited}
			for _, id := range rem.ProductID {
				fixed[id] = true
				if n := names[id]; n != "" {
					fix.Products = append(fix.Products, n)
				}
			}
			for _, old := range kbDigitsRE.FindAllString(rem.Supercedence, 16) {
				fix.Supersedes = append(fix.Supersedes, "KB"+old)
			}
			if len(fix.Products) > 0 {
				doc.Fixes = append(doc.Fixes, fix)
			}
		}
		none := MSRCFix{CVE: v.CVE, Exploited: exploited}
		for _, st := range v.ProductStatuses {
			if st.Type != msrcKnownAffected {
				continue
			}
			for _, id := range st.ProductID {
				if n := names[id]; n != "" && !fixed[id] {
					none.Products = append(none.Products, n)
				}
			}
		}
		if len(none.Products) > 0 {
			doc.Unfixed = append(doc.Unfixed, none)
		}
	}
	return doc, nil
}

// WindowsHost is one Windows host's inventory: what `agent inventory` prints
// there.
type WindowsHost struct {
	Host  string
	Build int    // 20348
	UBR   int    // the update build revision, 4529 of 10.0.20348.4529
	Type  string // "Server", "Server Core" or "Client"
	Arch  string // "AMD64", "ARM64" or "x86"
	// Net4Release is the Release value of .NET Framework 4, 0 without it.
	Net4Release int
	Net35       bool
	KBs         map[string]bool
}

// The keys of a Windows inventory line: a key, a tab, a value.
const (
	WinKeyBuild = "os-build"
	WinKeyUBR   = "os-ubr"
	WinKeyType  = "os-type"
	WinKeyArch  = "os-arch"
	WinKeyNet4  = "net4-release"
	WinKeyNet35 = "net35"
	WinKeyKB    = "kb"
)

// WindowsInventoryMark is the first line of a Windows inventory.
const WindowsInventoryMark = "# windows"

var kbNameRE = regexp.MustCompile(`^KB[0-9]{6,8}$`)

// ParseWindowsInventory reads what `agent inventory` prints on Windows. A
// line "# host=NAME" names the host.
func ParseWindowsInventory(r io.Reader, host string) (WindowsHost, error) {
	h := WindowsHost{Host: host, KBs: map[string]bool{}}
	sc := bufio.NewScanner(r)
	n, seen := 0, map[string]bool{}
	for sc.Scan() {
		n++
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		if strings.HasPrefix(line, "#") {
			if name, ok := strings.CutPrefix(strings.TrimSpace(line[1:]), "host="); ok && h.Host == "" {
				h.Host = strings.TrimSpace(name)
			}
			continue
		}
		key, value, ok := strings.Cut(line, "\t")
		value = strings.TrimSpace(value)
		if !ok || value == "" {
			return h, fmt.Errorf("inventory line %d is not a key, a tab and a value: %q", n, line)
		}
		number := func() (int, error) {
			v, err := strconv.Atoi(value)
			if err != nil || v < 0 {
				return 0, fmt.Errorf("inventory line %d: %s is not a number: %q", n, key, value)
			}
			return v, nil
		}
		var err error
		switch key {
		case WinKeyBuild:
			h.Build, err = number()
		case WinKeyUBR:
			h.UBR, err = number()
		case WinKeyNet4:
			h.Net4Release, err = number()
		case WinKeyNet35:
			h.Net35 = value == "1"
		case WinKeyType:
			if value != "Server" && value != "Server Core" && value != "Client" {
				err = fmt.Errorf("inventory line %d: os-type is Server, Server Core or Client, not %q", n, value)
			}
			h.Type = value
		case WinKeyArch:
			h.Arch = value
		case WinKeyKB:
			if !kbNameRE.MatchString(value) {
				err = fmt.Errorf("inventory line %d: %q is not a KB article", n, value)
			}
			h.KBs[value] = true
		default:
			err = fmt.Errorf("inventory line %d: unknown key %q (is this a Windows inventory?)", n, key)
		}
		if err != nil {
			return h, err
		}
		seen[key] = true
	}
	if err := sc.Err(); err != nil {
		return h, err
	}
	for _, key := range []string{WinKeyBuild, WinKeyType} {
		if !seen[key] {
			return h, fmt.Errorf("the inventory has no %s line: save it with `agent inventory` on the Windows host", key)
		}
	}
	return h, nil
}

// windowsNames are the names the feed gives a Windows build, in lower case.
var (
	serverNames = map[int]string{
		9200: "windows server 2012", 9600: "windows server 2012 r2", 14393: "windows server 2016",
		17763: "windows server 2019", 20348: "windows server 2022", 26100: "windows server 2025",
	}
	clientNames = map[int]string{
		14393: "windows 10 version 1607", 17763: "windows 10 version 1809", 19044: "windows 10 version 21h2",
		19045: "windows 10 version 22h2", 22631: "windows 11 version 23h2", 26100: "windows 11 version 24h2",
		26200: "windows 11 version 25h2",
	}
	archNames = map[string]string{"amd64": "x64-based systems", "arm64": "arm64-based systems", "x86": "32-bit systems"}
)

// osName is the feed's name of the host's Windows, in lower case.
func (h WindowsHost) osName() (string, error) {
	names := serverNames
	if h.Type == "Client" {
		names = clientNames
	}
	if n := names[h.Build]; n != "" {
		return n, nil
	}
	return "", fmt.Errorf("%s: Windows build %d (%s) is not one this tool knows the feed's name for", h.Host, h.Build, h.Type)
}

// net4 is the .NET Framework 4 version of a Release value, "" without one.
func net4(release int) string {
	switch {
	case release >= 533320:
		return "4.8.1"
	case release >= 528040:
		return "4.8"
	case release >= 461808:
		return "4.7.2"
	case release >= 461308:
		return "4.7.1"
	case release >= 460798:
		return "4.7"
	case release >= 394802:
		return "4.6.2"
	}
	return ""
}

const dotNetPrefix = "microsoft .net framework "

// product reports whether the feed's product name is something this host
// runs, and which product of a snapshot line it is. A Windows name is the
// host's Windows, of its installation type and its architecture when the
// name gives them. A .NET Framework name ("Microsoft .NET Framework 3.5 AND
// 4.8 on Windows Server 2022") is the host's Windows and its version 4
// among the versions named, or version 3.5 when the name has no version 4.
func (h WindowsHost) product(name, osName string) (string, bool) {
	n := strings.ToLower(strings.TrimSpace(name))
	if rest, ok := strings.CutPrefix(n, dotNetPrefix); ok {
		versions, on, ok := strings.Cut(rest, " on ")
		if !ok || on != osName {
			return "", false
		}
		four, host4 := false, net4(h.Net4Release)
		for _, part := range strings.Split(versions, " and ") {
			for _, v := range strings.Split(part, "/") {
				if v = strings.TrimSpace(v); strings.HasPrefix(v, "4") {
					four = true
					if v == host4 {
						return ProductDotNet, true
					}
				}
			}
		}
		return ProductDotNet, !four && h.Net35
	}
	core := false
	if rest, ok := strings.CutSuffix(n, " (server core installation)"); ok {
		n, core = rest, true
	}
	if rest, arch, ok := strings.Cut(n, " for "); ok {
		if want := archNames[strings.ToLower(h.Arch)]; want != "" && arch != want {
			return "", false
		}
		n = rest
	}
	if n != osName || core != (h.Type == "Server Core") {
		return "", false
	}
	return ProductWindows, true
}

// brought reports whether the host's Windows is at the build an update
// brings: fixed is "10.0.20348.2966", the host's build is 20348 and its
// revision is 2966 or later. It says nothing for a .NET Framework update,
// whose build is a file version the inventory does not hold.
func (h WindowsHost) brought(fixed string) bool {
	f := strings.Split(fixed, ".")
	if len(f) != 4 || f[0] != "10" {
		return false
	}
	b, err1 := strconv.Atoi(f[2])
	u, err2 := strconv.Atoi(f[3])
	return err1 == nil && err2 == nil && b == h.Build && h.UBR >= u
}

// WindowsOptions are the inputs of one Windows build.
type WindowsOptions struct {
	Hosts []WindowsHost
	Docs  []MSRCDoc
	KEV   []KEVEntry
	// Only, when not empty, limits the lines to these KB articles.
	Only []string
}

// BuildWindows compares each host with the documents. A line is emitted for
// an update when a document names it for a product the host runs and the
// host has neither that update nor one that replaces it. Of two missing
// updates where one replaces the other, only the newer gets a line.
func BuildWindows(o WindowsOptions) (File, error) {
	out := File{Format: FileFormat, Distro: WindowsDistro, Lines: []Line{}}
	if len(o.Hosts) == 0 {
		return out, errors.New("no inventory was given")
	}
	kev := map[string]bool{}
	for _, e := range o.KEV {
		kev[e.CVE] = true
	}
	only := map[string]bool{}
	for _, kb := range o.Only {
		only[kb] = true
	}
	// replaces[new] are the updates new replaces, directly.
	replaces := map[string]map[string]bool{}
	for _, d := range o.Docs {
		for _, f := range d.Fixes {
			for _, old := range f.Supersedes {
				if replaces[f.KB] == nil {
					replaces[f.KB] = map[string]bool{}
				}
				replaces[f.KB][old] = true
			}
		}
	}
	// covers reports whether having update has makes update want unneeded.
	covers := func(has, want string) bool {
		seen, todo := map[string]bool{has: true}, []string{has}
		for len(todo) > 0 {
			kb := todo[0]
			todo = todo[1:]
			if kb == want {
				return true
			}
			for old := range replaces[kb] {
				if !seen[old] {
					seen[old] = true
					todo = append(todo, old)
				}
			}
		}
		return false
	}

	type cand struct {
		product, fixed string
		cves, hosts    map[string]bool
		exploited      map[string]bool
	}
	cands := map[string]*cand{}
	notes := map[string]bool{}
	unfixed := map[string]map[string]bool{}
	for _, h := range o.Hosts {
		osName, err := h.osName()
		if err != nil {
			return out, err
		}
		if h.Net4Release == 0 && !h.Net35 {
			notes[fmt.Sprintf("%s: the inventory names no .NET Framework, so only Windows updates were checked", h.Host)] = true
		}
		missing := map[string]bool{}
		for _, d := range o.Docs {
			for _, f := range d.Fixes {
				if len(only) > 0 && !only[f.KB] {
					continue
				}
				product := ""
				for _, name := range f.Products {
					if p, ok := h.product(name, osName); ok {
						product = p
						break
					}
				}
				if product == "" {
					continue
				}
				have := product == ProductWindows && h.brought(f.FixedBuild)
				for kb := range h.KBs {
					have = have || covers(kb, f.KB)
				}
				if have {
					continue
				}
				missing[f.KB] = true
				c := cands[f.KB]
				if c == nil {
					c = &cand{product: product, fixed: fixedText(f), cves: map[string]bool{}, hosts: map[string]bool{}, exploited: map[string]bool{}}
					cands[f.KB] = c
				}
				c.cves[f.CVE] = true
				if f.Exploited {
					c.exploited[f.CVE] = true
				}
			}
			for _, f := range d.Unfixed {
				if !kev[f.CVE] {
					continue
				}
				for _, name := range f.Products {
					if p, ok := h.product(name, osName); ok {
						key := p + " " + f.CVE
						if unfixed[key] == nil {
							unfixed[key] = map[string]bool{}
						}
						unfixed[key][h.Host] = true
						break
					}
				}
			}
		}
		for kb := range missing {
			replaced := false
			for other := range missing {
				replaced = replaced || other != kb && covers(other, kb)
			}
			if !replaced {
				cands[kb].hosts[h.Host] = true
			}
		}
	}

	for kb, c := range cands {
		if len(c.hosts) == 0 {
			continue
		}
		l := Line{Product: c.product, FixedVersion: c.fixed, Package: kb, Installer: pack.InstallerMSU}
		probe := pack.RulePart{Sequence: 1, Expires: time.Unix(1, 0), Snapshot: []pack.SnapshotLine{l.PackLine()}}
		if err := probe.Validate(); err != nil {
			notes[fmt.Sprintf("%s: the line cannot go into a pack (%v); no line was written", kb, err)] = true
			continue
		}
		l.CVEs, l.Advisories = keys(c.cves), []string{kb}
		for _, id := range l.CVEs {
			if kev[id] {
				l.KEV = true
				l.KEVCVEs = append(l.KEVCVEs, id)
			}
		}
		if ex := keys(c.exploited); len(ex) > 0 {
			notes[fmt.Sprintf("%s: Microsoft lists as exploited: %s", kb, strings.Join(ex, " "))] = true
		}
		for _, h := range keys(c.hosts) {
			l.Hosts = append(l.Hosts, HostVersion{Host: h, Installed: "(not installed)"})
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
		product, cve, _ := strings.Cut(key, " ")
		out.KEVWithoutFix = append(out.KEVWithoutFix, Unfixed{Package: product, CVE: cve, Hosts: keys(unfixed[key])})
	}
	out.Notes = keys(notes)
	return out, nil
}

// fixedText is what a line calls the fixed state: the build the update
// brings (the last one when the feed names two, the .NET Framework 4 one),
// or the article when the feed names no build.
func fixedText(f MSRCFix) string {
	parts := strings.Split(f.FixedBuild, " AND ")
	if b := strings.TrimSpace(parts[len(parts)-1]); buildRE.MatchString(b) {
		return b
	}
	return f.KB
}
