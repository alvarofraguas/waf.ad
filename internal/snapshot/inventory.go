package snapshot

import (
	"bufio"
	"fmt"
	"io"
	"strings"
)

// Installer kinds, as in pack.SnapshotLine.
const (
	Apt = "apt"
	Dnf = "dnf"
)

// Distro names the advisory stream a host follows.
type Distro struct {
	Family    string // debian, ubuntu, rhel
	Release   string // bookworm, jammy, 9
	Installer string // apt or dnf
}

var codenames = map[string]map[string]string{
	"debian": {"11": "bullseye", "12": "bookworm", "13": "trixie"},
	"ubuntu": {"20.04": "focal", "22.04": "jammy", "24.04": "noble"},
}

// ParseDistro reads "debian:bookworm", "debian:12", "ubuntu:jammy",
// "rhel:9", "rocky:9" or "alma:9".
func ParseDistro(s string) (Distro, error) {
	family, release, ok := strings.Cut(strings.ToLower(strings.TrimSpace(s)), ":")
	if !ok || release == "" {
		return Distro{}, fmt.Errorf("distro %q: expected family:release, for example debian:bookworm or rocky:9", s)
	}
	switch family {
	case "debian", "ubuntu":
		if name, found := codenames[family][release]; found {
			release = name
		}
		return Distro{Family: family, Release: release, Installer: Apt}, nil
	case "rhel", "rocky", "alma", "almalinux", "centos":
		major, _, _ := strings.Cut(release, ".")
		for i := 0; i < len(major); i++ {
			if !isDigit(major[i]) {
				return Distro{}, fmt.Errorf("distro %q: the release must be a major number, for example rocky:9", s)
			}
		}
		return Distro{Family: "rhel", Release: major, Installer: Dnf}, nil
	}
	return Distro{}, fmt.Errorf("distro %q: family %q is not known", s, family)
}

// Installed is one installed package. Version is the full version, with the
// epoch when there is one. Source and SourceVersion are set when the
// inventory carries them (Debian and Ubuntu).
type Installed struct {
	Package       string
	Version       string
	Arch          string
	Source        string
	SourceVersion string
}

// Inventory is one host's package list.
type Inventory struct {
	Host      string
	Packages  []Installed
	HasSource bool // the dpkg inventory carried source columns
}

// DpkgInventoryFormat is the dpkg-query format that gives every column this
// tool uses.
const DpkgInventoryFormat = `dpkg-query -W -f='${Package}\t${Version}\t${source:Package}\t${source:Version}\n'`

// RPMInventoryFormat is the rpm query that gives every column this tool uses.
const RPMInventoryFormat = `rpm -qa --qf '%{NAME}\t%{EPOCHNUM}:%{VERSION}-%{RELEASE}\t%{ARCH}\n'`

// ParseInventory reads saved package-database output. For apt hosts it takes
// dpkg-query -W output (two columns, or four with the source package and its
// version) and dpkg -l output. For dnf hosts it takes name, version and
// optional architecture columns, or plain rpm -qa names. A line "# host=NAME"
// names the host.
func ParseInventory(r io.Reader, installer, host string) (Inventory, error) {
	inv := Inventory{Host: host}
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 64*1024), 1024*1024)
	n, listing := 0, false
	for sc.Scan() {
		n++
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		if strings.HasPrefix(line, "#") {
			if h, ok := strings.CutPrefix(strings.TrimSpace(line[1:]), "host="); ok && inv.Host == "" {
				inv.Host = strings.TrimSpace(h)
			}
			continue
		}
		f := strings.Fields(line)
		var p Installed
		var ok bool
		if installer == Dnf {
			p, ok = rpmLine(f)
		} else {
			// The heading of dpkg -l output switches to its column layout.
			if strings.HasPrefix(line, "Desired=") || strings.HasPrefix(line, "|") || strings.HasPrefix(line, "+++") {
				listing = true
				continue
			}
			p, ok = dpkgLine(listing, f)
			inv.HasSource = inv.HasSource || p.Source != ""
		}
		if !ok {
			continue
		}
		if p.Package == "" || p.Version == "" {
			return inv, fmt.Errorf("inventory line %d is not a package and a version: %q", n, line)
		}
		inv.Packages = append(inv.Packages, p)
	}
	if err := sc.Err(); err != nil {
		return inv, err
	}
	if len(inv.Packages) == 0 {
		return inv, fmt.Errorf("the inventory names no installed package")
	}
	return inv, nil
}

func dpkgLine(listing bool, f []string) (Installed, bool) {
	if listing {
		// dpkg -l: "ii  name[:arch]  version  arch  description".
		if len(f) < 4 || (f[0] != "ii" && f[0] != "hi") {
			return Installed{}, false
		}
		name, arch, _ := strings.Cut(f[1], ":")
		if arch == "" {
			arch = f[3]
		}
		return Installed{Package: name, Version: f[2], Arch: arch}, true
	}
	if len(f) == 1 {
		// dpkg-query -W prints a removed package with an empty version.
		return Installed{}, false
	}
	name, arch, _ := strings.Cut(f[0], ":")
	p := Installed{Package: name, Version: f[1], Arch: arch}
	if len(f) >= 4 {
		p.Source, p.SourceVersion = f[2], f[3]
	}
	return p, true
}

func rpmLine(f []string) (Installed, bool) {
	if f[0] == "gpg-pubkey" || strings.HasPrefix(f[0], "gpg-pubkey-") {
		return Installed{}, false
	}
	if len(f) >= 2 {
		p := Installed{Package: f[0], Version: strings.TrimPrefix(f[1], "(none):")}
		if len(f) >= 3 {
			p.Arch = f[2]
		}
		return p, true
	}
	// name-[epoch:]version-release.arch
	s := f[0]
	var p Installed
	if i := strings.LastIndexByte(s, '.'); i > 0 {
		p.Arch, s = s[i+1:], s[:i]
	}
	i := strings.LastIndexByte(s, '-')
	if i <= 0 {
		return p, true
	}
	j := strings.LastIndexByte(s[:i], '-')
	if j <= 0 {
		return p, true
	}
	p.Package, p.Version = s[:j], s[j+1:]
	return p, true
}
