package egress

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"web-edge-agent/internal/attach"
)

const (
	// Table is the nftables table the agent owns for the egress deny, in
	// the inet family. Removing the table removes the deny. It is separate
	// from the attachment table, so bypass does not lift it.
	Table = "wea_egress"
	// Nft is the program that loads the rule text.
	Nft = "nft"
)

// Cgroup returns the cgroup path of a system service unit, relative to the
// cgroup root, and its depth. An instance of a template lives in the
// template's slice.
func Cgroup(unit string) (path string, level int, err error) {
	if err := checkUnit(unit); err != nil {
		return "", 0, err
	}
	prefix, _, instance := strings.Cut(unit, "@")
	if !instance {
		return "system.slice/" + unit, 2, nil
	}
	// A dash inside a slice name is a level separator, so systemd escapes
	// the dashes of the template name.
	slice := "system-" + strings.ReplaceAll(prefix, "-", `\x2d`) + ".slice"
	return "system.slice/" + slice + "/" + unit, 3, nil
}

// Ruleset is the text loaded with "nft -f -". Loading it replaces the
// agent's egress table in one transaction and touches no other table.
//
// Each rule matches the cgroup of one site unit, so the web server, its
// workers, and any child they start are covered, and nothing else on the
// host is. A denied address is dropped on every protocol and port. A
// loopback admin port is dropped for TCP on 127.0.0.0/8 and ::1.
//
// nft resolves a cgroup path when the text is loaded, so the unit's cgroup
// must exist: the text is loaded when the pack is applied and again when a
// site unit starts.
//
// A plan that is not armed gives the text that removes the table.
func (p Plan) Ruleset() (string, error) {
	p, err := p.normal()
	if err != nil {
		return "", err
	}
	for _, unit := range p.Units {
		if err := checkUnit(unit); err != nil {
			return "", err
		}
	}
	var b strings.Builder
	fmt.Fprintf(&b, "table inet %s\n", Table)
	fmt.Fprintf(&b, "delete table inet %s\n", Table)
	if !p.Armed || len(p.Units) == 0 {
		return b.String(), nil
	}
	v4, v6 := split(p.Deny)
	ports := strings.Join(portList(p.AdminPorts), ", ")
	fmt.Fprintf(&b, "table inet %s {\n", Table)
	b.WriteString("\tchain output {\n")
	b.WriteString("\t\ttype filter hook output priority filter; policy accept;\n")
	for _, unit := range p.Units {
		path, level, err := Cgroup(unit)
		if err != nil {
			return "", err
		}
		match := fmt.Sprintf("\t\tsocket cgroupv2 level %d \"%s\"", level, path)
		if len(v4) > 0 {
			fmt.Fprintf(&b, "%s ip daddr { %s } counter drop\n", match, strings.Join(v4, ", "))
		}
		if len(v6) > 0 {
			fmt.Fprintf(&b, "%s ip6 daddr { %s } counter drop\n", match, strings.Join(v6, ", "))
		}
		if ports != "" {
			fmt.Fprintf(&b, "%s ip daddr 127.0.0.0/8 tcp dport { %s } counter drop\n", match, ports)
			fmt.Fprintf(&b, "%s ip6 daddr ::1 tcp dport { %s } counter drop\n", match, ports)
		}
	}
	b.WriteString("\t}\n}\n")
	return b.String(), nil
}

// CgroupRoot is where the unified cgroup hierarchy is mounted, below the
// file-system root.
const CgroupRoot = "sys/fs/cgroup"

// UnitCgroups reads, below the cgroup mount at mount, the cgroup directory
// of each unit. live maps each unit whose cgroup exists to what the
// directory is now; absent lists the units that have none (the unit is not
// running). ok is false when mount holds no system.slice: the hierarchy
// cannot be read here, and the caller loads every unit as before.
//
// nft resolves a cgroup when the text loads: a unit with no cgroup would
// fail the whole load, and a unit that restarts gets a new cgroup the
// loaded rule does not match. The caller leaves absent units out and loads
// the table again when a unit's cgroup appears or is made again.
func UnitCgroups(mount string, units []string) (live map[string]os.FileInfo, absent []string, ok bool) {
	if info, err := os.Stat(filepath.Join(mount, "system.slice")); err != nil || !info.IsDir() {
		return nil, nil, false
	}
	live = map[string]os.FileInfo{}
	for _, unit := range units {
		path, _, err := Cgroup(unit)
		if err != nil {
			continue
		}
		if info, err := os.Stat(filepath.Join(mount, filepath.FromSlash(path))); err == nil && info.IsDir() {
			// The identity is read now. On some systems (Windows) os.Stat
			// reads it only when os.SameFile first asks, by path, and a
			// directory made again under the same path would then compare
			// as the same one.
			os.SameFile(info, info)
			live[unit] = info
		} else {
			absent = append(absent, unit)
		}
	}
	return live, absent, true
}

// Commands returns the one command that puts the plan in force on Linux.
func (p Plan) Commands() ([]attach.Command, error) {
	text, err := p.Ruleset()
	if err != nil {
		return nil, err
	}
	return []attach.Command{{Argv: []string{Nft, "-f", "-"}, Stdin: text}}, nil
}

// RemoveCommands removes the agent's egress table and nothing else.
func RemoveCommands() []attach.Command {
	text, _ := Plan{}.Ruleset()
	return []attach.Command{{Argv: []string{Nft, "-f", "-"}, Stdin: text}}
}
