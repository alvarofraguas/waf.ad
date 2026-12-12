package agent

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"web-edge-agent/internal/pack"
)

// "agent inventory" prints this host's package list in the layout packsnap
// reads (internal/snapshot.ParseInventory): one line "# host=NAME", then the
// package database's own output. On an apt host that is four columns, the
// package, its version, its source package and the source version; on a dnf
// host three, the name, epoch:version-release and the architecture. The two
// commands are the ones packsnap's usage text names. They only read the
// package database. Nothing is sent anywhere: the operator carries the file
// to the workstation where packsnap runs.
var (
	dpkgInventory = []string{"dpkg-query", "-W", `-f=${Package}\t${Version}\t${source:Package}\t${source:Version}\n`}
	rpmInventory  = []string{"rpm", "-qa", "--qf", `%{NAME}\t%{EPOCHNUM}:%{VERSION}-%{RELEASE}\t%{ARCH}\n`}
)

// InventoryHost is the host name an inventory is printed for: the name
// given, else the one in the agent's host record, else the system's.
func InventoryHost(dir, name string) (string, error) {
	if name == "" && dir != "" {
		var host HostRecord
		if _, err := readJSON(filepath.Join(dir, FileHost), &host); err == nil {
			name = host.Host
		}
	}
	if name == "" {
		name, _ = os.Hostname()
	}
	if !hostRE.MatchString(name) {
		return "", errors.New("no host name: give -host NAME")
	}
	return name, nil
}

// Inventory writes the package inventory of this host for packsnap.
// installer is "apt", "dnf", "msu" (Windows) or "": on Windows the Windows
// inventory, elsewhere the dpkg database first and then the rpm one.
func Inventory(ctx context.Context, env *Env, host, installer string, w io.Writer) error {
	if !hostRE.MatchString(host) {
		return errors.New("no host name: give -host NAME")
	}
	if installer == pack.InstallerMSU || installer == "" && env.GOOS == "windows" {
		return windowsInventory(ctx, env, host, w)
	}
	var tries [][]string
	switch installer {
	case "apt":
		tries = [][]string{dpkgInventory}
	case "dnf":
		tries = [][]string{rpmInventory}
	case "":
		tries = [][]string{dpkgInventory, rpmInventory}
	default:
		return fmt.Errorf("unknown installer %q: apt, dnf or msu", installer)
	}
	for _, argv := range tries {
		out, err := env.Output(ctx, argv)
		if err != nil || strings.TrimSpace(out) == "" {
			continue
		}
		var b strings.Builder
		fmt.Fprintf(&b, "# host=%s\n", host)
		lines := 0
		for _, line := range strings.Split(out, "\n") {
			line = strings.TrimRight(line, "\r")
			f := strings.Split(line, "\t")
			// A removed package that left its configuration has no version.
			if len(f) < 2 || strings.TrimSpace(f[0]) == "" || strings.TrimSpace(f[1]) == "" {
				continue
			}
			b.WriteString(line + "\n")
			lines++
		}
		if lines == 0 {
			continue
		}
		_, err = io.WriteString(w, b.String())
		return err
	}
	return errors.New("no package list: neither dpkg-query nor rpm answered on this host")
}

// The Windows inventory is what packsnap matches the Microsoft documents
// with: the build of Windows, its installation type, the .NET Framework
// versions and the installed updates. Each is read with one plain program:
// reg.exe prints one registry value, systeminfo.exe lists the updates.
const (
	regWindows = `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion`
	regEnv     = `HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\Environment`
	regNet4    = `HKLM\SOFTWARE\Microsoft\NET Framework Setup\NDP\v4\Full`
	regNet35   = `HKLM\SOFTWARE\Microsoft\NET Framework Setup\NDP\v3.5`
)

// The lines of a Windows inventory, as packsnap reads them
// (internal/snapshot.ParseWindowsInventory). The agent does not import that
// package: it holds the feed download, and the agent makes no network call.
const (
	winInventoryMark = "# windows"
	winKeyBuild      = "os-build"
	winKeyUBR        = "os-ubr"
	winKeyType       = "os-type"
	winKeyArch       = "os-arch"
	winKeyNet4       = "net4-release"
	winKeyNet35      = "net35"
	winKeyKB         = "kb"
)

func regQueryArgv(key, value string) []string {
	return []string{"reg.exe", "query", key, "/v", value}
}

var regValueRE = regexp.MustCompile(`^\s*(\S+)\s+REG_[A-Z_]+\s+(.*)$`)

// regValue reads what "reg.exe query KEY /v NAME" printed: the value as
// text, a number in decimal. A value that is not there is "".
func regValue(out, name string) string {
	for _, line := range strings.Split(out, "\n") {
		m := regValueRE.FindStringSubmatch(strings.TrimRight(line, "\r"))
		if m == nil || !strings.EqualFold(m[1], name) {
			continue
		}
		v := strings.TrimSpace(m[2])
		if hex, ok := strings.CutPrefix(v, "0x"); ok {
			if n, err := strconv.ParseUint(hex, 16, 32); err == nil {
				return strconv.FormatUint(n, 10)
			}
		}
		return v
	}
	return ""
}

func windowsInventory(ctx context.Context, env *Env, host string, w io.Writer) error {
	read := func(key, name string) string {
		out, _ := env.Output(ctx, regQueryArgv(key, name))
		return regValue(out, name)
	}
	build, kind := read(regWindows, "CurrentBuild"), read(regWindows, "InstallationType")
	if _, err := strconv.Atoi(build); err != nil || kind == "" {
		return errors.New("no Windows inventory: reg.exe did not name the build and the installation type of this host")
	}
	sysinfo, err := env.Output(ctx, systeminfoArgv(env))
	if err != nil || strings.TrimSpace(sysinfo) == "" {
		return errors.New("no Windows inventory: systeminfo.exe did not list the installed updates")
	}
	var b strings.Builder
	fmt.Fprintf(&b, "# host=%s\n%s\n", host, winInventoryMark)
	line := func(key, value string) {
		if value != "" {
			fmt.Fprintf(&b, "%s\t%s\n", key, value)
		}
	}
	line(winKeyBuild, build)
	line(winKeyUBR, read(regWindows, "UBR"))
	line(winKeyType, kind)
	line(winKeyArch, read(regEnv, "PROCESSOR_ARCHITECTURE"))
	line(winKeyNet4, read(regNet4, "Release"))
	line(winKeyNet35, read(regNet35, "Install"))
	var kbs []string
	for kb := range hotfixList(sysinfo) {
		kbs = append(kbs, kb)
	}
	sort.Strings(kbs)
	for _, kb := range kbs {
		line(winKeyKB, kb)
	}
	_, err = io.WriteString(w, b.String())
	return err
}
