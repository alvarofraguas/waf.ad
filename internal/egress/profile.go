package egress

import (
	"fmt"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"

	"web-edge-agent/internal/attach"
	"web-edge-agent/internal/pack"
)

const (
	// DropInName is the file the agent owns in a unit's drop-in directory.
	DropInName = "50-wea-profile.conf"
	// SystemdDir is where unit drop-ins live.
	SystemdDir = "/etc/systemd/system"
	// Systemctl reloads unit files and reports unit properties.
	Systemctl = "systemctl"
)

// shells is the fixed list of programs a profiled unit cannot reach. Both
// /bin and /usr/bin are named because one may be a link to the other. A path
// that does not exist on the host is skipped by systemd.
var shells = func() []string {
	names := []string{"ash", "bash", "busybox", "csh", "dash", "fish", "ksh", "sh", "tcsh", "zsh"}
	var out []string
	for _, dir := range []string{"/bin", "/usr/bin", "/usr/local/bin"} {
		for _, n := range names {
			out = append(out, dir+"/"+n)
		}
	}
	return out
}()

// Shells returns the programs a profiled unit cannot reach.
func Shells() []string { return append([]string(nil), shells...) }

// checkDir accepts a directory the drop-in can name without quoting: an
// absolute, clean path below the root, with none of the characters systemd
// reads as a separator, a quote, a specifier, or an escape.
func checkDir(d string) error {
	if !strings.HasPrefix(d, "/") || path.Clean(d) != d || d == "/" {
		return invalid("writable directory %q must be an absolute, clean path below /", d)
	}
	for i := 0; i < len(d); i++ {
		c := d[i]
		ok := c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' ||
			c == '/' || c == '.' || c == '_' || c == '-' || c == '+' || c == '@' || c == ','
		if !ok {
			return invalid("writable directory %q holds a character the drop-in cannot carry", d)
		}
	}
	for _, part := range strings.Split(d[1:], "/") {
		if strings.HasPrefix(part, "-") || strings.HasPrefix(part, "+") {
			return invalid("writable directory %q has a part that starts with - or +", d)
		}
	}
	return nil
}

// DropIn is the permission profile of one unit as a systemd drop-in.
type DropIn struct {
	Unit    string
	Profile string
	// Dirs are the only directories the unit can write, sorted.
	Dirs []string
}

// NewDropIn checks a profile from the signed pack against one unit.
func NewDropIn(unit string, profile pack.Profile) (DropIn, error) {
	if err := checkUnit(unit); err != nil {
		return DropIn{}, err
	}
	if profile.ID == "" || strings.ContainsAny(profile.ID, " \t\r\n") {
		return DropIn{}, invalid("profile id %q", profile.ID)
	}
	seen := map[string]bool{}
	d := DropIn{Unit: unit, Profile: profile.ID}
	for _, dir := range profile.WritableDirs {
		if err := checkDir(dir); err != nil {
			return DropIn{}, err
		}
		if !seen[dir] {
			seen[dir] = true
			d.Dirs = append(d.Dirs, dir)
		}
	}
	sort.Strings(d.Dirs)
	return d, nil
}

// ProfileFor returns the drop-in the pack assigns to a unit, through the
// "profile:<unit>" allowlist key. ok is false when the pack assigns none.
func ProfileFor(p *pack.Pack, unit string) (d DropIn, ok bool, err error) {
	ids := p.Site.Allowlists[KeyProfile+unit]
	if len(ids) == 0 {
		return DropIn{}, false, nil
	}
	if len(ids) != 1 {
		return DropIn{}, false, invalid("%s%s must name one profile", KeyProfile, unit)
	}
	for _, prof := range p.Rule.Profiles {
		if prof.ID == ids[0] {
			d, err = NewDropIn(unit, prof)
			return d, err == nil, err
		}
	}
	return DropIn{}, false, invalid("%s%s names profile %q, which is not in the rule part", KeyProfile, unit, ids[0])
}

// Path is where the drop-in is written.
func (d DropIn) Path() string {
	return SystemdDir + "/" + d.Unit + ".d/" + DropInName
}

// Text is the drop-in.
//
// ProtectSystem=strict makes the whole file system read-only for the unit.
// ReadWritePaths is emptied first, so a wider list in the unit file does not
// survive, and then names the profile's directories. Those directories are
// writable and not executable. PrivateTmp gives the unit its own temporary
// directory. The directories systemd itself manages for the unit
// (RuntimeDirectory, StateDirectory, CacheDirectory, LogsDirectory) stay
// writable; they are the unit's directories.
//
// InaccessiblePaths hides every shell in the fixed list from the unit and
// from every child it starts. NoNewPrivileges stops a set-user-id program
// from leaving the profile. A unit whose own start command is a shell
// script does not start under this profile; the operator arms the profile
// per unit.
func (d DropIn) Text() string {
	var b strings.Builder
	fmt.Fprintf(&b, "# web_agent_v1.0 permission profile %s for %s.\n", d.Profile, d.Unit)
	b.WriteString("# Written by the agent from the signed pack. Edits are replaced.\n")
	b.WriteString("[Service]\n")
	b.WriteString("NoNewPrivileges=yes\n")
	b.WriteString("ProtectSystem=strict\n")
	b.WriteString("PrivateTmp=yes\n")
	b.WriteString("ReadWritePaths=\n")
	if len(d.Dirs) > 0 {
		fmt.Fprintf(&b, "ReadWritePaths=%s\n", strings.Join(d.Dirs, " "))
		fmt.Fprintf(&b, "NoExecPaths=%s\n", strings.Join(d.Dirs, " "))
	}
	for _, dir := range []string{"/bin", "/usr/bin", "/usr/local/bin"} {
		var line []string
		for _, s := range shells {
			if path.Dir(s) == dir {
				line = append(line, "-"+s)
			}
		}
		fmt.Fprintf(&b, "InaccessiblePaths=%s\n", strings.Join(line, " "))
	}
	return b.String()
}

// Install writes the drop-in below root, which is "/" on a host and a
// temporary directory in tests. The file is written beside its final name
// and renamed, so systemd never reads half of it.
func (d DropIn) Install(root string) error {
	target := filepath.Join(root, filepath.FromSlash(d.Path()))
	if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(target), ".wea-profile-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.WriteString(d.Text()); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Chmod(0o644); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), target)
}

// Uninstall removes the agent's drop-in and leaves every other file of the
// unit alone.
func (d DropIn) Uninstall(root string) error {
	err := os.Remove(filepath.Join(root, filepath.FromSlash(d.Path())))
	if os.IsNotExist(err) {
		return nil
	}
	return err
}

// ReloadCommand makes systemd read the drop-in. It does not start or
// restart the unit: the profile is applied while the unit is held, and the
// release starts it.
func ReloadCommand() attach.Command {
	return attach.Command{Argv: []string{Systemctl, "daemon-reload"}}
}

// showProperties are the unit properties Confirm reads.
var showProperties = []string{"DropInPaths", "InaccessiblePaths", "NoNewPrivileges", "ProtectSystem", "ReadWritePaths"}

// ShowCommand prints the unit properties Confirm reads.
func (d DropIn) ShowCommand() attach.Command {
	argv := []string{Systemctl, "show", d.Unit}
	for _, p := range showProperties {
		argv = append(argv, "-p", p)
	}
	return attach.Command{Argv: argv}
}

// Confirm is the check behind the permissions_applied release. It reads the
// output of ShowCommand, which is what systemd holds for the unit after the
// reload, and returns nil only when the drop-in is loaded, no shell in the
// fixed list is reachable, and the writable paths are exactly the profile's
// directories. Anything else is an error and the release stays false.
func (d DropIn) Confirm(show string) error {
	props := map[string]string{}
	for _, line := range strings.Split(show, "\n") {
		k, v, ok := strings.Cut(strings.TrimRight(line, "\r"), "=")
		if ok {
			props[k] = v
		}
	}
	has := func(key string) map[string]bool {
		set := map[string]bool{}
		for _, f := range strings.Fields(props[key]) {
			set[f] = true
		}
		return set
	}
	if !has("DropInPaths")[d.Path()] {
		return fmt.Errorf("egress: profile not confirmed for %s: drop-in is not loaded", d.Unit)
	}
	if props["NoNewPrivileges"] != "yes" || props["ProtectSystem"] != "strict" {
		return fmt.Errorf("egress: profile not confirmed for %s: file system is not read-only", d.Unit)
	}
	hidden := has("InaccessiblePaths")
	for _, s := range shells {
		if !hidden["-"+s] && !hidden[s] {
			return fmt.Errorf("egress: profile not confirmed for %s: %s can be started", d.Unit, s)
		}
	}
	writable := has("ReadWritePaths")
	if len(writable) != len(d.Dirs) {
		return fmt.Errorf("egress: profile not confirmed for %s: writable paths differ from the profile", d.Unit)
	}
	for _, dir := range d.Dirs {
		if !writable[dir] {
			return fmt.Errorf("egress: profile not confirmed for %s: %s is not writable", d.Unit, dir)
		}
	}
	return nil
}
