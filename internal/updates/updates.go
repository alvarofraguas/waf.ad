// Package updates reads what a host's package manager prints about pending
// security updates (SPEC.md section 11, "Security updates from the package
// manager"). It parses text and checks names; it runs no program, opens no
// file and makes no call. The agent runs the package manager and hands the
// output here; the notifier uses the same checks on what the agent sends.
//
// Everything parsed here is text a program on the host printed. A name or a
// version that does not pass the character check of its package manager is
// left out: it never reaches a command line.
package updates

import (
	"errors"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

// The package managers the agent asks. The list is closed.
const (
	Apt = "apt"
	Dnf = "dnf"
)

// Bounds on what one scan keeps.
const (
	// MaxPackages bounds the pending set of one scan.
	MaxPackages = 512
	// MaxCVEs bounds the CVE ids kept for one package.
	MaxCVEs = 64
	// maxToken bounds one name or version.
	maxToken = 128
)

// Package is one pending security update: a package the package manager
// would upgrade, the version installed now and the version it would install.
// Installed is empty for a package the update brings new: a kernel comes as
// a package of its own beside the one that runs.
type Package struct {
	// Name is the package as its package manager names it. For dnf it is
	// "name.arch".
	Name string `json:"name"`
	// Source is the source package (apt). Empty means the name itself.
	Source    string `json:"source,omitempty"`
	Installed string `json:"installed,omitempty"`
	Candidate string `json:"candidate"`
	// CVEs are the ids the package manager itself gave (dnf).
	CVEs []string `json:"cves,omitempty"`
	// Label is what a case shows for the update when that is not its name:
	// the KB article of a Windows update, whose name is an id.
	Label string `json:"label,omitempty"`
}

var (
	debNameRE    = regexp.MustCompile(`^[a-z0-9][a-z0-9+.-]{0,127}(:[a-z0-9][a-z0-9-]{0,31})?$`)
	debVersionRE = regexp.MustCompile(`^[0-9][0-9A-Za-z.+~:-]{0,127}$`)
	rpmNameRE    = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._+-]{0,127}$`)
	rpmVersionRE = regexp.MustCompile(`^[0-9A-Za-z][0-9A-Za-z._+~^:-]{0,127}$`)
	tokenRE      = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._+~^:-]{0,127}$`)
	cveRE        = regexp.MustCompile(`^CVE-[0-9]{4}-[0-9]{4,19}$`)
	cveInRE      = regexp.MustCompile(`CVE-[0-9]{4}-[0-9]{4,19}`)
	releaseRE    = regexp.MustCompile(`^[a-z]{1,32}$`)
)

// ValidName reports whether s is a package name of that package manager and
// nothing else: it starts with a letter or a digit, so it is never read as
// an option, and holds only the characters such a name may hold.
func ValidName(manager, s string) bool {
	switch manager {
	case Apt:
		return debNameRE.MatchString(s)
	case Dnf:
		return rpmNameRE.MatchString(s)
	case WUA:
		return ValidUpdateID(s)
	}
	return false
}

// ValidVersion reports whether s is a package version of that package
// manager and nothing else.
func ValidVersion(manager, s string) bool {
	switch manager {
	case Apt:
		return debVersionRE.MatchString(s)
	case Dnf:
		return rpmVersionRE.MatchString(s)
	case WUA:
		return ValidRevision(s)
	}
	return false
}

// Token reports whether s could be a package name or version of any of the
// package managers: the check of a message that does not say which one.
func Token(s string) bool { return tokenRE.MatchString(s) }

// ValidCVE reports whether s is a CVE id.
func ValidCVE(s string) bool { return cveRE.MatchString(s) }

// FindCVEs returns the CVE ids written inside s, such as the one in an
// advisory id that carries it.
func FindCVEs(s string) []string {
	if len(s) > 4096 {
		return nil
	}
	return cveInRE.FindAllString(s, MaxCVEs)
}

// The distributions whose own security data names the CVE ids of an
// update. The list is closed.
const (
	Debian = "debian"
	Ubuntu = "ubuntu"
)

// ValidRelease reports whether s is a release codename, such as "bookworm"
// or "jammy".
func ValidRelease(s string) bool { return releaseRE.MatchString(s) }

// AddCVEs adds the valid ids of more to list, without repeats, up to
// MaxCVEs.
func AddCVEs(list []string, more ...string) []string {
	for _, id := range more {
		if len(list) >= MaxCVEs {
			break
		}
		if !ValidCVE(id) || contains(list, id) {
			continue
		}
		list = append(list, id)
	}
	return list
}

func contains(list []string, s string) bool {
	for _, v := range list {
		if v == s {
			return true
		}
	}
	return false
}

// ---- the host ---------------------------------------------------------------

// Host reads /etc/os-release: the package manager of the distribution,
// and for Debian and Ubuntu the distribution and its release codename
// (VERSION_CODENAME), which is how their security data names a release.
// manager is empty for a distribution the agent does not ask. distro and
// release are empty for every other distribution, and for a Debian or
// Ubuntu release that names no codename.
func Host(osRelease string) (manager, distro, release string) {
	v := map[string]string{}
	for _, line := range strings.Split(osRelease, "\n") {
		key, value, ok := strings.Cut(strings.TrimSpace(line), "=")
		if !ok || len(value) > 256 {
			continue
		}
		v[key] = strings.Trim(value, `"'`)
	}
	switch id := v["ID"]; id {
	case Debian, Ubuntu:
		manager, distro = Apt, id
	case "almalinux", "rocky", "rhel", "centos", "fedora", "ol", "amzn":
		manager = Dnf
	default:
		for _, like := range strings.Fields(v["ID_LIKE"]) {
			switch like {
			case "debian", "ubuntu":
				manager = Apt
			case "rhel", "fedora", "centos":
				manager = Dnf
			}
			if manager != "" {
				break
			}
		}
	}
	if distro != "" {
		if release = v["VERSION_CODENAME"]; !ValidRelease(release) {
			distro, release = "", ""
		}
	}
	return manager, distro, release
}

// ---- apt --------------------------------------------------------------------

// AptLine is one line of an apt-get simulation that changes a package:
//
//	Inst name [old] (new Origin:Suite, Origin:Suite [arch])
//	Remv name [old]
//
// Old is empty for a package that is not installed yet.
type AptLine struct {
	// Op is "Inst", "Remv" or "Purg".
	Op      string
	Name    string
	Old     string
	New     string
	Origins []string
}

// ParseApt returns the lines of an apt-get simulation that install, remove
// or purge a package. "Conf" lines repeat an "Inst" line and are left out.
func ParseApt(out string) []AptLine {
	var lines []AptLine
	for _, raw := range strings.Split(out, "\n") {
		line := strings.TrimSpace(raw)
		op, rest, ok := strings.Cut(line, " ")
		if !ok || op != "Inst" && op != "Remv" && op != "Purg" {
			continue
		}
		l := AptLine{Op: op}
		l.Name, rest, _ = strings.Cut(strings.TrimSpace(rest), " ")
		rest = strings.TrimSpace(rest)
		if strings.HasPrefix(rest, "[") {
			if end := strings.IndexByte(rest, ']'); end > 0 {
				l.Old, rest = rest[1:end], strings.TrimSpace(rest[end+1:])
			}
		}
		if strings.HasPrefix(rest, "(") {
			if end := strings.IndexByte(rest, ')'); end > 0 {
				inner := rest[1:end]
				// The architecture is the last word, in brackets.
				if i := strings.LastIndex(inner, " ["); i >= 0 {
					inner = inner[:i]
				}
				var origins string
				l.New, origins, _ = strings.Cut(inner, " ")
				for _, o := range strings.Split(origins, ",") {
					if o = strings.TrimSpace(o); o != "" {
						l.Origins = append(l.Origins, o)
					}
				}
			}
		}
		lines = append(lines, l)
	}
	return lines
}

// Security reports whether the line's new version comes from a security
// archive: the origin "Debian-Security", or a suite whose name ends in
// "-security" (Debian and Ubuntu name theirs so).
func (l AptLine) Security() bool {
	for _, o := range l.Origins {
		origin, suite, _ := strings.Cut(o, "/")
		if strings.HasPrefix(origin, "Debian-Security:") || origin == "Debian-Security" || strings.HasSuffix(suite, "-security") {
			return true
		}
	}
	return false
}

// AptSecurity returns the security updates of "apt-get -s upgrade": the
// installed packages it would upgrade from a security archive, by name. A
// line whose name or version is not a Debian one is left out.
func AptSecurity(out string) []Package {
	var set []Package
	seen := map[string]bool{}
	for _, l := range ParseApt(out) {
		if l.Op != "Inst" || l.Old == "" || !l.Security() || seen[l.Name] {
			continue
		}
		if !ValidName(Apt, l.Name) || !ValidVersion(Apt, l.Old) || !ValidVersion(Apt, l.New) {
			continue
		}
		seen[l.Name] = true
		set = append(set, Package{Name: l.Name, Installed: l.Old, Candidate: l.New})
	}
	return bounded(set)
}

// AptSecurityNew reads "apt-get -s upgrade --with-new-pkgs": the security
// updates of AptSecurity and, with Installed empty, the packages they bring
// new from a security archive. ok is false when the simulation would also
// install a new package from any other archive; the caller then keeps to
// the upgrades that need none.
func AptSecurityNew(out string) (set []Package, ok bool) {
	set = AptSecurity(out)
	seen := map[string]bool{}
	for _, l := range ParseApt(out) {
		if l.Op != "Inst" || l.Old != "" || seen[l.Name] {
			continue
		}
		if !l.Security() || !ValidName(Apt, l.Name) || !ValidVersion(Apt, l.New) {
			return nil, false
		}
		seen[l.Name] = true
		set = append(set, Package{Name: l.Name, Candidate: l.New})
	}
	return bounded(set), true
}

// Fresh returns the names of the packages of a set that are not installed
// yet.
func Fresh(set []Package) map[string]bool {
	fresh := map[string]bool{}
	for _, p := range set {
		if p.Installed == "" {
			fresh[p.Name] = true
		}
	}
	return fresh
}

// Bounded sorts a set by name and cuts it to MaxPackages.
func Bounded(set []Package) []Package { return bounded(set) }

// DnfAnswered reports whether the output of a dnf upgrade simulation is an
// answer: a transaction, or the statement that there is nothing to do.
func DnfAnswered(out string) bool {
	return strings.Contains(out, "Transaction Summary") || strings.Contains(out, "Nothing to do.")
}

func bounded(set []Package) []Package {
	sort.Slice(set, func(i, j int) bool { return set[i].Name < set[j].Name })
	if len(set) > MaxPackages {
		set = set[:MaxPackages]
	}
	return set
}

// AptKeptBack returns the packages apt-get names as kept back: an upgrade
// of one needs a package that is not installed yet, which "upgrade" never
// installs.
func AptKeptBack(out string) []string {
	var names []string
	in := false
	for _, line := range strings.Split(out, "\n") {
		switch {
		case strings.HasPrefix(line, "The following packages have been kept back:"):
			in = true
		case in && strings.HasPrefix(line, "  "):
			for _, n := range strings.Fields(line) {
				if ValidName(Apt, n) && len(names) < MaxPackages {
					names = append(names, n)
				}
			}
		default:
			in = false
		}
	}
	return names
}

// AptSources reads the output of
//
//	dpkg-query -W -f='${Package} ${source:Package} ${Version}\n'
//
// and returns the source package of each installed package.
func AptSources(out string) map[string]string {
	sources := map[string]string{}
	for _, line := range strings.Split(out, "\n") {
		f := strings.Fields(line)
		if len(f) != 3 || !ValidName(Apt, f[0]) || !ValidName(Apt, f[1]) {
			continue
		}
		sources[f[0]] = f[1]
	}
	return sources
}

// AptInstalled reads the output of
//
//	dpkg-query -W -f='${binary:Package} ${Version}\n' name ...
//
// and returns the installed version of each package, by the name
// dpkg-query printed and by the name without its architecture. A name
// installed in two versions for two architectures has no version under the
// name without architecture.
func AptInstalled(out string) map[string]string {
	installed, bare := map[string]string{}, map[string]string{}
	for _, line := range strings.Split(out, "\n") {
		f := strings.Fields(line)
		if len(f) != 2 || !ValidName(Apt, f[0]) || !ValidVersion(Apt, f[1]) {
			continue
		}
		installed[f[0]] = f[1]
		name, _, _ := strings.Cut(f[0], ":")
		if v, seen := bare[name]; seen && v != f[1] {
			bare[name] = ""
		} else if !seen {
			bare[name] = f[1]
		}
	}
	for name, v := range bare {
		if _, exact := installed[name]; !exact && v != "" {
			installed[name] = v
		}
	}
	return installed
}

// WithSources sets the source package of each package of an apt set. A
// package of another architecture ("name:arch") has the source of its name.
// A signed kernel is built from a source of its own, "linux-signed-<arch>",
// and the advisories name the kernel's: "linux".
func WithSources(set []Package, sources map[string]string) []Package {
	for i := range set {
		name, _, _ := strings.Cut(set[i].Name, ":")
		src := sources[name]
		if strings.HasPrefix(src, "linux-signed-") {
			src = "linux"
		}
		if src != "" && src != set[i].Name {
			set[i].Source = src
		}
	}
	return set
}

// ---- dnf --------------------------------------------------------------------

// The dnf formats below are those dnf 4 prints on AlmaLinux 9 and RHEL 9.

// SplitNEVRA splits "name-[epoch:]version-release.arch" into "name.arch"
// and "[epoch:]version-release".
func SplitNEVRA(nevra string) (name, version string, ok bool) {
	dot := strings.LastIndexByte(nevra, '.')
	if dot <= 0 || dot == len(nevra)-1 {
		return "", "", false
	}
	arch, rest := nevra[dot+1:], nevra[:dot]
	rel := strings.LastIndexByte(rest, '-')
	if rel <= 0 {
		return "", "", false
	}
	ver := strings.LastIndexByte(rest[:rel], '-')
	if ver <= 0 {
		return "", "", false
	}
	name, version = rest[:ver]+"."+arch, rest[ver+1:]
	if strings.ContainsAny(arch, "-:") || !ValidName(Dnf, name) || !ValidVersion(Dnf, version) {
		return "", "", false
	}
	return name, version, true
}

// NEVRA joins a dnf package name ("name.arch") and a version
// ("[epoch:]version-release") into the one argument dnf takes for exactly
// that build. ok is false when either is not an RPM name or version.
func NEVRA(name, version string) (string, bool) {
	dot := strings.LastIndexByte(name, '.')
	if dot <= 0 || !ValidName(Dnf, name) || !ValidVersion(Dnf, version) {
		return "", false
	}
	return name[:dot] + "-" + version + name[dot:], true
}

// DnfSecurity reads "dnf -q updateinfo list --updates --security", with or
// without "--with-cve". Each row is
//
//	ADVISORY-OR-CVE  Severity/Sec.  name-[epoch:]version-release.arch
//
// and one package has a row per advisory, or per CVE id with "--with-cve".
// The result has one entry per package: the highest row wins nothing here,
// the last build named for a package is its candidate, and every CVE id of
// its rows is kept.
func DnfSecurity(out string) []Package {
	byName := map[string]*Package{}
	var order []string
	for _, line := range strings.Split(out, "\n") {
		f := strings.Fields(line)
		if len(f) != 3 || !strings.Contains(f[1], "Sec") {
			continue
		}
		name, version, ok := SplitNEVRA(f[2])
		if !ok {
			continue
		}
		p := byName[name]
		if p == nil {
			p = &Package{Name: name}
			byName[name] = p
			order = append(order, name)
		}
		if p.Candidate == "" || rpmLess(p.Candidate, version) {
			p.Candidate = version
		}
		p.CVEs = AddCVEs(p.CVEs, f[0])
	}
	set := make([]Package, 0, len(order))
	for _, name := range order {
		set = append(set, *byName[name])
	}
	return bounded(set)
}

// rpmLess orders two "[epoch:]version-release" strings well enough to pick
// the newer of two builds of one package an advisory list names: numbers as
// numbers, other parts as text. dnf itself decides what is installed.
func rpmLess(a, b string) bool {
	epoch := func(s string) (int, string) {
		if e, rest, ok := strings.Cut(s, ":"); ok {
			n, _ := strconv.Atoi(e)
			return n, rest
		}
		return 0, s
	}
	ea, ra := epoch(a)
	eb, rb := epoch(b)
	if ea != eb {
		return ea < eb
	}
	split := func(s string) []string {
		return strings.FieldsFunc(s, func(r rune) bool { return r == '.' || r == '-' || r == '_' || r == '~' || r == '^' || r == '+' })
	}
	x, y := split(ra), split(rb)
	for i := 0; i < len(x) && i < len(y); i++ {
		m, errM := strconv.ParseUint(x[i], 10, 64)
		n, errN := strconv.ParseUint(y[i], 10, 64)
		switch {
		case errM == nil && errN == nil && m != n:
			return m < n
		case errM == nil && errN == nil:
		case x[i] != y[i]:
			return x[i] < y[i]
		}
	}
	return len(x) < len(y)
}

// DnfInstalled reads the output of
//
//	rpm -q --qf '%{NAME}.%{ARCH} %{EPOCHNUM}:%{VERSION}-%{RELEASE}\n' name.arch ...
//
// and returns the installed version of each package. A package installed in
// more than one version (a kernel) is left out: an update of it is a new
// install, not an upgrade.
func DnfInstalled(out string) map[string]string {
	installed, many := map[string]string{}, map[string]bool{}
	for _, line := range strings.Split(out, "\n") {
		f := strings.Fields(line)
		if len(f) != 2 || !ValidName(Dnf, f[0]) {
			continue
		}
		version := strings.TrimPrefix(f[1], "0:")
		if !ValidVersion(Dnf, version) {
			continue
		}
		if _, seen := installed[f[0]]; seen {
			many[f[0]] = true
		}
		installed[f[0]] = version
	}
	for name := range many {
		delete(installed, name)
	}
	return installed
}

// ---- what a simulation would change -----------------------------------------

// Change is one installed package a simulation would move to another
// version.
type Change struct {
	Name string
	// From is the version installed now, when the simulation prints it.
	From string
	To   string
}

// Plan is what a package manager's simulation says it would do.
type Plan struct {
	// Changed are the installed packages that would get another version.
	Changed []Change
	// Installed are packages that are not installed now and would be, each
	// with the version it would get.
	Installed []Change
	// Removed are packages that would be removed.
	Removed []string
	// Unknown are parts of the output that name a change the parser does
	// not know. A plan with one is never accepted.
	Unknown []string
}

// AptPlan reads an apt-get simulation.
func AptPlan(out string) Plan {
	var p Plan
	for _, l := range ParseApt(out) {
		switch {
		case l.Op != "Inst":
			p.Removed = append(p.Removed, l.Name)
		case l.Old == "":
			p.Installed = append(p.Installed, Change{Name: l.Name, To: l.New})
		default:
			p.Changed = append(p.Changed, Change{Name: l.Name, From: l.Old, To: l.New})
		}
	}
	return p
}

// DnfPlan reads the transaction table "dnf ... --assumeno" prints: a
// heading such as "Upgrading:", then one indented row per package (name,
// architecture, version, repository, size), up to "Transaction Summary". A
// long name stands on a line of its own, with the rest of its row below.
func DnfPlan(out string) Plan {
	var p Plan
	section, carry := "", ""
	for _, line := range strings.Split(out, "\n") {
		f := strings.Fields(line)
		switch {
		case strings.HasPrefix(line, "Transaction Summary"):
			section = ""
		case len(f) == 0 || strings.HasPrefix(line, "==="):
		case !strings.HasPrefix(line, " ") && strings.HasSuffix(strings.TrimSpace(line), ":"):
			section, carry = strings.TrimSuffix(strings.TrimSpace(line), ":"), ""
		case section != "" && strings.HasPrefix(line, " "):
			if carry != "" {
				f, carry = append([]string{carry}, f...), ""
			}
			if len(f) == 1 {
				carry = f[0]
				continue
			}
			if len(f) < 3 {
				p.Unknown = append(p.Unknown, strings.TrimSpace(line))
				continue
			}
			name := f[0] + "." + f[1]
			switch {
			case section == "Upgrading" || section == "Downgrading":
				p.Changed = append(p.Changed, Change{Name: name, To: f[2]})
			case strings.HasPrefix(section, "Installing"):
				p.Installed = append(p.Installed, Change{Name: name, To: f[2]})
			case strings.HasPrefix(section, "Removing"):
				p.Removed = append(p.Removed, name)
			default:
				p.Unknown = append(p.Unknown, section+": "+name)
			}
		}
	}
	return p
}

// Why a plan is not accepted.
var (
	ErrRemoves  = errors.New("the simulation would remove a package")
	ErrInstalls = errors.New("the simulation would install a package that is not in the listed set")
	ErrOutside  = errors.New("the simulation would change a package, or to a version, that is not in the listed set")
	ErrNothing  = errors.New("the simulation would change nothing")
	ErrUnknown  = errors.New("the simulation names a change that could not be read")
)

// Within accepts a plan only when every package it changes is in want (name
// to version) and goes to exactly that version, every package it installs
// new is in want too, is named in fresh, and comes at exactly that version,
// and it removes nothing. One removal is taken: an older build of a package
// the same plan installs new, which is how dnf keeps a bounded number of
// kernels.
func (p Plan) Within(want map[string]string, fresh map[string]bool) error {
	if len(p.Unknown) > 0 {
		return ErrUnknown
	}
	coming := map[string]bool{}
	for _, c := range p.Installed {
		coming[c.Name] = true
	}
	for _, name := range p.Removed {
		if !coming[name] {
			return ErrRemoves
		}
	}
	for _, c := range p.Installed {
		if v, ok := want[c.Name]; !ok || !fresh[c.Name] || v != c.To {
			return ErrInstalls
		}
	}
	if len(p.Changed)+len(p.Installed) == 0 {
		return ErrNothing
	}
	for _, c := range p.Changed {
		if v, ok := want[c.Name]; !ok || v != c.To {
			return ErrOutside
		}
	}
	return nil
}

// ---- what must restart ------------------------------------------------------

// Needrestart reads "needrestart -b" (Debian, Ubuntu): the services that
// still run the old code, and whether the running kernel is older than the
// installed one.
//
//	NEEDRESTART-KSTA: 3
//	NEEDRESTART-SVC: apache2.service
func Needrestart(out string) (units []string, kernel bool) {
	for _, line := range strings.Split(out, "\n") {
		key, value, ok := strings.Cut(strings.TrimSpace(line), ": ")
		if !ok {
			continue
		}
		switch key {
		case "NEEDRESTART-SVC":
			units = append(units, strings.TrimSpace(value))
		case "NEEDRESTART-KSTA":
			// 1: the running kernel is the installed one. 2 and 3: a
			// newer one is installed and waits for a restart.
			if n, err := strconv.Atoi(strings.TrimSpace(value)); err == nil && n >= 2 {
				kernel = true
			}
		}
	}
	return units, kernel
}

// NeedsRestartingServices reads "needs-restarting -s" (dnf-utils): one unit
// on each line.
func NeedsRestartingServices(out string) []string {
	var units []string
	for _, line := range strings.Split(out, "\n") {
		if f := strings.Fields(line); len(f) == 1 {
			units = append(units, f[0])
		}
	}
	return units
}

// NeedsRestartingReboot reads "needs-restarting -r": known is false when the
// output says neither.
func NeedsRestartingReboot(out string) (reboot, known bool) {
	switch {
	case strings.Contains(out, "Reboot is required"):
		return true, true
	case strings.Contains(out, "Reboot should not be necessary"):
		return false, true
	}
	return false, false
}

// ---- the reboot window ------------------------------------------------------

// InWindow reports whether the hour of the day (0 to 23) is inside the
// window that begins at start and lasts hours. A window may pass midnight;
// 24 hours is every hour.
func InWindow(hour, start, hours int) bool {
	if hours >= 24 {
		return true
	}
	if hours <= 0 || hour < 0 || hour > 23 || start < 0 || start > 23 {
		return false
	}
	return (hour-start+24)%24 < hours
}

// ---- the text of a case -----------------------------------------------------

// Names lists the package names of a set in at most max bytes, and says how
// many more there are.
func Names(set []Package, max int) string {
	var b strings.Builder
	for i, p := range set {
		more := " and " + strconv.Itoa(len(set)-i) + " more"
		sep := ""
		if i > 0 {
			sep = ", "
		}
		name := p.Name
		if p.Label != "" {
			name = p.Label
		}
		if b.Len()+len(sep)+len(name)+len(more) > max {
			if i == 0 {
				return strconv.Itoa(len(set)) + " packages"
			}
			b.WriteString(more)
			break
		}
		b.WriteString(sep + name)
	}
	return b.String()
}

// Key is a short text that is the same for the same set of names and
// candidate versions, in any order.
func Key(set []Package) string {
	parts := make([]string, 0, len(set))
	for _, p := range set {
		parts = append(parts, p.Name+"="+p.Candidate)
	}
	sort.Strings(parts)
	return strings.Join(parts, " ")
}
