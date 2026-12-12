package agent

import (
	"context"
	"crypto/sha1"
	"encoding/binary"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf16"

	"web-edge-agent/internal/attach"
	"web-edge-agent/internal/egress"
	"web-edge-agent/internal/pack"
)

// The Windows permission profile behind permissions_applied (SPEC.md
// section 7, review A3). The pack assigns a profile to a unit with the same
// "profile:<unit>" key as on Linux; the profile's directories are Windows
// paths. It is applied while the unit is held, and every change is recorded
// first so it can be taken back.
//
// An IIS application pool:
//   - identity: a pool that runs as LocalSystem, LocalService or
//     NetworkService is set to ApplicationPoolIdentity, the pool's own
//     unprivileged account. A pool that runs as a named account is left
//     alone and the profile is not applied: the agent holds no password to
//     put that account back.
//   - folder access lists, for the pool's own SID: write, delete and change
//     of permissions are denied on the site root and below; the profile's
//     directories allow modify and deny execution of the files in them.
//
// A Windows service:
//   - rights: the service SID type is set to restricted, so the service's
//     token can write only where its own SID is granted write, and its
//     required privileges are reduced to the fixed list below.
//   - the same folder access lists, for the service's own SID.
//
// There is no shell-deny on Windows (SPEC.md section 3): no AppLocker rule
// and no deny entry on a shell binary. The check behind the release confirms
// the identity or rights and the access-list entries; it does not claim the
// unit cannot start a shell.

// FileWinProfiles records what each applied profile changed.
const FileWinProfiles = "winprofiles.json"

const (
	poolOwnIdentity = "ApplicationPoolIdentity"
	sidRestricted   = "RESTRICTED"

	// Access masks of the entries the profile writes. maskDenyWrite is
	// write data, append, write extended attributes, delete child, write
	// attributes, delete, change permissions and take ownership.
	maskDenyWrite = 0xd0156
	maskModify    = 0x1301bf
	maskExecute   = 0x20
	// maskReadControl is all the owner of a file keeps of an owner's
	// implicit rights: it reads the access list and cannot change it.
	maskReadControl = 0x20000

	// sidOwnerRights is OWNER RIGHTS. An entry for it replaces the right
	// every owner has to change the access list of its own file, so a unit
	// cannot take the profile's deny entries off the files it creates.
	sidOwnerRights = "S-1-3-4"
)

// File attributes the profile reads on an opened directory.
const (
	attrDirectory = 0x10
	attrReparse   = 0x400
)

// errLinkedPath means a path of the profile is, or is reached through, a
// junction, a symbolic link or a mount point. An access list is never read
// or written there: the entry would land on another directory.
var errLinkedPath = errors.New("the path is or passes through a junction, a link or a mount point")

// ACLHandle is one directory held open for its access list. The directory
// was opened without following a link and checked to be the one that was
// named; the list is read and written on that handle, never by name again.
type ACLHandle interface {
	// DACL returns the access list as SDDL ("D:...").
	DACL() (string, error)
	// SetDACL writes the explicit entries, and whether the list is
	// protected from inheritance.
	SetDACL(sddl string, protected bool) error
	Close() error
}

// openedDir decides whether an opened object is the directory want names.
// attrs are its attributes and final is the path the system gives for the
// handle. A reparse point is refused, and so is a handle whose own path is
// not the one that was asked for: a part of the path was a link.
func openedDir(want, final string, attrs uint32) error {
	if attrs&attrReparse != 0 {
		return errLinkedPath
	}
	if attrs&attrDirectory == 0 {
		return errors.New("the path is not a directory")
	}
	final = strings.TrimPrefix(final, `\\?\`)
	if final == "" || !strings.EqualFold(final, want) {
		return errLinkedPath
	}
	return nil
}

// pathInside reports whether dir is base or below it. Both are Windows
// paths; the comparison ignores case, as the file system does.
func pathInside(dir, base string) bool {
	dir = strings.ToLower(strings.TrimRight(strings.ReplaceAll(dir, "/", `\`), `\`))
	base = strings.ToLower(strings.TrimRight(strings.ReplaceAll(base, "/", `\`), `\`))
	return base != "" && (dir == base || strings.HasPrefix(dir, base+`\`))
}

// ownDirs are the directories no profile may make writable for a unit: the
// agent's data, its program and Windows itself.
func (a *Agent) ownDirs() []string {
	dirs := []string{a.dir, systemRoot(a.env)}
	exe := a.env.Executable
	if exe == "" {
		exe, _ = os.Executable()
	}
	if exe != "" {
		dirs = append(dirs, filepath.Dir(exe))
	}
	return dirs
}

// servicePrivileges is what a profiled service keeps.
var servicePrivileges = []string{"SeChangeNotifyPrivilege", "SeCreateGlobalPrivilege"}

var (
	// builtinIdentities are the pool identities the profile replaces and
	// can put back by name.
	builtinIdentities = map[string]bool{"LocalSystem": true, "LocalService": true, "NetworkService": true}
	sidTypes          = map[string]bool{"NONE": true, "UNRESTRICTED": true, sidRestricted: true}
	privilegeRE       = regexp.MustCompile(`^Se[A-Za-z]{3,60}$`)
	winDirRE          = regexp.MustCompile(`^[A-Za-z]:(\\[A-Za-z0-9_$()][A-Za-z0-9 ._$()-]{0,254})+$`)
)

// winDir accepts a directory an access list is written on: a drive path
// below the drive's root with no part that climbs or ends in a space or dot.
func winDir(d string) error {
	if !winDirRE.MatchString(d) {
		return fmt.Errorf("directory %q is not a plain path below a drive", d)
	}
	for _, part := range strings.Split(d, `\`)[1:] {
		if strings.HasSuffix(part, " ") || strings.HasSuffix(part, ".") {
			return fmt.Errorf("directory %q has a part that ends in a space or a dot", d)
		}
	}
	return nil
}

// ServiceSID returns the security identifier of "NT SERVICE\<name>".
// Windows derives it from the SHA-1 of the uppercase name in UTF-16.
func ServiceSID(name string) (string, error) {
	if !windowsNameRE.MatchString(name) {
		return "", fmt.Errorf("service name %q", name)
	}
	units := utf16.Encode([]rune(strings.ToUpper(name)))
	raw := make([]byte, 2*len(units))
	for i, u := range units {
		binary.LittleEndian.PutUint16(raw[2*i:], u)
	}
	sum := sha1.Sum(raw)
	var b strings.Builder
	b.WriteString("S-1-5-80")
	for i := 0; i < len(sum); i += 4 {
		fmt.Fprintf(&b, "-%d", binary.LittleEndian.Uint32(sum[i:]))
	}
	return b.String(), nil
}

// ---- access lists as SDDL ---------------------------------------------------

type winACE struct {
	typ, flags, rights, sid string
	// text is the entry as it was read, with its brackets.
	text string
}

type winDACL struct {
	flags string
	aces  []winACE
}

var sddlRights = map[string]uint32{
	"GA": 0x10000000, "GX": 0x20000000, "GW": 0x40000000, "GR": 0x80000000,
	"SD": 0x10000, "RC": 0x20000, "WD": 0x40000, "WO": 0x80000,
	"FA": 0x1f01ff, "FR": 0x120089, "FW": 0x120116, "FX": 0x1200a0,
	"CC": 0x1, "DC": 0x2, "LC": 0x4, "SW": 0x8, "RP": 0x10, "WP": 0x20, "DT": 0x40, "LO": 0x80, "CR": 0x100,
}

// sddlMask reads the rights field of an entry: a number, or two-letter
// names. ok is false for anything else.
func sddlMask(s string) (uint32, bool) {
	if strings.HasPrefix(s, "0x") || strings.HasPrefix(s, "0X") {
		n, err := strconv.ParseUint(s[2:], 16, 32)
		return uint32(n), err == nil
	}
	if s == "" || len(s)%2 != 0 {
		return 0, false
	}
	var mask uint32
	for i := 0; i < len(s); i += 2 {
		bit, ok := sddlRights[strings.ToUpper(s[i:i+2])]
		if !ok {
			return 0, false
		}
		mask |= bit
	}
	return mask, true
}

func flagSet(s string) string {
	if len(s)%2 != 0 {
		return "?" + s
	}
	var parts []string
	for i := 0; i < len(s); i += 2 {
		parts = append(parts, strings.ToUpper(s[i:i+2]))
	}
	sort.Strings(parts)
	return strings.Join(parts, "")
}

func (e winACE) inherited() bool { return strings.Contains(flagSet(e.flags), "ID") }

// same reports whether two entries say the same thing, however the system
// chose to print them.
func (e winACE) same(o winACE) bool {
	m, ok1 := sddlMask(e.rights)
	n, ok2 := sddlMask(o.rights)
	return ok1 && ok2 && m == n && strings.EqualFold(e.typ, o.typ) && flagSet(e.flags) == flagSet(o.flags) && sidName(e.sid) == sidName(o.sid)
}

// sidName is a SID as it is compared. The system prints OWNER RIGHTS by its
// two-letter name.
func sidName(sid string) string {
	if strings.EqualFold(sid, "OW") {
		return sidOwnerRights
	}
	return strings.ToUpper(sid)
}

func profileACE(typ, flags string, mask uint32, sid string) winACE {
	e := winACE{typ: typ, flags: flags, rights: fmt.Sprintf("0x%x", mask), sid: sid}
	e.text = "(" + e.typ + ";" + e.flags + ";" + e.rights + ";;;" + e.sid + ")"
	return e
}

// parseACE reads one entry with its brackets.
func parseACE(text string) (winACE, error) {
	if len(text) < 2 || text[0] != '(' || text[len(text)-1] != ')' {
		return winACE{}, fmt.Errorf("access-list entry %q", text)
	}
	f := strings.SplitN(text[1:len(text)-1], ";", 7)
	if len(f) < 6 {
		return winACE{}, fmt.Errorf("access-list entry %q", text)
	}
	return winACE{typ: f[0], flags: f[1], rights: f[2], sid: f[5], text: text}, nil
}

// parseWinDACL reads "D:flags(entry)(entry)...". A list with no access
// control at all, or text that is not a list, is an error: the agent does
// not write on what it cannot read back.
func parseWinDACL(sddl string) (winDACL, error) {
	sddl = strings.TrimSpace(sddl)
	if !strings.HasPrefix(sddl, "D:") {
		return winDACL{}, errors.New("the access list is not SDDL of a discretionary list")
	}
	rest := sddl[2:]
	open := strings.IndexByte(rest, '(')
	if open < 0 {
		open = len(rest)
	}
	d := winDACL{flags: rest[:open]}
	if strings.Contains(d.flags, "NO_ACCESS_CONTROL") || strings.ContainsAny(d.flags, ": ") {
		return winDACL{}, errors.New("the access list has no access control, or names more than a discretionary list")
	}
	rest = rest[open:]
	for rest != "" {
		if rest[0] != '(' {
			return winDACL{}, errors.New("the access list holds text after its entries")
		}
		depth, end := 0, -1
		for i := 0; i < len(rest) && end < 0; i++ {
			switch rest[i] {
			case '(':
				depth++
			case ')':
				if depth--; depth == 0 {
					end = i
				}
			}
		}
		if end < 0 {
			return winDACL{}, errors.New("the access list ends inside an entry")
		}
		e, err := parseACE(rest[:end+1])
		if err != nil {
			return winDACL{}, err
		}
		d.aces = append(d.aces, e)
		rest = rest[end+1:]
	}
	return d, nil
}

func (d winDACL) protected() bool { return strings.Contains(d.flags, "P") }

func (d winDACL) has(e winACE) bool {
	for _, have := range d.aces {
		if !have.inherited() && have.same(e) {
			return true
		}
	}
	return false
}

// explicit is the list as it is written: its own entries only.
func (d winDACL) explicit() string {
	var b strings.Builder
	b.WriteString("D:")
	if d.protected() {
		b.WriteString("P")
	}
	for _, e := range d.aces {
		if !e.inherited() {
			b.WriteString(e.text)
		}
	}
	return b.String()
}

// with adds the entries the list does not hold yet and returns the ones it
// added. A deny goes in front of every entry; an allow goes behind the
// list's own entries and in front of the inherited ones.
func (d winDACL) with(add []winACE) (winDACL, []winACE) {
	var denies, allows, added []winACE
	for _, e := range add {
		if d.has(e) {
			continue
		}
		added = append(added, e)
		if strings.EqualFold(e.typ, "D") {
			denies = append(denies, e)
		} else {
			allows = append(allows, e)
		}
	}
	out := winDACL{flags: d.flags, aces: append([]winACE(nil), denies...)}
	placed := false
	for _, e := range d.aces {
		if e.inherited() && !placed {
			out.aces, placed = append(out.aces, allows...), true
		}
		out.aces = append(out.aces, e)
	}
	if !placed {
		out.aces = append(out.aces, allows...)
	}
	return out, added
}

// without drops the list's own entries that say what drop says.
func (d winDACL) without(drop []winACE) (winDACL, int) {
	out := winDACL{flags: d.flags}
	n := 0
	for _, e := range d.aces {
		gone := false
		for _, o := range drop {
			gone = gone || !e.inherited() && e.same(o)
		}
		if gone {
			n++
			continue
		}
		out.aces = append(out.aces, e)
	}
	return out, n
}

// ---- the profile of one unit ------------------------------------------------

// winProfile is the pack's profile for one Windows unit.
type winProfile struct {
	Unit, Kind, Name, Profile string
	// SID is the unit's own account: the pool identity or the service SID.
	SID  string
	Root string
	Dirs []string
}

// winProfileFor returns the profile the pack assigns to a unit. ok is false
// when the pack assigns none.
func (a *Agent) winProfileFor(p *pack.Pack, unit string) (w winProfile, ok bool, err error) {
	ids := p.Site.Allowlists[egress.KeyProfile+unit]
	if len(ids) == 0 {
		return w, false, nil
	}
	if len(ids) != 1 {
		return w, false, fmt.Errorf("%s%s must name one profile", egress.KeyProfile, unit)
	}
	kind, name, mapped := a.holdTarget(p, unit)
	if !mapped || kind != holdPool && kind != holdService {
		return w, false, fmt.Errorf("the pack does not say whether %s is an application pool or a service", unit)
	}
	w = winProfile{Unit: unit, Kind: kind, Name: name, Profile: ids[0]}
	var prof *pack.Profile
	for i := range p.Rule.Profiles {
		if p.Rule.Profiles[i].ID == ids[0] {
			prof = &p.Rule.Profiles[i]
		}
	}
	if prof == nil {
		return w, false, fmt.Errorf("%s%s names profile %q, which is not in the rule part", egress.KeyProfile, unit, ids[0])
	}
	site, _ := a.site(siteUnits(p)[unit])
	if err := winDir(site.Root); err != nil {
		return w, false, fmt.Errorf("the site root of %s: %w", unit, err)
	}
	w.Root = site.Root
	seen := map[string]bool{}
	for _, d := range prof.WritableDirs {
		if err := winDir(d); err != nil {
			return w, false, err
		}
		for _, own := range a.ownDirs() {
			if pathInside(d, own) || pathInside(own, d) {
				return w, false, fmt.Errorf("directory %q holds, or is part of, a directory of the agent or of Windows; no profile makes it writable", d)
			}
		}
		if key := strings.ToLower(d); !seen[key] {
			seen[key] = true
			w.Dirs = append(w.Dirs, d)
		}
	}
	sort.Strings(w.Dirs)
	if kind == holdPool {
		w.SID, err = egress.PoolSID(name)
	} else {
		w.SID, err = ServiceSID(name)
	}
	return w, err == nil, err
}

// winEntry is one access-list entry on one path.
type winEntry struct {
	Path string `json:"path"`
	ACE  string `json:"ace"`
}

// entries is what the profile writes: per path, the entries in the order
// they are added. The owner-rights entry on the root and on each directory
// is inherited by what is below: the owner of a file there keeps the right
// to read its access list and loses the right to change it.
func (w winProfile) entries() []winEntry {
	owner := profileACE("A", "OICI", maskReadControl, sidOwnerRights).text
	out := []winEntry{
		{w.Root, profileACE("D", "OICI", maskDenyWrite, w.SID).text},
		{w.Root, owner},
	}
	for _, d := range w.Dirs {
		out = append(out,
			winEntry{d, profileACE("D", "OIIO", maskExecute, w.SID).text},
			winEntry{d, profileACE("A", "OICI", maskModify, w.SID).text},
			winEntry{d, owner})
	}
	return out
}

// byPath groups entries by path, in first-seen order.
func byPath(list []winEntry) (paths []string, aces map[string][]winACE) {
	aces = map[string][]winACE{}
	for _, e := range list {
		ace, err := parseACE(e.ACE)
		if err != nil {
			continue
		}
		if _, seen := aces[e.Path]; !seen {
			paths = append(paths, e.Path)
		}
		aces[e.Path] = append(aces[e.Path], ace)
	}
	return paths, aces
}

// winProfileRecord is what one applied profile changed, and what puts it
// back. A value is recorded before the change it describes is made.
type winProfileRecord struct {
	Unit    string `json:"unit"`
	Kind    string `json:"kind"`
	Name    string `json:"name"`
	Profile string `json:"profile"`
	// Identity is the pool's identity type before the profile changed it.
	Identity string `json:"identity,omitempty"`
	// SIDType is the service SID type before the profile changed it.
	SIDType string `json:"sid_type,omitempty"`
	// Privileges are the service's required privileges before the profile
	// changed them; PrivilegesSet says the profile changed them.
	Privileges    []string `json:"privileges,omitempty"`
	PrivilegesSet bool     `json:"privileges_set,omitempty"`
	// Entries are the access-list entries the profile added.
	Entries   []winEntry `json:"entries,omitempty"`
	AppliedAt time.Time  `json:"applied_at,omitzero"`
}

func loadWinProfiles(dir string) (map[string]*winProfileRecord, error) {
	recs := map[string]*winProfileRecord{}
	if _, err := readJSON(filepath.Join(dir, FileWinProfiles), &recs); err != nil {
		return nil, err
	}
	for unit, r := range recs {
		if r == nil {
			delete(recs, unit)
		}
	}
	return recs, nil
}

func saveWinProfiles(dir string, recs map[string]*winProfileRecord) error {
	return writeJSON(filepath.Join(dir, FileWinProfiles), recs)
}

// ---- what the host says -----------------------------------------------------

func poolIdentityArgv(appcmd, name string) []string {
	return []string{appcmd, "list", "apppool", name, "/text:processModel.identityType"}
}

func poolSetIdentityArgv(appcmd, name, identity string) []string {
	return []string{appcmd, "set", "apppool", "/apppool.name:" + name, "/processModel.identityType:" + identity}
}

// systemRoot is the Windows directory. The agent's environment is the
// service manager's; a value that is not a plain drive path is not used.
func systemRoot(e *Env) string {
	for _, name := range []string{"SystemRoot", "windir"} {
		if root := strings.TrimRight(e.getenv(name), `\`); winDir(root) == nil {
			return root
		}
	}
	return `C:\Windows`
}

// system32 is the full path of a program of Windows itself. The agent runs
// as LocalSystem and never leaves such a name to the search path.
func system32(e *Env, program string) string {
	return systemRoot(e) + `\System32\` + program
}

func serviceArgv(e *Env, verb, name string, more ...string) []string {
	return append([]string{system32(e, "sc.exe"), verb, name}, more...)
}

// scValue reads "KEY : value" lines of an sc.exe query. A value may go on
// over lines that begin with the colon alone.
func scValue(out, key string) (values []string, found bool) {
	in := false
	for _, line := range strings.Split(out, "\n") {
		text := strings.TrimSpace(line)
		switch {
		case strings.HasPrefix(text, key):
			_, v, ok := strings.Cut(text, ":")
			if !ok {
				continue
			}
			in, found = true, true
			if v = strings.TrimSpace(v); v != "" {
				values = append(values, v)
			}
		case in && strings.HasPrefix(text, ":"):
			if v := strings.TrimSpace(text[1:]); v != "" {
				values = append(values, v)
			}
		default:
			in = false
		}
	}
	return values, found
}

func (a *Agent) poolIdentity(ctx context.Context, name string) (string, error) {
	out, err := a.env.Output(ctx, poolIdentityArgv(a.appcmd(), name))
	id := strings.TrimSpace(out)
	if err != nil || id == "" || strings.ContainsAny(id, " \t\r\n") {
		return "", fmt.Errorf("the identity of application pool %s was not read", name)
	}
	return id, nil
}

func (a *Agent) serviceSIDType(ctx context.Context, name string) (string, error) {
	out, err := a.env.Output(ctx, serviceArgv(a.env, "qsidtype", name))
	v, found := scValue(out, "SERVICE_SID_TYPE")
	if err != nil || !found || len(v) != 1 || !sidTypes[strings.ToUpper(v[0])] {
		return "", fmt.Errorf("the SID type of service %s was not read", name)
	}
	return strings.ToUpper(v[0]), nil
}

func (a *Agent) servicePrivs(ctx context.Context, name string) ([]string, error) {
	out, err := a.env.Output(ctx, serviceArgv(a.env, "qprivs", name))
	v, found := scValue(out, "PRIVILEGES")
	if err != nil || !found {
		return nil, fmt.Errorf("the privileges of service %s were not read", name)
	}
	for _, p := range v {
		if !privilegeRE.MatchString(p) {
			return nil, fmt.Errorf("the privileges of service %s were not read", name)
		}
	}
	return v, nil
}

// boundedPrivs reports whether a service's required privileges are a
// non-empty part of the fixed list. An empty list means the service takes
// every privilege of its account.
func boundedPrivs(have []string) bool {
	for _, p := range have {
		if !inList(servicePrivileges, p) {
			return false
		}
	}
	return len(have) > 0
}

// ---- apply, confirm, undo ---------------------------------------------------

// applyWinProfile applies the pack's profile to a held unit. k, when not
// nil, records the commands in the hold's case.
func (a *Agent) applyWinProfile(ctx context.Context, k *containment, p *pack.Pack, unit string) error {
	w, ok, err := a.winProfileFor(p, unit)
	if err != nil || !ok {
		return err
	}
	if a.env.OpenACL == nil {
		return errors.New("access lists cannot be written on this platform")
	}
	recs, err := loadWinProfiles(a.dir)
	if err != nil {
		return err
	}
	rec := recs[unit]
	if rec == nil || rec.Kind != w.Kind || rec.Name != w.Name {
		if rec != nil {
			return fmt.Errorf("%s holds a profile record of another unit kind; it is taken back first", unit)
		}
		rec = &winProfileRecord{Unit: unit, Kind: w.Kind, Name: w.Name}
		recs[unit] = rec
	}
	rec.Profile, rec.AppliedAt = w.Profile, a.env.Now().UTC()
	run := func(argv []string) error {
		// The previous value is on disk before the change is made.
		if err := saveWinProfiles(a.dir, recs); err != nil {
			return err
		}
		if k != nil {
			return a.runRecorded(ctx, k, cmdList(argv))
		}
		return a.run(ctx, cmdList(argv))
	}
	paths, want := byPath(w.entries())
	// Every directory is opened and checked before the first list is
	// written: a profile with a linked path changes no access list at all.
	// The handles stay open, so each list is written on the directory that
	// was checked, whatever its name points at by then.
	open := map[string]ACLHandle{}
	defer func() {
		for _, h := range open {
			h.Close()
		}
	}()
	for _, path := range paths {
		h, err := a.env.OpenACL(path, true)
		if err != nil {
			return fmt.Errorf("access list of %s: %w", path, err)
		}
		open[path] = h
	}
	switch w.Kind {
	case holdPool:
		identity, err := a.poolIdentity(ctx, w.Name)
		switch {
		case err != nil:
			return err
		case identity == poolOwnIdentity:
		case builtinIdentities[identity]:
			if rec.Identity == "" {
				rec.Identity = identity
			}
			if err := run(poolSetIdentityArgv(a.appcmd(), w.Name, poolOwnIdentity)); err != nil {
				return err
			}
		default:
			return fmt.Errorf("application pool %s runs as a named account; the agent cannot put that back and leaves it", w.Name)
		}
	case holdService:
		sidType, err := a.serviceSIDType(ctx, w.Name)
		if err != nil {
			return err
		}
		privs, err := a.servicePrivs(ctx, w.Name)
		if err != nil {
			return err
		}
		if sidType != sidRestricted {
			if rec.SIDType == "" {
				rec.SIDType = sidType
			}
			if err := run(serviceArgv(a.env, "sidtype", w.Name, "restricted")); err != nil {
				return err
			}
		}
		if !boundedPrivs(privs) {
			if !rec.PrivilegesSet {
				rec.Privileges, rec.PrivilegesSet = privs, true
			}
			if err := run(serviceArgv(a.env, "privs", w.Name, strings.Join(servicePrivileges, "/"))); err != nil {
				return err
			}
		}
	}
	for _, path := range paths {
		h := open[path]
		sddl, err := h.DACL()
		if err != nil {
			return fmt.Errorf("access list of %s: %w", path, err)
		}
		d, err := parseWinDACL(sddl)
		if err != nil {
			return fmt.Errorf("access list of %s: %w", path, err)
		}
		next, added := d.with(want[path])
		if len(added) == 0 {
			continue
		}
		for _, e := range added {
			rec.Entries = append(rec.Entries, winEntry{path, e.text})
		}
		if err := saveWinProfiles(a.dir, recs); err != nil {
			return err
		}
		if err := h.SetDACL(next.explicit(), next.protected()); err != nil {
			return fmt.Errorf("access list of %s: %w", path, err)
		}
		if k != nil {
			k.Commands = append(k.Commands, "access list of "+path+": "+strconv.Itoa(len(added))+" entries added for "+w.SID)
		}
	}
	a.dirty = true
	return saveWinProfiles(a.dir, recs)
}

// readACL reads the access list of one directory on a handle.
func readACL(e *Env, path string) (winDACL, error) {
	h, err := e.OpenACL(path, false)
	if err != nil {
		return winDACL{}, err
	}
	defer h.Close()
	sddl, err := h.DACL()
	if err != nil {
		return winDACL{}, err
	}
	return parseWinDACL(sddl)
}

// winProfileConfirmed is the check behind permissions_applied on Windows. It
// reads the host again and returns nil only when the unit's identity or
// rights are the profile's and every entry of the profile is on its path.
func (a *Agent) winProfileConfirmed(ctx context.Context, p *pack.Pack, unit string) error {
	w, ok, err := a.winProfileFor(p, unit)
	if err != nil {
		return err
	}
	if !ok {
		return errors.New("the pack gives this unit no profile")
	}
	if a.env.OpenACL == nil {
		return errors.New("access lists cannot be read on this platform")
	}
	switch w.Kind {
	case holdPool:
		identity, err := a.poolIdentity(ctx, w.Name)
		if err != nil {
			return err
		}
		if identity != poolOwnIdentity {
			return fmt.Errorf("application pool %s runs as %s", w.Name, identity)
		}
	case holdService:
		sidType, err := a.serviceSIDType(ctx, w.Name)
		if err != nil {
			return err
		}
		privs, err := a.servicePrivs(ctx, w.Name)
		if err != nil {
			return err
		}
		if sidType != sidRestricted || !boundedPrivs(privs) {
			return fmt.Errorf("service %s does not hold the profile's rights", w.Name)
		}
	}
	paths, want := byPath(w.entries())
	for _, path := range paths {
		d, err := readACL(a.env, path)
		if err != nil {
			return fmt.Errorf("access list of %s: %w", path, err)
		}
		for _, e := range want[path] {
			if !d.has(e) {
				return fmt.Errorf("the access list of %s does not hold the profile's entry", path)
			}
		}
	}
	return nil
}

// dropEntries removes recorded entries from their paths and returns the
// ones that are still there because a path could not be read or written.
func dropEntries(e *Env, list []winEntry) (left []winEntry, err error) {
	paths, drop := byPath(list)
	for _, path := range paths {
		keep := func(cause error) {
			for _, ace := range drop[path] {
				left = append(left, winEntry{path, ace.text})
			}
			err = errors.Join(err, fmt.Errorf("access list of %s: %w", path, cause))
		}
		h, rerr := e.OpenACL(path, true)
		if errors.Is(rerr, fs.ErrNotExist) {
			// The directory is gone, and its access list with it.
			continue
		}
		if rerr != nil {
			// A path that is a link by now is kept in the record: the
			// entry is not taken off whatever the link points at.
			keep(rerr)
			continue
		}
		sddl, rerr := h.DACL()
		if rerr != nil {
			h.Close()
			keep(rerr)
			continue
		}
		d, perr := parseWinDACL(sddl)
		if perr != nil {
			h.Close()
			keep(perr)
			continue
		}
		if next, n := d.without(drop[path]); n > 0 {
			if werr := h.SetDACL(next.explicit(), next.protected()); werr != nil {
				keep(werr)
			}
		}
		h.Close()
	}
	return left, err
}

// undoCommands put back the identity, SID type and privileges a record
// holds.
func undoCommands(e *Env, appcmd string, rec *winProfileRecord) []attach.Command {
	var cmds []attach.Command
	if rec.Kind == holdService && rec.PrivilegesSet {
		if len(rec.Privileges) > 0 {
			cmds = append(cmds, attach.Command{Argv: serviceArgv(e, "privs", rec.Name, strings.Join(rec.Privileges, "/"))})
		} else {
			// The service had no list of its own: the value is removed and
			// the service takes its account's privileges again.
			cmds = append(cmds, attach.Command{Argv: []string{system32(e, "reg.exe"), "delete",
				`HKLM\SYSTEM\CurrentControlSet\Services\` + rec.Name, "/v", "RequiredPrivileges", "/f"}})
		}
	}
	if rec.Kind == holdService && sidTypes[rec.SIDType] {
		cmds = append(cmds, attach.Command{Argv: serviceArgv(e, "sidtype", rec.Name, strings.ToLower(rec.SIDType))})
	}
	if rec.Kind == holdPool && builtinIdentities[rec.Identity] {
		cmds = append(cmds, attach.Command{Argv: poolSetIdentityArgv(appcmd, rec.Name, rec.Identity)})
	}
	return cmds
}

// undoWinProfile takes one applied profile back: the entries it added are
// removed and the recorded identity or rights are set again. What could not
// be put back stays in the record.
func undoWinProfile(ctx context.Context, e *Env, appcmd string, rec *winProfileRecord) (done bool, err error) {
	if e.OpenACL == nil {
		return false, errors.New("access lists cannot be written on this platform")
	}
	if !windowsNameRE.MatchString(rec.Name) || rec.Kind != holdPool && rec.Kind != holdService {
		return false, fmt.Errorf("the profile record of %s names no unit the agent knows", rec.Unit)
	}
	rec.Entries, err = dropEntries(e, rec.Entries)
	for _, c := range undoCommands(e, appcmd, rec) {
		if rerr := e.Runner.Run(ctx, c); rerr != nil {
			return false, errors.Join(err, fmt.Errorf("%s: %w", c.Argv[0], rerr))
		}
	}
	rec.Identity, rec.SIDType, rec.Privileges, rec.PrivilegesSet = "", "", nil, false
	return len(rec.Entries) == 0, err
}

// dropWinProfiles runs when a pack takes force. A profile the pack no longer
// assigns to its unit is taken back, and an entry on a directory the profile
// no longer names is removed.
func (a *Agent) dropWinProfiles(ctx context.Context, now time.Time) {
	p := a.store.Current()
	if p == nil || a.env.GOOS != "windows" {
		return
	}
	recs, err := loadWinProfiles(a.dir)
	if err != nil || len(recs) == 0 {
		return
	}
	units := make([]string, 0, len(recs))
	for unit := range recs {
		units = append(units, unit)
	}
	sort.Strings(units)
	for _, unit := range units {
		rec := recs[unit]
		w, ok, werr := a.winProfileFor(p, unit)
		if werr == nil && ok && w.Kind == rec.Kind && w.Name == rec.Name {
			if a.env.OpenACL == nil {
				continue
			}
			var stale, kept []winEntry
			_, want := byPath(w.entries())
			for _, e := range rec.Entries {
				ace, perr := parseACE(e.ACE)
				current := false
				for _, o := range want[e.Path] {
					current = current || perr == nil && ace.same(o)
				}
				if current {
					kept = append(kept, e)
				} else {
					stale = append(stale, e)
				}
			}
			left, derr := dropEntries(a.env, stale)
			if derr != nil {
				a.logf("unit %s: entries of a directory the profile no longer names were not removed: %v", unit, derr)
			}
			rec.Entries = append(kept, left...)
			continue
		}
		done, uerr := undoWinProfile(ctx, a.env, a.appcmd(), rec)
		if uerr != nil {
			a.logf("unit %s: permission profile not taken back: %v", unit, uerr)
			a.needsHelp("profile-undo:"+strconv.FormatUint(p.Sequence, 10)+":"+unit, RuleShell, unit,
				"The pack no longer gives this unit a permission profile, but the profile the agent applied could not be taken back completely. \"agent profiles -remove\" tries again.", now)
		}
		if done {
			delete(recs, unit)
			a.logf("unit %s: permission profile %s taken back", unit, rec.Profile)
		}
	}
	if err := saveWinProfiles(a.dir, recs); err != nil {
		a.logf("profile record not saved: %v", err)
	}
}

// RemoveWinProfiles takes back every permission profile the agent applied on
// this Windows host: "agent profiles -remove", which the uninstall script
// runs. It returns the units it put back.
func RemoveWinProfiles(ctx context.Context, dir string, env *Env) ([]string, error) {
	recs, err := loadWinProfiles(dir)
	if err != nil || len(recs) == 0 {
		return nil, err
	}
	appcmd := appcmdPath(env)
	var units, removed []string
	for unit := range recs {
		units = append(units, unit)
	}
	sort.Strings(units)
	for _, unit := range units {
		done, uerr := undoWinProfile(ctx, env, appcmd, recs[unit])
		if uerr != nil {
			err = errors.Join(err, fmt.Errorf("%s: %w", unit, uerr))
		}
		if done {
			delete(recs, unit)
			removed = append(removed, unit)
		}
	}
	if serr := saveWinProfiles(dir, recs); serr != nil {
		err = errors.Join(err, serr)
	}
	return removed, err
}
