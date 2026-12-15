package agent

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"time"

	"web-edge-agent/internal/attach"
	cases "web-edge-agent/internal/case"
	"web-edge-agent/internal/egress"
	"web-edge-agent/internal/pack"
	"web-edge-agent/internal/sitefs"
)

// ---- block_ip commands ------------------------------------------------------

const (
	// BlockTable is the nftables table of block_ip. It is the agent's own:
	// the attachment and the egress deny each have theirs, and loading one
	// never clears another.
	BlockTable = "wea_block"
	nft        = "nft"
	netsh      = "netsh.exe"
)

// BlockRuleset is the text that makes sure the block table is there. It
// declares the table, one set of "address . port" per family with a
// per-element timeout, and one chain that drops what the sets hold before
// the redirect of the attachment sees it. Loading it again keeps the
// elements: only the chain's two rules are written again.
func BlockRuleset() string {
	var b strings.Builder
	fmt.Fprintf(&b, "table inet %s {\n", BlockTable)
	b.WriteString("\tset v4 {\n\t\ttype ipv4_addr . inet_service\n\t\tflags timeout\n\t\tsize 65535\n\t}\n")
	b.WriteString("\tset v6 {\n\t\ttype ipv6_addr . inet_service\n\t\tflags timeout\n\t\tsize 65535\n\t}\n")
	b.WriteString("\tchain prerouting {\n\t\ttype filter hook prerouting priority -160; policy accept;\n\t}\n")
	b.WriteString("}\n")
	fmt.Fprintf(&b, "flush chain inet %s prerouting\n", BlockTable)
	fmt.Fprintf(&b, "add rule inet %s prerouting ip saddr . tcp dport @v4 counter drop\n", BlockTable)
	fmt.Fprintf(&b, "add rule inet %s prerouting ip6 saddr . tcp dport @v6 counter drop\n", BlockTable)
	return b.String()
}

func blockSet(addr netip.Addr) string {
	if addr.Is4() {
		return "v4"
	}
	return "v6"
}

func firewallRuleName(addr netip.Addr, port uint16) string {
	return "wea-block-" + strconv.Itoa(int(port)) + "-" + addr.String()
}

// BlockCommands drop addr on one web port for length. Linux: one element
// with its own timeout in the agent's set. Windows: one inbound firewall
// rule; the agent removes it when the time is up. The address and the port
// are typed values, each its own argument.
func BlockCommands(goos string, addr netip.Addr, port uint16, length time.Duration) []attach.Command {
	p := strconv.Itoa(int(port))
	switch goos {
	case "linux":
		seconds := strconv.Itoa(int(max(length/time.Second, 1))) + "s"
		return []attach.Command{
			{Argv: []string{nft, "-f", "-"}, Stdin: BlockRuleset()},
			{Argv: []string{nft, "add", "element", "inet", BlockTable, blockSet(addr), "{", addr.String(), ".", p, "timeout", seconds, "}"}},
		}
	case "windows":
		name := firewallRuleName(addr, port)
		return []attach.Command{
			{Argv: []string{netsh, "advfirewall", "firewall", "delete", "rule", "name=" + name}, MayFail: true},
			{Argv: []string{netsh, "advfirewall", "firewall", "add", "rule", "name=" + name, "dir=in", "action=block",
				"protocol=TCP", "localport=" + p, "remoteip=" + addr.String()}},
		}
	}
	return nil
}

// UnblockCommands lift that block and nothing else.
func UnblockCommands(goos string, addr netip.Addr, port uint16) []attach.Command {
	switch goos {
	case "linux":
		// The element may have timed out already.
		return []attach.Command{{Argv: []string{nft, "delete", "element", "inet", BlockTable, blockSet(addr),
			"{", addr.String(), ".", strconv.Itoa(int(port)), "}"}, MayFail: true}}
	case "windows":
		return []attach.Command{{Argv: []string{netsh, "advfirewall", "firewall", "delete", "rule", "name=" + firewallRuleName(addr, port)}}}
	}
	return nil
}

// BlockRemoveCommands remove every block_ip the agent has in force and
// nothing else: on Linux the agent's block table, on Windows the firewall
// rule of each block the cases file in dir records. Uninstall runs them.
func BlockRemoveCommands(goos, dir string) ([]attach.Command, error) {
	switch goos {
	case "linux":
		return []attach.Command{{Argv: []string{nft, "-f", "-"},
			Stdin: fmt.Sprintf("table inet %s\ndelete table inet %s\n", BlockTable, BlockTable)}}, nil
	case "windows":
		st := &savedState{}
		if _, err := readJSON(filepath.Join(dir, FileCases), st); err != nil {
			return nil, err
		}
		var keys []string
		for key := range st.Blocks {
			keys = append(keys, key)
		}
		sort.Strings(keys)
		var cmds []attach.Command
		for _, key := range keys {
			b := st.Blocks[key]
			if addr, err := netip.ParseAddr(b.Addr); err == nil {
				for _, c := range UnblockCommands(goos, addr, b.Port) {
					c.MayFail = true
					cmds = append(cmds, c)
				}
			}
		}
		return cmds, nil
	}
	return nil, nil
}

// ---- quarantine -------------------------------------------------------------

func within(root, path string) bool {
	rel, err := filepath.Rel(root, path)
	return err == nil && rel != "." && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) && !filepath.IsAbs(rel)
}

// swapHook runs in tests between the checks made by name and the use of
// the path, where the site's account can swap what the name leads to.
var swapHook func(stage, path string)

func swap(stage, path string) {
	if swapHook != nil {
		swapHook(stage, path)
	}
}

// siteDir is one directory of a site, reached without leaving the site
// root and held open: in is the directory as an os.Root for its entries,
// dir the same directory as a descriptor for a rename.
type siteDir struct {
	in  *os.Root
	dir *os.File
}

func (d *siteDir) Close() {
	d.dir.Close()
	d.in.Close()
}

// openSiteDir opens the directory that holds path, which is under root. A
// link on the way that leaves the root is refused by the open itself, so
// there is no window between a check and the use.
func openSiteDir(root, path string) (*siteDir, string, error) {
	rel, err := sitefs.Rel(root, path)
	if err != nil || rel == "." {
		return nil, "", sitefs.ErrOutside
	}
	r, err := os.OpenRoot(root)
	if err != nil {
		return nil, "", err
	}
	defer r.Close()
	in, err := r.OpenRoot(filepath.Dir(rel))
	if err != nil {
		return nil, "", err
	}
	dir, err := in.Open(".")
	if err != nil {
		in.Close()
		return nil, "", err
	}
	return &siteDir{in: in, dir: dir}, filepath.Base(rel), nil
}

// regularIn opens the regular file name of an open directory, as
// sitefs.In does: without waiting and without following a link.
func regularIn(in *os.Root, name string) (*os.File, os.FileInfo, error) {
	f, info, err := sitefs.In(in, name, os.O_RDONLY)
	if err != nil {
		return nil, nil, err
	}
	if !info.Mode().IsRegular() {
		f.Close()
		return nil, nil, errors.New("not a regular file")
	}
	return f, info, nil
}

func hashFrom(r io.Reader) (string, int64, error) {
	h := sha256.New()
	n, err := io.Copy(h, r)
	if err != nil {
		return "", 0, err
	}
	return hex.EncodeToString(h.Sum(nil)), n, nil
}

// hashPath hashes a file by name. It is for files of the agent's own
// directories and for files the operator named, never for a path under a
// site (hashSite).
func hashPath(path string) (string, int64, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", 0, err
	}
	defer f.Close()
	return hashFrom(f)
}

// hashSite hashes the regular file at path under a site root, by handle.
func hashSite(root, path string) (string, int64, error) {
	f, info, err := sitefs.Open(root, path, os.O_RDONLY)
	if err != nil {
		return "", 0, err
	}
	defer f.Close()
	if !info.Mode().IsRegular() {
		return "", 0, errors.New("not a regular file")
	}
	return hashFrom(f)
}

// maxHashed bounds the read of a site file that is hashed for a release.
// A page or a script is far smaller; a longer file is not the one the
// operator published a hash for.
var maxHashed int64 = 64 << 20

// hashRelease hashes a file a code_fixed release names, as hashNamed opens
// it: a regular file only (a FIFO or a device in its place is opened
// without waiting and refused), and no more than maxHashed bytes of it.
func hashRelease(root, path string) (string, error) {
	if _, err := sitefs.Rel(root, path); err != nil {
		root = ""
	}
	f, info, err := sitefs.Open(root, path, os.O_RDONLY)
	if err != nil {
		return "", err
	}
	defer f.Close()
	if !info.Mode().IsRegular() {
		return "", errors.New("not a regular file")
	}
	if info.Size() > maxHashed {
		return "", errors.New("file too large")
	}
	sum, n, err := hashFrom(io.LimitReader(f, maxHashed+1))
	if err != nil {
		return "", err
	}
	if n > maxHashed {
		return "", errors.New("file too large")
	}
	return sum, nil
}

// hashNamed hashes a file a posture plan names: through the site root when
// it is under it, and otherwise (a server file the operator named) without
// following a link in its place. Neither open waits on a FIFO.
func hashNamed(root, path string) (string, int64, error) {
	if _, err := sitefs.Rel(root, path); err != nil {
		root = ""
	}
	f, info, err := sitefs.Open(root, path, os.O_RDONLY)
	if err != nil {
		return "", 0, err
	}
	defer f.Close()
	if !info.Mode().IsRegular() {
		return "", 0, errors.New("not a regular file")
	}
	return hashFrom(f)
}

// moveEntry is renameAt. A test replaces it to stand for a quarantine
// directory on another file system.
var moveEntry = renameAt

// holdQuarantined is holdFile. A test, which does not run as root, replaces
// it to see the call.
var holdQuarantined = holdFile

// copyTo writes everything in to out, flushes it to disk and closes out.
func copyTo(out *os.File, in io.Reader) error {
	_, err := io.Copy(out, in)
	if err == nil {
		err = out.Sync()
	}
	if cerr := out.Close(); err == nil {
		err = cerr
	}
	return err
}

// quarantineDir makes sure the quarantine directory is there and only root
// can enter it, and opens it.
func quarantineDir(dir string) (*os.File, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		return nil, err
	}
	return os.Open(dir)
}

// quarantineFile moves one regular file below root into dir, which only
// root can enter, under a name the agent chose. In there it cannot be
// served or executed. The record holds what restore needs to put it back
// byte for byte: its hash, and its original path, mode and owner.
//
// The site's account can write below root, so nothing here trusts a name
// twice. The file's directory is opened through the site root, which
// refuses a link out of the site; the file is opened in that directory and
// looked at on the descriptor; the rename names the two directories by
// their descriptors. What arrived is looked at again where the site's
// account cannot change it, and it must be the file that was opened.
func quarantineFile(dir, root, path string, id uint64) (*containment, error) {
	path = filepath.Clean(path)
	if !filepath.IsAbs(path) || !within(root, path) {
		return nil, errors.New("the file is not under the site")
	}
	swap("quarantine", path)
	site, name, err := openSiteDir(root, path)
	if err != nil {
		return nil, fmt.Errorf("the file is not under the site: %w", err)
	}
	defer site.Close()
	// opened says which file it was. Where an open file can be renamed
	// (not Windows) the descriptor stays open until the end: a file that is
	// still open keeps its inode, so a file put in its place cannot get the
	// same inode number and pass os.SameFile (ext4 reuses a freed inode at
	// once; CI finding 2026-12-07).
	f, opened, err := regularIn(site.in, name)
	if err != nil {
		return nil, err
	}
	if runtime.GOOS == "windows" {
		f.Close()
	} else {
		defer f.Close()
	}
	qdir, err := quarantineDir(dir)
	if err != nil {
		return nil, err
	}
	defer qdir.Close()
	k := &containment{Path: path, Stored: "case-" + strconv.FormatUint(id, 10) + ".bin"}
	target := filepath.Join(dir, k.Stored)
	if _, err := os.Lstat(target); err == nil {
		return nil, fmt.Errorf("%s already exists", target)
	}
	swap("quarantine-move", path)
	copied := false
	if err := moveEntry(site.dir, name, qdir, k.Stored); err != nil {
		// Another file system: the bytes are copied from the file that
		// was checked, and its name is removed at the end, only while it
		// still leads to that file.
		if err := copyAside(site, name, opened, target); err != nil {
			return nil, err
		}
		copied = true
	}
	held := false
	back := func(err error) (*containment, error) {
		if copied {
			// The original could not be removed or the copy is not good:
			// the copy goes, the original was not touched.
			os.Remove(target)
			return nil, err
		}
		if held {
			// It goes back as it came: its owner and mode first, while
			// it is still where the site's account cannot reach it.
			if rerr := releaseHeld(target, k); rerr != nil {
				return nil, fmt.Errorf("%w (and its owner could not be put back, so it stays in quarantine: %v)", err, rerr)
			}
			os.Chmod(target, os.FileMode(k.Mode))
		}
		if rerr := moveEntry(qdir, k.Stored, site.dir, name); rerr != nil {
			err = fmt.Errorf("%w (and it could not be put back: %v)", err, rerr)
		}
		return nil, err
	}
	moved, err := os.Lstat(target)
	if err != nil {
		return back(err)
	}
	if !moved.Mode().IsRegular() || (!copied && !os.SameFile(opened, moved)) {
		return back(errors.New("not a regular file"))
	}
	k.Mode = uint32(opened.Mode().Perm())
	k.UID, k.GID = fileOwner(opened)
	// The held file is the agent's: the site's account keeps no owner's
	// rights over it (it could otherwise reach it through another link to
	// the same file, change its mode or, on Windows, its access list). The
	// owner it had is in the record and comes back on restore.
	held = true
	if k.SD, err = holdQuarantined(target); err != nil {
		return back(err)
	}
	if err := os.Chmod(target, 0o600); err != nil {
		return back(err)
	}
	if k.SHA256, k.Size, err = hashPath(target); err != nil {
		return back(err)
	}
	if copied {
		if err := removeSame(site, name, opened); err != nil {
			return back(err)
		}
	}
	return k, nil
}

// copyAside copies name of a site directory to target, which must not
// exist. The file is opened again by handle and must be the one that was
// checked.
func copyAside(site *siteDir, name string, opened os.FileInfo, target string) error {
	in, info, err := regularIn(site.in, name)
	if err != nil {
		return err
	}
	defer in.Close()
	if !os.SameFile(opened, info) {
		return errors.New("the file changed while it was moved")
	}
	out, err := os.OpenFile(target, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	if err := copyTo(out, in); err != nil {
		os.Remove(target)
		return err
	}
	return nil
}

// removeSame removes name from its site directory when it still is the
// file that was opened.
func removeSame(site *siteDir, name string, opened os.FileInfo) error {
	now, err := site.in.Lstat(name)
	if err != nil {
		return err
	}
	if !os.SameFile(opened, now) {
		return errors.New("the file changed while it was moved")
	}
	return site.in.Remove(name)
}

// restoreFile puts a quarantined file back where it was, with the mode and
// owner it had, and checks the bytes against the recorded hash before and
// after. It does not replace a file that is at the original path now.
//
// The mode and the owner are set while the file is still in the quarantine
// directory, where the site's account cannot swap it: once it is back
// under the site nothing is changed by name any more. The move names the
// directories by their descriptors, and the check afterwards reads the
// descriptor of the file that was moved.
func restoreFile(dir, root string, k *containment) error {
	if k == nil || k.Stored == "" || filepath.Base(k.Stored) != k.Stored {
		return errors.New("the case names no quarantined file")
	}
	stored := filepath.Join(dir, k.Stored)
	held, err := os.Lstat(stored)
	if err != nil {
		return err
	}
	if !held.Mode().IsRegular() {
		return errors.New("the quarantined file is not a regular file")
	}
	if sum, _, err := hashPath(stored); err != nil {
		return err
	} else if sum != k.SHA256 {
		return errors.New("the quarantined file no longer has the recorded hash")
	}
	if !within(root, k.Path) {
		return errors.New("the original directory is no longer under the site")
	}
	swap("restore", k.Path)
	site, name, err := openSiteDir(root, k.Path)
	if err != nil {
		return fmt.Errorf("the original directory is no longer under the site: %w", err)
	}
	defer site.Close()
	if _, err := site.in.Lstat(name); err == nil {
		return fmt.Errorf("%s already exists", k.Path)
	}
	qdir, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer qdir.Close()
	// Owner first: a change of owner clears setuid and setgid.
	if err := releaseHeld(stored, k); err != nil {
		return err
	}
	// rehold makes the stored file the agent's again when it stays.
	rehold := func() {
		os.Chmod(stored, 0o600)
		holdQuarantined(stored)
	}
	if err := os.Chmod(stored, os.FileMode(k.Mode)); err != nil {
		rehold()
		return err
	}
	swap("restore-move", k.Path)
	// The move never replaces an entry: a file put at the original path
	// since the look above makes it fail, and the copy below fails the
	// same way.
	if err := moveEntry(qdir, k.Stored, site.dir, name); err != nil {
		rehold()
		if _, lerr := site.in.Lstat(name); lerr == nil {
			return fmt.Errorf("%s already exists", k.Path)
		}
		// Another file system: a new file is made in the site directory,
		// never over an entry that is there, and filled from the stored one.
		if err := copyBack(stored, site, name, k); err != nil {
			return err
		}
		if err := os.Remove(stored); err != nil {
			return err
		}
	}
	swap("restored", k.Path)
	f, _, err := regularIn(site.in, name)
	if err != nil {
		return fmt.Errorf("the restored file was replaced: %w", err)
	}
	defer f.Close()
	if sum, _, err := hashFrom(f); err != nil {
		return err
	} else if sum != k.SHA256 {
		return errors.New("the restored file does not have the recorded hash")
	}
	return nil
}

// copyBack makes name in the site directory from the stored file, with the
// recorded owner and mode set on the descriptor of the new file.
func copyBack(stored string, site *siteDir, name string, k *containment) error {
	in, err := os.Open(stored)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := site.in.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	made, err := out.Stat()
	if err == nil {
		err = ownHandle(out, k.UID, k.GID)
	}
	if err == nil {
		err = out.Chmod(os.FileMode(k.Mode))
	}
	if err != nil {
		out.Close()
	} else {
		err = copyTo(out, in)
	}
	if err != nil && made != nil {
		if now, lerr := site.in.Lstat(name); lerr == nil && os.SameFile(made, now) {
			site.in.Remove(name)
		}
	}
	return err
}

// siteOfPath returns the configured site whose root holds path.
func (a *Agent) siteOfPath(path string) (Site, bool) {
	for _, s := range a.cfg.Sites {
		if s.Root != "" && within(s.Root, path) {
			return s, true
		}
	}
	return Site{}, false
}

// quarantine moves the file a signal names aside.
func (a *Agent) quarantine(s Signal, now time.Time) {
	site, ok := a.siteOfPath(filepath.Clean(s.Path))
	if !ok {
		return
	}
	c, err := a.book.Open(cases.Spec{Rule: s.Rule, Unit: site.Name, Action: cases.Quarantine, State: cases.Containing,
		Reason: "The pack arms quarantine for this rule. The file was moved aside and cannot be served or executed."}, now)
	if err != nil {
		a.logf("quarantine case not opened: %v", err)
		return
	}
	x := a.extra(c.ID)
	x.Site = site.Name
	k, err := quarantineFile(filepath.Join(a.dir, DirQuarantine), site.Root, s.Path, c.ID)
	if err != nil {
		a.failed(c, err, now)
		return
	}
	x.Contain = k
	if _, err := a.book.Move(c.ID, cases.Contained, cases.CauseActionSucceeded, now); err != nil {
		a.logf("case %d: %v", c.ID, err)
	}
}

// restore is the operator button that puts a quarantined file back.
func (a *Agent) restore(c cases.Case, now time.Time) error {
	x := a.extra(c.ID)
	site, ok := a.site(x.Site)
	if !ok || site.Root == "" {
		return fmt.Errorf("site %q of the case is not in the configuration", x.Site)
	}
	if err := restoreFile(filepath.Join(a.dir, DirQuarantine), site.Root, x.Contain); err != nil {
		return err
	}
	x.Contain.Restored = true
	_, err := a.book.Move(c.ID, cases.Resolved, cases.CauseOperatorAcknowledged, now)
	return err
}

// ---- kill_child -------------------------------------------------------------

var (
	errGone      = errors.New("the process is gone")
	errUnmapped  = errors.New("the owner is not a unit of the unit map")
	errProtected = errors.New("the process is the unit's main process, or the agent")
)

// psArgv lists every process with its parent and its control group. The
// control group is the last column, so it is not cut short.
var psArgv = []string{"ps", "-e", "-o", "pid=,ppid=,cgroup="}

type procRow struct {
	ppid int
	unit string
}

// unitOfCgroup returns the service unit a control-group column names: the
// first path part that is a service unit name. Below it, a unit that
// manages its own control groups can make one with any name, another
// unit's included.
func unitOfCgroup(field string) string {
	for _, item := range strings.Split(field, ",") {
		path := item[strings.LastIndexByte(item, ':')+1:]
		for _, part := range strings.Split(path, "/") {
			if unitRE.MatchString(part) {
				return part
			}
		}
	}
	return ""
}

func parsePS(out string) map[int]procRow {
	rows := map[int]procRow{}
	for _, line := range strings.Split(out, "\n") {
		f := strings.Fields(line)
		if len(f) < 2 {
			continue
		}
		pid, err1 := strconv.Atoi(f[0])
		ppid, err2 := strconv.Atoi(f[1])
		if err1 != nil || err2 != nil || pid <= 0 {
			continue
		}
		row := procRow{ppid: ppid}
		if len(f) >= 3 {
			row.unit = unitOfCgroup(f[2])
		}
		rows[pid] = row
	}
	return rows
}

func (a *Agent) processes(ctx context.Context) (map[int]procRow, error) {
	out, err := a.env.Output(ctx, psArgv)
	if err != nil {
		return nil, err
	}
	return parsePS(out), nil
}

// killPlan returns the process tree to kill for one child: the child the
// feed named and everything it started, as the operating system lists them
// now. The child must be alive in a unit of the unit map. The plan never
// holds the unit's main process, process 1, the agent or an ancestor of the
// agent, and never a process of the agent's or the front door's units.
func (a *Agent) killPlan(ctx context.Context, p *pack.Pack, unit string, pid int) ([]int, error) {
	rows, err := a.processes(ctx)
	if err != nil {
		return nil, err
	}
	row, ok := rows[pid]
	if !ok || row.unit == "" || unit != "" && row.unit != unit {
		return nil, errGone
	}
	if _, mapped := siteUnits(p)[row.unit]; !mapped {
		return nil, errUnmapped
	}
	out, err := a.env.Output(ctx, []string{"systemctl", "show", row.unit, "-p", "MainPID", "--value"})
	main, perr := strconv.Atoi(strings.TrimSpace(out))
	if err != nil || perr != nil || main <= 1 {
		return nil, errUnmapped
	}
	never := map[int]bool{0: true, 1: true, main: true}
	for at, steps := a.env.pid(), 0; at > 1 && steps < 64; steps++ {
		never[at] = true
		at = rows[at].ppid
	}
	children := map[int][]int{}
	for child, r := range rows {
		children[r.ppid] = append(children[r.ppid], child)
	}
	var tree []int
	seen := map[int]bool{}
	for queue := []int{pid}; len(queue) > 0; queue = queue[1:] {
		at := queue[0]
		if seen[at] {
			continue
		}
		seen[at] = true
		if never[at] || protectedUnit(rows[at].unit) {
			return nil, errProtected
		}
		tree = append(tree, at)
		next := children[at]
		sortInts(next)
		queue = append(queue, next...)
	}
	return tree, nil
}

func sortInts(v []int) {
	for i := 1; i < len(v); i++ {
		for j := i; j > 0 && v[j] < v[j-1]; j-- {
			v[j], v[j-1] = v[j-1], v[j]
		}
	}
}

// kill runs kill_child for a watching case whose second signal arrived. A
// child that already exited leaves the case watching; it closes silently.
func (a *Agent) kill(ctx context.Context, c cases.Case, now time.Time) {
	x := a.extra(c.ID)
	k, p := x.Contain, a.store.Current()
	if k == nil || p == nil {
		return
	}
	help := func(reason string) {
		a.needsHelp(fmt.Sprintf("kill-help:%d", c.ID), c.Rule, c.Unit, reason, now)
	}
	if a.env.GOOS != "linux" {
		help("kill_child is armed, but this build reads no exec feed on this platform. Nothing was killed.")
		return
	}
	tree, err := a.killPlan(ctx, p, c.Unit, k.PID)
	switch {
	case errors.Is(err, errGone):
		return
	case errors.Is(err, errUnmapped):
		help("The owner of the child process could not be mapped to a unit of the unit map. Nothing was killed.")
		return
	case errors.Is(err, errProtected):
		help("The process is the unit's main process or a process no web rule may stop. Nothing was killed.")
		return
	case err != nil:
		help("The process table could not be read. Nothing was killed.")
		return
	}
	if _, err := a.book.Move(c.ID, cases.Containing, cases.CauseSecondSignal, now); err != nil {
		a.logf("case %d: %v", c.ID, err)
		return
	}
	c, _ = a.book.Get(c.ID)
	argv := []string{"kill", "-KILL"}
	for _, pid := range tree {
		argv = append(argv, strconv.Itoa(pid))
	}
	// kill reports a failure when one of the processes exited by itself in
	// the meantime, so the process table decides: the action succeeded when
	// none of the tree is left.
	cmds := cmdList(argv)
	cmds[0].MayFail = true
	a.runRecorded(ctx, k, cmds)
	after, err := a.processes(ctx)
	if err == nil {
		for _, pid := range tree {
			if row, alive := after[pid]; alive && row.unit == c.Unit {
				err = fmt.Errorf("process %d is still running", pid)
				break
			}
		}
	}
	if err != nil {
		a.failed(c, err, now)
		return
	}
	k.Killed = tree
	if _, err := a.book.Move(c.ID, cases.Contained, cases.CauseActionSucceeded, now); err != nil {
		a.logf("case %d: %v", c.ID, err)
	}
}

// ---- hold_service -----------------------------------------------------------

const (
	holdSystemd = "systemd"
	holdPool    = "pool"
	holdService = "service"
)

var windowsNameRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9 ._-]{0,62}[A-Za-z0-9._-]$`)

// holdTarget maps the owner of a worker to the smallest unit that can be
// stopped: the systemd unit, or on Windows the application pool or service
// the pack says that unit is. ok is false when the owner is not in the unit
// map, is a unit no web rule stops, or the pack does not say what it is.
func (a *Agent) holdTarget(p *pack.Pack, unit string) (kind, name string, ok bool) {
	if _, mapped := siteUnits(p)[unit]; !mapped || unit == "" {
		return "", "", false
	}
	switch a.env.GOOS {
	case "linux":
		return holdSystemd, unit, unitRE.MatchString(unit)
	case "windows":
		kinds := p.Site.Allowlists[KeyHoldKind+unit]
		name = strings.TrimSuffix(unit, ".service")
		if len(kinds) != 1 || kinds[0] != holdPool && kinds[0] != holdService || !windowsNameRE.MatchString(name) {
			return "", "", false
		}
		return kinds[0], name, true
	}
	return "", "", false
}

// HoldCommands stop (or, with start, start) one unit. The name is a unit of
// the signed unit map; it is one argument.
func (a *Agent) HoldCommands(kind, name string, start bool) []attach.Command {
	verb := "stop"
	if start {
		verb = "start"
	}
	switch kind {
	case holdSystemd:
		return cmdList([]string{"systemctl", verb, name})
	case holdService:
		return cmdList([]string{system32(a.env, "sc.exe"), verb, name})
	case holdPool:
		return cmdList([]string{a.appcmd(), verb, "apppool", "/apppool.name:" + name})
	}
	return nil
}

func armedReleases(p *pack.Pack) []cases.Release {
	var out []cases.Release
	for _, r := range cases.Releases() {
		for _, chosen := range p.Site.Releases {
			if chosen == r {
				out = append(out, r)
				break
			}
		}
	}
	return out
}

// releaseTrue evaluates one release for a unit. Each is a comparison of
// values the agent reads itself (SPEC.md section 5): file hashes, the
// unit's properties as systemd holds them, the package database.
func (a *Agent) releaseTrue(ctx context.Context, p *pack.Pack, r cases.Release, unit string) bool {
	switch r {
	case cases.CodeFixed:
		// Every file the operator named has the hash the operator published.
		if len(p.Site.FileHashes) == 0 {
			return false
		}
		site, _ := a.site(siteUnits(p)[unit])
		for path, want := range p.Site.FileHashes {
			if !filepath.IsAbs(path) {
				if site.Root == "" {
					return false
				}
				path = filepath.Join(site.Root, filepath.FromSlash(path))
			}
			// An applied code fix satisfies code_fixed for its file. The
			// file is read by handle: the site's account may have put a
			// FIFO or a device in its place.
			if sum, err := hashRelease(site.Root, path); err != nil || sum != want && sum != a.fixedHash(path) {
				return false
			}
		}
		return true
	case cases.PermissionsApplied:
		if a.env.GOOS == "windows" {
			return a.winProfileConfirmed(ctx, p, unit) == nil
		}
		if a.env.GOOS != "linux" {
			return false
		}
		d, ok, err := egress.ProfileFor(p, unit)
		if err != nil || !ok {
			return false
		}
		show, err := a.env.Output(ctx, d.ShowCommand().Argv)
		return err == nil && d.Confirm(show) == nil
	case cases.VendorPatch:
		installed := 0
		for _, s := range p.Rule.Snapshot {
			if !a.installerHere(s.Installer) || pack.WindowsLine(s) != nil {
				continue
			}
			v, ok := a.installedVersion(ctx, s.Installer, s.Package, s.FixedVersion)
			if !ok {
				continue
			}
			if installed++; v != s.FixedVersion {
				return false
			}
		}
		return installed > 0
	}
	return false
}

// hold stops the smallest unit that owns the worker and keeps it stopped
// until a release is true or the operator's button (SPEC.md section 7). An
// owner that cannot be mapped is needs_help and nothing is stopped.
func (a *Agent) hold(ctx context.Context, s Signal, now time.Time) (covered bool) {
	p := a.store.Current()
	if p == nil {
		return false
	}
	kind, name, ok := a.holdTarget(p, s.Unit)
	if !ok {
		a.needsHelp(hashKey("hold-unmapped", s.Rule+"\x00"+s.Unit), s.Rule, "",
			"hold_service is armed, but the owner of the worker could not be mapped to a unit of the unit map. Nothing was stopped.", now)
		return true
	}
	for _, c := range a.book.List() {
		if x := a.extras[c.ID]; (c.State == cases.Held || c.State == cases.Containing) && x != nil && x.Contain != nil && x.Contain.HoldUnit == s.Unit && x.Contain.HoldKind != holdKindPath {
			return true // already held
		}
	}
	c, err := a.book.Open(cases.Spec{Rule: s.Rule, Unit: s.Unit, Action: cases.HoldService, State: cases.Containing,
		Reason: "The pack arms hold_service for this rule. The unit is stopped until a release is true or an operator releases it."}, now)
	if err != nil {
		a.logf("hold_service case not opened: %v", err)
		return false
	}
	x := a.extra(c.ID)
	k := &containment{HoldUnit: s.Unit, HoldKind: kind, HeldAt: now, Waiting: map[cases.Release]bool{}}
	x.Site, x.Contain = siteUnits(p)[s.Unit], k
	// A release that is already true before the hold does not count.
	for _, r := range armedReleases(p) {
		k.Waiting[r] = !a.releaseTrue(ctx, p, r, s.Unit)
	}
	if err := a.runRecorded(ctx, k, a.HoldCommands(kind, name, false)); err != nil {
		a.failed(c, err, now)
		return true
	}
	if _, err := a.book.Move(c.ID, cases.Held, cases.CauseServiceHeld, now); err != nil {
		a.logf("case %d: %v", c.ID, err)
		return true
	}
	// What the armed releases let the agent do by itself is done now: the
	// pack's profile for the unit, and the one pre-authorized install.
	for _, r := range armedReleases(p) {
		switch {
		case r == cases.PermissionsApplied && k.Waiting[r] && a.env.GOOS == "linux":
			if d, ok, err := egress.ProfileFor(p, s.Unit); err == nil && ok {
				if err := d.Install(a.env.root()); err != nil {
					a.logf("case %d: profile not written: %v", c.ID, err)
				} else if err := a.runRecorded(ctx, k, []attach.Command{egress.ReloadCommand()}); err != nil {
					a.logf("case %d: profile not loaded: %v", c.ID, err)
				}
			}
		case r == cases.PermissionsApplied && k.Waiting[r] && a.env.GOOS == "windows":
			if err := a.applyWinProfile(ctx, k, p, s.Unit); err != nil {
				a.logf("case %d: profile not applied: %v", c.ID, err)
			}
		case r == cases.VendorPatch && k.Waiting[r]:
			for _, pc := range a.book.List() {
				if px := a.extras[pc.ID]; pc.State == cases.Patching && px != nil && px.Updates == nil && !px.Installed && px.Item != "" && !px.Running && !px.Reboot {
					if err := a.install(ctx, pc, now); err != nil {
						a.logf("case %d: pre-authorized install did not finish: %v", pc.ID, err)
					}
				}
			}
			a.scanVersions(ctx, now)
		}
	}
	// The script under a held service is a candidate for a code fix.
	if site, ok := a.site(x.Site); ok && s.Path != "" {
		a.fixCandidate(site, s.Path, s.Rule, s.Unit, "", "", now)
	}
	held, _ := a.book.Get(c.ID)
	a.checkRelease(ctx, held, now)
	return true
}

// checkReleases looks at every held unit: the first armed release that
// becomes true after the hold began starts the unit again. Nothing here
// runs because time passed.
func (a *Agent) checkReleases(ctx context.Context, now time.Time) {
	for _, c := range a.book.List() {
		if c.State == cases.Held {
			a.checkRelease(ctx, c, now)
		}
	}
}

func (a *Agent) checkRelease(ctx context.Context, c cases.Case, now time.Time) {
	x := a.extras[c.ID]
	p := a.store.Current()
	if x == nil || x.Contain == nil || x.Contain.StartFailed || p == nil {
		return
	}
	k := x.Contain
	if k.HoldKind == holdKindPath {
		// The pages are served again when each has its code fix.
		if a.pagesFixed(k) {
			if err := a.release(ctx, c, string(cases.CodeFixed), now); err != nil {
				a.logf("case %d: the pages are fixed, the front door still refuses them: %v", c.ID, err)
			}
		}
		return
	}
	if a.startedOnHost(ctx, c, k, p, now) {
		return
	}
	if k.Waiting == nil {
		k.Waiting = map[cases.Release]bool{}
	}
	for _, r := range armedReleases(p) {
		if !a.releaseTrue(ctx, p, r, k.HoldUnit) {
			if !k.Waiting[r] {
				k.Waiting[r], a.dirty = true, true
			}
			continue
		}
		if k.Waiting[r] {
			if err := a.release(ctx, c, string(r), now); err != nil {
				a.logf("case %d: release %s is true, the unit did not start: %v", c.ID, r, err)
			}
			return
		}
	}
}

// How long after a hold the unit is first looked at, and how long it must
// be seen running, before the case is taken as released on the host.
const (
	hostReleaseAfter = 30 * time.Second
	hostReleaseFor   = 10 * time.Second
)

// startedOnHost resolves the case of a held unit that an administrator
// started again on the host (docs/runbook.md): the unit runs, on two looks
// at least hostReleaseFor apart. Starting a unit takes the rights the agent
// itself has, so the start is the operator's word.
func (a *Agent) startedOnHost(ctx context.Context, c cases.Case, k *containment, p *pack.Pack, now time.Time) bool {
	if k.HeldAt.IsZero() || now.Sub(k.HeldAt) < hostReleaseAfter {
		return false
	}
	kind, name, ok := a.holdTarget(p, k.HoldUnit)
	if !ok || kind != k.HoldKind || !a.unitRuns(ctx, kind, name) {
		if !k.RunningAt.IsZero() {
			k.RunningAt, a.dirty = time.Time{}, true
		}
		return false
	}
	if k.RunningAt.IsZero() {
		k.RunningAt, a.dirty = now, true
		return false
	}
	if now.Sub(k.RunningAt) < hostReleaseFor {
		return false
	}
	k.StartFailed, k.Released = false, "host"
	if _, err := a.book.Move(c.ID, cases.Resolved, cases.CauseReleaseTrue, now); err != nil {
		a.logf("case %d: %v", c.ID, err)
		return false
	}
	a.logf("case %d: unit %s was started on the host; the hold is released", c.ID, k.HoldUnit)
	a.dirty = true
	return true
}

// unitRuns reports whether the service manager says the unit runs now.
func (a *Agent) unitRuns(ctx context.Context, kind, name string) bool {
	if a.env.Output == nil {
		return false
	}
	switch kind {
	case holdSystemd:
		// is-active exits non-zero for a unit that is not active and still
		// prints its state.
		out, _ := a.env.Output(ctx, []string{"systemctl", "is-active", name})
		return strings.TrimSpace(out) == "active"
	case holdService:
		out, err := a.env.Output(ctx, []string{system32(a.env, "sc.exe"), "query", name})
		if err != nil {
			return false
		}
		for _, line := range strings.Split(out, "\n") {
			if f := strings.Fields(line); len(f) >= 4 && f[0] == "STATE" {
				return f[3] == "RUNNING"
			}
		}
		return false
	case holdPool:
		out, err := a.env.Output(ctx, []string{a.appcmd(), "list", "apppool", "/name:" + name, "/text:state"})
		return err == nil && strings.TrimSpace(out) == "Started"
	}
	return false
}

// release starts a held unit again: by is the release that became true, or
// empty for the operator's button.
func (a *Agent) release(ctx context.Context, c cases.Case, by string, now time.Time) error {
	x := a.extra(c.ID)
	k, p := x.Contain, a.store.Current()
	if k == nil || k.HoldUnit == "" || p == nil {
		return errors.New("the case names no held unit")
	}
	if k.HoldKind == holdKindPath {
		return a.releasePages(ctx, c, k, by, now)
	}
	kind, name, ok := a.holdTarget(p, k.HoldUnit)
	if !ok || kind != k.HoldKind {
		return errors.New("the pack in force no longer maps the held unit")
	}
	if err := a.runRecorded(ctx, k, a.HoldCommands(kind, name, true)); err != nil {
		k.StartFailed = true
		a.needsHelp(fmt.Sprintf("start-failed:%d", c.ID), c.Rule, k.HoldUnit,
			"The hold was released, but the unit did not start. The release button tries again.", now)
		return err
	}
	if by == "" {
		by = "operator"
	}
	k.StartFailed, k.Released = false, by
	_, err := a.book.Move(c.ID, cases.Resolved, cases.CauseReleaseTrue, now)
	return err
}
