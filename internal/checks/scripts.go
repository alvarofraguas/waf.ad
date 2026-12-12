package checks

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"io/fs"
	"path"
	"sort"
	"strconv"
	"strings"

	cases "web-edge-agent/internal/case"
	"web-edge-agent/internal/sitefs"
)

// scriptExt lists the script and page files whose hashes are recorded.
var scriptExt = map[string]bool{
	".js": true, ".mjs": true, ".cjs": true,
	".html": true, ".htm": true, ".shtml": true, ".xhtml": true,
	".php": true, ".phtml": true, ".php5": true, ".php7": true, ".phar": true,
	".asp": true, ".aspx": true, ".ascx": true, ".ashx": true, ".asmx": true, ".cshtml": true, ".vbhtml": true,
	".jsp": true, ".jspx": true,
	".py": true, ".rb": true, ".pl": true, ".cgi": true,
}

// IsScript reports whether a file name is a script or page file.
func IsScript(name string) bool {
	return scriptExt[strings.ToLower(path.Ext(name))]
}

// Baseline is the record made on first start: the SHA-256 of every script
// and page file under one site, by path relative to the site root.
type Baseline struct {
	Site  string            `json:"site"`
	Files map[string]string `json:"files"`
	// Unread holds the script and page files that were not hashed, with
	// their size: one larger than Limits.MaxScript, or one that could not be
	// read within Limits.FileTime. They are reported, never passed over.
	Unread map[string]int64 `json:"unread,omitempty"`
	// Open is true while the record is still being made: the tree was too
	// large for the passes so far.
	Open bool `json:"open,omitempty"`
}

// beforeOpen runs in tests between the look at a directory entry and the
// open of the file, where the site's account can swap the file.
var beforeOpen func(name string)

// errSwapped means a file stopped being a regular file between the listing
// of its directory and the open.
var errSwapped = errors.New("checks: not a regular file any more")

// openRegular opens a file a walk saw as a regular file and looks at the
// descriptor: the site's account can put a link, a FIFO or a directory in
// its place after the listing. The agent passes a sitefs tree as root,
// whose open does not leave the site and does not wait on a FIFO.
func openRegular(root fs.FS, name string) (fs.File, error) {
	if beforeOpen != nil {
		beforeOpen(name)
	}
	f, err := root.Open(name)
	if err != nil {
		return nil, err
	}
	info, err := f.Stat()
	if err != nil {
		f.Close()
		return nil, err
	}
	if !info.Mode().IsRegular() {
		f.Close()
		return nil, errSwapped
	}
	return f, nil
}

// swapped reports whether an error of a walk means the entry changed or
// went away while the tree was read. Such an entry is skipped: the pass
// goes on, and the next pass sees what is there then.
func swapped(p string, err error) bool {
	return p != "." && (errors.Is(err, errSwapped) || sitefs.Gone(err))
}

// errUnread means a script or page file was not hashed: it is over the
// size limit or took too long.
var errUnread = errors.New("checks: the file is larger than the check reads")

// hashFile hashes one regular file of at most Limits.MaxScript bytes. The
// size is read from the descriptor, so a sparse file of any length costs
// nothing. For a file that is not hashed it returns errUnread and the size.
func hashFile(root fs.FS, name string, p *pass) (string, int64, error) {
	f, err := openRegular(root, name)
	if err != nil {
		return "", 0, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return "", 0, err
	}
	if info.Size() > p.lim.MaxScript {
		return "", info.Size(), errUnread
	}
	h := sha256.New()
	n, err := io.Copy(h, io.LimitReader(p.reader(f), p.lim.MaxScript+1))
	if errors.Is(err, errSlow) || err == nil && n > p.lim.MaxScript {
		// It grew while it was read, or the read crawled.
		return "", max(info.Size(), n), errUnread
	}
	if err != nil {
		return "", 0, err
	}
	return hex.EncodeToString(h.Sum(nil)), n, nil
}

// Record hashes the script and page files under a site root. Only regular
// files are read; a symbolic link is not followed. A file that is swapped
// for something else while the tree is read is left out, as a link is. The
// whole tree is read, whatever it takes; each file is still bounded.
func Record(site string, root fs.FS) (Baseline, error) {
	b, _, err := RecordPass(site, root, Limits{PassTime: -1, PassBytes: -1}, nil)
	return b, err
}

// RecordPass is one pass of Record within limits. complete is false when the
// pass stopped at its budget: the record then holds the files from the
// cursor to where it stopped, and the next pass with the same cursor reads
// on.
func RecordPass(site string, root fs.FS, l Limits, cur *Cursor) (b Baseline, complete bool, err error) {
	b = Baseline{Site: site, Files: map[string]string{}}
	p := newPass(l)
	complete, err = walk(root, p, cur, func(name string, d fs.DirEntry) error {
		if !IsScript(d.Name()) {
			return nil
		}
		sum, size, err := hashFile(root, name, p)
		switch {
		case errors.Is(err, errUnread):
			if b.Unread == nil {
				b.Unread = map[string]int64{}
			}
			b.Unread[name] = size
		case err != nil:
			if swapped(name, err) {
				return nil
			}
			return err
		default:
			b.Files[name] = sum
		}
		return nil
	})
	if err != nil {
		return Baseline{}, false, err
	}
	return b, complete, nil
}

// Approves reports whether sum is the hash published for the file at p, a
// slash path relative to the site root, or the change was made by a named
// updater.
func (d Deploy) Approves(p, sum string) bool { return d.approves(p, sum) }

// Deploy is the approved deploy from the site part of the pack.
type Deploy struct {
	// Files maps a path relative to the site root to the SHA-256, lowercase
	// hex, the operator published for that file. A hash approves the file
	// it was published for and no other.
	Files map[string]string
	// Fold compares paths without regard to case, as Windows does.
	Fold bool
	// ByUpdater, when set, reports that the change to a path was made by an
	// updater the operator named, such as the package manager.
	ByUpdater func(path string) bool
}

func (d Deploy) approves(p, sum string) bool {
	want, ok := d.Files[p]
	if !ok && d.Fold {
		for name, h := range d.Files {
			if strings.EqualFold(name, p) {
				want, ok = h, true
				break
			}
		}
	}
	if ok && sum != "" && want == sum {
		return true
	}
	return d.ByUpdater != nil && d.ByUpdater(p)
}

// Scripts compares the script and page files of one site with the baseline.
// A recorded file whose content changed outside an approved deploy is one
// finding. It is alert_only; the action is quarantine only when the operator
// armed it. This check does not move the file.
type Scripts struct {
	Site     string
	Root     fs.FS
	Baseline Baseline
	Deploy   Deploy
	// Armed is true when the pack arms quarantine for this rule.
	Armed bool
	// Limits bound one pass. Cursor, when set, carries a pass that stopped
	// at its budget on to the next one.
	Limits Limits
	Cursor *Cursor
	// Recorded, when set, receives what this pass read and whether it
	// reached the end of the tree.
	Recorded func(now Baseline, complete bool)
}

func (c Scripts) Name() string { return RuleScriptHash }

func (c Scripts) Run() ([]Finding, error) {
	now, complete, err := RecordPass(c.Site, c.Root, c.Limits, c.Cursor)
	if err != nil {
		return nil, err
	}
	if c.Recorded != nil {
		c.Recorded(now, complete)
	}
	action := cases.AlertOnly
	if c.Armed {
		action = cases.Quarantine
	}
	var paths []string
	for p := range c.Baseline.Files {
		paths = append(paths, p)
	}
	sort.Strings(paths)
	var out []Finding
	for _, p := range paths {
		sum, ok := now.Files[p]
		if !ok || sum == c.Baseline.Files[p] || c.Deploy.approves(p, sum) {
			continue
		}
		out = append(out, Finding{
			Key:    key(RuleScriptHash, c.Site, p, sum),
			Rule:   RuleScriptHash,
			Unit:   c.Site,
			State:  cases.Open,
			Action: action,
			Reason: "A script or page file the site already served changed outside an approved deploy.",
			Path:   p,
			Detail: []string{"sha256 recorded " + c.Baseline.Files[p], "sha256 found " + sum},
		})
	}
	paths = paths[:0]
	for p := range now.Unread {
		paths = append(paths, p)
	}
	sort.Strings(paths)
	for _, p := range paths {
		f := Finding{
			Key:    key(RuleScriptUnread, c.Site, p),
			Rule:   RuleScriptUnread,
			Unit:   c.Site,
			State:  cases.Open,
			Action: cases.AlertOnly,
			Reason: "A script or page file is larger than the check reads, or could not be read in time. Its content is not compared.",
			Path:   p,
			Detail: []string{"size " + strconv.FormatInt(now.Unread[p], 10) + " bytes"},
		}
		if was, ok := c.Baseline.Files[p]; ok {
			f.Detail = append(f.Detail, "sha256 recorded "+was)
		}
		out = append(out, f)
	}
	return out, nil
}
