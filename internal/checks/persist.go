package checks

import (
	"bufio"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/xml"
	"errors"
	"hash"
	"io"
	"io/fs"
	"sort"
	"strconv"
	"strings"

	cases "web-edge-agent/internal/case"
)

// Kind is a persistence location from SPEC.md section 12.
type Kind string

const (
	KindTask   Kind = "scheduled_task"
	KindUnit   Kind = "systemd_unit"
	KindCron   Kind = "cron_file"
	KindKey    Kind = "authorized_key"
	KindModule Kind = "iis_module"
)

// Item is one persistence item. ID names it inside its file: a key
// fingerprint or a module name. It is empty when the file is the item.
type Item struct {
	Kind Kind   `json:"kind"`
	Path string `json:"path"`
	ID   string `json:"id,omitempty"`
}

func (i Item) ident() string { return string(i.Kind) + "\x00" + i.Path + "\x00" + i.ID }

// Inventory is the persistence items on a host, sorted.
type Inventory []Item

// Layout says where persistence lives, as paths relative to the root.
type Layout struct {
	UnitDirs  []string
	CronDirs  []string
	CronFiles []string
	// KeyFiles are glob patterns for authorized-key files.
	KeyFiles   []string
	TaskDirs   []string
	IISConfigs []string
}

// LinuxLayout is the layout of a Linux host.
var LinuxLayout = Layout{
	UnitDirs:  []string{"etc/systemd/system", "etc/systemd/user", "usr/lib/systemd/system", "usr/local/lib/systemd/system", "lib/systemd/system", "run/systemd/system"},
	CronDirs:  []string{"etc/cron.d", "etc/cron.hourly", "etc/cron.daily", "etc/cron.weekly", "etc/cron.monthly", "var/spool/cron"},
	CronFiles: []string{"etc/crontab", "etc/anacrontab"},
	KeyFiles:  []string{"root/.ssh/authorized_keys", "root/.ssh/authorized_keys2", "home/*/.ssh/authorized_keys", "home/*/.ssh/authorized_keys2"},
}

// WindowsLayout is the layout of a Windows host, relative to the system drive.
var WindowsLayout = Layout{
	TaskDirs:   []string{"Windows/System32/Tasks"},
	IISConfigs: []string{"Windows/System32/inetsrv/config/applicationHost.config"},
}

// Limits on what the persistence check reads from one file. The account
// that owns a home directory owns its authorized-keys file too.
const (
	// maxLine is the longest authorized-key line kept. A longer one is
	// identified by the hash of the whole line.
	maxLine = 64 << 10
	// maxKeyFile is how much of an authorized-keys file is read.
	maxKeyFile = 1 << 20
	// maxKeys is the number of key lines of one file that are items.
	maxKeys = 512
	// maxNewKeys is the number of new key lines of one file that are each a
	// finding. More than that in one file are one finding.
	maxNewKeys = 8
)

// Item ids of an authorized-keys file that is not read as key lines.
const (
	// IDNotRegular is a file that is a link, a FIFO, a device or anything
	// else that is not a regular file. It is not opened for its content.
	IDNotRegular = "file:not-a-regular-file"
	// IDTooLarge is a file with more in it than the check reads.
	IDTooLarge = "file:larger-than-the-check-reads"
	// IDUnreadable is a file that could not be read.
	IDUnreadable = "file:unreadable"
)

var keyTypes = []string{"ssh-", "ecdsa-", "sk-ssh-", "sk-ecdsa-"}

// keyAt reads a key at the start of text: a key type, then the key blob in
// base64. The blob names its own type in its first field, and the two must
// agree, as they must for the SSH server to accept the line.
func keyAt(text string) (blob []byte, ok bool) {
	f := strings.Fields(text)
	if len(f) < 2 {
		return nil, false
	}
	typed := false
	for _, t := range keyTypes {
		typed = typed || strings.HasPrefix(f[0], t)
	}
	if !typed {
		return nil, false
	}
	blob, err := base64.StdEncoding.DecodeString(f[1])
	if err != nil || len(blob) < 4 {
		return nil, false
	}
	n := int(blob[0])<<24 | int(blob[1])<<16 | int(blob[2])<<8 | int(blob[3])
	if n <= 0 || n > len(blob)-4 || string(blob[4:4+n]) != f[0] {
		return nil, false
	}
	return blob, true
}

// pastOptions returns what follows the options of an authorized-key line.
// Options end at the first space or tab outside double quotes; inside
// quotes a backslash keeps a quote. ok is false when a quote is left open.
func pastOptions(line string) (rest string, ok bool) {
	quoted := false
	i := 0
	for ; i < len(line) && (quoted || line[i] != ' ' && line[i] != '\t'); i++ {
		switch {
		case line[i] == '\\' && i+1 < len(line) && line[i+1] == '"':
			i++
		case line[i] == '"':
			quoted = !quoted
		}
	}
	return line[i:], !quoted
}

// keyID returns what identifies one authorized-key line: the SHA-256
// fingerprint of the key the SSH server would read from it, whatever
// options or comment surround it. The line is read as the server reads it:
// a key at the start, or else a key after the options, where the options
// are skipped with their quotes. Text inside an option is never a key. A
// line with no readable key is identified by its own hash. Blank and
// comment lines return "".
func keyID(line string) string {
	line = strings.TrimSpace(line)
	if line == "" || strings.HasPrefix(line, "#") {
		return ""
	}
	blob, ok := keyAt(line)
	if !ok {
		if rest, closed := pastOptions(line); closed {
			blob, ok = keyAt(rest)
		}
	}
	if ok {
		sum := sha256.Sum256(blob)
		return "SHA256:" + base64.RawStdEncoding.EncodeToString(sum[:])
	}
	sum := sha256.Sum256([]byte(line))
	return "line:" + hex.EncodeToString(sum[:])
}

// AuthorizedKeys returns the identity of each key line in the file. It
// reads at most maxKeyFile bytes and returns at most maxKeys identities,
// followed by IDTooLarge when the file holds more than that.
func AuthorizedKeys(r io.Reader) ([]string, error) {
	br := bufio.NewReaderSize(io.LimitReader(r, maxKeyFile+1), 64<<10)
	seen := map[string]bool{}
	var out []string
	read, more := 0, false
	for {
		line, long, n, err := readLine(br)
		read += n
		if read > maxKeyFile {
			more = true
			break
		}
		if n > 0 {
			id := long
			if id == "" {
				id = keyID(line)
			}
			if id != "" && !seen[id] {
				if len(out) >= maxKeys {
					more = true
					break
				}
				seen[id] = true
				out = append(out, id)
			}
		}
		if err == io.EOF {
			break
		}
		if err != nil {
			return out, err
		}
	}
	if more {
		out = append(out, IDTooLarge)
	}
	return out, nil
}

// readLine reads one line and returns how many bytes it took. A line longer
// than maxLine is not kept: long is then its identity, the hash of all of
// it.
func readLine(br *bufio.Reader) (line, long string, n int, err error) {
	var buf []byte
	var h hash.Hash
	for {
		part, err := br.ReadSlice('\n')
		n += len(part)
		if h != nil {
			h.Write(part)
		} else if len(buf)+len(part) > maxLine {
			h = sha256.New()
			h.Write(buf)
			h.Write(part)
			buf = nil
		} else {
			buf = append(buf, part...)
		}
		if err == bufio.ErrBufferFull {
			continue
		}
		if h != nil {
			return "", "line:" + hex.EncodeToString(h.Sum(nil)), n, err
		}
		return string(buf), "", n, err
	}
}

// IISModules returns the modules an IIS configuration file names, as
// "section/name" for the globalModules and modules sections.
func IISModules(r io.Reader) ([]string, error) {
	dec := xml.NewDecoder(io.LimitReader(r, 16<<20))
	var stack []string
	seen := map[string]bool{}
	var out []string
	for {
		tok, err := dec.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, err
		}
		switch t := tok.(type) {
		case xml.StartElement:
			if n := len(stack); n > 0 && t.Name.Local == "add" && (stack[n-1] == "globalModules" || stack[n-1] == "modules") {
				for _, a := range t.Attr {
					if a.Name.Local == "name" {
						if id := stack[n-1] + "/" + a.Value; !seen[id] {
							seen[id] = true
							out = append(out, id)
						}
					}
				}
			}
			stack = append(stack, t.Name.Local)
		case xml.EndElement:
			if len(stack) > 0 {
				stack = stack[:len(stack)-1]
			}
		}
	}
	if len(stack) != 0 {
		return nil, errors.New("checks: IIS configuration is cut short")
	}
	return out, nil
}

// filesUnder lists everything that is not a directory under dir. A symbolic
// link counts by name and is not followed. A missing dir is empty.
func filesUnder(root fs.FS, dir string) ([]string, error) {
	var out []string
	err := fs.WalkDir(root, dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			if p == dir && errors.Is(err, fs.ErrNotExist) {
				return fs.SkipAll
			}
			return err
		}
		if !d.IsDir() {
			out = append(out, p)
		}
		return nil
	})
	return out, err
}

// content reads the items a file names. The file is opened through files,
// which the agent makes an open that does not follow a link in the last
// element and does not wait. Whatever the file is, the pass goes on: a file
// that is not a regular file, or cannot be read, or holds more than the
// check reads, is an item of its own, so that it is reported once and can
// be accepted into the baseline like any other item. An IIS configuration
// that cannot be parsed is an error: nothing but an administrator writes it.
func content(files fs.FS, name string, strict bool, fn func(io.Reader) ([]string, error)) ([]string, error) {
	// The name is looked at before it is opened, so that a view that would
	// wait on a FIFO or follow a link is not asked to.
	info, lerr := fs.Lstat(files, name)
	if lerr == nil && !info.Mode().IsRegular() && !strict {
		return []string{IDNotRegular}, nil
	}
	f, err := files.Open(name)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		if strict {
			return nil, err
		}
		if lerr == nil {
			return []string{IDUnreadable}, nil
		}
		return []string{IDNotRegular}, nil
	}
	defer f.Close()
	if info, err := f.Stat(); err != nil || !info.Mode().IsRegular() {
		if strict {
			return nil, errors.New("checks: " + name + " is not a regular file")
		}
		return []string{IDNotRegular}, nil
	}
	ids, err := fn(f)
	if err != nil && !strict {
		return append(ids, IDUnreadable), nil
	}
	return ids, err
}

// Collect reads the persistence items under a host root.
func Collect(root fs.FS, l Layout) (Inventory, error) { return CollectFiles(root, root, l) }

// CollectFiles is Collect with the files whose content is read (the
// authorized-keys files and the IIS configuration) opened through files.
// root only lists names.
func CollectFiles(root, files fs.FS, l Layout) (Inventory, error) {
	if files == nil {
		files = root
	}
	var inv Inventory
	dirs := []struct {
		kind Kind
		dirs []string
	}{{KindUnit, l.UnitDirs}, {KindCron, l.CronDirs}, {KindTask, l.TaskDirs}}
	for _, g := range dirs {
		for _, dir := range g.dirs {
			found, err := filesUnder(root, dir)
			if err != nil {
				return nil, err
			}
			for _, p := range found {
				inv = append(inv, Item{Kind: g.kind, Path: p})
			}
		}
	}
	for _, p := range l.CronFiles {
		if _, err := fs.Stat(root, p); err == nil {
			inv = append(inv, Item{Kind: KindCron, Path: p})
		} else if !errors.Is(err, fs.ErrNotExist) {
			return nil, err
		}
	}
	for _, pattern := range l.KeyFiles {
		names, err := fs.Glob(root, pattern)
		if err != nil {
			return nil, err
		}
		for _, p := range names {
			ids, err := content(files, p, false, AuthorizedKeys)
			if err != nil {
				return nil, err
			}
			for _, id := range ids {
				inv = append(inv, Item{Kind: KindKey, Path: p, ID: id})
			}
		}
	}
	for _, p := range l.IISConfigs {
		ids, err := content(files, p, true, IISModules)
		if err != nil {
			return nil, err
		}
		for _, id := range ids {
			inv = append(inv, Item{Kind: KindModule, Path: p, ID: id})
		}
	}
	sort.Slice(inv, func(a, b int) bool { return inv[a].ident() < inv[b].ident() })
	return inv, nil
}

// New returns the items in now that are not in base.
func New(base, now Inventory) Inventory {
	had := map[string]bool{}
	for _, i := range base {
		had[i.ident()] = true
	}
	var out Inventory
	for _, i := range now {
		if !had[i.ident()] {
			out = append(out, i)
		}
	}
	return out
}

var kindText = map[Kind]string{
	KindTask:   "A new scheduled task",
	KindUnit:   "A new systemd unit",
	KindCron:   "A new cron file",
	KindKey:    "A new SSH authorized-key line",
	KindModule: "A new IIS module",
}

// Persistence reports each persistence item that the baseline does not
// hold. It is alert_only. The agent does not delete the item; removal waits
// for an operator button.
type Persistence struct {
	Root fs.FS
	// Files opens the files whose content is read. Nil means Root.
	Files    fs.FS
	Layout   Layout
	Baseline Inventory
}

func (c Persistence) Name() string { return RulePersistence }

func (c Persistence) Run() ([]Finding, error) {
	now, err := CollectFiles(c.Root, c.Files, c.Layout)
	if err != nil {
		return nil, err
	}
	added := New(c.Baseline, now)
	// The owner of an authorized-keys file can put any number of lines in
	// it. Past a few new lines, the file is one finding.
	keys := map[string][]string{}
	for _, i := range added {
		if i.Kind == KindKey {
			keys[i.Path] = append(keys[i.Path], i.ID)
		}
	}
	var out []Finding
	for _, i := range added {
		f := Finding{
			Key:    key(RulePersistence, i.ident()),
			Rule:   RulePersistence,
			State:  cases.Open,
			Action: cases.AlertOnly,
			Reason: kindText[i.Kind] + " appeared. The agent does not delete it. Removal waits for an operator button.",
			Path:   i.Path,
		}
		if i.ID != "" {
			f.Detail = []string{i.ID}
		}
		if ids := keys[i.Path]; i.Kind == KindKey && len(ids) > maxNewKeys {
			if i.ID != ids[0] {
				continue
			}
			f.Key = key(RulePersistence, string(KindKey), i.Path, "many")
			f.Reason = "Many new SSH authorized-key lines appeared in one file. The agent does not delete them. Removal waits for an operator button."
			f.Detail = append(append([]string{}, ids[:maxNewKeys]...), "and "+strconv.Itoa(len(ids)-maxNewKeys)+" more")
		}
		out = append(out, f)
	}
	return out, nil
}
