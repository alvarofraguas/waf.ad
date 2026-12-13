// Package posture looks at one defended site on disk, its root and the
// server configuration the operator names, and reports what leaves it
// exposed: a secret file the site can serve, a file anyone can write, code
// the web account can rewrite, an upload directory that runs scripts, a debug
// mode, a directory listing, a version banner, an open admin console, a
// missing security header.
//
// The scanner only reads. Every finding carries fix plans built from what is
// on disk (a path, a mode, an owner, a configuration line) and never from
// request text. A plan records the state it found, so applying its Undo puts
// that state back. Apply, in apply.go, is the only code here that writes.
//
// A secret's value is not kept. A file is classified as secret by its name,
// or for a .pem by the first bytes of its header. Where a file is read for a
// setting (APP_DEBUG in a .env), only the settings on a fixed list are looked
// at, and no line that names a credential is ever put in a finding or a plan.
package posture

import (
	"io/fs"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"web-edge-agent/internal/sitefs"
)

// Kind is the type of a finding.
type Kind string

const (
	KindSecretFile    Kind = "exposed_secret_file"
	KindCredential    Kind = "credential_in_config"
	KindWorldWritable Kind = "world_writable"
	KindCodeWritable  Kind = "code_writable_by_web_account"
	KindExecUpload    Kind = "executable_upload_dir"
	KindDebug         Kind = "debug_mode_on"
	KindListing       Kind = "directory_listing_on"
	KindVersion       Kind = "version_disclosure"
	KindAdminConsole  Kind = "exposed_admin_console"
	KindMissingHeader Kind = "missing_security_header"
	KindTLSKey        Kind = "tls_key_readable_by_web_account"
)

var reasons = map[Kind]string{
	KindSecretFile:    "A secret file is under the served directory.",
	KindCredential:    "A configuration file holds a credential and is readable more widely than it needs to be.",
	KindWorldWritable: "Any account on the host can write this path.",
	KindCodeWritable:  "The web account can rewrite code the site runs.",
	KindExecUpload:    "An upload directory can run scripts.",
	KindDebug:         "A debug mode is on.",
	KindListing:       "Directory listing is on.",
	KindVersion:       "The server announces its software or version.",
	KindAdminConsole:  "An admin console is reachable without a restriction.",
	KindMissingHeader: "A security header is not set.",
	KindTLSKey:        "The web account can read the site's TLS private key.",
}

// ConfigKind says how a configuration file is read.
type ConfigKind string

const (
	ConfigNginx        ConfigKind = "nginx"
	ConfigApache       ConfigKind = "apache"
	ConfigIIS          ConfigKind = "iis"
	ConfigTomcatServer ConfigKind = "tomcat_server"
	ConfigTomcatWeb    ConfigKind = "tomcat_web"
	ConfigTomcatUsers  ConfigKind = "tomcat_users"
	ConfigPHP          ConfigKind = "php_ini"
	ConfigDotenv       ConfigKind = "dotenv"
	ConfigDjango       ConfigKind = "django_settings"
	ConfigNode         ConfigKind = "node_package"
)

// Config is one configuration file. Service is the unit to reload after an
// edit of this file; it is copied into the edit plan and never run here.
type Config struct {
	Kind    ConfigKind
	Path    string
	Service string

	// local is true for a file found under the site root (.htaccess, a
	// nested web.config) as opposed to one the operator named.
	local bool
	// root is the site root when the file is under it. The file is then
	// opened through that root and cannot lead out of the site.
	root string
}

// beforeOpen runs in tests between the look at a path by name and the open
// of the file, where the site's account can swap the file.
var beforeOpen func(path string)

// openFile opens the regular file at path for reading, through the site
// root when root is set. The site's account can write under the root: a
// file the walk saw can be a link out of the site or a FIFO by the time it
// is opened. The open does not leave the root, does not follow a link in
// the file's place and does not wait, and the file is looked at on the
// descriptor the bytes are then read from.
func openFile(root, path string) (*os.File, fs.FileInfo, error) {
	if beforeOpen != nil {
		beforeOpen(path)
	}
	f, info, err := sitefs.Open(root, path, os.O_RDONLY)
	if err != nil {
		return nil, nil, err
	}
	if !info.Mode().IsRegular() {
		f.Close()
		return nil, nil, sitefs.ErrNotPlain
	}
	return f, info, nil
}

// rootOf returns the site root when path is under it, and "" when it is
// not (a server configuration file the operator named).
func (s *scanner) rootOf(path string) string {
	if _, err := sitefs.Rel(s.root, path); err != nil {
		return ""
	}
	return s.root
}

// Account is the account the web server or the application runs as.
type Account struct {
	// Known is false when the caller does not know the account. Checks that
	// need it are then left out.
	Known bool
	UID   uint32
	GIDs  []uint32
	// SIDs are Windows SIDs or SDDL aliases (for example "IS" for IIS_IUSRS).
	SIDs []string
}

// Target is one site to scan.
type Target struct {
	Site string
	// Root is the application directory on disk.
	Root string
	// DocRoot is the served directory, relative to Root with forward
	// slashes. Empty means Root itself is served.
	DocRoot string
	// URLBase is the URL path DocRoot is served at. Empty means "/".
	URLBase string
	// Configs are server configuration files outside or inside Root. Files
	// such as web.config, .htaccess, .env and settings.py under Root are
	// found by name and need not be listed.
	Configs []Config
	// Service is the unit to reload for a configuration file found by name.
	Service string
	Web     Account
	// CodeUID is the account that should own code instead of the web
	// account. The zero value is root.
	CodeUID uint32
	// HTTPS is true when the site is served over TLS. A server configuration
	// that turns TLS on sets it as well.
	HTTPS bool
	// TLSKeys are the private key files the site is served with. A web
	// server reads its key before it gives up root, so the account its
	// workers and the application run as has no need of it.
	TLSKeys []string
	// Limit caps the findings of one kind. Zero means 500.
	Limit int
}

// Finding is one condition the scan found. Reason is fixed text. Path names
// a file or directory. What is a word from a fixed vocabulary (a setting
// name, a header name, a file class). No field carries file contents.
type Finding struct {
	Key    string `json:"key"`
	Kind   Kind   `json:"kind"`
	Site   string `json:"site,omitempty"`
	Path   string `json:"path"`
	Line   int    `json:"line,omitempty"`
	What   string `json:"what,omitempty"`
	Reason string `json:"reason"`
	Plans  []Plan `json:"plans"`
}

// Report is the result of one scan.
type Report struct {
	Site     string    `json:"site,omitempty"`
	Findings []Finding `json:"findings"`
	// Dropped counts findings left out because their kind reached Limit.
	Dropped map[Kind]int `json:"dropped,omitempty"`
	// Unread counts paths that could not be read. The scan does not guess
	// about them.
	Unread int `json:"unread,omitempty"`
}

type uploadDir struct {
	path, url string
	scripts   bool
}

type scanner struct {
	t       Target
	root    string
	base    string
	limit   int
	out     map[string]Finding
	count   map[Kind]int
	dropped map[Kind]int
	unread  int

	cfgs    []Config
	uploads []uploadDir
	// runs is true when the site holds a script the server would execute.
	runs bool
	// locations are the lower-cased lines of the server configuration that
	// open a location or directory block.
	locations []string

	// bannerFile is the first server file of a kind; bannerSet says one of
	// them sets the banner directive.
	bannerFile map[ConfigKind]string
	bannerSet  map[ConfigKind]bool

	hdrSeen    bool
	hdrPath    string
	hdrPresent map[string]bool
	tls        bool
}

// Scan reads the site and returns its findings, ordered by key. It changes
// nothing on disk.
func Scan(t Target) (Report, error) {
	root, err := filepath.Abs(t.Root)
	if err != nil {
		return Report{}, err
	}
	if info, err := os.Stat(root); err != nil {
		return Report{}, err
	} else if !info.IsDir() {
		return Report{}, &fs.PathError{Op: "scan", Path: root, Err: sitefs.ErrNotPlain}
	}
	s := &scanner{
		t: t, root: root, limit: t.Limit,
		out: map[string]Finding{}, count: map[Kind]int{}, dropped: map[Kind]int{},
		hdrPresent: map[string]bool{}, tls: t.HTTPS,
		bannerFile: map[ConfigKind]string{}, bannerSet: map[ConfigKind]bool{},
	}
	if s.limit <= 0 {
		s.limit = 500
	}
	s.t.DocRoot = strings.Trim(filepath.ToSlash(filepath.Clean("/"+t.DocRoot)), "/")
	s.base = "/" + strings.Trim(t.URLBase, "/")
	if s.base != "/" {
		s.base += "/"
	}
	for _, c := range t.Configs {
		if p, err := filepath.Abs(c.Path); err == nil {
			c.Path = p
		}
		// The operator named this file, so a link to it is followed (nginx
		// sites-enabled). Plans then record the file itself.
		if info, err := os.Lstat(c.Path); err == nil && info.Mode()&fs.ModeSymlink != 0 {
			if p, err := filepath.EvalSymlinks(c.Path); err == nil {
				c.Path = p
			}
		}
		c.root = s.rootOf(c.Path)
		s.cfgs = append(s.cfgs, c)
	}
	if err := s.walk(); err != nil {
		return Report{}, err
	}
	seen := map[string]bool{}
	for _, c := range s.cfgs {
		if seen[c.Path] {
			continue
		}
		seen[c.Path] = true
		s.config(c)
	}
	// A banner setting may be in any of the server's files. It is reported
	// as left at its default only when none of them sets it.
	if p, ok := s.bannerFile[ConfigNginx]; ok && !s.bannerSet[ConfigNginx] {
		s.add(KindVersion, p, 0, "server_tokens", stripHeader("Server"))
	}
	if p, ok := s.bannerFile[ConfigApache]; ok && !s.bannerSet[ConfigApache] {
		s.add(KindVersion, p, 0, "ServerTokens", stripHeader("Server"))
	}
	s.uploadDirs()
	s.headers()
	s.tlsKeys()

	r := Report{Site: t.Site, Unread: s.unread}
	for _, f := range s.out {
		r.Findings = append(r.Findings, f)
	}
	sort.Slice(r.Findings, func(i, j int) bool { return r.Findings[i].Key < r.Findings[j].Key })
	if len(s.dropped) > 0 {
		r.Dropped = s.dropped
	}
	return r, nil
}

func (s *scanner) add(kind Kind, path string, line int, what string, plans ...*Plan) {
	key := string(kind) + "|" + path + "|" + what
	if _, ok := s.out[key]; ok {
		return
	}
	if s.count[kind] >= s.limit {
		s.dropped[kind]++
		return
	}
	s.count[kind]++
	f := Finding{Key: key, Kind: kind, Site: s.t.Site, Path: path, Line: line, What: what, Reason: reasons[kind], Plans: []Plan{}}
	for _, p := range plans {
		if p != nil {
			f.Plans = append(f.Plans, p.sealed())
		}
	}
	s.out[key] = f
}

// docURL reports whether a path relative to Root is served, and the URL path
// it is served at.
func (s *scanner) docURL(rel string, dir bool) (string, bool) {
	under := rel
	if d := s.t.DocRoot; d != "" {
		switch {
		case rel == d:
			under = ""
		case strings.HasPrefix(rel, d+"/"):
			under = rel[len(d)+1:]
		default:
			return "", false
		}
	}
	if under == "." {
		under = ""
	}
	p := s.base + under
	if dir && !strings.HasSuffix(p, "/") {
		p += "/"
	}
	return (&url.URL{Path: p}).EscapedPath(), true
}

// walk reads the tree through the site root: a directory that is swapped
// for a link out of the site while the walk runs is not entered.
func (s *scanner) walk() error {
	return fs.WalkDir(sitefs.Dir(s.root), ".", func(rel string, d fs.DirEntry, err error) error {
		p := s.root
		if rel != "." {
			p = filepath.Join(s.root, filepath.FromSlash(rel))
		}
		if err != nil {
			if p == s.root {
				return err
			}
			s.unread++
			if d != nil && d.IsDir() {
				return fs.SkipDir
			}
			return nil
		}
		if d.Type()&fs.ModeSymlink != 0 || (!d.IsDir() && !d.Type().IsRegular()) {
			return nil
		}
		info, err := d.Info()
		if err != nil {
			s.unread++
			return nil
		}
		name := strings.ToLower(d.Name())
		ff := statFacts(p, info)
		urlPath, inDoc := s.docURL(rel, d.IsDir())

		s.writable(p, name, d.IsDir(), ff)
		if p == s.root {
			return nil
		}
		if d.IsDir() {
			if name == "node_modules" {
				return fs.SkipDir
			}
			if vcsDirs[name] {
				if inDoc {
					s.add(KindSecretFile, p, 0, string(classVCS), denyPath(urlPath, true, nil))
				}
				return fs.SkipDir
			}
			if inDoc {
				if uploadNames[name] {
					s.uploads = append(s.uploads, uploadDir{path: p, url: urlPath})
				}
				s.consoleDir(p, rel, name, urlPath)
			}
			return nil
		}

		if scriptExt[filepath.Ext(name)] {
			s.runs = true
			if n := len(s.uploads); n > 0 && strings.HasPrefix(p, s.uploads[n-1].path+string(filepath.Separator)) {
				s.uploads[n-1].scripts = true
			}
		}
		class := classify(name)
		if class == classPEM {
			class = sniffPEMIn(s.root, p)
		}
		if inDoc {
			if strings.HasPrefix(name, "adminer") && strings.HasSuffix(name, ".php") {
				s.add(KindAdminConsole, p, 0, "adminer", denyPath(urlPath, false, nil))
			}
			if class != "" {
				s.add(KindSecretFile, p, 0, string(class), denyPath(urlPath, false, nil), s.secretPerm(p, class, ff))
			}
		}
		if credentialNames[name] || strings.HasPrefix(name, "appsettings.") || (class == classEnv && !inDoc) {
			s.credential(p, urlPath, inDoc, ff)
		}
		if k, ok := localConfig(name, rel, s.t.DocRoot); ok {
			s.cfgs = append(s.cfgs, Config{Kind: k, Path: p, Service: s.t.Service, local: true, root: s.root})
		}
		return nil
	})
}

// writable reports a path anyone can write, and code the web account can
// write.
func (s *scanner) writable(p, name string, dir bool, ff facts) {
	code := !dir && (codeExt[filepath.Ext(name)] || name == ".htaccess")
	if !ff.unix {
		if ff.sddl == "" {
			return
		}
		d, ok := parseDACL(ff.sddl)
		if !ok {
			return
		}
		if nd, changed := d.withoutWrite(broadSIDs); changed {
			s.add(KindWorldWritable, p, 0, "", &Plan{Type: PlanACL, Risk: RiskAuto, ACL: &ACLChange{Path: p, Prior: d.String(), New: nd.String()}})
		}
		if code && len(s.t.Web.SIDs) > 0 {
			set := map[string]bool{}
			for _, sid := range s.t.Web.SIDs {
				set[strings.ToUpper(sid)] = true
			}
			if nd, changed := d.withoutWrite(set); changed {
				s.add(KindCodeWritable, p, 0, "", &Plan{Type: PlanACL, Risk: RiskApprove, ACL: &ACLChange{Path: p, Prior: d.String(), New: nd.String()}})
			}
		}
		return
	}
	prior := ff.state()
	if prior.Mode&0o002 != 0 {
		next := prior
		next.Mode &^= 0o002
		s.add(KindWorldWritable, p, 0, "", &Plan{Type: PlanPerm, Risk: RiskAuto, Perm: &PermChange{Path: p, Prior: prior, New: next}})
	}
	w := s.t.Web
	if !code || !w.Known {
		return
	}
	inGroup := false
	for _, g := range w.GIDs {
		inGroup = inGroup || g == ff.gid
	}
	byOwner := ff.uid == w.UID && prior.Mode&0o200 != 0
	byGroup := inGroup && prior.Mode&0o020 != 0
	if !byOwner && !byGroup {
		return
	}
	next := prior
	next.Mode &^= 0o020
	what := "group"
	if byOwner && prior.Mode&0o6000 != 0 {
		// A setuid or setgid file is not handed to another account: the
		// bit would run its content as that account. It is reported with
		// no plan, for the operator to look at.
		s.add(KindCodeWritable, p, 0, "owner")
		return
	}
	if byOwner {
		// Hand the file to the code owner and keep the web account able to
		// read it through its group.
		what = "owner"
		next.UID = s.t.CodeUID
		if len(w.GIDs) > 0 {
			if !inGroup {
				next.GID = w.GIDs[0]
			}
			next.Mode |= 0o040
			if prior.Mode&0o100 != 0 {
				next.Mode |= 0o010
			}
		}
	}
	s.add(KindCodeWritable, p, 0, what, &Plan{Type: PlanPerm, Risk: RiskApprove, Perm: &PermChange{Path: p, Prior: prior, New: next}})
}

// secretPerm plans the mode change for a secret file. A file the running
// site does not need, or one the web account owns, goes to owner-only. A
// file the site reads but does not own is left readable by the web account's
// group alone. When the caller names no such group there is no change that
// is known to keep the site running, and the plan is nil.
func (s *scanner) secretPerm(p string, class secretClass, ff facts) *Plan {
	if !ff.unix {
		return nil
	}
	prior := ff.state()
	w := s.t.Web
	appReads := class == classEnv || class == classCredential || class == classDatabase
	if !appReads || (w.Known && ff.uid == w.UID) {
		if prior.Mode&0o077 == 0 {
			return nil
		}
		next := prior
		next.Mode &^= 0o077
		return &Plan{Type: PlanPerm, Risk: RiskAuto, Perm: &PermChange{Path: p, Prior: prior, New: next}}
	}
	// Someone else owns it and the site reads it through the bits for
	// everyone. It goes to the web account's group, and everyone else loses
	// it. That changes a group, so it waits for approval.
	if !w.Known || len(w.GIDs) == 0 || prior.Mode&0o007 == 0 {
		return nil
	}
	next := prior
	next.Mode = prior.Mode&^0o007 | 0o040
	inGroup := false
	for _, g := range w.GIDs {
		inGroup = inGroup || g == ff.gid
	}
	if !inGroup {
		next.GID = w.GIDs[0]
		next.Mode &^= 0o020
	}
	return &Plan{Type: PlanPerm, Risk: RiskApprove, Perm: &PermChange{Path: p, Prior: prior, New: next}}
}

// credential reports a configuration file that holds a credential when the
// site can serve it or any account can read it.
func (s *scanner) credential(p, urlPath string, inDoc bool, ff facts) {
	line, word := credentialLine(s.rootOf(p), p)
	if line == 0 {
		return
	}
	perm := s.secretPerm(p, classCredential, ff)
	if inDoc {
		s.add(KindCredential, p, line, word, denyPath(urlPath, false, nil), perm)
		return
	}
	if ff.unix && ff.state().Mode&0o004 != 0 {
		s.add(KindCredential, p, line, word, perm)
	}
}

// consoleDir reports a database or server admin console under the served
// directory.
func (s *scanner) consoleDir(p, rel, name, urlPath string) {
	switch {
	case consoleNames[name]:
		if !isFile(filepath.Join(p, "index.php")) {
			return
		}
		s.add(KindAdminConsole, p, 0, "phpmyadmin", denyPath(urlPath, true, nil))
	case (name == "manager" || name == "host-manager") && !strings.Contains(rel, "/"):
		ctx := filepath.Join(p, "META-INF", "context.xml")
		if !isFile(ctx) {
			return
		}
		c, err := load(Config{Path: ctx, root: s.rootOf(ctx)})
		if err != nil {
			return
		}
		// A valve that limits the source address means the console is not open.
		if t := string(c.xmlText()); strings.Contains(t, "RemoteAddrValve") || strings.Contains(t, "RemoteCIDRValve") {
			return
		}
		s.add(KindAdminConsole, p, 0, "tomcat_"+name, denyPath(urlPath, true, nil))
	}
}

// uploadDirs reports an upload directory in which the server would run a
// script: the site runs scripts, and nothing on disk turns that off there.
func (s *scanner) uploadDirs() {
	for _, u := range s.uploads {
		if !s.runs && !u.scripts {
			continue
		}
		if s.uploadGuarded(u) {
			continue
		}
		what := "scripts_run"
		if u.scripts {
			what = "script_present"
		}
		s.add(KindExecUpload, u.path, 0, what, denyPath(u.url, true, scriptExtList))
	}
}

func (s *scanner) uploadGuarded(u uploadDir) bool {
	for _, n := range []string{".htaccess", "web.config"} {
		c, err := load(Config{Path: filepath.Join(u.path, n), root: s.rootOf(u.path)})
		if err != nil {
			continue
		}
		t := strings.ToLower(string(c.xmlText()))
		for _, g := range []string{"engine off", "sethandler none", "removehandler", "require all denied", `accesspolicy="read"`} {
			if strings.Contains(t, g) {
				return true
			}
		}
	}
	needle := strings.ToLower(strings.TrimSuffix(u.url, "/"))
	for _, l := range s.locations {
		if strings.Contains(l, needle) || strings.Contains(l, strings.ToLower(filepath.ToSlash(u.path))) {
			return true
		}
	}
	return false
}

// wantHeaders are the headers the front door can add, with the fixed value
// it adds. The value never comes from the site.
var wantHeaders = []struct{ name, value string }{
	{"X-Content-Type-Options", "nosniff"},
	{"X-Frame-Options", "SAMEORIGIN"},
	{"Referrer-Policy", "strict-origin-when-cross-origin"},
	{"Strict-Transport-Security", "max-age=31536000"},
}

func (s *scanner) headers() {
	if !s.hdrSeen {
		return
	}
	for _, h := range wantHeaders {
		l := strings.ToLower(h.name)
		if s.hdrPresent[l] || (l == "x-frame-options" && s.hdrPresent["frame-ancestors"]) {
			continue
		}
		if l == "strict-transport-security" && !s.tls {
			continue
		}
		s.add(KindMissingHeader, s.hdrPath, 0, h.name, &Plan{Type: PlanEdge, Risk: RiskAuto, Edge: &EdgeFix{Op: EdgeAddHeader, Header: h.name, Value: h.value}})
	}
}

func (s *scanner) headerSource(path string) {
	if !s.hdrSeen {
		s.hdrSeen, s.hdrPath = true, path
	}
}

func isFile(p string) bool {
	info, err := os.Lstat(p)
	return err == nil && info.Mode().IsRegular()
}

func denyPath(urlPath string, prefix bool, ext []string) *Plan {
	return &Plan{Type: PlanEdge, Risk: RiskAuto, Edge: &EdgeFix{Op: EdgeDenyPath, Path: urlPath, Prefix: prefix, Ext: ext}}
}

func stripHeader(name string) *Plan {
	return &Plan{Type: PlanEdge, Risk: RiskAuto, Edge: &EdgeFix{Op: EdgeStripHeader, Header: name}}
}
