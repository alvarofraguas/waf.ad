package posture

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"web-edge-agent/internal/sitefs"
)

// maxConfig is the largest configuration file the scanner reads.
const maxConfig = 4 << 20

// maxEditLine is the longest line an edit plan may record. A longer line is
// a minified file, where one line holds unrelated settings.
const maxEditLine = 512

// cfile is a configuration file held in memory for the length of one parse.
type cfile struct {
	cfg   Config
	data  []byte
	lines []string // without the line ending
	offs  []int    // byte offset of each line in data
	xml   []byte
}

func load(cfg Config) (*cfile, error) {
	// Opened once and looked at on the descriptor (openFile): the file
	// that is read is the file that was checked.
	f, info, err := openFile(cfg.root, cfg.Path)
	if err != nil {
		if errors.Is(err, sitefs.ErrNotPlain) {
			return nil, errors.New("posture: not a readable configuration file")
		}
		return nil, err
	}
	defer f.Close()
	if info.Size() > maxConfig {
		return nil, errors.New("posture: not a readable configuration file")
	}
	data, err := io.ReadAll(io.LimitReader(f, maxConfig+1))
	if err != nil || len(data) > maxConfig {
		return nil, errors.New("posture: not a readable configuration file")
	}
	c := &cfile{cfg: cfg, data: data}
	off := 0
	for _, l := range bytes.Split(data, []byte("\n")) {
		c.lines = append(c.lines, strings.TrimSuffix(string(l), "\r"))
		c.offs = append(c.offs, off)
		off += len(l) + 1
	}
	return c, nil
}

var xmlComment = regexp.MustCompile(`(?s)<!--.*?-->`)

// xmlText is the file with XML comments blanked. Offsets and line numbers
// are those of the file.
func (c *cfile) xmlText() []byte {
	if c.xml == nil {
		c.xml = xmlComment.ReplaceAllFunc(c.data, func(m []byte) []byte {
			out := bytes.Repeat([]byte(" "), len(m))
			for i, b := range m {
				if b == '\n' || b == '\r' {
					out[i] = b
				}
			}
			return out
		})
	}
	return c.xml
}

func sum(b []byte) string {
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

// edit plans the replacement of line n (from 0). It records the file's
// SHA-256 before and after, the line number, the exact line and its
// replacement. It returns nil when the line could hold a credential, so a
// secret never enters a plan.
func (c *cfile) edit(n int, repl string) *Plan {
	if n < 0 || n >= len(c.lines) {
		return nil
	}
	line := c.lines[n]
	if repl == line || len(line) > maxEditLine || strings.ContainsAny(repl, "\r\n") {
		return nil
	}
	if credWord.MatchString(line) || credWord.MatchString(repl) {
		return nil
	}
	off := c.offs[n]
	after := make([]byte, 0, len(c.data)+len(repl))
	after = append(after, c.data[:off]...)
	after = append(after, repl...)
	after = append(after, c.data[off+len(line):]...)
	return &Plan{Type: PlanEdit, Risk: RiskApprove, Edit: &ConfigEdit{
		File: c.cfg.Path, SHA256: sum(c.data), AfterSHA256: sum(after),
		LineNo: n + 1, Line: line, Replacement: repl, Service: c.cfg.Service,
	}}
}

// lineOf returns the line that holds byte offset off.
func (c *cfile) lineOf(off int) int {
	n := 0
	for i, o := range c.offs {
		if o > off {
			break
		}
		n = i
	}
	return n
}

// editSpan plans the replacement of the bytes [a,b) of the file, which must
// lie on one line.
func (c *cfile) editSpan(a, b int, text string) (int, *Plan) {
	n := c.lineOf(a)
	line := c.lines[n]
	a -= c.offs[n]
	b -= c.offs[n]
	if a < 0 || b > len(line) || a > b {
		return n, nil
	}
	return n, c.edit(n, line[:a]+text+line[b:])
}

// xmlAttr finds an element with an attribute whose value matches val and
// returns the byte span of the value.
func (c *cfile) xmlAttr(elem, attr, val string) (int, int, bool) {
	re := regexp.MustCompile(`(?is)<` + elem + `\b[^>]*?\s` + attr + `\s*=\s*"(` + val + `)"`)
	m := re.FindSubmatchIndex(c.xmlText())
	if m == nil {
		return 0, 0, false
	}
	return m[2], m[3], true
}

func (s *scanner) config(cfg Config) {
	c, err := load(cfg)
	if err != nil {
		s.unread++
		return
	}
	switch cfg.Kind {
	case ConfigNginx:
		s.nginx(c)
	case ConfigApache:
		s.apache(c)
	case ConfigIIS:
		s.iis(c)
	case ConfigTomcatServer:
		s.tomcatServer(c)
	case ConfigTomcatWeb:
		s.tomcatWeb(c)
	case ConfigTomcatUsers:
		info, err := os.Lstat(cfg.Path)
		if err == nil {
			s.credential(cfg.Path, "", false, statFacts(cfg.Path, info))
		}
	case ConfigPHP:
		s.phpIni(c)
	case ConfigDotenv:
		s.dotenv(c)
	case ConfigDjango:
		s.django(c)
	case ConfigNode:
		s.node(c)
	}
}

func cutComment(l, mark string) string {
	if i := strings.Index(l, mark); i >= 0 {
		l = l[:i]
	}
	return l
}

var (
	nginxTokens  = regexp.MustCompile(`^(\s*server_tokens\s+)(\S+?)(\s*;.*)$`)
	nginxIndex   = regexp.MustCompile(`^(\s*autoindex\s+)on(\s*;.*)$`)
	nginxHeader  = regexp.MustCompile(`(?i)^\s*add_header\s+["']?([A-Za-z0-9-]+)["']?\s+(.*)$`)
	nginxTLS     = regexp.MustCompile(`^\s*(listen\s[^;]*\bssl\b|ssl_certificate\s)`)
	plainURLPath = regexp.MustCompile(`^/[A-Za-z0-9._~/-]*$`)
)

type block struct {
	head string
	dirs []string
}

func (s *scanner) nginx(c *cfile) {
	s.headerSource(c.cfg.Path)
	if _, ok := s.bannerFile[ConfigNginx]; !ok {
		s.bannerFile[ConfigNginx] = c.cfg.Path
	}
	var stack []*block
	for i, raw := range c.lines {
		t := cutComment(raw, "#")
		if m := nginxTokens.FindStringSubmatch(t); m != nil {
			s.bannerSet[ConfigNginx] = true
			if m[2] != "off" {
				s.add(KindVersion, c.cfg.Path, i+1, "server_tokens", stripHeader("Server"), c.edit(i, m[1]+"off"+raw[len(m[1])+len(m[2]):]))
			}
		}
		if m := nginxIndex.FindStringSubmatch(t); m != nil {
			s.add(KindListing, c.cfg.Path, i+1, "autoindex", c.edit(i, m[1]+"off"+raw[len(m[1])+2:]))
		}
		if m := nginxHeader.FindStringSubmatch(t); m != nil {
			s.sawHeader(m[1], m[2])
		}
		if nginxTLS.MatchString(t) {
			s.tls = true
		}
		for t != "" {
			seg, brace := t, byte(0)
			if j := strings.IndexAny(t, "{}"); j >= 0 {
				seg, brace, t = t[:j], t[j], t[j+1:]
			} else {
				t = ""
			}
			seg = strings.TrimSpace(seg)
			if brace == '{' {
				if strings.HasPrefix(seg, "location") {
					s.locations = append(s.locations, strings.ToLower(seg))
				}
				stack = append(stack, &block{head: seg})
				continue
			}
			if seg != "" && len(stack) > 0 {
				top := stack[len(stack)-1]
				top.dirs = append(top.dirs, strings.TrimSuffix(seg, ";"))
			}
			if brace == '}' && len(stack) > 0 {
				s.nginxLocation(c, stack[len(stack)-1])
				stack = stack[:len(stack)-1]
			}
		}
	}
}

func (s *scanner) nginxLocation(c *cfile, b *block) {
	f := strings.Fields(b.head)
	if len(f) < 2 || f[0] != "location" {
		return
	}
	status, guarded := false, false
	for _, d := range b.dirs {
		w := strings.Fields(d)[0]
		status = status || w == "stub_status"
		guarded = guarded || w == "allow" || w == "deny" || w == "auth_basic" || w == "internal" || w == "satisfy"
	}
	if !status || guarded {
		return
	}
	path, prefix := f[len(f)-1], true
	if len(f) == 3 {
		switch f[1] {
		case "=":
			prefix = false
		case "^~":
		default:
			return
		}
	}
	if !plainURLPath.MatchString(path) {
		return
	}
	s.add(KindAdminConsole, c.cfg.Path, 0, "stub_status", denyPath(path, prefix, nil))
}

// sawHeader records a response header the server configuration sets.
func (s *scanner) sawHeader(name, value string) {
	n := strings.ToLower(name)
	s.hdrPresent[n] = true
	if n == "content-security-policy" && strings.Contains(strings.ToLower(value), "frame-ancestors") {
		s.hdrPresent["frame-ancestors"] = true
	}
}

var (
	apacheTokens   = regexp.MustCompile(`(?i)^(\s*ServerTokens\s+)(\S+)\s*$`)
	apacheSig      = regexp.MustCompile(`(?i)^(\s*ServerSignature\s+)(\S+)\s*$`)
	apacheOptions  = regexp.MustCompile(`(?i)^(\s*Options)((?:\s+[+-]?[A-Za-z]+)+)\s*$`)
	apacheHeader   = regexp.MustCompile(`(?i)^\s*Header\s+(?:always\s+|onsuccess\s+)?(?:set|append|add|merge|setifempty)\s+["']?([A-Za-z0-9-]+)["']?\s*(.*)$`)
	apacheLocation = regexp.MustCompile(`(?i)^\s*<Location\s+"?([^">\s]+)"?\s*>`)
	apacheHandler  = regexp.MustCompile(`(?i)^\s*SetHandler\s+(server-status|server-info)\s*$`)
)

func (s *scanner) apache(c *cfile) {
	main := !c.cfg.local
	if main {
		s.headerSource(c.cfg.Path)
		if _, ok := s.bannerFile[ConfigApache]; !ok {
			s.bannerFile[ConfigApache] = c.cfg.Path
		}
	}
	loc, handler, guarded := "", "", false
	for i, raw := range c.lines {
		t := raw
		if strings.HasPrefix(strings.TrimSpace(t), "#") {
			continue
		}
		low := strings.ToLower(strings.TrimSpace(t))
		if m := apacheTokens.FindStringSubmatch(t); m != nil && main {
			s.bannerSet[ConfigApache] = true
			if v := strings.ToLower(m[2]); v != "prod" && v != "productonly" {
				s.add(KindVersion, c.cfg.Path, i+1, "ServerTokens", stripHeader("Server"), c.edit(i, m[1]+"Prod"))
			}
		}
		if m := apacheSig.FindStringSubmatch(t); m != nil && !strings.EqualFold(m[2], "off") {
			s.add(KindVersion, c.cfg.Path, i+1, "ServerSignature", c.edit(i, m[1]+"Off"))
		}
		if m := apacheOptions.FindStringSubmatch(t); m != nil {
			if repl, ok := withoutIndexes(strings.Fields(m[2])); ok {
				s.add(KindListing, c.cfg.Path, i+1, "Indexes", c.edit(i, m[1]+" "+repl))
			}
		}
		if m := apacheHeader.FindStringSubmatch(t); m != nil {
			s.sawHeader(m[1], m[2])
		}
		if strings.HasPrefix(low, "sslengine") && strings.HasSuffix(low, "on") {
			s.tls = true
		}
		if strings.HasPrefix(low, "<directory") || strings.HasPrefix(low, "<location") || strings.HasPrefix(low, "<files") {
			s.locations = append(s.locations, low)
		}
		switch {
		case apacheLocation.MatchString(t):
			loc, handler, guarded = apacheLocation.FindStringSubmatch(t)[1], "", false
		case strings.HasPrefix(low, "</location"):
			if handler != "" && !guarded && plainURLPath.MatchString(loc) {
				s.add(KindAdminConsole, c.cfg.Path, 0, handler, denyPath(loc, true, nil))
			}
			loc = ""
		case loc != "":
			if m := apacheHandler.FindStringSubmatch(t); m != nil {
				handler = strings.ToLower(m[1])
			}
			if (strings.HasPrefix(low, "require ") && low != "require all granted") || strings.HasPrefix(low, "allow from") ||
				strings.HasPrefix(low, "deny from") || strings.HasPrefix(low, "order ") || strings.HasPrefix(low, "authtype") {
				guarded = true
			}
		}
	}
}

// withoutIndexes rewrites the arguments of an Options line so that listing
// is off. It reports false when the line does not turn listing on.
func withoutIndexes(args []string) (string, bool) {
	signed, found := false, false
	for _, a := range args {
		signed = signed || strings.HasPrefix(a, "+") || strings.HasPrefix(a, "-")
		found = found || strings.EqualFold(a, "Indexes") || strings.EqualFold(a, "+Indexes")
	}
	if !found {
		return "", false
	}
	var out []string
	for _, a := range args {
		switch {
		case strings.EqualFold(a, "+Indexes"):
			out = append(out, "-Indexes")
		case strings.EqualFold(a, "Indexes"):
			if signed {
				out = append(out, "-Indexes")
			}
		default:
			out = append(out, a)
		}
	}
	if len(out) == 0 {
		return "None", true
	}
	return strings.Join(out, " "), true
}

var iisHeader = regexp.MustCompile(`(?is)<add\s+name\s*=\s*"([A-Za-z0-9-]+)"\s+value\s*=\s*"([^"]*)"`)

func (s *scanner) iis(c *cfile) {
	for _, r := range []struct {
		kind             Kind
		what, elem, attr string
		val, repl        string
	}{
		{KindDebug, "customErrors", "customErrors", "mode", "Off", "RemoteOnly"},
		{KindDebug, "compilation_debug", "compilation", "debug", "true", "false"},
		{KindDebug, "trace", "trace", "enabled", "true", "false"},
		{KindListing, "directoryBrowse", "directoryBrowse", "enabled", "true", "false"},
	} {
		if a, b, ok := c.xmlAttr(r.elem, r.attr, r.val); ok {
			n, plan := c.editSpan(a, b, r.repl)
			s.add(r.kind, c.cfg.Path, n+1, r.what, plan)
		}
	}
	// Banner and header checks apply to the site's own web.config, not to
	// one in a subdirectory.
	docRoot := filepath.Join(s.root, filepath.FromSlash(s.t.DocRoot))
	if c.cfg.local && filepath.Dir(c.cfg.Path) != docRoot {
		return
	}
	s.headerSource(c.cfg.Path)
	text := c.xmlText()
	low := strings.ToLower(string(text))
	if !strings.Contains(low, `enableversionheader="false"`) {
		s.add(KindVersion, c.cfg.Path, 0, "X-AspNet-Version", stripHeader("X-AspNet-Version"))
	}
	if !regexp.MustCompile(`<remove\s+name\s*=\s*"x-powered-by"`).MatchString(low) {
		s.add(KindVersion, c.cfg.Path, 0, "X-Powered-By", stripHeader("X-Powered-By"))
	}
	for _, m := range iisHeader.FindAllSubmatch(text, -1) {
		s.sawHeader(string(m[1]), string(m[2]))
	}
}

var tomcatListings = regexp.MustCompile(`(?is)<param-name>\s*listings\s*</param-name>\s*<param-value>\s*(true)\s*</param-value>`)

func (s *scanner) tomcatServer(c *cfile) {
	if a, b, ok := c.xmlAttr("Connector", "xpoweredBy", "true"); ok {
		n, plan := c.editSpan(a, b, "false")
		s.add(KindVersion, c.cfg.Path, n+1, "X-Powered-By", stripHeader("X-Powered-By"), plan)
	}
	if _, _, ok := c.xmlAttr("Connector", "SSLEnabled", "true"); ok {
		s.tls = true
	}
}

func (s *scanner) tomcatWeb(c *cfile) {
	s.headerSource(c.cfg.Path)
	text := c.xmlText()
	if m := tomcatListings.FindSubmatchIndex(text); m != nil {
		n, plan := c.editSpan(m[2], m[3], "false")
		s.add(KindListing, c.cfg.Path, n+1, "listings", plan)
	}
	if bytes.Contains(text, []byte("HttpHeaderSecurityFilter")) {
		for _, h := range []string{"x-content-type-options", "x-frame-options", "strict-transport-security"} {
			s.hdrPresent[h] = true
		}
	}
}

var iniSetting = regexp.MustCompile(`(?i)^(\s*(display_errors|expose_php)\s*=\s*)("?)(on|1|true|yes|stdout|stderr)("?\s*(?:;.*)?)$`)

func (s *scanner) phpIni(c *cfile) {
	for i, raw := range c.lines {
		m := iniSetting.FindStringSubmatch(raw)
		if m == nil {
			continue
		}
		edit := c.edit(i, m[1]+m[3]+"Off"+m[5])
		if strings.EqualFold(m[2], "display_errors") {
			s.add(KindDebug, c.cfg.Path, i+1, "display_errors", edit)
		} else {
			s.add(KindVersion, c.cfg.Path, i+1, "expose_php", stripHeader("X-Powered-By"), edit)
		}
	}
}

// envSetting matches the debug switches of a .env file. No other key's value
// is looked at.
var envSetting = regexp.MustCompile(`^(\s*(?:export\s+)?(APP_DEBUG|DEBUG|FLASK_DEBUG|NODE_ENV|FLASK_ENV)\s*=\s*["']?)([A-Za-z0-9]+)(["']?\s*)$`)

func (s *scanner) dotenv(c *cfile) {
	for i, raw := range c.lines {
		m := envSetting.FindStringSubmatch(raw)
		if m == nil {
			continue
		}
		v, off := strings.ToLower(m[3]), "false"
		switch m[2] {
		case "NODE_ENV", "FLASK_ENV":
			if v != "development" {
				continue
			}
			off = "production"
		default:
			if v != "true" && v != "1" && v != "on" && v != "yes" {
				continue
			}
			if v == "1" {
				off = "0"
			}
		}
		s.add(KindDebug, c.cfg.Path, i+1, m[2], c.edit(i, m[1]+off+m[4]))
	}
}

var djangoDebug = regexp.MustCompile(`^(DEBUG\s*=\s*)True(\s*(?:#.*)?)$`)

func (s *scanner) django(c *cfile) {
	for i, raw := range c.lines {
		if m := djangoDebug.FindStringSubmatch(raw); m != nil {
			s.add(KindDebug, c.cfg.Path, i+1, "DEBUG", c.edit(i, m[1]+"False"+m[2]))
		}
	}
}

// node reads package.json. An Express application announces itself and sets
// no security header unless it loads helmet.
func (s *scanner) node(c *cfile) {
	if !bytes.Contains(c.data, []byte(`"express"`)) {
		return
	}
	s.headerSource(c.cfg.Path)
	if bytes.Contains(c.data, []byte(`"helmet"`)) {
		for _, h := range wantHeaders {
			s.hdrPresent[strings.ToLower(h.name)] = true
		}
		return
	}
	s.add(KindVersion, c.cfg.Path, 0, "X-Powered-By", stripHeader("X-Powered-By"))
}
