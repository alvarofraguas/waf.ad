package frontdoor

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"web-edge-agent/internal/pack"
)

// The state files the front door keeps across a restart.

func noWebServer(netip.AddrPort) (net.Conn, error) {
	return nil, errors.New("no web server in this test")
}

func stateServer(t *testing.T, dir string, log *bytes.Buffer, now time.Time) *Server {
	t.Helper()
	cfg, err := FromPack(fixturePack(t))
	if err != nil {
		t.Fatal(err)
	}
	s, err := New(cfg, Options{Dial: noWebServer, StateDir: dir, Log: log, Now: func() time.Time { return now }})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	return s
}

// A state file that cannot be used never keeps the front door from
// starting: New succeeds, says so once, and a new key is generated.
func TestFrontDoorStartsWithCorruptState(t *testing.T) {
	now := time.Date(2026, 12, 6, 10, 0, 0, 0, time.UTC)
	for name, garbage := range map[string]string{
		"garbage":       "\x00\x01 this is not a state file",
		"cut short":     `{"schema":1,"key":"00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff","sessions":[{"hash":"ab`,
		"no key":        `{"schema":1,"sessions":[]}`,
		"a short key":   `{"schema":1,"key":"0011"}`,
		"wrong type":    `{"schema":1,"key":17}`,
		"not an object": `[]`,
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			path := filepath.Join(dir, stateFile)
			if err := os.WriteFile(path, []byte(garbage), 0o600); err != nil {
				t.Fatal(err)
			}
			var log bytes.Buffer
			s := stateServer(t, dir, &log, now)
			if n := strings.Count(log.String(), "\n"); n != 1 || !strings.Contains(log.String(), stateFile) || !strings.Contains(log.String(), "new key") {
				t.Fatalf("want one line that names the file, got %d: %q", n, log.String())
			}
			if len(s.key) != 32 || bytes.Equal(s.key, make([]byte, 32)) {
				t.Fatalf("no new key: %x", s.key)
			}
			aside := path + ".corrupt-20261206T100000Z"
			if kept, err := os.ReadFile(aside); err != nil || string(kept) != garbage {
				t.Fatalf("the unusable file was not kept aside: %v", err)
			}
			if err := s.Close(); err != nil {
				t.Fatal(err)
			}
			// What it saved is a state file with the new key, and the next
			// start reads it and says nothing.
			st, err := loadState(dir)
			if err != nil || st.Key != hex.EncodeToString(s.key) || st.Schema != stateSchema {
				t.Fatalf("saved state: %+v, %v", st, err)
			}
			log.Reset()
			again := stateServer(t, dir, &log, now.Add(time.Minute))
			if log.Len() != 0 || !bytes.Equal(again.key, s.key) {
				t.Fatalf("second start: log %q, same key %v", log.String(), bytes.Equal(again.key, s.key))
			}
			again.Close()
		})
	}
}

// A field a newer front door added to the state file is ignored; a higher
// schema number is set aside under its own name, and the front door starts.
func TestFrontDoorReadsNewerState(t *testing.T) {
	now := time.Date(2026, 12, 6, 10, 0, 0, 0, time.UTC)
	dir := t.TempDir()
	var log bytes.Buffer
	first := stateServer(t, dir, &log, now)
	if err := first.Close(); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, stateFile)
	rewrite := func(edit func(map[string]any)) {
		t.Helper()
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		var doc map[string]any
		if err := json.Unmarshal(data, &doc); err != nil {
			t.Fatal(err)
		}
		edit(doc)
		out, _ := json.Marshal(doc)
		if err := os.WriteFile(path, out, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	rewrite(func(doc map[string]any) { doc["added_by_a_newer_build"] = map[string]any{"n": 1} })
	second := stateServer(t, dir, &log, now)
	if log.Len() != 0 || !bytes.Equal(second.key, first.key) {
		t.Fatalf("a state file with a new field was not used: %q", log.String())
	}
	second.Close()

	rewrite(func(doc map[string]any) { doc["schema"] = stateSchema + 1 })
	third := stateServer(t, dir, &log, now)
	defer third.Close()
	if !strings.Contains(log.String(), "newer front door") || bytes.Equal(third.key, first.key) {
		t.Fatalf("a state file of the next schema: %q", log.String())
	}
	if _, err := os.Stat(path + ".newer-20261206T100000Z"); err != nil {
		t.Fatalf("the newer file was not kept aside: %v", err)
	}
}

// The record of the pack in force, as the front door writes it and the
// agent reads it.
func TestInForceRecord(t *testing.T) {
	dir := t.TempDir()
	if _, ok, err := ReadInForce(dir); ok || err != nil {
		t.Fatalf("no record yet: %v, %v", ok, err)
	}
	raw := []byte("the signed pack as it was read")
	now := time.Date(2026, 12, 6, 10, 0, 0, 0, time.UTC)
	if err := WriteInForce(dir, 7, raw, now); err != nil {
		t.Fatal(err)
	}
	rec, ok, err := ReadInForce(dir)
	if err != nil || !ok || rec.Sequence != 7 || rec.PackSHA256 != PackHash(raw) || !rec.LoadedAt.Equal(now) || rec.Schema != 1 {
		t.Fatalf("record: %+v, %v, %v", rec, ok, err)
	}
	if kept, err := os.ReadFile(filepath.Join(dir, FilePrevPack)); err != nil || !bytes.Equal(kept, raw) {
		t.Fatalf("the pack was not kept: %v", err)
	}
	if left, _ := filepath.Glob(filepath.Join(dir, "*.tmp*")); len(left) != 0 {
		t.Fatalf("temporary files left: %v", left)
	}
	path := filepath.Join(dir, FileInForce)
	for name, content := range map[string]string{
		"garbage":      "not a record",
		"next schema":  `{"schema":2,"sequence":9}`,
		"too large":    `{"schema":1,"sequence":9,"pad":"` + strings.Repeat("x", maxInForce) + `"}`,
		"wrong number": `{"schema":1,"sequence":-1}`,
	} {
		if err := os.WriteFile(path, []byte(content), 0o640); err != nil {
			t.Fatal(err)
		}
		if rec, ok, err := ReadInForce(dir); err == nil || ok {
			t.Errorf("%s: read as %+v", name, rec)
		}
	}
}

// fromPackErrors returns the format string of every refusal in FromPack and
// in the template reader it calls, as the source has them.
func fromPackErrors(t *testing.T) []string {
	t.Helper()
	data, err := os.ReadFile("config.go")
	if err != nil {
		t.Fatal(err)
	}
	src := string(data)
	var formats []string
	for _, name := range []string{"FromPack", "templateSegs"} {
		_, rest, ok := strings.Cut(src, "\nfunc "+name+"(")
		if !ok {
			t.Fatalf("func %s not found in config.go", name)
		}
		body, _, _ := strings.Cut(rest, "\n}\n")
		if n := strings.Count(body, "return nil, "); n != strings.Count(body, "return nil, fmt.Errorf(\"")+strings.Count(body, "return nil, err\n") {
			t.Fatalf("func %s has a refusal this test cannot read (%d returns)", name, n)
		}
		for _, m := range regexp.MustCompile(`return nil, fmt\.Errorf\("((?:[^"\\]|\\.)*)"`).FindAllStringSubmatch(body, -1) {
			formats = append(formats, strings.ReplaceAll(m[1], `\"`, `"`))
		}
	}
	return formats
}

// Every input FromPack refuses also gives a pack.Validate problem, so
// packsign refuses to sign it and "agent addpack" and the front door agree
// on what a usable pack is. The table is checked against the source: a
// refusal added to FromPack without a row here fails the test.
func TestValidateCoversFromPack(t *testing.T) {
	long := strings.Repeat("r", maxRecRule+1)
	al := func(key string, values ...string) func(*pack.SitePart) {
		return func(s *pack.SitePart) { s.Allowlists[key] = values }
	}
	var cookies []string
	for i := 0; i <= maxSessionCookies; i++ {
		cookies = append(cookies, fmt.Sprintf("sid%d", i))
	}
	const (
		errHost     = "frontdoor: site host %q is not a host name"
		errChange   = "frontdoor: unknown front-door change %q"
		errCSPHash  = "frontdoor: %s: %q is not sha256-, sha384- or sha512- and its base64"
		errCookies  = "frontdoor: session-cookie names %d cookies; at most %d are tracked"
		errCapture  = "frontdoor: login-capture %q must be header:Name or cookie:name"
		errMark     = "frontdoor: path %q has unknown mark %q"
		errExcept   = "frontdoor: rule %q cannot have a path exception"
		errBinding  = "frontdoor: binding %q must have one {name} and bind to account or captured"
		errTemplate = "frontdoor: path template %q must start with /"
		errStar     = "frontdoor: path template %q: * must be last"
	)
	rows := []struct {
		name   string
		format string
		edit   func(*pack.SitePart)
	}{
		{"host record name", errHost, func(s *pack.SitePart) { s.Host = "web fixture" }},
		{"site-hosts", errHost, al("site-hosts", "www.fixture.example", "bad host")},
		{"site-hosts port", errHost, al("site-hosts", "www.fixture.example:")},
		{"site-hosts bracket", errHost, al("site-hosts", "[2001:db8::1")},
		{"unknown change", errChange, al("front-door-changes", "hsts", "teleport")},
		{"csp hash", errCSPHash, al("csp-script-hashes", "'unsafe-inline'")},
		{"csp style hash", errCSPHash, al("csp-style-hashes", "'unsafe-inline'")},
		{"too many cookies", errCookies, al("session-cookie", cookies...)},
		{"capture form", errCapture, al("login-capture", "body:user")},
		{"unknown mark", errMark, func(s *pack.SitePart) { s.PathMarks["/x"] = []string{"login", "teleport"} }},
		{"path mark template", errTemplate, func(s *pack.SitePart) { s.PathMarks["login"] = []string{"login"} }},
		{"path mark star", errStar, func(s *pack.SitePart) { s.PathMarks["/a/*/b"] = []string{"login"} }},
		{"admin template", errTemplate, al("admin:panel", "alice")},
		{"admin empty template", errTemplate, al("admin:", "alice")},
		{"admin star", errStar, al("admin:/*/panel", "alice")},
		{"forbidden-fields template", errTemplate, al("forbidden-fields:profile", "role")},
		{"forbidden-fields star", errStar, al("forbidden-fields:/*/profile", "role")},
		{"except no rule", errExcept, al("except:", "/health")},
		{"except long rule", errExcept, al("except:"+long, "/health")},
		{"except template", errTemplate, al("except:session.required", "health")},
		{"except star", errStar, al("except:session.required", "/*/health")},
		{"binding template", errTemplate, func(s *pack.SitePart) { s.Bindings["account/{id}"] = "account" }},
		{"binding star", errStar, func(s *pack.SitePart) { s.Bindings["/*/{id}"] = "account" }},
		{"binding no name", errBinding, func(s *pack.SitePart) { s.Bindings["/account"] = "account" }},
		{"binding two names", errBinding, func(s *pack.SitePart) { s.Bindings["/a/{x}/{y}"] = "account" }},
		{"binding target", errBinding, func(s *pack.SitePart) { s.Bindings["/account/{id}"] = "user" }},
	}
	// Each rule the front door does not except per path.
	if len(notExcepted) < 8 {
		t.Fatalf("notExcepted has %d rules", len(notExcepted))
	}
	for rule := range notExcepted {
		rows = append(rows, struct {
			name   string
			format string
			edit   func(*pack.SitePart)
		}{"except " + rule, errExcept, al("except:"+rule, "/health")})
	}

	base := fixturePack(t)
	if _, err := FromPack(base); err != nil {
		t.Fatalf("the fixture pack: %v", err)
	}
	baseline := len(pack.Validate(base.Site, base.Rule))

	covered := map[string]bool{}
	for _, row := range rows {
		t.Run(row.name, func(t *testing.T) {
			p := fixturePack(t)
			for _, m := range []*map[string][]string{&p.Site.Allowlists, &p.Site.PathMarks} {
				if *m == nil {
					*m = map[string][]string{}
				}
			}
			if p.Site.Bindings == nil {
				p.Site.Bindings = map[string]string{}
			}
			row.edit(&p.Site)
			_, err := FromPack(p)
			if err == nil {
				t.Fatal("FromPack accepts this input; the row tests nothing")
			}
			pattern := regexp.QuoteMeta(row.format)
			pattern = strings.NewReplacer("%q", `".*"`, "%d", `\d+`, "%s", `[a-z-]+`).Replace(pattern)
			if !regexp.MustCompile("^" + pattern + "$").MatchString(err.Error()) {
				t.Fatalf("FromPack refuses it for another reason: %v", err)
			}
			covered[row.format] = true
			problems := pack.Validate(p.Site, p.Rule)
			if len(problems) <= baseline {
				t.Fatalf("FromPack refuses the pack (%v) and pack.Validate reports nothing: packsign would sign it", err)
			}
		})
	}
	for _, format := range fromPackErrors(t) {
		if format == "frontdoor: no pack" {
			continue // not an input: there is no pack to validate
		}
		if !covered[format] {
			t.Errorf("FromPack refuses with %q and no row of this test gives that input", format)
		}
	}
}
