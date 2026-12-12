package posture

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"testing"
)

// otherUID is an account that owns nothing in a fixture tree.
const otherUID = 4242

// webGID is the web account's group in the fixture targets.
var webGID uint32 = 4243

// fixture copies testdata/<name> into a temporary directory and returns it.
// Git cannot hold a .env, a .git directory or a mode, so the tree is stored
// with stand-in names: a "dot." prefix becomes ".", a ".fixture" suffix is
// dropped, and modes.txt lists the modes that are not 0644 and 0755.
func fixture(t *testing.T, name string) string {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("fixture trees carry Unix modes")
	}
	src := filepath.Join("testdata", name)
	dst := filepath.Join(t.TempDir(), name)
	real := func(n string) string {
		n = strings.TrimSuffix(n, ".fixture")
		if strings.HasPrefix(n, "dot.") {
			n = n[3:]
		}
		return n
	}
	err := filepath.WalkDir(src, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(src, p)
		if rel == "modes.txt" {
			return nil
		}
		parts := strings.Split(rel, string(filepath.Separator))
		for i := range parts {
			parts[i] = real(parts[i])
		}
		out := filepath.Join(dst, filepath.Join(parts...))
		if d.IsDir() {
			if err := os.MkdirAll(out, 0o755); err != nil {
				return err
			}
			return os.Chmod(out, 0o755)
		}
		b, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		if err := os.WriteFile(out, b, 0o644); err != nil {
			return err
		}
		return os.Chmod(out, 0o644)
	})
	if err != nil {
		t.Fatal(err)
	}
	if f, err := os.Open(filepath.Join(src, "modes.txt")); err == nil {
		defer f.Close()
		sc := bufio.NewScanner(f)
		for sc.Scan() {
			w := strings.Fields(sc.Text())
			if len(w) != 2 {
				continue
			}
			m, err := strconv.ParseUint(w[1], 8, 32)
			if err != nil {
				t.Fatal(err)
			}
			if err := os.Chmod(filepath.Join(dst, filepath.FromSlash(w[0])), fs.FileMode(m)); err != nil {
				t.Fatal(err)
			}
		}
	}
	return dst
}

// snapshot is every path of a tree with its mode and the hash of its bytes.
func snapshot(t *testing.T, root string) string {
	t.Helper()
	var b strings.Builder
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(root, p)
		fmt.Fprintf(&b, "%s %v", rel, info.Mode())
		if info.Mode().IsRegular() {
			data, err := os.ReadFile(p)
			if err != nil {
				return err
			}
			h := sha256.Sum256(data)
			fmt.Fprintf(&b, " %s", hex.EncodeToString(h[:]))
		}
		b.WriteString("\n")
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return b.String()
}

type stack struct {
	name   string
	target func(root string) Target
	// want is every finding as "kind what path", path relative to the tree.
	want []string
}

var stacks = []stack{
	{"nginx", func(r string) Target {
		return Target{Site: "shop", Root: r, DocRoot: "html", Web: Account{Known: true, UID: otherUID, GIDs: []uint32{webGID}},
			Configs: []Config{{Kind: ConfigNginx, Path: filepath.Join(r, "conf/nginx.conf"), Service: "nginx"}}}
	}, []string{
		"directory_listing_on autoindex conf/nginx.conf",
		"exposed_admin_console stub_status conf/nginx.conf",
		"exposed_secret_file backup html/backup.sql",
		"exposed_secret_file env html/.env",
		"exposed_secret_file key html/server.key",
		"missing_security_header Referrer-Policy conf/nginx.conf",
		"missing_security_header Strict-Transport-Security conf/nginx.conf",
		"missing_security_header X-Content-Type-Options conf/nginx.conf",
		"missing_security_header X-Frame-Options conf/nginx.conf",
		"version_disclosure server_tokens conf/nginx.conf",
		"world_writable  html/downloads",
	}},
	{"apache", func(r string) Target {
		return Target{Site: "intranet", Root: r, DocRoot: "htdocs", Web: Account{Known: true, UID: otherUID, GIDs: []uint32{webGID}},
			Configs: []Config{{Kind: ConfigApache, Path: filepath.Join(r, "conf/httpd.conf"), Service: "httpd"}}}
	}, []string{
		"directory_listing_on Indexes conf/httpd.conf",
		"directory_listing_on Indexes htdocs/docs/.htaccess",
		"exposed_admin_console server-status conf/httpd.conf",
		"exposed_secret_file credential htdocs/.htpasswd",
		"exposed_secret_file vcs htdocs/.git",
		"missing_security_header Referrer-Policy conf/httpd.conf",
		"missing_security_header Strict-Transport-Security conf/httpd.conf",
		"missing_security_header X-Frame-Options conf/httpd.conf",
		"version_disclosure ServerSignature conf/httpd.conf",
		"version_disclosure ServerTokens conf/httpd.conf",
	}},
	{"iis", func(r string) Target {
		return Target{Site: "portal", Root: filepath.Join(r, "wwwroot"), Service: "W3SVC", Web: Account{Known: true, UID: otherUID, GIDs: []uint32{webGID}}}
	}, []string{
		"credential_in_config password wwwroot/web.config",
		"debug_mode_on compilation_debug wwwroot/web.config",
		"debug_mode_on customErrors wwwroot/web.config",
		"directory_listing_on directoryBrowse wwwroot/web.config",
		"executable_upload_dir scripts_run wwwroot/uploads",
		"exposed_secret_file backup wwwroot/web.config.bak",
		"missing_security_header Referrer-Policy wwwroot/web.config",
		"missing_security_header X-Content-Type-Options wwwroot/web.config",
		"version_disclosure X-AspNet-Version wwwroot/web.config",
		"version_disclosure X-Powered-By wwwroot/web.config",
	}},
	{"tomcat", func(r string) Target {
		return Target{Site: "app", Root: filepath.Join(r, "webapps"), Web: Account{Known: true, UID: otherUID, GIDs: []uint32{webGID}},
			Configs: []Config{
				{Kind: ConfigTomcatServer, Path: filepath.Join(r, "conf/server.xml"), Service: "tomcat10"},
				{Kind: ConfigTomcatWeb, Path: filepath.Join(r, "conf/web.xml"), Service: "tomcat10"},
				{Kind: ConfigTomcatUsers, Path: filepath.Join(r, "conf/tomcat-users.xml")},
			}}
	}, []string{
		"credential_in_config password conf/tomcat-users.xml",
		"directory_listing_on listings conf/web.xml",
		"exposed_admin_console tomcat_manager webapps/manager",
		"missing_security_header Referrer-Policy conf/web.xml",
		"missing_security_header X-Content-Type-Options conf/web.xml",
		"missing_security_header X-Frame-Options conf/web.xml",
		"version_disclosure X-Powered-By conf/server.xml",
	}},
	{"php", func(r string) Target {
		return Target{Site: "blog", Root: filepath.Join(r, "www"), Web: Account{Known: true, UID: otherUID, GIDs: []uint32{webGID}},
			Configs: []Config{{Kind: ConfigPHP, Path: filepath.Join(r, "php.ini"), Service: "php8.3-fpm"}}}
	}, []string{
		"credential_in_config password www/config.php",
		"debug_mode_on display_errors php.ini",
		"executable_upload_dir script_present www/uploads",
		"exposed_admin_console phpmyadmin www/phpmyadmin",
		"exposed_secret_file backup www/dump.sql.gz",
		"version_disclosure expose_php php.ini",
		"world_writable  www/index.php",
		"world_writable  www/uploads",
	}},
	{"laravel", func(r string) Target {
		return Target{Site: "store", Root: r, DocRoot: "public", Service: "php8.3-fpm", Web: Account{Known: true, UID: otherUID, GIDs: []uint32{webGID}}}
	}, []string{
		"credential_in_config app_key .env",
		"debug_mode_on APP_DEBUG .env",
		"exposed_secret_file env public/.env.backup",
		"world_writable  storage",
	}},
	{"django", func(r string) Target {
		return Target{Site: "api", Root: r, DocRoot: "public", Service: "gunicorn", Web: Account{Known: true, UID: otherUID, GIDs: []uint32{webGID}}}
	}, []string{
		"credential_in_config secret_key mysite/settings.py",
		"debug_mode_on DEBUG mysite/settings.py",
		"exposed_secret_file database public/data.db",
	}},
	{"node", func(r string) Target {
		return Target{Site: "portal", Root: r, DocRoot: "public", Service: "portal", Web: Account{Known: true, UID: otherUID, GIDs: []uint32{webGID}}}
	}, []string{
		"credential_in_config secret .env",
		"debug_mode_on NODE_ENV .env",
		"exposed_secret_file credential public/.npmrc",
		"missing_security_header Referrer-Policy package.json",
		"missing_security_header X-Content-Type-Options package.json",
		"missing_security_header X-Frame-Options package.json",
		"version_disclosure X-Powered-By package.json",
	}},
}

func scan(t *testing.T, st stack) (string, Report) {
	t.Helper()
	root := fixture(t, st.name)
	r, err := Scan(st.target(root))
	if err != nil {
		t.Fatal(err)
	}
	return root, r
}

func TestFindings(t *testing.T) {
	for _, st := range stacks {
		t.Run(st.name, func(t *testing.T) {
			root, r := scan(t, st)
			var got []string
			for _, f := range r.Findings {
				rel, err := filepath.Rel(root, f.Path)
				if err != nil {
					t.Fatal(err)
				}
				got = append(got, fmt.Sprintf("%s %s %s", f.Kind, f.What, filepath.ToSlash(rel)))
				if f.Reason == "" || f.Site == "" {
					t.Errorf("%s: no reason or site", f.Key)
				}
				if len(f.Plans) == 0 {
					t.Errorf("%s: no fix plan", f.Key)
				}
			}
			sort.Strings(got)
			want := append([]string(nil), st.want...)
			sort.Strings(want)
			if strings.Join(got, "\n") != strings.Join(want, "\n") {
				t.Errorf("findings:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
			}
			if r.Unread != 0 || len(r.Dropped) != 0 {
				t.Errorf("unread %d, dropped %v", r.Unread, r.Dropped)
			}
		})
	}
}

// TestScanOnlyReads proves the scan leaves every byte and mode as it was.
func TestScanOnlyReads(t *testing.T) {
	for _, st := range stacks {
		root := fixture(t, st.name)
		before := snapshot(t, root)
		if _, err := Scan(st.target(root)); err != nil {
			t.Fatal(err)
		}
		if snapshot(t, root) != before {
			t.Errorf("%s: the scan changed the tree", st.name)
		}
	}
}

// TestNoSecretInOutput: every secret value in the fixtures holds the word
// CANARY. It must not be in a finding, a plan, or an error of Apply.
func TestNoSecretInOutput(t *testing.T) {
	for _, st := range stacks {
		root, r := scan(t, st)
		found := false
		filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
			if err == nil && d.Type().IsRegular() {
				b, _ := os.ReadFile(p)
				found = found || strings.Contains(string(b), "CANARY")
			}
			return nil
		})
		if !found {
			t.Fatalf("%s: the fixture holds no canary, so this test proves nothing", st.name)
		}
		js, err := json.Marshal(r)
		if err != nil {
			t.Fatal(err)
		}
		out := string(js) + fmt.Sprintf("%+v %#v", r, r)
		a := Applier{Edge: func(EdgeFix) error { return nil }}
		for _, f := range r.Findings {
			for _, p := range f.Plans {
				if p.Edit != nil {
					out += fmt.Sprintf("%+v", *p.Edit)
				}
				// Every edit here names a service and there is no reloader,
				// so nothing is written; the error text is checked.
				if err := a.Apply(p); err != nil {
					out += err.Error()
				}
			}
		}
		if strings.Contains(out, "CANARY") {
			t.Errorf("%s: a secret value is in the output", st.name)
		}
	}
}

// TestEditNeverHoldsCredentialLine: in a one-line web.config the debug
// switch shares its line with a connection string. No edit is planned for
// it, so the line is not recorded.
func TestEditNeverHoldsCredentialLine(t *testing.T) {
	dir := t.TempDir()
	one := `<configuration><connectionStrings><add connectionString="Password=dummy-CANARY-one-line;"/></connectionStrings><system.web><compilation debug="true"/></system.web></configuration>`
	if err := os.WriteFile(filepath.Join(dir, "web.config"), []byte(one), 0o640); err != nil {
		t.Fatal(err)
	}
	r, err := Scan(Target{Site: "s", Root: dir})
	if err != nil {
		t.Fatal(err)
	}
	seen := false
	for _, f := range r.Findings {
		if f.What == "compilation_debug" {
			seen = true
			if len(f.Plans) != 0 {
				t.Errorf("an edit was planned for a line that holds a credential")
			}
		}
	}
	if !seen {
		t.Fatal("the debug switch was not found")
	}
	if js, _ := json.Marshal(r); strings.Contains(string(js), "CANARY") {
		t.Error("a secret value is in the output")
	}
}

func TestRiskTiers(t *testing.T) {
	n := 0
	for _, st := range stacks {
		_, r := scan(t, st)
		for _, f := range r.Findings {
			for _, p := range f.Plans {
				n++
				want := RiskApprove
				switch {
				case p.Edge != nil:
					want = RiskAuto
				case p.Perm != nil && f.Kind == KindWorldWritable:
					want = RiskAuto
					if p.Perm.New.Mode != p.Perm.Prior.Mode&^0o002 {
						t.Errorf("%s: world-write plan changes more than that bit", f.Key)
					}
				case p.Perm != nil && (f.Kind == KindSecretFile || f.Kind == KindCredential):
					if p.Perm.New.Mode&0o077 == 0 && p.Perm.New.UID == p.Perm.Prior.UID {
						want = RiskAuto
					}
				}
				if p.Risk != want {
					t.Errorf("%s %s: risk %s, want %s", f.Key, p.Type, p.Risk, want)
				}
				if p.ID == "" {
					t.Errorf("%s: plan has no id", f.Key)
				}
			}
		}
	}
	if n < 60 {
		t.Fatalf("only %d plans checked", n)
	}
	// The floor: a builder cannot mark an owner change, a widened mode, or a
	// configuration edit as auto.
	for _, p := range []Plan{
		{Type: PlanPerm, Risk: RiskAuto, Perm: &PermChange{Prior: PermState{Mode: 0o644, UID: 33}, New: PermState{Mode: 0o644}}},
		{Type: PlanPerm, Risk: RiskAuto, Perm: &PermChange{Prior: PermState{Mode: 0o600}, New: PermState{Mode: 0o644}}},
		{Type: PlanPerm, Risk: RiskAuto, Perm: &PermChange{Prior: PermState{Mode: 0o755}, New: PermState{Mode: 0o655}}},
		{Type: PlanEdit, Risk: RiskAuto, Edit: &ConfigEdit{File: "x"}},
		{Type: PlanEdit, Risk: RiskAuto, Edge: &EdgeFix{Op: EdgeDenyPath}},
	} {
		if got := p.sealed().Risk; got != RiskApprove {
			t.Errorf("%+v sealed as %s", p, got)
		}
	}
}

func TestEdgePlans(t *testing.T) {
	want := map[string]EdgeFix{
		"nginx html/.env":            {Op: EdgeDenyPath, Path: "/.env"},
		"apache htdocs/.git":         {Op: EdgeDenyPath, Path: "/.git/", Prefix: true},
		"apache conf/httpd.conf":     {Op: EdgeDenyPath, Path: "/server-status", Prefix: true},
		"nginx conf/nginx.conf":      {Op: EdgeDenyPath, Path: "/nginx_status", Prefix: true},
		"php www/uploads":            {Op: EdgeDenyPath, Path: "/uploads/", Prefix: true, Ext: scriptExtList},
		"php www/phpmyadmin":         {Op: EdgeDenyPath, Path: "/phpmyadmin/", Prefix: true},
		"tomcat webapps/manager":     {Op: EdgeDenyPath, Path: "/manager/", Prefix: true},
		"laravel public/.env.backup": {Op: EdgeDenyPath, Path: "/.env.backup"},
		"php php.ini":                {Op: EdgeStripHeader, Header: "X-Powered-By"},
		"node package.json":          {Op: EdgeStripHeader, Header: "X-Powered-By"},
	}
	for _, st := range stacks {
		root, r := scan(t, st)
		for _, f := range r.Findings {
			rel, _ := filepath.Rel(root, f.Path)
			w, ok := want[st.name+" "+filepath.ToSlash(rel)]
			if !ok || f.Kind == KindMissingHeader || f.Kind == KindWorldWritable {
				continue
			}
			for _, p := range f.Plans {
				if p.Edge != nil && p.Edge.Op == w.Op && fmt.Sprint(*p.Edge) == fmt.Sprint(w) {
					delete(want, st.name+" "+filepath.ToSlash(rel))
				}
			}
		}
	}
	for k, w := range want {
		t.Errorf("%s: no edge plan %+v", k, w)
	}
	// A header the front door adds has a fixed value.
	_, r := scan(t, stacks[0])
	for _, f := range r.Findings {
		if f.Kind == KindMissingHeader && f.What == "Strict-Transport-Security" {
			if e := f.Plans[0].Edge; e.Op != EdgeAddHeader || e.Value != "max-age=31536000" {
				t.Errorf("hsts plan %+v", e)
			}
		}
	}
}

func TestURLBaseAndOddNames(t *testing.T) {
	dir := t.TempDir()
	os.MkdirAll(filepath.Join(dir, "pub", "a b"), 0o755)
	os.WriteFile(filepath.Join(dir, "pub", "a b", "old site.bak"), []byte("x"), 0o600)
	r, err := Scan(Target{Site: "s", Root: dir, DocRoot: "pub/", URLBase: "shop"})
	if err != nil {
		t.Fatal(err)
	}
	if len(r.Findings) != 1 || r.Findings[0].Plans[0].Edge.Path != "/shop/a%20b/old%20site.bak" {
		t.Fatalf("findings %+v", r.Findings)
	}
}

func TestCodeWritableByWebAccount(t *testing.T) {
	root := fixture(t, "php")
	info, err := os.Stat(filepath.Join(root, "www", "config.php"))
	if err != nil {
		t.Fatal(err)
	}
	ff := statFacts("", info)
	os.Chmod(filepath.Join(root, "www", "config.php"), 0o664)

	find := func(tg Target, rel string) Finding {
		t.Helper()
		r, err := Scan(tg)
		if err != nil {
			t.Fatal(err)
		}
		for _, f := range r.Findings {
			if f.Kind == KindCodeWritable && f.Path == filepath.Join(root, "www", rel) {
				return f
			}
		}
		t.Fatalf("no code_writable finding for %s", rel)
		return Finding{}
	}
	// Through the group: the plan takes group-write away and waits for approval.
	tg := Target{Site: "blog", Root: filepath.Join(root, "www"), Web: Account{Known: true, UID: otherUID, GIDs: []uint32{ff.gid}}}
	f := find(tg, "config.php")
	p := f.Plans[0]
	if f.What != "group" || p.Risk != RiskApprove || p.Perm.New != (PermState{Mode: 0o644, UID: ff.uid, GID: ff.gid}) {
		t.Errorf("group plan %+v %+v", f, p.Perm)
	}
	before := snapshot(t, root)
	if err := (Applier{}).Apply(p); err != nil {
		t.Fatal(err)
	}
	if snapshot(t, root) == before {
		t.Error("apply changed nothing")
	}
	if err := (Applier{}).Apply(p.Undo()); err != nil {
		t.Fatal(err)
	}
	if snapshot(t, root) != before {
		t.Error("undo did not restore the mode")
	}

	// As owner: the plan hands the file to the code owner, keeps the web
	// account reading through its group, and waits for approval.
	tg.Web = Account{Known: true, UID: ff.uid, GIDs: []uint32{7777}}
	tg.CodeUID = 0
	f = find(tg, "index.php")
	p = f.Plans[0]
	if f.What != "owner" || p.Risk != RiskApprove || p.Perm.Prior.Mode != 0o666 || p.Perm.New != (PermState{Mode: 0o646, UID: 0, GID: 7777}) {
		t.Errorf("owner plan %+v %+v", f, p.Perm)
	}
	var calls []string
	a := Applier{chown: func(path string, uid, gid int) error {
		calls = append(calls, fmt.Sprintf("%s %d %d", filepath.Base(path), uid, gid))
		return nil
	}}
	if err := a.Apply(p); err != nil {
		t.Fatal(err)
	}
	if len(calls) != 1 || calls[0] != "index.php 0 7777" {
		t.Errorf("chown calls %v", calls)
	}
	// A setuid or setgid file of the web account is reported with no plan:
	// handing it to the code owner would run it as that owner.
	for _, mode := range []os.FileMode{0o4766, 0o2766} {
		os.Chmod(filepath.Join(root, "www", "index.php"), mode)
		if st, err := os.Stat(filepath.Join(root, "www", "index.php")); err != nil || st.Mode()&(os.ModeSetuid|os.ModeSetgid) == 0 {
			continue // the system took the bit away (setgid outside one's groups)
		}
		if f := find(tg, "index.php"); len(f.Plans) != 0 {
			t.Errorf("mode %o: plan %+v", mode, f.Plans[0].Perm)
		}
	}
	os.Chmod(filepath.Join(root, "www", "index.php"), 0o666)
	// The applier refuses such a plan whoever wrote it.
	for _, bad := range []PermChange{
		{Path: p.Perm.Path, Prior: p.Perm.Prior, New: PermState{Mode: 0o4755, UID: 0, GID: p.Perm.Prior.GID}},
		{Path: p.Perm.Path, Prior: p.Perm.Prior, New: PermState{Mode: 0o2755, UID: p.Perm.Prior.UID, GID: 7777}},
	} {
		if err := a.Apply(Plan{Type: PlanPerm, Perm: &bad}); err == nil {
			t.Errorf("applied %+v", bad.New)
		}
	}

	// A web account the caller does not know gives no finding.
	tg.Web = Account{}
	r, _ := Scan(tg)
	for _, f := range r.Findings {
		if f.Kind == KindCodeWritable {
			t.Errorf("finding without a known account: %s", f.Key)
		}
	}
}

func TestSecretOwnedByWebAccountGoesOwnerOnly(t *testing.T) {
	root := fixture(t, "laravel")
	info, _ := os.Stat(filepath.Join(root, ".env"))
	ff := statFacts("", info)
	r, err := Scan(Target{Site: "store", Root: root, DocRoot: "public", Web: Account{Known: true, UID: ff.uid}})
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range r.Findings {
		if f.Kind != KindCredential {
			continue
		}
		p := f.Plans[0]
		if p.Risk != RiskAuto || p.Perm.Prior.Mode != 0o644 || p.Perm.New.Mode != 0o600 {
			t.Errorf("plan %+v", p.Perm)
		}
		if f.Line != 2 {
			t.Errorf("line %d", f.Line)
		}
		return
	}
	t.Fatal("no credential finding")
}

func TestLimit(t *testing.T) {
	dir := t.TempDir()
	for i := 0; i < 5; i++ {
		os.WriteFile(filepath.Join(dir, fmt.Sprintf("f%d.bak", i)), nil, 0o600)
	}
	r, err := Scan(Target{Root: dir, Limit: 3})
	if err != nil {
		t.Fatal(err)
	}
	if len(r.Findings) != 3 || r.Dropped[KindSecretFile] != 2 {
		t.Fatalf("%d findings, dropped %v", len(r.Findings), r.Dropped)
	}
}

func TestClassify(t *testing.T) {
	for name, want := range map[string]secretClass{
		".env": classEnv, ".env.production": classEnv, ".env.example": "", "id_rsa": classKey, "site.pfx": classKey,
		"cert.pem": classPEM, ".htpasswd": classCredential, "db.sqlite3": classDatabase, "index.php~": classBackup,
		"dump.sql.gz": classBackup, "site-backup.zip": classBackup, "catalog.zip": "", "index.html": "", "app.js": "",
	} {
		if got := classify(name); got != want {
			t.Errorf("classify(%q) = %q, want %q", name, got, want)
		}
	}
	dir := t.TempDir()
	dash := strings.Repeat("-", 5)
	os.WriteFile(filepath.Join(dir, "k.pem"), []byte(dash+"BEGIN PRIVATE KEY"+dash+"\ndummy\n"), 0o600)
	os.WriteFile(filepath.Join(dir, "c.pem"), []byte(dash+"BEGIN CERTIFICATE"+dash+"\ndummy\n"), 0o644)
	if sniffPEM(filepath.Join(dir, "k.pem")) != classKey || sniffPEM(filepath.Join(dir, "c.pem")) != "" {
		t.Error("pem header not told apart")
	}
	for line, want := range map[string]bool{
		`$db_password = 'x1';`:                      true,
		`define('DB_PASSWORD', 'x1');`:              true,
		`connectionString="User Id=a;Password=x1;"`: true,
		`SECRET_KEY = os.environ['K']`:              false,
		`'password' => env('DB_PASSWORD'),`:         false,
		`password=""`:                               false,
		`passwordFormat="Clear"`:                    false,
		`DEBUG = True`:                              false,
	} {
		if _, got := hasCredential(line); got != want {
			t.Errorf("hasCredential(%q) = %v", line, got)
		}
	}
}

func TestErrorsAreTyped(t *testing.T) {
	if _, err := Scan(Target{Root: filepath.Join(t.TempDir(), "missing")}); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("missing root: %v", err)
	}
}

// TestServerFilesTogether: a banner directive in one server file covers the
// others, a file reached through a link is read and the plan names the file
// itself, and a server with no directive at all is reported at its default.
func TestServerFilesTogether(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("needs symlinks")
	}
	dir := t.TempDir()
	root := filepath.Join(dir, "html")
	os.MkdirAll(filepath.Join(dir, "sites-available"), 0o755)
	os.MkdirAll(filepath.Join(dir, "sites-enabled"), 0o755)
	os.MkdirAll(root, 0o755)
	main := filepath.Join(dir, "nginx.conf")
	site := filepath.Join(dir, "sites-available", "shop")
	link := filepath.Join(dir, "sites-enabled", "shop")
	os.WriteFile(main, []byte("http {\n    server_tokens off;\n}\n"), 0o644)
	os.WriteFile(site, []byte("server {\n    autoindex on;\n}\n"), 0o644)
	if err := os.Symlink(site, link); err != nil {
		t.Fatal(err)
	}
	scanWith := func(paths ...string) Report {
		t.Helper()
		tg := Target{Site: "s", Root: root}
		for _, p := range paths {
			tg.Configs = append(tg.Configs, Config{Kind: ConfigNginx, Path: p, Service: "nginx"})
		}
		r, err := Scan(tg)
		if err != nil {
			t.Fatal(err)
		}
		if r.Unread != 0 {
			t.Fatalf("unread %d", r.Unread)
		}
		return r
	}
	count := func(r Report, what string) (n int, f Finding) {
		for _, x := range r.Findings {
			if x.What == what {
				n, f = n+1, x
			}
		}
		return
	}
	r := scanWith(link, main)
	if n, _ := count(r, "server_tokens"); n != 0 {
		t.Error("server_tokens reported although nginx.conf turns it off")
	}
	real, _ := filepath.EvalSymlinks(site)
	if n, f := count(r, "autoindex"); n != 1 || f.Plans[0].Edit.File != real {
		t.Errorf("autoindex through a link: %d findings, %+v", n, f)
	}
	r = scanWith(link)
	if n, f := count(r, "server_tokens"); n != 1 || len(f.Plans) != 1 || f.Plans[0].Edge.Header != "Server" {
		t.Errorf("default server_tokens: %d findings, %+v", n, f)
	}
}
