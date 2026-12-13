package agent

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"web-edge-agent/cmd/frontdoor/operator"
	cases "web-edge-agent/internal/case"
	"web-edge-agent/internal/frontdoor"
	"web-edge-agent/internal/pack"
	"web-edge-agent/internal/posture"
)

const fixtureSettings = "import os\nDEBUG = True\nALLOWED_HOSTS = []\n"

// postureSite is a site with one finding of each tier: a secret file under
// the served directory, a file anyone can write, a server configuration
// that sets no security header and leaves its banner on (auto), and a debug
// flag in a settings file (approve).
func postureSite(root string, site *Site) {
	put(nil, filepath.Join(root, "public", ".env"), "APP_DEBUG=false\nDB_PASSWORD=fixture-Pa55-not-real\n", 0o644)
	put(nil, filepath.Join(root, "public", "notes.txt"), "notes\n", 0o666)
	put(nil, filepath.Join(root, "public", "index.php"), "<?php echo 1;\n", 0o644)
	put(nil, filepath.Join(root, "settings.py"), fixtureSettings, 0o644)
	put(nil, filepath.Join(root, "conf", "site.conf"), "server {\n    listen 8080;\n    root /srv/site/public;\n}\n", 0o644)
	site.DocRoot = "public"
	site.Configs = []SiteConfig{{Kind: "nginx", Path: filepath.Join(root, "conf", "site.conf")}}
}

func mode(t *testing.T, path string) os.FileMode {
	t.Helper()
	info, err := os.Lstat(path)
	if err != nil {
		t.Fatal(err)
	}
	return info.Mode().Perm()
}

func (w *wired) asked() string {
	var out []string
	for _, e := range w.edges {
		out = append(out, strings.TrimSpace(string(e.verb)+" "+e.arg+" "+e.value))
	}
	return strings.Join(out, "\n")
}

// The posture scan runs with the scheduled checks. Auto-tier plans are
// applied at once (the front door's deny-path, strip-header and add-header;
// world-write taken away) and each case offers Undo, which puts back
// exactly what was recorded and is not applied again.
func TestPostureAutoPlansApplyAtOnceAndUndo(t *testing.T) {
	if runtime.GOOS == "windows" {
		// The fixture is a Linux host: world-write is read from the files'
		// mode bits, which an NTFS file does not keep. The Windows plan is
		// an access-list change (internal/posture acl_test.go).
		t.Skip("a Linux host's mode bits cannot be made on NTFS")
	}
	w := newWired(t, "linux", postureSite, nil)
	notes := filepath.Join(w.root, "public", "notes.txt")
	ctx := context.Background()
	w.a.runChecks(ctx, t0)

	if !permIs(mode(t, notes), 0o664) {
		t.Fatalf("world-write was not taken away: %v", mode(t, notes))
	}
	want := []string{
		"deny-path /.env",
		"add-header Referrer-Policy strict-origin-when-cross-origin",
		"add-header X-Content-Type-Options nosniff",
		"add-header X-Frame-Options SAMEORIGIN",
		"strip-header Server",
	}
	for _, ask := range want {
		if !strings.Contains(w.asked(), ask) {
			t.Errorf("the front door was not asked: %s\n%s", ask, w.asked())
		}
	}
	if len(w.edges) != len(want) {
		t.Fatalf("front door requests: %d\n%s", len(w.edges), w.asked())
	}
	for _, e := range w.edges {
		// Each request is one the front door's entry takes as written.
		if _, err := operator.EncodeFix(e.verb, e.kind, e.arg, e.value); err != nil {
			t.Errorf("%s %s: the entry would drop it", e.verb, e.arg)
		}
	}

	writable := w.one(t, "posture.world_writable")
	x := w.a.extras[writable.ID]
	if writable.State != cases.Open || writable.Action != cases.AlertOnly || offers(w.a, writable) != "undo_plan,acknowledge" ||
		x.Path != notes || !strings.Contains(x.Detail, "applied: chmod 0666 -> 0664") {
		t.Fatalf("world-writable case: %s, offers %s, %q", writable.State, offers(w.a, writable), x.Detail)
	}
	secret := w.one(t, "posture.exposed_secret_file")
	if offers(w.a, secret) != "undo_plan,acknowledge" || !strings.Contains(w.a.extras[secret.ID].Detail, "applied: deny-path /.env") {
		t.Fatalf("secret file case: offers %s, %q", offers(w.a, secret), w.a.extras[secret.ID].Detail)
	}
	if len(w.rule("posture.missing_security_header")) != 3 || len(w.rule("posture.version_disclosure")) != 1 {
		t.Fatalf("header cases: %d, banner cases: %d", len(w.rule("posture.missing_security_header")), len(w.rule("posture.version_disclosure")))
	}
	// The notice names the path and the change, and no line of a file.
	for _, n := range func() []string {
		w.a.Flush(t0.Add(time.Second))
		var lines []string
		for _, l := range w.link.lines {
			lines = append(lines, string(l))
		}
		return lines
	}() {
		if strings.Contains(n, "fixture-Pa55-not-real") || strings.Contains(n, "DB_PASSWORD") {
			t.Fatalf("a notice carries a line of a secret file: %s", n)
		}
	}
	if n := w.link.notices(t); len(n) == 0 || n[len(n)-1].Path == "" || n[len(n)-1].Detail == "" {
		t.Fatal("the notices carry no path or detail")
	}

	// A second pass applies nothing twice and opens nothing new.
	before, asks := len(w.a.book.List()), len(w.edges)
	w.a.runChecks(ctx, t0.Add(time.Hour))
	if len(w.a.book.List()) != before || len(w.edges) != asks {
		t.Fatalf("second pass: %d cases (was %d), %d requests (was %d)", len(w.a.book.List()), before, len(w.edges), asks)
	}

	// Undo of the chmod: the recorded mode is back.
	if err := w.tap(writable.ID, "undo_plan", t0.Add(2*time.Hour)); err != nil {
		t.Fatal(err)
	}
	if !permIs(mode(t, notes), 0o666) {
		t.Fatalf("Undo did not put the mode back: %v", mode(t, notes))
	}
	if c, _ := w.a.book.Get(writable.ID); c.State != cases.Resolved || offers(w.a, c) != "" {
		t.Fatalf("after undo: %s", c.State)
	}
	// Undo of the front-door rule: the same rule is removed.
	if err := w.tap(secret.ID, "undo_plan", t0.Add(2*time.Hour)); err != nil {
		t.Fatal(err)
	}
	if last := w.edges[len(w.edges)-1]; last.verb != operator.RemoveDenyPath || last.kind != frontdoor.FixDenyPath || last.arg != "/.env" {
		t.Fatalf("undo asked the front door: %+v", last)
	}
	// What the operator put back is not applied again.
	asks = len(w.edges)
	w.a.runChecks(ctx, t0.Add(3*time.Hour))
	if !permIs(mode(t, notes), 0o666) || len(w.edges) != asks || len(w.rule("posture.world_writable")) != 1 {
		t.Fatal("a plan the operator put back was applied again")
	}
	if err := w.tap(writable.ID, "undo_plan", t0.Add(4*time.Hour)); err == nil {
		t.Fatal("Undo was accepted twice")
	}
}

// An approve-tier plan changes nothing until Apply. After it the case
// offers Undo, and Undo ends on the recorded bytes.
func TestPostureApprovePlanWaitsForApply(t *testing.T) {
	w := newWired(t, "linux", postureSite, nil)
	settings := filepath.Join(w.root, "settings.py")
	ctx := context.Background()
	w.a.runChecks(ctx, t0)

	c := w.one(t, "posture.debug_mode_on")
	x := w.a.extras[c.ID]
	if c.State != cases.NeedsHelp || offers(w.a, c) != "apply_plan,acknowledge" || !strings.Contains(x.Detail, "proposed: edit line 2 of settings.py") {
		t.Fatalf("case: %s, offers %s, %q", c.State, offers(w.a, c), x.Detail)
	}
	if read(t, settings) != fixtureSettings {
		t.Fatal("an approve-tier plan was applied without a tap")
	}
	if strings.Contains(x.Detail, "DEBUG") && strings.Contains(x.Detail, "True") {
		t.Fatal("the detail quotes the configuration line")
	}
	if err := w.tap(c.ID, "undo_plan", t0.Add(time.Minute)); err == nil {
		t.Fatal("Undo was accepted before Apply")
	}
	if err := w.tap(c.ID, "apply_plan", t0.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	if got := read(t, settings); got != strings.Replace(fixtureSettings, "DEBUG = True", "DEBUG = False", 1) {
		t.Fatalf("after Apply: %q", got)
	}
	if c, _ = w.a.book.Get(c.ID); c.State != cases.Contained || offers(w.a, c) != "undo_plan,acknowledge" {
		t.Fatalf("after Apply: %s, offers %s", c.State, offers(w.a, c))
	}
	// No service was named for the file, so no service was reloaded. (The
	// front door's own reload, when the pack is copied to it, is not one.)
	for _, argv := range w.host.argvs() {
		if strings.HasPrefix(argv, "systemctl reload") && !strings.Contains(argv, "wea-frontdoor@") {
			t.Fatalf("ran %s", argv)
		}
	}
	if err := w.tap(c.ID, "undo_plan", t0.Add(2*time.Minute)); err != nil {
		t.Fatal(err)
	}
	if read(t, settings) != fixtureSettings {
		t.Fatal("Undo did not end on the recorded bytes")
	}
	if c, _ = w.a.book.Get(c.ID); c.State != cases.Resolved {
		t.Fatalf("after Undo: %s", c.State)
	}
}

// A plan whose recorded state no longer holds changes nothing, and a
// waiting case whose finding is gone ends by itself.
func TestPosturePlanForChangedStateAndClearedFinding(t *testing.T) {
	w := newWired(t, "linux", postureSite, nil)
	settings := filepath.Join(w.root, "settings.py")
	ctx := context.Background()
	w.a.runChecks(ctx, t0)
	c := w.one(t, "posture.debug_mode_on")

	edited := "# reviewed\n" + fixtureSettings
	put(t, settings, edited, 0o644)
	if err := w.tap(c.ID, "apply_plan", t0.Add(time.Minute)); err == nil || read(t, settings) != edited {
		t.Fatal("a plan for another state of the file was applied")
	}
	if c, _ = w.a.book.Get(c.ID); c.State != cases.NeedsHelp || !strings.Contains(w.a.extras[c.ID].Detail, "no longer the one the plan recorded") {
		t.Fatalf("after a refused Apply: %s %q", c.State, w.a.extras[c.ID].Detail)
	}
	// The operator turns the flag off by hand: the case ends by itself.
	put(t, settings, strings.Replace(edited, "DEBUG = True", "DEBUG = False", 1), 0o644)
	w.a.runChecks(ctx, t0.Add(time.Hour))
	c, _ = w.a.book.Get(c.ID)
	if last := c.History[len(c.History)-1]; c.State != cases.Resolved || last.Cause != cases.CauseConditionCleared {
		t.Fatalf("after the finding cleared: %s by %s", c.State, last.Cause)
	}
	if len(w.a.st.Posture) == 0 {
		t.Fatal("the records of the standing findings were dropped")
	}
	for key, rec := range w.a.st.Posture {
		if rec.CaseID == c.ID {
			t.Fatalf("the record %s of a finding that is gone was kept", key)
		}
	}
}

// A front door that does not take the rule leaves the finding as an alert
// with no Undo, and says so.
func TestPosturePlanTheFrontDoorRefuses(t *testing.T) {
	w := newWired(t, "linux", postureSite, nil)
	w.edgeFail = true
	w.a.runChecks(context.Background(), t0)
	c := w.one(t, "posture.exposed_secret_file")
	if c.State != cases.Open || offers(w.a, c) != "acknowledge" || !strings.HasPrefix(w.a.extras[c.ID].Detail, "not applied (deny-path /.env)") {
		t.Fatalf("case: %s, offers %s, %q", c.State, offers(w.a, c), w.a.extras[c.ID].Detail)
	}

	// A rule the front door cannot express is not sent in another form.
	_, _, _, _, err := edgeRequest(posture.EdgeFix{Op: posture.EdgeDenyPath, Path: "/uploads", Prefix: true, Ext: []string{".php"}})
	if err != errNoExtRule {
		t.Fatalf("a path rule narrowed to file endings: %v", err)
	}
	verb, kind, arg, _, err := edgeRequest(posture.EdgeFix{Op: posture.EdgeDenyPath, Path: "/.git", Prefix: true})
	if err != nil || verb != operator.DenyPath || kind != frontdoor.FixDenyPath || arg != "/.git/*" {
		t.Fatalf("prefix rule: %s %s %v", verb, arg, err)
	}
	if _, _, _, _, err := edgeRequest(posture.EdgeFix{Op: posture.EdgeAddHeader, Header: "X-Frame-Options", Value: "ALLOWALL"}); err == nil {
		t.Fatal("a header value off the front door's list was passed on")
	}
}

// The live finding: a web server service whose every process runs as root
// (Linux) or whose account is LocalSystem (Windows) is reported, once, and
// nothing is changed for it.
func TestServiceRunningAsRootIsReportedOnly(t *testing.T) {
	w := newWired(t, "linux", nil, nil)
	// fixture.service runs wholly as root; fixture-db.service keeps a root
	// master and an unprivileged worker, like a web server that drops
	// privilege.
	w.host.outputs["ps -e -o uid=,cgroup="] = `    0 0::/init.scope
    0 0::/system.slice/fixture.service
    0 0::/system.slice/fixture.service
    0 0::/system.slice/fixture-db.service
  999 0::/system.slice/fixture-db.service
    0 0::/system.slice/stranger.service
`
	ran := len(w.host.ran)
	ctx := context.Background()
	w.a.runChecks(ctx, t0)
	w.a.runChecks(ctx, t0.Add(time.Hour))
	c := w.one(t, RuleRootService)
	if c.Unit != "fixture.service" || c.State != cases.Open || c.Action != cases.AlertOnly || offers(w.a, c) != "acknowledge" ||
		!strings.Contains(w.a.extras[c.ID].Detail, "runs as root. Nothing was changed") {
		t.Fatalf("case: %+v %q", c, w.a.extras[c.ID].Detail)
	}
	for _, cmd := range w.host.ran[ran:] {
		if a := strings.Join(cmd.Argv, " "); strings.Contains(a, "fixture.service") {
			t.Fatalf("a command was run for the service: %s", a)
		}
	}

	win := newWired(t, "windows", nil, func(_ *pack.RulePart, s *pack.SitePart) {
		s.Allowlists[KeyHoldKind+"fixture.service"] = []string{"service"}
		s.Allowlists[KeyHoldKind+"fixture-db.service"] = []string{"pool"}
	})
	win.host.outputs["sc.exe qc fixture"] = "[SC] QueryServiceConfig SUCCESS\r\n\r\nSERVICE_NAME: fixture\r\n        TYPE               : 10  WIN32_OWN_PROCESS\r\n        SERVICE_START_NAME : LocalSystem\r\n"
	win.host.outputs[`C:\Windows\System32\inetsrv\appcmd.exe list apppool /apppool.name:fixture-db /text:processModel.identityType`] = "ApplicationPoolIdentity\r\n"
	win.a.runChecks(ctx, t0)
	c = win.one(t, RuleRootService)
	if c.Unit != "fixture.service" || !strings.Contains(win.a.extras[c.ID].Detail, "runs as LocalSystem") {
		t.Fatalf("windows case: %+v", c)
	}
}

// The site wiring is checked like the rest of the configuration.
func TestSiteWiringIsChecked(t *testing.T) {
	good := Site{Name: "s", Port: 80, HitQueue: absPath("/q"), Root: absPath("/srv/s"), DocRoot: "public", URLBase: "/shop",
		Configs: []SiteConfig{{Kind: "nginx", Path: absPath("/etc/nginx/sites-enabled/s"), Service: "nginx.service"}},
		WebUser: "www-data", Probes: []string{"http://127.0.0.1:8080/healthz"}}
	if err := good.checkWiring(); err != nil {
		t.Fatal(err)
	}
	for name, change := range map[string]func(*Site){
		"doc_root above root":    func(s *Site) { s.DocRoot = "../etc" },
		"absolute doc_root":      func(s *Site) { s.DocRoot = absPath("/etc") },
		"relative url_base":      func(s *Site) { s.URLBase = "shop" },
		"unknown config kind":    func(s *Site) { s.Configs[0].Kind = "caddy" },
		"relative config path":   func(s *Site) { s.Configs[0].Path = "nginx.conf" },
		"service with a newline": func(s *Site) { s.Service = "nginx\nreload" },
		"web user with a space":  func(s *Site) { s.WebUser = "www data" },
		"sid that is not one":    func(s *Site) { s.WebSIDs = []string{"everyone"} },
		"probe to another host":  func(s *Site) { s.Probes = []string{"http://203.0.113.9/healthz"} },
		"probe over https":       func(s *Site) { s.Probes = []string{"https://127.0.0.1:8443/"} },
		"probe with credentials": func(s *Site) { s.Probes = []string{"http://user@127.0.0.1:8080/"} },
		"probe to a name":        func(s *Site) { s.Probes = []string{"http://127.0.0.1.example.test:80/"} },
	} {
		s := good
		s.Configs = append([]SiteConfig(nil), good.Configs...)
		change(&s)
		if err := s.checkWiring(); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// An edit of a configuration file reloads the unit the wiring names for it,
// on Apply and again on Undo. A unit no web rule touches is never reloaded:
// the plan is not applied.
func TestPostureEditReloadsOnlyTheNamedService(t *testing.T) {
	named := func(unit string) func(string, *Site) {
		return func(root string, site *Site) {
			postureSite(root, site)
			site.Service = unit
		}
	}
	w := newWired(t, "linux", named("fixture.service"), nil)
	settings := filepath.Join(w.root, "settings.py")
	w.a.runChecks(context.Background(), t0)
	c := w.one(t, "posture.debug_mode_on")
	if !strings.Contains(w.a.extras[c.ID].Detail, "reload fixture.service") {
		t.Fatalf("detail: %q", w.a.extras[c.ID].Detail)
	}
	reloads := func() (n int) {
		for _, argv := range w.host.argvs() {
			if argv == "systemctl reload fixture.service" {
				n++
			}
		}
		return n
	}
	if err := w.tap(c.ID, "apply_plan", t0.Add(time.Minute)); err != nil || reloads() != 1 {
		t.Fatalf("Apply: %v, %d reloads", err, reloads())
	}
	if err := w.tap(c.ID, "undo_plan", t0.Add(2*time.Minute)); err != nil || reloads() != 2 || read(t, settings) != fixtureSettings {
		t.Fatalf("Undo: %v, %d reloads", err, reloads())
	}

	guarded := newWired(t, "linux", named("ssh.service"), nil)
	guarded.a.runChecks(context.Background(), t0)
	c = guarded.one(t, "posture.debug_mode_on")
	if err := guarded.tap(c.ID, "apply_plan", t0.Add(time.Minute)); err == nil {
		t.Fatal("a plan that reloads sshd was applied")
	}
	if read(t, filepath.Join(guarded.root, "settings.py")) != fixtureSettings {
		t.Fatal("the file was edited")
	}
	for _, argv := range guarded.host.argvs() {
		if strings.Contains(argv, "ssh.service") {
			t.Fatalf("ran %s", argv)
		}
	}

	// The reload itself fails: the line is put back, so "not applied" is
	// true of the file.
	failing := newWired(t, "linux", named("fixture.service"), nil)
	failing.refuse = "systemctl reload fixture.service"
	failing.a.runChecks(context.Background(), t0)
	c = failing.one(t, "posture.debug_mode_on")
	if err := failing.tap(c.ID, "apply_plan", t0.Add(time.Minute)); err == nil {
		t.Fatal("a plan whose reload failed counts as applied")
	}
	if read(t, filepath.Join(failing.root, "settings.py")) != fixtureSettings {
		t.Fatal("the edit stayed in the file after its reload failed")
	}
	if c, _ = failing.a.book.Get(c.ID); c.State != cases.NeedsHelp || offers(failing.a, c) != "apply_plan,acknowledge" {
		t.Fatalf("after a failed reload: %s, offers %s", c.State, offers(failing.a, c))
	}
}

// Every rule id a posture case can carry is one the pack validator knows,
// so packsign does not call a pack that names one a mistake.
func TestPostureRuleIDsAreKnownToThePackValidator(t *testing.T) {
	for kind := range map[posture.Kind]bool{
		posture.KindSecretFile: true, posture.KindCredential: true, posture.KindWorldWritable: true, posture.KindCodeWritable: true,
		posture.KindExecUpload: true, posture.KindDebug: true, posture.KindListing: true, posture.KindVersion: true,
		posture.KindAdminConsole: true, posture.KindMissingHeader: true, posture.KindTLSKey: true,
	} {
		rule := PostureRulePrefix + string(kind)
		if !ruleRE.MatchString(rule) {
			t.Errorf("%s is not a rule id", rule)
		}
		site := pack.SitePart{Host: fixtureHost, Arming: map[string]cases.Action{rule: cases.AlertOnly}}
		for _, p := range pack.Validate(site, pack.RulePart{}) {
			if p.Key == "arming."+rule {
				t.Errorf("%s: %s", rule, p.Reason)
			}
		}
	}
}
