package egress

import (
	"encoding/json"
	"errors"
	"flag"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"web-edge-agent/internal/attach"
	cases "web-edge-agent/internal/case"
	"web-edge-agent/internal/pack"
)

// -update rewrites the generated fixtures. A changed fixture is a changed
// control on the host and is reviewed as one.
var update = flag.Bool("update", false, "rewrite generated fixtures")

func read(t *testing.T, name string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func golden(t *testing.T, name, got string) {
	t.Helper()
	if *update {
		if err := os.MkdirAll(filepath.Dir(filepath.Join("testdata", name)), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join("testdata", name), []byte(got), 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}
	if want := read(t, name); got != want {
		t.Errorf("%s differs from the fixture.\n--- got\n%s\n--- want\n%s", name, got, want)
	}
}

func fixturePack(t *testing.T) *pack.Pack {
	t.Helper()
	p := &pack.Pack{}
	if err := json.Unmarshal([]byte(read(t, "rule.json")), &p.Rule); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal([]byte(read(t, "site.json")), &p.Site); err != nil {
		t.Fatal(err)
	}
	return p
}

func fixturePlan(t *testing.T) Plan {
	t.Helper()
	plan, err := FromPack(fixturePack(t))
	if err != nil {
		t.Fatal(err)
	}
	return plan
}

func commandText(cmds []attach.Command) string {
	var b strings.Builder
	for _, c := range cmds {
		b.WriteString(strings.Join(c.Argv, "\x1f"))
		if c.MayFail {
			b.WriteString("\x1fMAYFAIL")
		}
		b.WriteString("\n")
	}
	// One argument per field, shown with a visible separator.
	return strings.ReplaceAll(b.String(), "\x1f", " | ")
}

func TestRulesetMatchesFixture(t *testing.T) {
	text, err := fixturePlan(t).Ruleset()
	if err != nil {
		t.Fatal(err)
	}
	golden(t, "egress.nft", text)
}

func TestRulesetDeniesMetadataForEveryUnit(t *testing.T) {
	// A pack that names nothing still denies the fixed metadata list.
	plan := Plan{Armed: true, Units: []string{"b.service", "a.service"}}
	text, err := plan.Ruleset()
	if err != nil {
		t.Fatal(err)
	}
	for _, unit := range []string{"a.service", "b.service"} {
		for _, want := range []string{
			`socket cgroupv2 level 2 "system.slice/` + unit + `" ip daddr { 100.100.100.200, 169.254.169.254, 169.254.170.2 } counter drop`,
			`socket cgroupv2 level 2 "system.slice/` + unit + `" ip6 daddr { fd00:ec2::254 } counter drop`,
		} {
			if !strings.Contains(text, want) {
				t.Errorf("rule text lacks %q:\n%s", want, text)
			}
		}
	}
	if strings.Contains(text, "tcp dport") {
		t.Errorf("no admin port was named, yet a port rule was written:\n%s", text)
	}
	if strings.Index(text, "a.service") > strings.Index(text, "b.service") {
		t.Error("units are not in a fixed order")
	}
}

func TestRulesetIsStable(t *testing.T) {
	first, _ := fixturePlan(t).Ruleset()
	for i := 0; i < 20; i++ {
		if next, _ := fixturePlan(t).Ruleset(); next != first {
			t.Fatal("equal packs gave different rule text")
		}
	}
}

func TestUnarmedPlanRemovesTheTable(t *testing.T) {
	p := fixturePack(t)
	p.Site.Arming = map[string]cases.Action{Rule: cases.AlertOnly}
	plan, err := FromPack(p)
	if err != nil {
		t.Fatal(err)
	}
	text, err := plan.Ruleset()
	if err != nil {
		t.Fatal(err)
	}
	want := "table inet wea_egress\ndelete table inet wea_egress\n"
	if text != want {
		t.Errorf("got %q, want %q", text, want)
	}
	if got := RemoveCommands()[0].Stdin; got != want {
		t.Errorf("remove text %q, want %q", got, want)
	}
}

func TestCommandsLoadTheTextWithoutAShell(t *testing.T) {
	plan := fixturePlan(t)
	cmds, err := plan.Commands()
	if err != nil {
		t.Fatal(err)
	}
	text, _ := plan.Ruleset()
	if len(cmds) != 1 || strings.Join(cmds[0].Argv, " ") != "nft -f -" || cmds[0].Stdin != text {
		t.Errorf("unexpected commands: %+v", cmds)
	}
}

func TestCgroup(t *testing.T) {
	for unit, want := range map[string]string{
		"nginx.service":              "2 system.slice/nginx.service",
		"php8.2-fpm.service":         "2 system.slice/php8.2-fpm.service",
		"app@blue.service":           "3 system.slice/system-app.slice/app@blue.service",
		"fixture-worker@one.service": `3 system.slice/system-fixture\x2dworker.slice/fixture-worker@one.service`,
	} {
		path, level, err := Cgroup(unit)
		if err != nil {
			t.Errorf("%s: %v", unit, err)
			continue
		}
		if got := string(rune('0'+level)) + " " + path; got != want {
			t.Errorf("%s: got %q, want %q", unit, got, want)
		}
	}
}

// S-32: the cgroup of each unit is looked up where systemd makes it, the
// escaped slice of a template instance included. Without a readable
// hierarchy the caller is told so and loads every unit.
func TestUnitCgroups(t *testing.T) {
	mount := t.TempDir()
	if _, _, ok := UnitCgroups(mount, []string{"nginx.service"}); ok {
		t.Fatal("a directory with no system.slice was read as the cgroup hierarchy")
	}
	for _, unit := range []string{"nginx.service", "fixture-worker@one.service"} {
		path, _, _ := Cgroup(unit)
		if err := os.MkdirAll(filepath.Join(mount, filepath.FromSlash(path)), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	live, absent, ok := UnitCgroups(mount, []string{"nginx.service", "fixture-worker@one.service", "php-fpm.service"})
	if !ok || len(live) != 2 || live["nginx.service"] == nil || live["fixture-worker@one.service"] == nil ||
		len(absent) != 1 || absent[0] != "php-fpm.service" {
		t.Fatalf("live %v, absent %v, ok %v", live, absent, ok)
	}
}

func TestBadValuesGenerateNothing(t *testing.T) {
	// A name Windows takes as a pool or service but systemd does not take
	// as a service unit: no Linux ruleset.
	for name, plan := range map[string]Plan{
		"unit with space":   {Armed: true, Units: []string{"a b.service"}},
		"not a service":     {Armed: true, Units: []string{"a.socket"}},
		"windows service":   {Armed: true, Units: []string{"Apache2.4"}},
		"named instance":    {Armed: true, Units: []string{"MSSQL$SQLEXPRESS"}},
		"one of two units":  {Armed: true, Units: []string{"nginx.service", "DefaultAppPool"}},
		"not armed, either": {Armed: false, Units: []string{"DefaultAppPool"}},
	} {
		if text, err := plan.Ruleset(); !errors.Is(err, ErrInvalid) || text != "" {
			t.Errorf("%s: got %q, %v", name, text, err)
		}
	}
	bad := map[string]Plan{
		"unit with quote":            {Armed: true, Units: []string{`a".service`}},
		"unit with slash":            {Armed: true, Units: []string{"../a.service"}},
		"unit with newline":          {Armed: true, Units: []string{"a.service\naccept"}},
		"leading dash":               {Armed: true, Units: []string{"-a.service"}},
		"unit with dollar expansion": {Armed: true, Units: []string{"a$(x)"}},
		"unit with backtick":         {Armed: true, Units: []string{"a`b"}},
		"admin port 0":               {Armed: true, Units: []string{"a.service"}, AdminPorts: []uint16{0}},
		"deny loopback":              {Armed: true, Units: []string{"a.service"}, Deny: []netip.Addr{netip.MustParseAddr("127.0.0.1")}},
		"deny everything":            {Armed: true, Units: []string{"a.service"}, Deny: []netip.Addr{netip.MustParseAddr("0.0.0.0")}},
		"deny zero value":            {Armed: true, Units: []string{"a.service"}, Deny: []netip.Addr{{}}},
		"allow for other unit": {Armed: true, Units: []string{"a.service"},
			Allow: map[string][]netip.AddrPort{"b.service": {netip.MustParseAddrPort("192.0.2.1:443")}}},
	}
	for name, plan := range bad {
		if text, err := plan.Ruleset(); !errors.Is(err, ErrInvalid) || text != "" {
			t.Errorf("%s: got %q, %v", name, text, err)
		}
		if w, err := plan.Windows([]WindowsUnit{{Name: "FixturePool", Kind: KindPool}}); !errors.Is(err, ErrInvalid) || len(w.Commands) != 0 {
			t.Errorf("%s (windows): got %+v, %v", name, w, err)
		}
	}
}

func TestFromPackRefusals(t *testing.T) {
	edits := map[string]func(p *pack.Pack){
		"armed as reject":        func(p *pack.Pack) { p.Site.Arming = map[string]cases.Action{Rule: cases.Reject} },
		"port text":              func(p *pack.Pack) { p.Site.Allowlists[KeyAdminPorts] = []string{"80; accept"} },
		"port with leading zero": func(p *pack.Pack) { p.Site.Allowlists[KeyAdminPorts] = []string{"080"} },
		"port too large":         func(p *pack.Pack) { p.Site.Allowlists[KeyAdminPorts] = []string{"70000"} },
		"metadata host name":     func(p *pack.Pack) { p.Site.Allowlists[KeyMetadata] = []string{"metadata.example"} },
		"metadata prefix":        func(p *pack.Pack) { p.Site.Allowlists[KeyMetadata] = []string{"0.0.0.0/0"} },
		"allow without port":     func(p *pack.Pack) { p.Site.Allowlists["egress:fixture.service"] = []string{"192.0.2.1"} },
		"allow for unknown unit": func(p *pack.Pack) { p.Site.Allowlists["egress:other.service"] = []string{"192.0.2.1:443"} },
	}
	for name, edit := range edits {
		p := fixturePack(t)
		edit(p)
		if _, err := FromPack(p); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: got %v", name, err)
		}
	}
	for name, dst := range map[string]string{
		"metadata":        "169.254.169.254:80",
		"mapped metadata": "[::ffff:169.254.169.254]:80",
		"pack metadata":   "192.0.2.254:80",
		"admin port":      "127.0.0.1:2019",
		"admin port v6":   "[::1]:9000",
	} {
		p := fixturePack(t)
		p.Site.Allowlists["egress:fixture.service"] = []string{dst}
		if _, err := FromPack(p); !errors.Is(err, ErrConflict) {
			t.Errorf("allowing %s: got %v", name, err)
		}
	}
}

func TestWindowsRulesMatchFixture(t *testing.T) {
	w, err := fixturePlan(t).Windows([]WindowsUnit{{"FixturePool", KindPool}, {"fixturepool", KindPool}, {"Fixture Api", KindPool}})
	if err != nil {
		t.Fatal(err)
	}
	golden(t, "windows-firewall.txt", commandText(w.Commands))
	if len(w.Unenforced) != 2 || w.Unenforced[0] != 2019 || w.Unenforced[1] != 9000 {
		t.Errorf("loopback admin ports must be reported as not enforced: %v", w.Unenforced)
	}
	if len(w.Services) != 0 {
		t.Errorf("pools are not services: %v", w.Services)
	}
}

// A Windows service gets a rule scoped to the service, named by its service
// SID. A unit the pack does not describe gets the rule of each kind its name
// can be: a named SQL Server instance cannot be a pool.
func TestWindowsServiceRules(t *testing.T) {
	w, err := fixturePlan(t).Windows([]WindowsUnit{
		{"Apache2.4", KindService}, {"apache2.4", KindService}, {"MSSQL$SQLEXPRESS", ""}, {"FixturePool", KindPool},
	})
	if err != nil {
		t.Fatal(err)
	}
	golden(t, "windows-firewall-services.txt", commandText(w.Commands))
	if want := []string{"Apache2.4", "MSSQL$SQLEXPRESS"}; strings.Join(w.Services, ",") != strings.Join(want, ",") {
		t.Errorf("services %v, want %v", w.Services, want)
	}
	for name, units := range map[string][]WindowsUnit{
		"service with quote":     {{"a'b", KindService}},
		"pool with dollar":       {{"MSSQL$SQLEXPRESS", KindPool}},
		"neither":                {{"a'b", ""}},
		"unknown kind":           {{"Apache2.4", "systemd"}},
		"service with expansion": {{"a$(x)", KindService}},
	} {
		if w, err := fixturePlan(t).Windows(units); !errors.Is(err, ErrInvalid) || len(w.Commands) != 0 {
			t.Errorf("%s: got %+v, %v", name, w, err)
		}
	}
	// Not armed: the group is removed and no rule is written.
	plan := fixturePlan(t)
	plan.Armed = false
	if w, err := plan.Windows([]WindowsUnit{{"Apache2.4", KindService}}); err != nil || len(w.Commands) != 1 || len(w.Services) != 0 {
		t.Errorf("not armed: %+v, %v", w, err)
	}
}

func TestServiceSID(t *testing.T) {
	// The published identifier of the TrustedInstaller service.
	got, err := ServiceSID("TrustedInstaller")
	if err != nil {
		t.Fatal(err)
	}
	if want := "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464"; got != want {
		t.Errorf("got %s, want %s", got, want)
	}
	if a, _ := ServiceSID("apache2.4"); a != func() string { s, _ := ServiceSID("Apache2.4"); return s }() {
		t.Error("a service SID does not depend on the case of the name")
	}
	for _, bad := range []string{"", "a'b", "a;b", "a\nb", "$(x)", "a`b", " a", "a ", "a\\b", "a/b", strings.Repeat("a", 65)} {
		if sid, err := ServiceSID(bad); !errors.Is(err, ErrInvalid) || sid != "" {
			t.Errorf("%q: got %q, %v", bad, sid, err)
		}
	}
}

func TestPoolSID(t *testing.T) {
	// The published identifier of the default pool.
	got, err := PoolSID("DefaultAppPool")
	if err != nil {
		t.Fatal(err)
	}
	if want := "S-1-5-82-3006700770-424185619-1745488364-794895919-4004696415"; got != want {
		t.Errorf("got %s, want %s", got, want)
	}
	for _, bad := range []string{"", "a'b", "a;b", "a\nb", "$(x)", "a`b", " a", "a ", strings.Repeat("a", 65)} {
		if sid, err := PoolSID(bad); !errors.Is(err, ErrInvalid) || sid != "" {
			t.Errorf("%q: got %q, %v", bad, sid, err)
		}
	}
}

func TestDropInMatchesFixture(t *testing.T) {
	p := fixturePack(t)
	d, ok, err := ProfileFor(p, "fixture.service")
	if err != nil || !ok {
		t.Fatal(ok, err)
	}
	golden(t, "fixture.service.d/50-wea-profile.conf", d.Text())
	if d.Path() != "/etc/systemd/system/fixture.service.d/50-wea-profile.conf" {
		t.Errorf("path %s", d.Path())
	}

	d2, ok, err := ProfileFor(p, "fixture-worker@blue.service")
	if err != nil || !ok {
		t.Fatal(ok, err)
	}
	golden(t, "fixture-worker@blue.service.d/50-wea-profile.conf", d2.Text())
	if strings.Contains(d2.Text(), "ReadWritePaths=/") {
		t.Error("a profile with no directory must leave nothing writable")
	}
}

func TestDropInHidesEveryShellAndResetsWritablePaths(t *testing.T) {
	d, err := NewDropIn("a.service", pack.Profile{ID: "p", WritableDirs: []string{"/srv/b", "/srv/a", "/srv/b"}})
	if err != nil {
		t.Fatal(err)
	}
	text := d.Text()
	for _, s := range Shells() {
		if !strings.Contains(text, "-"+s+" ") && !strings.Contains(text, "-"+s+"\n") {
			t.Errorf("%s is not hidden", s)
		}
	}
	reset := strings.Index(text, "ReadWritePaths=\n")
	set := strings.Index(text, "ReadWritePaths=/srv/a /srv/b\n")
	if reset < 0 || set < reset {
		t.Errorf("writable paths must be emptied, then set, in order:\n%s", text)
	}
	if !strings.Contains(text, "NoExecPaths=/srv/a /srv/b\n") {
		t.Errorf("writable directories must not be executable:\n%s", text)
	}
}

func TestDropInRefusals(t *testing.T) {
	for _, dir := range []string{
		"relative", "/", "/srv/../etc", "/srv/a/", "/srv//a", "/srv/a b", "/srv/a\nExecStartPre=/x",
		"/srv/%h", "/srv/$x", `/srv/"a"`, `/srv/a\x20b`, "/srv/-a", "/srv/+a", "/srv/a;b", "/srv/a:b",
	} {
		if _, err := NewDropIn("a.service", pack.Profile{ID: "p", WritableDirs: []string{dir}}); !errors.Is(err, ErrInvalid) {
			t.Errorf("directory %q: got %v", dir, err)
		}
	}
	for _, unit := range []string{"", "a", "../a.service", "a.service/x", "a b.service", "a.service\n[Service]"} {
		if _, err := NewDropIn(unit, pack.Profile{ID: "p"}); !errors.Is(err, ErrInvalid) {
			t.Errorf("unit %q: got %v", unit, err)
		}
	}
	if _, err := NewDropIn("a.service", pack.Profile{ID: "p\n[Service]"}); !errors.Is(err, ErrInvalid) {
		t.Errorf("profile id with a newline: got %v", err)
	}

	p := fixturePack(t)
	if _, ok, err := ProfileFor(p, "other.service"); ok || err != nil {
		t.Errorf("a unit with no profile: got %v, %v", ok, err)
	}
	p.Site.Allowlists["profile:fixture.service"] = []string{"not-in-pack"}
	if _, ok, err := ProfileFor(p, "fixture.service"); ok || !errors.Is(err, ErrInvalid) {
		t.Errorf("a profile that is not in the rule part: got %v, %v", ok, err)
	}
	p.Site.Allowlists["profile:fixture.service"] = []string{"site-default", "read-only"}
	if _, ok, err := ProfileFor(p, "fixture.service"); ok || !errors.Is(err, ErrInvalid) {
		t.Errorf("two profiles for one unit: got %v, %v", ok, err)
	}
}

func TestInstallWritesOnlyTheAgentsFile(t *testing.T) {
	root := t.TempDir()
	d, _, err := ProfileFor(fixturePack(t), "fixture.service")
	if err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(root, "etc/systemd/system/fixture.service.d")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	other := filepath.Join(dir, "10-operator.conf")
	if err := os.WriteFile(other, []byte("[Service]\nEnvironment=A=1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 2; i++ { // applying twice leaves one file
		if err := d.Install(root); err != nil {
			t.Fatal(err)
		}
	}
	got, err := os.ReadFile(filepath.Join(dir, DropInName))
	if err != nil || string(got) != d.Text() {
		t.Fatalf("installed file differs: %v", err)
	}
	entries, _ := os.ReadDir(dir)
	if len(entries) != 2 {
		t.Errorf("expected the operator's file and the agent's file, got %d entries", len(entries))
	}
	if err := d.Uninstall(root); err != nil {
		t.Fatal(err)
	}
	if err := d.Uninstall(root); err != nil {
		t.Errorf("removing twice: %v", err)
	}
	if b, err := os.ReadFile(other); err != nil || string(b) != "[Service]\nEnvironment=A=1\n" {
		t.Error("the operator's drop-in was touched")
	}
	if got := strings.Join(ReloadCommand().Argv, " "); got != "systemctl daemon-reload" {
		t.Errorf("reload command %q", got)
	}
}

func TestConfirm(t *testing.T) {
	d, _, err := ProfileFor(fixturePack(t), "fixture.service")
	if err != nil {
		t.Fatal(err)
	}
	want := "systemctl show fixture.service -p DropInPaths -p InaccessiblePaths -p NoNewPrivileges -p ProtectSystem -p ReadWritePaths"
	if got := strings.Join(d.ShowCommand().Argv, " "); got != want {
		t.Errorf("show command %q", got)
	}
	if err := d.Confirm(read(t, "show-applied.txt")); err != nil {
		t.Errorf("applied profile was not confirmed: %v", err)
	}
	applied := read(t, "show-applied.txt")
	notConfirmed := map[string]string{
		"not applied":     read(t, "show-not-applied.txt"),
		"wider write":     read(t, "show-wider-write.txt"),
		"empty output":    "",
		"shell reachable": strings.Replace(applied, " -/usr/bin/bash", "", 1),
		"not strict":      strings.Replace(applied, "ProtectSystem=strict", "ProtectSystem=full", 1),
		"drop-in missing": strings.Replace(applied, "50-wea-profile.conf", "10-operator.conf", 1),
		"dir missing":     strings.Replace(applied, " /var/www/fixture/uploads", "", 1),
	}
	for name, show := range notConfirmed {
		if err := d.Confirm(show); err == nil {
			t.Errorf("%s: the release must stay false", name)
		}
	}
}

func TestObserver(t *testing.T) {
	book := cases.NewBook()
	o, err := NewObserver(fixturePlan(t), book)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 6, 4, 0, 0, 0, time.UTC)
	conn := func(unit, dst string) (cases.Case, bool) {
		t.Helper()
		c, opened, err := o.Connection(unit, netip.MustParseAddrPort(dst), now)
		if err != nil {
			t.Fatal(err)
		}
		return c, opened
	}

	// A destination on the allowlist does not open a case.
	for i := 0; i < 3; i++ {
		if _, opened := conn("fixture.service", "127.0.0.1:5432"); opened {
			t.Fatal("an allowed destination opened a case")
		}
		if _, opened := conn("fixture.service", "[::ffff:198.51.100.20]:443"); opened {
			t.Fatal("an allowed destination, IPv4-mapped, opened a case")
		}
	}
	if n := len(book.List()); n != 0 {
		t.Fatalf("%d cases after allowed connections", n)
	}

	// A new destination opens one case, not one per connection.
	first, opened := conn("fixture.service", "203.0.113.9:443")
	if !opened || first.Rule != RuleNewDestination || first.Action != cases.AlertOnly ||
		first.State != cases.Open || first.Unit != "fixture.service" {
		t.Fatalf("unexpected case: %+v opened=%v", first, opened)
	}
	for i := 0; i < 50; i++ {
		again, opened := conn("fixture.service", "203.0.113.9:443")
		if opened || again.ID != first.ID {
			t.Fatal("a repeated destination opened another case")
		}
	}
	if n := len(book.List()); n != 1 {
		t.Fatalf("%d cases after one new destination", n)
	}

	// The allowlist is per unit, and another port is another destination.
	if _, opened := conn("fixture-worker@blue.service", "127.0.0.1:5432"); !opened {
		t.Error("another unit's allowlist was used")
	}
	if _, opened := conn("fixture.service", "198.51.100.20:8443"); !opened {
		t.Error("another port of an allowed address did not open a case")
	}

	// An attempt on a denied destination is one case under the deny rule.
	denied, opened := conn("fixture.service", "169.254.169.254:80")
	if !opened || denied.Rule != Rule || denied.Action != cases.BlockDestination {
		t.Errorf("unexpected case for a denied destination: %+v", denied)
	}
	if _, opened := conn("fixture.service", "169.254.169.254:80"); opened {
		t.Error("a repeated denied destination opened another case")
	}
	if c, opened := conn("fixture.service", "127.0.0.1:2019"); !opened || c.Rule != Rule {
		t.Errorf("unexpected case for an admin port: %+v", c)
	}

	// A unit that is not a site unit is not this rule's business.
	if _, opened := conn("sshd.service", "203.0.113.9:443"); opened {
		t.Error("a unit outside the unit map opened a case")
	}
}

func TestApplyingThePackGivesTheMetadataDenyBeforeAnyRequest(t *testing.T) {
	// SPEC.md section 19: the deny comes from the pack alone. No connection
	// and no case is needed to produce it.
	plan, err := FromPack(fixturePack(t))
	if err != nil {
		t.Fatal(err)
	}
	if !plan.Armed {
		t.Fatal("the deny is installed unless the operator chose alert_only")
	}
	text, err := plan.Ruleset()
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(text, "169.254.169.254") || !strings.Contains(text, "counter drop") {
		t.Errorf("no metadata deny in:\n%s", text)
	}
	for _, dst := range []string{"169.254.169.254:80", "[fd00:ec2::254]:80", "192.0.2.254:8080", "127.0.0.1:9000", "[::1]:2019"} {
		if !plan.Denied(netip.MustParseAddrPort(dst)) {
			t.Errorf("%s is not denied", dst)
		}
	}
	for _, dst := range []string{"127.0.0.1:5432", "198.51.100.20:443", "203.0.113.9:443"} {
		if plan.Denied(netip.MustParseAddrPort(dst)) {
			t.Errorf("%s is denied", dst)
		}
	}
}
