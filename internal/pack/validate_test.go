package pack

import (
	"encoding/json"
	"go/token"
	"go/types"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

func readParts(t *testing.T, dir string) (SitePart, RulePart) {
	t.Helper()
	var site SitePart
	var rule RulePart
	for name, v := range map[string]any{"site.json": &site, "rule.json": &rule} {
		data, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			t.Fatal(err)
		}
		if err := decodeStrict(data, v); err != nil {
			t.Fatalf("%s/%s: %v", dir, name, err)
		}
	}
	return site, rule
}

func siteJSON(t *testing.T, text string) SitePart {
	t.Helper()
	var site SitePart
	if err := decodeStrict([]byte(text), &site); err != nil {
		t.Fatalf("fixture: %v\n%s", err, text)
	}
	return site
}

var fixtureRule = RulePart{
	Patterns: []Pattern{{ID: "fixture.path-marker", Where: "path", Match: []byte("/x")}},
	Profiles: []Profile{{ID: "site-default"}},
}

// fullSite uses every key a reader knows, each in a form the reader accepts.
const fullSite = `{
  "host": "web-fixture-01",
  "arming": {
    "fixture.path-marker": "reject", "token.no-alg": "alert_only",
    "login.abuse": "reject_auth", "session.required": "reject", "volume.source": "alert_only",
    "unit.shell": "kill_child", "site.new-script": "quarantine", "script_hash_changed": "hold_service",
    "egress.deny": "block_destination"
  },
  "releases": ["code_fixed", "permissions_applied", "vendor_patch"],
  "thresholds": {"ring-slots": 1024, "login-failures": 5, "window-bytes": 4096, "source-bytes": 0,
    "block_ip_per_hour": 10, "block_ip_max": 100},
  "path_marks": {"/login": ["login"], "/Members/Login.aspx": ["login", "second_step"], "/files/*": ["requires_session"]},
  "bindings": {"/account/{id}": "account", "/users/{uid}/orders": "captured"},
  "unit_map": {"fixture-site": ["fixture.service", "fixture-db.service", "FixturePool"]},
  "allowlists": {
    "site-hosts": ["www.fixture.example", "Fixture.Example:8443", "[2001:db8::1]:443"],
    "redirect": ["pay.fixture.example"], "cors-origins": ["https://app.fixture.example"],
    "script-hosts": ["cdn.fixture.example"], "login-account-field": ["username"],
    "login-failure-marker": ["Invalid username or password"], "session-cookie": ["sid"],
    "login-capture": ["header:X-User-Id"], "base64-fields": ["blob"], "response-patterns": ["stack trace"],
    "front-door-changes": ["frame-deny", "hsts", "cors-strip", "nosniff", "banner-prod", "csp", "csp-strict", "error-generic"],
    "csp-script-hashes": ["sha256-47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU="],
    "csp-style-hashes": ["sha256-47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU="],
    "promoted": ["site", "fixture.path-marker", "login.abuse"],
    "admin:/admin/*": ["alice"], "forbidden-fields:/profile": ["role"],
    "except:fixture.path-marker": ["/api/upload/*", "/reports/{id}"], "except:session.required": ["/health"],
    "db-audit:mysql:fixture-db.service": ["/var/log/mysql/audit.log", "drop_table|app|drop table", "grant_any||GRANT ALL PRIVILEGES ON"],
    "db-audit:sqlserver:fixture-db.service": ["C:\\SQLAudit\\audit.log", "xp_cmdshell||xp_cmdshell"],
    "listen-line:80": ["C:\\Apache24\\conf\\httpd.conf", "Listen 80", "Apache2.4"],
    "hold-kind:FixturePool": ["pool"],
    "baseline:fixture.service": ["/usr/bin/convert"],
    "user-storage:fixture-site": ["/var/www/fixture/uploads"],
    "restart:fixture-runtime": ["fixture.service"],
    "egress:fixture.service": ["127.0.0.1:5432"], "egress-admin-ports": ["9000"], "egress-metadata": ["192.0.2.254"],
    "profile:fixture.service": ["site-default"]
  }
}`

func TestValidateAcceptsEveryKnownKey(t *testing.T) {
	if got := Validate(siteJSON(t, fullSite), fixtureRule); len(got) != 0 {
		for _, p := range got {
			t.Errorf("unexpected problem: %s", p)
		}
	}
}

// The fixtures the readers' own tests run on are packs those readers accept.
func TestValidateAcceptsTheReadersFixtures(t *testing.T) {
	for _, dir := range []string{"../frontdoor/testdata", "../egress/testdata", "../agent/testdata"} {
		site, rule := readParts(t, dir)
		for _, p := range Validate(site, rule) {
			t.Errorf("%s: unexpected problem: %s", dir, p)
		}
	}
	// This package's fixture carries one threshold name no reader looks up.
	site, rule := readParts(t, "testdata")
	got := Validate(site, rule)
	if len(got) != 1 || got[0].Key != "thresholds.attribution-window-seconds" {
		t.Errorf("testdata: %v", got)
	}
}

// The lab mistake of 2026-12-06: packsign signed a db-audit statement whose
// name had a hyphen. The agent accepts only [a-z0-9_], dropped the entry, and
// the needs_help case did not say why.
func TestValidateRefusesHyphenatedStatementName(t *testing.T) {
	site := siteJSON(t, `{
	  "host": "db-lab-210",
	  "unit_map": {"shop": ["mysql.service"]},
	  "allowlists": {"db-audit:mysql:mysql.service": ["/var/log/mysql/audit.log", "drop-table|shop|drop table"]}
	}`)
	got := Validate(site, RulePart{})
	if len(got) != 1 {
		t.Fatalf("problems: %v", got)
	}
	p := got[0]
	if p.Key != "allowlists.db-audit:mysql:mysql.service" {
		t.Errorf("key %q", p.Key)
	}
	for _, want := range []string{`"drop-table"`, "lower-case letters, digits and '_'", "no '-'", "would not run"} {
		if !strings.Contains(p.Reason, want) {
			t.Errorf("reason lacks %q: %s", want, p.Reason)
		}
	}
	if s := p.String(); s != p.Key+": "+p.Reason {
		t.Errorf("String() = %q", s)
	}
}

func TestValidateProblems(t *testing.T) {
	const units = `"unit_map": {"fixture-site": ["fixture.service", "fixture-db.service", "sshd.service"]}`
	tests := []struct {
		name string
		site string // fields after host and unit_map
		key  string
		want string // part of the reason
	}{
		// db-audit
		{"audit engine", `"allowlists": {"db-audit:mongodb:fixture-db.service": ["/var/log/a.log", "a||drop table"]}`,
			"allowlists.db-audit:mongodb:fixture-db.service", `engine "mongodb" has no audit reader`},
		{"audit unit", `"allowlists": {"db-audit:mysql:other.service": ["/var/log/a.log", "a||drop table"]}`,
			"allowlists.db-audit:mysql:other.service", `unit "other.service" is not in unit_map`},
		{"audit no unit", `"allowlists": {"db-audit:mysql": ["/var/log/a.log", "a||drop table"]}`,
			"allowlists.db-audit:mysql", `unit "" is not in unit_map`},
		{"audit relative path", `"allowlists": {"db-audit:mysql:fixture-db.service": ["var/log/a.log", "a||drop table"]}`,
			"allowlists.db-audit:mysql:fixture-db.service", "absolute path of the audit log"},
		{"audit no statement", `"allowlists": {"db-audit:mysql:fixture-db.service": ["/var/log/a.log"]}`,
			"allowlists.db-audit:mysql:fixture-db.service", "at least one statement"},
		{"audit fields", `"allowlists": {"db-audit:mysql:fixture-db.service": ["/var/log/a.log", "a|drop table"]}`,
			"allowlists.db-audit:mysql:fixture-db.service", "must be name|role|phrase (role may be empty), it has 2 fields"},
		{"audit capital name", `"allowlists": {"db-audit:mysql:fixture-db.service": ["/var/log/a.log", "DropTable||drop table"]}`,
			"allowlists.db-audit:mysql:fixture-db.service", `statement name "DropTable"`},
		{"audit empty name", `"allowlists": {"db-audit:mysql:fixture-db.service": ["/var/log/a.log", "||drop table"]}`,
			"allowlists.db-audit:mysql:fixture-db.service", `statement name ""`},
		{"audit empty phrase", `"allowlists": {"db-audit:mysql:fixture-db.service": ["/var/log/a.log", "a|app|;;"]}`,
			"allowlists.db-audit:mysql:fixture-db.service", "the phrase must be 1 to 8 words, it has 0"},
		{"audit long phrase", `"allowlists": {"db-audit:mysql:fixture-db.service": ["/var/log/a.log", "a|app|one two three four five six seven eight nine"]}`,
			"allowlists.db-audit:mysql:fixture-db.service", "the phrase must be 1 to 8 words, it has 9"},

		// listen-line
		{"listen port", `"allowlists": {"listen-line:http": ["C:\\a\\httpd.conf", "Listen 80", "Apache2.4"]}`,
			"allowlists.listen-line:http", `"http" is not a port`},
		{"listen port zero", `"allowlists": {"listen-line:0": ["C:\\a\\httpd.conf", "Listen 80", "Apache2.4"]}`,
			"allowlists.listen-line:0", "is not a port"},
		{"listen values", `"allowlists": {"listen-line:80": ["C:\\a\\httpd.conf", "Listen 80"]}`,
			"allowlists.listen-line:80", "must be [file path, exact line, service name], it has 2 values"},
		{"listen relative file", `"allowlists": {"listen-line:80": ["conf\\httpd.conf", "Listen 80", "Apache2.4"]}`,
			"allowlists.listen-line:80", "is not an absolute path of a file on the host"},
		{"listen share", `"allowlists": {"listen-line:80": ["\\\\server\\share\\httpd.conf", "Listen 80", "Apache2.4"]}`,
			"allowlists.listen-line:80", "is not an absolute path of a file on the host"},
		{"listen blank line", `"allowlists": {"listen-line:80": ["C:\\a\\httpd.conf", "  ", "Apache2.4"]}`,
			"allowlists.listen-line:80", "one non-empty line"},
		{"listen service", `"allowlists": {"listen-line:80": ["C:\\a\\httpd.conf", "Listen 80", "Apache/2.4"]}`,
			"allowlists.listen-line:80", "is not a Windows service name"},

		// hold-kind, baseline, user-storage, restart
		{"hold-kind unit", `"allowlists": {"hold-kind:OtherPool": ["pool"]}`,
			"allowlists.hold-kind:OtherPool", `unit "OtherPool" is not in unit_map`},
		{"hold-kind value", `"allowlists": {"hold-kind:fixture.service": ["apppool"]}`,
			"allowlists.hold-kind:fixture.service", "exactly one value, pool or service"},
		{"hold-kind two values", `"allowlists": {"hold-kind:fixture.service": ["pool", "service"]}`,
			"allowlists.hold-kind:fixture.service", "exactly one value, pool or service"},
		{"hold-kind protected", `"allowlists": {"hold-kind:sshd.service": ["service"]}`,
			"allowlists.hold-kind:sshd.service", "no web rule stops"},
		{"baseline unit", `"allowlists": {"baseline:other.service": ["/usr/bin/convert"]}`,
			"allowlists.baseline:other.service", `unit "other.service" is not in unit_map`},
		{"shells unit", `"allowlists": {"shells:other.service": ["sh -c ping -c 1 {value}"]}`,
			"allowlists.shells:other.service", `unit "other.service" is not in unit_map`},
		{"shells program alone", `"allowlists": {"shells:fixture.service": ["sh"]}`,
			"allowlists.shells:fixture.service", `a program alone would allow every use of it`},
		{"shells value as the command", `"allowlists": {"shells:fixture.service": ["sh -c {value}"]}`,
			"allowlists.shells:fixture.service", `it would name the command itself`},
		{"baseline bare name", `"allowlists": {"baseline:fixture.service": ["convert"]}`,
			"allowlists.baseline:fixture.service", `"convert" is not an absolute program path`},
		{"user-storage site", `"allowlists": {"user-storage:fixture.service": ["/var/www/uploads"]}`,
			"allowlists.user-storage:fixture.service", `site "fixture.service" is not a site of unit_map`},
		{"user-storage relative", `"allowlists": {"user-storage:fixture-site": ["uploads"]}`,
			"allowlists.user-storage:fixture-site", `"uploads" is not an absolute directory`},
		{"restart two units", `"allowlists": {"restart:nginx": ["fixture.service", "fixture-db.service"]}`,
			"allowlists.restart:nginx", "exactly one unit, it has 2 values"},
		{"restart not a unit", `"allowlists": {"restart:nginx": ["fixture"]}`,
			"allowlists.restart:nginx", "is not a service unit name"},
		{"restart off the map", `"allowlists": {"restart:nginx": ["nginx.service"]}`,
			"allowlists.restart:nginx", `unit "nginx.service" is not in unit_map`},
		{"restart protected", `"allowlists": {"restart:openssh-server": ["sshd.service"]}`,
			"allowlists.restart:openssh-server", "no web rule restarts"},
		{"restart package", `"allowlists": {"restart:ng inx": ["fixture.service"]}`,
			"allowlists.restart:ng inx", "is not a package name"},

		// except:<rule>
		{"except rule", `"allowlists": {"except:fixture.path-markr": ["/api/*"]}`,
			"allowlists.except:fixture.path-markr", "is not a pattern id of the rule part and not a front-door rule"},
		{"except os rule", `"allowlists": {"except:unit.shell": ["/api/*"]}`,
			"allowlists.except:unit.shell", "is not a pattern id of the rule part and not a front-door rule"},
		{"except template", `"allowlists": {"except:fixture.path-marker": ["api/upload"]}`,
			"allowlists.except:fixture.path-marker", "must start with /"},
		{"except empty", `"allowlists": {"except:fixture.path-marker": []}`,
			"allowlists.except:fixture.path-marker", "names no path template"},

		// path templates
		{"mark template", `"path_marks": {"login": ["login"]}`, "path_marks.login", "must start with /"},
		{"mark star", `"path_marks": {"/files/*/raw": ["requires_session"]}`, "path_marks./files/*/raw", "* must be the last segment"},
		{"mark unknown", `"path_marks": {"/login": ["logon"]}`, "path_marks./login", `unknown mark "logon"`},
		{"binding template", `"bindings": {"account/{id}": "account"}`, "bindings.account/{id}", "must start with /"},
		{"binding no name", `"bindings": {"/account": "account"}`, "bindings./account", "exactly one {name} segment, this template has 0"},
		{"binding two names", `"bindings": {"/a/{x}/b/{y}": "account"}`, "bindings./a/{x}/b/{y}", "this template has 2"},
		{"binding target", `"bindings": {"/account/{id}": "session"}`, "bindings./account/{id}", "must be account or captured"},
		{"admin template", `"allowlists": {"admin:admin": ["alice"]}`, "allowlists.admin:admin", "must start with /"},
		{"forbidden template", `"allowlists": {"forbidden-fields:/a/*/b": ["role"]}`, "allowlists.forbidden-fields:/a/*/b", "* must be the last segment"},

		// arming
		{"arming off catalog", `"arming": {"login.abuse": "lock_outbound"}`, "arming.login.abuse", "is not an action of the case catalog"},
		{"arming not in build", `"arming": {"unit.shell": "lock_extension"}`, "arming.unit.shell", "not in this build"},
		{"arming unknown rule", `"arming": {"fixture.path-markr": "reject"}`, "arming.fixture.path-markr", "would be ignored"},
		{"arming pattern source", `"arming": {"fixture.path-marker": "block_ip"}`, "arming.fixture.path-marker", "a pack_pattern signal may not trigger block_ip"},
		{"arming builtin pattern", `"arming": {"token.no-alg": "reject_auth"}`, "arming.token.no-alg", "a pack_pattern signal may not trigger reject_auth"},
		{"arming front door source", `"arming": {"login.abuse": "hold_service"}`, "arming.login.abuse", "a front_door signal may not trigger hold_service"},
		{"arming egress", `"arming": {"egress.deny": "hold_service"}`, "arming.egress.deny", "can only be block_destination or alert_only"},

		// releases
		{"release unknown", `"releases": ["code_fixed", "operator_says_so"]`, "releases[1]", "is not a release"},
		{"release twice", `"releases": ["code_fixed", "code_fixed"]`, "releases[1]", "listed twice"},

		// thresholds
		{"threshold name", `"thresholds": {"ring_slots": 8}`, "thresholds.ring_slots", "no reader knows this threshold name"},
		{"threshold low", `"thresholds": {"login-failures": 0}`, "thresholds.login-failures", "0 is outside 1 to 1024"},
		{"threshold high", `"thresholds": {"header-timeout-seconds": 86400}`, "thresholds.header-timeout-seconds", "86400 is outside 1 to 3600"},
		{"threshold window", `"thresholds": {"window-bytes": 1024}`, "thresholds.window-bytes", "1024 is outside 2048 to 1048576"},
		{"threshold agent", `"thresholds": {"block_ip_max": 0}`, "thresholds.block_ip_max", "0 is outside 1 to 1048576"},

		// site hosts and the other front-door lists
		{"site host", `"allowlists": {"site-hosts": ["www.fixture.example", "https://www.fixture.example/"]}`,
			"allowlists.site-hosts", `"https://www.fixture.example/" is not a host name`},
		{"site host port", `"allowlists": {"site-hosts": ["www.fixture.example:"]}`, "allowlists.site-hosts", "is not a host name"},
		{"capture", `"allowlists": {"login-capture": ["X-User-Id"]}`, "allowlists.login-capture", "must be header:Name or cookie:name"},
		{"capture two", `"allowlists": {"login-capture": ["header:A", "header:B"]}`, "allowlists.login-capture", "reads only the first"},
		{"cookie seventeen", `"allowlists": {"session-cookie": ["c1", "c2", "c3", "c4", "c5", "c6", "c7", "c8", "c9", "c10", "c11", "c12", "c13", "c14", "c15", "c16", "c17"]}`,
			"allowlists.session-cookie", "has 17 values; the front door tracks at most 16"},
		{"cookie twice", `"allowlists": {"session-cookie": ["sid", "shopsid", "sid"]}`, "allowlists.session-cookie", `"sid" is listed twice`},
		{"cookie name", `"allowlists": {"session-cookie": ["sid", "shop sid"]}`, "allowlists.session-cookie", `"shop sid" is not a cookie name`},
		{"cookie pair", `"allowlists": {"session-cookie": ["sid=1"]}`, "allowlists.session-cookie", "is not a cookie name"},
		{"change", `"allowlists": {"front-door-changes": ["frame_deny"]}`, "allowlists.front-door-changes", `unknown change "frame_deny"`},
		{"csp hash", `"allowlists": {"csp-script-hashes": ["'unsafe-inline'"]}`, "allowlists.csp-script-hashes", `is not sha256-`},
		{"csp style hash", `"allowlists": {"csp-style-hashes": ["'unsafe-inline'"]}`, "allowlists.csp-style-hashes", `is not sha256-`},
		{"promoted", `"allowlists": {"promoted": ["sitee"]}`, "allowlists.promoted", `"sitee" is not "site"`},

		// egress and profiles
		{"egress unit", `"allowlists": {"egress:other.service": ["127.0.0.1:5432"]}`, "allowlists.egress:other.service", "is not in unit_map"},
		{"egress destination", `"allowlists": {"egress:fixture.service": ["db.internal:5432"]}`, "allowlists.egress:fixture.service", "is not address:port"},
		{"egress metadata", `"allowlists": {"egress-metadata": ["metadata.internal"]}`, "allowlists.egress-metadata", "is not an address"},
		{"egress admin port", `"allowlists": {"egress-admin-ports": ["0900"]}`, "allowlists.egress-admin-ports", "is not a port"},
		{"profile unknown", `"allowlists": {"profile:fixture.service": ["site-defualt"]}`, "allowlists.profile:fixture.service", "is not in the rule part"},
		{"profile two", `"allowlists": {"profile:fixture.service": ["site-default", "x"]}`, "allowlists.profile:fixture.service", "exactly one profile"},

		// auto-sites
		{"auto unknown site", `"allowlists": {"auto-sites": ["no-such-site"]}`, "allowlists.auto-sites", `site "no-such-site" is not a site of unit_map`},

		// names no reader looks up
		{"unknown list", `"allowlists": {"site_hosts": ["www.fixture.example"]}`, "allowlists.site_hosts", "no reader knows this allowlist name"},
		{"unknown prefix", `"allowlists": {"db_audit:mysql:fixture-db.service": ["/a", "a||b"]}`, "allowlists.db_audit:mysql:fixture-db.service", "no reader knows this allowlist name"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			site := siteJSON(t, `{"host": "web-fixture-01", `+units+`, `+tc.site+`}`)
			got := Validate(site, fixtureRule)
			found := false
			for _, p := range got {
				if p.Key == "" || p.Reason == "" {
					t.Errorf("a problem must name its key and its reason: %+v", p)
				}
				if p.Key == tc.key && strings.Contains(p.Reason, tc.want) {
					found = true
				} else if p.Key != tc.key {
					t.Errorf("problem on another key: %s", p)
				}
			}
			if !found {
				t.Errorf("want %s: ...%s...; got %v", tc.key, tc.want, got)
			}
		})
	}
}

func TestValidateHostAndOrder(t *testing.T) {
	got := Validate(siteJSON(t, `{"host": "web fixture", "thresholds": {"zz": 1, "aa": 1}, "arming": {"nope": "reject"}}`), RulePart{})
	var keys []string
	for _, p := range got {
		keys = append(keys, p.Key)
	}
	if want := "arming.nope host thresholds.aa thresholds.zz"; strings.Join(keys, " ") != want {
		t.Fatalf("keys %q, want %q", keys, want)
	}
	if !strings.Contains(got[1].Reason, "is not a host name") {
		t.Errorf("host reason: %s", got[1].Reason)
	}
	// Every problem of one entry is reported, not only the first.
	got = Validate(siteJSON(t, `{"host": "h", "allowlists": {"db-audit:nosql:x": ["log", "A-b||", "c"]}}`), RulePart{})
	if len(got) != 6 {
		t.Errorf("want 6 problems (engine, unit, path, name, phrase, fields), got %d: %v", len(got), got)
	}
}

// ---- drift guards -------------------------------------------------------------
//
// Validate cannot import the readers (they import this package), so it
// repeats their names. These tests read the readers' sources and fail when a
// reader knows a name Validate would refuse.

func source(t *testing.T, paths ...string) string {
	t.Helper()
	var all strings.Builder
	for _, pattern := range paths {
		files, err := filepath.Glob(filepath.FromSlash(pattern))
		if err != nil || len(files) == 0 {
			t.Fatalf("%s: no source files (%v)", pattern, err)
		}
		for _, f := range files {
			if strings.HasSuffix(f, "_test.go") {
				continue
			}
			data, err := os.ReadFile(f)
			if err != nil {
				t.Fatal(err)
			}
			all.Write(data)
		}
	}
	return all.String()
}

func constants(t *testing.T, src, prefix string, atLeast int) []string {
	t.Helper()
	re := regexp.MustCompile(`(?m)^\s*(?:const\s+)?` + prefix + `\w*\s*=\s*"([^"]+)"`)
	var out []string
	for _, m := range re.FindAllStringSubmatch(src, -1) {
		out = append(out, m[1])
	}
	if len(out) < atLeast {
		t.Fatalf("found %d %s constants, expected at least %d; the guard is reading the wrong text", len(out), prefix, atLeast)
	}
	return out
}

// WEA-038: a site may name one session cookie per application, up to the
// front door's bound.
func TestValidateAcceptsSeveralSessionCookies(t *testing.T) {
	names := []string{"sid", "PHPSESSID", "JSESSIONID", "ASP.NET_SessionId", ".AspNetCore.Session", "connect.sid", "session"}
	for len(names) < maxSessionCookies {
		names = append(names, "app"+strconv.Itoa(len(names))+"-session")
	}
	for _, n := range []int{2, 7, maxSessionCookies} {
		site, rule := readParts(t, "../frontdoor/testdata")
		site.Allowlists["session-cookie"] = names[:n]
		for _, p := range Validate(site, rule) {
			t.Errorf("%d cookies: unexpected problem: %s", n, p)
		}
	}
}

func TestValidateKnowsTheFrontDoorsNames(t *testing.T) {
	src := source(t, "../frontdoor/*.go")
	// The bound on session cookies is the front door's.
	if m := regexp.MustCompile(`\bmaxSessionCookies = (\d+)`).FindStringSubmatch(src); m == nil || m[1] != strconv.Itoa(maxSessionCookies) {
		t.Errorf("the front door's maxSessionCookies is %v; Validate allows %d", m, maxSessionCookies)
	}
	for _, rule := range constants(t, src, "Rule", 25) {
		if !frontDoorRules[rule] && !builtinPatternRules[rule] {
			t.Errorf("front-door rule %q is not known to Validate", rule)
		}
	}
	for _, mark := range constants(t, src, "Mark", 8) {
		if !pathMarks[mark] {
			t.Errorf("path mark %q is not known to Validate", mark)
		}
	}
	for _, change := range constants(t, src, "Change", 3) {
		if !frontDoorChanges[change] {
			t.Errorf("front-door change %q is not known to Validate", change)
		}
	}
	lists := regexp.MustCompile(`\bal\["([^"]+)"\]`).FindAllStringSubmatch(src, -1)
	if len(lists) < 10 {
		t.Fatalf("found %d allowlist reads", len(lists))
	}
	for _, m := range lists {
		if !plainLists[m[1]] {
			t.Errorf("front-door allowlist %q is not known to Validate", m[1])
		}
	}
	prefixes := regexp.MustCompile(`CutPrefix\(key, "([^"]+:)"\)`).FindAllStringSubmatch(src, -1)
	if len(prefixes) < 2 {
		t.Fatalf("found %d allowlist prefixes", len(prefixes))
	}
	for _, m := range prefixes {
		assertPrefixKnown(t, m[1])
	}

	// Threshold names, and the bounds the front door clamps to.
	block := func(name string) string {
		_, rest, ok := strings.Cut(src, "var "+name+" = ")
		if !ok {
			t.Fatalf("%s not found", name)
		}
		body, _, _ := strings.Cut(rest, "\n}\n")
		return body
	}
	names := regexp.MustCompile(`(?m)^\s*"([a-z0-9-]+)":`).FindAllStringSubmatch(block("thresholdDefaults"), -1)
	if len(names) < 30 {
		t.Fatalf("found %d threshold names", len(names))
	}
	for _, m := range names {
		if _, ok := thresholdRanges[m[1]]; !ok {
			t.Errorf("front-door threshold %q is not known to Validate", m[1])
		}
	}
	bounds := regexp.MustCompile(`(?m)^\s*"([a-z0-9-]+)":\s*\{([^,]+),([^}]+)\}`).FindAllStringSubmatch(block("thresholdBounds"), -1)
	if len(bounds) < 14 {
		t.Fatalf("found %d threshold bounds", len(bounds))
	}
	eval := func(expr string) uint64 {
		expr = strings.ReplaceAll(expr, "pack.MaxPattern", "1024")
		tv, err := types.Eval(token.NewFileSet(), nil, token.NoPos, "uint64("+expr+")")
		if err != nil {
			t.Fatalf("bound %q: %v", expr, err)
		}
		var n uint64
		if err := json.Unmarshal([]byte(tv.Value.ExactString()), &n); err != nil {
			t.Fatalf("bound %q: %v", expr, err)
		}
		return n
	}
	for _, m := range bounds {
		if got, want := thresholdRanges[m[1]], [2]uint64{eval(m[2]), eval(m[3])}; got != want {
			t.Errorf("threshold %s: Validate allows %v, the front door clamps to %v", m[1], got, want)
		}
	}
}

func assertPrefixKnown(t *testing.T, prefix string) {
	t.Helper()
	site := SitePart{Host: "h", Allowlists: map[string][]string{prefix + "x": nil}}
	for _, p := range Validate(site, RulePart{}) {
		if strings.Contains(p.Reason, "no reader knows") {
			t.Errorf("allowlist prefix %q is not known to Validate", prefix)
		}
	}
}

func TestValidateKnowsTheAgentsNames(t *testing.T) {
	src := source(t, "../agent/*.go", "../checks/*.go", "../dbaudit/*.go", "../egress/*.go", "store.go")
	for _, rule := range constants(t, src, "Rule", 19) {
		if !osRules[rule] {
			t.Errorf("agent rule %q is not known to Validate", rule)
		}
	}
	for _, name := range constants(t, src, "Threshold", 2) {
		if _, ok := thresholdRanges[name]; !ok {
			t.Errorf("agent threshold %q is not known to Validate", name)
		}
	}
	keys := append(constants(t, src, "Key", 9), constants(t, source(t, "../../cmd/attach/hostrecord/*.go"), "ListenLinePrefix", 1)...)
	for _, key := range keys {
		if strings.HasSuffix(key, ":") {
			assertPrefixKnown(t, key)
		} else if !plainLists[key] {
			t.Errorf("allowlist %q is not known to Validate", key)
		}
	}
	// The statement-name rule is the matcher's.
	if !strings.Contains(src, `c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '_'`) || !strings.Contains(src, "len(s) > 48") ||
		!strings.Contains(src, "maxPhraseWords = 8") || !strings.Contains(src, "maxForbid      = 256") {
		t.Error("the dbaudit matcher's name or phrase rule changed; update statementNameRE, maxStatements and maxStatementWords")
	}
}
