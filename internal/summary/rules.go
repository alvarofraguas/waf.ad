package summary

import cases "web-edge-agent/internal/case"

// Describe says what a rule detects, in the product's own fixed words. The
// text is written here, not read from a pack or a request, so it is safe to
// put in the call. It is "" for a rule this build has no words for.
func Describe(rule string) string {
	if d, ok := ruleWords[rule]; ok {
		return d
	}
	return familyWords[cases.Family(rule)]
}

// familyWords describe a rule by the part of its id before the first dot.
var familyWords = map[string]string{
	"sqli":       "a request carries text that is typical of SQL injection, an attempt to change a database query",
	"nosql":      "a request carries operators typical of NoSQL injection, an attempt to change a document database query",
	"ldap":       "a request carries text typical of LDAP injection, an attempt to change a directory query",
	"xpath":      "a request carries text typical of XPath injection, an attempt to change an XML query",
	"traversal":  "a request tries to reach files outside the site by walking up directories or naming system files",
	"rfi":        "a request names a remote or wrapped resource for the application to load, typical of file inclusion",
	"ssi":        "a request carries a server-side include directive",
	"ssti":       "a request carries template syntax, an attempt to have the server evaluate an expression",
	"cmdi":       "a request carries shell syntax, an attempt to have the server run a system command",
	"xxe":        "a request carries an XML external entity, an attempt to make the parser read files or call other hosts",
	"ssrf":       "a request names an internal or cloud metadata address for the server to fetch",
	"xss":        "a request carries markup or script that would run in a visitor's browser",
	"deser":      "a request carries a serialized object typical of deserialization attacks",
	"webshell":   "a request matches the way known web shells are called",
	"secretfile": "a request asks for a file that holds secrets, such as keys, credentials or configuration",
	"scanner":    "a request identifies itself as an automated vulnerability scanner or follows its probing pattern",
	"framing":    "the request was not well-formed HTTP in a way that can hide a second request from the web server",
	"cap":        "one source went over a limit on connections or requests",
	"login":      "the site's login responses show a pattern of password guessing or an unusual sign-in",
	"session":    "a session is used in a way that suggests it was taken over or forged",
	"request":    "the request breaks a rule on its form, such as an odd path, charset or a forbidden field",
	"token":      "a signed token is malformed in a way used to bypass its signature check",
	"origin":     "a state-changing request came from another site's page",
	"response":   "a response of the site lacks a protection or shows something it should not",
	"tls":        "a client connected with an outdated TLS version",
	"volume":     "one source took an unusually large amount of data or pages",
	"posture":    "the scheduled scan found a setting of the host or the site that weakens it",
	"version":    "a package on the host has a fixed version available",
	"frontdoor":  "the front door itself reported a fault or is not in the request path",
	"pack":       "there is a problem with the signed rule pack",
	"source":     "most requests come from one address, which usually means an unnamed proxy in front of the site",
}

// ruleWords describe single rules whose family words would mislead.
var ruleWords = map[string]string{
	"db_forbidden_statement":       "the database audit log shows a statement the application's database role must never run, which usually means an injection reached the database",
	"db_audit_missing":             "the database audit log the pack names cannot be read, so statement rules are not running",
	"db_audit_entry_unusable":      "a database audit entry in the pack cannot be used, so that statement rule is not running",
	"unit.shell":                   "a process of the web service started a shell, an interpreter, a transfer tool, a database client or a host survey tool it does not normally start",
	"unit.secret-read":             "a process of the web service opened a key file or a system secret that its work does not need",
	"site.new-script":              "a process of the web service created a script file inside the site",
	"script_hash_changed":          "a script the site already served changed outside an approved deploy",
	"host.setting-changed":         "a setting of the agent was changed on the host",
	"host.telemetry-on":            "telemetry is on at this host: what is sent, when the first messages leave and how to turn it off",
	"rules.update":                 "a signed rules update took force on the host, or one was refused",
	"exec_feed_missing":            "the operating system feed of process and connection events is not running or lacks its rules",
	"ring_too_small":               "the front door's request record fills faster than events can be matched against it",
	"xss.reflected-markup":         "a page wrote markup from the request's query back into its HTML without encoding it",
	"xss.reflected-markup-body":    "a page wrote markup from the request's body back into its HTML without encoding it",
	"login.pattern-account":        "a sign-in gave a search pattern in place of an account name",
	"response.site-key":            "a response carried part of the site's own TLS private key",
	"response.private-key":         "a response carried a private key",
	"cap.request-rate":             "one source sent more requests in a short window than the site allows a single source",
	"login.abuse":                  "one source failed the site's login many times in a short period",
	"login.spray":                  "many sources each tried a few passwords across many accounts",
	"login.success-after-failures": "a login succeeded for an account right after many failures from several sources",
	"version.attacked-cve":         "the front door refuses requests of a kind of attack for which a product on the host has known vulnerabilities at its installed version",
	"egress.denied":                "a process of the web service tried to connect to a destination it is not allowed to reach",
}
