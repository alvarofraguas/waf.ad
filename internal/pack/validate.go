package pack

import (
	"fmt"
	"net/netip"
	"regexp"
	"sort"
	"strconv"
	"strings"

	cases "web-edge-agent/internal/case"
	"web-edge-agent/internal/dbaudit"
)

// Problem is one entry of a pack that a reader on the host would refuse,
// clamp or ignore. Key names the entry as the operator wrote it in the site
// part, for example "allowlists.db-audit:mysql:app.service" or
// "arming.login.abuse". Reason says what is wrong with it.
type Problem struct {
	Key    string
	Reason string
}

func (p Problem) String() string { return p.Key + ": " + p.Reason }

// Validate checks every site-part key the agent, the front door and the
// attach tool read, against the rule part the site part is signed with. It
// is the one place that knows what those readers accept, so the program that
// signs a pack and the programs that run it agree. The parts' own Validate
// methods check the envelope fields (sequence, expiry, sizes); this checks
// meaning. The result is sorted by key and is empty for a usable pack.
//
// The names below mirror the readers. validate_test.go reads the readers'
// sources and fails when one of them gains a name this file does not know.
func Validate(site SitePart, rule RulePart) []Problem {
	v := &validator{site: &site, units: map[string]bool{}, patterns: map[string]bool{}, profiles: map[string]bool{}}
	for _, list := range site.UnitMap {
		for _, u := range list {
			v.units[u] = true
		}
	}
	for _, p := range rule.Patterns {
		v.patterns[p.ID] = true
	}
	for _, p := range rule.Profiles {
		v.profiles[p.ID] = true
	}
	v.host()
	v.arming()
	v.releases()
	v.thresholds()
	v.paths()
	v.allowlists()
	sort.SliceStable(v.out, func(i, j int) bool {
		if v.out[i].Key != v.out[j].Key {
			return v.out[i].Key < v.out[j].Key
		}
		return v.out[i].Reason < v.out[j].Reason
	})
	return v.out
}

type validator struct {
	site     *SitePart
	units    map[string]bool
	patterns map[string]bool
	profiles map[string]bool
	out      []Problem
}

func (v *validator) add(key, format string, args ...any) {
	v.out = append(v.out, Problem{Key: key, Reason: fmt.Sprintf(format, args...)})
}

// ---- rules and their sources -------------------------------------------------

// frontDoorRules are the rule ids of the front door's own observations
// (internal/frontdoor/config.go). Their source is front_door.
var frontDoorRules = map[string]bool{
	"framing.reject": true, "cap.connections": true, "cap.new-connections": true, "cap.websockets": true, "cap.request-rate": true, "cap.refused": true,
	"cap.total-connections": true, "frontdoor.panic": true, "frontdoor.accept-retry": true,
	"login.abuse": true, "login.account": true, "login.success-after-failures": true, "login.spray": true,
	"login.new-source": true, "login.second-step": true, "login.empty-password": true, "login.no-password": true, "login.pattern-account": true,
	"session.second-source": true, "session.fixation": true, "session.required": true,
	"session.binding": true, "session.admin": true,
	"body.unheld": true, "edge.deny-path": true, "source.concentration": true,
	"request.forbidden-field": true, "request.single-flight": true, "request.charset": true,
	"request.field-name": true,
	"request.path-dots":  true, "request.path-cookieless": true, "request.path-separator": true,
	"request.path-long": true, "request.path-quote": true,
	"origin.foreign":    true,
	"response.location": true, "response.cors": true, "response.frame": true, "response.hsts": true,
	"response.script-host": true, "response.payment-tamper": true, "response.disclosure": true, "response.error-detail": true,
	"xss.reflected-markup": true, "xss.reflected-markup-body": true,
	"response.private-key": true, "response.site-key": true,
	"tls.old": true, "volume.source": true, "observe.daily": true,
}

// builtinPatternRules are front-door rules judged as a signed pattern match:
// their source is pack_pattern, like the ids of the rule part's patterns.
var builtinPatternRules = map[string]bool{"token.no-alg": true, "traversal.short-name": true, "traversal.rooted-file": true, "cmdi.address-chain": true, "sqli.quote-operator": true, "xxe.external-entity": true,
	"ssrf.local-host": true, "traversal.unc-local": true, "xss.active-markup": true}

// osRules are the rule ids of what the agent reads from the operating system
// (internal/agent, internal/checks, internal/dbaudit, internal/egress and the
// pack store). Their source is os.
var osRules = map[string]bool{
	"unit.shell": true, "site.new-script": true, "unit.secret-read": true, "block-ip.budget": true, "block-ip.not-run": true,
	"script_hash_changed": true, "secret_file": true, "private_key_header": true,
	"script_not_read": true, "check_not_run": true,
	"exec_feed_missing": true, "attachment_drift": true, "new_persistence": true,
	"db_audit_missing": true, "db_forbidden_statement": true, "db_audit_entry_unusable": true,
	"egress.deny": true, "egress.new-destination": true,
	"frontdoor.bypassed": true, "pack.front-door-copy": true, "version.fixed-available": true, "host.setting-changed": true, "host.telemetry-on": true, "rules.update": true, "version.security-updates": true, "version.attacked-cve": true,
	"pack.expired": true, "pack.new-signing-key": true, "pack.problems": true, "pack.signatures": true,
	// The agent's own state and the ring measurement.
	"agent_integrity": true, "ring_too_small": true, "case_limit_reached": true,
	"agent_state_unreadable": true,
	// The cases of the posture scan and of the code fixes (SPEC sections
	// 11.1 and 12).
	"posture.exposed_secret_file": true, "posture.credential_in_config": true, "posture.world_writable": true,
	"posture.code_writable_by_web_account": true, "posture.tls_key_readable_by_web_account": true, "posture.executable_upload_dir": true, "posture.debug_mode_on": true,
	"posture.directory_listing_on": true, "posture.version_disclosure": true, "posture.exposed_admin_console": true,
	"posture.missing_security_header": true, "posture.service_runs_as_root": true,
	"codefix.fix": true, "codefix.file-not-approved": true, "codefix.rolled-back": true, "codefix.no-draft": true,
}

const ruleEgressDeny = "egress.deny"

// ruleSource returns where the signals of a rule id come from.
func (v *validator) ruleSource(rule string) (cases.Source, bool) {
	switch {
	case v.patterns[rule], builtinPatternRules[rule]:
		return cases.SourcePackPattern, true
	case frontDoorRules[rule]:
		return cases.SourceFrontDoor, true
	case osRules[rule]:
		return cases.SourceOS, true
	}
	return "", false
}

// frontDoorJudged reports a rule the front door judges per request: a
// pattern id or one of its own rules.
func (v *validator) frontDoorJudged(rule string) bool {
	return v.patterns[rule] || builtinPatternRules[rule] || frontDoorRules[rule]
}

func (v *validator) arming() {
	for rule, action := range v.site.Arming {
		key := "arming." + rule
		entry, known := cases.Lookup(action)
		if !known {
			v.add(key, "%q is not an action of the case catalog", action)
			continue
		}
		if !entry.InBuild {
			v.add(key, "action %s is in the catalog but not in this build", action)
			continue
		}
		if strings.HasPrefix(rule, AutoPrefix) {
			// The id of a pattern an automated rules update may bring.
			// The pack does not hold it, so it cannot be looked up here;
			// what a site may say of it is that it only alerts there.
			if action != cases.AlertOnly {
				v.add(key, "a pattern of an automated rules update can only be set to alert_only, not %s", action)
			}
			continue
		}
		src, ok := v.ruleSource(rule)
		if !ok {
			v.add(key, "%q is not a pattern id of the rule part and not a rule of the front door or the agent; the entry would be ignored", rule)
			continue
		}
		if !cases.MayTrigger(src, action) {
			v.add(key, "a %s signal may not trigger %s (SPEC section 5); the host would fall back to the default", src, action)
			continue
		}
		if rule == ruleEgressDeny && action != cases.BlockDestination && action != cases.AlertOnly {
			v.add(key, "%s can only be block_destination or alert_only, not %s", ruleEgressDeny, action)
		}
	}
}

func (v *validator) releases() {
	seen := map[cases.Release]bool{}
	for i, r := range v.site.Releases {
		key := "releases[" + strconv.Itoa(i) + "]"
		switch {
		case !cases.ValidRelease(r):
			v.add(key, "%q is not a release; the releases are %s", r, joinReleases())
		case seen[r]:
			v.add(key, "%s is listed twice", r)
		}
		seen[r] = true
	}
}

func joinReleases() string {
	var names []string
	for _, r := range cases.Releases() {
		names = append(names, string(r))
	}
	return strings.Join(names, ", ")
}

// ---- thresholds --------------------------------------------------------------

const maxSeconds = 1 << 31

// thresholdRanges holds every threshold name a reader looks up and the
// values it uses as written. The front door moves a value outside its range
// to the nearest bound without saying so (internal/frontdoor/config.go:
// thresholdBounds, seconds and the caps in FromPack); the agent caps its two
// (internal/agent/contain.go).
var thresholdRanges = map[string][2]uint64{
	"max-body-bytes":                {1, 1 << 40},
	"window-bytes":                  {2 * MaxPattern, 1 << 20},
	"capped-bytes":                  {0, 16 << 10},
	"ring-slots":                    {1, 1 << 16},
	"queue-slots":                   {1, 1 << 16},
	"hold-limit-bytes":              {0, 1 << 30},
	"hold-total-bytes":              {0, 1 << 34},
	"duplicate-window-seconds":      {0, maxSeconds},
	"connections-per-source":        {1, 1 << 20},
	"connections-total":             {1, 1 << 20},
	"new-connections-per-second":    {1, 1 << 20},
	"h2-streams":                    {1, 1 << 16},
	"websockets-per-source":         {1, 1 << 20},
	"source-rate-requests":          {0, 1 << 32},
	"event-log":                     {0, 2},
	"event-log-megabytes":           {1, 4096},
	"notice-summary-minutes":        {0, 24 * 60},
	"hold-second-signal":            {0, 1},
	"page-hold":                     {0, 1},
	"source-rate-seconds":           {1, 3600},
	"source-long-rate-requests":     {0, 1 << 40},
	"source-long-rate-seconds":      {1, 24 * 3600},
	"source-refused-requests":       {0, 1 << 32},
	"source-refused-seconds":        {1, 24 * 3600},
	"source-shut-seconds":           {1, 7 * 24 * 3600},
	"header-timeout-seconds":        {1, 3600},
	"hop-idle-seconds":              {1, 4000},
	"observe-seconds":               {0, maxSeconds},
	"known-source-seconds":          {0, maxSeconds},
	"login-failures":                {1, 1024},
	"login-window-seconds":          {0, maxSeconds},
	"reject-auth-seconds":           {0, maxSeconds},
	"account-sources":               {0, 1 << 16},
	"account-failures":              {0, 1 << 30},
	"account-window-seconds":        {0, maxSeconds},
	"spray-sources":                 {0, 1 << 16},
	"spray-accounts":                {0, 1 << 16},
	"spray-window-seconds":          {0, maxSeconds},
	"session-slots":                 {1, 1 << 20},
	"session-source-window-seconds": {0, maxSeconds},
	"refuse-unheld-bodies":          {0, 1},
	"refuse-unheld-checked":         {0, 1},
	"hold-source-bytes":             {0, 1 << 34},
	"hold-seconds":                  {1, 3600},
	"websocket-idle-seconds":        {1, 7 * 24 * 3600},
	"path-max-bytes":                {0, 16 << 10},
	"concentration-percent":         {0, 100},
	"concentration-min-requests":    {1, 1 << 40},
	"concentration-window-seconds":  {1, 24 * 3600},
	"tls-min":                       {0, 13},
	"ring-payload":                  {0, 1},
	"second-step-seconds":           {0, maxSeconds},
	"source-bytes":                  {0, 1<<64 - 1},
	"source-requests":               {0, 1<<64 - 1},
	"volume-window-seconds":         {0, maxSeconds},
	// The agent's block_ip budget.
	"block_ip_per_hour": {1, 1 << 20},
	"block_ip_max":      {1, 1 << 20},
	// Passes in a row before the agent names the source of forbidden
	// database statements.
	"statement_source_passes": {2, 1 << 10},
	// Code fixes (SPEC section 11.1): the changed-line cap under which an
	// armed template fix applies by itself, and the rollback window.
	"codefix-max-lines":        {0, 400},
	"codefix-rollback-seconds": {60, 24 * 3600},
	// Security updates from the package manager (SPEC section 11): off, on,
	// or on with exploited sets installed without a tap; whether the host
	// may restart without a tap, and the hours of the day it may.
	"security-updates":         {0, 2},
	"reboot-preapproved":       {0, 1},
	"reboot-window-start-hour": {0, 23},
	"reboot-window-hours":      {1, 24},
	// Whether the values set on the host stand over the pack's for the
	// short list of host settings.
	"host-settings": {0, 1},
	// The question about the known vulnerabilities of the kinds of attack
	// the front door refuses (SPEC section 11.3): off or on.
	"cve-lookup": {0, 1},
	// Whether the host takes the project's signed rules updates by itself
	// (SPEC section 11.6): off or on.
	"rule-updates": {0, 1},
	// What the host does with the shape of a request that passed after a
	// refusal (SPEC section 6.11): none, kept on the host, or also sent.
	"telemetry": {0, 2},
}

func (v *validator) thresholds() {
	for name, value := range v.site.Thresholds {
		key := "thresholds." + name
		r, ok := thresholdRanges[name]
		if !ok {
			v.add(key, "no reader knows this threshold name; the value would be ignored")
			continue
		}
		if value < r[0] || value > r[1] {
			v.add(key, "%d is outside %d to %d; the host would not use the value as written", value, r[0], r[1])
		}
	}
}

// percentEscape reports a "%XX" escape in a template segment.
func percentEscape(s string) bool {
	hex := func(c byte) bool { return c >= '0' && c <= '9' || c >= 'a' && c <= 'f' }
	for i := 0; i+2 < len(s); i++ {
		if s[i] == '%' && hex(s[i+1]) && hex(s[i+2]) {
			return true
		}
	}
	return false
}

// ---- host names and path templates ------------------------------------------

func (v *validator) host() {
	// The front door accepts the host record name as a site name too, so it
	// has to read as one.
	if _, _, err := HostEntry(v.site.Host, false); err != nil {
		v.add("host", "%q %s; the front door would refuse the whole pack", v.site.Host, err)
	}
}

// templateProblem mirrors the front door's templateSegs. It returns the
// segments, or the reason the template is refused.
//
// The front door compares a template with the request path after it has
// decoded the path, split it at "/" and "\", dropped ";parameters" and
// resolved "." and "..". A template segment that holds any of those is
// compared as written and equals no segment of any request, so the mark,
// binding or list the template carries would protect nothing.
func templateProblem(template string) (segs []string, reason string) {
	if !strings.HasPrefix(template, "/") {
		return nil, fmt.Sprintf("path template %q must start with /", template)
	}
	for _, s := range strings.Split(strings.ToLower(template), "/") {
		if s != "" {
			segs = append(segs, s)
		}
	}
	for _, s := range segs {
		var why string
		switch {
		case s == "." || s == "..":
			why = "a request path has its dot segments resolved: write the path they lead to"
		case strings.Contains(s, `\`):
			why = `a request path is split at "\" as at "/": write "/"`
		case strings.Contains(s, ";"):
			why = `a request path loses what follows ";" in a segment: write the segment without it`
		case percentEscape(s):
			why = "a request path is decoded before it is compared: write the character, not its %XX form"
		}
		if why != "" {
			return nil, fmt.Sprintf("path template %q matches no request: segment %q: %s", template, s, why)
		}
	}
	for i, s := range segs {
		if s == "*" && i != len(segs)-1 {
			return nil, fmt.Sprintf("path template %q: * must be the last segment", template)
		}
	}
	return segs, ""
}

func isParam(seg string) bool {
	return len(seg) > 2 && seg[0] == '{' && seg[len(seg)-1] == '}'
}

// pathMarks are the marks the front door knows (the Mark constants).
var pathMarks = map[string]bool{
	"login": true, "password_reset": true, "account_creation": true, "payment": true,
	"requires_session": true, "admin": true, "single_flight": true, "second_step": true,
	"refuse-unheld": true, "upload": true,
}

func (v *validator) paths() {
	for template, marks := range v.site.PathMarks {
		key := "path_marks." + template
		if _, reason := templateProblem(template); reason != "" {
			v.add(key, "%s", reason)
		}
		for _, m := range marks {
			if !pathMarks[m] {
				v.add(key, "unknown mark %q; the front door would refuse the whole pack", m)
			}
		}
	}
	for template, to := range v.site.Bindings {
		key := "bindings." + template
		segs, reason := templateProblem(template)
		if reason != "" {
			v.add(key, "%s", reason)
			continue
		}
		params := 0
		for _, s := range segs {
			if isParam(s) {
				params++
			}
		}
		if params != 1 {
			v.add(key, "a binding needs exactly one {name} segment, this template has %d", params)
		}
		if to != "account" && to != "captured" {
			v.add(key, "binds to %q; it must be account or captured", to)
		}
	}
}

// ---- allowlists --------------------------------------------------------------

// plainLists are the allowlist keys read whole, without a suffix.
var plainLists = map[string]bool{
	"site-hosts": true, "redirect": true, "cors-origins": true, "script-hosts": true,
	"login-account-field": true, "login-failure-marker": true, "session-cookie": true,
	"login-capture": true, "base64-fields": true, "response-patterns": true,
	"front-door-changes": true, "promoted": true,
	"egress-admin-ports": true, "egress-metadata": true,
	"codefix-sites": true, "codefix-templates": true, "auto-sites": true, "csp-script-hashes": true, "csp-style-hashes": true, "payment-script-hashes": true,
}

// codefixTemplates is the closed set of typed fix templates of SPEC section
// 11.1 (internal/codefix.Templates).
var codefixTemplates = map[string]bool{
	"parameterize-sql": true, "escape-output": true, "canonicalize-path": true, "guard-command": true, "guard-expression": true, "debug-off": true,
}

// notExcepted are the front-door rules an "except:<rule id>" entry cannot
// name (frontdoor.notExcepted): the front door refuses a pack that does.
var notExcepted = map[string]bool{
	"framing.reject": true, "cap.connections": true, "cap.new-connections": true, "cap.websockets": true, "cap.request-rate": true, "cap.refused": true,
	"login.abuse": true, "observe.daily": true, "edge.deny-path": true, "source.concentration": true,
}

var frontDoorChanges = map[string]bool{"frame-deny": true, "hsts": true, "cors-strip": true, "nosniff": true,
	"banner-prod": true, "csp": true, "csp-strict": true, "error-generic": true}

// cspHashRE is one CSP hash source, as the front door checks it.
var cspHashRE = regexp.MustCompile(`^sha(256-[A-Za-z0-9+/]{43}=|384-[A-Za-z0-9+/]{64}|512-[A-Za-z0-9+/]{86}==)$`)

var (
	statementNameRE = regexp.MustCompile(`^[a-z0-9_]{1,48}$`)
	// agentUnitRE is the unit name the agent passes to systemctl.
	agentUnitRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9@._-]{0,200}\.service$`)
	// profileUnitRE is the unit name a permission drop-in is written for.
	profileUnitRE = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9:_.\\-]{0,200}(@[A-Za-z0-9:_.\\-]{1,200})?\.service$`)
	// windowsUnitRE is an application pool or service name the agent stops.
	windowsUnitRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9 ._-]{0,62}[A-Za-z0-9._-]$`)
	// listenServiceRE is the Windows service of a listen-line entry.
	listenServiceRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9 ._-]{0,255}$`)
	driveRE         = regexp.MustCompile(`^[A-Za-z]:[\\/]`)
	// cookieNameRE: a name a Cookie header can carry.
	cookieNameRE = regexp.MustCompile(`^[^\s=;,"]{1,256}$`)
	driveBackRE  = regexp.MustCompile(`^[A-Za-z]:\\`)
)

const (
	// maxSessionCookies is the front door's bound on session-cookie names
	// (frontdoor.maxSessionCookies).
	maxSessionCookies = 16
	maxStatements     = 256
	maxStatementWords = 8
)

// protectedPrefixes are units no web rule stops or restarts (SPEC section 7).
var protectedPrefixes = []string{"ssh", "wea-", "systemd-", "dbus", "init"}

func protectedUnit(unit string) bool {
	for _, p := range protectedPrefixes {
		if strings.HasPrefix(unit, p) {
			return true
		}
	}
	return false
}

// absPath reports an absolute path on a Linux or a Windows host. The pack
// does not say which the host is, and the signing workstation is neither.
func absPath(p string) bool {
	return strings.HasPrefix(p, "/") || driveRE.MatchString(p) || strings.HasPrefix(p, `\\`)
}

func (v *validator) allowlists() {
	for name, list := range v.site.Allowlists {
		key := "allowlists." + name
		prefix, rest, cut := strings.Cut(name, ":")
		switch {
		case plainLists[name]:
			v.plainList(key, name, list)
		case !cut:
			v.add(key, "no reader knows this allowlist name; the entry would be ignored")
		case prefix == "db-audit":
			v.dbAudit(key, rest, list)
		case prefix == "listen-line":
			v.listenLine(key, rest, list)
		case prefix == "hold-kind":
			v.holdKind(key, rest, list)
		case prefix == "baseline":
			v.unitInMap(key, rest)
			for _, exe := range list {
				if !absPath(exe) {
					v.add(key, "%q is not an absolute program path; the agent compares the full path of the program a unit starts", exe)
				}
			}
		case prefix == "shells":
			v.unitInMap(key, rest)
			for _, entry := range list {
				if _, err := ParseShellShape(entry); err != nil {
					v.add(key, "%q: %v", entry, err)
				}
			}
		case prefix == "reads":
			v.unitInMap(key, rest)
			for _, file := range list {
				if !absPath(file) {
					v.add(key, "%q is not an absolute path; the agent compares the full path of the file a unit reads", file)
				}
			}
		case prefix == "user-storage":
			if _, ok := v.site.UnitMap[rest]; !ok {
				v.add(key, "site %q is not a site of unit_map", rest)
			}
			for _, dir := range list {
				if !absPath(dir) {
					v.add(key, "%q is not an absolute directory; the agent would ignore it", dir)
				}
			}
		case prefix == "restart":
			v.restart(key, rest, list)
		case prefix == "except":
			v.except(key, rest, list)
		case prefix == "admin", prefix == "forbidden-fields":
			if _, reason := templateProblem(rest); strings.Contains(reason, "matches no request") {
				v.add(key, "%s", reason)
			} else if reason != "" {
				v.add(key, "%s; the front door would refuse the whole pack", reason)
			}
		case prefix == "egress":
			v.unitInMap(key, rest)
			for _, dst := range list {
				if ap, err := netip.ParseAddrPort(dst); err != nil || ap.Port() == 0 {
					v.add(key, "%q is not address:port", dst)
				}
			}
		case prefix == "profile":
			v.profile(key, rest, list)
		default:
			v.add(key, "no reader knows this allowlist name; the entry would be ignored")
		}
	}
}

func (v *validator) unitInMap(key, unit string) bool {
	if !v.units[unit] {
		v.add(key, "unit %q is not in unit_map", unit)
		return false
	}
	return true
}

func (v *validator) plainList(key, name string, list []string) {
	switch name {
	case "site-hosts":
		for _, h := range list {
			if _, _, err := HostEntry(h, false); err != nil {
				v.add(key, "%q %s; the front door would refuse the whole pack", h, err)
			}
		}
	case "cors-origins", "redirect", "script-hosts":
		// The front door looks a host up by name and port. An entry it
		// cannot read that way would match nothing.
		for _, h := range list {
			if _, _, err := HostEntry(h, true); err != nil {
				v.add(key, "%q %s; the front door would match nothing with it", h, err)
			}
		}
	case "session-cookie":
		// One name per application of the site; the front door tracks
		// each of them (frontdoor.maxSessionCookies).
		if len(list) > maxSessionCookies {
			v.add(key, "has %d values; the front door tracks at most %d session cookies and would refuse the whole pack", len(list), maxSessionCookies)
		}
		seen := map[string]bool{}
		for _, name := range list {
			switch {
			case !cookieNameRE.MatchString(name):
				v.add(key, "%q is not a cookie name; no request could carry it", name)
			case seen[name]:
				v.add(key, "%q is listed twice", name)
			}
			seen[name] = true
		}
	case "login-capture":
		if len(list) > 1 {
			v.add(key, "has %d values; the front door reads only the first", len(list))
		}
		if len(list) > 0 && !strings.HasPrefix(list[0], "header:") && !strings.HasPrefix(list[0], "cookie:") {
			v.add(key, "%q must be header:Name or cookie:name; the front door would refuse the whole pack", list[0])
		}
	case "codefix-sites":
		for _, s := range list {
			if _, ok := v.site.UnitMap[s]; !ok {
				v.add(key, "site %q is not a site of unit_map; no file of it would be sent for a fix", s)
			}
		}
	case "auto-sites":
		for _, s := range list {
			if _, ok := v.site.UnitMap[s]; !ok {
				v.add(key, "site %q is not a site of unit_map", s)
			}
		}
	case "codefix-templates":
		for _, t := range list {
			if !codefixTemplates[t] {
				v.add(key, "unknown fix template %q (parameterize-sql, escape-output, canonicalize-path, guard-command, guard-expression, debug-off); it would never apply by itself", t)
			}
		}
	case "front-door-changes":
		for _, c := range list {
			if !frontDoorChanges[c] {
				v.add(key, "unknown change %q (frame-deny, hsts, cors-strip, nosniff, banner-prod, csp, csp-strict, error-generic); the front door would refuse the whole pack", c)
			}
		}
	case "csp-script-hashes", "csp-style-hashes":
		for _, h := range list {
			if !cspHashRE.MatchString(h) {
				v.add(key, "%q is not sha256-, sha384- or sha512- and its base64, without quotes; the front door would refuse the whole pack", h)
			}
		}
	case "promoted":
		for _, r := range list {
			if r != "site" && !v.frontDoorJudged(r) {
				v.add(key, "%q is not \"site\", a pattern id of the rule part, or a front-door rule", r)
			}
		}
	case "egress-metadata":
		for _, a := range list {
			if _, err := netip.ParseAddr(a); err != nil {
				v.add(key, "%q is not an address", a)
			}
		}
	case "egress-admin-ports":
		for _, p := range list {
			if !portOK(p) {
				v.add(key, "%q is not a port", p)
			}
		}
	}
}

func portOK(s string) bool {
	n, err := strconv.ParseUint(s, 10, 16)
	return err == nil && n != 0 && strconv.FormatUint(n, 10) == s
}

// dbAudit checks "db-audit:<engine>:<unit>" = [log path, "name|role|phrase"...]
// the way the agent's AuditSources and the dbaudit matcher read it.
func (v *validator) dbAudit(key, rest string, list []string) {
	engine, unit, _ := strings.Cut(rest, ":")
	if !dbaudit.ValidEngine(dbaudit.Engine(engine)) {
		var names []string
		for _, e := range dbaudit.Engines() {
			names = append(names, string(e))
		}
		v.add(key, "engine %q has no audit reader; the engines are %s", engine, strings.Join(names, ", "))
	}
	v.unitInMap(key, unit)
	if len(list) < 2 {
		v.add(key, "needs the log path and at least one statement as name|role|phrase, has %d values", len(list))
	}
	if len(list) == 0 {
		return
	}
	if !absPath(list[0]) {
		v.add(key, "the first value %q must be the absolute path of the audit log", list[0])
	}
	if len(list)-1 > maxStatements {
		v.add(key, "has %d statements; the most is %d", len(list)-1, maxStatements)
	}
	for _, entry := range list[1:] {
		parts := strings.Split(entry, "|")
		if len(parts) != 3 {
			v.add(key, "statement %q must be name|role|phrase (role may be empty), it has %d fields", entry, len(parts))
			continue
		}
		name, phrase := parts[0], parts[2]
		if !statementNameRE.MatchString(name) {
			v.add(key, "statement name %q must be 1 to 48 of lower-case letters, digits and '_' (no '-', no capitals); the agent would not run this entry", name)
		}
		if n := len(dbaudit.Words(phrase)); n < 1 || n > maxStatementWords {
			v.add(key, "statement %q: the phrase must be 1 to %d words, it has %d", name, maxStatementWords, n)
		}
	}
}

// listenLine checks "listen-line:<port>" = [file path, exact line, Windows
// service name] the way the attach tool's record builder reads it.
func (v *validator) listenLine(key, port string, list []string) {
	if !portOK(port) {
		v.add(key, "%q is not a port (1 to 65535, decimal)", port)
	}
	if len(list) != 3 {
		v.add(key, "must be [file path, exact line, service name], it has %d values", len(list))
		return
	}
	file, line, service := list[0], list[1], list[2]
	local := (driveBackRE.MatchString(file) || strings.HasPrefix(file, "/")) && !strings.HasPrefix(file, "//")
	if !local || strings.ContainsAny(file, "\"\r\n\x00") {
		v.add(key, "%q is not an absolute path of a file on the host", file)
	}
	if strings.TrimSpace(line) == "" || strings.ContainsAny(line, "\r\n\x00") {
		v.add(key, "the listen line must be one non-empty line")
	}
	if !listenServiceRE.MatchString(service) || strings.HasSuffix(service, " ") {
		v.add(key, "%q is not a Windows service name", service)
	}
}

func (v *validator) holdKind(key, unit string, list []string) {
	v.unitInMap(key, unit)
	if protectedUnit(unit) {
		v.add(key, "unit %q is one no web rule stops", unit)
	}
	if len(list) != 1 || list[0] != "pool" && list[0] != "service" {
		v.add(key, "must hold exactly one value, pool or service")
	}
	if !windowsUnitRE.MatchString(strings.TrimSuffix(unit, ".service")) {
		v.add(key, "%q is not an application pool or service name the agent can stop", unit)
	}
}

func (v *validator) restart(key, pkg string, list []string) {
	if !nameRE.MatchString(pkg) {
		v.add(key, "%q is not a package name", pkg)
	}
	if len(list) != 1 {
		v.add(key, "must name exactly one unit, it has %d values", len(list))
		return
	}
	unit := list[0]
	switch {
	case !agentUnitRE.MatchString(unit):
		v.add(key, "%q is not a service unit name (it must end in .service)", unit)
	case protectedUnit(unit):
		v.add(key, "unit %q is one no web rule restarts", unit)
	default:
		v.unitInMap(key, unit)
	}
}

// except checks "except:<rule id>" = [path templates]: the rule is observed,
// not rejected, on those paths.
func (v *validator) except(key, rule string, list []string) {
	switch {
	case notExcepted[rule]:
		v.add(key, "rule %q cannot have a path exception (framing, the caps, login.abuse, observe.daily, edge.deny-path and source.concentration are not judged per path); the front door would refuse the whole pack", rule)
	case !v.frontDoorJudged(rule):
		v.add(key, "%q is not a pattern id of the rule part and not a front-door rule", rule)
	}
	if len(list) == 0 {
		v.add(key, "names no path template")
	}
	for _, t := range list {
		if _, reason := templateProblem(t); reason != "" {
			v.add(key, "%s", reason)
		}
	}
}

func (v *validator) profile(key, unit string, list []string) {
	v.unitInMap(key, unit)
	if !profileUnitRE.MatchString(unit) {
		v.add(key, "%q is not a service unit name (it must end in .service)", unit)
	}
	if len(list) != 1 {
		v.add(key, "must name exactly one profile, it has %d values", len(list))
		return
	}
	if !v.profiles[list[0]] {
		v.add(key, "profile %q is not in the rule part", list[0])
	}
}
