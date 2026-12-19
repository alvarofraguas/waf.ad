// Package frontdoor is the front-door core from SPEC.md section 6: the one
// HTTP parser in the system, the re-writer that produces every byte the web
// server receives, the normalizer and matcher that apply the signed pack, the
// hold buffer, the shared ring and hit queue, the login counter, the session
// table, the caps, the response-header checks, and observe mode.
//
// It only refuses, counts, and records. It builds no command and reads no
// instruction from a request: request text is evidence (section 5).
package frontdoor

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
	"time"

	cases "web-edge-agent/internal/case"
	"web-edge-agent/internal/pack"
	"web-edge-agent/telemetry/batch"
)

// Rule ids the front door raises by itself. A pack pattern uses its own id.
const (
	RuleFraming        = "framing.reject"
	RuleCapConnections = "cap.connections"
	RuleCapRate        = "cap.new-connections"
	RuleCapWebSocket   = "cap.websockets"
	// RuleCapRequests: a source sent more requests in the request window
	// than the site allows one source (section 9).
	RuleCapRequests = "cap.request-rate"
	// RuleCapRefused: a source had more requests refused in the window
	// than the site allows, and is shut out for a time.
	RuleCapRefused     = "cap.refused"
	RuleLoginAbuse     = "login.abuse"
	RuleLoginAccount   = "login.account"
	RuleLoginAfter     = "login.success-after-failures"
	RuleLoginSpray     = "login.spray"
	RuleLoginNewSource = "login.new-source"
	// RuleLoginEmpty: a sign-in that names an account and leaves the
	// password empty.
	RuleLoginEmpty = "login.empty-password"
	// RuleLoginNoPassword: a sign-in sent as a body that names an account
	// and has no password field.
	RuleLoginNoPassword = "login.no-password"
	// RuleLoginPattern: a sign-in whose account field holds a wildcard or
	// a parenthesis: a search pattern in place of a name.
	RuleLoginPattern  = "login.pattern-account"
	RuleSecondStep    = "login.second-step"
	RuleSessionSource = "session.second-source"
	RuleSessionFixed  = "session.fixation"
	RuleSessionNeeded = "session.required"
	RuleBinding       = "session.binding"
	RuleAdmin         = "session.admin"
	RuleField         = "request.forbidden-field"
	// RuleCharset: a body in a character set the front door does not read
	// (EBCDIC, UTF-7, an unknown name), or a UTF-16 or UTF-32 body too large
	// to hold and so to decode.
	RuleCharset      = "request.charset"
	RuleSingleFlight = "request.single-flight"
	// RuleFieldName: a field name with white space at an end or a control
	// byte in it (fieldname.go).
	RuleFieldName = "request.field-name"
	// The shape of the request path (pathshape.go).
	RulePathDots       = "request.path-dots"
	RulePathCookieless = "request.path-cookieless"
	RulePathSeparator  = "request.path-separator"
	RulePathLong       = "request.path-long"
	RulePathQuote      = "request.path-quote"
	RuleTokenNoAlg     = "token.no-alg"
	RuleOrigin         = "origin.foreign"
	RuleLocation       = "response.location"
	RuleCORS           = "response.cors"
	RuleFrame          = "response.frame"
	RuleHSTS           = "response.hsts"
	RuleScriptHost     = "response.script-host"
	RulePaymentTamper  = "response.payment-tamper"
	RuleDisclosure     = "response.disclosure"
	// RuleReflected and RuleReflectedBody: an element the request carried,
	// in its query or in its body, is in the HTML that answers it, written
	// as markup (reflect.go). Their family is the one a fix that encodes
	// what a page writes answers.
	RuleReflected     = "xss.reflected-markup"
	RuleReflectedBody = "xss.reflected-markup-body"
	// RuleErrorDetail: the web server sent a detailed error page (IIS,
	// ASP.NET) through the front door; the detail is the kind.
	RuleErrorDetail  = "response.error-detail"
	RuleTLS          = "tls.old"
	RuleVolume       = "volume.source"
	RuleObserveDaily = "observe.daily"
	// RuleUnheld: a body that could not be held on a path that refuses
	// rather than streams. RuleDenyPath: a path the operator denied through
	// the operator entry. RuleConcentration: one source sends most requests.
	RuleUnheld        = "body.unheld"
	RuleDenyPath      = "edge.deny-path"
	RuleConcentration = "source.concentration"
	// RuleCapTotal: the site is at its total connection limit and a new
	// connection was answered 503. RulePanic: a fault in the front door's
	// own code ended one connection. RuleAccept: the listener could not
	// accept for a moment (no descriptor or no buffer) and tried again.
	RuleCapTotal = "cap.total-connections"
	RulePanic    = "frontdoor.panic"
	RuleAccept   = "frontdoor.accept-retry"
)

// Path marks the operator may put in path_marks.
const (
	MarkLogin      = "login"
	MarkReset      = "password_reset"
	MarkCreate     = "account_creation"
	MarkPayment    = "payment"
	MarkSession    = "requires_session"
	MarkAdmin      = "admin"
	MarkSingle     = "single_flight"
	MarkSecondStep = "second_step"
	// MarkRefuseUnheld: a body over the hold limit, or one the full hold
	// cannot take, is refused on this path instead of streamed. MarkUpload:
	// the path takes large bodies and always streams them; it wins over
	// MarkRefuseUnheld and over the site threshold refuse-unheld-bodies.
	MarkRefuseUnheld = "refuse-unheld"
	MarkUpload       = "upload"
)

var knownMarks = map[string]bool{
	MarkLogin: true, MarkReset: true, MarkCreate: true, MarkPayment: true,
	MarkSession: true, MarkAdmin: true, MarkSingle: true, MarkSecondStep: true,
	MarkRefuseUnheld: true, MarkUpload: true,
}

// notExcepted are the rules an "except:<rule id>" entry cannot name: they are
// decided before a path is known, per source rather than per request, or by
// the operator's own entry.
var notExcepted = map[string]bool{
	RuleFraming: true, RuleCapConnections: true, RuleCapRate: true, RuleCapWebSocket: true, RuleCapRequests: true, RuleCapRefused: true,
	RuleLoginAbuse: true, RuleObserveDaily: true, RuleDenyPath: true, RuleConcentration: true,
}

// Front-door changes armed in the pack (SPEC.md section 7, last paragraph).
const (
	ChangeFrameDeny = "frame-deny"
	ChangeHSTS      = "hsts"
	ChangeCORSStrip = "cors-strip"
	// ChangeNoSniff adds X-Content-Type-Options: nosniff to a response
	// that does not carry the header.
	ChangeNoSniff = "nosniff"
	// ChangeBannerProd cuts the Server header of a response to its product
	// name ("Apache/2.4.71 (Debian)" becomes "Apache") and removes the
	// headers that name a framework version (X-Powered-By, X-AspNet-Version,
	// X-AspNetMvc-Version): the equivalent of ServerTokens Prod.
	ChangeBannerProd = "banner-prod"
	// ChangeCSP adds CSPDefault to a response that carries no
	// Content-Security-Policy of its own.
	ChangeCSP = "csp"
	// ChangeCSPStrict adds the stricter policy of CSPStrict instead: no
	// inline script, except the scripts whose hashes the pack lists in
	// "csp-script-hashes"; with "csp-style-hashes", no inline style but
	// the listed. It takes the place of csp when both are armed.
	ChangeCSPStrict = "csp-strict"
	// ChangeErrorGeneric replaces a detailed error page of the web server
	// (RuleErrorDetail) with a page of the front door's own that carries the
	// same status and nothing else.
	ChangeErrorGeneric = "error-generic"
)

// cspHashRE is one CSP hash source, without its quotes.
var cspHashRE = regexp.MustCompile(`^sha(256-[A-Za-z0-9+/]{43}=|384-[A-Za-z0-9+/]{64}|512-[A-Za-z0-9+/]{86}==)$`)

// CSPStrict is the policy of the csp-strict change: CSPDefault without
// inline script. Only the site's own script files run, and the inline
// scripts whose hashes the signed pack names. With no style hashes, inline
// style stays allowed; with them, only the site's own style files, the
// style blocks whose hashes the pack lists, and style attributes with a
// listed hash ('unsafe-hashes' lets a hash match an attribute; in
// style-src it allows nothing else).
func CSPStrict(scriptHashes, styleHashes []string) string {
	script := "'self'"
	for _, h := range scriptHashes {
		script += " '" + h + "'"
	}
	style := "'self' 'unsafe-inline'"
	if len(styleHashes) > 0 {
		style = "'self' 'unsafe-hashes'"
		for _, h := range styleHashes {
			style += " '" + h + "'"
		}
	}
	return "default-src 'self'; script-src " + script + "; style-src " + style + "; " +
		"img-src 'self' data:; font-src 'self' data:; connect-src 'self'; object-src 'none'; base-uri 'self'; form-action 'self'"
}

// CSPDefault is the policy the csp change adds. It keeps every script,
// style, font and connection on the site's own origin and refuses plugins,
// a changed base URL and form posts to another origin. Inline script and
// style stay allowed, since server-rendered pages (ASP.NET WebForms
// postbacks among them) depend on them; framing is left to frame-deny.
const CSPDefault = "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; " +
	"img-src 'self' data:; font-src 'self' data:; connect-src 'self'; object-src 'none'; base-uri 'self'; form-action 'self'"

// bannerHeaders are the response headers banner-prod removes outright.
var bannerHeaders = []string{"x-powered-by", "x-aspnet-version", "x-aspnetmvc-version"}

// productToken is the product name of a Server header value: everything
// before the first "/", space or "(".
func productToken(v string) string {
	v = strings.TrimSpace(v)
	if i := strings.IndexAny(v, "/ ("); i >= 0 {
		v = v[:i]
	}
	return v
}

// Config is the front door's typed view of the pack in force. Every field
// comes from the signed pack; there is no other configuration channel.
//
// The site part's generic fields are read as follows.
//
//	allowlists: site-hosts, redirect, cors-origins, script-hosts,
//	            login-account-field, login-failure-marker,
//	            session-cookie (one name per application of the site, at
//	            most 16),
//	            login-capture ("header:Name" or "cookie:name"),
//	            base64-fields, response-patterns, front-door-changes,
//	            csp-script-hashes, csp-style-hashes (sha256-.. sources
//	            for csp-strict),
//	            promoted (rule ids, or "site"), admin:<path>,
//	            forbidden-fields:<path>,
//	            except:<rule id> (path templates on which that rule is
//	            counted as observed and never refuses)
//	path_marks: path template -> marks (the Mark constants)
//	bindings:   path template with one {name} -> "account" or "captured"
//	arming:     rule id -> action
//	thresholds: the names in thresholdDefaults
//
// A path template is matched per segment, ignoring case. "{name}" matches
// one segment and a final "*" matches the rest.
type Config struct {
	Hosts map[string]bool

	// EventLog says what the front door writes to its event file: 0
	// nothing, 1 each hit, 2 each hit and each request. EventLogBytes is
	// the size at which the file is rotated.
	EventLog      int
	EventLogBytes int64
	// HostName is the host the pack is for. It names the host in the
	// event file.
	HostName string

	// TLSMin is the site threshold tls-min: 0 keeps the legacy tls.old
	// behavior, 12 enforces TLS 1.2+ with AEAD and forward-secret ciphers
	// only (PCI DSS Req 4.2.1), and 13 requires TLS 1.3 only (enforcing
	// hybrid post-quantum X25519MLKEM768 key exchange with Go 1.26).
	TLSMin int
	// RingPayload is false when ring-payload is 0, suppressing raw query
	// and body capture in the shared-memory ring for PCI CDE hosts.
	RingPayload bool
	// PaymentScriptHashes is the optional allowlist of permitted inline
	// script hashes (sha256-...) and external script src values on
	// payment-marked paths (PCI DSS v4.0.1 Req 6.4.3 / 11.6.1).
	PaymentScriptHashes map[string]bool

	MaxBody         int64
	Window          int
	CappedBytes     int
	RingSlots       int
	QueueSlots      int
	HoldLimit       int64
	HoldTotal       int64
	DuplicateWindow time.Duration

	ConnsPerSource int
	ConnsTotal     int
	NewConnsPerSec int
	H2Streams      int
	WSPerSource    int
	// RateRequests is the most requests one source may send in RateSeconds;
	// 0 is no limit.
	RateRequests uint64
	RateSeconds  int64
	// LongRateRequests is the most requests one source may send in
	// LongRateSeconds, for a source that stays under the short limit; 0 is
	// no limit.
	LongRateRequests uint64
	LongRateSeconds  int64
	// RefusedRequests is the most requests of one source the rules may
	// refuse in RefusedSeconds before the source is shut out for
	// ShutSeconds; 0 never shuts a source out.
	RefusedRequests uint64
	RefusedSeconds  int64
	ShutSeconds     int64
	HeaderTimeout   time.Duration
	// HopIdle is how long a connection from a trusted hop may stay open
	// with no request on it (hop-idle-seconds). A load balancer keeps its
	// connections for its own idle time and sends the next request on one
	// of them: the front door must not be the first to close it.
	HopIdle         time.Duration
	ObservePeriod   time.Duration
	KnownSourceFor  time.Duration
	LoginFailures   int
	LoginWindow     time.Duration
	RejectAuthFor   time.Duration
	AccountSources  int
	AccountFailures int
	AccountWindow   time.Duration
	SpraySources    int
	SprayAccounts   int
	SprayWindow     time.Duration

	SessionSlots        int
	SessionSourceWindow time.Duration
	SecondStepWindow    time.Duration
	SourceBytes         uint64
	SourceRequests      uint64
	VolumeWindow        time.Duration

	// PathMax is the site threshold path-max-bytes: the longest decoded
	// request path that is not reported as request.path-long. 0 is no
	// limit.
	PathMax int
	// RefuseUnheld is the site threshold refuse-unheld-bodies: every path
	// not marked upload refuses a body it cannot hold.
	RefuseUnheld bool
	// RefuseUnheldChecked is the site threshold refuse-unheld-checked, on
	// by default: a path whose body the front door reads for more than
	// patterns (a login, payment, reset, account creation or second-step
	// path, or one with forbidden fields) refuses a body it cannot hold,
	// unless marked upload. 0 lets such a body stream unread.
	RefuseUnheldChecked bool
	// HoldShare is the most of the hold one source may take at once
	// (hold-source-bytes; 0 is an eighth of the hold, and never less than
	// two bodies at the hold limit).
	HoldShare int64
	// HoldTimeout bounds the time a body may take to arrive while it is
	// held (hold-seconds). A body still arriving after it is streamed, or
	// refused where unheld bodies are.
	HoldTimeout time.Duration
	// WebSocketIdle closes an upgraded connection on which neither side
	// sent anything for this long (websocket-idle-seconds).
	WebSocketIdle time.Duration
	// One source sending more than ConcentrationPercent of at least
	// ConcentrationMin requests inside ConcentrationWindow is reported. A
	// percent of 0 turns the check off.
	ConcentrationPercent uint64
	ConcentrationMin     uint64
	ConcentrationWindow  time.Duration

	TrustedHops     []netip.Prefix
	TrustedNetworks []netip.Prefix

	Paths    []PathRule
	Bindings []Binding
	// Exceptions are the signed per-path exceptions: rule id -> the
	// templates on which the rule is observed, not enforced.
	Exceptions map[string][][]string

	AccountFields []string
	// SessionCookies are the session cookie names of the site's
	// applications, in the pack's order.
	SessionCookies   []string
	Capture          string
	FailureMarkers   [][]byte
	Base64Fields     fieldSet
	RedirectHosts    map[string]bool
	CORSOrigins      map[string]bool
	ScriptHosts      map[string]bool
	ResponsePatterns [][]byte
	Changes          map[string]bool
	// CSP is the policy the csp or csp-strict change adds; empty when
	// neither is armed.
	CSP      string
	Promoted map[string]bool
	// RulesSequence is the sequence of the rules update laid over the
	// pack's patterns, or 0 for none (SPEC.md section 11.6).
	RulesSequence uint64
	// RulesPublished is the ids of the patterns of that update: with the
	// rule part of this version they are the rules the project published
	// (publishedRule).
	RulesPublished map[string]bool
	// Telemetry is the level of the setting "telemetry" in force, as the
	// agent left it in the state directory (misses.go). It is not read
	// from the pack: the host's own setting stands over the pack's, and
	// the agent decides between them.
	Telemetry int
	// AutoSequence is the sequence of the automated rules update whose
	// patterns were added, or 0 for none, and Auto those patterns: id and
	// the sum of what each looks for. They are on probation (probation.go).
	AutoSequence uint64
	Auto         map[string]string
	// AutoDigest is the SHA-256 of the automated update file that was
	// read, loaded or left out; empty for none.
	AutoDigest string
	// AutoLeftOut is the sequence of an automated update that verified
	// and could not be loaded over this pack, with the reason; 0 for none.
	AutoLeftOut uint64
	// autoContent is what each pattern of Auto looks for (SetAuto).
	autoContent    map[string]autoContent
	AutoLeftOutWhy string
	Arming         map[string]cases.Action
	Patterns       []pack.Pattern

	// HTTPS is true when the public listener serves TLS. ForwardHeader is
	// true where the web server cannot be given the client address as the
	// connection source (Windows, section 6.3). Both are set by the program,
	// not the pack.
	HTTPS         bool
	ForwardHeader bool
}

// PathRule is one marked path.
type PathRule struct {
	Template string
	segs     []string
	Marks    map[string]bool
	// Admins are the accounts allowed on an admin path.
	Admins []string
	// Forbidden are the field names that must not appear on this path.
	Forbidden fieldSet
}

// Binding ties one path segment to the session's account or captured value.
type Binding struct {
	Template string
	segs     []string
	// To is "account" or "captured".
	To string
}

var thresholdDefaults = map[string]uint64{
	"max-body-bytes":                32 << 20,
	"window-bytes":                  4 << 10,
	"capped-bytes":                  2 << 10,
	"ring-slots":                    4096,
	"queue-slots":                   256,
	"hold-limit-bytes":              1 << 20,
	"hold-total-bytes":              64 << 20,
	"duplicate-window-seconds":      60,
	"connections-per-source":        100,
	"connections-total":             4096,
	"new-connections-per-second":    50,
	"h2-streams":                    100,
	"websockets-per-source":         200,
	"source-rate-requests":          1000,
	"event-log":                     0,
	"event-log-megabytes":           64,
	"source-rate-seconds":           10,
	"source-long-rate-requests":     20000,
	"source-long-rate-seconds":      600,
	"source-refused-requests":       100,
	"source-refused-seconds":        600,
	"source-shut-seconds":           3600,
	"header-timeout-seconds":        10,
	"hop-idle-seconds":              120,
	"observe-seconds":               7 * 24 * 3600,
	"known-source-seconds":          30 * 24 * 3600,
	"login-failures":                10,
	"login-window-seconds":          300,
	"reject-auth-seconds":           3600,
	"account-sources":               5,
	"account-failures":              20,
	"account-window-seconds":        24 * 3600,
	"spray-sources":                 20,
	"spray-accounts":                10,
	"spray-window-seconds":          3600,
	"session-slots":                 4096,
	"session-source-window-seconds": 0,
	"second-step-seconds":           0,
	"source-bytes":                  0,
	"source-requests":               0,
	"volume-window-seconds":         3600,
	"refuse-unheld-bodies":          0,
	"refuse-unheld-checked":         1,
	"hold-source-bytes":             0,
	"hold-seconds":                  30,
	"websocket-idle-seconds":        600,
	"path-max-bytes":                0,
	"concentration-percent":         50,
	"concentration-min-requests":    1000,
	"concentration-window-seconds":  600,
	"tls-min":                       0,
	"ring-payload":                  1,
}

// thresholdBounds keeps a signed but absurd value from breaking the fixed
// buffers. A value outside its bounds is moved to the nearest bound.
var thresholdBounds = map[string][2]uint64{
	"max-body-bytes":               {1, 1 << 40},
	"window-bytes":                 {2 * pack.MaxPattern, 1 << 20},
	"capped-bytes":                 {0, 16 << 10},
	"ring-slots":                   {1, 1 << 16},
	"queue-slots":                  {1, 1 << 16},
	"hold-limit-bytes":             {0, 1 << 30},
	"hold-total-bytes":             {0, 1 << 34},
	"connections-per-source":       {1, 1 << 20},
	"connections-total":            {1, 1 << 20},
	"new-connections-per-second":   {1, 1 << 20},
	"h2-streams":                   {1, 1 << 16},
	"websockets-per-source":        {1, 1 << 20},
	"source-rate-requests":         {0, 1 << 32},
	"event-log":                    {0, 2},
	"event-log-megabytes":          {1, 4096},
	"source-rate-seconds":          {1, 3600},
	"source-long-rate-requests":    {0, 1 << 40},
	"source-long-rate-seconds":     {1, 24 * 3600},
	"source-refused-requests":      {0, 1 << 32},
	"source-refused-seconds":       {1, 24 * 3600},
	"source-shut-seconds":          {1, 7 * 24 * 3600},
	"header-timeout-seconds":       {1, 3600},
	"hop-idle-seconds":             {1, 4000},
	"login-failures":               {1, 1024},
	"session-slots":                {1, 1 << 20},
	"path-max-bytes":               {0, 16 << 10},
	"hold-source-bytes":            {0, 1 << 34},
	"hold-seconds":                 {1, 3600},
	"websocket-idle-seconds":       {1, 7 * 24 * 3600},
	"concentration-percent":        {0, 100},
	"concentration-min-requests":   {1, 1 << 40},
	"concentration-window-seconds": {1, 24 * 3600},
	"tls-min":                      {0, 13},
	"ring-payload":                 {0, 1},
}

func seconds(v uint64) time.Duration {
	if v > 1<<31 {
		v = 1 << 31
	}
	return time.Duration(v) * time.Second
}

func set(list []string, lower bool) map[string]bool {
	m := make(map[string]bool, len(list))
	for _, v := range list {
		if lower {
			v = strings.ToLower(v)
		}
		m[v] = true
	}
	return m
}

// originSet is a list of hosts or origins in the form the front door looks
// them up (pack.HostEntry): the name, and with ports the name and ":port"
// when the entry names a port that is not one of the web's own. An entry
// without a port names the web's own ports. Without ports the name alone
// is kept, for a check that compares names only.
//
// An entry that cannot be read is left out: it matched nothing before
// either, and the pack check refuses it when a pack is signed.
func originSet(list []string, ports bool) map[string]bool {
	m := make(map[string]bool, len(list))
	for _, v := range list {
		name, port, err := pack.HostEntry(v, true)
		if err != nil {
			continue
		}
		if ports && port != "" {
			name += ":" + port
		}
		m[name] = true
	}
	return m
}

func first(list []string) string {
	if len(list) == 0 {
		return ""
	}
	return list[0]
}

// distinct returns the non-empty values of a list once each, in order.
func distinct(list []string) []string {
	var out []string
	seen := map[string]bool{}
	for _, v := range list {
		if v != "" && !seen[v] {
			seen[v] = true
			out = append(out, v)
		}
	}
	return out
}

// FromPack builds the front-door configuration from a verified pack. An
// entry the front door cannot understand is an error: the caller keeps the
// configuration already in force rather than run a guess.
func FromPack(p *pack.Pack) (*Config, error) {
	if p == nil {
		return nil, fmt.Errorf("frontdoor: no pack")
	}
	site := &p.Site
	th := func(name string) uint64 {
		v, ok := site.Thresholds[name]
		if !ok {
			v = thresholdDefaults[name]
		}
		if b, ok := thresholdBounds[name]; ok {
			v = min(max(v, b[0]), b[1])
		}
		return v
	}
	al := site.Allowlists
	c := &Config{
		Hosts:                map[string]bool{},
		TLSMin:               int(th("tls-min")),
		RingPayload:          th("ring-payload") != 0,
		MaxBody:              int64(th("max-body-bytes")),
		Window:               int(th("window-bytes")),
		CappedBytes:          int(th("capped-bytes")),
		RingSlots:            int(th("ring-slots")),
		QueueSlots:           int(th("queue-slots")),
		HoldLimit:            int64(th("hold-limit-bytes")),
		HoldTotal:            int64(th("hold-total-bytes")),
		DuplicateWindow:      seconds(th("duplicate-window-seconds")),
		ConnsPerSource:       int(th("connections-per-source")),
		ConnsTotal:           int(th("connections-total")),
		NewConnsPerSec:       int(th("new-connections-per-second")),
		H2Streams:            int(th("h2-streams")),
		WSPerSource:          int(th("websockets-per-source")),
		RateRequests:         th("source-rate-requests"),
		EventLog:             int(th("event-log")),
		EventLogBytes:        int64(th("event-log-megabytes")) << 20,
		HostName:             site.Host,
		RateSeconds:          int64(th("source-rate-seconds")),
		LongRateRequests:     th("source-long-rate-requests"),
		LongRateSeconds:      int64(th("source-long-rate-seconds")),
		RefusedRequests:      th("source-refused-requests"),
		RefusedSeconds:       int64(th("source-refused-seconds")),
		ShutSeconds:          int64(th("source-shut-seconds")),
		HeaderTimeout:        seconds(th("header-timeout-seconds")),
		HopIdle:              seconds(th("hop-idle-seconds")),
		ObservePeriod:        seconds(th("observe-seconds")),
		KnownSourceFor:       seconds(th("known-source-seconds")),
		LoginFailures:        int(th("login-failures")),
		LoginWindow:          seconds(th("login-window-seconds")),
		RejectAuthFor:        seconds(th("reject-auth-seconds")),
		AccountSources:       int(min(th("account-sources"), 1<<16)),
		AccountFailures:      int(min(th("account-failures"), 1<<30)),
		AccountWindow:        seconds(th("account-window-seconds")),
		SpraySources:         int(min(th("spray-sources"), 1<<16)),
		SprayAccounts:        int(min(th("spray-accounts"), 1<<16)),
		SprayWindow:          seconds(th("spray-window-seconds")),
		SessionSlots:         int(th("session-slots")),
		SessionSourceWindow:  seconds(th("session-source-window-seconds")),
		SecondStepWindow:     seconds(th("second-step-seconds")),
		SourceBytes:          th("source-bytes"),
		SourceRequests:       th("source-requests"),
		VolumeWindow:         seconds(th("volume-window-seconds")),
		RefuseUnheld:         th("refuse-unheld-bodies") != 0,
		RefuseUnheldChecked:  th("refuse-unheld-checked") != 0,
		HoldShare:            int64(th("hold-source-bytes")),
		HoldTimeout:          seconds(th("hold-seconds")),
		WebSocketIdle:        seconds(th("websocket-idle-seconds")),
		PathMax:              int(th("path-max-bytes")),
		ConcentrationPercent: th("concentration-percent"),
		ConcentrationMin:     th("concentration-min-requests"),
		ConcentrationWindow:  seconds(th("concentration-window-seconds")),
		TrustedHops:          site.TrustedHops,
		TrustedNetworks:      site.TrustedNetworks,
		AccountFields:        al["login-account-field"],
		SessionCookies:       distinct(al["session-cookie"]),
		Capture:              first(al["login-capture"]),
		Base64Fields:         newFieldSet(al["base64-fields"]),
		RedirectHosts:        originSet(al["redirect"], true),
		CORSOrigins:          originSet(al["cors-origins"], true),
		ScriptHosts:          originSet(al["script-hosts"], false),
		PaymentScriptHashes:  set(al["payment-script-hashes"], false),
		Changes:              set(al["front-door-changes"], false),
		Promoted:             set(al["promoted"], false),
		Arming:               site.Arming,
		Patterns:             p.Rule.Patterns,
	}
	// The host record name is also accepted as a site name, so a pack that
	// lists no site-hosts still names one site.
	for _, h := range append([]string{site.Host}, al["site-hosts"]...) {
		name, port, err := pack.HostEntry(h, false)
		if err != nil {
			return nil, fmt.Errorf("frontdoor: site host %q is not a host name", h)
		}
		// The Host of a request is matched by name. A port the entry names
		// is one more port on which that name is the site (ownOrigin).
		c.Hosts[name] = true
		if port != "" {
			c.Hosts[name+":"+port] = true
		}
	}
	if !c.RingPayload {
		c.CappedBytes = 0
	}
	if c.HoldShare == 0 {
		c.HoldShare = min(max(c.HoldTotal/8, 2*c.HoldLimit), c.HoldTotal)
	}
	for _, m := range al["login-failure-marker"] {
		c.FailureMarkers = append(c.FailureMarkers, []byte(m))
	}
	for _, m := range al["response-patterns"] {
		c.ResponsePatterns = append(c.ResponsePatterns, []byte(m))
	}
	for ch := range c.Changes {
		if ch != ChangeFrameDeny && ch != ChangeHSTS && ch != ChangeCORSStrip && ch != ChangeNoSniff &&
			ch != ChangeBannerProd && ch != ChangeCSP && ch != ChangeCSPStrict && ch != ChangeErrorGeneric {
			return nil, fmt.Errorf("frontdoor: unknown front-door change %q", ch)
		}
	}
	hashes := map[string][]string{}
	for _, key := range []string{"csp-script-hashes", "csp-style-hashes"} {
		hashes[key] = distinct(al[key])
		for _, h := range hashes[key] {
			if !cspHashRE.MatchString(h) {
				return nil, fmt.Errorf("frontdoor: %s: %q is not sha256-, sha384- or sha512- and its base64", key, h)
			}
		}
	}
	switch {
	case c.Changes[ChangeCSPStrict]:
		c.CSP = CSPStrict(hashes["csp-script-hashes"], hashes["csp-style-hashes"])
	case c.Changes[ChangeCSP]:
		c.CSP = CSPDefault
	}
	if len(c.SessionCookies) > maxSessionCookies {
		return nil, fmt.Errorf("frontdoor: session-cookie names %d cookies; at most %d are tracked", len(c.SessionCookies), maxSessionCookies)
	}
	if c.Capture != "" && !strings.HasPrefix(c.Capture, "header:") && !strings.HasPrefix(c.Capture, "cookie:") {
		return nil, fmt.Errorf("frontdoor: login-capture %q must be header:Name or cookie:name", c.Capture)
	}

	rules := map[string]*PathRule{}
	rule := func(template string) (*PathRule, error) {
		if r := rules[template]; r != nil {
			return r, nil
		}
		segs, err := templateSegs(template)
		if err != nil {
			return nil, err
		}
		r := &PathRule{Template: template, segs: segs, Marks: map[string]bool{}}
		rules[template] = r
		return r, nil
	}
	for template, marks := range site.PathMarks {
		r, err := rule(template)
		if err != nil {
			return nil, err
		}
		for _, m := range marks {
			if !knownMarks[m] {
				return nil, fmt.Errorf("frontdoor: path %q has unknown mark %q", template, m)
			}
			r.Marks[m] = true
		}
	}
	for key, list := range al {
		if t, ok := strings.CutPrefix(key, "admin:"); ok {
			r, err := rule(t)
			if err != nil {
				return nil, err
			}
			r.Marks[MarkAdmin] = true
			r.Admins = append(r.Admins, list...)
		}
		if t, ok := strings.CutPrefix(key, "forbidden-fields:"); ok {
			r, err := rule(t)
			if err != nil {
				return nil, err
			}
			r.Forbidden = newFieldSet(list)
		}
		if id, ok := strings.CutPrefix(key, "except:"); ok {
			if id == "" || len(id) > maxRecRule || notExcepted[id] {
				return nil, fmt.Errorf("frontdoor: rule %q cannot have a path exception", id)
			}
			if c.Exceptions == nil {
				c.Exceptions = map[string][][]string{}
			}
			for _, t := range list {
				segs, err := templateSegs(t)
				if err != nil {
					return nil, err
				}
				c.Exceptions[id] = append(c.Exceptions[id], segs)
			}
		}
	}
	for _, r := range rules {
		c.Paths = append(c.Paths, *r)
	}
	sort.Slice(c.Paths, func(i, j int) bool { return c.Paths[i].Template < c.Paths[j].Template })

	for template, to := range site.Bindings {
		segs, err := templateSegs(template)
		if err != nil {
			return nil, err
		}
		params := 0
		for _, s := range segs {
			if isParam(s) {
				params++
			}
		}
		if params != 1 || (to != "account" && to != "captured") {
			return nil, fmt.Errorf("frontdoor: binding %q must have one {name} and bind to account or captured", template)
		}
		c.Bindings = append(c.Bindings, Binding{Template: template, segs: segs, To: to})
	}
	sort.Slice(c.Bindings, func(i, j int) bool { return c.Bindings[i].Template < c.Bindings[j].Template })
	return c, nil
}

// action returns what the front door does for a rule: the armed action when
// the pack arms one this kind of signal may trigger (section 5), otherwise
// the default.
func (c *Config) action(rule string, def cases.Action, src cases.Source) cases.Action {
	if a, ok := c.Arming[rule]; ok && cases.MayTrigger(src, a) {
		return a
	}
	return def
}

// excepted reports whether the pack excepts the rule on this path: every
// candidate form of the path matches one of the rule's templates. One form
// outside them is a reading of the path the exception was not written for.
func (c *Config) excepted(rule string, cands [][]string) bool {
	templates := c.Exceptions[rule]
	if len(templates) == 0 || len(cands) == 0 {
		return false
	}
	for _, cand := range cands {
		matched := false
		for _, segs := range templates {
			if _, ok := matchSegs(segs, cand); ok {
				matched = true
				break
			}
		}
		if !matched {
			return false
		}
	}
	return true
}

func inPrefixes(list []netip.Prefix, a netip.Addr) bool {
	a = a.Unmap()
	for _, p := range list {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

// Trusted reports whether a source is on the operator's trusted network.
func (c *Config) Trusted(a netip.Addr) bool { return inPrefixes(c.TrustedNetworks, a) }

// sourceKey is the address a source is counted under: an IPv6 source is
// counted by its /64 (section 8).
func sourceKey(a netip.Addr) netip.Addr {
	a = a.Unmap().WithZone("")
	if a.Is6() {
		if p, err := a.Prefix(64); err == nil {
			return p.Addr()
		}
	}
	return a
}

func isParam(seg string) bool {
	return len(seg) > 2 && seg[0] == '{' && seg[len(seg)-1] == '}'
}

func templateSegs(template string) ([]string, error) {
	if !strings.HasPrefix(template, "/") {
		return nil, fmt.Errorf("frontdoor: path template %q must start with /", template)
	}
	var segs []string
	for _, s := range strings.Split(strings.ToLower(template), "/") {
		if s != "" {
			segs = append(segs, s)
		}
	}
	for i, s := range segs {
		if s == "*" && i != len(segs)-1 {
			return nil, fmt.Errorf("frontdoor: path template %q: * must be last", template)
		}
	}
	return segs, nil
}

// pathSegs returns the canonical segments of a decoded path: lower case, no
// empty or dot segments, ".." resolved, and ";parameters" dropped. With
// windows, each segment is also read the way Windows names a file: trailing
// dots and spaces and an NTFS "::$DATA" stream suffix are dropped.
func pathSegs(p string, windows bool) []string {
	var segs []string
	for _, s := range strings.FieldsFunc(strings.ToLower(p), func(r rune) bool { return r == '/' || r == '\\' }) {
		if i := strings.IndexByte(s, ';'); i >= 0 {
			s = s[:i]
		}
		if windows {
			s = windowsName(s)
		}
		switch s {
		case "", ".":
		case "..":
			if len(segs) > 0 {
				segs = segs[:len(segs)-1]
			}
		default:
			segs = append(segs, s)
		}
	}
	return segs
}

// windowsName is a lower-case path segment as Windows names the file: the
// NTFS stream suffix "::$data" and trailing dots and spaces are dropped. A
// segment of dots and spaces only is the directory itself, "." (".." stays
// the parent).
func windowsName(s string) string {
	if s == "." || s == ".." {
		return s
	}
	for {
		t := strings.TrimSuffix(s, "::$data")
		t = strings.TrimRight(t, ". ")
		if t == s {
			break
		}
		s = t
	}
	if s == "" {
		return "."
	}
	return s
}

// scriptExtensions are the file extensions a web server hands to a script
// handler that takes the rest of the path as PATH_INFO: "/page.aspx/x" and
// "/page.php/x" run page.aspx and page.php.
var scriptExtensions = map[string]bool{
	"aspx": true, "asmx": true, "ashx": true, "axd": true, "svc": true, "asp": true, "cshtml": true,
	"vbhtml": true, "xamlx": true, "rem": true, "soap": true, "php": true, "php3": true, "php4": true,
	"php5": true, "php7": true, "php8": true, "phtml": true, "phar": true, "jsp": true, "jspx": true,
	"do": true, "action": true, "cgi": true, "pl": true, "py": true, "cfm": true, "cfc": true,
	"shtml": true, "dll": true, "exe": true,
}

func scriptSegment(seg string) bool {
	i := strings.LastIndexByte(seg, '.')
	return i >= 0 && scriptExtensions[seg[i+1:]]
}

// cookielessToken reports an ASP.NET cookieless segment, "(S(...))" or
// "(A(..)S(..))": ASP.NET takes it out of the path before it routes.
func cookielessToken(seg string) bool {
	return len(seg) >= 5 && seg[0] == '(' && isLetter(seg[1]) && seg[2] == '(' && strings.HasSuffix(seg, "))")
}

// maxCandidates bounds the forms of one path. The forms are added shortest
// change first, and PATH_INFO splits from the left, as a server finds the
// script.
const maxCandidates = 64

// candidatePaths returns the segment lists a raw request path may mean to the
// web server: decoded once and decoded twice; each of those as
// Windows names files (trailing dots and spaces, the "::$DATA" stream); each
// of those without an ASP.NET cookieless segment; and each of those cut after
// a script segment, the rest being PATH_INFO; and each whose last segment is a
// script without its extension, since a server often maps "/login" and
// "/login.jsp" to one handler. The first is always the path decoded once.
//
// A mark applies when any form matches, so a spelling of a marked path the
// web server serves as that page is still marked. An exception applies only
// when every form is excepted.
func candidatePaths(raw string) [][]string {
	once, _ := percentDecode(nil, []byte(raw), false, true)
	twice, _ := percentDecode(nil, once, false, true)
	decoded := []string{string(once)}
	if string(twice) != string(once) {
		decoded = append(decoded, string(twice))
	}
	var out [][]string
	add := func(c []string) {
		if len(out) >= maxCandidates {
			return
		}
		for _, o := range out {
			if slices.Equal(o, c) {
				return
			}
		}
		out = append(out, c)
	}
	var forms [][]string
	for _, d := range decoded {
		forms = append(forms, pathSegs(d, false), pathSegs(d, true))
	}
	for _, f := range forms[:len(forms):len(forms)] {
		var kept []string
		for _, seg := range f {
			if !cookielessToken(seg) {
				kept = append(kept, seg)
			}
		}
		if len(kept) != len(f) {
			forms = append(forms, kept)
		}
	}
	for _, f := range forms {
		add(f)
	}
	for _, f := range forms {
		for i := 0; i < len(f)-1; i++ {
			if scriptSegment(f[i]) {
				add(f[: i+1 : i+1])
			}
		}
	}
	for _, f := range out[:len(out):len(out)] {
		if n := len(f); n > 0 && scriptSegment(f[n-1]) {
			if base := f[n-1][:strings.LastIndexByte(f[n-1], '.')]; base != "" {
				add(append(f[:n-1:n-1], base))
			}
		}
	}
	return out
}

// matchSegs matches a template against path segments and returns the value
// of the template's parameter, if it has one.
func matchSegs(template, path []string) (param string, ok bool) {
	for i, t := range template {
		if t == "*" {
			return param, true
		}
		if i >= len(path) {
			return "", false
		}
		if isParam(t) {
			param = path[i]
			continue
		}
		if t != path[i] {
			return "", false
		}
	}
	return param, len(template) == len(path)
}

// pathRules returns every path rule that matches any candidate form.
func (c *Config) pathRules(cands [][]string) []*PathRule {
	var out []*PathRule
	for i := range c.Paths {
		for _, cand := range cands {
			if _, ok := matchSegs(c.Paths[i].segs, cand); ok {
				out = append(out, &c.Paths[i])
				break
			}
		}
	}
	return out
}

// What the front door keeps in its state directory about the pack it
// enforces. The agent hands the front door a pack file and a reload signal;
// the signal's exit status says nothing of whether the front door took the
// pack. These two files do.
const (
	// FileRules is the rules update the agent placed in the state
	// directory, and FileRulesKey the public key it is signed with. Both
	// are written by the agent, which verified the update before.
	FileRules    = "rules.update"
	FileRulesKey = "rules.pub"
	// FileRulesArrived lists the ids of the patterns that reached this
	// front door by a rules update before its pack carried them. They
	// keep acting at once when a later pack carries them too.
	FileRulesArrived = "rules-arrived.json"
	// FileAutoRules is the automated rules update the agent placed in the
	// state directory, and FileAutoRulesKey the automation key it is
	// signed with.
	FileAutoRules    = "rules-auto.update"
	FileAutoRulesKey = "rules-auto.pub"
	// FileInForce is the record the front door writes after each pack it
	// put in force: the sequence number and the hash of the pack file. The
	// agent reads it to learn what the front door enforces, and the front
	// door reads it at start as the lowest sequence number it accepts.
	FileInForce = "pack-in-force.json"
	// FilePrevPack is a copy of the last pack the front door put in force,
	// as it was signed. At start the front door falls back to it when the
	// pack file it was given cannot be put in force.
	FilePrevPack = "pack.prev"
	// inForceSchema is the schema number of FileInForce.
	inForceSchema = 1
	maxInForce    = 4 << 10
)

// InForce is the content of FileInForce.
type InForce struct {
	Schema   int    `json:"schema"`
	Sequence uint64 `json:"sequence"`
	// PackSHA256 is the hex SHA-256 of the pack file that was loaded.
	PackSHA256 string    `json:"pack_sha256"`
	LoadedAt   time.Time `json:"loaded_at"`
}

// PackHash is the hash FileInForce names a pack file by.
func PackHash(raw []byte) string {
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

// writeDurable replaces path atomically: the bytes are written beside it,
// synced, and renamed over it.
func writeDurable(path string, data []byte, mode os.FileMode) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), filepath.Base(path)+".tmp*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err = tmp.Write(data); err == nil {
		err = tmp.Sync()
	}
	if cerr := tmp.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = os.Chmod(tmp.Name(), mode)
	}
	if err != nil {
		return err
	}
	return renameRetry(tmp.Name(), path)
}

// WriteInForce records, in the front door's state directory, that the pack
// with these bytes and this sequence number is in force. The copy of the
// pack is written first, so the record never names a pack the directory
// does not hold.
func WriteInForce(dir string, sequence uint64, raw []byte, now time.Time) error {
	if dir == "" {
		return errors.New("frontdoor: no state directory")
	}
	if err := writeDurable(filepath.Join(dir, FilePrevPack), raw, 0o640); err != nil {
		return err
	}
	data, err := json.Marshal(InForce{Schema: inForceSchema, Sequence: sequence, PackSHA256: PackHash(raw), LoadedAt: now.UTC()})
	if err != nil {
		return err
	}
	return writeDurable(filepath.Join(dir, FileInForce), append(data, '\n'), 0o640)
}

// ReadInForce reads the record of a front door's state directory. A missing
// record is not an error; ok is false then. A field this program does not
// know is ignored; a higher schema number is an error. The agent reads a
// file the front door's account wrote: it is read as a bounded value and
// nothing in it is acted on beyond the comparison of two numbers and a hash.
func ReadInForce(dir string) (rec InForce, ok bool, err error) {
	path := filepath.Join(dir, FileInForce)
	data, ok, err := ReadState(path, maxInForce)
	if err != nil || !ok {
		return InForce{}, false, err
	}
	if err := json.Unmarshal(data, &rec); err != nil {
		return InForce{}, false, fmt.Errorf("%s is not a pack-in-force record", path)
	}
	if rec.Schema > inForceSchema {
		return InForce{}, false, fmt.Errorf("%s was written by a newer front door (schema %d; this program reads up to %d)", path, rec.Schema, inForceSchema)
	}
	return rec, true, nil
}

// publishedRule reports whether the project published the rule: one of the
// rule part of this version or of the front door's own shape rules, one of
// the rules update laid over the pack, or a pattern of an automated update.
// Any other is a rule of the operator's own pack. The counts of a day give
// the published rules their place first (missDayTable.rule).
func (c *Config) publishedRule(id string) bool {
	return batch.Release().Has(id) || c != nil && c.RulesPublished[id]
}
