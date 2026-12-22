package wire

import (
	"encoding/json"
	"net/netip"

	cases "web-edge-agent/internal/case"
)

// The heartbeat is the status line the agent sends to the notifier every
// minute, and the report is what the notifier forwards to the fleet watcher
// over mutual TLS (SPEC.md section 13.1). Both are status only. Neither has a
// field that names a command, a path or a package, and the watcher answers a
// report with no body: nothing in this exchange is an instruction to a host.
const (
	TypeHeartbeat = "heartbeat"
	TypeReport    = "report"

	// HeartbeatEvery is how often the agent sends a heartbeat.
	HeartbeatEvery = 60 // seconds

	// MaxReport is the longest report body the watcher reads, in bytes.
	MaxReport = 2 * MaxLine

	// MaxSources bounds how many attacker source signals one watcher report
	// may carry.
	MaxSources = 64

	// maxVersion bounds the binary version text.
	maxVersion = 64
	// hashLen is the length of a hex SHA-256.
	hashLen = 64
)

// Status of a feed the agent reads: the exec feed, the audit rules, the
// database audit log.
const (
	FeedOK      = "ok"
	FeedMissing = "missing"
	// FeedOff means the pack in force does not ask for this feed on the host.
	FeedOff = "off"
)

// Bypass state of the host's front door (SPEC.md section 6.4).
const (
	// BypassOff: the front door is in the request path.
	BypassOff = "off"
	// BypassOn: the host is bypassed; requests reach the web server directly.
	BypassOn = "bypassed"
	// BypassUnattached: no front door is attached on this host.
	BypassUnattached = "unattached"
)

// Result of the agent's own integrity check.
const (
	IntegrityOK      = "ok"
	IntegrityFailed  = "failed"
	IntegrityUnknown = "unknown" // not run yet
)

// Heartbeat is the agent's status at one moment. Every text field is from a
// closed list, except the host name and the version, which are bounded plain
// text, and the binary hash, which is a hex SHA-256.
type Heartbeat struct {
	Type string `json:"type"`
	V    int    `json:"v"`
	Host string `json:"host"`
	// Version and BinaryHash name the agent binary that is running.
	Version    string `json:"version"`
	BinaryHash string `json:"binary_hash"`
	// PackSequence is the sequence number of the pack in force, 0 for none.
	PackSequence uint64 `json:"pack_sequence"`
	ExecFeed     string `json:"exec_feed"`
	AuditRules   string `json:"audit_rules"`
	DBAudit      string `json:"db_audit"`
	Bypass       string `json:"bypass"`
	// Cases counts the cases by state. A state with no case may be left out.
	Cases     []Count `json:"cases"`
	Integrity string  `json:"integrity"`
	// At is the agent's clock, in seconds since the epoch.
	At int64 `json:"at"`
	// Sources carries deduplicated attacker source IPs observed by the agent
	// since the previous heartbeat, independent of Telegram notice summaries.
	Sources []SourceSignal `json:"sources,omitempty"`
}

// What Telegram says of the host's bot, as the notifier found it.
const (
	// BotTokenRejected: Telegram answers the bot token with HTTP 401 (or 404,
	// no such bot). Nothing is sent and no tap arrives until the token in
	// the notifier's environment is replaced.
	BotTokenRejected = "token_rejected"
	// BotChatRefused: Telegram refuses every message to the host's chat
	// (HTTP 400 or 403: no such chat, or the bot was removed from it).
	BotChatRefused = "chat_refused"
)

// SourceSignal is one attacker IP observed on a host since the previous
// watcher report (SPEC.md section 13.1). It carries only a canonical IP
// address, the rule identifier, a hit count, and whether the host had to
// contain an attack from that source (block_ip, kill_child, quarantine, or
// hold_service). No path, query, header, or body is ever carried.
type SourceSignal struct {
	IP     string `json:"ip"`
	Rule   string `json:"rule"`
	Hits   uint64 `json:"hits"`
	Severe bool   `json:"severe,omitempty"`
}

// Report is what the notifier sends to the fleet watcher: the agent's last
// heartbeat, when one just arrived, the notifier's own findings about its
// bot (that another poller holds it, or that Telegram rejects its token or
// refuses its chat), and any attacker source signals for fleet perimeter
// firewall synchronization. The host is not a field of the report: the
// watcher takes it from the client certificate.
type Report struct {
	Type         string     `json:"type"`
	V            int        `json:"v"`
	Heartbeat    *Heartbeat `json:"heartbeat,omitempty"`
	PollConflict bool       `json:"poll_conflict"`
	// Bot is empty while Telegram takes the host's messages, and else
	// BotTokenRejected or BotChatRefused.
	Bot string `json:"bot,omitempty"`
	// Sources carries deduplicated attacker source IPs observed on this host
	// since the previous report, for perimeter firewall ban aggregation.
	Sources []SourceSignal `json:"sources,omitempty"`
}

func oneOf(v string, list ...string) bool {
	for _, x := range list {
		if v == x {
			return true
		}
	}
	return false
}

func lowerHex(s string) bool {
	for _, c := range []byte(s) {
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

func (h Heartbeat) check() error {
	if h.Type != TypeHeartbeat || h.V != Version {
		return drop("not a version %d heartbeat", Version)
	}
	if h.Host == "" || !plain(h.Host, maxField) {
		return drop("heartbeat without a host")
	}
	if h.Version == "" || !plain(h.Version, maxVersion) {
		return drop("heartbeat without a binary version")
	}
	if len(h.BinaryHash) != hashLen || !lowerHex(h.BinaryHash) {
		return drop("the binary hash is not a hex SHA-256")
	}
	for _, s := range []string{h.ExecFeed, h.AuditRules, h.DBAudit} {
		if !oneOf(s, FeedOK, FeedMissing, FeedOff) {
			return drop("unknown feed status")
		}
	}
	if !oneOf(h.Bypass, BypassOff, BypassOn, BypassUnattached) {
		return drop("unknown bypass state")
	}
	if !oneOf(h.Integrity, IntegrityOK, IntegrityFailed, IntegrityUnknown) {
		return drop("unknown integrity result")
	}
	if h.At <= 0 {
		return drop("heartbeat without a time")
	}
	if len(h.Cases) > len(cases.States()) {
		return drop("too many case counts")
	}
	seen := map[string]bool{}
	for _, c := range h.Cases {
		if !cases.ValidState(cases.State(c.Name)) || seen[c.Name] {
			return drop("unknown or repeated case state")
		}
		seen[c.Name] = true
	}
	return checkSources(h.Sources)
}

func checkSources(list []SourceSignal) error {
	if len(list) > MaxSources {
		return drop("too many source signals")
	}
	seenIP := map[string]bool{}
	for _, s := range list {
		addr, err := netip.ParseAddr(s.IP)
		if err != nil || addr.Zone() != "" || addr.Is4In6() || addr.String() != s.IP {
			return drop("invalid source IP")
		}
		if s.Rule == "" || !plain(s.Rule, maxField) {
			return drop("source signal without a valid rule")
		}
		if s.Hits == 0 {
			return drop("source signal with zero hits")
		}
		if seenIP[s.IP] {
			return drop("repeated source IP")
		}
		seenIP[s.IP] = true
	}
	return nil
}

// EncodeHeartbeat returns the line for a heartbeat, or an error when it is
// not one the notifier would accept.
func EncodeHeartbeat(h Heartbeat) ([]byte, error) {
	h.Type, h.V = TypeHeartbeat, Version
	if h.Cases == nil {
		h.Cases = []Count{}
	}
	if err := h.check(); err != nil {
		return nil, err
	}
	return encode(h)
}

// DecodeHeartbeat reads one heartbeat line the agent sent. A line that is too
// long, carries an unknown field or holds a value outside its list is
// dropped.
func DecodeHeartbeat(line []byte) (Heartbeat, error) {
	var h Heartbeat
	if err := strictMax(line, &h, MaxLine); err != nil {
		return Heartbeat{}, err
	}
	if err := h.check(); err != nil {
		return Heartbeat{}, err
	}
	return h, nil
}

func (r Report) check() error {
	if r.Type != TypeReport || r.V != Version {
		return drop("not a version %d report", Version)
	}
	if !oneOf(r.Bot, "", BotTokenRejected, BotChatRefused) {
		return drop("unknown bot state")
	}
	if err := checkSources(r.Sources); err != nil {
		return err
	}
	if r.Heartbeat != nil {
		return r.Heartbeat.check()
	}
	return nil
}

// EncodeReport returns the body of a report to the watcher.
func EncodeReport(r Report) ([]byte, error) {
	r.Type, r.V = TypeReport, Version
	if r.Heartbeat != nil {
		h := *r.Heartbeat
		h.Type, h.V = TypeHeartbeat, Version
		if h.Cases == nil {
			h.Cases = []Count{}
		}
		r.Heartbeat = &h
	}
	if err := r.check(); err != nil {
		return nil, err
	}
	body, err := json.Marshal(r)
	if err != nil {
		return nil, drop("cannot be encoded")
	}
	if len(body) > MaxReport {
		return nil, drop("report is longer than %d bytes", MaxReport)
	}
	return body, nil
}

// DecodeReport reads a report body as the watcher received it. A body that
// is too long, carries an unknown field anywhere, or holds a heartbeat that
// is not valid is dropped whole.
func DecodeReport(body []byte) (Report, error) {
	var r Report
	if err := strictMax(body, &r, MaxReport); err != nil {
		return Report{}, err
	}
	if err := r.check(); err != nil {
		return Report{}, err
	}
	return r, nil
}
