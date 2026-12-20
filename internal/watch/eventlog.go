package watch

import (
	"time"

	"web-edge-agent/internal/eventlog"
)

const (
	// EventLogFile is the watcher's local ECS JSONL file written inside -dir
	// when event logging is enabled.
	EventLogFile = "events.jsonl"

	ecsTimeFormat = "2006-01-02T15:04:05.000Z"
)

type watchConditionEvent struct {
	Timestamp  string `json:"@timestamp"`
	Kind       string `json:"event.kind"`
	Dataset    string `json:"event.dataset"`
	Product    string `json:"observer.product"`
	Type       string `json:"observer.type"`
	Host       string `json:"host.name"`
	Action     string `json:"event.action"`
	Outcome    string `json:"event.outcome"`
	Condition  string `json:"wafad.watch.condition"`
	Active     bool   `json:"wafad.watch.active"`
}

type banAuditEvent struct {
	Timestamp      string   `json:"@timestamp"`
	Kind           string   `json:"event.kind"`
	Dataset        string   `json:"event.dataset"`
	Product        string   `json:"observer.product"`
	Type           string   `json:"observer.type"`
	Action         string   `json:"event.action"`
	Outcome        string   `json:"event.outcome,omitempty"`
	SourceIP       string   `json:"source.ip"`
	RuleID         string   `json:"rule.id,omitempty"`
	Hits           uint64   `json:"wafad.ban.hits,omitempty"`
	TTLSeconds     int64    `json:"wafad.ban.ttl_seconds,omitempty"`
	Hosts          []string `json:"wafad.ban.hosts,omitempty"`
	Severe         bool     `json:"wafad.ban.severe,omitempty"`
	Manual         bool     `json:"wafad.ban.manual,omitempty"`
	FirewallTarget string   `json:"wafad.firewall.target,omitempty"`
	FirewallKind   string   `json:"wafad.firewall.kind,omitempty"`
	Reason         string   `json:"event.reason,omitempty"`
}

func emitWatchCondition(log *eventlog.Log, now time.Time, host, cond string, active bool) {
	if log == nil {
		return
	}
	outcome := "recovered"
	if active {
		outcome = "active"
	}
	log.Write(watchConditionEvent{
		Timestamp: now.UTC().Format(ecsTimeFormat),
		Kind:      "alert",
		Dataset:   "wafad.watch",
		Product:   "WAF.ad",
		Type:      "waf",
		Host:      host,
		Action:    cond,
		Outcome:   outcome,
		Condition: cond,
		Active:    active,
	})
}

func emitBanChange(log *eventlog.Log, now time.Time, ch BanChange) {
	if log == nil {
		return
	}
	var ttlSec int64
	if ch.Kind == "ban" && ch.Entry.ExpiresAt.After(now) {
		ttlSec = int64(ch.Entry.ExpiresAt.Sub(now).Seconds())
	}
	log.Write(banAuditEvent{
		Timestamp:  now.UTC().Format(ecsTimeFormat),
		Kind:       "event",
		Dataset:    "wafad.ban",
		Product:    "WAF.ad",
		Type:       "waf",
		Action:     ch.Kind,
		Outcome:    "success",
		SourceIP:   ch.Entry.IP,
		RuleID:     ch.Entry.Rule,
		Hits:       ch.Entry.Hits,
		TTLSeconds: ttlSec,
		Hosts:      ch.Entry.Hosts,
		Severe:     ch.Entry.Severe,
		Manual:     ch.Entry.Manual,
	})
}

func emitFirewallPush(log *eventlog.Log, now time.Time, ch BanChange, target, kind string, err error) {
	if log == nil {
		return
	}
	outcome := "success"
	reason := ""
	if err != nil {
		outcome = "failure"
		reason = err.Error()
	}
	log.Write(banAuditEvent{
		Timestamp:      now.UTC().Format(ecsTimeFormat),
		Kind:           "event",
		Dataset:        "wafad.ban",
		Product:        "WAF.ad",
		Type:           "waf",
		Action:         "firewall_" + ch.Kind,
		Outcome:        outcome,
		SourceIP:       ch.Entry.IP,
		RuleID:         ch.Entry.Rule,
		FirewallTarget: target,
		FirewallKind:   kind,
		Reason:         reason,
	})
}
