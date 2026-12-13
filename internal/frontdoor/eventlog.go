package frontdoor

import (
	"net/netip"
	"time"
)

// The front door's event file (SPEC.md section 13.2): one JSON line for
// each hit, and with "event-log" 2 one for each request. The field names
// are those of the Elastic Common Schema where it has one, so a forwarder
// ships the file with no parsing rule; fields of the product's own are
// under "wafad.". A line holds what the ring record of the request holds
// and no more: no header, no body, no value of a secret field.

// EventLogName is the file, in the front door's state directory.
const EventLogName = "events.jsonl"

// Event log modes: the "event-log" threshold.
const (
	EventLogOff  = 0
	EventLogHits = 1
	EventLogAll  = 2
)

const (
	datasetRequest = "wafad.request"
	datasetHit     = "wafad.hit"
)

// logLine is one line of the event file.
type logLine struct {
	Time     string `json:"@timestamp"`
	Kind     string `json:"event.kind"`
	Dataset  string `json:"event.dataset"`
	Product  string `json:"observer.product"`
	Type     string `json:"observer.type"`
	Host     string `json:"host.name,omitempty"`
	Action   string `json:"event.action,omitempty"`
	Outcome  string `json:"event.outcome,omitempty"`
	Rule     string `json:"rule.id,omitempty"`
	Source   string `json:"source.ip,omitempty"`
	Method   string `json:"http.request.method,omitempty"`
	Path     string `json:"url.path,omitempty"`
	Status   int    `json:"http.response.status_code,omitempty"`
	Account  string `json:"user.name,omitempty"`
	Detail   string `json:"wafad.detail,omitempty"`
	Observed bool   `json:"wafad.observed,omitempty"`
	Hit      bool   `json:"wafad.hit,omitempty"`
	Rejected bool   `json:"wafad.rejected,omitempty"`
}

func stamp(t time.Time) string { return t.UTC().Format("2006-01-02T15:04:05.000Z") }

func addr(a netip.Addr) string {
	if !a.IsValid() {
		return ""
	}
	return a.Unmap().String()
}

// logHit writes a hit: a request or a condition a rule matched, with the
// action the pack arms for it. Every hit is written, also one the hit queue
// folds into an earlier record.
func (s *Server) logHit(cfg *Config, ev Event) {
	if s.opt.EventLog == nil || cfg.EventLog < EventLogHits {
		return
	}
	s.opt.EventLog.SetMax(cfg.EventLogBytes)
	l := logLine{Time: stamp(ev.Time), Kind: "alert", Dataset: datasetHit, Product: "WAF.ad", Type: "waf", Host: cfg.HostName,
		Action: string(ev.Action), Rule: ev.Rule, Source: addr(ev.Source), Method: ev.Method, Path: ev.Path,
		Status: int(ev.Status), Account: ev.Account, Detail: ev.Detail, Observed: ev.Observed, Hit: true}
	if ev.Observed {
		l.Outcome = "observed"
	}
	s.opt.EventLog.Write(l)
}

// logRequest writes one request with the status it was answered with, when
// the pack asks for every request.
func (s *Server) logRequest(cfg *Config, at time.Time, src netip.Addr, method, path string, status int, flags uint16) {
	if s.opt.EventLog == nil || cfg.EventLog < EventLogAll {
		return
	}
	s.opt.EventLog.SetMax(cfg.EventLogBytes)
	l := logLine{Time: stamp(at), Kind: "event", Dataset: datasetRequest, Product: "WAF.ad", Type: "waf", Host: cfg.HostName,
		Source: addr(src), Method: method, Path: path, Status: status,
		Hit: flags&FlagHit != 0, Rejected: flags&FlagRejected != 0, Observed: flags&FlagObserved != 0}
	switch {
	case l.Rejected:
		l.Outcome = "rejected"
	case status == 0:
		l.Outcome = "aborted"
	default:
		l.Outcome = "forwarded"
	}
	s.opt.EventLog.Write(l)
}
