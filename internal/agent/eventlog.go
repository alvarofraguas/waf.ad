package agent

import (
	"path/filepath"
	"time"

	cases "web-edge-agent/internal/case"
	"web-edge-agent/internal/eventlog"
	"web-edge-agent/internal/pack"
)

// The agent's event file (SPEC.md section 13.2): one JSON line each time a
// case is opened, changes state, or says something new, whether or not the
// operator is told of it by a message. The pack turns it on with the
// "event-log" threshold, the one the front door reads for its own file.

const (
	// FileEvents is the file, in the agent's directory.
	FileEvents = "events.jsonl"
	// ThresholdEventLog and ThresholdEventLogMB are the pack's settings.
	ThresholdEventLog   = "event-log"
	ThresholdEventLogMB = "event-log-megabytes"
)

// caseLine is one line of the event file. The names are those of the
// Elastic Common Schema where it has one.
type caseLine struct {
	Time        string `json:"@timestamp"`
	Kind        string `json:"event.kind"`
	Dataset     string `json:"event.dataset"`
	Product     string `json:"observer.product"`
	Type        string `json:"observer.type"`
	Host        string `json:"host.name,omitempty"`
	CaseID      uint64 `json:"wafad.case.id"`
	State       string `json:"wafad.case.state"`
	Rule        string `json:"rule.id"`
	Action      string `json:"event.action"`
	Unit        string `json:"service.name,omitempty"`
	Site        string `json:"wafad.site,omitempty"`
	Source      string `json:"source.ip,omitempty"`
	Destination string `json:"destination.address,omitempty"`
	Path        string `json:"file.path,omitempty"`
	Item        string `json:"package.name,omitempty"`
	Reason      string `json:"event.reason,omitempty"`
	Detail      string `json:"wafad.detail,omitempty"`
	Count       uint64 `json:"wafad.case.count,omitempty"`
	Opened      string `json:"event.start,omitempty"`
	NeedsTap    bool   `json:"wafad.needs_operator,omitempty"`
}

// logCase writes the case when what it says changed since it was last
// written. stamp is the case's state, time and detail, as enqueue makes it.
func (a *Agent) logCase(p *pack.Pack, c cases.Case, x *extra, stamp string) {
	if x.Logged == stamp {
		return
	}
	if p == nil || p.Site.Thresholds[ThresholdEventLog] == 0 {
		return
	}
	if a.events == nil {
		a.events = eventlog.Open(filepath.Join(a.dir, FileEvents))
	}
	if mb := p.Site.Thresholds[ThresholdEventLogMB]; mb > 0 {
		a.events.SetMax(int64(mb) << 20)
	}
	at := c.UpdatedAt
	if at.IsZero() {
		at = c.OpenedAt
	}
	a.events.Write(caseLine{Time: at.UTC().Format("2006-01-02T15:04:05.000Z"), Kind: "alert", Dataset: "wafad.case",
		Product: "WAF.ad", Type: "waf", Host: a.cfg.Host, CaseID: c.ID, State: string(c.State), Rule: c.Rule,
		Action: string(c.Action), Unit: c.Unit, Site: x.Site, Source: x.Source, Destination: x.Destination,
		Path: x.Path, Item: x.Item, Reason: c.Reason, Detail: x.Detail, Count: x.Count,
		Opened: c.OpenedAt.UTC().Format(time.RFC3339), NeedsTap: c.State == cases.NeedsHelp})
	x.Logged, a.dirty = stamp, true
}
