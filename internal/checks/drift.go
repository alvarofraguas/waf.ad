package checks

import (
	"errors"
	"io/fs"
	"sort"
	"strings"

	"web-edge-agent/internal/attach"
	cases "web-edge-agent/internal/case"
)

func ruleLines(text string) []string {
	var out []string
	for _, line := range strings.Split(text, "\n") {
		if l := strings.Join(strings.Fields(line), " "); l != "" {
			out = append(out, l)
		}
	}
	return out
}

// RuleDrift lists what differs between the redirect rule the agent recorded
// and the one found on the host. Spacing is not a difference. Empty means no
// drift.
func RuleDrift(record, found string) []string {
	want := map[string]int{}
	for _, l := range ruleLines(record) {
		want[l]++
	}
	var out []string
	for _, l := range ruleLines(found) {
		if want[l] > 0 {
			want[l]--
			continue
		}
		out = append(out, "added: "+l)
	}
	for l, n := range want {
		for ; n > 0; n-- {
			out = append(out, "missing: "+l)
		}
	}
	sort.Strings(out)
	return out
}

func driftFinding(unit, what string, detail []string) Finding {
	return Finding{
		Key:    key(RuleAttachDrift, unit),
		Rule:   RuleAttachDrift,
		Unit:   unit,
		State:  cases.NeedsHelp,
		Action: cases.AlertOnly,
		Reason: what + " no longer matches the agent's record. The host may be unfiltered. The agent does not repair it on its own.",
		Detail: detail,
		Stops:  []string{GroupFrontDoor},
	}
}

// LinuxAttachment compares the redirect rule on the host with the text the
// agent recorded when it attached.
type LinuxAttachment struct {
	Unit   string
	Record string
	// Found returns the rule text now on the host. fs.ErrNotExist means the
	// rule is gone.
	Found func() (string, error)
}

func (c LinuxAttachment) Name() string { return RuleAttachDrift }

func (c LinuxAttachment) Run() ([]Finding, error) {
	found, err := c.Found()
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return nil, err
	}
	d := RuleDrift(c.Record, found)
	if len(d) == 0 {
		return nil, nil
	}
	return []Finding{driftFinding(c.Unit, "The redirect rule", d)}, nil
}

// WindowsAttachment compares the IIS site binding and the HTTP.sys SSL
// certificate binding with the agent's record.
type WindowsAttachment struct {
	Unit   string
	Record attach.WindowsRecord
	Found  func() (attach.WindowsRecord, error)
}

func (c WindowsAttachment) Name() string { return RuleAttachDrift }

func (c WindowsAttachment) Run() ([]Finding, error) {
	found, err := c.Found()
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return nil, err
	}
	d := attach.Drift(c.Record, found)
	if len(d) == 0 {
		return nil, nil
	}
	return []Finding{driftFinding(c.Unit, "The IIS site binding or the HTTP.sys SSL certificate binding", d)}, nil
}
