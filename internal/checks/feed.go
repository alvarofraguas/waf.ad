package checks

import (
	"regexp"
	"strconv"
	"strings"

	cases "web-edge-agent/internal/case"
)

// AuditdRunning reads recorded `auditctl -s` output. The feed is present
// when auditing is enabled and a daemon pid is registered.
func AuditdRunning(status string) bool {
	enabled, pid := false, false
	for _, line := range strings.Split(status, "\n") {
		f := strings.Fields(line)
		if len(f) != 2 {
			continue
		}
		n, err := strconv.Atoi(f[1])
		if err != nil {
			continue
		}
		switch f[0] {
		case "enabled":
			enabled = n == 1 || n == 2
		case "pid":
			pid = n > 0
		}
	}
	return enabled && pid
}

var (
	reSysmonName  = regexp.MustCompile(`(?im)^\s*SERVICE_NAME\s*:\s*Sysmon(64)?\s*$`)
	reSysmonState = regexp.MustCompile(`(?im)^\s*STATE\s*:\s*4\s+RUNNING\b`)
)

// SysmonRunning reads recorded `sc query` output for the Sysmon service.
func SysmonRunning(status string) bool {
	return reSysmonName.MatchString(status) && reSysmonState.MatchString(status)
}

// ExecFeed checks that the exec feed the shell and connection rules need is
// there: auditd on Linux, Sysmon on Windows. When it is missing the finding
// is one needs_help case and those rule groups are stopped. The agent does
// not install the feed.
type ExecFeed struct {
	// OS is "linux" or "windows".
	OS string
	// Status returns the recorded status text of the feed. An error means
	// the status could not be had, which is a missing feed.
	Status func() (string, error)
}

func (c ExecFeed) Name() string { return RuleExecFeed }

func (c ExecFeed) present() bool {
	if c.Status == nil {
		return false
	}
	text, err := c.Status()
	if err != nil {
		return false
	}
	switch c.OS {
	case "linux":
		return AuditdRunning(text)
	case "windows":
		return SysmonRunning(text)
	}
	return false
}

func (c ExecFeed) Run() ([]Finding, error) {
	if c.present() {
		return nil, nil
	}
	feed := "auditd"
	if c.OS == "windows" {
		feed = "Sysmon"
	}
	return []Finding{{
		Key:    RuleExecFeed,
		Rule:   RuleExecFeed,
		State:  cases.NeedsHelp,
		Action: cases.AlertOnly,
		Reason: "The exec feed (" + feed + ") is missing. The host is blind to shells. Shell and connection rules are not running. The agent does not install the feed.",
		Stops:  []string{GroupShell, GroupConnection},
	}}, nil
}
