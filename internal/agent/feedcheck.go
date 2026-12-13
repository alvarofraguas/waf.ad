package agent

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	cases "web-edge-agent/internal/case"
	"web-edge-agent/internal/checks"
	"web-edge-agent/internal/execfeed"
)

// The exec-feed check (SPEC.md section 12). A feed whose daemon runs but
// whose rules are not loaded writes nothing the shell, new-file and
// connection rules can read, so the check looks at both: the daemon, then
// the rules. On Linux the loaded audit rules ("auditctl -l") must carry the
// keys the installer writes. On Windows Sysmon must have a configuration
// loaded, and when the host wiring names its SHA-256, that one. Either
// finding is one needs_help case; the agent loads no rule and no
// configuration itself.

// The audit rule keys the installer writes (deploy/linux/agent).
const (
	auditKeyExec = execfeed.KeyExec
	auditKeyNet  = execfeed.KeyNet
	auditKeySite = "wea_site"
	auditKeyRead = execfeed.KeyRead
)

// feedRulesSuffix makes the key of the missing-rule case from the key of the
// missing-feed case.
const feedRulesSuffix = ":rules"

var sysmonHashRE = regexp.MustCompile(`(?im)^\s*ConfigHash\s+REG_SZ\s+(?:SHA256=)?([0-9A-Fa-f]{64})\s*$`)

// sysmonHashCommand reads the hash of the configuration Sysmon has loaded.
// Sysmon records it beside its driver's parameters.
func sysmonHashCommand() []string {
	return []string{"reg.exe", "query", `HKLM\SYSTEM\CurrentControlSet\Services\SysmonDrv\Parameters`, "/v", "ConfigHash"}
}

// SysmonConfigHash reads the hash from recorded "reg query" output, in lower
// case. It is empty when Sysmon has no configuration loaded.
func SysmonConfigHash(out string) string {
	m := sysmonHashRE.FindStringSubmatch(out)
	if m == nil {
		return ""
	}
	return strings.ToLower(m[1])
}

// SysmonConfig returns the Sysmon configuration for this host's wiring: every
// process creation, the outbound connections of web workers and of what they
// have no business starting, and the files created under each site root. sum
// is the hex SHA-256 of exactly those bytes, the value sysmon_config_sha256
// names. The agent installs no Sysmon and loads no configuration.
func SysmonConfig(cfg *Config) (text, sum string) {
	var roots []string
	for _, s := range cfg.Sites {
		if s.Root != "" {
			roots = append(roots, s.Root)
		}
	}
	text = execfeed.SysmonConfigFor(nil, roots)
	h := sha256.Sum256([]byte(text))
	return text, hex.EncodeToString(h[:])
}

// LoadedAuditKeys reads the rule keys from recorded "auditctl -l" output. A
// key written with a dash is the same key: an earlier installer wrote
// "wea-exec".
func LoadedAuditKeys(out string) map[string]bool {
	keys := map[string]bool{}
	for _, line := range strings.Split(out, "\n") {
		f := strings.Fields(line)
		for i, word := range f {
			key := ""
			switch {
			case word == "-k" && i+1 < len(f):
				key = f[i+1]
			case strings.HasPrefix(word, "key="):
				key = strings.TrimPrefix(word, "key=")
			}
			if key != "" {
				keys[strings.ReplaceAll(key, "-", "_")] = true
			}
		}
	}
	return keys
}

// feedCheck is the scheduled exec-feed check of this host.
type feedCheck struct{ a *Agent }

func (c feedCheck) Name() string { return checks.RuleExecFeed }

// wantedAuditKeys are the keys this host's rules must carry: program starts
// and connections always, the site watch when a site root is configured.
func (c feedCheck) wantedAuditKeys() []string {
	want := []string{auditKeyExec, auditKeyNet, auditKeyRead}
	for _, s := range c.a.cfg.Sites {
		if s.Root != "" {
			return append(want, auditKeySite)
		}
	}
	return want
}

// rulesProblem says what is wrong with the feed's rules, or "" when they are
// loaded.
func (c feedCheck) rulesProblem(ctx context.Context) string {
	a := c.a
	switch a.env.GOOS {
	case "linux":
		out, err := a.env.Output(ctx, []string{"auditctl", "-l"})
		if err != nil {
			return "The exec feed (auditd) runs, but its loaded rules could not be listed (auditctl -l)."
		}
		loaded := LoadedAuditKeys(out)
		var missing []string
		for _, key := range c.wantedAuditKeys() {
			if !loaded[key] {
				missing = append(missing, key)
			}
		}
		if len(missing) == 0 {
			return ""
		}
		sort.Strings(missing)
		return "The exec feed (auditd) runs, but no loaded audit rule has the key " + strings.Join(missing, ", ") + "."
	case "windows":
		out, err := a.env.Output(ctx, sysmonHashCommand())
		got := SysmonConfigHash(out)
		switch want := strings.ToLower(a.cfg.SysmonConfigSHA256); {
		case err != nil || got == "":
			return "The exec feed (Sysmon) runs, but it has no configuration loaded: network connections and file creations are not logged."
		case want != "" && got != want:
			return "The exec feed (Sysmon) runs, but the configuration it has loaded is not the one the host wiring names (sysmon_config_sha256)."
		}
	}
	return ""
}

func (c feedCheck) Run() ([]checks.Finding, error) {
	a := c.a
	ctx := context.Background()
	daemon := checks.ExecFeed{OS: a.env.GOOS, Status: func() (string, error) {
		return a.env.Output(ctx, a.feedCommand())
	}}
	found, err := daemon.Run()
	if err != nil || len(found) > 0 {
		for i := range found {
			found[i].Key = a.condKey(found[i].Key)
		}
		return found, err
	}
	problem := c.rulesProblem(ctx)
	if problem == "" {
		return nil, nil
	}
	return []checks.Finding{{
		Key:    a.condKey(checks.RuleExecFeed + feedRulesSuffix),
		Rule:   checks.RuleExecFeed,
		State:  cases.NeedsHelp,
		Action: cases.AlertOnly,
		Reason: problem + " The rules that read those events are not running. The agent loads no rule and no configuration; the installer does.",
		Stops:  []string{checks.GroupShell, checks.GroupConnection},
	}}, nil
}

// ---- conditions that clear ---------------------------------------------------

// A needs_help case that reports a condition the agent can see (a missing
// feed, an unusable pack entry, an unreadable audit log, a bypassed host)
// resolves itself when the agent sees the condition gone. The step is in the
// case history with the cause condition_cleared; no clock moves it.
//
// The book keeps one case per key for ever, so the key of such a condition
// carries a count of how often it cleared: the next time the condition
// holds, a new case opens.

// condKey returns the key of the current occurrence of a condition.
func (a *Agent) condKey(base string) string {
	if n := a.st.Cleared[base]; n > 0 {
		return base + "#" + strconv.Itoa(n)
	}
	return base
}

// condBase is the inverse of condKey.
func condBase(key string) string {
	if i := strings.LastIndexByte(key, '#'); i > 0 {
		if _, err := strconv.Atoi(key[i+1:]); err == nil {
			return key[:i]
		}
	}
	return key
}

// settle resolves the needs_help cases of one rule whose keyed condition is
// not among those that hold now. A case of the rule that has no key, or
// that belongs to an earlier occurrence, is left alone.
func (a *Agent) settle(rule string, holding map[string]bool, now time.Time) {
	for _, c := range a.book.List() {
		if c.Rule != rule || c.Key == "" || holding[c.Key] {
			continue
		}
		base := condBase(c.Key)
		if a.condKey(base) != c.Key {
			continue
		}
		switch c.State {
		case cases.NeedsHelp:
			if _, err := a.book.Move(c.ID, cases.Resolved, cases.CauseConditionCleared, now); err != nil {
				a.logf("case %d: %v", c.ID, err)
				continue
			}
		case cases.Resolved:
			// An operator acknowledged it while the condition held.
		default:
			continue
		}
		if a.st.Cleared == nil {
			a.st.Cleared = map[string]int{}
		}
		a.st.Cleared[base]++
		a.dirty = true
	}
}
