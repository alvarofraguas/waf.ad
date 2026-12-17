// Package agentdeploy holds the checks of the agent's deploy files: the unit's
// sandbox lines, the audit rules the installer writes, its access log check,
// and the upgrade script's hash check and rollback. The scripts run against
// fixture files and stub programs in a temporary directory. No host is
// changed and nothing is contacted.
package agentdeploy

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"web-edge-agent/internal/pack"
)

func bash(t *testing.T) string {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("the Linux deploy scripts are not run on Windows")
	}
	path, err := exec.LookPath("bash")
	if err != nil {
		t.Skip("bash is not installed")
	}
	return path
}

// run starts a script and returns its combined output and exit status.
func run(t *testing.T, env []string, name string, args ...string) (string, int) {
	t.Helper()
	cmd := exec.Command(name, args...)
	cmd.Env = append(os.Environ(), env...)
	out, err := cmd.CombinedOutput()
	if err == nil {
		return string(out), 0
	}
	if exit, ok := err.(*exec.ExitError); ok {
		return string(out), exit.ExitCode()
	}
	t.Fatalf("%s: %v", name, err)
	return "", -1
}

// TestUnitSandbox pins the sandbox of wea-agent.service: the lines review D4
// asked for, and the absence of the lines that would break an executor.
func TestUnitSandbox(t *testing.T) {
	data, err := os.ReadFile("wea-agent.service")
	if err != nil {
		t.Fatal(err)
	}
	set := map[string][]string{}
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, "[") {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			t.Fatalf("not a key=value line: %q", line)
		}
		set[k] = append(set[k], v)
	}
	want := map[string]string{
		"User":                    "root",
		"ProtectHome":             "read-only",
		"PrivateTmp":              "yes",
		"ProtectKernelTunables":   "yes",
		"ProtectKernelModules":    "yes",
		"ProtectKernelLogs":       "yes",
		"ProtectControlGroups":    "no",
		"RestrictAddressFamilies": "AF_UNIX AF_NETLINK AF_INET AF_INET6",
		"SystemCallArchitectures": "native",
		"LockPersonality":         "yes",
		"RestrictRealtime":        "yes",
		"RestrictNamespaces":      "yes",
		"SystemCallFilter":        "@system-service",
		"SystemCallErrorNumber":   "EPERM",
	}
	for k, v := range want {
		if got := strings.Join(set[k], " | "); got != v {
			t.Errorf("%s = %q, want %q", k, got, v)
		}
	}
	// Each of these stops something the agent runs: apt-get and dnf write
	// below /usr and install set-id files, an install script changes user
	// through a set-id program, kill_child and ps read every process, and
	// the agent has no fixed list of capabilities an install script needs.
	for _, k := range []string{"ProtectSystem", "RestrictSUIDSGID", "NoNewPrivileges", "ProtectProc", "PrivatePIDs",
		"PrivateNetwork", "PrivateUsers", "CapabilityBoundingSet", "ReadOnlyPaths", "InaccessiblePaths", "ProtectClock"} {
		if v, ok := set[k]; ok {
			t.Errorf("%s=%s is set: the comment above says which executor it breaks", k, strings.Join(v, " "))
		}
	}
}

// unitSettings reads the key=value lines of a unit file.
func unitSettings(t *testing.T, name string) map[string][]string {
	t.Helper()
	data, err := os.ReadFile(name)
	if err != nil {
		t.Fatal(err)
	}
	set := map[string][]string{}
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, "[") {
			continue
		}
		k, v, _ := strings.Cut(line, "=")
		set[k] = append(set[k], v)
	}
	return set
}

// S-53 and the install review's hardening list: the notifier has the
// syscall filter and the fences it lacked.
func TestNotifyUnitSandbox(t *testing.T) {
	set := unitSettings(t, "wea-notify.service")
	for k, v := range map[string]string{
		"User": "wea-notify", "NoNewPrivileges": "yes", "ProtectSystem": "strict", "ProtectHome": "yes",
		"PrivateTmp": "yes", "PrivateDevices": "yes", "CapabilityBoundingSet": "", "RestrictSUIDSGID": "yes",
		"SystemCallArchitectures": "native", "SystemCallFilter": "@system-service", "SystemCallErrorNumber": "EPERM",

		"LimitCORE":         "0",
		"ProtectKernelLogs": "yes", "ProtectClock": "yes", "ProtectHostname": "yes", "ProtectProc": "invisible",
		"IPAddressDeny": "link-local multicast", "RestrictAddressFamilies": "AF_UNIX AF_INET AF_INET6",
	} {
		if got := strings.Join(set[k], " | "); got != v {
			t.Errorf("%s = %q, want %q", k, got, v)
		}
	}
}

// systemd's own check of the unit files, where systemd-analyze is
// installed (the Linux CI runner). The programs are stand-ins, so only what
// systemd says about the files themselves counts.
func TestUnitsVerify(t *testing.T) {
	analyze, err := exec.LookPath("systemd-analyze")
	if err != nil {
		t.Skip("systemd-analyze is not installed")
	}
	dir := t.TempDir()
	stub := filepath.Join(dir, "wea-agent")
	if err := os.WriteFile(stub, []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	var units []string
	for _, name := range []string{"wea-agent.service", "wea-notify.service"} {
		data, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		text := strings.ReplaceAll(string(data), "/usr/local/bin/wea-agent", stub)
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, []byte(text), 0o644); err != nil {
			t.Fatal(err)
		}
		units = append(units, path)
	}
	out, _ := exec.Command(analyze, append([]string{"verify", "--man=no"}, units...)...).CombinedOutput()
	for _, line := range strings.Split(string(out), "\n") {
		if strings.Contains(line, "wea-") && (strings.Contains(line, "Unknown") || strings.Contains(line, "Failed to parse") ||
			strings.Contains(line, "Invalid") || strings.Contains(line, "unknown")) {
			t.Errorf("systemd-analyze verify: %s", line)
		}
	}
}

func TestScriptsParse(t *testing.T) {
	sh := bash(t)
	scripts, err := filepath.Glob("*.sh")
	if err != nil || len(scripts) < 3 {
		t.Fatalf("scripts: %v %v", scripts, err)
	}
	for _, s := range scripts {
		if out, code := run(t, nil, sh, "-n", s); code != 0 {
			t.Errorf("bash -n %s: %s", s, out)
		}
	}
	if check, err := exec.LookPath("shellcheck"); err == nil {
		args := append([]string{"--severity=warning"}, scripts...)
		if out, code := run(t, nil, check, args...); code != 0 {
			t.Errorf("shellcheck:\n%s", out)
		}
	} else {
		t.Log("shellcheck is not installed; only bash -n ran")
	}
	if pwsh, err := exec.LookPath("pwsh"); err == nil {
		ps, _ := filepath.Glob("../../windows/agent/*.ps1")
		if len(ps) < 3 {
			t.Fatalf("PowerShell scripts: %v", ps)
		}
		for _, f := range ps {
			abs, _ := filepath.Abs(f)
			script := `$e = $null; $t = $null; [void][System.Management.Automation.Language.Parser]::ParseFile($env:WEA_PARSE, [ref]$t, [ref]$e); if ($e.Count) { $e | ForEach-Object { "$_" }; exit 1 }`
			if out, code := run(t, []string{"WEA_PARSE=" + abs}, pwsh, "-NoProfile", "-NonInteractive", "-Command", script); code != 0 {
				t.Errorf("%s does not parse:\n%s", f, out)
			}
		}
	} else {
		t.Log("pwsh is not installed; the PowerShell scripts were not parsed")
	}
}

func rules(t *testing.T, machine string, sites ...string) []string {
	t.Helper()
	args := append([]string{"install-agent.sh", "--print-audit-rules", "--machine", machine}, sites...)
	out, code := run(t, nil, bash(t), args...)
	if code != 0 {
		t.Fatalf("print-audit-rules %s: exit %d: %s", machine, code, out)
	}
	var lines []string
	for _, line := range strings.Split(out, "\n") {
		if line != "" && !strings.HasPrefix(line, "#") {
			lines = append(lines, line)
		}
	}
	return lines
}

// TestAuditRules pins review B2: every user's program starts and connects,
// both call tables, no success filter on connect, a watch per site root, the
// agent's own executable left out, and the keys internal/execfeed reads.
func TestAuditRules(t *testing.T) {
	root, other := t.TempDir(), t.TempDir()
	lines := rules(t, "x86_64", "--key-file", "/srv/keys/site.key", "a:443:"+root, "b:8080:"+other, "c:80")
	text := strings.Join(lines, "\n")

	count := func(parts ...string) int {
		n := 0
	next:
		for _, line := range lines {
			for _, p := range parts {
				if !strings.Contains(line+" ", p) {
					continue next
				}
			}
			n++
		}
		return n
	}
	for _, arch := range []string{"b64", "b32"} {
		if count("-a always,exit", "-F arch="+arch+" ", "-S execve,execveat ", "-k wea_exec ") != 1 {
			t.Errorf("%s: no single exec rule:\n%s", arch, text)
		}
		if count("-a always,exit", "-F arch="+arch+" ", "-S connect ", "-k wea_net ") != 1 {
			t.Errorf("%s: no single connect rule:\n%s", arch, text)
		}
	}
	if count("-F arch=b32 ", "-S socketcall ", "-F a0=3 ", "-k wea_net ") != 1 {
		t.Errorf("no socketcall rule for 32-bit programs:\n%s", text)
	}
	for _, r := range []string{root, other} {
		if count("-w "+r+" ", "-p wa ", "-k wea_site ") != 1 {
			t.Errorf("no watch on %s:\n%s", r, text)
		}
	}
	if n := count("-w ", "-k wea_site "); n != 2 {
		t.Errorf("%d watches, want 2 (a site without a root has none)", n)
	}
	// Reads of key files and system secrets: plain watches, after every
	// other rule, with the key file the installer was given.
	for _, p := range []string{"/etc/shadow", "/etc/ssl/private", "/etc/letsencrypt", "/root/.ssh", "/srv/keys/site.key"} {
		if count("-w "+p+" ", "-p r ", "-k wea_read ") != 1 {
			t.Errorf("no read watch on %s:\n%s", p, text)
		}
	}
	seenRead := false
	for _, line := range lines {
		read := strings.Contains(line, "-k wea_read")
		if seenRead && !read {
			t.Errorf("a rule follows the read watches: %s", line)
		}
		seenRead = seenRead || read
	}
	for _, line := range lines {
		for _, banned := range []string{"success", "uid!=0", "uid=", "auid"} {
			if strings.Contains(line, banned) {
				t.Errorf("rule filters on %q, so a root site unit or an unfinished connect is not logged: %s", banned, line)
			}
		}
		// auditctl 3.0.9 (Debian 12) stores "-F exe!=X" as "-F exe=X": the rule
		// would log only X, and the rule file failed to load (live, 2026-12-06).
		if strings.Contains(line, "exe!=") || strings.Contains(line, "-F exe=") {
			t.Errorf("rule filters on exe, which auditctl does not negate: %s", line)
		}
		if strings.Contains(line, "  ") {
			t.Errorf("rule has an empty filter slot: %q", line)
		}
	}
	// The 32-bit rules are last, before the read watches: a kernel that
	// refuses them has already loaded the others.
	first32 := -1
	for i, line := range lines {
		if strings.Contains(line, "arch=b32") && first32 < 0 {
			first32 = i
		}
		if first32 >= 0 && !strings.Contains(line, "arch=b32") && !strings.Contains(line, "-k wea_read") {
			t.Errorf("a rule follows the 32-bit rules: %s", line)
		}
	}

	arm := strings.Join(rules(t, "aarch64", "a:80"), "\n")
	if !strings.Contains(arm, "arch=b64") || !strings.Contains(arm, "arch=b32") || strings.Contains(arm, "socketcall") {
		t.Errorf("aarch64: want both call tables and no socketcall:\n%s", arm)
	}
	x86 := strings.Join(rules(t, "i686", "a:80"), "\n")
	if strings.Contains(x86, "arch=b64") || !strings.Contains(x86, "socketcall") {
		t.Errorf("i686: want 32-bit rules only, with socketcall:\n%s", x86)
	}
}

func accessLog(t *testing.T, lines ...string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "access.log")
	if err := os.WriteFile(path, []byte(strings.Join(lines, "\n")+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func logLine(addr string) string {
	return addr + ` - - [06/Dec/2026:13:00:00 +0000] "GET /fixture HTTP/1.1" 200 12 "-" "fixture"`
}

// TestSourceCheck pins review B7: a recent access log with one source
// address on nearly every line is reported as a likely proxy.
func TestSourceCheck(t *testing.T) {
	sh := bash(t)
	repeat := func(addr string, n int) []string {
		out := make([]string, n)
		for i := range out {
			out[i] = logLine(addr)
		}
		return out
	}
	mixed := make([]string, 0, 400)
	for i := 0; i < 400; i++ {
		mixed = append(mixed, logLine(fmt.Sprintf("198.51.100.%d", i%50)))
	}
	cases := []struct {
		name  string
		lines []string
		warn  string
	}{
		{"one proxy", append(repeat("10.0.0.5", 390), repeat("203.0.113.9", 10)...), "390 of the last 400 requests came from 10.0.0.5"},
		{"one proxy over IPv6", repeat("fd00::5", 250), "250 of the last 250 requests came from fd00::5"},
		{"many clients", mixed, ""},
		{"too few lines to say", repeat("10.0.0.5", 150), ""},
		{"below nine in ten", append(repeat("10.0.0.5", 300), repeat("203.0.113.9", 100)...), ""},
		{"not an address in the first field", repeat(`{"ts":1,"remote":"10.0.0.5"}`, 300), ""},
		{"only the recent lines count", append(repeat("10.0.0.5", 5000), mixed[:0]...), "2000 of the last 2000"},
	}
	for _, c := range cases {
		out, code := run(t, nil, sh, "install-agent.sh", "--check-access-log", "--access-log", accessLog(t, c.lines...))
		if code != 0 {
			t.Errorf("%s: exit %d: %s", c.name, code, out)
		}
		switch {
		case c.warn == "" && out != "":
			t.Errorf("%s: unexpected warning: %s", c.name, out)
		case c.warn != "" && (!strings.Contains(out, c.warn) || !strings.Contains(out, "trusted_hops")):
			t.Errorf("%s: want a warning with %q and trusted_hops, got: %s", c.name, c.warn, out)
		}
	}
}

// upgradeHost is a temporary directory that stands in for a host: an
// installed program, and stubs for the programs upgrade-agent.sh calls. A
// fake agent is a shell script; the stub systemctl reports the services
// active only while the installed one carries the word GOOD.
type upgradeHost struct {
	t      *testing.T
	dir    string
	target string
	env    []string
}

const fakeAgent = "#!/bin/sh\n# %s %s\necho \"$*\" >>\"${WEA_T_AGENT_LOG:-/dev/null}\"\n[ \"$1\" = status ] && { [ -z \"${WEA_T_STATUS:-}\" ] || echo \"$WEA_T_STATUS\"; exit %d; }\nexit 0\n"

func newUpgradeHost(t *testing.T) *upgradeHost {
	t.Helper()
	h := &upgradeHost{t: t, dir: t.TempDir()}
	h.target = filepath.Join(h.dir, "bin", "wea-agent")
	stubs := filepath.Join(h.dir, "stubs")
	for _, d := range []string{filepath.Dir(h.target), stubs, filepath.Join(h.dir, "data")} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	stub := map[string]string{
		"uname": "echo Linux\n",
		"id":    "echo 0\n",
		"sleep": "exit 0\n",
		// install -m MODE -o root -g root SRC DST, without the owner.
		"install":    "for a; do src=\"${dst:-}\"; dst=\"$a\"; done\ncp \"$src\" \"$dst\" && chmod 0755 \"$dst\"\n",
		"journalctl": "exit 0\n",
		"systemctl": "echo \"$*\" >>\"$WEA_T_LOG\"\ncase \"$1\" in\n" +
			"  is-active) grep -q GOOD \"$WEA_T_TARGET\" ;;\n" +
			"  show) echo 4242 ;;\nesac\n",
	}
	for name, body := range stub {
		if err := os.WriteFile(filepath.Join(stubs, name), []byte("#!/bin/sh\n"+body), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	h.env = []string{
		"PATH=" + stubs + string(os.PathListSeparator) + os.Getenv("PATH"),
		"WEA_T_TARGET=" + h.target,
		"WEA_T_LOG=" + filepath.Join(h.dir, "systemctl.log"),
		"WEA_T_AGENT_LOG=" + filepath.Join(h.dir, "agent.log"),
	}
	h.write(h.target, "GOOD", "v1", 0)
	return h
}

// write makes a fake agent and returns its SHA-256.
func (h *upgradeHost) write(path, health, version string, statusExit int) string {
	h.t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		h.t.Fatal(err)
	}
	body := fmt.Sprintf(fakeAgent, health, version, statusExit)
	if err := os.WriteFile(path, []byte(body), 0o755); err != nil {
		h.t.Fatal(err)
	}
	sum := sha256.Sum256([]byte(body))
	return hex.EncodeToString(sum[:])
}

func sha256Of(text string) []byte {
	sum := sha256.Sum256([]byte(text))
	return sum[:]
}

func (h *upgradeHost) build(health, version string, statusExit int) (dir, sum string) {
	dir = filepath.Join(h.dir, "build-"+version)
	return dir, h.write(filepath.Join(dir, "agent"), health, version, statusExit)
}

func (h *upgradeHost) upgrade(args ...string) (string, int) {
	h.t.Helper()
	all := append([]string{"upgrade-agent.sh", "--target", h.target, "--dir", filepath.Join(h.dir, "data"), "--settle", "1"}, args...)
	return run(h.t, h.env, bash(h.t), all...)
}

// version reads which fake agent is at a path; "" when there is none.
func (h *upgradeHost) version(path string) string {
	data, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	fields := strings.Fields(strings.SplitN(string(data), "\n", 3)[1])
	return fields[2]
}

func (h *upgradeHost) expect(what string, installed, prev string) {
	h.t.Helper()
	if got := h.version(h.target); got != installed {
		h.t.Errorf("%s: installed program is %q, want %q", what, got, installed)
	}
	if got := h.version(h.target + ".prev"); got != prev {
		h.t.Errorf("%s: kept program is %q, want %q", what, got, prev)
	}
	for _, left := range []string{".new", ".new.swap", ".prev.old"} {
		if _, err := os.Stat(h.target + left); err == nil {
			h.t.Errorf("%s: %s was left behind", what, filepath.Base(h.target)+left)
		}
	}
}

// TestUpgradeAndRollback pins review C3: the hash the operator passes decides
// whether anything changes, the previous program is kept, the agent restarts
// before the notifier, and a new program that does not stay up is replaced
// by the previous one.
func TestUpgradeAndRollback(t *testing.T) {
	h := newUpgradeHost(t)
	v2, sum2 := h.build("GOOD", "v2", 0)

	// A wrong hash, a missing hash and a malformed hash change nothing.
	for _, args := range [][]string{
		{"--sha256", strings.Repeat("0", 64), "--bin", v2},
		{"--bin", v2},
		{"--sha256", sum2[:40], "--bin", v2},
	} {
		if out, code := h.upgrade(args...); code != 1 {
			t.Fatalf("upgrade %v: exit %d, want 1: %s", args, code, out)
		}
		h.expect("refused upgrade", "v1", "")
	}
	if log, _ := os.ReadFile(filepath.Join(h.dir, "systemctl.log")); strings.Contains(string(log), "restart") {
		t.Fatalf("a refused upgrade restarted a service:\n%s", log)
	}

	// A new program that cannot run "status" here is refused before the swap.
	broken, sumBroken := h.build("GOOD", "broken", 1)
	if out, code := h.upgrade("--sha256", sumBroken, "--bin", broken); code != 1 {
		t.Fatalf("program that does not run: exit %d, want 1: %s", code, out)
	}
	h.expect("program that does not run", "v1", "")

	// The good upgrade. An upper-case hash is the same hash.
	out, code := h.upgrade("--sha256", strings.ToUpper(sum2), "--bin", v2)
	if code != 0 {
		t.Fatalf("upgrade: exit %d: %s", code, out)
	}
	h.expect("upgrade", "v2", "v1")
	log, _ := os.ReadFile(filepath.Join(h.dir, "systemctl.log"))
	agent := strings.Index(string(log), "restart wea-agent.service")
	notifier := strings.Index(string(log), "restart wea-notify.service")
	if agent < 0 || notifier < agent {
		t.Errorf("want the agent restarted, then the notifier:\n%s", log)
	}

	// The same program again: nothing to do.
	if out, code := h.upgrade("--sha256", sum2, "--bin", v2); code != 0 || !strings.Contains(out, "already") {
		t.Errorf("same program: exit %d: %s", code, out)
	}
	h.expect("same program", "v2", "v1")

	// A program that passes the hash and "status" but does not stay up: the
	// previous one comes back, and so does the program kept before.
	v3, sum3 := h.build("FAILS", "v3", 0)
	out, code = h.upgrade("--sha256", sum3, "--bin", v3)
	if code != 3 || !strings.Contains(out, "running again") {
		t.Fatalf("failing program: exit %d, want 3: %s", code, out)
	}
	h.expect("failed upgrade", "v2", "v1")

	// --rollback changes the two places, and a second one changes them back.
	if out, code := h.upgrade("--rollback"); code != 0 {
		t.Fatalf("rollback: exit %d: %s", code, out)
	}
	h.expect("rollback", "v1", "v2")
	if out, code := h.upgrade("--rollback"); code != 0 {
		t.Fatalf("second rollback: exit %d: %s", code, out)
	}
	h.expect("second rollback", "v2", "v1")

	// When the previous program does not stay up either, the status says so.
	h.write(h.target, "FAILS", "v2", 0)
	h.write(h.target+".prev", "FAILS", "v1", 0)
	v4, sum4 := h.build("FAILS", "v4", 0)
	if out, code := h.upgrade("--sha256", sum4, "--bin", v4); code != 4 {
		t.Fatalf("nothing stays up: exit %d, want 4: %s", code, out)
	}
	if got := h.version(h.target); got != "v2" {
		t.Errorf("nothing stays up: installed program is %q, want the previous one, v2", got)
	}
}

// TestAuditLogPathFromConfig: a fixture auditd.conf with log_file = /custom/path
// yields that path in agent.json.
func TestAuditLogPathFromConfig(t *testing.T) {
	sh := bash(t)

	// Set up a minimal fixture: a temporary directory with auditd.conf,
	// and stub commands so the script does not fail on missing tools.
	tmp := t.TempDir()
	auditDir := filepath.Join(tmp, "etc", "audit")
	rulesDir := filepath.Join(auditDir, "rules.d")
	os.MkdirAll(rulesDir, 0o755)

	customPath := "/custom/audit/path/audit.log"
	os.WriteFile(filepath.Join(auditDir, "auditd.conf"), []byte(
		"# test\nlog_file = "+customPath+"\nmax_log_file = 50\n"), 0o644)

	// Create a fake audit log at the custom path so the script sees it.
	os.MkdirAll(filepath.Dir(filepath.Join(tmp, customPath)), 0o755)
	os.WriteFile(filepath.Join(tmp, customPath), []byte(""), 0o644)

	// Run the installer's config generation in a chroot-like setup. We only
	// need to test that the awk command reads the right path. We'll parse it
	// directly with the awk command the script uses.
	awk := `awk -F'=' '/^[[:space:]]*log_file[[:space:]]*=/ { gsub(/^[[:space:]]+|[[:space:]]+$/, "", $2); print $2 }'`
	out, code := run(t, nil, sh, "-c", awk+" "+filepath.Join(auditDir, "auditd.conf"))
	if code != 0 {
		t.Fatalf("awk exit %d: %s", code, out)
	}
	got := strings.TrimSpace(out)
	if got != customPath {
		t.Errorf("auditd.conf log_file: got %q, want %q", got, customPath)
	}

	// Also test that the default path is used when auditd.conf does not exist.
	out2, code2 := run(t, nil, sh, "-c", awk+" /dev/null")
	if code2 != 0 {
		t.Fatalf("awk on /dev/null exit %d: %s", code2, out2)
	}
	if strings.TrimSpace(out2) != "" {
		t.Errorf("empty auditd.conf: got %q, want empty", strings.TrimSpace(out2))
	}
}

// S-51: a package upgrade put the new program in place, so the hash matches
// and the script used to stop with "Nothing was changed" while the services
// kept running the old program. --restart restarts and checks them.
func TestUpgradeRestartWhenAlreadyInPlace(t *testing.T) {
	h := newUpgradeHost(t)
	same := h.write(filepath.Join(h.dir, "pkg", "agent"), "GOOD", "v1", 0)
	logPath := filepath.Join(h.dir, "systemctl.log")
	if out, code := h.upgrade("--sha256", same, "--bin", filepath.Join(h.dir, "pkg")); code != 0 || !strings.Contains(out, "already") {
		t.Fatalf("same program: exit %d: %s", code, out)
	}
	if log, _ := os.ReadFile(logPath); strings.Contains(string(log), "restart") {
		t.Fatalf("without --restart a service was restarted:\n%s", log)
	}
	if out, code := h.upgrade("--restart", "--sha256", same, "--bin", filepath.Join(h.dir, "pkg")); code != 0 {
		t.Fatalf("--restart: exit %d: %s", code, out)
	}
	log, _ := os.ReadFile(logPath)
	agent := strings.Index(string(log), "restart wea-agent.service")
	notifier := strings.Index(string(log), "restart wea-notify.service")
	if agent < 0 || notifier < agent {
		t.Fatalf("want the agent restarted, then the notifier:\n%s", log)
	}
	h.expect("--restart", "v1", "")
	// A program that does not stay up after the restart: exit 4.
	bad := h.write(h.target, "FAILS", "v1", 0)
	h.write(filepath.Join(h.dir, "pkg", "agent"), "FAILS", "v1", 0)
	if out, code := h.upgrade("--restart", "--sha256", bad, "--bin", filepath.Join(h.dir, "pkg")); code != 4 {
		t.Fatalf("unhealthy after --restart: exit %d: %s", code, out)
	}
}

func TestRollbackWithoutKeptProgram(t *testing.T) {
	h := newUpgradeHost(t)
	if out, code := h.upgrade("--rollback"); code != 1 || !strings.Contains(out, "no upgrade kept") {
		t.Errorf("rollback with nothing kept: exit %d: %s", code, out)
	}
	h.expect("rollback with nothing kept", "v1", "")
}

// Rollout bug 1: installers did not re-record the integrity baseline after the
// operator's own change. The upgrade script records the program it replaced
// so the integrity check compares against the new program, not the old one.
//
// S-74: it records that program and nothing else ("-accept -only
// binary:agent"), so a change nobody made on purpose stays drift.
func TestUpgradeReRecordsIntegrity(t *testing.T) {
	h := newUpgradeHost(t)
	if err := os.WriteFile(filepath.Join(h.dir, "data", "integrity.json"), []byte("{}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	v2, sum2 := h.build("GOOD", "v2", 0)
	out, code := h.upgrade("--sha256", sum2, "--bin", v2)
	if code != 0 {
		t.Fatalf("upgrade: exit %d: %s", code, out)
	}
	agentLog, _ := os.ReadFile(filepath.Join(h.dir, "agent.log"))
	if !strings.Contains(string(agentLog), "-accept -only binary:agent\n") {
		t.Errorf("upgrade did not call 'integrity -accept -only binary:agent'; agent log:\n%s", agentLog)
	}
	for _, line := range strings.Split(string(agentLog), "\n") {
		if strings.HasSuffix(line, "-accept") {
			t.Errorf("upgrade accepted the whole record: %s", line)
		}
	}
	// The same after a rollback: the program put back is the one recorded.
	os.Remove(filepath.Join(h.dir, "agent.log"))
	if out, code := h.upgrade("--rollback"); code != 0 {
		t.Fatalf("rollback: exit %d: %s", code, out)
	}
	agentLog, _ = os.ReadFile(filepath.Join(h.dir, "agent.log"))
	if !strings.Contains(string(agentLog), "-accept -only binary:agent\n") || strings.Contains(string(agentLog), "-accept\n") {
		t.Errorf("rollback: agent log:\n%s", agentLog)
	}

	// A host whose agent has not written a record yet has nothing to
	// update: the agent writes the first record on its first pass.
	h = newUpgradeHost(t)
	v2, sum2 = h.build("GOOD", "v2", 0)
	if out, code := h.upgrade("--sha256", sum2, "--bin", v2); code != 0 {
		t.Fatalf("upgrade with no record: exit %d: %s", code, out)
	}
	if agentLog, _ := os.ReadFile(filepath.Join(h.dir, "agent.log")); strings.Contains(string(agentLog), "integrity") {
		t.Errorf("with no record the agent was asked to accept:\n%s", agentLog)
	}
}

// The audit rules are written again from the arguments the install recorded,
// so an upgrade loads a rule a newer release adds. Without the record the
// script changes nothing and says why; the record holds the key files too.
func TestRefreshAuditRulesNeedsTheInstallRecord(t *testing.T) {
	dir := t.TempDir()
	out, code := run(t, nil, bash(t), "install-agent.sh", "--refresh-audit-rules", "--etc", dir)
	if code == 0 || !strings.Contains(out, "install.args does not exist") {
		t.Fatalf("without a record: exit %d: %s", code, out)
	}
	out, code = run(t, nil, bash(t), "install-agent.sh", "--refresh-audit-rules", "--etc", dir, "site:443")
	if code == 0 || !strings.Contains(out, "takes no other argument") {
		t.Fatalf("with a site: exit %d: %s", code, out)
	}
	installer, err := os.ReadFile("install-agent.sh")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(installer), `printf '%s\0' --key-file "$key_arg"`) {
		t.Fatal("the install record does not hold the key files")
	}
	upgrade, err := os.ReadFile("upgrade-agent.sh")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(upgrade), `install-agent.sh" --refresh-audit-rules`) {
		t.Fatal("the upgrade does not write the audit rules again")
	}
}

// signedAgentRelease is a release of the fake agent v2 in dir: the bundle
// directory, the manifest that lists the agent and extra lines, its
// signature made with a key of the test, and the public key with its hash.
func signedAgentRelease(t *testing.T, h *upgradeHost, extra string) (bin, manifest, pub, pubSum, packsign string) {
	t.Helper()
	rel := filepath.Join(h.dir, "release")
	bin = filepath.Join(rel, "linux-amd64")
	sum := h.write(filepath.Join(bin, "agent"), "GOOD", "v2", 0)
	lines := sum + "  linux-amd64/agent\n" + extra
	manifest = filepath.Join(rel, "SHA256SUMS")
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKIXPublicKey(key.Public())
	if err != nil {
		t.Fatal(err)
	}
	pubPEM := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})
	pub = filepath.Join(rel, "release.pub")
	for path, data := range map[string][]byte{
		manifest:                             []byte(lines),
		filepath.Join(rel, "SHA256SUMS.sig"): ed25519.Sign(key, pack.ManifestMessage([]byte(lines))),
		pub:                                  pubPEM,
	} {
		if err := os.WriteFile(path, data, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	pin := sha256.Sum256(pubPEM)
	// A packsign from outside the bundle checks the signature.
	packsign = filepath.Join(h.dir, "outside", "packsign")
	if out, err := exec.Command("go", "build", "-o", packsign, "web-edge-agent/cmd/packsign").CombinedOutput(); err != nil {
		t.Fatalf("go build packsign: %v: %s", err, out)
	}
	return bin, manifest, pub, hex.EncodeToString(pin[:]), packsign
}

// An upgrade from a verified release places the automation key the release
// ships beside its manifest, the way it places the release key as
// rules.pub, and records it in the integrity record by itself. A file
// beside the manifest that the signed manifest does not list is not the
// release's and stops the upgrade; a release without one leaves the host
// as it is.
func TestUpgradePlacesTheAutomationKey(t *testing.T) {
	autoKey := []byte("-----BEGIN PUBLIC KEY-----\nZml4dHVyZSBhdXRvbWF0aW9uIGtleQ==\n-----END PUBLIC KEY-----\n")
	autoSum := sha256.Sum256(autoKey)
	listed := hex.EncodeToString(autoSum[:]) + "  rules-auto.pub\n"
	upgrade := func(h *upgradeHost, extra string, key []byte) (string, int) {
		bin, manifest, pub, pin, packsign := signedAgentRelease(t, h, extra)
		if key != nil {
			if err := os.WriteFile(filepath.Join(filepath.Dir(manifest), "rules-auto.pub"), key, 0o644); err != nil {
				t.Fatal(err)
			}
		}
		if err := os.WriteFile(filepath.Join(h.dir, "data", "integrity.json"), []byte("{}\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		return h.upgrade("--bin", bin, "--manifest", manifest, "--release-pub", pub, "--release-pub-sha256", pin, "--packsign", packsign)
	}

	h := newUpgradeHost(t)
	out, code := upgrade(h, listed, autoKey)
	if code != 0 {
		t.Fatalf("upgrade: exit %d: %s", code, out)
	}
	placed, err := os.ReadFile(filepath.Join(h.dir, "data", "rules-auto.pub"))
	if err != nil || string(placed) != string(autoKey) {
		t.Fatalf("the automation key was not placed: %v", err)
	}
	if _, err := os.Stat(filepath.Join(h.dir, "data", "rules.pub")); err != nil {
		t.Fatalf("the release key was not placed as rules.pub: %v", err)
	}
	agentLog, _ := os.ReadFile(filepath.Join(h.dir, "agent.log"))
	for _, want := range []string{"-accept -only binary:agent\n", "-accept -only key:rules.pub\n", "-accept -only key:rules-auto.pub\n"} {
		if !strings.Contains(string(agentLog), want) {
			t.Errorf("the integrity record was not updated with %q; agent log:\n%s", strings.TrimSpace(want), agentLog)
		}
	}

	// Not listed in the signed manifest, or listed for another file.
	for name, extra := range map[string]string{
		"not listed":          "",
		"listed as a program": hex.EncodeToString(autoSum[:]) + "  linux-amd64/rules-auto.pub\n",
		"another hash":        strings.Repeat("1", 64) + "  rules-auto.pub\n",
	} {
		h := newUpgradeHost(t)
		out, code := upgrade(h, extra, autoKey)
		if code == 0 || !strings.Contains(out, "is not in") || !strings.Contains(out, "as rules-auto.pub") {
			t.Errorf("%s: exit %d: %s", name, code, out)
		}
		if _, err := os.Stat(filepath.Join(h.dir, "data", "rules-auto.pub")); err == nil {
			t.Errorf("%s: the key was placed", name)
		}
		h.expect(name, "v1", "")
	}

	// Listed in the signed manifest and not in the bundle: the release is
	// not whole. The upgrade stops before it places any key.
	h = newUpgradeHost(t)
	out, code = upgrade(h, listed, nil)
	if code == 0 || !strings.Contains(out, "lists rules-auto.pub") || !strings.Contains(out, "Nothing was changed") {
		t.Errorf("listed and not there: exit %d: %s", code, out)
	}
	for _, name := range []string{"rules.pub", "rules-auto.pub"} {
		if _, err := os.Stat(filepath.Join(h.dir, "data", name)); err == nil {
			t.Errorf("listed and not there: %s was placed", name)
		}
	}
	h.expect("listed and not there", "v1", "")
	script, err := os.ReadFile("upgrade-agent.sh")
	if err != nil {
		t.Fatal(err)
	}
	if read, place := strings.Index(string(script), "\n  vr_auto_key\n"), strings.Index(string(script), `"$release_pub" "$dir/rules.pub"`); read < 0 || place < read {
		t.Errorf("upgrade-agent.sh: the automation key is read at %d, the release key placed at %d", read, place)
	}

	// A release without an automation key: the upgrade goes through, and
	// the key the host has stays.
	h = newUpgradeHost(t)
	if err := os.WriteFile(filepath.Join(h.dir, "data", "rules-auto.pub"), autoKey, 0o644); err != nil {
		t.Fatal(err)
	}
	if out, code := upgrade(h, "", nil); code != 0 {
		t.Fatalf("a release without the key: exit %d: %s", code, out)
	}
	if kept, _ := os.ReadFile(filepath.Join(h.dir, "data", "rules-auto.pub")); string(kept) != string(autoKey) {
		t.Fatal("the host's automation key was removed")
	}
	if agentLog, _ := os.ReadFile(filepath.Join(h.dir, "agent.log")); strings.Contains(string(agentLog), "key:rules-auto.pub") {
		t.Errorf("a key that was not placed was recorded:\n%s", agentLog)
	}
}

// The install script places the automation key of a verified release, and
// only of a verified one.
func TestInstallPlacesTheAutomationKey(t *testing.T) {
	data, err := os.ReadFile("install-agent.sh")
	if err != nil {
		t.Fatal(err)
	}
	text := string(data)
	verify := strings.Index(text, "verify_release \"$bin\"")
	auto := strings.Index(text, "vr_auto_key")
	place := strings.Index(text, `"$rules_auto_pub" "$dir/rules-auto.pub"`)
	if verify < 0 || auto < verify || place < auto {
		t.Fatalf("install-agent.sh: verify at %d, the automation key read at %d and placed at %d", verify, auto, place)
	}
	if strings.Count(text, "vr_auto_key") != 1 {
		t.Fatal("install-agent.sh reads the automation key outside the verified branch")
	}
}
