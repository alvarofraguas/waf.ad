package frontdeploy

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// upgradeHost is a temporary directory that stands in for a host: installed
// front door and attach programs, stubs for the programs upgrade-frontdoor.sh
// calls, and an etc directory with an env file so the attach self-test reads
// a MAP value. A fake program is a shell script; the stub systemctl reports
// the services active only while the installed programs carry the word GOOD.
type upgradeHost struct {
	t       *testing.T
	dir     string
	fd, att string
	etc     string
	env     []string
}

const fakeProg = "#!/bin/sh\n# %s %s\nexit 0\n"

func newUpgradeHost(t *testing.T) *upgradeHost {
	t.Helper()
	h := &upgradeHost{t: t, dir: t.TempDir()}
	h.fd = filepath.Join(h.dir, "bin", "wea-frontdoor")
	h.att = filepath.Join(h.dir, "bin", "wea-attach")
	h.etc = filepath.Join(h.dir, "etc")
	stubs := filepath.Join(h.dir, "stubs")
	for _, d := range []string{filepath.Dir(h.fd), stubs, h.etc} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	stub := map[string]string{
		"uname":      "echo Linux\n",
		"id":         "echo 0\n",
		"sleep":      "exit 0\n",
		"install":    "for a; do src=\"${dst:-}\"; dst=\"$a\"; done\ncp \"$src\" \"$dst\" && chmod 0755 \"$dst\"\n",
		"journalctl": "exit 0\n",
		"systemctl": "echo \"$*\" >>\"$WEA_T_LOG\"\ncase \"$1\" in\n" +
			"  is-active) grep -q GOOD \"$WEA_T_FD\" 2>/dev/null && grep -q GOOD \"$WEA_T_AT\" 2>/dev/null ;;\n" +
			"  show) echo 4242 ;;\n" +
			"  list-units) echo \"wea-frontdoor@80.service loaded active running\" ;;\n" +
			"  restart) ;;\nesac\n",
	}
	for name, body := range stub {
		if err := os.WriteFile(filepath.Join(stubs, name), []byte("#!/bin/sh\n"+body), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	h.env = []string{
		"PATH=" + stubs + string(os.PathListSeparator) + os.Getenv("PATH"),
		"WEA_T_FD=" + h.fd,
		"WEA_T_AT=" + h.att,
		"WEA_T_LOG=" + filepath.Join(h.dir, "systemctl.log"),
	}
	h.writeProg(h.fd, "GOOD", "v1")
	h.writeProg(h.att, "GOOD", "v1")
	if err := os.WriteFile(filepath.Join(h.etc, "frontdoor.env"), []byte("MAP=80:18080\nPACK_HOST=test-host\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	return h
}

func (h *upgradeHost) writeProg(path, health, version string) string {
	h.t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		h.t.Fatal(err)
	}
	body := fmt.Sprintf(fakeProg, health, version)
	if err := os.WriteFile(path, []byte(body), 0o755); err != nil {
		h.t.Fatal(err)
	}
	sum := sha256.Sum256([]byte(body))
	return hex.EncodeToString(sum[:])
}

func (h *upgradeHost) buildFD(health, version string) (dir, sum string) {
	dir = filepath.Join(h.dir, "build-fd-"+version)
	return dir, h.writeProg(filepath.Join(dir, "frontdoor"), health, version)
}

func (h *upgradeHost) buildAT(health, version string) (dir, sum string) {
	dir = filepath.Join(h.dir, "build-at-"+version)
	return dir, h.writeProg(filepath.Join(dir, "attach"), health, version)
}

func (h *upgradeHost) upgrade(args ...string) (string, int) {
	h.t.Helper()
	all := append([]string{
		"upgrade-frontdoor.sh",
		"--target-frontdoor", h.fd,
		"--target-attach", h.att,
		"--etc", h.etc,
		"--settle", "1",
	}, args...)
	cmd := exec.Command(bash(h.t), all...)
	cmd.Env = append(os.Environ(), h.env...)
	out, err := cmd.CombinedOutput()
	if err == nil {
		return string(out), 0
	}
	if exit, ok := err.(*exec.ExitError); ok {
		return string(out), exit.ExitCode()
	}
	h.t.Fatalf("upgrade-frontdoor.sh: %v", err)
	return "", -1
}

func (h *upgradeHost) versionOf(path string) string {
	data, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	lines := strings.SplitN(string(data), "\n", 3)
	if len(lines) < 2 {
		return ""
	}
	fields := strings.Fields(lines[1])
	if len(fields) < 3 {
		return ""
	}
	return fields[2]
}

func (h *upgradeHost) expectFD(what, installed, prev string) {
	h.t.Helper()
	if got := h.versionOf(h.fd); got != installed {
		h.t.Errorf("%s: installed frontdoor is %q, want %q", what, got, installed)
	}
	if got := h.versionOf(h.fd + ".prev"); got != prev {
		h.t.Errorf("%s: kept frontdoor is %q, want %q", what, got, prev)
	}
}

func (h *upgradeHost) expectAT(what, installed, prev string) {
	h.t.Helper()
	if got := h.versionOf(h.att); got != installed {
		h.t.Errorf("%s: installed attach is %q, want %q", what, got, installed)
	}
	if got := h.versionOf(h.att + ".prev"); got != prev {
		h.t.Errorf("%s: kept attach is %q, want %q", what, got, prev)
	}
}

func cpFile(src, dst string) error {
	data, err := os.ReadFile(src)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
		return err
	}
	return os.WriteFile(dst, data, 0o755)
}

// buildBoth puts both programs in one directory and returns that directory
// and the two hashes.
func (h *upgradeHost) buildBoth(fdHealth, fdVer, atHealth, atVer string) (dir, fdSum, atSum string) {
	dir = filepath.Join(h.dir, "build-"+fdVer+"-"+atVer)
	fdSum = h.writeProg(filepath.Join(dir, "frontdoor"), fdHealth, fdVer)
	atSum = h.writeProg(filepath.Join(dir, "attach"), atHealth, atVer)
	return dir, fdSum, atSum
}

func TestUpgradeFrontdoorGoodUpgrade(t *testing.T) {
	h := newUpgradeHost(t)
	dir, fdSum, atSum := h.buildBoth("GOOD", "v2", "GOOD", "v2")

	out, code := h.upgrade("--sha256-frontdoor", fdSum, "--sha256-attach", atSum, "--bin", dir)
	if code != 0 {
		t.Fatalf("upgrade: exit %d: %s", code, out)
	}
	h.expectFD("upgrade", "v2", "v1")
	h.expectAT("upgrade", "v2", "v1")

	out, code = h.upgrade("--sha256-frontdoor", fdSum, "--sha256-attach", atSum, "--bin", dir)
	if code != 0 || !strings.Contains(out, "already") {
		t.Errorf("same program: exit %d: %s", code, out)
	}
}

func TestUpgradeFrontdoorWrongHash(t *testing.T) {
	h := newUpgradeHost(t)
	fdDir, _ := h.buildFD("GOOD", "v2")

	out, code := h.upgrade("--sha256-frontdoor", strings.Repeat("0", 64), "--bin", fdDir)
	if code != 1 {
		t.Fatalf("wrong hash: exit %d, want 1: %s", code, out)
	}
	h.expectFD("wrong hash", "v1", "")

	_, fdSum := h.buildFD("GOOD", "v2b")
	out, code = h.upgrade("--sha256-frontdoor", fdSum[:40], "--bin", fdDir)
	if code != 1 {
		t.Fatalf("short hash: exit %d, want 1: %s", code, out)
	}
	h.expectFD("short hash", "v1", "")
}

func TestUpgradeFrontdoorNoHash(t *testing.T) {
	h := newUpgradeHost(t)
	out, code := h.upgrade()
	if code == 0 {
		t.Fatalf("no hash should be refused: %s", out)
	}
}

func TestUpgradeFrontdoorFailedNewRollback(t *testing.T) {
	h := newUpgradeHost(t)
	fdDir, fdSum := h.buildFD("FAILS", "v2-bad")

	out, code := h.upgrade("--sha256-frontdoor", fdSum, "--bin", fdDir)
	if code != 3 || !strings.Contains(out, "running again") {
		t.Fatalf("failing program: exit %d, want 3: %s", code, out)
	}
	h.expectFD("failed upgrade", "v1", "")
}

func TestUpgradeFrontdoorRollbackFlag(t *testing.T) {
	h := newUpgradeHost(t)
	dir, fdSum, atSum := h.buildBoth("GOOD", "v2", "GOOD", "v2")

	out, code := h.upgrade("--sha256-frontdoor", fdSum, "--sha256-attach", atSum, "--bin", dir)
	if code != 0 {
		t.Fatalf("upgrade: exit %d: %s", code, out)
	}
	h.expectFD("upgrade", "v2", "v1")
	h.expectAT("upgrade", "v2", "v1")

	out, code = h.upgrade("--rollback")
	if code != 0 {
		t.Fatalf("rollback: exit %d: %s", code, out)
	}
	h.expectFD("rollback", "v1", "v2")
	h.expectAT("rollback", "v1", "v2")

	out, code = h.upgrade("--rollback")
	if code != 0 {
		t.Fatalf("second rollback: exit %d: %s", code, out)
	}
	h.expectFD("second rollback", "v2", "v1")
	h.expectAT("second rollback", "v2", "v1")
}

func TestUpgradeFrontdoorRollbackWithoutKept(t *testing.T) {
	h := newUpgradeHost(t)
	out, code := h.upgrade("--rollback")
	if code != 1 || !strings.Contains(out, "no upgrade kept") {
		t.Errorf("rollback with nothing kept: exit %d: %s", code, out)
	}
}

func TestUpgradeFrontdoorOnlyAttach(t *testing.T) {
	h := newUpgradeHost(t)
	atDir, atSum := h.buildAT("GOOD", "v2")
	out, code := h.upgrade("--sha256-attach", atSum, "--bin", atDir)
	if code != 0 {
		t.Fatalf("attach-only upgrade: exit %d: %s", code, out)
	}
	h.expectFD("attach-only", "v1", "")
	h.expectAT("attach-only", "v2", "v1")

	log, _ := os.ReadFile(filepath.Join(h.dir, "systemctl.log"))
	if strings.Contains(string(log), "restart wea-frontdoor") {
		t.Errorf("an attach-only upgrade restarted the front door:\n%s", log)
	}
}

func TestUpgradeFrontdoorOnlyFrontdoor(t *testing.T) {
	h := newUpgradeHost(t)
	fdDir, fdSum := h.buildFD("GOOD", "v2")
	out, code := h.upgrade("--sha256-frontdoor", fdSum, "--bin", fdDir)
	if code != 0 {
		t.Fatalf("frontdoor-only upgrade: exit %d: %s", code, out)
	}
	h.expectFD("frontdoor-only", "v2", "v1")
	h.expectAT("frontdoor-only", "v1", "")
}

func TestUpgradeFrontdoorNothingStaysUp(t *testing.T) {
	h := newUpgradeHost(t)
	h.writeProg(h.fd, "FAILS", "v1")
	h.writeProg(h.att, "FAILS", "v1")
	h.writeProg(h.fd+".prev", "FAILS", "v0")
	h.writeProg(h.att+".prev", "FAILS", "v0")

	fdDir, fdSum := h.buildFD("FAILS", "v2")
	out, code := h.upgrade("--sha256-frontdoor", fdSum, "--bin", fdDir)
	if code != 4 {
		t.Fatalf("nothing stays up: exit %d, want 4: %s", code, out)
	}
}

func TestUpgradeFrontdoorUpperCaseHash(t *testing.T) {
	h := newUpgradeHost(t)
	fdDir, fdSum := h.buildFD("GOOD", "v2")
	out, code := h.upgrade("--sha256-frontdoor", strings.ToUpper(fdSum), "--bin", fdDir)
	if code != 0 {
		t.Fatalf("upper-case hash: exit %d: %s", code, out)
	}
	h.expectFD("upper-case hash", "v2", "v1")
}

func TestUpgradeFrontdoorScriptParses(t *testing.T) {
	sh := bash(t)
	cmd := exec.Command(sh, "-n", "upgrade-frontdoor.sh")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Errorf("bash -n upgrade-frontdoor.sh: %s", out)
	}
}

// withAgent puts a stand-in for the installed agent on the fixture host: it
// logs its arguments. The record exists, as on a host where the agent ran.
func (h *upgradeHost) withAgent() (args []string, log string) {
	h.t.Helper()
	log = filepath.Join(h.dir, "agent.log")
	agentDir := filepath.Join(h.dir, "agent-state")
	if err := os.MkdirAll(agentDir, 0o755); err != nil {
		h.t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(agentDir, "integrity.json"), []byte("{}"), 0o600); err != nil {
		h.t.Fatal(err)
	}
	cfg := filepath.Join(h.dir, "agent.json")
	if err := os.WriteFile(cfg, []byte("{}"), 0o600); err != nil {
		h.t.Fatal(err)
	}
	bin := filepath.Join(h.dir, "bin", "wea-agent")
	if err := os.WriteFile(bin, []byte("#!/bin/sh\necho \"$*\" >>"+log+"\n"), 0o755); err != nil {
		h.t.Fatal(err)
	}
	return []string{"--agent-bin", bin, "--agent-dir", agentDir, "--agent-config", cfg}, log
}

func readLog(t *testing.T, path string) string {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil && !os.IsNotExist(err) {
		t.Fatal(err)
	}
	return string(data)
}

// After upgrade-frontdoor.sh the integrity record holds the two programs as
// they are now: the script records the programs it replaced, and only
// those, so the agent reports no drift for the upgrade.
func TestUpgradeFrontdoorRecordsIntegrity(t *testing.T) {
	h := newUpgradeHost(t)
	agentArgs, log := h.withAgent()
	dir, fdSum, atSum := h.buildBoth("GOOD", "v2", "GOOD", "v2")
	out, code := h.upgrade(append(agentArgs, "--sha256-frontdoor", fdSum, "--sha256-attach", atSum, "--bin", dir)...)
	if code != 0 {
		t.Fatalf("upgrade: exit %d: %s", code, out)
	}
	want := "integrity -dir " + filepath.Join(h.dir, "agent-state") + " -config " + filepath.Join(h.dir, "agent.json") + " -accept -only binary:frontdoor,binary:attach"
	if got := readLog(t, log); !strings.Contains(got, want) {
		t.Fatalf("the record was not updated for both programs:\n%s\n%s", got, out)
	}

	// Only attach changes: only attach is recorded.
	os.Remove(log)
	atDir, atSum3 := h.buildAT("GOOD", "v3")
	if out, code := h.upgrade(append(agentArgs, "--sha256-attach", atSum3, "--bin", atDir)...); code != 0 {
		t.Fatalf("attach upgrade: exit %d: %s", code, out)
	}
	if got := readLog(t, log); !strings.Contains(got, "-accept -only binary:attach\n") {
		t.Fatalf("attach only:\n%s", got)
	}

	// --rollback swaps both back and records them.
	os.Remove(log)
	if out, code := h.upgrade(append(agentArgs, "--rollback")...); code != 0 {
		t.Fatalf("rollback: exit %d: %s", code, out)
	}
	if got := readLog(t, log); !strings.Contains(got, "-accept -only binary:frontdoor,binary:attach") {
		t.Fatalf("rollback:\n%s", got)
	}

	// The record follows the programs. A failed upgrade records the new
	// programs when they go in, before the check, and the previous ones
	// when they come back: the agent never sees programs the record does
	// not hold.
	os.Remove(log)
	bad, badFd, badAt := h.buildBoth("BAD", "v4", "GOOD", "v4")
	if out, code := h.upgrade(append(agentArgs, "--sha256-frontdoor", badFd, "--sha256-attach", badAt, "--bin", bad)...); code != 3 {
		t.Fatalf("failed upgrade: exit %d: %s", code, out)
	}
	if got := readLog(t, log); strings.Count(got, "-accept -only binary:frontdoor,binary:attach") != 2 {
		t.Fatalf("a failed upgrade records the programs twice, in and back:\n%s", got)
	}
}

// After a package upgrade the new programs are already in place, so
// the hashes match and the script used to stop there: the services kept
// running the old programs. --restart restarts and checks them.
func TestUpgradeFrontdoorRestartWhenAlreadyInPlace(t *testing.T) {
	h := newUpgradeHost(t)
	dir, fdSum, atSum := h.buildBoth("GOOD", "v1", "GOOD", "v1")
	logPath := filepath.Join(h.dir, "systemctl.log")
	out, code := h.upgrade("--sha256-frontdoor", fdSum, "--sha256-attach", atSum, "--bin", dir)
	if code != 0 || strings.Contains(readLog(t, logPath), "restart") {
		t.Fatalf("without --restart nothing restarts: exit %d: %s\n%s", code, out, readLog(t, logPath))
	}
	out, code = h.upgrade("--restart", "--sha256-frontdoor", fdSum, "--sha256-attach", atSum, "--bin", dir)
	if code != 0 {
		t.Fatalf("--restart: exit %d: %s", code, out)
	}
	got := readLog(t, logPath)
	fd, at := strings.Index(got, "restart wea-frontdoor@80.service"), strings.Index(got, "restart wea-attach.service")
	if fd < 0 || at < fd || !strings.Contains(got, "is-active") {
		t.Fatalf("--restart did not restart the front doors, then the supervisor, and check:\n%s", got)
	}
	// Unhealthy after the restart: exit 4, nothing to roll back to.
	h.writeProg(h.fd, "BAD", "v1")
	badSum := h.writeProg(filepath.Join(dir, "frontdoor"), "BAD", "v1")
	if out, code := h.upgrade("--restart", "--sha256-frontdoor", badSum, "--bin", dir); code != 4 {
		t.Fatalf("unhealthy after --restart: exit %d: %s", code, out)
	}
}
