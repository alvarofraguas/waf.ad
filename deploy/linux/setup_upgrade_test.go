package frontdeploy

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// S-74: "setup.sh --upgrade" records in the agent's integrity record what
// the upgrade put in place, the programs and unit files that are now the
// release's, and nothing else: a file that differs from the release stays
// drift for the agent to report.
func TestSetupUpgradeRecordsOnlyWhatItReplaced(t *testing.T) {
	sh := bash(t)
	dir := t.TempDir()
	here, root, bin := filepath.Join(dir, "deploy"), filepath.Join(dir, "root"), filepath.Join(dir, "bundle")
	write := func(path, body string, mode os.FileMode) {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(body), mode); err != nil {
			t.Fatal(err)
		}
	}
	setup, err := os.ReadFile("setup.sh")
	if err != nil {
		t.Fatal(err)
	}
	write(filepath.Join(here, "setup.sh"), string(setup), 0o755)
	// The agent's own upgrade script is tested with the agent's scripts.
	write(filepath.Join(here, "agent", "upgrade-agent.sh"), "#!/bin/sh\nexit 0\n", 0o755)

	agentLog := filepath.Join(dir, "agent.log")
	agent := "#!/bin/sh\necho \"$*\" >>\"" + agentLog + "\"\nexit 0\n"
	write(filepath.Join(bin, "agent"), agent, 0o755)
	write(filepath.Join(bin, "frontdoor"), "#!/bin/sh\n# the release's\n", 0o755)
	write(filepath.Join(bin, "attach"), "#!/bin/sh\n# the release's\n", 0o755)
	write(filepath.Join(root, "usr/local/bin/wea-agent"), agent, 0o755)
	// Not the release's front door: it is not this upgrade's to record.
	write(filepath.Join(root, "usr/local/bin/wea-frontdoor"), "#!/bin/sh\n# another\n", 0o755)
	write(filepath.Join(root, "etc/wea-agent/agent.json"), "{}\n", 0o644)
	write(filepath.Join(root, "var/lib/wea-agent/integrity.json"), "{}\n", 0o644)
	// One unit is the release's, one was changed on the host.
	write(filepath.Join(here, "agent", "wea-agent.service"), "[Unit]\nDescription=agent\n", 0o644)
	write(filepath.Join(here, "agent", "wea-notify.service"), "[Unit]\nDescription=notifier\n", 0o644)
	write(filepath.Join(root, "etc/systemd/system/wea-agent.service"), "[Unit]\nDescription=agent\n", 0o644)
	write(filepath.Join(root, "etc/systemd/system/wea-notify.service"), "[Unit]\nDescription=changed\n", 0o644)
	write(filepath.Join(dir, "stubs", "id"), "#!/bin/sh\necho 0\n", 0o755)

	upgrade := func() string {
		t.Helper()
		cmd := exec.Command(sh, filepath.Join(here, "setup.sh"), "--upgrade", "--bin", bin, "--unverified")
		cmd.Env = append(os.Environ(), "WEA_INSTALL_ROOT="+root,
			"PATH="+filepath.Join(dir, "stubs")+string(os.PathListSeparator)+os.Getenv("PATH"))
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("setup.sh --upgrade: %v\n%s", err, out)
		}
		logged, _ := os.ReadFile(agentLog)
		return string(logged)
	}
	logged := upgrade()
	want := "integrity -dir " + filepath.Join(root, "var/lib/wea-agent") + " -config " + filepath.Join(root, "etc/wea-agent/agent.json") +
		" -accept -only binary:agent,unit:wea-agent.service\n"
	if !strings.Contains(logged, want) {
		t.Errorf("want the agent called with %q; it was called with:\n%s", want, logged)
	}
	for _, line := range strings.Split(logged, "\n") {
		if strings.HasSuffix(line, "-accept") {
			t.Errorf("the whole record was accepted: %s", line)
		}
	}

	// A host whose agent has not written a record yet: nothing to update.
	os.Remove(filepath.Join(root, "var/lib/wea-agent/integrity.json"))
	os.Remove(agentLog)
	if logged := upgrade(); strings.Contains(logged, "-accept") {
		t.Errorf("with no record the agent was asked to accept:\n%s", logged)
	}
}
