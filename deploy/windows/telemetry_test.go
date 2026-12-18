package windowsdeploy

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"web-edge-agent/internal/pack"
)

// fixtureKey stands for the key file of a release. The scripts copy it and
// never read it, so any bytes do.
const fixtureKey = "a fixture, not a key\n"

// The key telemetry is sealed to is taken from a release only when the
// signed manifest lists it by its name for Windows.
func TestWindowsTelemetryKeyMustBeListed(t *testing.T) {
	dir := t.TempDir()
	bin := filepath.Join(dir, "windows-amd64")
	os.MkdirAll(bin, 0o755)
	manifest := filepath.Join(dir, "SHA256SUMS")
	snippet := fmt.Sprintf("'KEY [' + (Get-WeaTelemetryKey '%s' '%s') + ']'", manifest, bin)
	env := "WEA_T_LOG=" + filepath.Join(dir, "icacls.log")
	sum := fmt.Sprintf("%x", sha256.Sum256([]byte(fixtureKey)))

	// A release without the file and without the line has no key, and
	// neither has one that lists it for another system or beside the
	// manifest only.
	for name, lines := range map[string]string{"nothing listed": "", "another system": sum + "  linux-amd64/telemetry.pub\n", "beside the manifest": sum + "  telemetry.pub\n"} {
		os.WriteFile(manifest, []byte(strings.Repeat("0", 64)+"  windows-amd64/agent.exe\n"+lines), 0o644)
		if out, ok := harness(t, snippet, env); !ok || !strings.Contains(out, "KEY []") {
			t.Fatalf("a release without the file, %s:\n%s", name, out)
		}
	}
	// A manifest that lists the key ships it: without the file the release
	// is not whole.
	os.WriteFile(manifest, []byte(sum+"  windows-amd64/telemetry.pub\n"), 0o644)
	if out, ok := harness(t, snippet, env); ok || !strings.Contains(out, "lists windows-amd64/telemetry.pub") || !strings.Contains(out, "The release is not whole. Nothing was changed") {
		t.Fatalf("listed and no file in the bundle:\n%s", out)
	}
	key := filepath.Join(bin, "telemetry.pub")
	os.WriteFile(key, []byte(fixtureKey), 0o644)
	if out, ok := harness(t, snippet, env); !ok || !strings.Contains(out, "KEY ["+key+"]") {
		t.Fatalf("a listed key was not taken:\n%s", out)
	}
	for name, lines := range map[string]string{
		"not listed":                "",
		"listed with other content": strings.Repeat("0", 64) + "  windows-amd64/telemetry.pub\n",
		"listed under another name": sum + "  windows-amd64/other.pub\n",
		"listed for another system": sum + "  linux-amd64/telemetry.pub\n",
		"listed in another case":    strings.ToUpper(sum) + "  windows-amd64/telemetry.pub\n",
	} {
		os.WriteFile(manifest, []byte(lines), 0o644)
		if out, ok := harness(t, snippet, env); ok || !strings.Contains(out, "is not in") || !strings.Contains(out, "Nothing was changed") {
			t.Errorf("%s: the key was taken:\n%s", name, out)
		}
	}
}

var standInOnce struct {
	sync.Once
	path string
	err  error
}

// standIn puts a program at path that prints lines and exits 0: a real
// program of this system, as "agent.exe" is one, because a script with that
// name is no program on Windows and PowerShell cannot start it.
func standIn(t *testing.T, path string, lines ...string) {
	t.Helper()
	standInOnce.Do(func() {
		dir, err := os.MkdirTemp("", "wea-standin")
		if err != nil {
			standInOnce.err = err
			return
		}
		src := filepath.Join(dir, "main.go")
		code := "package main\n\nimport \"os\"\n\nfunc main() {\n\tself, _ := os.Executable()\n\tdata, err := os.ReadFile(self + \".lines\")\n\tif err != nil {\n\t\tos.Exit(3)\n\t}\n\tos.Stdout.Write(data)\n}\n"
		if standInOnce.err = os.WriteFile(src, []byte(code), 0o600); standInOnce.err != nil {
			return
		}
		standInOnce.path = filepath.Join(dir, "standin.exe")
		if out, err := exec.Command("go", "build", "-o", standInOnce.path, src).CombinedOutput(); err != nil {
			standInOnce.err = fmt.Errorf("go build: %v: %s", err, out)
		}
	})
	if standInOnce.err != nil {
		t.Fatal(standInOnce.err)
	}
	program, err := os.ReadFile(standInOnce.path)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, program, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path+".lines", []byte(strings.Join(lines, "\n")+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
}

// After "status" the scripts say so when the level in force is 2: what is
// sent and how to turn it off. At another level they say nothing more.
func TestWindowsSaysWhenTelemetryIsOn(t *testing.T) {
	for status, notice := range map[string]bool{
		"telemetry: 2 (shapes and a daily usage record are sent, sealed)": true,
		"telemetry: 1 (shapes are kept on this host; nothing is sent)":    false,
		"telemetry: 0 (nothing is recorded and nothing is sent)":          false,
		"cases held: 2": false,
	} {
		dir := t.TempDir()
		agent := filepath.Join(dir, "agent.exe")
		standIn(t, agent, "agent: fixture", status)
		out, ok := harness(t, fmt.Sprintf("Show-WeaAgentStatus '%s' '%s'", agent, dir), "WEA_T_LOG="+filepath.Join(dir, "icacls.log"))
		if !ok || !strings.Contains(out, status) {
			t.Fatalf("%s:\n%s", status, out)
		}
		for _, want := range []string{"telemetry is on (level 2)", "begins 24 hours after", "sealed", "one of four ranges", "whether a rules update is in force", "only its punctuation and words of a fixed public",
			"& '" + agent + "' misses -dir '" + dir + "'", "' settings -dir '" + dir + "' telemetry 1", "' settings -dir '" + dir + "' telemetry 0"} {
			if strings.Contains(out, want) != notice {
				t.Errorf("%s: %q in the output is %v:\n%s", status, want, !notice, out)
			}
		}
	}
	// Where the pack pins the host settings, the setting of the pack is
	// named and the command that changes nothing there is not.
	dir := t.TempDir()
	agent := filepath.Join(dir, "agent.exe")
	standIn(t, agent, "telemetry: 2 (shapes and a daily usage record are sent, sealed)", "telemetry off: the pack in force pins the host settings (host-settings 0)")
	out, ok := harness(t, fmt.Sprintf("Show-WeaAgentStatus '%s' '%s'", agent, dir), "WEA_T_LOG="+filepath.Join(dir, "icacls.log"))
	if !ok || !strings.Contains(out, "in the thresholds of the pack") || !strings.Contains(out, "' misses -dir '") || strings.Contains(out, "' settings -dir '") {
		t.Errorf("with the host settings pinned:\n%s", out)
	}
	for _, name := range []string{filepath.Join("agent", "install-agent.ps1"), filepath.Join("agent", "upgrade-agent.ps1")} {
		if text := code(read(t, name)); !strings.Contains(text, "Show-WeaAgentStatus $agentExe $DataDir\n") || strings.Contains(text, "& $agentExe status -dir $DataDir\n") {
			t.Errorf("%s does not print the status through Show-WeaAgentStatus", name)
		}
	}
}

// The status the scripts print is the agent's own, whole: with the real
// program it carries the line that says whether automated rules updates
// are taken on this host.
func TestWindowsStatusCarriesTheAutomationKeyLine(t *testing.T) {
	dir := t.TempDir()
	agent := filepath.Join(t.TempDir(), "agent.exe")
	if out, err := exec.Command("go", "build", "-o", agent, "web-edge-agent/cmd/agent").CombinedOutput(); err != nil {
		t.Fatalf("go build agent: %v: %s", err, out)
	}
	status := func() string {
		out, ok := harness(t, fmt.Sprintf("Show-WeaAgentStatus '%s' '%s'", agent, dir), "WEA_T_LOG="+filepath.Join(dir, "icacls.log"))
		if !ok {
			t.Fatalf("status:\n%s", out)
		}
		return out
	}
	if out := status(); !strings.Contains(out, "automation key: none (rules-auto.pub is not there): no automated rules update is taken") {
		t.Errorf("without the key:\n%s", out)
	}
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "rules-auto.pub"), pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}), 0o644); err != nil {
		t.Fatal(err)
	}
	if out := status(); !strings.Contains(out, "automation key: present") {
		t.Errorf("with the key:\n%s", out)
	}
}

// The installer places the key only as Get-WeaTelemetryKey returned it,
// after the release was verified.
func TestWindowsInstallerPlacesTheTelemetryKey(t *testing.T) {
	text := code(read(t, filepath.Join("agent", "install-agent.ps1")))
	verify := strings.Index(text, "Invoke-WeaReleaseVerify")
	take := strings.Index(text, "$telemetryPub = Get-WeaTelemetryKey $Manifest $BinDir")
	place := strings.Index(text, "if ($telemetryPub -ne '') { Copy-Item -LiteralPath $telemetryPub -Destination (Join-Path $DataDir 'telemetry.pub') -Force }")
	if verify < 0 || take < verify || place < take {
		t.Fatal("install-agent.ps1 does not place the key after the manifest listed it")
	}
	if strings.Count(text, "'telemetry.pub'") != 1 {
		t.Fatal("install-agent.ps1 writes the key from somewhere else too")
	}
}

// upgrade-agent.ps1 run whole on a signed release: the key is placed and
// recorded, and a key the manifest does not list stops the upgrade.
func TestWindowsUpgradePlacesTheTelemetryKey(t *testing.T) {
	outside := filepath.Join(t.TempDir(), "packsign.exe")
	release := func(t *testing.T, listKey, auto bool) (h *upgradeHost, args, signed string) {
		h = newUpgradeHost(t, filepath.Join("agent", "upgrade-agent.ps1"))
		if _, err := os.Stat(outside); err != nil {
			if out, err := exec.Command("go", "build", "-o", outside, "web-edge-agent/cmd/packsign").CombinedOutput(); err != nil {
				t.Fatalf("go build packsign: %v: %s", err, out)
			}
		}
		h.program(filepath.Join(h.install, "agent.exe"), "GOOD", "v1")
		root := filepath.Join(h.dir, "release")
		bin := filepath.Join(root, "windows-amd64")
		lines := h.program(filepath.Join(bin, "agent.exe"), "GOOD", "v2") + "  windows-amd64/agent.exe\n"
		h.write(filepath.Join(bin, "telemetry.pub"), fixtureKey)
		if listKey {
			lines += fmt.Sprintf("%x  windows-amd64/telemetry.pub\n", sha256.Sum256([]byte(fixtureKey)))
		}
		if auto {
			h.write(filepath.Join(root, "rules-auto.pub"), fixtureKey)
			lines += fmt.Sprintf("%x  rules-auto.pub\n", sha256.Sum256([]byte(fixtureKey)))
		}
		h.write(filepath.Join(root, "SHA256SUMS"), lines)
		pub, key, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		h.write(filepath.Join(root, "SHA256SUMS.sig"), string(ed25519.Sign(key, pack.ManifestMessage([]byte(lines)))))
		der, err := x509.MarshalPKIXPublicKey(pub)
		if err != nil {
			t.Fatal(err)
		}
		text := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})
		h.write(filepath.Join(root, "release.pub"), string(text))
		h.write(filepath.Join(h.dir, "data", "integrity.json"), "{}\n")
		args = fmt.Sprintf("-DataDir '%s' -SettleSeconds 1 -BinDir '%s' -Manifest '%s' -ReleasePub '%s' -ReleasePubSha256 %x -Packsign '%s'",
			filepath.Join(h.dir, "data"), bin, filepath.Join(root, "SHA256SUMS"), filepath.Join(root, "release.pub"), sha256.Sum256(text), outside)
		return h, args, "WEA_T_SIGNED=" + filepath.Join(bin, "agent.exe") + "=Valid/AB12"
	}
	placed := func(h *upgradeHost) string {
		data, _ := os.ReadFile(filepath.Join(h.dir, "data", "telemetry.pub"))
		return string(data)
	}

	h, args, signed := release(t, true, false)
	out, code := h.run(args, signed)
	if code != 0 || h.version("agent.exe") != "v2" {
		t.Fatalf("upgrade: exit %d, installed %q\n%s", code, h.version("agent.exe"), out)
	}
	if placed(h) != fixtureKey {
		t.Fatalf("the key was not placed: %q\n%s", placed(h), out)
	}
	if log := h.log("programs.log"); !strings.Contains(log, "-accept -only key:telemetry.pub\n") || strings.Contains(log, "-accept\n") {
		t.Fatalf("the key was not recorded alone:\n%s", log)
	}

	// The upgrade names each key it placed, and none it left as it was.
	data := filepath.Join(h.dir, "data")
	for _, want := range []string{
		"placed the release key, which rules updates are verified with: " + filepath.Join(data, "rules.pub"),
		"placed the key telemetry is sealed to: " + filepath.Join(data, "telemetry.pub"),
	} {
		if !strings.Contains(out, want) {
			t.Errorf("the upgrade does not say %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "automation key") {
		t.Errorf("a release without an automation key is said to place one:\n%s", out)
	}
	// The same program again, on a host whose telemetry key is another:
	// the key is replaced and recorded, and the upgrade does not say that
	// nothing was changed. The release key is the host's already.
	h.write(filepath.Join(data, "telemetry.pub"), "another key\n")
	os.Remove(filepath.Join(h.dir, "programs.log"))
	out, code = h.run(args, signed)
	if code != 0 || placed(h) != fixtureKey {
		t.Fatalf("the same program with another key on the host: exit %d, key %q\n%s", code, placed(h), out)
	}
	if !strings.Contains(out, "replaced the key telemetry is sealed to: "+filepath.Join(data, "telemetry.pub")) || strings.Contains(out, "Nothing was changed") || strings.Contains(out, "the release key") {
		t.Errorf("the same program with another key on the host:\n%s", out)
	}
	if log := h.log("programs.log"); !strings.Contains(log, "-accept -only key:telemetry.pub\n") || strings.Contains(log, "binary:agent") {
		t.Errorf("the key that was replaced is not recorded alone:\n%s", log)
	}
	// And with nothing to place it says so.
	if out, code = h.run(args, signed); code != 0 || !strings.Contains(out, "Nothing was changed") {
		t.Errorf("the same release again: exit %d\n%s", code, out)
	}

	// A release with an automation key: it is placed, recorded and named.
	h, args, signed = release(t, true, true)
	data = filepath.Join(h.dir, "data")
	out, code = h.run(args, signed)
	if code != 0 || !strings.Contains(out, "placed the automation key, which automated rules updates are verified with: "+filepath.Join(data, "rules-auto.pub")) {
		t.Errorf("a release with an automation key: exit %d\n%s", code, out)
	}
	if key, _ := os.ReadFile(filepath.Join(data, "rules-auto.pub")); string(key) != fixtureKey {
		t.Errorf("the automation key on the host is %q", key)
	}
	if log := h.log("programs.log"); !strings.Contains(log, "-accept -only key:rules-auto.pub\n") {
		t.Errorf("the automation key is not recorded:\n%s", log)
	}

	h, args, signed = release(t, false, false)
	out, code = h.run(args, signed)
	if code != 1 || !strings.Contains(out, "is not in") || !strings.Contains(out, "Nothing was changed") {
		t.Fatalf("a key that is not listed: exit %d\n%s", code, out)
	}
	if placed(h) != "" || h.version("agent.exe") != "v1" {
		t.Fatalf("a refused upgrade changed the host: key %q, installed %q", placed(h), h.version("agent.exe"))
	}
	if _, err := os.Stat(filepath.Join(h.dir, "data", "rules.pub")); err == nil {
		t.Fatal("a refused upgrade placed the rules key")
	}
}
