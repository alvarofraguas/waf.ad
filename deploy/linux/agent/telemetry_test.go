package agentdeploy

import (
	"crypto/ed25519"
	"crypto/rand"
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

var packsignBuilt struct {
	once sync.Once
	path string
	err  error
}

// packsignOutside is a packsign built for the test in a directory of its
// own: one that does not come from the bundle being verified.
func packsignOutside(t *testing.T) string {
	t.Helper()
	packsignBuilt.once.Do(func() {
		dir, err := os.MkdirTemp("", "wea-packsign")
		if err != nil {
			packsignBuilt.err = err
			return
		}
		packsignBuilt.path = filepath.Join(dir, "packsign")
		out, err := exec.Command("go", "build", "-o", packsignBuilt.path, "web-edge-agent/cmd/packsign").CombinedOutput()
		if err != nil {
			packsignBuilt.err = fmt.Errorf("go build packsign: %v: %s", err, out)
		}
	})
	if packsignBuilt.err != nil {
		t.Fatal(packsignBuilt.err)
	}
	return packsignBuilt.path
}

// fixtureKey stands for the key file of a release. The scripts copy it and
// never read it, so any bytes do.
const fixtureKey = "a fixture, not a key\n"

// signedRelease makes a release of the fake agent in the host's directory,
// signed with a key made for this test: the bundle, SHA256SUMS and its
// signature, and the release public key. extra are files beside the agent;
// listed says under which name the manifest lists each ("" lists none).
// It returns the arguments that make upgrade-agent.sh verify it.
func (h *upgradeHost) signedRelease(version string, extra, listed map[string]string) []string {
	h.t.Helper()
	root := filepath.Join(h.dir, "release-"+version)
	bin := filepath.Join(root, "linux-amd64")
	sum := h.write(filepath.Join(bin, "agent"), "GOOD", version, 0)
	lines := fmt.Sprintf("%s  linux-amd64/agent\n", sum)
	for name, body := range extra {
		if err := os.WriteFile(filepath.Join(bin, name), []byte(body), 0o644); err != nil {
			h.t.Fatal(err)
		}
	}
	for name, body := range listed {
		lines += fmt.Sprintf("%x  %s\n", sha256Of(body), name)
	}
	manifest := filepath.Join(root, "SHA256SUMS")
	if err := os.WriteFile(manifest, []byte(lines), 0o644); err != nil {
		h.t.Fatal(err)
	}
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		h.t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "SHA256SUMS.sig"), ed25519.Sign(key, pack.ManifestMessage([]byte(lines))), 0o644); err != nil {
		h.t.Fatal(err)
	}
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		h.t.Fatal(err)
	}
	text := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})
	pubFile := filepath.Join(root, "release.pub")
	if err := os.WriteFile(pubFile, text, 0o644); err != nil {
		h.t.Fatal(err)
	}
	return []string{"--bin", bin, "--manifest", manifest, "--release-pub", pubFile,
		"--release-pub-sha256", fmt.Sprintf("%x", sha256Of(string(text))), "--packsign", packsignOutside(h.t)}
}

func (h *upgradeHost) data(name string) string {
	data, _ := os.ReadFile(filepath.Join(h.dir, "data", name))
	return string(data)
}

func (h *upgradeHost) agentLog() string {
	data, _ := os.ReadFile(filepath.Join(h.dir, "agent.log"))
	return string(data)
}

// The key telemetry is sealed to reaches a host from a verified release and
// from nowhere else: the manifest must list it by its name, and the upgrade
// records it in the integrity record when it placed it.
func TestUpgradePlacesTheTelemetryKeyFromAVerifiedRelease(t *testing.T) {
	bash(t)
	key := map[string]string{"telemetry.pub": fixtureKey}

	h := newUpgradeHost(t)
	if err := os.WriteFile(filepath.Join(h.dir, "data", "integrity.json"), []byte("{}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	out, code := h.upgrade(h.signedRelease("v2", key, map[string]string{"linux-amd64/telemetry.pub": fixtureKey})...)
	if code != 0 {
		t.Fatalf("upgrade: exit %d: %s", code, out)
	}
	if h.data("telemetry.pub") != fixtureKey {
		t.Fatalf("the key was not placed: %q", h.data("telemetry.pub"))
	}
	if !strings.Contains(h.agentLog(), "-accept -only key:telemetry.pub\n") {
		t.Fatalf("the key was not recorded:\n%s", h.agentLog())
	}
	// The same key again is not placed again, and nothing is recorded for it.
	os.Remove(filepath.Join(h.dir, "agent.log"))
	if out, code := h.upgrade(h.signedRelease("v3", key, map[string]string{"linux-amd64/telemetry.pub": fixtureKey})...); code != 0 {
		t.Fatalf("second upgrade: exit %d: %s", code, out)
	}
	if strings.Contains(h.agentLog(), "key:telemetry.pub") {
		t.Fatalf("an unchanged key was recorded again:\n%s", h.agentLog())
	}

	// A key file the manifest does not list by that name stops the upgrade
	// before anything changes.
	for name, listed := range map[string]map[string]string{
		"not listed":                nil,
		"listed with other content": {"linux-amd64/telemetry.pub": "other bytes\n"},
		"listed under another name": {"linux-amd64/other.pub": fixtureKey},
		"listed for another system": {"windows-amd64/telemetry.pub": fixtureKey},
	} {
		h := newUpgradeHost(t)
		out, code := h.upgrade(h.signedRelease("v2", key, listed)...)
		if code == 0 || !strings.Contains(out, "telemetry.pub is not in") || !strings.Contains(out, "Nothing was changed") {
			t.Errorf("%s: exit %d: %s", name, code, out)
		}
		if h.data("telemetry.pub") != "" || h.data("rules.pub") != "" {
			t.Errorf("%s: a key was placed", name)
		}
		h.expect(name, "v1", "")
	}

	// A manifest that lists the key for this build ships it: without the
	// file the release is not whole, and the upgrade stops before it places
	// any key or changes the program.
	h = newUpgradeHost(t)
	out, code = h.upgrade(h.signedRelease("v2", nil, map[string]string{"linux-amd64/telemetry.pub": fixtureKey})...)
	if code == 0 || !strings.Contains(out, "lists linux-amd64/telemetry.pub") || !strings.Contains(out, "The release is not whole. Nothing was changed") {
		t.Fatalf("listed and not shipped: exit %d: %s", code, out)
	}
	if h.data("telemetry.pub") != "" || h.data("rules.pub") != "" {
		t.Fatal("listed and not shipped: a key was placed")
	}
	h.expect("listed and not shipped", "v1", "")
	// Listed for another build or another system only, it is not a file of
	// this bundle: the release has no key for this host and places none.
	for name, line := range map[string]string{"another build": "linux-arm64/telemetry.pub", "another system": "windows-amd64/telemetry.pub", "beside the manifest": "telemetry.pub"} {
		h = newUpgradeHost(t)
		if out, code := h.upgrade(h.signedRelease("v2", nil, map[string]string{line: fixtureKey})...); code != 0 || h.data("telemetry.pub") != "" {
			t.Fatalf("listed for %s: exit %d, key %q: %s", name, code, h.data("telemetry.pub"), out)
		}
	}

	// A release without the file places none, and so does an upgrade that
	// no manifest vouches for, even with the file beside the program.
	h = newUpgradeHost(t)
	if out, code := h.upgrade(h.signedRelease("v2", nil, nil)...); code != 0 || h.data("telemetry.pub") != "" {
		t.Fatalf("a release without the key: exit %d, key %q: %s", code, h.data("telemetry.pub"), out)
	}
	h = newUpgradeHost(t)
	v2, sum2 := h.build("GOOD", "v2", 0)
	if err := os.WriteFile(filepath.Join(v2, "telemetry.pub"), []byte(fixtureKey), 0o644); err != nil {
		t.Fatal(err)
	}
	if out, code := h.upgrade("--sha256", sum2, "--bin", v2); code != 0 || h.data("telemetry.pub") != "" {
		t.Fatalf("an upgrade by hash: exit %d, key %q: %s", code, h.data("telemetry.pub"), out)
	}
}

// After an upgrade the script says so when the level in force is 2: what is
// sent and how to turn it off. At another level it says nothing more.
func TestUpgradeSaysWhenTelemetryIsOn(t *testing.T) {
	bash(t)
	for status, notice := range map[string]bool{
		"telemetry: 2 (shapes and a daily usage record are sent, sealed)": true,
		"telemetry: 1 (shapes are kept on this host; nothing is sent)":    false,
		"telemetry: 0 (nothing is recorded and nothing is sent)":          false,
		"cases held: 2": false,
	} {
		h := newUpgradeHost(t)
		h.env = append(h.env, "WEA_T_STATUS=agent: fixture\n"+status)
		v2, sum2 := h.build("GOOD", "v2", 0)
		out, code := h.upgrade("--sha256", sum2, "--bin", v2)
		if code != 0 || !strings.Contains(out, status) {
			t.Fatalf("%s: exit %d: %s", status, code, out)
		}
		dir := filepath.Join(h.dir, "data")
		for _, want := range []string{"telemetry is on (level 2)", "begins 24 hours after", "sealed", "one of four ranges", "whether a rules update is in force", "only its punctuation and words of a fixed public",
			h.target + " misses -dir " + dir, h.target + " settings -dir " + dir + " telemetry 1", h.target + " settings -dir " + dir + " telemetry 0"} {
			if strings.Contains(out, want) != notice {
				t.Errorf("%s: %q in the output is %v:\n%s", status, want, !notice, out)
			}
		}
	}
}

// On a host whose pack pins the host settings, the notice names the setting
// of the pack: the settings command changes nothing there.
func TestUpgradeNamesThePackWhereSettingsArePinned(t *testing.T) {
	h := newUpgradeHost(t)
	h.env = append(h.env, "WEA_T_STATUS=agent: fixture\ntelemetry: 2 (shapes and a daily usage record are sent, sealed)\ntelemetry off: the pack in force pins the host settings (host-settings 0)")
	v2, sum2 := h.build("GOOD", "v2", 0)
	out, code := h.upgrade("--sha256", sum2, "--bin", v2)
	if code != 0 {
		t.Fatalf("exit %d: %s", code, out)
	}
	dir := filepath.Join(h.dir, "data")
	for want, there := range map[string]bool{
		"telemetry is on (level 2)":              true,
		`"telemetry"`:                            true,
		"in the thresholds of the pack":          true,
		h.target + " misses -dir " + dir:         true,
		" settings -dir " + dir + " telemetry 0": false,
		" settings -dir " + dir + " telemetry 1": false,
	} {
		if strings.Contains(out, want) != there {
			t.Errorf("%q in the output is %v:\n%s", want, !there, out)
		}
	}
}

// The installer places the key under the same rule, and prints the same
// notice: both scripts hold the check and the words.
func TestInstallerPlacesTheTelemetryKeyAndSaysTheSame(t *testing.T) {
	notice := func(name string) string {
		data, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		text := string(data)
		// The check is one function both scripts call (verify-release.sh),
		// before a key of the release is placed.
		check := strings.Index(text, `vr_telemetry_key "$bin" `)
		place := strings.Index(text, `"$telemetry_pub" "$dir/telemetry.pub"`)
		rules := strings.Index(text, `"$release_pub" "$dir/rules.pub"`)
		if check < 0 || place < check || rules < check {
			t.Fatalf("%s: a key is placed before the manifest listed the telemetry key", name)
		}
		if strings.Count(text, `"$dir/telemetry.pub"`) != strings.Count(text, `"$telemetry_pub" "$dir/telemetry.pub"`) {
			t.Fatalf("%s: the key is written from somewhere else too", name)
		}
		from := strings.Index(text, "show_status() {")
		to := strings.Index(text[from:], "\n}\n")
		if from < 0 || to < 0 {
			t.Fatalf("%s: no show_status", name)
		}
		return strings.ReplaceAll(text[from:from+to], name, "NAME")
	}
	lib, err := os.ReadFile(filepath.Join("..", "verify-release.sh"))
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"vr_telemetry_key() {", `vr_listed "$manifest" "$got" telemetry.pub`, `telemetry_pub="$file"`, "The release is not whole. Nothing was changed."} {
		if !strings.Contains(string(lib), want) {
			t.Fatalf("verify-release.sh: the check of the key lacks %q", want)
		}
	}
	install, upgrade := notice("install-agent.sh"), notice("upgrade-agent.sh")
	if install != upgrade {
		t.Fatalf("the two scripts say different things:\n%s\n\n%s", install, upgrade)
	}
	data, _ := os.ReadFile("install-agent.sh")
	if !strings.Contains(string(data), "\nshow_status \"$agent_bin\"\n") {
		t.Fatal("install-agent.sh does not print the status through show_status")
	}
}

// An upgrade compares the keys of a release with the tools it already
// needs. On a host with no cmp and no diff, as a minimal one is, the same
// key again is not placed again and nothing is recorded for it.
func TestUpgradeComparesKeysOnAHostWithoutCmp(t *testing.T) {
	bash(t)
	key := map[string]string{"telemetry.pub": fixtureKey}
	h := newUpgradeHost(t)
	for _, name := range []string{"cmp", "diff"} {
		// What a shell answers for a command that is not there.
		if err := os.WriteFile(filepath.Join(h.dir, "stubs", name), []byte("#!/bin/sh\nexit 127\n"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(h.dir, "data", "integrity.json"), []byte("{}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	listed := map[string]string{"linux-amd64/telemetry.pub": fixtureKey}
	if out, code := h.upgrade(h.signedRelease("v2", key, listed)...); code != 0 {
		t.Fatalf("upgrade: exit %d: %s", code, out)
	}
	if !strings.Contains(h.agentLog(), "key:telemetry.pub") || !strings.Contains(h.agentLog(), "key:rules.pub") {
		t.Fatalf("the keys were not recorded:\n%s", h.agentLog())
	}
	os.Remove(filepath.Join(h.dir, "agent.log"))
	if out, code := h.upgrade(h.signedRelease("v3", key, listed)...); code != 0 {
		t.Fatalf("second upgrade: exit %d: %s", code, out)
	}
	// Each fixture release is signed with a key of its own, so the release
	// key is another; the key telemetry is sealed to is the same.
	if strings.Contains(h.agentLog(), "key:telemetry.pub") {
		t.Fatalf("an unchanged key was recorded again:\n%s", h.agentLog())
	}
}

// An upgrade says which keys it placed on the host and which it replaced,
// and says nothing of a key it left as it was. The keys it placed are
// recorded also when the program was the release's already.
func TestUpgradeSaysWhichKeysItPlaced(t *testing.T) {
	bash(t)
	key := map[string]string{"telemetry.pub": fixtureKey}
	listed := map[string]string{"linux-amd64/telemetry.pub": fixtureKey}
	h := newUpgradeHost(t)
	if err := os.WriteFile(filepath.Join(h.dir, "data", "integrity.json"), []byte("{}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	data := filepath.Join(h.dir, "data")
	out, code := h.upgrade(h.signedRelease("v2", key, listed)...)
	if code != 0 {
		t.Fatalf("upgrade: exit %d: %s", code, out)
	}
	for _, want := range []string{
		"placed the release key, which rules updates are verified with: " + filepath.Join(data, "rules.pub"),
		"placed the key telemetry is sealed to: " + filepath.Join(data, "telemetry.pub"),
	} {
		if !strings.Contains(out, want) {
			t.Errorf("the first upgrade does not say %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "automation key") {
		t.Errorf("a release without an automation key is said to place one:\n%s", out)
	}
	// Another release key, the same telemetry key.
	out, code = h.upgrade(h.signedRelease("v3", key, listed)...)
	if code != 0 {
		t.Fatalf("second upgrade: exit %d: %s", code, out)
	}
	if !strings.Contains(out, "replaced the release key, which rules updates are verified with: "+filepath.Join(data, "rules.pub")) {
		t.Errorf("the second upgrade does not say it replaced the release key:\n%s", out)
	}
	if strings.Contains(out, "the key telemetry is sealed to: ") {
		t.Errorf("a key that was left as it was is named:\n%s", out)
	}
	// The same program from a release that brings another telemetry key:
	// the key is placed and recorded, and the upgrade does not say that
	// nothing was changed.
	os.Remove(filepath.Join(h.dir, "agent.log"))
	args := h.signedRelease("v3", map[string]string{"telemetry.pub": fixtureKey + "another\n"}, map[string]string{"linux-amd64/telemetry.pub": fixtureKey + "another\n"})
	out, code = h.upgrade(args...)
	if code != 0 {
		t.Fatalf("the same program with another key: exit %d: %s", code, out)
	}
	if !strings.Contains(out, "replaced the key telemetry is sealed to: ") || strings.Contains(out, "Nothing was changed") {
		t.Errorf("the same program with another key:\n%s", out)
	}
	if !strings.Contains(h.agentLog(), "key:telemetry.pub") {
		t.Errorf("the key that was placed is not recorded:\n%s", h.agentLog())
	}
}
