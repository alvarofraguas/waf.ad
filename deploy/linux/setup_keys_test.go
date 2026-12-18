package frontdeploy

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
	"testing"

	"web-edge-agent/internal/pack"
)

// setupRelease is a host with setup.sh and stand-ins for the scripts it
// starts, and a signed release of three stand-in programs. listed are the
// lines the manifest has besides the programs, as name to content.
type setupRelease struct {
	t                          *testing.T
	dir, here, root, bin, log  string
	manifest, pub, pubSum, sig string
}

func newSetupRelease(t *testing.T, listed map[string]string) *setupRelease {
	t.Helper()
	dir := t.TempDir()
	r := &setupRelease{t: t, dir: dir, here: filepath.Join(dir, "deploy"), root: filepath.Join(dir, "root"),
		bin: filepath.Join(dir, "release", "linux-amd64"), log: filepath.Join(dir, "started.log"),
		manifest: filepath.Join(dir, "release", "SHA256SUMS"), pub: filepath.Join(dir, "release", "release.pub")}
	for _, name := range []string{"setup.sh", "verify-release.sh"} {
		data, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		r.write(filepath.Join(r.here, name), string(data), 0o755)
	}
	// Each script setup.sh starts keeps its name and its arguments.
	for _, name := range []string{"install.sh", "upgrade-frontdoor.sh", "agent/install-agent.sh", "agent/upgrade-agent.sh"} {
		r.write(filepath.Join(r.here, name), "#!/bin/sh\necho \""+name+" $*\" >>\""+r.log+"\"\nexit 0\n", 0o755)
	}
	var lines strings.Builder
	for _, name := range []string{"frontdoor", "attach", "agent"} {
		body := "#!/bin/sh\n# the release's " + name + "\nexit 0\n"
		r.write(filepath.Join(r.bin, name), body, 0o755)
		fmt.Fprintf(&lines, "%x  linux-amd64/%s\n", sha256.Sum256([]byte(body)), name)
	}
	for name, body := range listed {
		fmt.Fprintf(&lines, "%x  %s\n", sha256.Sum256([]byte(body)), name)
	}
	r.write(r.manifest, lines.String(), 0o644)
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	r.write(filepath.Join(dir, "release", "SHA256SUMS.sig"), string(ed25519.Sign(key, pack.ManifestMessage([]byte(lines.String())))), 0o644)
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	text := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})
	r.write(r.pub, string(text), 0o644)
	r.pubSum = fmt.Sprintf("%x", sha256.Sum256(text))
	r.write(filepath.Join(r.root, "usr/local/bin/wea-agent"), "#!/bin/sh\nexit 0\n", 0o755)
	r.write(filepath.Join(r.root, "etc/wea-agent/agent.json"), "{}\n", 0o644)
	r.write(filepath.Join(r.root, "etc/wea-frontdoor/attach.env"), "\n", 0o644)
	r.write(filepath.Join(dir, "stubs", "id"), "#!/bin/sh\necho 0\n", 0o755)
	return r
}

func (r *setupRelease) write(path, body string, mode os.FileMode) {
	r.t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		r.t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(body), mode); err != nil {
		r.t.Fatal(err)
	}
}

// verified are the arguments that make setup.sh verify the release.
func (r *setupRelease) verified() []string {
	return []string{"--bin", r.bin, "--manifest", r.manifest, "--release-pub", r.pub, "--release-pub-sha256", r.pubSum, "--packsign", packsignOutside(r.t)}
}

func (r *setupRelease) setup(args ...string) (string, error) {
	r.t.Helper()
	cmd := exec.Command(bash(r.t), append([]string{filepath.Join(r.here, "setup.sh")}, args...)...)
	cmd.Env = append(os.Environ(), "WEA_INSTALL_ROOT="+r.root,
		"PATH="+filepath.Join(r.dir, "stubs")+string(os.PathListSeparator)+os.Getenv("PATH"))
	out, err := cmd.CombinedOutput()
	return string(out), err
}

func (r *setupRelease) started() string {
	data, _ := os.ReadFile(r.log)
	return string(data)
}

// "setup.sh --upgrade" with a signed manifest hands the release on to the
// agent's upgrade, which verifies it and places its keys. An upgrade of a
// build of the operator's own goes by the hash of the program, as before.
func TestSetupUpgradeHandsTheReleaseToTheAgentsUpgrade(t *testing.T) {
	r := newSetupRelease(t, nil)
	out, err := r.setup(append([]string{"--upgrade"}, r.verified()...)...)
	if err != nil {
		t.Fatalf("setup.sh --upgrade: %v\n%s", err, out)
	}
	line := ""
	for _, l := range strings.Split(r.started(), "\n") {
		if strings.HasPrefix(l, "agent/upgrade-agent.sh ") {
			line = l
		}
	}
	for _, want := range []string{"--restart", "--bin " + r.bin, "--manifest " + r.manifest, "--release-pub " + r.pub, "--release-pub-sha256 " + r.pubSum, "--packsign " + packsignOutside(t)} {
		if !strings.Contains(line, want) {
			t.Errorf("the agent's upgrade was not given %q: %q", want, line)
		}
	}
	if strings.Contains(line, "--sha256 ") {
		t.Errorf("the agent's upgrade was given a hash beside the manifest: %q", line)
	}

	r = newSetupRelease(t, nil)
	if out, err := r.setup("--upgrade", "--bin", r.bin, "--unverified"); err != nil {
		t.Fatalf("setup.sh --upgrade --unverified: %v\n%s", err, out)
	}
	if got := r.started(); !strings.Contains(got, "agent/upgrade-agent.sh --restart --sha256 ") || strings.Contains(got, "--manifest") {
		t.Errorf("an upgrade of a build of one's own: %q", got)
	}
}

// Every key of the release is checked before anything on the host changes:
// a release whose manifest lists a key that is not there, or that has a key
// its manifest does not list, stops setup.sh before it starts an installer.
func TestSetupChecksTheKeysOfTheReleaseBeforeAnythingChanges(t *testing.T) {
	const autoKey, telemetryKey = "a fixture, not the automation key\n", "a fixture, not the telemetry key\n"
	cases := []struct {
		what   string
		listed map[string]string
		files  map[string]string
		want   string
	}{
		{"the automation key is listed and not there", map[string]string{"rules-auto.pub": autoKey}, nil, "lists rules-auto.pub"},
		{"the automation key is there and not listed", nil, map[string]string{"rules-auto.pub": autoKey}, "is not in"},
		{"the telemetry key is listed and not there", map[string]string{"linux-amd64/telemetry.pub": telemetryKey}, nil, "lists linux-amd64/telemetry.pub"},
		{"the telemetry key is there and not listed", nil, map[string]string{"linux-amd64/telemetry.pub": telemetryKey}, "is not in"},
	}
	h := newHost(t)
	for _, c := range cases {
		for _, action := range []string{"install", "upgrade"} {
			r := newSetupRelease(t, c.listed)
			for name, body := range c.files {
				r.write(filepath.Join(r.dir, "release", name), body, 0o644)
			}
			args := []string{"--upgrade"}
			if action == "install" {
				args = []string{"--non-interactive", "--skip-preflight", "--host", packHost, "--pack", h.pack, "--pub", h.pub, "--map", "127.0.0.1:8080=127.0.0.1:18080"}
			}
			out, err := r.setup(append(args, r.verified()...)...)
			if err == nil || !strings.Contains(out, c.want) || !strings.Contains(out, "Nothing was changed.") {
				t.Errorf("%s, %s: %v\n%s", c.what, action, err, out)
			}
			if got := r.started(); got != "" {
				t.Errorf("%s, %s: a script was started before the keys were checked:\n%s", c.what, action, got)
			}
		}
	}
	// A whole release goes on.
	r := newSetupRelease(t, map[string]string{"rules-auto.pub": autoKey, "linux-amd64/telemetry.pub": telemetryKey})
	r.write(filepath.Join(r.dir, "release", "rules-auto.pub"), autoKey, 0o644)
	r.write(filepath.Join(r.bin, "telemetry.pub"), telemetryKey, 0o644)
	if out, err := r.setup(append([]string{"--upgrade"}, r.verified()...)...); err != nil || !strings.Contains(r.started(), "agent/upgrade-agent.sh ") {
		t.Fatalf("a whole release: %v\n%s", err, out)
	}
}
