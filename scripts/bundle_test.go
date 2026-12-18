package scripts

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// keyCheck is what install-agent.sh and upgrade-agent.sh do with a release
// before they place a key, in the same order and with the same functions of
// the bundle's own verify-release.sh. It prints the two files they would
// place.
const keyCheck = `set -euo pipefail
die() { echo "$*" >&2; exit 1; }
lib="$1" manifest="$2" release_pub="$3" release_pub_sha256="$4" packsign="$5" bin="$6"
here="$(dirname "$lib")/agent"
. "$lib"
verify_release "$bin" "$here" -- "$bin/agent"
vr_telemetry_key "$bin" "$bin/agent"
vr_auto_key
printf 'telemetry=%s\nauto=%s\n' "$telemetry_pub" "$rules_auto_pub"
`

// copyTree copies the regular files of src to dst, with their modes.
func copyTree(t *testing.T, src, dst string) {
	t.Helper()
	err := filepath.Walk(src, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(src, path)
		if info.IsDir() {
			return os.MkdirAll(filepath.Join(dst, rel), 0o755)
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		return os.WriteFile(filepath.Join(dst, rel), data, info.Mode().Perm())
	})
	if err != nil {
		t.Fatal(err)
	}
}

// installersPlaceTheKeys follows a release from the script to a host: a
// bundle that scripts/release.sh built and signed in checkout is given to
// the installers it ships, and they must take both public keys of
// deploy/keys from it.
//
// Everywhere bash runs, the check the Linux installers make before they
// place a key is run from the bundle's own verify-release.sh, for both
// Linux builds. On a Linux machine of a release architecture the bundle's
// own upgrade-agent.sh then upgrades a stand-in host with the bundle's
// agent, and the agent itself must say it has the key. Where PowerShell is
// installed, the functions the Windows installers call are run from the
// bundle's wea-common.ps1.
func installersPlaceTheKeys(t *testing.T, root, checkout string) {
	work := t.TempDir()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pkcs8, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	keyFile := filepath.Join(work, "release.key")
	if err := os.WriteFile(keyFile, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pkcs8}), 0o600); err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	pubText := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})
	pubFile := filepath.Join(work, "release.pub")
	if err := os.WriteFile(pubFile, pubText, 0o644); err != nil {
		t.Fatal(err)
	}
	pubSum := sha256.Sum256(pubText)
	pin := hex.EncodeToString(pubSum[:])

	bundle := filepath.Join(work, "bundle")
	if out, err := release(t, checkout, nil, testTag, "-o", bundle, "--sign", keyFile); err != nil {
		t.Fatalf("release.sh --sign: %v\n%s", err, out)
	}
	manifest := filepath.Join(bundle, "SHA256SUMS")
	if _, err := os.Stat(manifest + ".sig"); err != nil {
		t.Fatalf("the signed bundle has no signature: %v", err)
	}
	want := map[string][]byte{}
	for _, name := range []string{"telemetry.pub", "rules-auto.pub"} {
		data, err := os.ReadFile(filepath.Join(root, "deploy", "keys", name))
		if err != nil {
			t.Fatal(err)
		}
		want[name] = data
	}
	same := func(what, file, name string) {
		t.Helper()
		got, err := os.ReadFile(file)
		if err != nil {
			t.Fatalf("%s: %v", what, err)
		}
		if !bytes.Equal(got, want[name]) {
			t.Fatalf("%s: %s is not deploy/keys/%s", what, file, name)
		}
	}

	// A packsign from outside the bundle: the installers refuse the bundle's.
	packsign := filepath.Join(work, "outside", "packsign")
	build := exec.Command("go", "build", "-o", packsign, "./cmd/packsign")
	build.Dir = root
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("go build packsign: %v\n%s", err, out)
	}

	check := func(dir, target string) (string, error) {
		cmd := exec.Command("bash", "-c", keyCheck, "key-check",
			filepath.Join(dir, "deploy", "linux", "verify-release.sh"), filepath.Join(dir, "SHA256SUMS"),
			pubFile, pin, packsign, filepath.Join(dir, target))
		out, err := cmd.CombinedOutput()
		return string(out), err
	}
	for _, target := range []string{"linux-amd64", "linux-arm64"} {
		out, err := check(bundle, target)
		if err != nil {
			t.Fatalf("%s: the installers' check refused the bundle: %v\n%s", target, err, out)
		}
		files := map[string]string{}
		for _, line := range strings.Split(out, "\n") {
			if k, v, ok := strings.Cut(line, "="); ok {
				files[k] = v
			}
		}
		if files["telemetry"] != filepath.Join(bundle, target, "telemetry.pub") || files["auto"] != filepath.Join(bundle, "rules-auto.pub") {
			t.Fatalf("%s: the installers would place %q and %q", target, files["telemetry"], files["auto"])
		}
		same(target, files["telemetry"], "telemetry.pub")
		same(target, files["auto"], "rules-auto.pub")
	}
	// The manifest lists both, so a bundle without one is not the release.
	for _, gone := range []string{"linux-amd64/telemetry.pub", "rules-auto.pub"} {
		part := filepath.Join(work, "without-"+filepath.Base(gone))
		copyTree(t, bundle, part)
		if err := os.Remove(filepath.Join(part, filepath.FromSlash(gone))); err != nil {
			t.Fatal(err)
		}
		out, err := check(part, "linux-amd64")
		if err == nil || !strings.Contains(out, "lists "+gone) || !strings.Contains(out, "The release is not whole. Nothing was changed.") {
			t.Fatalf("a bundle without %s: %v\n%s", gone, err, out)
		}
	}

	t.Run("upgrade-agent.sh of the bundle places both on a host", func(t *testing.T) {
		if runtime.GOOS != "linux" || (runtime.GOARCH != "amd64" && runtime.GOARCH != "arm64") {
			t.Skip("the bundle's Linux agent runs on Linux amd64 and arm64 only")
		}
		host := t.TempDir()
		stubs := filepath.Join(host, "stubs")
		data := filepath.Join(host, "data")
		target := filepath.Join(host, "bin", "wea-agent")
		for _, d := range []string{stubs, data, filepath.Dir(target)} {
			if err := os.MkdirAll(d, 0o755); err != nil {
				t.Fatal(err)
			}
		}
		// The host's services, its root and its package of coreutils are
		// stand-ins; the scripts, the manifest, the keys and the agent are
		// the bundle's.
		for name, body := range map[string]string{
			"id":         "echo 0\n",
			"sleep":      "exit 0\n",
			"journalctl": "exit 0\n",
			"install":    "for a; do src=\"${dst:-}\"; dst=\"$a\"; done\ncp \"$src\" \"$dst\" && chmod 0755 \"$dst\"\n",
			"systemctl":  "case \"$1\" in show) echo 4242 ;; esac\nexit 0\n",
		} {
			if err := os.WriteFile(filepath.Join(stubs, name), []byte("#!/bin/sh\n"+body), 0o755); err != nil {
				t.Fatal(err)
			}
		}
		if err := os.WriteFile(target, []byte("#!/bin/sh\nexit 0\n"), 0o755); err != nil {
			t.Fatal(err)
		}
		bin := filepath.Join(bundle, "linux-"+runtime.GOARCH)
		cmd := exec.Command("bash", filepath.Join(bundle, "deploy", "linux", "agent", "upgrade-agent.sh"),
			"--target", target, "--dir", data, "--settle", "1", "--bin", bin,
			"--manifest", manifest, "--release-pub", pubFile, "--release-pub-sha256", pin, "--packsign", packsign)
		cmd.Env = append(os.Environ(), "PATH="+stubs+string(os.PathListSeparator)+os.Getenv("PATH"))
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("upgrade-agent.sh: %v\n%s", err, out)
		}
		same("the host", filepath.Join(data, "telemetry.pub"), "telemetry.pub")
		same("the host", filepath.Join(data, "rules-auto.pub"), "rules-auto.pub")
		if hashFile(t, target) != hashFile(t, filepath.Join(bin, "agent")) {
			t.Fatal("the bundle's agent is not the installed program")
		}
		status, err := exec.Command(target, "status", "-dir", data).CombinedOutput()
		if err != nil || !strings.Contains(string(status), "telemetry key: present") {
			t.Fatalf("the installed agent does not read the key: %v\n%s", err, status)
		}
	})

	t.Run("the Windows installers take both from the bundle", func(t *testing.T) {
		shell, err := exec.LookPath("pwsh")
		if err != nil {
			t.Skip("PowerShell (pwsh) is not installed")
		}
		script := `$ErrorActionPreference = 'Stop'
. $args[0]
'telemetry=' + (Get-WeaTelemetryKey $args[1] $args[2])
'auto=' + (Get-WeaRulesAutoKey $args[1])
`
		file := filepath.Join(work, "keys.ps1")
		if err := os.WriteFile(file, []byte(script), 0o644); err != nil {
			t.Fatal(err)
		}
		run := func(dir string) (string, error) {
			out, err := exec.Command(shell, "-NoProfile", "-NonInteractive", "-File", file,
				filepath.Join(dir, "deploy", "windows", "wea-common.ps1"), filepath.Join(dir, "SHA256SUMS"), filepath.Join(dir, "windows-amd64")).CombinedOutput()
			return string(out), err
		}
		out, err := run(bundle)
		if err != nil {
			t.Fatalf("pwsh: %v\n%s", err, out)
		}
		files := map[string]string{}
		for _, line := range strings.Split(strings.ReplaceAll(out, "\r", ""), "\n") {
			if k, v, ok := strings.Cut(line, "="); ok {
				files[k] = v
			}
		}
		same("windows-amd64", files["telemetry"], "telemetry.pub")
		same("windows-amd64", files["auto"], "rules-auto.pub")
		if filepath.Base(filepath.Dir(files["telemetry"])) != "windows-amd64" || filepath.Dir(files["auto"]) != bundle {
			t.Fatalf("the installers would place %q and %q", files["telemetry"], files["auto"])
		}
		for _, gone := range []string{"windows-amd64/telemetry.pub", "rules-auto.pub"} {
			part := filepath.Join(work, "windows-without-"+filepath.Base(gone))
			copyTree(t, bundle, part)
			if err := os.Remove(filepath.Join(part, filepath.FromSlash(gone))); err != nil {
				t.Fatal(err)
			}
			out, err := run(part)
			if err == nil || !strings.Contains(out, "lists "+gone) || !strings.Contains(out, "The release is not whole") {
				t.Fatalf("a bundle without %s: %v\n%s", gone, err, out)
			}
		}
	})
}
