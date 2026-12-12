package frontdeploy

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
	"regexp"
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

// release is a signed release for the fixture host: a bundle directory with
// the two programs and a packsign that says "verified" to anything (it must
// never be the one that checks), SHA256SUMS listing the programs,
// SHA256SUMS.sig, and the release public key.
type release struct {
	bin, manifest, pub, pubSum, fakeLog string
}

func sha256File(t *testing.T, path string) string {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func newRelease(t *testing.T, signer ed25519.PrivateKey) *release {
	t.Helper()
	dir := t.TempDir()
	r := &release{bin: filepath.Join(dir, "linux-amd64"), manifest: filepath.Join(dir, "SHA256SUMS"),
		pub: filepath.Join(dir, "release.pub"), fakeLog: filepath.Join(dir, "fake-packsign.log")}
	if err := os.MkdirAll(r.bin, 0o755); err != nil {
		t.Fatal(err)
	}
	var lines strings.Builder
	for _, p := range []string{"frontdoor", "attach"} {
		data, err := os.ReadFile(filepath.Join(binaries(t), p))
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(r.bin, p), data, 0o755); err != nil {
			t.Fatal(err)
		}
		sum := sha256.Sum256(data)
		fmt.Fprintf(&lines, "%x  linux-amd64/%s\n", sum, p)
	}
	if err := os.WriteFile(filepath.Join(r.bin, "packsign"), []byte("#!/bin/sh\necho \"$*\" >>"+r.fakeLog+"\necho verified\nexit 0\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(r.manifest, []byte(lines.String()), 0o644); err != nil {
		t.Fatal(err)
	}
	key := signer
	if key == nil {
		_, key, _ = ed25519.GenerateKey(rand.Reader)
	}
	sig := ed25519.Sign(key, pack.ManifestMessage([]byte(lines.String())))
	if err := os.WriteFile(filepath.Join(dir, "SHA256SUMS.sig"), sig, 0o644); err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKIXPublicKey(key.Public())
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(r.pub, pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}), 0o644); err != nil {
		t.Fatal(err)
	}
	r.pubSum = sha256File(t, r.pub)
	return r
}

func (h *host) installRelease(r *release, args ...string) (string, int) {
	h.t.Helper()
	return h.script("install.sh", append([]string{"--host", packHost, "--pack", h.pack, "--pub", h.pub, "--bin", r.bin,
		"--manifest", r.manifest, "--release-pub", r.pub}, args...)...)
}

func (r *release) fakeRan(t *testing.T) bool {
	_, err := os.Stat(r.fakeLog)
	return err == nil
}

// S-49: verification is the default. Without a signed manifest install.sh
// stops unless the operator says --unverified, and nothing changes.
func TestInstallRefusesWithoutManifest(t *testing.T) {
	bash(t) // skips on Windows, where the Linux scripts are not run
	h := newHost(t, allStubs...)
	h.write(h.listeners, ssHeader, 0o644)
	out, code := h.script("install.sh", "--host", packHost, "--pack", h.pack, "--pub", h.pub, "--bin", binaries(t), "80:18080")
	if code == 0 || !strings.Contains(out, "--unverified") {
		t.Fatalf("install without a manifest: exit %d: %s", code, out)
	}
	if h.file("etc/wea-frontdoor/host.pack") != "" || strings.Contains(h.calls(), "systemctl") {
		t.Fatalf("a refused install changed the host:\n%s", h.calls())
	}
	out, code = h.install("80:18080")
	if code != 0 || !strings.Contains(out, "--unverified") {
		t.Fatalf("install --unverified: exit %d: %s", code, out)
	}
}

// S-49: the release key is pinned by its SHA-256, and the bundle's own
// packsign never decides.
func TestInstallVerifiesTheReleaseIndependently(t *testing.T) {
	// The Linux scripts are not run on Windows, like every test here that
	// runs one (bash skips there).
	bash(t)
	ps := packsignOutside(t)

	t.Run("a good release with an outside packsign", func(t *testing.T) {
		h := newHost(t, allStubs...)
		h.write(h.listeners, ssHeader, 0o644)
		r := newRelease(t, nil)
		out, code := h.installRelease(r, "--release-pub-sha256", r.pubSum, "--packsign", ps, "80:18080")
		if code != 0 || !strings.Contains(out, "release manifest signature verified ("+ps) {
			t.Fatalf("install: exit %d: %s", code, out)
		}
		if r.fakeRan(t) {
			t.Fatal("the bundle's packsign was run")
		}
	})

	t.Run("a key that is not the pinned one", func(t *testing.T) {
		h := newHost(t, allStubs...)
		r := newRelease(t, nil)
		out, code := h.installRelease(r, "--packsign", ps, "80:18080")
		if code == 0 || !strings.Contains(out, "not the pinned release key") {
			t.Fatalf("install with an unpinned key: exit %d: %s", code, out)
		}
		if h.file("etc/wea-frontdoor/host.pack") != "" {
			t.Fatal("a refused install changed the host")
		}
	})

	t.Run("a signature by another key", func(t *testing.T) {
		h := newHost(t, allStubs...)
		r := newRelease(t, nil)
		other := newRelease(t, nil)
		// The manifest is signed, but not with the key the operator pins.
		out, code := h.installRelease(&release{bin: r.bin, manifest: r.manifest, pub: other.pub}, "--release-pub-sha256", other.pubSum, "--packsign", ps, "80:18080")
		if code == 0 || !strings.Contains(out, "does not verify") {
			t.Fatalf("install with a stranger's signature: exit %d: %s", code, out)
		}
	})

	t.Run("a program the manifest does not list", func(t *testing.T) {
		h := newHost(t, allStubs...)
		r := newRelease(t, nil)
		h.write(filepath.Join(r.bin, "attach"), "#!/bin/sh\nexit 0\n", 0o755)
		out, code := h.installRelease(r, "--release-pub-sha256", r.pubSum, "--packsign", ps, "80:18080")
		if code == 0 || !strings.Contains(out, "is not in") {
			t.Fatalf("install with a changed program: exit %d: %s", code, out)
		}
	})

	// S-74: a hash in the manifest vouches for the file it is listed for.
	// Another file of the release under this program's name is refused.
	t.Run("a program listed under another name", func(t *testing.T) {
		h := newHost(t, allStubs...)
		h.write(h.listeners, ssHeader, 0o644)
		r := newRelease(t, nil)
		// An outside verifier that accepts the signature, so only the
		// lines of the manifest decide.
		yes := filepath.Join(t.TempDir(), "packsign")
		h.write(yes, "#!/bin/sh\nexit 0\n", 0o755)
		data, err := os.ReadFile(r.manifest)
		if err != nil {
			t.Fatal(err)
		}
		for _, changed := range []string{
			strings.NewReplacer("linux-amd64/frontdoor", "linux-amd64/attach", "linux-amd64/attach", "linux-amd64/frontdoor").Replace(string(data)),
			strings.ReplaceAll(string(data), "linux-amd64/attach", "linux-amd64/attach.old"),
			strings.ReplaceAll(string(data), "linux-amd64/attach", "notes/attach"),
		} {
			h.write(r.manifest, changed, 0o644)
			out, code := h.installRelease(r, "--release-pub-sha256", r.pubSum, "--packsign", yes, "80:18080")
			if code == 0 || !strings.Contains(out, "is not in") {
				t.Fatalf("install with this manifest: exit %d: %s\n%s", code, out, changed)
			}
		}
		h.write(r.manifest, string(data), 0o644)
		if out, code := h.installRelease(r, "--release-pub-sha256", r.pubSum, "--packsign", yes, "80:18080"); code != 0 {
			t.Fatalf("install with the manifest as signed: exit %d: %s", code, out)
		}
	})

	t.Run("the bundle's packsign is refused as --packsign", func(t *testing.T) {
		h := newHost(t, allStubs...)
		r := newRelease(t, nil)
		out, code := h.installRelease(r, "--release-pub-sha256", r.pubSum, "--packsign", filepath.Join(r.bin, "packsign"), "80:18080")
		if code == 0 || !strings.Contains(out, "in the bundle") || r.fakeRan(t) {
			t.Fatalf("install with the bundle's packsign: exit %d: %s", code, out)
		}
	})

	t.Run("no verifier outside the bundle", func(t *testing.T) {
		h := newHost(t, allStubs...)
		r := newRelease(t, nil)
		// OpenSSL here cannot check Ed25519, and no packsign is on PATH but
		// the bundle's.
		h.write(filepath.Join(h.dir, "stubs", "openssl"), "#!/bin/sh\necho 'pkeyutl: Unknown option: -rawin' >&2\nexit 1\n", 0o755)
		h.env = append(h.env, "PATH="+r.bin+string(os.PathListSeparator)+filepath.Join(h.dir, "stubs")+string(os.PathListSeparator)+os.Getenv("PATH"))
		out, code := h.installRelease(r, "--release-pub-sha256", r.pubSum, "80:18080")
		if code == 0 || !strings.Contains(out, "without trusting the bundle") || r.fakeRan(t) {
			t.Fatalf("install with no independent verifier: exit %d: %s", code, out)
		}
	})

	t.Run("OpenSSL 3 verifies on its own", func(t *testing.T) {
		openssl := ""
		for _, c := range []string{"openssl", "/opt/homebrew/bin/openssl", "/usr/local/opt/openssl@3/bin/openssl"} {
			if p, err := exec.LookPath(c); err == nil {
				if v, _ := exec.Command(p, "version").Output(); regexp.MustCompile(`^OpenSSL [3-9]\.`).Match(v) {
					openssl = p
					break
				}
			}
		}
		if openssl == "" {
			t.Skip("OpenSSL 3 is not installed")
		}
		h := newHost(t, allStubs...)
		h.write(h.listeners, ssHeader, 0o644)
		h.env = append(h.env, "PATH="+filepath.Join(h.dir, "stubs")+string(os.PathListSeparator)+filepath.Dir(openssl)+string(os.PathListSeparator)+os.Getenv("PATH"))
		r := newRelease(t, nil)
		out, code := h.installRelease(r, "--release-pub-sha256", r.pubSum, "80:18080")
		if code != 0 || !strings.Contains(out, "verified (openssl") || r.fakeRan(t) {
			t.Fatalf("install verified by OpenSSL: exit %d: %s", code, out)
		}
		// A changed manifest fails with OpenSSL as well.
		h2 := newHost(t, allStubs...)
		h2.env = append(h2.env, "PATH="+filepath.Join(h2.dir, "stubs")+string(os.PathListSeparator)+filepath.Dir(openssl)+string(os.PathListSeparator)+os.Getenv("PATH"))
		data, _ := os.ReadFile(r.manifest)
		h2.write(r.manifest, string(data)+strings.Repeat("0", 64)+"  linux-amd64/extra\n", 0o644)
		if out, code := h2.installRelease(r, "--release-pub-sha256", r.pubSum, "80:18080"); code == 0 || !strings.Contains(out, "does not verify") {
			t.Fatalf("a changed manifest with OpenSSL: exit %d: %s", code, out)
		}
	})
}

// Every Linux script that verifies a release does it through
// verify-release.sh, and none runs the bundle's own packsign.
func TestScriptsVerifyThroughTheLibrary(t *testing.T) {
	bundlePacksign := regexp.MustCompile(`\$\{?(bin|bin_dir)\}?/packsign`)
	for _, f := range []string{"install.sh", "setup.sh", "agent/install-agent.sh", "agent/upgrade-agent.sh"} {
		data, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		text := string(data)
		if bundlePacksign.MatchString(text) {
			t.Errorf("%s still runs the bundle's packsign", f)
		}
		if !strings.Contains(text, "verify_release ") || !strings.Contains(text, "verify-release.sh") {
			t.Errorf("%s does not verify through verify-release.sh", f)
		}
	}
	for _, f := range []string{"install.sh", "setup.sh", "agent/install-agent.sh"} {
		data, _ := os.ReadFile(f)
		if !strings.Contains(string(data), "--unverified") {
			t.Errorf("%s has no --unverified: verification would not be the default", f)
		}
	}
	// The package carries the library next to the scripts that source it.
	data, err := os.ReadFile("../../packaging/nfpm.yaml")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), "dst: /usr/share/web-edge-agent/deploy/linux/verify-release.sh") {
		t.Error("the package does not carry verify-release.sh")
	}
}

// The pinned fingerprint is the same in the scripts and the documents.
func TestReleaseKeyPinIsOneValue(t *testing.T) {
	const pin = "6663443dcd4963d7c6ff9b19379e98170182dc3d67046ace947a30738b5f5ce9"
	for _, f := range []string{"verify-release.sh", "../windows/wea-common.ps1", "../../docs/release.md", "../../README.md"} {
		data, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(data), pin) {
			t.Errorf("%s does not name the pinned release key %s", f, pin)
		}
	}
}
