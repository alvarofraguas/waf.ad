package scripts

import (
	"archive/tar"
	"compress/gzip"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"testing"

	"web-edge-agent/internal/pack"
)

// Stand-ins for the two public keys of a release: the script copies and
// compares them and never reads one.
const (
	fixtureTelemetryKey = "a fixture, not the telemetry key\n"
	fixtureAutoKey      = "a fixture, not the automation key\n"
)

// publishFixture is an operator's build directory, the draft release the CI
// job left (served by a stand-in for gh), and a stand-in for osslsigncode
// that says every program verifies. Nothing is contacted.
type publishFixture struct {
	t                      *testing.T
	dir, draft, stubs, log string
	key, pub               string
	priv                   ed25519.PrivateKey
}

const publishTag = "v0.0.1-test"

func writeFile(t *testing.T, path, text string, mode os.FileMode) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(text), mode); err != nil {
		t.Fatal(err)
	}
}

func newPublishFixture(t *testing.T) *publishFixture {
	t.Helper()
	if _, err := exec.LookPath("bash"); err != nil || runtime.GOOS == "windows" {
		t.Skip("needs bash")
	}
	gnuTar := false
	for _, name := range []string{"tar", "gtar"} {
		if out, err := exec.Command(name, "--version").Output(); err == nil && strings.Contains(string(out), "GNU tar") {
			gnuTar = true
		}
	}
	if !gnuTar {
		t.Skip("GNU tar is not installed")
	}
	base := t.TempDir()
	f := &publishFixture{t: t, dir: filepath.Join(base, "dist"), draft: filepath.Join(base, "draft"), stubs: filepath.Join(base, "stubs"), log: filepath.Join(base, "gh.log")}
	files := map[string]string{
		"linux-amd64/agent": "agent amd64", "linux-amd64/frontdoor": "frontdoor amd64",
		"linux-arm64/agent": "agent arm64", "linux-arm64/frontdoor": "frontdoor arm64",
		"windows-amd64/agent.exe": "agent windows", "windows-amd64/frontdoor.exe": "frontdoor windows",
		// The two public keys of a release, as scripts/release.sh ships them.
		"linux-amd64/telemetry.pub": fixtureTelemetryKey, "linux-arm64/telemetry.pub": fixtureTelemetryKey,
		"windows-amd64/telemetry.pub": fixtureTelemetryKey, "rules-auto.pub": fixtureAutoKey,
		"deploy/linux/install.sh": "#!/bin/sh\n", "RELEASE": "tag " + publishTag + "\n", "sbom.cdx.json": "{}\n",
	}
	var names []string
	for name, text := range files {
		writeFile(t, filepath.Join(f.dir, name), text, 0o644)
		names = append(names, name)
	}
	sort.Strings(names)
	var all, linux strings.Builder
	for _, name := range names {
		line := fmt.Sprintf("%x  %s\n", sha256.Sum256([]byte(files[name])), name)
		all.WriteString(line)
		if !strings.HasPrefix(name, "windows-amd64/") {
			linux.WriteString(line)
		}
	}
	writeFile(t, filepath.Join(f.dir, "SHA256SUMS"), all.String(), 0o644)
	_, f.priv, _ = ed25519.GenerateKey(rand.Reader)
	writeFile(t, filepath.Join(f.dir, "SHA256SUMS.sig"), string(ed25519.Sign(f.priv, pack.ManifestMessage([]byte(all.String())))), 0o644)
	der, _ := x509.MarshalPKIXPublicKey(f.priv.Public())
	f.pub = filepath.Join(base, "release.pub")
	writeFile(t, f.pub, string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})), 0o644)
	pkcs8, _ := x509.MarshalPKCS8PrivateKey(f.priv)
	f.key = filepath.Join(base, "release.key")
	writeFile(t, f.key, string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pkcs8})), 0o600)

	// The draft: the Linux manifest and one archive per Linux target.
	writeFile(t, filepath.Join(f.draft, "SHA256SUMS"), linux.String(), 0o644)
	for _, target := range []string{"linux-amd64", "linux-arm64"} {
		content := map[string]string{"RELEASE": files["RELEASE"], "sbom.cdx.json": files["sbom.cdx.json"], "SHA256SUMS": linux.String(),
			"rules-auto.pub": files["rules-auto.pub"]}
		for name, text := range files {
			if strings.HasPrefix(name, target+"/") {
				content[name] = text
			}
		}
		f.archive(target, content)
	}

	gh := `case "$1 $2" in
"release view") echo true ;;
"release download")
  dest=""; while [ $# -gt 0 ]; do [ "$1" = "-D" ] && dest="$2"; shift; done
  mkdir -p "$dest" && cp "$WEA_T_DRAFT"/* "$dest"/ ;;
"release upload") shift 3; for a; do case "$a" in --*) ;; *) echo "upload $(basename "$a")" >>"$WEA_T_LOG"; cp "$a" "$WEA_T_UPLOADED"/ ;; esac; done ;;
"release edit") echo "edit $*" >>"$WEA_T_LOG" ;;
esac
`
	writeFile(t, filepath.Join(f.stubs, "gh"), "#!/bin/sh\n"+gh, 0o755)
	writeFile(t, filepath.Join(f.stubs, "osslsigncode"), "#!/bin/sh\necho 'Signature verification: ok'\n", 0o755)
	os.MkdirAll(filepath.Join(base, "uploaded"), 0o755)
	return f
}

// archive writes the draft's archive of one target with the given files.
func (f *publishFixture) archive(target string, content map[string]string) {
	f.t.Helper()
	out, err := os.Create(filepath.Join(f.draft, "web-edge-agent-"+publishTag+"-"+target+".tar.gz"))
	if err != nil {
		f.t.Fatal(err)
	}
	defer out.Close()
	gz := gzip.NewWriter(out)
	tw := tar.NewWriter(gz)
	var names []string
	for name := range content {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		tw.WriteHeader(&tar.Header{Name: name, Mode: 0o644, Size: int64(len(content[name])), Typeflag: tar.TypeReg})
		tw.Write([]byte(content[name]))
	}
	tw.Close()
	gz.Close()
}

func (f *publishFixture) run(args ...string) (string, error) {
	f.t.Helper()
	root := repoRoot(f.t)
	cmd := exec.Command("bash", append([]string{filepath.Join(root, "scripts", "publish-windows.sh"), publishTag, f.dir, "chain.pem", f.pub}, args...)...)
	cmd.Dir = f.t.TempDir()
	cmd.Env = append(os.Environ(), "PATH="+f.stubs+string(os.PathListSeparator)+os.Getenv("PATH"),
		"WEA_T_DRAFT="+f.draft, "WEA_T_LOG="+f.log, "WEA_T_UPLOADED="+filepath.Join(filepath.Dir(f.dir), "uploaded"),
		"SOURCE_DATE_EPOCH=1700000000")
	out, err := cmd.CombinedOutput()
	return string(out), err
}

func (f *publishFixture) published() bool {
	data, _ := os.ReadFile(f.log)
	return strings.Contains(string(data), "edit") || strings.Contains(string(data), "upload")
}

// The archives people download are covered by a release signature
// (SHA256SUMS.archives.sig), and the archives the CI job left in the draft
// are checked file by file against the operator's signed build before
// anything is published.
func TestPublishSignsTheArchivesAndChecksTheDraft(t *testing.T) {
	t.Run("a good draft is published with signed archive sums", func(t *testing.T) {
		f := newPublishFixture(t)
		out, err := f.run("--sign", f.key)
		if err != nil {
			t.Fatalf("publish: %v\n%s", err, out)
		}
		uploaded := filepath.Join(filepath.Dir(f.dir), "uploaded")
		sums, err1 := os.ReadFile(filepath.Join(uploaded, "SHA256SUMS.archives"))
		sig, err2 := os.ReadFile(filepath.Join(uploaded, "SHA256SUMS.archives.sig"))
		if err1 != nil || err2 != nil {
			t.Fatalf("SHA256SUMS.archives and its signature were not uploaded: %v %v\n%s", err1, err2, out)
		}
		if !ed25519.Verify(f.priv.Public().(ed25519.PublicKey), pack.ManifestMessage(sums), sig) {
			t.Fatal("SHA256SUMS.archives.sig does not verify with the release key")
		}
		for _, name := range []string{"linux-amd64", "linux-arm64", "windows-amd64"} {
			if !strings.Contains(string(sums), "web-edge-agent-"+publishTag+"-"+name+".tar.gz") {
				t.Errorf("SHA256SUMS.archives does not cover the %s archive:\n%s", name, sums)
			}
		}
		// The Windows archive holds both public keys where the installer
		// looks for them, and the automation key is published by itself too.
		listing, err := exec.Command("tar", "-tzf", filepath.Join(uploaded, "web-edge-agent-"+publishTag+"-windows-amd64.tar.gz")).CombinedOutput()
		if err != nil {
			t.Fatalf("the Windows archive: %v\n%s", err, listing)
		}
		for _, want := range []string{"windows-amd64/telemetry.pub", "rules-auto.pub", "SHA256SUMS", "SHA256SUMS.sig"} {
			if !strings.Contains("\n"+string(listing), "\n"+want+"\n") {
				t.Errorf("the Windows archive has no %s:\n%s", want, listing)
			}
		}
		if data, err := os.ReadFile(filepath.Join(uploaded, "rules-auto.pub")); err != nil || string(data) != fixtureAutoKey {
			t.Errorf("rules-auto.pub was not uploaded as the build has it: %v", err)
		}
	})

	t.Run("a build directory without a public key of the release", func(t *testing.T) {
		for _, gone := range []string{"rules-auto.pub", "windows-amd64/telemetry.pub"} {
			f := newPublishFixture(t)
			if err := os.Remove(filepath.Join(f.dir, filepath.FromSlash(gone))); err != nil {
				t.Fatal(err)
			}
			if out, err := f.run("--sign", f.key); err == nil || f.published() || !strings.Contains(out, "not a build of scripts/release.sh") {
				t.Fatalf("published without %s: %v\n%s", gone, err, out)
			}
		}
	})

	t.Run("without --sign nothing is published", func(t *testing.T) {
		f := newPublishFixture(t)
		if out, err := f.run(); err == nil || !strings.Contains(out, "--sign") || f.published() {
			t.Fatalf("publish without --sign: %v\n%s", err, out)
		}
	})

	t.Run("a key that is not the release key", func(t *testing.T) {
		f := newPublishFixture(t)
		_, other, _ := ed25519.GenerateKey(rand.Reader)
		pkcs8, _ := x509.MarshalPKCS8PrivateKey(other)
		wrong := filepath.Join(t.TempDir(), "other.key")
		writeFile(t, wrong, string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pkcs8})), 0o600)
		if out, err := f.run("--sign", wrong); err == nil || f.published() || !strings.Contains(out, "not the release key") {
			t.Fatalf("publish signed with another key: %v\n%s", err, out)
		}
	})

	for name, c := range map[string]struct {
		change func(c map[string]string)
		want   string
	}{
		"a program in the draft archive differs":     {func(c map[string]string) { c["linux-amd64/agent"] = "something else" }, "is not the file of this build"},
		"the draft archive holds an extra file":      {func(c map[string]string) { c["linux-amd64/extra"] = "x" }, "is not the file of this build"},
		"the draft archive lacks a program":          {func(c map[string]string) { delete(c, "linux-amd64/frontdoor") }, "the signed SHA256SUMS lists"},
		"the draft archive's SHA256SUMS differs":     {func(c map[string]string) { c["SHA256SUMS"] = "0  x\n" }, "is not the draft's"},
		"the draft archive holds another file":       {func(c map[string]string) { c["notes.txt"] = "x" }, "which is not part of"},
		"the draft archive lacks the telemetry key":  {func(c map[string]string) { delete(c, "linux-amd64/telemetry.pub") }, "the signed SHA256SUMS lists"},
		"the draft archive lacks the automation key": {func(c map[string]string) { delete(c, "rules-auto.pub") }, "lacks rules-auto.pub"},
		"the draft archive's automation key differs": {func(c map[string]string) { c["rules-auto.pub"] = "another key\n" }, "is not the file of this build"},
		"the draft archive's telemetry key differs":  {func(c map[string]string) { c["linux-amd64/telemetry.pub"] = "another key\n" }, "is not the file of this build"},
	} {
		change, want := c.change, c.want
		t.Run(name, func(t *testing.T) {
			f := newPublishFixture(t)
			sums, _ := os.ReadFile(filepath.Join(f.draft, "SHA256SUMS"))
			content := map[string]string{"RELEASE": "tag " + publishTag + "\n", "sbom.cdx.json": "{}\n", "SHA256SUMS": string(sums),
				"linux-amd64/agent": "agent amd64", "linux-amd64/frontdoor": "frontdoor amd64",
				"linux-amd64/telemetry.pub": fixtureTelemetryKey, "rules-auto.pub": fixtureAutoKey}
			change(content)
			f.archive("linux-amd64", content)
			if out, err := f.run("--sign", f.key); err == nil || f.published() || !strings.Contains(out, want) {
				t.Fatalf("a changed draft archive: want a refusal saying %q: %v\n%s", want, err, out)
			}
		})
	}

	t.Run("an archive the CI job does not make", func(t *testing.T) {
		f := newPublishFixture(t)
		writeFile(t, filepath.Join(f.draft, "web-edge-agent-"+publishTag+"-windows-amd64.tar.gz"), "x", 0o644)
		if out, err := f.run("--sign", f.key); err == nil || f.published() || !strings.Contains(out, "does not make") {
			t.Fatalf("a draft with a Windows archive was published: %v\n%s", err, out)
		}
	})
}

// "release.sh --sign" signs with the packsign of the build or one
// built from the tree, never with a packsign found on PATH.
func TestReleaseSignsWithItsOwnPacksign(t *testing.T) {
	data, err := os.ReadFile(filepath.Join(repoRoot(t), "scripts", "release.sh"))
	if err != nil {
		t.Fatal(err)
	}
	text := string(data)
	if strings.Contains(text, "command -v packsign") {
		t.Error("release.sh may sign with a packsign from PATH")
	}
	if !strings.Contains(text, `packsign_cmd="$stage/$host_os-$host_arch/packsign"`) || !strings.Contains(text, "go build -trimpath -o \"$packsign_cmd\" ./cmd/packsign") {
		t.Error("release.sh no longer signs with the build's packsign or one built from the tree")
	}
}
