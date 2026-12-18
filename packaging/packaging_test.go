package packaging_test

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/xml"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
)

func repoRoot(t *testing.T) string {
	t.Helper()
	wd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	root := filepath.Dir(wd)
	if _, err := os.Stat(filepath.Join(root, "go.mod")); err != nil {
		t.Fatalf("go.mod not found above %s: %v", wd, err)
	}
	return root
}

// arMembers reads a Unix ar archive (a .deb) without the system's ar, whose
// BSD and GNU forms differ.
func arMembers(t *testing.T, data []byte) (names []string, body map[string][]byte) {
	t.Helper()
	if !bytes.HasPrefix(data, []byte("!<arch>\n")) {
		t.Fatal("not an ar archive")
	}
	body = map[string][]byte{}
	for p := 8; p < len(data); {
		if p+60 > len(data) {
			t.Fatal("ar header cut short")
		}
		h := data[p : p+60]
		name := strings.TrimSuffix(strings.TrimSpace(string(h[0:16])), "/")
		size, err := strconv.Atoi(strings.TrimSpace(string(h[48:58])))
		if err != nil || p+60+size > len(data) {
			t.Fatalf("ar member %q has a bad size", name)
		}
		names = append(names, name)
		body[name] = data[p+60 : p+60+size]
		p += 60 + size + size%2
	}
	return names, body
}

// tarFiles lists a gzip tar: each regular file's path and mode, and the
// bodies of the files named in keep.
func tarFiles(t *testing.T, gz []byte, keep ...string) (modes map[string]os.FileMode, bodies map[string]string) {
	t.Helper()
	zr, err := gzip.NewReader(bytes.NewReader(gz))
	if err != nil {
		t.Fatal(err)
	}
	modes, bodies = map[string]os.FileMode{}, map[string]string{}
	tr := tar.NewReader(zr)
	for {
		h, err := tr.Next()
		if err == io.EOF {
			return modes, bodies
		}
		if err != nil {
			t.Fatal(err)
		}
		name := strings.TrimPrefix(h.Name, "./")
		modes[name] = h.FileInfo().Mode()
		for _, k := range keep {
			if name == k {
				b, _ := io.ReadAll(tr)
				bodies[name] = string(b)
			}
		}
	}
}

const fixtureTelemetryKey = "a fixture, not the telemetry key\n"

// A build directory without the key is not a release: no package is made
// from it.
func TestPackageLinuxNeedsTheTelemetryKey(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("bash script")
	}
	root := repoRoot(t)
	dist := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dist, "linux-amd64"), 0o755); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{"frontdoor", "attach", "agent"} {
		if err := os.WriteFile(filepath.Join(dist, "linux-amd64", p), []byte("#!/bin/sh\n"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	out, err := exec.Command("bash", filepath.Join(root, "scripts", "package-linux.sh"), "--version", "v1.0.0", "--dist", dist, "--test-build", "--format", "deb").CombinedOutput()
	if err == nil || !strings.Contains(string(out), "telemetry.pub is missing") {
		t.Fatalf("a package was built without the key: %v\n%s", err, out)
	}
	if entries, _ := os.ReadDir(filepath.Join(dist, "packages")); len(entries) != 0 {
		t.Fatal("a package was built")
	}
	// The .msi is built from the same kind of directory and needs both keys.
	script, err := os.ReadFile(filepath.Join(root, "scripts", "package-windows.sh"))
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{`"$bin/telemetry.pub"`, `"$dist/rules-auto.pub"`} {
		if !strings.Contains(string(script), want) {
			t.Errorf("package-windows.sh does not require %s", want)
		}
	}
}

// TestBuildDebReproducibleAndValid runs scripts/package-linux.sh (nFPM) on
// stub binaries twice and checks that the .deb files are byte-identical,
// that the control part names the package, the pre-release version and the
// maintainer scripts, and that the payload holds the three programs, the
// units, wea-setup and the deploy scripts.
func TestBuildDebReproducibleAndValid(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("package-linux.sh runs on macOS and Linux")
	}
	if testing.Short() {
		t.Skip("builds nFPM with go run")
	}
	root := repoRoot(t)
	tmp := t.TempDir()
	for _, arch := range []string{"amd64", "arm64"} {
		bdir := filepath.Join(tmp, "dist", "linux-"+arch)
		if err := os.MkdirAll(bdir, 0o755); err != nil {
			t.Fatal(err)
		}
		for _, prog := range []string{"frontdoor", "attach", "agent"} {
			body := "#!/bin/sh\necho '" + prog + " v9.9.9-rc.7 linux/" + arch + "'\n"
			if err := os.WriteFile(filepath.Join(bdir, prog), []byte(body), 0o755); err != nil {
				t.Fatal(err)
			}
		}
		// The key a release ships beside its programs; a fixture here.
		if err := os.WriteFile(filepath.Join(bdir, "telemetry.pub"), []byte(fixtureTelemetryKey), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	var builds [2]map[string][]byte
	for i := range builds {
		out := filepath.Join(tmp, fmt.Sprintf("out%d", i))
		cmd := exec.Command("bash", filepath.Join(root, "scripts", "package-linux.sh"),
			"--test-build", "--version", "v9.9.9-rc.7", "--dist", filepath.Join(tmp, "dist"), "--format", "deb", "--out", out)
		cmd.Env = append(os.Environ(), "SOURCE_DATE_EPOCH=1735689600")
		if b, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("package-linux.sh: %v\n%s", err, b)
		}
		builds[i] = map[string][]byte{}
		for _, arch := range []string{"amd64", "arm64"} {
			name := "web-edge-agent_9.9.9.rc.7-1_" + arch + ".deb"
			b, err := os.ReadFile(filepath.Join(out, name))
			if err != nil {
				t.Fatal(err)
			}
			builds[i][name] = b
		}
	}
	for name, deb := range builds[0] {
		if h1, h2 := sha256.Sum256(deb), sha256.Sum256(builds[1][name]); h1 != h2 {
			t.Errorf("%s not reproducible: %s vs %s", name, hex.EncodeToString(h1[:]), hex.EncodeToString(h2[:]))
		}
		members, body := arMembers(t, deb)
		if got := strings.Join(members, " "); got != "debian-binary control.tar.gz data.tar.gz" {
			t.Fatalf("%s ar members = %s", name, got)
		}
		if string(body["debian-binary"]) != "2.0\n" {
			t.Errorf("%s debian-binary = %q", name, body["debian-binary"])
		}
		ctl, text := tarFiles(t, body["control.tar.gz"], "control")
		arch := strings.TrimSuffix(name[strings.LastIndex(name, "_")+1:], ".deb")
		for _, want := range []string{"Package: web-edge-agent\n", "Version: 9.9.9~rc.7-1\n", "Architecture: " + arch + "\n", "Depends: nftables, iproute2, systemd\n"} {
			if !strings.Contains(text["control"], want) {
				t.Errorf("%s control missing %q:\n%s", name, want, text["control"])
			}
		}
		for _, script := range []string{"postinst", "prerm", "postrm"} {
			if m, ok := ctl[script]; !ok || m&0o111 == 0 {
				t.Errorf("%s %s missing or not executable (%v)", name, script, m)
			}
		}
		data, kept := tarFiles(t, body["data.tar.gz"], "usr/share/web-edge-agent/telemetry.pub")
		// The package carries the key of the build it was made from, where
		// wea-setup takes it for the installer.
		if kept["usr/share/web-edge-agent/telemetry.pub"] != fixtureTelemetryKey || data["usr/share/web-edge-agent/telemetry.pub"].Perm() != 0o644 {
			t.Errorf("%s: telemetry.pub is not the build's, mode 0644", name)
		}
		for _, want := range []string{
			"usr/local/bin/wea-frontdoor", "usr/local/bin/wea-attach", "usr/local/bin/wea-agent",
			"usr/local/bin/wea-setup", "usr/bin/wea-setup",
			"etc/systemd/system/wea-frontdoor.target", "etc/systemd/system/wea-frontdoor@.service",
			"etc/systemd/system/wea-attach.service", "etc/systemd/system/wea-agent.service", "etc/systemd/system/wea-notify.service",
			"usr/share/web-edge-agent/deploy/linux/setup.sh", "usr/share/web-edge-agent/deploy/linux/install.sh",
			"usr/share/web-edge-agent/deploy/linux/uninstall.sh", "usr/share/web-edge-agent/deploy/linux/preflight.sh",
			"usr/share/web-edge-agent/deploy/linux/agent/install-agent.sh", "usr/share/web-edge-agent/deploy/linux/agent/uninstall-agent.sh",
		} {
			if _, ok := data[want]; !ok {
				t.Errorf("%s payload missing %s", name, want)
			}
		}
		for _, bin := range []string{"usr/local/bin/wea-frontdoor", "usr/local/bin/wea-attach", "usr/local/bin/wea-agent"} {
			if m := data[bin]; m.Perm() != 0o755 {
				t.Errorf("%s %s mode %v, want 0755", name, bin, m)
			}
		}
	}
}

// TestMSIBuildsWithWixl builds packaging/windows/wea.wxs with wixl from stub
// files (the release flow builds it from the signed programs) and checks the
// tables: the files, the install folder, the upgrade code, and that the
// uninstall cleanup is a deferred, elevated action between InstallInitialize
// and RemoveFiles (Windows Installer refuses a deferred action outside it).
func TestMSIBuildsWithWixl(t *testing.T) {
	root := repoRoot(t)
	raw, err := os.ReadFile(filepath.Join(root, "packaging", "windows", "wea.wxs"))
	if err != nil {
		t.Fatal(err)
	}
	var doc any
	if err := xml.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("wea.wxs is not valid XML: %v", err)
	}
	wixl, err := exec.LookPath("wixl")
	if err != nil {
		t.Skip("wixl (msitools) is not installed")
	}
	msiinfo, err := exec.LookPath("msiinfo")
	if err != nil {
		t.Skip("msiinfo (msitools) is not installed")
	}
	tmp := t.TempDir()
	bin := filepath.Join(tmp, "windows-amd64")
	if err := os.MkdirAll(bin, 0o755); err != nil {
		t.Fatal(err)
	}
	for _, f := range []string{"windows-amd64/frontdoor.exe", "windows-amd64/attach.exe", "windows-amd64/agent.exe",
		"windows-amd64/packsign.exe", "windows-amd64/telemetry.pub", "SHA256SUMS", "SHA256SUMS.sig", "release.pub", "rules-auto.pub"} {
		if err := os.WriteFile(filepath.Join(tmp, f), []byte("stub "+f), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	msi := filepath.Join(tmp, "t.msi")
	cmd := exec.Command(wixl, "-a", "x64", "-o", msi,
		"-D", "MsiVersion=1.0.14", "-D", "DisplayVersion=1.0.0-rc.14",
		"-D", "ProductCode=37D3B126-013B-E97A-B07F-E29B139DB416", "-D", "PackageCode=47D3B126-013B-E97A-B07F-E29B139DB416",
		"-D", "BinDir="+bin, "-D", "DeployDir="+filepath.Join(root, "deploy", "windows"), "-D", "ReleaseDir="+tmp,
		filepath.Join(root, "packaging", "windows", "wea.wxs"))
	if out, err := cmd.CombinedOutput(); err != nil || strings.Contains(string(out), "CRITICAL") {
		t.Fatalf("wixl: %v\n%s", err, out)
	}
	table := func(name string) string {
		out, err := exec.Command(msiinfo, "export", msi, name).CombinedOutput()
		if err != nil {
			t.Fatalf("msiinfo export %s: %v\n%s", name, err, out)
		}
		return string(out)
	}
	files := table("File")
	for _, want := range []string{"frontdoor.exe", "attach.exe", "agent.exe", "packsign.exe", "setup.ps1", "install.ps1",
		"uninstall.ps1", "upgrade-frontdoor.ps1", "install-agent.ps1", "uninstall-agent.ps1", "upgrade-agent.ps1",
		"SHA256SUMS", "SHA256SUMS.sig", "release.pub", "telemetry.pub", "rules-auto.pub"} {
		if !strings.Contains(files, "\t"+want+"\t") {
			t.Errorf("the .msi has no file %s", want)
		}
	}
	if dirs := table("Directory"); !strings.Contains(dirs, "INSTALLFOLDER\tWEAROOT\tpackage") || !strings.Contains(dirs, "WEAROOT\tProgramFiles64Folder\twea") {
		t.Errorf("the .msi does not install into Program Files\\wea\\package:\n%s", dirs)
	}
	if props := table("Property"); !strings.Contains(props, "UpgradeCode\t{7E9C4B3A-8D1F-4E2A-9B6C-3F1A2D4E5C6B}") ||
		!strings.Contains(props, "ProductVersion\t1.0.14") {
		t.Errorf("Property table:\n%s", props)
	}
	ca := table("CustomAction")
	if !strings.Contains(ca, "CleanupWeaServices\t3186\tWEAPOWERSHELL\t") || !strings.Contains(ca, "setup.ps1\" -Uninstall") {
		t.Errorf("the cleanup is not a deferred, elevated, ignore-result run of PowerShell:\n%s", ca)
	}
	seq := map[string]int{}
	for _, line := range strings.Split(table("InstallExecuteSequence"), "\n") {
		f := strings.Split(strings.TrimRight(line, "\r"), "\t")
		if len(f) == 3 {
			if n, err := strconv.Atoi(f[2]); err == nil {
				seq[f[0]] = n
			}
		}
	}
	if !(seq["InstallInitialize"] < seq["SetWeaPowerShell"] && seq["SetWeaPowerShell"] < seq["CleanupWeaServices"] &&
		seq["CleanupWeaServices"] < seq["RemoveFiles"] && seq["RemoveFiles"] < seq["InstallFinalize"]) {
		t.Errorf("cleanup sequence %v", seq)
	}
}

// TestNfpmConfig checks packaging/nfpm.yaml names the files and scripts.
func TestNfpmConfig(t *testing.T) {
	root := repoRoot(t)
	nfpmRaw, err := os.ReadFile(filepath.Join(root, "packaging", "nfpm.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	nfpm := string(nfpmRaw)
	for _, want := range []string{
		`name: "web-edge-agent"`,
		`/usr/local/bin/wea-frontdoor`,
		`/usr/local/bin/wea-attach`,
		`/usr/local/bin/wea-agent`,
		`/usr/local/bin/wea-setup`,
		`src: "${WEA_BIN_DIR}/telemetry.pub"`,
		`dst: /usr/share/web-edge-agent/telemetry.pub`,
		`/usr/bin/wea-setup`,
		`/etc/systemd/system/wea-frontdoor@.service`,
		`/etc/systemd/system/wea-attach.service`,
		`/etc/systemd/system/wea-agent.service`,
		`/etc/systemd/system/wea-notify.service`,
		`postinstall: packaging/linux/postinst`,
		`preremove: packaging/linux/prerm`,
		`postremove: packaging/linux/postrm`,
	} {
		if !strings.Contains(nfpm, want) {
			t.Errorf("packaging/nfpm.yaml missing %q", want)
		}
	}

}

// Package-linux.sh fetches the pinned nFPM with "go run". A setting
// that keeps the go command from checking it against the checksum database
// stops the build before anything is fetched.
func TestPackageLinuxRefusesUncheckedNfpm(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("bash script")
	}
	root := repoRoot(t)
	dist := t.TempDir()
	for _, p := range []string{"frontdoor", "attach", "agent"} {
		if err := os.MkdirAll(filepath.Join(dist, "linux-amd64"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dist, "linux-amd64", p), []byte("#!/bin/sh\n"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(dist, "linux-amd64", "telemetry.pub"), []byte(fixtureTelemetryKey), 0o644); err != nil {
		t.Fatal(err)
	}
	for _, env := range []string{"GONOSUMDB=*", "GOSUMDB=off", "GOINSECURE=github.com", "GOPRIVATE=github.com/goreleaser"} {
		cmd := exec.Command("bash", filepath.Join(root, "scripts", "package-linux.sh"), "--version", "v1.0.0", "--dist", dist, "--test-build", "--format", "deb")
		cmd.Env = append(os.Environ(), env)
		out, err := cmd.CombinedOutput()
		if err == nil || !strings.Contains(string(out), "checksum database") && !strings.Contains(string(out), "checked as fetched") {
			t.Errorf("%s: the build went on: %v\n%s", env, err, out)
		}
		if entries, _ := os.ReadDir(filepath.Join(dist, "packages")); len(entries) != 0 {
			t.Fatalf("%s: a package was built", env)
		}
	}
}

// After a package upgrade the services run the old programs until
// they restart; the package tells the operator the command that restarts
// them, with the release verification it needs.
func TestPostinstNamesTheUpgradeCommand(t *testing.T) {
	data, err := os.ReadFile(filepath.Join(repoRoot(t), "packaging", "linux", "postinst"))
	if err != nil {
		t.Fatal(err)
	}
	text := string(data)
	for _, want := range []string{"wea-setup --upgrade --manifest", "still run the previous programs"} {
		if !strings.Contains(text, want) {
			t.Errorf("postinst does not say %q", want)
		}
	}
}

// TestPackagingScriptsParse validates bash and PowerShell syntax of packaging scripts.
func TestPackagingScriptsParse(t *testing.T) {
	root := repoRoot(t)
	if runtime.GOOS != "windows" {
		bashScripts := []string{
			filepath.Join(root, "scripts", "package-linux.sh"),
			filepath.Join(root, "scripts", "package-windows.sh"),
			filepath.Join(root, "packaging", "linux", "postinst"),
			filepath.Join(root, "packaging", "linux", "prerm"),
			filepath.Join(root, "packaging", "linux", "postrm"),
			filepath.Join(root, "packaging", "linux", "wea-setup"),
		}
		for _, s := range bashScripts {
			if out, err := exec.Command("bash", "-n", s).CombinedOutput(); err != nil {
				t.Errorf("bash -n %s: %v\n%s", s, err, out)
			}
		}
		if sc, err := exec.LookPath("shellcheck"); err == nil {
			args := append([]string{"--severity=error"}, bashScripts...)
			if out, err := exec.Command(sc, args...).CombinedOutput(); err != nil {
				t.Errorf("shellcheck failed: %v\n%s", err, out)
			}
		}
	}
}
