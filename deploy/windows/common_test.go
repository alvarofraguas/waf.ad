package windowsdeploy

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

// harness runs one PowerShell snippet with wea-common.ps1 loaded and the
// Windows-only commands replaced: Get-AuthenticodeSignature answers from
// $env:WEA_T_SIGNED ("path=Status/THUMB;..."), icacls.exe logs its
// arguments. It returns what the snippet printed and whether it threw.
func harness(t *testing.T, snippet string, env ...string) (string, bool) {
	t.Helper()
	shell := powershell(t)
	common, err := filepath.Abs("wea-common.ps1")
	if err != nil {
		t.Fatal(err)
	}
	script := `$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 2
function Get-AuthenticodeSignature([string] $LiteralPath) {
    $status = 'NotSigned'; $thumb = ''
    foreach ($entry in ($env:WEA_T_SIGNED -split ';')) {
        if ($entry -eq '') { continue }
        $path, $value = $entry -split '=', 2
        if ([IO.Path]::GetFullPath($path) -eq [IO.Path]::GetFullPath($LiteralPath)) { $status, $thumb = $value -split '/', 2 }
    }
    [pscustomobject]@{ Status = $status; SignerCertificate = [pscustomobject]@{ Thumbprint = $thumb } }
}
function icacls.exe { Add-Content -LiteralPath $env:WEA_T_LOG -Value ($args -join ' '); $global:LASTEXITCODE = 0 }
. '` + common + `'
try {
` + snippet + `
    'RESULT ok'
} catch {
    "RESULT error: $_"
}
`
	file := filepath.Join(t.TempDir(), "harness.ps1")
	if err := os.WriteFile(file, []byte(script), 0o600); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(shell, "-NoProfile", "-NonInteractive", "-File", file)
	cmd.Env = append(os.Environ(), env...)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("pwsh: %v\n%s", err, out)
	}
	text := string(out)
	return text, strings.Contains(text, "RESULT ok")
}

// S-47: a directory in ProgramData that is already there may have been made
// by any user. Initialize-WeaDirectory refuses one that is, or holds, a link
// to another place, and makes Administrators the owner of it and of what it
// holds.
func TestInitializeDirectoryRefusesLinks(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the fixture links are made with os.Symlink, which needs a privilege on Windows")
	}
	log := filepath.Join(t.TempDir(), "icacls.log")
	base := t.TempDir()
	elsewhere := t.TempDir()

	clean := filepath.Join(base, "clean")
	if err := os.MkdirAll(filepath.Join(clean, "state", "80"), 0o755); err != nil {
		t.Fatal(err)
	}
	if out, ok := harness(t, "Initialize-WeaDirectory '"+clean+"'", "WEA_T_LOG="+log); !ok {
		t.Fatalf("a clean directory was refused:\n%s", out)
	}
	if data, _ := os.ReadFile(log); !strings.Contains(string(data), clean+" /setowner *S-1-5-32-544 /T /C /Q") {
		t.Fatalf("the owner was not reset for the directory and what it holds: %q", data)
	}
	fresh := filepath.Join(base, "fresh")
	if out, ok := harness(t, "Initialize-WeaDirectory '"+fresh+"'", "WEA_T_LOG="+log); !ok {
		t.Fatalf("a new directory: %s", out)
	}
	if info, err := os.Stat(fresh); err != nil || !info.IsDir() {
		t.Fatal("the directory was not made")
	}

	// The directory itself is a link.
	link := filepath.Join(base, "link")
	if err := os.Symlink(elsewhere, link); err != nil {
		t.Fatal(err)
	}
	// A link deep inside.
	deep := filepath.Join(base, "deep")
	if err := os.MkdirAll(filepath.Join(deep, "state"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(elsewhere, filepath.Join(deep, "state", "80")); err != nil {
		t.Fatal(err)
	}
	for _, dir := range []string{link, deep} {
		os.Remove(log)
		out, ok := harness(t, "Initialize-WeaDirectory '"+dir+"'", "WEA_T_LOG="+log)
		if ok || !strings.Contains(out, "a link to another place") {
			t.Fatalf("%s was taken over:\n%s", dir, out)
		}
		if _, err := os.Stat(log); err == nil {
			t.Fatalf("icacls ran on %s, which holds a link", dir)
		}
	}
	// A file where the directory should be.
	file := filepath.Join(base, "file")
	os.WriteFile(file, []byte("x"), 0o644)
	if out, ok := harness(t, "Initialize-WeaDirectory '"+file+"'", "WEA_T_LOG="+log); ok {
		t.Fatalf("a file was taken for a directory:\n%s", out)
	}
}

type winRelease struct {
	bin, manifest, pub, pubSum, fakeLog string
}

// newWinRelease is a Windows bundle in a temporary directory: frontdoor.exe
// and attach.exe (text files: nothing runs them), a packsign.exe built for
// this machine, SHA256SUMS listing the two programs, its signature, and the
// release key. fake makes packsign.exe a script that says "verified" to
// anything and logs that it ran.
func newWinRelease(t *testing.T, fake bool) *winRelease {
	t.Helper()
	dir := t.TempDir()
	r := &winRelease{bin: filepath.Join(dir, "windows-amd64"), manifest: filepath.Join(dir, "SHA256SUMS"),
		pub: filepath.Join(dir, "release.pub"), fakeLog: filepath.Join(dir, "fake.log")}
	os.MkdirAll(r.bin, 0o755)
	var lines strings.Builder
	for _, p := range []string{"frontdoor.exe", "attach.exe"} {
		body := "program " + p
		os.WriteFile(filepath.Join(r.bin, p), []byte(body), 0o755)
		fmt.Fprintf(&lines, "%x  windows-amd64/%s\n", sha256.Sum256([]byte(body)), p)
	}
	packsign := filepath.Join(r.bin, "packsign.exe")
	if fake {
		os.WriteFile(packsign, []byte("#!/bin/sh\necho ran >>"+r.fakeLog+"\nexit 0\n"), 0o755)
	} else if out, err := exec.Command("go", "build", "-o", packsign, "web-edge-agent/cmd/packsign").CombinedOutput(); err != nil {
		t.Fatalf("go build packsign: %v: %s", err, out)
	}
	os.WriteFile(r.manifest, []byte(lines.String()), 0o644)
	_, key, _ := ed25519.GenerateKey(rand.Reader)
	os.WriteFile(filepath.Join(dir, "SHA256SUMS.sig"), ed25519.Sign(key, pack.ManifestMessage([]byte(lines.String()))), 0o644)
	der, _ := x509.MarshalPKIXPublicKey(key.Public())
	pubPEM := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})
	os.WriteFile(r.pub, pubPEM, 0o644)
	sum := sha256.Sum256(pubPEM)
	r.pubSum = hex.EncodeToString(sum[:])
	return r
}

func (r *winRelease) verify(t *testing.T, extra string, signed map[string]string) (string, bool) {
	t.Helper()
	var spec []string
	for name, value := range signed {
		spec = append(spec, filepath.Join(r.bin, name)+"="+value)
	}
	snippet := fmt.Sprintf(`Invoke-WeaReleaseVerify -Manifest '%s' -ReleasePub '%s' -BinDir '%s' -Files @('%s', '%s') %s`,
		r.manifest, r.pub, r.bin, filepath.Join(r.bin, "frontdoor.exe"), filepath.Join(r.bin, "attach.exe"), extra)
	return harness(t, snippet, "WEA_T_SIGNED="+strings.Join(spec, ";"), "WEA_T_LOG="+filepath.Join(t.TempDir(), "icacls.log"))
}

// S-49 on Windows: the release key is pinned, the bundle's packsign.exe is
// run only when its Authenticode signature is valid, and every program must
// be signed and listed.
func TestWindowsReleaseVerification(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the fake packsign.exe is a shell script")
	}
	allSigned := map[string]string{"packsign.exe": "Valid/AB12", "frontdoor.exe": "Valid/AB12", "attach.exe": "Valid/AB12"}

	r := newWinRelease(t, false)
	if out, ok := r.verify(t, "-ReleasePubSha256 "+r.pubSum, allSigned); !ok || !strings.Contains(out, "release manifest signature verified") {
		t.Fatalf("a good release was refused:\n%s", out)
	}
	if out, ok := r.verify(t, "-ReleasePubSha256 "+r.pubSum+" -SignerThumbprint ab12", allSigned); !ok {
		t.Fatalf("the signer's thumbprint was not matched:\n%s", out)
	}
	for name, c := range map[string]struct {
		extra  string
		signed map[string]string
		want   string
	}{
		"unpinned key":        {"", allSigned, "not the pinned release key"},
		"another signer":      {"-ReleasePubSha256 " + r.pubSum + " -SignerThumbprint CD34", allSigned, "not CD34"},
		"unsigned program":    {"-ReleasePubSha256 " + r.pubSum, map[string]string{"packsign.exe": "Valid/AB12", "frontdoor.exe": "Valid/AB12"}, "attach.exe has no valid Authenticode signature"},
		"packsign in bundle":  {"-ReleasePubSha256 " + r.pubSum + " -Packsign '" + filepath.Join(r.bin, "packsign.exe") + "'", allSigned, "is in the bundle"},
		"hash-mismatched sum": {"-ReleasePubSha256 " + strings.Repeat("0", 64), allSigned, "not the pinned release key"},
	} {
		if out, ok := r.verify(t, c.extra, c.signed); ok || !strings.Contains(out, c.want) {
			t.Errorf("%s: want a refusal saying %q:\n%s", name, c.want, out)
		}
	}

	// An unsigned packsign.exe in the bundle is never run.
	fake := newWinRelease(t, true)
	out, ok := fake.verify(t, "-ReleasePubSha256 "+fake.pubSum, map[string]string{"frontdoor.exe": "Valid/AB12", "attach.exe": "Valid/AB12"})
	if ok || !strings.Contains(out, "packsign.exe has no valid Authenticode signature") {
		t.Fatalf("an unsigned packsign.exe was accepted:\n%s", out)
	}
	if _, err := os.Stat(fake.fakeLog); err == nil {
		t.Fatal("the unsigned packsign.exe was run")
	}
	// A packsign from elsewhere checks the signature; a manifest that was
	// changed after signing does not pass.
	outside := filepath.Join(t.TempDir(), "packsign.exe")
	if out, err := exec.Command("go", "build", "-o", outside, "web-edge-agent/cmd/packsign").CombinedOutput(); err != nil {
		t.Fatalf("go build: %v: %s", err, out)
	}
	if out, ok := fake.verify(t, "-ReleasePubSha256 "+fake.pubSum+" -Packsign '"+outside+"'", map[string]string{"frontdoor.exe": "Valid/AB12", "attach.exe": "Valid/AB12"}); !ok {
		t.Fatalf("an outside packsign was refused:\n%s", out)
	}
	data, _ := os.ReadFile(fake.manifest)
	os.WriteFile(fake.manifest, append(data, []byte(strings.Repeat("1", 64)+"  windows-amd64/extra.exe\n")...), 0o644)
	if out, ok := fake.verify(t, "-ReleasePubSha256 "+fake.pubSum+" -Packsign '"+outside+"'", allSigned); ok || !strings.Contains(out, "does not verify") {
		t.Fatalf("a changed manifest passed:\n%s", out)
	}
}

// The install scripts verify through wea-common.ps1, verification is the
// default, no script runs the bundle's packsign.exe on its own, and the
// directories are taken over with Initialize-WeaDirectory.
func TestWindowsScriptsUseTheCommonChecks(t *testing.T) {
	for _, name := range []string{"install.ps1", "setup.ps1", filepath.Join("agent", "install-agent.ps1"), filepath.Join("agent", "upgrade-agent.ps1")} {
		text := code(read(t, name))
		if !strings.Contains(text, "wea-common.ps1") || !strings.Contains(text, "Invoke-WeaReleaseVerify") {
			t.Errorf("%s does not verify through wea-common.ps1", name)
		}
		if strings.Contains(text, "'packsign.exe'") {
			t.Errorf("%s runs packsign.exe on its own", name)
		}
	}
	for _, name := range []string{"install.ps1", "setup.ps1", filepath.Join("agent", "install-agent.ps1")} {
		if !strings.Contains(read(t, name), "[switch] $Unverified") {
			t.Errorf("%s has no -Unverified: verification would not be the default", name)
		}
	}
	install := code(read(t, "install.ps1"))
	for _, want := range []string{
		"foreach ($dir in $InstallDir, $DataDir, $stateDir, $logDir) { Initialize-WeaDirectory $dir }",
		"Set-Dacl $InstallDir 'D:PAI(A;OICI;FA;;;BA)(A;OICI;FA;;;SY)(A;OICI;0x1200a9;;;BU)'",
		"        Initialize-WeaDirectory $own",
	} {
		if !strings.Contains(install, want) {
			t.Errorf("install.ps1 no longer holds %s", want)
		}
	}
	if strings.Contains(install, "New-Item -ItemType Directory -Force -Path $InstallDir") {
		t.Error("install.ps1 still takes the directories as they are")
	}
	agent := code(read(t, filepath.Join("agent", "install-agent.ps1")))
	for _, want := range []string{
		"foreach ($dir in $InstallDir, $DataDir) { Initialize-WeaDirectory $dir }",
		"Set-Dacl $InstallDir 'D:PAI(A;OICI;FA;;;BA)(A;OICI;FA;;;SY)(A;OICI;0x1200a9;;;BU)'",
		"foreach ($dir in $logDir, $agentLogDir, $notifyLogDir) { Initialize-WeaDirectory $dir }",
	} {
		if !strings.Contains(agent, want) {
			t.Errorf("install-agent.ps1 no longer holds %s", want)
		}
	}
	// The package carries the shared file beside setup.ps1.
	if !strings.Contains(read(t, filepath.Join("..", "..", "packaging", "windows", "wea.wxs")), `Name="wea-common.ps1" Source="$(var.DeployDir)/wea-common.ps1"`) {
		t.Error("the .msi does not carry wea-common.ps1")
	}
}

// The rc.17 rollout: after an upgrade of the front door programs the agent
// reported them as drift. upgrade-frontdoor.ps1 records the programs it
// replaced, and only those, after the upgrade and after -Rollback.
func TestWindowsUpgradeFrontdoorRecordsIntegrity(t *testing.T) {
	text := code(read(t, "upgrade-frontdoor.ps1"))
	for _, want := range []string{
		"& $agentExe integrity -dir $AgentDataDir -config $agentCfg -accept -only $only",
		"Save-Integrity @(@(if ($hasFrontdoorPrev) { 'binary:frontdoor' }) + @(if ($hasAttachPrev) { 'binary:attach' }))",
		"$replacedItems = @(@(if ($doFrontdoor) { 'binary:frontdoor' }) + @(if ($doAttach) { 'binary:attach' }))",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("upgrade-frontdoor.ps1 no longer holds %s", want)
		}
	}
	// The record follows the programs: once after the swap and before the
	// check, so the agent never sees new programs under an old record, and
	// once more when a failed check puts the previous programs back.
	swap := strings.Index(text, "Invoke-WeaSwap -Stop { Stop-AllServices } -Start { Start-AllServices } -Moves $moves")
	record := strings.Index(text, "Save-Integrity $replacedItems")
	check := -1
	if record >= 0 {
		check = record + strings.Index(text[record:], "if (Test-Healthy)")
	}
	if swap < 0 || record < swap || check < record {
		t.Error("upgrade-frontdoor.ps1 does not record the programs between the swap and the check")
	}
	if n := strings.Count(text, "Save-Integrity $replacedItems"); n != 2 {
		t.Errorf("upgrade-frontdoor.ps1 records the replaced programs %d times, want 2: after the swap and after a put-back", n)
	}
	back := strings.LastIndex(text, "Save-Integrity $replacedItems")
	if moved := strings.LastIndex(text[:back], "Invoke-WeaSwap"); moved <= record {
		t.Error("upgrade-frontdoor.ps1 does not record the previous programs after it puts them back")
	}
	if strings.Contains(text, "-accept |") || strings.Contains(text, "-accept\n") {
		t.Error("upgrade-frontdoor.ps1 accepts the whole record")
	}
}

// The automation key of a release is the file rules-auto.pub beside the
// manifest, and only when the signed manifest lists it under that name. The
// agent's install and upgrade scripts place it after the release verified,
// and the upgrade records it in the integrity record by itself.
func TestWindowsAutomationKey(t *testing.T) {
	dir := t.TempDir()
	manifest := filepath.Join(dir, "SHA256SUMS")
	key := []byte("-----BEGIN PUBLIC KEY-----\nZml4dHVyZSBhdXRvbWF0aW9uIGtleQ==\n-----END PUBLIC KEY-----\n")
	sum := sha256.Sum256(key)
	listed := hex.EncodeToString(sum[:]) + "  rules-auto.pub\n"
	ask := func(lines string) (string, bool) {
		t.Helper()
		if err := os.WriteFile(manifest, []byte(strings.Repeat("0", 64)+"  windows-amd64/agent.exe\n"+lines), 0o644); err != nil {
			t.Fatal(err)
		}
		return harness(t, fmt.Sprintf(`    "KEY=[$(Get-WeaRulesAutoKey '%s')]"`, manifest), "WEA_T_LOG="+filepath.Join(t.TempDir(), "icacls.log"))
	}
	// A release without the file and without the line has no automation
	// key. A manifest that lists the key ships it: without the file the
	// release is not whole.
	if out, ok := ask(""); !ok || !strings.Contains(out, "KEY=[]") {
		t.Fatalf("no file beside the manifest:\n%s", out)
	}
	if out, ok := ask(listed); ok || !strings.Contains(out, "lists rules-auto.pub") || !strings.Contains(out, "The release is not whole. Nothing was changed") {
		t.Fatalf("listed and no file beside the manifest:\n%s", out)
	}
	// Listed for another place, it is not the key beside the manifest.
	if out, ok := ask(hex.EncodeToString(sum[:]) + "  windows-amd64/rules-auto.pub\n"); !ok || !strings.Contains(out, "KEY=[]") {
		t.Fatalf("a line for another file:\n%s", out)
	}
	file := filepath.Join(dir, "rules-auto.pub")
	if err := os.WriteFile(file, key, 0o644); err != nil {
		t.Fatal(err)
	}
	if out, ok := ask(listed); !ok || !strings.Contains(out, "KEY=["+file+"]") {
		t.Fatalf("a listed key:\n%s", out)
	}
	for name, lines := range map[string]string{
		"not listed":          "",
		"listed as a program": hex.EncodeToString(sum[:]) + "  windows-amd64/rules-auto.pub\n",
		"another hash":        strings.Repeat("1", 64) + "  rules-auto.pub\n",
	} {
		if out, ok := ask(lines); ok || !strings.Contains(out, "as rules-auto.pub. The release is not authentic") {
			t.Errorf("%s: want a refusal:\n%s", name, out)
		}
	}

	install := code(read(t, filepath.Join("agent", "install-agent.ps1")))
	verified := strings.Index(install, "Invoke-WeaReleaseVerify")
	asked := strings.Index(install, "Get-WeaRulesAutoKey $Manifest")
	placed := strings.Index(install, "Join-Path $DataDir 'rules-auto.pub'")
	if verified < 0 || asked < verified || placed < asked || strings.Count(install, "Get-WeaRulesAutoKey") != 1 {
		t.Errorf("install-agent.ps1: verified at %d, the automation key read at %d and placed at %d", verified, asked, placed)
	}
	upgrade := code(read(t, filepath.Join("agent", "upgrade-agent.ps1")))
	verified = strings.Index(upgrade, "Invoke-WeaReleaseVerify")
	asked = strings.Index(upgrade, "Get-WeaRulesAutoKey $Manifest")
	// Every key is checked before one is placed.
	if first := strings.Index(upgrade, "Copy-Item -LiteralPath $ReleasePub"); first < 0 || asked > first || strings.Count(upgrade, "Get-WeaRulesAutoKey") != 1 {
		t.Errorf("upgrade-agent.ps1: the automation key is read at %d, the release key placed at %d", asked, first)
	}
	if verified < 0 || asked < verified || !strings.Contains(upgrade, "Join-Path $DataDir 'rules-auto.pub'") {
		t.Errorf("upgrade-agent.ps1: verified at %d, the automation key read at %d", verified, asked)
	}
	if !strings.Contains(upgrade, "-accept -only key:rules-auto.pub") || !strings.Contains(upgrade, "$script:autoPlaced = $true") {
		t.Error("upgrade-agent.ps1 does not record the automation key it placed")
	}
}
