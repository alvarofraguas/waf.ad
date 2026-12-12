package watchdeploy

// The watcher options of the agent's installers: install-agent.sh
// --watch-url/--watch-ca on a stub host, the environment file editing of
// install-agent.ps1 under pwsh where it is installed, and, on a Windows
// runner that opts in, the whole install-agent.ps1 with a probe that runs as
// the notifier's service account.

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha1"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/binary"
	"encoding/pem"
	"math/big"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"
	"unicode/utf16"
)

const agentInstaller = "../agent/install-agent.sh"

// fixtureCA writes a certificate made for this test and returns its path.
// With withKey the file also holds the key, as a ca.key copied by mistake
// would.
func fixtureCA(t *testing.T, dir string, withKey bool) string {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "fixture watcher CA"},
		NotBefore:             time.Now().Add(-time.Minute),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	data := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	name := "ca.crt"
	if withKey {
		keyDER, err := x509.MarshalPKCS8PrivateKey(key)
		if err != nil {
			t.Fatal(err)
		}
		data = append(data, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})...)
		name = "ca-and-key.pem"
	}
	path := filepath.Join(dir, name)
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// TestAgentEnroll: install-agent.sh --enroll-only installs the watcher's
// certificate where the notifier reads it, sets the two lines of notify.env
// and keeps every other line, and restarts only the notifier.
func TestAgentEnroll(t *testing.T) {
	h := newHost(t)
	etc := filepath.Join(h.dir, "etc-wea-agent")
	if err := os.MkdirAll(etc, 0o750); err != nil {
		t.Fatal(err)
	}
	ca := fixtureCA(t, h.dir, false)
	enroll := func(args ...string) (string, int) {
		return h.sh(agentInstaller, append([]string{"--enroll-only", "--etc", etc}, args...)...)
	}
	envFile := filepath.Join(etc, "notify.env")
	readEnv := func() string {
		data, err := os.ReadFile(envFile)
		if err != nil {
			t.Fatal(err)
		}
		return string(data)
	}

	// No agent on this host.
	if out, code := enroll("--watch-url", "https://10.0.0.6:8444", "--watch-ca", ca); code != 1 || !strings.Contains(out, "not installed") {
		t.Fatalf("enroll with no notify.env: exit %d: %s", code, out)
	}
	// The file as install-agent.sh leaves it, with the operator's values.
	before := "# Environment of wea-notify.service. Mode 0640 root:wea-notify.\n" +
		"WEA_TELEGRAM_BOT_TOKEN=fixture-not-a-token\nWEA_TELEGRAM_CHAT_ID=-100200300\nWEA_TELEGRAM_ALLOW_USER_IDS=42\n" +
		"WEA_OLLAMA_ENDPOINT=\nWEA_OLLAMA_MODEL=off\n"
	if err := os.WriteFile(envFile, []byte(before), 0o640); err != nil {
		t.Fatal(err)
	}

	// Refused, and nothing changed.
	for what, args := range map[string][]string{
		"an address alone":              {"--watch-url", "https://10.0.0.6:8444"},
		"a file alone":                  {"--watch-ca", ca},
		"neither":                       {},
		"plain http":                    {"--watch-url", "http://10.0.0.6:8444", "--watch-ca", ca},
		"an address with a path":        {"--watch-url", "https://10.0.0.6:8444/v1", "--watch-ca", ca},
		"an address with a space":       {"--watch-url", "https://10.0.0.6:8444 x", "--watch-ca", ca},
		"a missing file":                {"--watch-url", "https://10.0.0.6:8444", "--watch-ca", filepath.Join(h.dir, "none.crt")},
		"a file that is no certificate": {"--watch-url", "https://10.0.0.6:8444", "--watch-ca", envFile},
		"a file with the key":           {"--watch-url", "https://10.0.0.6:8444", "--watch-ca", fixtureCA(t, h.dir, true)},
		"a site":                        {"--watch-url", "https://10.0.0.6:8444", "--watch-ca", ca, "a:80"},
	} {
		if out, code := enroll(args...); code == 0 {
			t.Errorf("%s: accepted: %s", what, out)
		}
		if readEnv() != before {
			t.Fatalf("%s: refused but notify.env changed", what)
		}
		if _, err := os.Stat(filepath.Join(etc, "watch-ca.crt")); err == nil {
			t.Fatalf("%s: refused but a certificate was installed", what)
		}
		if log := h.calls(); log != "" {
			t.Fatalf("%s: refused but called:\n%s", what, log)
		}
	}

	out, code := enroll("--watch-url", "https://10.0.0.6:8444", "--watch-ca", ca)
	if code != 0 {
		t.Fatalf("enroll: exit %d: %s", code, out)
	}
	if !strings.Contains(out, "WEA_WATCH_ENROLL_TOKEN") {
		t.Errorf("the operator is not told where the token goes: %s", out)
	}
	log := strings.ReplaceAll(h.calls(), etc, "ETC")
	wantLines(t, "enroll", log, "install-file ETC/watch-ca.crt 0644 root:root", "chown root:wea-notify ETC/notify.env.", "systemctl restart wea-notify.service")
	if strings.Contains(log, "wea-agent.service") {
		t.Errorf("--enroll-only touched the agent's unit:\n%s", log)
	}
	want, _ := os.ReadFile(ca)
	if got, _ := os.ReadFile(filepath.Join(etc, "watch-ca.crt")); string(got) != string(want) {
		t.Error("the installed certificate is not the one given")
	}
	after := before + "WEA_WATCH_URL=https://10.0.0.6:8444\nWEA_WATCH_CA=/etc/wea-agent/watch-ca.crt\nWEA_WATCH_ENROLL_TOKEN=\n"
	if got := readEnv(); got != after {
		t.Errorf("notify.env:\n%s\nwant:\n%s", got, after)
	}
	if info, _ := os.Stat(envFile); info.Mode().Perm() != 0o640 {
		t.Errorf("notify.env has mode %o, want 0640", info.Mode().Perm())
	}
	if left, _ := filepath.Glob(envFile + ".*"); len(left) != 0 {
		t.Errorf("temporary files left: %v", left)
	}

	// A second run with another address, after the operator put a token in:
	// the address changes in place and the token is kept.
	withToken := strings.Replace(after, "WEA_WATCH_ENROLL_TOKEN=\n", "WEA_WATCH_ENROLL_TOKEN=fixture-one-time\n", 1)
	os.WriteFile(envFile, []byte(withToken), 0o640)
	if out, code := enroll("--watch-url", "https://[fd00::6]:9444", "--watch-ca", ca); code != 0 {
		t.Fatalf("second enroll: exit %d: %s", code, out)
	}
	if got, want := readEnv(), strings.Replace(withToken, "https://10.0.0.6:8444", "https://[fd00::6]:9444", 1); got != want {
		t.Errorf("notify.env after the second run:\n%s\nwant:\n%s", got, want)
	}
}

// The notifier's unit gives it the state directory the watcher's client
// certificate is kept in, so the Linux installer creates none.
func TestNotifierUnitHasStateDirectory(t *testing.T) {
	data, err := os.ReadFile("../agent/wea-notify.service")
	if err != nil {
		t.Fatal(err)
	}
	for _, line := range []string{"\nStateDirectory=wea-notify\n", "\nStateDirectoryMode=0700\n", "\nEnvironment=WEA_NOTIFY_STATE_DIR=/var/lib/wea-notify\n"} {
		if !strings.Contains(string(data), line) {
			t.Errorf("wea-notify.service has no %q", strings.TrimSpace(line))
		}
	}
}

const agentInstallerPS = "../../windows/agent/install-agent.ps1"

// psEncoded is a script as PowerShell's -EncodedCommand takes it.
func psEncoded(script string) string {
	units := utf16.Encode([]rune(script))
	raw := make([]byte, 2*len(units))
	for i, u := range units {
		binary.LittleEndian.PutUint16(raw[2*i:], u)
	}
	return base64.StdEncoding.EncodeToString(raw)
}

// TestWindowsInstallerText pins what install-agent.ps1 does for the watcher,
// on every platform: the parameters exist, the state directory's owner is
// set and its whole access list replaced with one that names the notifier's
// account ($sid: NT SERVICE\wea-notify unless -NotifierAccount says
// otherwise), the certificate is granted Read to the same account, and all
// of it happens before the notifier service is registered.
func TestWindowsInstallerText(t *testing.T) {
	data, err := os.ReadFile(agentInstallerPS)
	if err != nil {
		t.Fatal(err)
	}
	text := string(data)
	wantLines(t, "install-agent.ps1", text,
		"[string] $NotifierAccount = 'NT SERVICE\\wea-notify',",
		"[string] $WatchUrl = ''",
		"[string] $WatchCa = ''",
		"[string] $NotifierStateDir = ''",
		"'-WatchUrl and -WatchCa go together'",
		"$sid = Resolve-AccountSid $NotifierAccount",
		"Set-EnvLine $envPath 'WEA_NOTIFY_STATE_DIR'",
		// No link in it, Administrators own it and all it holds (wea-common.ps1).
		"Initialize-WeaDirectory $stateDir",
		"Set-Dacl $stateDir (\"D:PAI$fullSddl(A;OICI;0x1301bf;;;$sid)\")",
		"$caPath = Join-Path $DataDir 'watch-ca.crt'",
		"Set-EnvLine $envPath 'WEA_WATCH_URL' $WatchUrl",
		"Set-EnvLine $envPath 'WEA_WATCH_CA' $caPath",
		"icacls.exe $path /remove:g '*S-1-5-19'",
		"Set-SidAccess $path $sid 'Read'",
		"Install-Service -Name 'wea-notify'",
	)
	common, err := os.ReadFile("../../windows/wea-common.ps1")
	if err != nil {
		t.Fatal(err)
	}
	wantLines(t, "wea-common.ps1", string(common),
		"[IO.FileAttributes]::ReparsePoint",
		"function Initialize-WeaDirectory([string] $Path) {",
		"& icacls.exe $Path /setowner '*S-1-5-32-544' /T /C /Q",
	)
	// Nothing is granted to LOCAL SERVICE, the account of the older install.
	for _, line := range strings.Split(text, "\n") {
		if strings.Contains(line, "S-1-5-19") && strings.Contains(line, "icacls") && !strings.Contains(line, "/remove:g '*S-1-5-19'") {
			t.Errorf("install-agent.ps1 does more with LOCAL SERVICE than remove its entry: %s", strings.TrimSpace(line))
		}
	}
	// The token is never a parameter: a command line is logged.
	if strings.Contains(text, "$WatchToken") || strings.Contains(text, "$EnrollToken") {
		t.Error("install-agent.ps1 takes the enrollment token as a parameter")
	}
}

// TestWindowsSetEnvLine runs the installer's Set-EnvLine function, cut from
// the script by the PowerShell parser, on a notify.env in a temporary
// directory. Needs pwsh (any platform) or Windows PowerShell.
func TestWindowsSetEnvLine(t *testing.T) {
	shell, err := exec.LookPath("pwsh")
	if err != nil {
		if shell, err = exec.LookPath("powershell.exe"); err != nil {
			t.Skip("neither pwsh nor powershell.exe is installed")
		}
	}
	script, _ := filepath.Abs(agentInstallerPS)
	envFile := filepath.Join(t.TempDir(), "notify.env")
	before := "# comment\r\nWEA_TELEGRAM_BOT_TOKEN=fixture-not-a-token\r\nWEA_WATCH_URL=https://old.fixture.example:8444\r\nWEA_NOTIFY_STATE_DIR=\r\nWEA_WATCH_URL=https://twice.fixture.example\r\n"
	if err := os.WriteFile(envFile, []byte(before), 0o600); err != nil {
		t.Fatal(err)
	}
	driver := `$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 2
$e = $null; $t = $null
$ast = [System.Management.Automation.Language.Parser]::ParseFile($env:WEA_T_PS1, [ref]$t, [ref]$e)
if ($e.Count) { $e | ForEach-Object { "$_" }; exit 1 }
$fn = $ast.Find({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq 'Set-EnvLine' }, $false)
if (-not $fn) { 'no Set-EnvLine function'; exit 1 }
. ([scriptblock]::Create($fn.Extent.Text))
$f = $env:WEA_T_ENV
"1=" + (Set-EnvLine $f 'WEA_NOTIFY_STATE_DIR' 'C:\ProgramData\wea-notify-state' -IfEmpty)
"2=" + (Set-EnvLine $f 'WEA_NOTIFY_STATE_DIR' 'D:\other' -IfEmpty)
"3=" + (Set-EnvLine $f 'WEA_WATCH_URL' 'https://10.0.0.6:8444')
"4=" + (Set-EnvLine $f 'WEA_WATCH_CA' 'C:\ProgramData\wea-agent\watch-ca.crt')
"5=" + (Set-EnvLine $f 'WEA_WATCH_ENROLL_TOKEN' '' -IfEmpty)
"6=" + (Set-EnvLine $f 'WEA_NOTIFY_STATE_DIR' 'E:\explicit')
`
	out, code := run(t, []string{"WEA_T_PS1=" + script, "WEA_T_ENV=" + envFile}, shell, "-NoProfile", "-NonInteractive", "-Command", driver)
	if code != 0 {
		t.Fatalf("exit %d: %s", code, out)
	}
	got := strings.Join(strings.Fields(strings.ReplaceAll(out, "\r", "")), " ")
	want := `1=C:\ProgramData\wea-notify-state 2=C:\ProgramData\wea-notify-state 3=https://10.0.0.6:8444 4=C:\ProgramData\wea-agent\watch-ca.crt 5= 6=E:\explicit`
	if got != want {
		t.Errorf("values in force:\n%s\nwant:\n%s", got, want)
	}
	data, err := os.ReadFile(envFile)
	if err != nil {
		t.Fatal(err)
	}
	if strings.HasPrefix(string(data), "\xef\xbb\xbf") {
		t.Error("the file was written with a byte order mark; the notifier would not match its first line")
	}
	lines := strings.Split(strings.TrimSpace(strings.ReplaceAll(string(data), "\r", "")), "\n")
	wantFile := []string{
		"# comment",
		"WEA_TELEGRAM_BOT_TOKEN=fixture-not-a-token",
		"WEA_WATCH_URL=https://10.0.0.6:8444", // set in place; the second line of that name is gone
		`WEA_NOTIFY_STATE_DIR=E:\explicit`,
		`WEA_WATCH_CA=C:\ProgramData\wea-agent\watch-ca.crt`,
		"WEA_WATCH_ENROLL_TOKEN=",
	}
	if strings.Join(lines, "\n") != strings.Join(wantFile, "\n") {
		t.Errorf("notify.env:\n%s\nwant:\n%s", strings.Join(lines, "\n"), strings.Join(wantFile, "\n"))
	}
}

// envWindowsInstall opts a Windows runner in to TestWindowsInstallWatch,
// which installs and removes the agent's two services on the machine it
// runs on. Set it to 1 only on a throwaway runner, elevated.
const envWindowsInstall = "WEA_WINDOWS_INSTALL_TEST"

// TestWindowsInstallWatch is the Windows runner check: install-agent.ps1
// -WatchUrl -WatchCa, and nothing by hand, yields a notifier account that
// can read the watcher's certificate and write its state directory, and
// cannot write the agent's data directory. The probe runs as the notifier's
// own account, NT SERVICE\wea-notify: the service manager starts it in the
// place of the notifier's program, once (the way deploy/windows/test/
// Test-Services.ps1 probes an account). The watcher address is this
// machine's loopback: nothing leaves it.
func TestWindowsInstallWatch(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("runs on a Windows runner")
	}
	if os.Getenv(envWindowsInstall) != "1" {
		t.Skip(envWindowsInstall + "=1 is not set: this test installs services on the machine it runs on")
	}
	shell, err := exec.LookPath("powershell.exe")
	if err != nil {
		t.Fatal(err)
	}
	ps := func(args ...string) (string, int) {
		return run(t, nil, shell, append([]string{"-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass"}, args...)...)
	}
	// Below ProgramData, not the runner's profile: the probe's account has
	// no business in a user's profile.
	base, err := os.MkdirTemp(os.Getenv("ProgramData"), "wea-test-")
	if err != nil {
		t.Fatal(err)
	}
	bin, install, data, state := filepath.Join(base, "bin"), filepath.Join(base, "install"), filepath.Join(base, "data"), filepath.Join(base, "notify-state")
	if err := os.MkdirAll(bin, 0o755); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command("go", "build", "-o", filepath.Join(bin, "agent.exe"), "web-edge-agent/cmd/agent").CombinedOutput(); err != nil {
		t.Fatalf("go build: %v: %s", err, out)
	}
	// A public key made for this test; its private half is discarded.
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pubDER, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	pubFile := filepath.Join(base, "signing.pub")
	if err := os.WriteFile(pubFile, pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pubDER}), 0o644); err != nil {
		t.Fatal(err)
	}
	ca := fixtureCA(t, base, false)
	caBytes, _ := os.ReadFile(ca)

	installer, _ := filepath.Abs(agentInstallerPS)
	uninstaller, _ := filepath.Abs("../../windows/agent/uninstall-agent.ps1")
	t.Cleanup(func() {
		if out, code := ps("-File", uninstaller, "-InstallDir", install, "-DataDir", data, "-Purge"); code != 0 {
			t.Errorf("uninstall-agent.ps1: exit %d: %s", code, out)
		}
		os.RemoveAll(base)
	})

	out, code := ps("-File", installer, "-HostName", "web-fixture-01", "-Pub", pubFile, "-Sites", "fixture:80",
		"-BinDir", bin, "-InstallDir", install, "-DataDir", data, "-FrontDoorDataDir", filepath.Join(base, "no-front-door"),
		"-WatchUrl", "https://127.0.0.1:8444", "-WatchCa", ca, "-NotifierStateDir", state)
	if code != 0 {
		t.Fatalf("install-agent.ps1: exit %d: %s", code, out)
	}
	installedCA := filepath.Join(data, "watch-ca.crt")
	env, err := os.ReadFile(filepath.Join(data, "notify.env"))
	if err != nil {
		t.Fatal(err)
	}
	for _, line := range []string{"WEA_WATCH_URL=https://127.0.0.1:8444", "WEA_WATCH_CA=" + installedCA, "WEA_NOTIFY_STATE_DIR=" + state, "WEA_WATCH_ENROLL_TOKEN="} {
		if !strings.Contains(strings.ReplaceAll(string(env), "\r", "")+"\n", line+"\n") {
			t.Errorf("notify.env has no line %q:\n%s", line, env)
		}
	}

	// The probe, as the notifier's account: say who it is, read the
	// certificate, try to write the agent's data directory, and write the
	// answer into the state directory.
	result := filepath.Join(state, "probe.txt")
	probe := `$ErrorActionPreference = 'Stop'
$who = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
$n = ([IO.File]::ReadAllBytes('` + installedCA + `')).Length
$data = 'refused'
try { [IO.File]::WriteAllText('` + filepath.Join(data, "probe.txt") + `', 'x'); $data = 'WRITTEN' } catch { }
[IO.File]::WriteAllText('` + result + `', "sid=$who ca=$n data=$data")
`
	// The service's command line is replaced by the probe for one start
	// and put back. The probe does not answer the service manager, so the
	// start "fails" after the probe has finished; that is expected.
	swap := `$ErrorActionPreference = 'Stop'
$service = Get-CimInstance -ClassName Win32_Service -Filter "Name='wea-notify'"
"account=" + $service.StartName
$original = $service.PathName
Stop-Service -Name 'wea-notify' -Force
try {
    $command = '"' + (Join-Path $PSHOME 'powershell.exe') + '" -NoProfile -NonInteractive -EncodedCommand ` + psEncoded(probe) + `'
    $changed = Invoke-CimMethod -InputObject $service -MethodName Change -Arguments @{ PathName = $command }
    if ($changed.ReturnValue -ne 0) { throw "the command line of wea-notify could not be replaced by the probe ($($changed.ReturnValue))" }
    & sc.exe start wea-notify | Out-Null
    for ($i = 0; $i -lt 240 -and -not (Test-Path -LiteralPath '` + result + `'); $i++) { Start-Sleep -Milliseconds 250 }
    for ($i = 0; $i -lt 240 -and (Get-Service -Name 'wea-notify').Status -ne 'Stopped'; $i++) { Start-Sleep -Milliseconds 250 }
} finally {
    $restored = Invoke-CimMethod -InputObject (Get-CimInstance -ClassName Win32_Service -Filter "Name='wea-notify'") -MethodName Change -Arguments @{ PathName = $original }
    if ($restored.ReturnValue -ne 0) { "THE COMMAND LINE OF wea-notify WAS NOT PUT BACK" }
}
exit 0
`
	swapOut, code := ps("-Command", swap)
	if code != 0 {
		t.Fatalf("the probe as wea-notify: exit %d: %s", code, swapOut)
	}
	if !strings.Contains(strings.ToLower(swapOut), `account=nt service\wea-notify`) {
		t.Errorf("the notifier service does not run as its own account: %s", swapOut)
	}
	got, err := os.ReadFile(result)
	want := "sid=" + notifyServiceSID + " ca=" + strconv.Itoa(len(caBytes)) + " data=refused"
	if string(got) != want {
		t.Errorf("the probe as the notifier's account wrote %q (%v), want %q: it must run as NT SERVICE\\wea-notify, read the certificate, write the state directory and not write the data directory. %s", got, err, want, swapOut)
	}
}

// notifyServiceSID is the SID of NT SERVICE\wea-notify: S-1-5-80 and the
// SHA-1 of the upper-case service name in UTF-16, as five little-endian
// 32-bit numbers. It is the same on every host.
var notifyServiceSID = func() string {
	units := utf16.Encode([]rune("WEA-NOTIFY"))
	raw := make([]byte, 2*len(units))
	for i, u := range units {
		binary.LittleEndian.PutUint16(raw[2*i:], u)
	}
	sum := sha1.Sum(raw)
	sid := "S-1-5-80"
	for i := 0; i < 20; i += 4 {
		sid += "-" + strconv.FormatUint(uint64(binary.LittleEndian.Uint32(sum[i:])), 10)
	}
	return sid
}()
