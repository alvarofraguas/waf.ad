// Package windowsdeploy holds the checks of the Windows deploy scripts that
// can be made without a Windows host: what the scripts must and must not
// hold, that they pass the PowerShell parser, and, where PowerShell is
// installed, the account checks of install-agent.ps1 run against stubbed
// host answers. Nothing is installed and no host is changed.
//
// The checks that need Windows itself (a process running as the front door's
// account is denied notify.env and the pipes, a killed front door is back
// within five seconds, a thousand forced crashes) are test\Test-Services.ps1,
// which runs on a Windows machine kept for testing or a Windows runner and
// writes what it measured.
package windowsdeploy

import (
	"crypto/sha1"
	"encoding/binary"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"unicode/utf16"
)

var scripts = []string{
	"install.ps1", "uninstall.ps1", "setup.ps1", "upgrade-frontdoor.ps1", "wea-common.ps1",
	filepath.Join("agent", "install-agent.ps1"), filepath.Join("agent", "uninstall-agent.ps1"), filepath.Join("agent", "upgrade-agent.ps1"),
	filepath.Join("test", "Test-Services.ps1"),
}

func read(t *testing.T, name string) string {
	t.Helper()
	data, err := os.ReadFile(name)
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

// code is the script without its comment lines and its help block, so that a
// sentence about what an older install did is not taken for a command.
func code(text string) string {
	if i := strings.Index(text, "#>"); i >= 0 {
		text = text[i+2:]
	}
	var out []string
	for _, line := range strings.Split(text, "\n") {
		if !strings.HasPrefix(strings.TrimSpace(line), "#") {
			out = append(out, line)
		}
	}
	return strings.Join(out, "\n")
}

func powershell(t *testing.T) string {
	t.Helper()
	for _, name := range []string{"pwsh", "powershell"} {
		if path, err := exec.LookPath(name); err == nil {
			return path
		}
	}
	t.Skip("PowerShell is not installed")
	return ""
}

// serviceSID is the SID of the account NT SERVICE\name as Windows derives
// it: S-1-5-80 and the SHA-1 of the upper-case UTF-16 name as five numbers.
func serviceSID(name string) string {
	units := utf16.Encode([]rune(strings.ToUpper(name)))
	raw := make([]byte, 2*len(units))
	for i, u := range units {
		binary.LittleEndian.PutUint16(raw[2*i:], u)
	}
	sum := sha1.Sum(raw)
	sid := "S-1-5-80"
	for i := 0; i < len(sum); i += 4 {
		sid += fmt.Sprintf("-%d", binary.LittleEndian.Uint32(sum[i:]))
	}
	return sid
}

func TestServiceSID(t *testing.T) {
	// The published SID of NT SERVICE\TrustedInstaller.
	if got := serviceSID("TrustedInstaller"); got != "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464" {
		t.Fatalf("serviceSID: %s", got)
	}
}

// The four programs are services with recovery actions, not
// scheduled tasks.
func TestProgramsAreServices(t *testing.T) {
	install, agent := code(read(t, "install.ps1")), code(read(t, filepath.Join("agent", "install-agent.ps1")))
	for name, text := range map[string]string{"install.ps1": install, "agent/install-agent.ps1": agent} {
		for _, gone := range []string{"Register-ScheduledTask", "New-ScheduledTaskAction", "New-ScheduledTaskTrigger", "Start-ScheduledTask", "RestartCount"} {
			if strings.Contains(text, gone) {
				t.Errorf("%s still holds %s: the programs are services", name, gone)
			}
		}
		for _, needed := range []string{
			// Restart after one second, and the last action repeats: no limit.
			`Invoke-Sc @('failure', $Name, 'reset=', '86400', 'actions=', 'restart/1000/restart/1000/restart/1000')`,
			`Invoke-Sc @('failureflag', $Name, '1')`,
			`Invoke-Sc @('sidtype', $Name, 'unrestricted')`,
			"New-Service -Name $Name -BinaryPathName $CommandLine",
			// The scheduled tasks of an older install go.
			"Unregister-ScheduledTask -TaskName $_.TaskName -Confirm:$false",
			// A service never starts under another account than asked for.
			"it was not started",
		} {
			if !strings.Contains(text, needed) {
				t.Errorf("%s no longer holds %s", name, needed)
			}
		}
	}
	for _, needed := range []string{
		`Install-Service -Name $door.Name`, `-Account $door.Account`, `Account = "NT SERVICE\$name"`,
		`Install-Service -Name $supervisorService`, `-Account 'LocalSystem'`,
		// The program path is quoted: a path with a space is one program.
		`('"' + $frontdoorExe + '"'), '-log-file'`, `('"' + $script:AttachExe + '"'), '-log-file'`,
		"'-wait-for-port'",
	} {
		if !strings.Contains(install, needed) {
			t.Errorf("install.ps1 no longer holds %s", needed)
		}
	}
	// The supervisor must run when the front door does not: no dependency.
	if i := strings.Index(install, "Install-Service -Name $supervisorService"); i < 0 || strings.Contains(install[i:], "-DependsOn") {
		t.Error("the supervisor service depends on another service")
	}
	for _, needed := range []string{
		`Install-Service -Name 'wea-agent'`, `Install-Service -Name 'wea-notify'`, `-DependsOn @('wea-agent')`,
		`'notify', '-socket', $pipe, '-env-file', ('"' + $envPath + '"')`,
		`('"' + $agentExe + '"'), '-log-file'`,
	} {
		if !strings.Contains(agent, needed) {
			t.Errorf("install-agent.ps1 no longer holds %s", needed)
		}
	}
	// No PowerShell between the service manager and the notifier.
	if strings.Contains(agent, "powershell.exe") || strings.Contains(agent, "$starterText") {
		t.Error("install-agent.ps1 starts the notifier through PowerShell again")
	}

	// Uninstall removes the services, and the tasks of an older install.
	for name, needed := range map[string][]string{
		"uninstall.ps1": {"Get-Service -Name 'wea-frontdoor-*'", "Get-Service -Name 'wea-attach-supervise'", "Invoke-Sc @('delete', $door.Name)", "Invoke-Sc @('delete', $supervisor.Name)", "Unregister-ScheduledTask"},
		filepath.Join("agent", "uninstall-agent.ps1"): {"foreach ($name in 'wea-notify', 'wea-agent')", "& sc.exe delete $name", "Unregister-ScheduledTask"},
		filepath.Join("agent", "upgrade-agent.ps1"):   {"Stop-Service -Name $name -Force", "Start-Service -Name $name", "(Get-Service -Name $name).Status"},
	} {
		text := code(read(t, name))
		for _, n := range needed {
			if !strings.Contains(text, n) {
				t.Errorf("%s no longer holds %s", name, n)
			}
		}
	}
}

// The front door and the notifier are different accounts, and
// neither script gives anything to an account the two could share.
func TestNoAccessForSharedAccounts(t *testing.T) {
	install, agent := code(read(t, "install.ps1")), code(read(t, filepath.Join("agent", "install-agent.ps1")))
	for name, text := range map[string]string{"install.ps1": install, "agent/install-agent.ps1": agent} {
		for _, line := range strings.Split(text, "\n") {
			// The only thing done with LOCAL SERVICE is removing its entries.
			if strings.Contains(line, "S-1-5-19") && strings.Contains(line, "icacls") && !strings.Contains(line, "/remove:g '*S-1-5-19'") {
				t.Errorf("%s: %s", name, strings.TrimSpace(line))
			}
			if strings.Contains(line, "/grant") && strings.Contains(line, "S-1-5-19") {
				t.Errorf("%s gives access to LOCAL SERVICE: %s", name, strings.TrimSpace(line))
			}
		}
		if strings.Contains(text, `NT AUTHORITY\LOCAL SERVICE`) || strings.Contains(text, "S-1-1-0") || strings.Contains(text, "S-1-5-11") {
			t.Errorf("%s names LOCAL SERVICE, Everyone or Authenticated Users as an account", name)
		}
	}
	for _, needed := range []string{
		// The data directory: Administrators, SYSTEM, the front door
		// accounts read-only. Nothing for the notifier.
		`$dataSddl = 'D:PAI(A;OICI;FA;;;BA)(A;OICI;FA;;;SY)' + (($doors | ForEach-Object { "(A;OICI;0x1200a9;;;$($_.Sid))" }) -join '')`,
		"Set-Dacl $DataDir $dataSddl",
		// Each front door writes its own state and log, and only those.
		`foreach ($own in (Join-Path $stateDir ([string] $door.Port)), (Join-Path $logDir $door.Name)) {`,
		"Set-SidAccess $own $door.Sid 'Modify' -Inherit",
		"-Privileges 'SeChangeNotifyPrivilege'",
	} {
		if !strings.Contains(install, needed) {
			t.Errorf("install.ps1 no longer holds %s", needed)
		}
	}
	if strings.Contains(install, "wea-notify") {
		t.Error("install.ps1 names the notifier: the front door's data is not the notifier's")
	}
	for _, needed := range []string{
		`[string] $NotifierAccount = 'NT SERVICE\wea-notify'`,
		// notify.env: Administrators, SYSTEM and the notifier, whole list.
		`Set-Dacl $envPath ("D:PAI(A;;FA;;;BA)(A;;FA;;;SY)(A;;FR;;;$sid)")`,
		`$config = [ordered]@{ host = $HostName; notifier_sid = $sid; sites = $siteList }`,
		"if ($sid -in (Get-FrontDoorSids)) {",
	} {
		if !strings.Contains(agent, needed) {
			t.Errorf("install-agent.ps1 no longer holds %s", needed)
		}
	}
	// The refusals come before anything on the host is changed.
	refusal, change := strings.Index(agent, "if ($sid -in (Get-FrontDoorSids)) {"), strings.Index(agent, "\nNew-Item ")
	if first := strings.Index(agent, "Initialize-WeaDirectory "); first >= 0 && (change < 0 || first < change) {
		change = first
	}
	if refusal < 0 || change < 0 || refusal > change {
		t.Error("install-agent.ps1 changes the host before it has checked the notifier account")
	}
	if strings.Contains(agent, "frontdoor") && strings.Contains(agent, "(A;OICI;0x1200a9;;;$") {
		t.Error("install-agent.ps1 gives a front door account access to the agent's data")
	}
}

// Every program is started with its capped log file.
func TestEveryServiceHasALog(t *testing.T) {
	install, agent := code(read(t, "install.ps1")), code(read(t, filepath.Join("agent", "install-agent.ps1")))
	if n := strings.Count(install, "'-log-file'"); n != 2 {
		t.Errorf("install.ps1 passes -log-file %d times, want 2 (front door, supervisor)", n)
	}
	if n := strings.Count(agent, "'-log-file'"); n != 2 {
		t.Errorf("install-agent.ps1 passes -log-file %d times, want 2 (agent, notifier)", n)
	}
	for _, old := range []string{"AppendAllText", "run-notify.ps1' -", "2>&1 | ForEach-Object"} {
		if strings.Contains(agent, old) {
			t.Errorf("install-agent.ps1 still holds %s: the notifier's log is the capped file", old)
		}
	}
	// The retention is stated where the operator reads it.
	for _, name := range []string{"install.ps1", filepath.Join("agent", "install-agent.ps1"), filepath.Join("..", "README.md")} {
		if text := read(t, name); !strings.Contains(text, "20 MiB") {
			t.Errorf("%s does not state the log retention", name)
		}
	}
}

func TestScriptsParse(t *testing.T) {
	shell := powershell(t)
	check := `$bad = 0
foreach ($f in $args) {
    $e = $null
    [void][System.Management.Automation.Language.Parser]::ParseFile((Resolve-Path $f), [ref]$null, [ref]$e)
    $e | ForEach-Object { "$f line $($_.Extent.StartLineNumber): $($_.Message)" }
    $bad += $e.Count
}
exit $bad
`
	file := filepath.Join(t.TempDir(), "parse.ps1")
	if err := os.WriteFile(file, []byte(check), 0o600); err != nil {
		t.Fatal(err)
	}
	out, err := exec.Command(shell, append([]string{"-NoProfile", "-NonInteractive", "-File", file}, scripts...)...).CombinedOutput()
	if err != nil {
		t.Fatalf("the PowerShell parser refused a script: %v\n%s", err, out)
	}
}

// between returns the part of text from the line that starts with from up to
// the line that starts with to.
func between(t *testing.T, text, from, to string) string {
	t.Helper()
	i := strings.Index(text, "\n"+from)
	if i < 0 {
		t.Fatalf("the script no longer holds %q", from)
	}
	j := strings.Index(text[i:], "\n"+to)
	if j < 0 {
		t.Fatalf("the script no longer holds %q after %q", to, from)
	}
	return text[i+1 : i+j+1]
}

// Install-agent.ps1 refuses a notifier
// account whose SID equals the front door's. The script's own functions and
// its own account checks are run by PowerShell. Only the host's answers are
// stubs: the services and tasks it lists, and the SID of an account name.
func TestNotifierAccountRefusals(t *testing.T) {
	shell := powershell(t)
	text := read(t, filepath.Join("agent", "install-agent.ps1"))
	functions := between(t, text, "function Assert-Plain", "$identity = ")
	checks := between(t, text, "# The notifier account, as a SID:", "$siteList = ")

	harness := `param([string] $NotifierAccount, [string] $DoorStartName = '', [string] $TaskUser = '')
Set-StrictMode -Version 2
$ErrorActionPreference = 'Stop'
` + functions + `
# The host: one front door service on port 80, and optionally a front door
# task of an older install.
function Get-CimInstance { param($ClassName, $Filter)
    $start = 'NT SERVICE\wea-frontdoor-80'
    if ($DoorStartName -ne '') { $start = $DoorStartName }
    if ($Filter -like "Name LIKE 'wea-frontdoor-%'") { return [pscustomobject]@{ Name = 'wea-frontdoor-80'; StartName = $start } }
}
function Get-ScheduledTask { param($TaskName, $ErrorAction)
    if ($TaskUser -ne '') { return [pscustomobject]@{ TaskName = 'wea-frontdoor-443'; Principal = [pscustomobject]@{ UserId = $TaskUser } } }
}
function Get-Credential { param($UserName, $Message) return 'asked' }
function ConvertTo-Sid([string] $Account) {
    $known = @{
        'NT AUTHORITY\LOCAL SERVICE' = 'S-1-5-19'; 'LOCAL SERVICE' = 'S-1-5-19'; 'NT AUTHORITY\NETWORK SERVICE' = 'S-1-5-20'
        'NT AUTHORITY\SYSTEM' = 'S-1-5-18'; 'BUILTIN\Administrators' = 'S-1-5-32-544'; 'LAB\Administrator' = 'S-1-5-21-1-2-3-500'
        'LAB\shared' = 'S-1-5-21-1-2-3-1001'; 'LAB\wea-notify' = 'S-1-5-21-1-2-3-1002'; 'LAB\old-task' = 'S-1-5-21-1-2-3-1003'
    }
    if ($Account.StartsWith($env:COMPUTERNAME + '\')) { $Account = 'LAB' + $Account.Substring($env:COMPUTERNAME.Length) }
    if (-not $known.ContainsKey($Account)) { throw 'unknown account' }
    return $known[$Account]
}
try {
` + checks + `
} catch { Write-Output "REFUSED: $($_.Exception.Message)"; exit 3 }
Write-Output "ACCEPTED: $sid credential=$credential"
`
	file := filepath.Join(t.TempDir(), "refusals.ps1")
	if err := os.WriteFile(file, []byte(harness), 0o600); err != nil {
		t.Fatal(err)
	}
	door := serviceSID("wea-frontdoor-80")
	for _, c := range []struct {
		name, account, doorStart, taskUser string
		want                               string // "" for accepted, else a part of the refusal
		sid                                string
	}{
		{name: "the service's own account", account: `NT SERVICE\wea-notify`, sid: serviceSID("wea-notify")},
		{name: "own account, other case", account: `nt service\WEA-NOTIFY`, sid: serviceSID("wea-notify")},
		{name: "a dedicated local account", account: `LAB\wea-notify`, sid: "S-1-5-21-1-2-3-1002"},
		{name: "the front door's own account", account: `NT SERVICE\wea-frontdoor-80`, want: "account of another service"},
		{name: "the account of a front door that is not installed yet", account: `NT SERVICE\wea-frontdoor-443`, want: "account of another service"},
		{name: "another service's account", account: `NT SERVICE\W3SVC`, want: "account of another service"},
		{name: "LOCAL SERVICE", account: `NT AUTHORITY\LOCAL SERVICE`, want: "other programs on this host run as"},
		{name: "NETWORK SERVICE", account: `NT AUTHORITY\NETWORK SERVICE`, want: "other programs on this host run as"},
		{name: "SYSTEM", account: `NT AUTHORITY\SYSTEM`, want: "SYSTEM or as an administrator"},
		{name: "the built-in administrator", account: `LAB\Administrator`, want: "SYSTEM or as an administrator"},
		{name: "an account the host does not know", account: `LAB\nobody`, want: "is not an account on this host"},
		// The SID is what is compared: a front door set to run as a local
		// account makes that account the front door's.
		{name: "the account a front door service was set to", account: `LAB\shared`, doorStart: `LAB\shared`, want: "a front door on this host runs as"},
		{name: "the same, written as the service manager writes it", account: `LAB\shared`, doorStart: `.\shared`, want: "a front door on this host runs as"},
		{name: "the account of an older install's front door task", account: `LAB\old-task`, taskUser: `LAB\old-task`, want: "a front door on this host runs as"},
		{name: "a local account no front door uses", account: `LAB\wea-notify`, doorStart: `LAB\shared`, sid: "S-1-5-21-1-2-3-1002"},
	} {
		t.Run(c.name, func(t *testing.T) {
			cmd := exec.Command(shell, "-NoProfile", "-NonInteractive", "-File", file, "-NotifierAccount", c.account, "-DoorStartName", c.doorStart, "-TaskUser", c.taskUser)
			cmd.Env = append(os.Environ(), "COMPUTERNAME=LAB")
			out, _ := cmd.CombinedOutput()
			got := strings.TrimSpace(string(out))
			switch {
			case c.want == "" && got != "ACCEPTED: "+c.sid+" credential="+map[bool]string{true: "", false: "asked"}[strings.HasPrefix(c.sid, "S-1-5-80-")]:
				t.Fatalf("got %q, want the account accepted with SID %s", got, c.sid)
			case c.want != "" && (!strings.HasPrefix(got, "REFUSED: ") || !strings.Contains(got, c.want) || !strings.Contains(got, "NotifierAccount") && !strings.Contains(got, "notifier")):
				t.Fatalf("got %q, want a refusal that says %q", got, c.want)
			}
			if c.sid == door {
				t.Fatal("the test accepted the front door's SID")
			}
		})
	}

	// The script's own derivation of a service account's SID is the one
	// Windows uses: the front door SID it refuses is the real one.
	sidCheck := filepath.Join(t.TempDir(), "sid.ps1")
	if err := os.WriteFile(sidCheck, []byte(functions+"\nGet-ServiceSid 'TrustedInstaller'\nGet-ServiceSid 'wea-frontdoor-80'\nResolve-AccountSid 'NT SERVICE\\wea-frontdoor-80'\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	out, err := exec.Command(shell, "-NoProfile", "-NonInteractive", "-File", sidCheck).CombinedOutput()
	want := serviceSID("TrustedInstaller") + "\n" + door + "\n" + door
	if got := strings.Join(strings.Fields(string(out)), "\n"); err != nil || got != want {
		t.Fatalf("Get-ServiceSid: %v\n%s\nwant\n%s", err, out, want)
	}
	// install.ps1 and the test script carry the same function.
	for _, name := range []string{"install.ps1", filepath.Join("test", "Test-Services.ps1")} {
		if !strings.Contains(read(t, name), between(t, text, "function Get-ServiceSid", "}")+"}") {
			t.Errorf("%s derives a service SID differently from install-agent.ps1", name)
		}
	}
}

// A Windows attach to a web server other than IIS waits for the backend
// with -wait-for-port, not with the front door's health probe: the front
// door waits for its own backend port to be ready.
func TestFrontDoorWaitsForBackendPort(t *testing.T) {
	install := code(read(t, "install.ps1"))
	if !strings.Contains(install, "'-wait-for-port'") {
		t.Error("install.ps1 no longer passes -wait-for-port to the front door")
	}
}

// Windows does not replace or remove a program that runs. Every installer
// that swaps a binary stops the service first and handles a process that
// outlives the service stop.
func TestInstallersStopBeforeReplace(t *testing.T) {
	for name, text := range map[string]string{
		"uninstall.ps1": code(read(t, "uninstall.ps1")),
		filepath.Join("agent", "uninstall-agent.ps1"): code(read(t, filepath.Join("agent", "uninstall-agent.ps1"))),
	} {
		if !strings.Contains(text, "Stop-Service") {
			t.Errorf("%s does not stop services before replacing", name)
		}
		if !strings.Contains(text, "Stop-Process") {
			t.Errorf("%s does not stop lingering processes", name)
		}
	}
	upgrade := code(read(t, filepath.Join("agent", "upgrade-agent.ps1")))
	if !strings.Contains(upgrade, "Stop-Service") {
		t.Error("upgrade-agent.ps1 does not stop services before replacing")
	}
	if !strings.Contains(upgrade, "still running") {
		t.Error("upgrade-agent.ps1 does not check for lingering processes after stop")
	}
}

// PowerShell 5.1 ends a program at its first stderr line under Stop, which
// leaves no log and no enrollment. The notifier is started directly by the
// service manager, not through a PowerShell wrapper.
func TestNotifierStartsWithoutPowerShellWrapper(t *testing.T) {
	agent := code(read(t, filepath.Join("agent", "install-agent.ps1")))
	if strings.Contains(agent, "powershell.exe") || strings.Contains(agent, "$starterText") {
		t.Error("install-agent.ps1 wraps the notifier in PowerShell; it must start directly as a service")
	}
}

// icacls resolves "*SID" to an account name and refuses the SID of
// NT SERVICE\NAME before that service exists, as on the first install of
// the per-port front door accounts. Grants and removals for a service
// account's SID go through Set-SidAccess (the access list API), never
// icacls.
func TestServiceSidsAreNotGrantedWithIcacls(t *testing.T) {
	re := regexp.MustCompile(`icacls\.exe[^\n]*\*\$(\(\$door\.Sid\)|\{?sid\}?)`)
	for _, name := range []string{"install.ps1", "uninstall.ps1", filepath.Join("agent", "install-agent.ps1"), filepath.Join("agent", "uninstall-agent.ps1")} {
		data, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		if m := re.Find(data); m != nil {
			t.Errorf("%s grants a service account by SID with icacls: %s", name, m)
		}
	}
}

// The front door withholds its health
// answer while it waits for the public port, and the site leaves the
// port only at the move, so an installer that waits for health before the
// move never moves. Before the move it waits for the health listener to
// accept; after the move it waits for the full answer and puts the site back
// if it does not come.
func TestInstallerWaitsForHealthAfterTheMove(t *testing.T) {
	data, err := os.ReadFile("install.ps1")
	if err != nil {
		t.Fatal(err)
	}
	text := string(data)
	start := strings.Index(text, "foreach ($service in $doorServices) { Start-Service -Name $service }")
	move := strings.Index(text, "# 3. The move.")
	after := strings.Index(text, "is not healthy after the move")
	if start < 0 || move < 0 || after < 0 || !(start < move && move < after) {
		t.Fatalf("start %d, move %d, health after the move %d: want them in this order", start, move, after)
	}
	if strings.Contains(text[start:move], "Test-Health") {
		t.Error("install.ps1 waits for the health answer before the move; the front door gives it only once it holds the port")
	}
	if !strings.Contains(text[start:move], "Test-Accepts $health") {
		t.Error("install.ps1 does not check, before the move, that the front door's health listener is open")
	}
}

func TestSetupWizardSecurityAndOrder(t *testing.T) {
	setup := code(read(t, "setup.ps1"))
	// Strict notify.env ACL: Administrators, SYSTEM, and notifier SID only.
	if !strings.Contains(setup, `Set-Dacl $envPath ("D:PAI(A;;FA;;;BA)(A;;FA;;;SY)(A;;FR;;;$notifierSid)")`) {
		t.Error("setup.ps1 does not enforce strict notify.env DACL")
	}
	if strings.Contains(setup, `NT AUTHORITY\LOCAL SERVICE`) || strings.Contains(setup, "S-1-1-0") {
		t.Error("setup.ps1 references LOCAL SERVICE or Everyone")
	}
	// Ordered startup: install-agent with -NoStartNotify, integrity -accept,
	// status check, then Start-Service wea-notify last.
	// The -Upgrade path earlier in the file has its own status call, so
	// each step is looked for after the one before it.
	after := func(from int, needle string) int {
		if from < 0 {
			return -1
		}
		i := strings.Index(setup[from:], needle)
		if i < 0 {
			return -1
		}
		return from + i
	}
	noStart := strings.Index(setup, "NoStartNotify    = $true")
	accept := after(noStart, "integrity -dir $DataDir -config $configPath -accept")
	status := after(accept, "& $agentExe status -dir $DataDir")
	notifyStart := after(status, "Start-Service -Name 'wea-notify'")
	if noStart < 0 || accept < 0 || status < 0 || notifyStart < 0 {
		t.Fatalf("setup.ps1 startup order broken: NoStartNotify=%d integrity=%d status=%d startNotify=%d",
			noStart, accept, status, notifyStart)
	}
	// Supports -DetectOnly, -Upgrade, -Uninstall, and hidden secret prompts.
	for _, want := range []string{"[switch] $DetectOnly", "[switch] $Upgrade", "[switch] $Uninstall", "-AsSecureString"} {
		if !strings.Contains(setup, want) {
			t.Errorf("setup.ps1 missing %s", want)
		}
	}
}

// upgrade-agent.ps1 runs under Set-StrictMode: $want must be set before the
// -Sha256 path reads it, or "upgrade-agent.ps1 -Sha256 HEX" (no -Manifest)
// stops with "The variable '$want' cannot be retrieved".
func TestUpgradeAgentWantSetBeforeUse(t *testing.T) {
	text := code(read(t, filepath.Join("agent", "upgrade-agent.ps1")))
	set := strings.Index(text, "$want = ''")
	manifest := strings.Index(text, "if ($Manifest -ne '')")
	use := strings.Index(text, "if ($want -eq '')")
	if set < 0 || manifest < 0 || use < 0 || !(set < manifest && manifest < use) {
		t.Fatalf("$want set at %d, manifest branch at %d, first read at %d", set, manifest, use)
	}
	setup := code(read(t, "setup.ps1"))
	if !strings.Contains(setup, "$Params['Manifest'] = $Manifest") || !strings.Contains(setup, "Add-ReleaseParams $agParams\n        } else {") {
		t.Error("setup.ps1 -Upgrade does not hand the signed manifest to upgrade-agent.ps1")
	}
}

// uninstall.ps1 removes the front door's rollback copies with the programs, or
// Program Files\wea is left holding frontdoor.exe.prev and attach.exe.prev.
func TestUninstallRemovesRollbackCopies(t *testing.T) {
	text := code(read(t, "uninstall.ps1"))
	if !strings.Contains(text, `foreach ($file in $path, "$path.prev", "$path.prev.old")`) {
		t.Error("uninstall.ps1 leaves NAME.prev and NAME.prev.old behind")
	}
}

// The default probes go to the web server's loopback port. The public port
// is the front door after the attach, and it refuses Host 127.0.0.1 when the
// pack lists site hosts, so a probe there would stop setup.
func TestSetupProbesTheWebServer(t *testing.T) {
	text := code(read(t, "setup.ps1"))
	if !strings.Contains(text, `$Probes += "http://127.0.0.1:$($pair.Loopback)/"`) {
		t.Error("setup.ps1 probes the front door's public port, not the web server")
	}
	if strings.Contains(text, `$Probes += "http://127.0.0.1:$($pair.Public)/"`) {
		t.Error("setup.ps1 still probes the public port")
	}
}

// The files of the tree say where a test runs by what the machine is for,
// and name no place of anybody's own.
func TestTreeNamesNoPlaceOfItsOwn(t *testing.T) {
	root := filepath.Join("..", "..")
	for _, name := range []string{
		"deploy/windows/deploy_test.go", "deploy/windows/test/Test-Services.ps1", "scripts/package-linux.sh", "scripts/package-windows.sh",
	} {
		data, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(name)))
		if err != nil {
			t.Fatal(err)
		}
		if regexp.MustCompile(`(?i)\bla` + `b (host|build)\b`).Match(data) {
			t.Errorf("%s names such a place", name)
		}
	}
}
