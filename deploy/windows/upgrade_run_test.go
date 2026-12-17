package windowsdeploy

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// upgradeHost runs an upgrade script whole, on a machine that is not a
// Windows host. Only the host's answers are stand-ins: the services (stopped
// and started in a log, "running" between a start and a stop), the processes
// (two per installed program while the services run and the program carries
// the word GOOD), the pauses, and Move-Item, which refuses the first move to
// the file named in $env:WEA_T_FAIL_MOVE. The check that the caller is an
// administrator is taken out of the copy that runs. A program is a shell
// script that logs its arguments.
type upgradeHost struct {
	t                           *testing.T
	shell, dir, install, script string
}

const hostStandIns = `$ErrorActionPreference = 'Stop'
$global:running = $true
$global:linger = ($env:WEA_T_LINGER -eq '1')
$global:refused = $false
function Get-Service {
    param($Name, $ErrorAction)
    $names = if ($Name -eq 'wea-frontdoor-*') { 'wea-frontdoor-8080' } else { $Name }
    foreach ($n in $names) { [pscustomobject]@{ Name = $n; Status = $(if ($global:running) { 'Running' } else { 'Stopped' }) } }
}
function Stop-Service { param($Name, [switch] $Force, $ErrorAction) $global:running = $false; Add-Content -LiteralPath $env:WEA_T_SERVICES -Value "stop $Name" }
function Start-Service { param($Name, $ErrorAction) $global:running = $true; $global:linger = $false; Add-Content -LiteralPath $env:WEA_T_SERVICES -Value "start $Name" }
function Get-Process {
    param($Name, $ErrorAction)
    if (-not $global:running -and -not $global:linger) { return }
    foreach ($n in $Name) {
        $path = Join-Path $env:WEA_T_INSTALL "$n.exe"
        if ((Test-Path -LiteralPath $path) -and (Select-String -LiteralPath $path -Pattern 'GOOD' -Quiet)) {
            foreach ($i in 1, 2) { [pscustomobject]@{ Id = 100 * $i + $n.Length; Path = $path } }
        }
    }
}
function Get-ScheduledTask { }
function Get-AuthenticodeSignature([string] $LiteralPath) {
    $status = 'NotSigned'; $thumb = ''
    foreach ($entry in ($env:WEA_T_SIGNED -split ';')) {
        if ($entry -eq '') { continue }
        $path, $value = $entry -split '=', 2
        if ([IO.Path]::GetFullPath($path) -eq [IO.Path]::GetFullPath($LiteralPath)) { $status, $thumb = $value -split '/', 2 }
    }
    [pscustomobject]@{ Status = $status; SignerCertificate = [pscustomobject]@{ Thumbprint = $thumb } }
}
function Start-Sleep { }
function Move-Item {
    param([string] $LiteralPath, [string] $Destination, [switch] $Force, $ErrorAction)
    if ($env:WEA_T_FAIL_MOVE -and -not $global:refused -and (Split-Path -Leaf $Destination) -eq $env:WEA_T_FAIL_MOVE) {
        $global:refused = $true
        throw "access to $Destination is denied"
    }
    Microsoft.PowerShell.Management\Move-Item -LiteralPath $LiteralPath -Destination $Destination -Force
}
`

func newUpgradeHost(t *testing.T, script string) *upgradeHost {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("the stand-in programs are shell scripts")
	}
	h := &upgradeHost{t: t, shell: powershell(t), dir: t.TempDir()}
	h.install = filepath.Join(h.dir, "install")
	// The scripts as a release lays them out: wea-common.ps1 beside
	// upgrade-frontdoor.ps1 and above agent\upgrade-agent.ps1.
	scripts := filepath.Join(h.dir, "scripts")
	for _, name := range []string{"wea-common.ps1", script} {
		text := read(t, name)
		for _, line := range []string{
			"$identity = [Security.Principal.WindowsPrincipal] [Security.Principal.WindowsIdentity]::GetCurrent()\n",
			"if (-not $identity.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { throw 'run from an elevated PowerShell' }\n",
		} {
			if name == script && !strings.Contains(text, line) {
				t.Fatalf("%s no longer holds %q", name, line)
			}
			text = strings.Replace(text, line, "", 1)
		}
		h.write(filepath.Join(scripts, name), text)
	}
	h.script = filepath.Join(scripts, script)
	for _, d := range []string{h.install, filepath.Join(h.dir, "data"), filepath.Join(h.dir, "agent-data")} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	return h
}

func (h *upgradeHost) write(path, body string) {
	h.t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		h.t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(body), 0o755); err != nil {
		h.t.Fatal(err)
	}
}

// program writes a stand-in program and returns its SHA-256.
func (h *upgradeHost) program(path, health, version string) string {
	h.t.Helper()
	h.write(path, fmt.Sprintf("#!/bin/sh\n# %s %s\necho \"$(basename \"$0\") $*\" >>%q\nexit 0\n", health, version, filepath.Join(h.dir, "programs.log")))
	out, ok := harness(h.t, fmt.Sprintf("Get-WeaSha256 '%s'", path), "WEA_T_LOG="+filepath.Join(h.dir, "icacls.log"))
	if !ok {
		h.t.Fatalf("hash of %s: %s", path, out)
	}
	return strings.Fields(out)[0]
}

// version is which stand-in program is at a name in the install directory,
// "" when there is none.
func (h *upgradeHost) version(name string) string {
	data, err := os.ReadFile(filepath.Join(h.install, name))
	if err != nil {
		return ""
	}
	return strings.Fields(strings.SplitN(string(data), "\n", 3)[1])[2]
}

func (h *upgradeHost) log(name string) string {
	data, _ := os.ReadFile(filepath.Join(h.dir, name))
	return string(data)
}

// run runs the script and returns its output and its exit status.
func (h *upgradeHost) run(args string, env ...string) (string, int) {
	h.t.Helper()
	os.Remove(filepath.Join(h.dir, "services.log"))
	os.Remove(filepath.Join(h.dir, "programs.log"))
	runner := filepath.Join(h.dir, "run.ps1")
	h.write(runner, hostStandIns+fmt.Sprintf("& '%s' -InstallDir '%s' %s\nexit $LASTEXITCODE\n", h.script, h.install, args))
	cmd := exec.Command(h.shell, "-NoProfile", "-NonInteractive", "-File", runner)
	cmd.Env = append(append(os.Environ(), "WEA_T_INSTALL="+h.install, "WEA_T_SERVICES="+filepath.Join(h.dir, "services.log")), env...)
	out, err := cmd.CombinedOutput()
	code := 0
	if exit, ok := err.(*exec.ExitError); ok {
		code = exit.ExitCode()
	} else if err != nil {
		h.t.Fatalf("pwsh: %v\n%s", err, out)
	}
	return string(out), code
}

// servicesStarted reports that the last thing done to every service was a
// start.
func (h *upgradeHost) servicesStarted(names ...string) bool {
	last := map[string]string{}
	for _, line := range strings.Split(h.log("services.log"), "\n") {
		if verb, name, ok := strings.Cut(strings.TrimSpace(line), " "); ok {
			last[name] = verb
		}
	}
	for _, name := range names {
		if last[name] != "start" {
			return false
		}
	}
	return true
}

// S-66 and S-74, upgrade-agent.ps1 run whole.
func TestWindowsUpgradeAgentRun(t *testing.T) {
	services := []string{"wea-agent", "wea-notify"}
	setup := func(t *testing.T, newHealth string) (h *upgradeHost, args string) {
		h = newUpgradeHost(t, filepath.Join("agent", "upgrade-agent.ps1"))
		h.program(filepath.Join(h.install, "agent.exe"), "GOOD", "v1")
		sum := h.program(filepath.Join(h.dir, "bundle", "agent.exe"), newHealth, "v2")
		h.write(filepath.Join(h.dir, "data", "integrity.json"), "{}\n")
		return h, fmt.Sprintf("-DataDir '%s' -SettleSeconds 1", filepath.Join(h.dir, "data")) +
			fmt.Sprintf(" -Sha256 %s -BinDir '%s'", sum, filepath.Join(h.dir, "bundle"))
	}
	record := "-accept -only binary:agent\n"

	t.Run("upgrade, then rollback", func(t *testing.T) {
		h, args := setup(t, "GOOD")
		if out, code := h.run(args); code != 0 || h.version("agent.exe") != "v2" || h.version("agent.exe.prev") != "v1" || !h.servicesStarted(services...) {
			t.Fatalf("upgrade: exit %d, installed %q, kept %q\n%s\n%s", code, h.version("agent.exe"), h.version("agent.exe.prev"), out, h.log("services.log"))
		}
		if log := h.log("programs.log"); !strings.Contains(log, record) || strings.Contains(log, "-accept\n") {
			t.Errorf("the upgrade did not record binary:agent alone:\n%s", log)
		}
		if h.version("agent.new.exe") != "" || h.version("agent.exe.prev.old") != "" {
			t.Error("the upgrade left its working files behind")
		}
		out, code := h.run(fmt.Sprintf("-DataDir '%s' -SettleSeconds 1 -Rollback", filepath.Join(h.dir, "data")))
		if code != 0 || h.version("agent.exe") != "v1" || h.version("agent.exe.prev") != "v2" || !h.servicesStarted(services...) {
			t.Fatalf("rollback: exit %d, installed %q, kept %q\n%s", code, h.version("agent.exe"), h.version("agent.exe.prev"), out)
		}
		if log := h.log("programs.log"); !strings.Contains(log, record) || strings.Contains(log, "-accept\n") {
			t.Errorf("the rollback did not record binary:agent alone:\n%s", log)
		}
	})

	t.Run("a new program that does not stay up", func(t *testing.T) {
		h, args := setup(t, "FAILS")
		out, code := h.run(args)
		if code != 3 || h.version("agent.exe") != "v1" || h.version("agent.new.exe") != "" || !h.servicesStarted(services...) {
			t.Fatalf("exit %d, installed %q\n%s\n%s", code, h.version("agent.exe"), out, h.log("services.log"))
		}
	})

	// Each move of the exchange refused in turn. The move to agent.exe
	// fails when agent.exe has already been moved away.
	for _, refused := range []string{"agent.exe.prev", "agent.exe"} {
		t.Run("the move to "+refused+" is refused", func(t *testing.T) {
			h, args := setup(t, "GOOD")
			out, code := h.run(args, "WEA_T_FAIL_MOVE="+refused)
			if code != 3 || h.version("agent.exe") != "v1" || h.version("agent.exe.prev") != "" || h.version("agent.new.exe") != "" {
				t.Fatalf("exit %d, installed %q, kept %q\n%s", code, h.version("agent.exe"), h.version("agent.exe.prev"), out)
			}
			if !h.servicesStarted(services...) {
				t.Fatalf("the services were left stopped:\n%s\n%s", h.log("services.log"), out)
			}
			if strings.Contains(h.log("programs.log"), "-accept") {
				t.Errorf("a program that was not replaced was recorded:\n%s", h.log("programs.log"))
			}
		})
	}

	t.Run("a process outlives its service", func(t *testing.T) {
		h, args := setup(t, "GOOD")
		out, code := h.run(args, "WEA_T_LINGER=1")
		if code != 3 || !strings.Contains(out, "still running") || h.version("agent.exe") != "v1" || !h.servicesStarted(services...) {
			t.Fatalf("exit %d, installed %q\n%s\n%s", code, h.version("agent.exe"), out, h.log("services.log"))
		}
	})

	t.Run("the way back is refused", func(t *testing.T) {
		h, args := setup(t, "FAILS")
		// The new program fails the check, and putting the previous one
		// back is refused: the new one stays in place, the services start.
		out, code := h.run(args, "WEA_T_FAIL_MOVE=agent.new.exe")
		if code != 4 || h.version("agent.exe") != "v2" || h.version("agent.exe.prev") != "v1" || !h.servicesStarted(services...) {
			t.Fatalf("exit %d, installed %q, kept %q\n%s\n%s", code, h.version("agent.exe"), h.version("agent.exe.prev"), out, h.log("services.log"))
		}
	})
}

// S-66, upgrade-frontdoor.ps1 run whole.
func TestWindowsUpgradeFrontdoorRun(t *testing.T) {
	services := []string{"wea-frontdoor-8080", "wea-attach-supervise"}
	setup := func(t *testing.T, newHealth string) (h *upgradeHost, args string) {
		h = newUpgradeHost(t, "upgrade-frontdoor.ps1")
		h.program(filepath.Join(h.install, "frontdoor.exe"), "GOOD", "v1")
		h.program(filepath.Join(h.install, "attach.exe"), "GOOD", "v1")
		h.program(filepath.Join(h.install, "agent.exe"), "GOOD", "v1")
		sumF := h.program(filepath.Join(h.dir, "bundle", "frontdoor.exe"), newHealth, "v2")
		sumA := h.program(filepath.Join(h.dir, "bundle", "attach.exe"), "GOOD", "v2")
		h.write(filepath.Join(h.dir, "agent-data", "integrity.json"), "{}\n")
		h.write(filepath.Join(h.dir, "agent-data", "agent.json"), "{}\n")
		return h, fmt.Sprintf("-DataDir '%s' -AgentDataDir '%s' -SettleSeconds 1", filepath.Join(h.dir, "data"), filepath.Join(h.dir, "agent-data")) +
			fmt.Sprintf(" -Sha256Frontdoor %s -Sha256Attach %s -BinDir '%s'", sumF, sumA, filepath.Join(h.dir, "bundle"))
	}
	versions := func(h *upgradeHost) string {
		return fmt.Sprintf("frontdoor %q/%q attach %q/%q", h.version("frontdoor.exe"), h.version("frontdoor.exe.prev"), h.version("attach.exe"), h.version("attach.exe.prev"))
	}
	const upgraded, asBefore = `frontdoor "v2"/"v1" attach "v2"/"v1"`, `frontdoor "v1"/"" attach "v1"/""`

	t.Run("upgrade, then rollback", func(t *testing.T) {
		h, args := setup(t, "GOOD")
		if out, code := h.run(args); code != 0 || versions(h) != upgraded || !h.servicesStarted(services...) {
			t.Fatalf("upgrade: exit %d, %s\n%s\n%s", code, versions(h), out, h.log("services.log"))
		}
		if log := h.log("programs.log"); !strings.Contains(log, "-accept -only binary:frontdoor,binary:attach\n") {
			t.Errorf("the upgrade did not record its two programs:\n%s", log)
		}
		out, code := h.run(fmt.Sprintf("-DataDir '%s' -AgentDataDir '%s' -SettleSeconds 1 -Rollback", filepath.Join(h.dir, "data"), filepath.Join(h.dir, "agent-data")))
		if code != 0 || versions(h) != `frontdoor "v1"/"v2" attach "v1"/"v2"` || !h.servicesStarted(services...) {
			t.Fatalf("rollback: exit %d, %s\n%s", code, versions(h), out)
		}
	})

	t.Run("a new program that does not stay up", func(t *testing.T) {
		h, args := setup(t, "FAILS")
		out, code := h.run(args)
		if code != 3 || versions(h) != asBefore || !h.servicesStarted(services...) {
			t.Fatalf("exit %d, %s\n%s\n%s", code, versions(h), out, h.log("services.log"))
		}
		if h.version("frontdoor.new.exe") != "" || h.version("attach.new.exe") != "" {
			t.Error("the way back left its working files behind")
		}
	})

	// A move refused at each point of the exchange: before anything moved,
	// with frontdoor.exe moved away, with the front door already replaced
	// and attach.exe moved away.
	for _, refused := range []string{"frontdoor.exe.prev", "frontdoor.exe", "attach.exe.prev", "attach.exe"} {
		t.Run("the move to "+refused+" is refused", func(t *testing.T) {
			h, args := setup(t, "GOOD")
			out, code := h.run(args, "WEA_T_FAIL_MOVE="+refused)
			if code != 3 || versions(h) != asBefore {
				t.Fatalf("exit %d, %s\n%s", code, versions(h), out)
			}
			if !h.servicesStarted(services...) {
				t.Fatalf("the services were left stopped:\n%s\n%s", h.log("services.log"), out)
			}
			if h.version("frontdoor.new.exe") != "" || h.version("attach.new.exe") != "" {
				t.Error("the failed upgrade left its copies behind")
			}
			if strings.Contains(h.log("programs.log"), "-accept") {
				t.Errorf("programs that were not replaced were recorded:\n%s", h.log("programs.log"))
			}
		})
	}
}
