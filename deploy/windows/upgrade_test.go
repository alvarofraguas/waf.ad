package windowsdeploy

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// swapHost is a directory with an installed program, the staged new one and
// the one an earlier upgrade kept, and the snippet that swaps them the way
// the upgrade scripts do: with Invoke-WeaSwap, between "stop the services"
// and "start the services". Move-Item refuses the first move to the file
// named in $env:WEA_T_FAIL_MOVE, as a file lock or antivirus would.
type swapHost struct {
	t   *testing.T
	dir string
}

func newSwapHost(t *testing.T) *swapHost {
	t.Helper()
	h := &swapHost{t: t, dir: t.TempDir()}
	for name, body := range map[string]string{"agent.exe": "installed", "agent.new.exe": "new", "agent.exe.prev": "kept"} {
		if err := os.WriteFile(filepath.Join(h.dir, name), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return h
}

func (h *swapHost) swap(env ...string) (string, bool) {
	h.t.Helper()
	snippet := fmt.Sprintf(`
$dir = '%s'
$log = Join-Path $dir 'services.log'
function Move-Item {
    param([string] $LiteralPath, [string] $Destination, [switch] $Force, $ErrorAction)
    if ($env:WEA_T_FAIL_MOVE -and -not $global:refused -and (Split-Path -Leaf $Destination) -eq $env:WEA_T_FAIL_MOVE) {
        $global:refused = $true
        throw "access to $Destination is denied"
    }
    Microsoft.PowerShell.Management\Move-Item -LiteralPath $LiteralPath -Destination $Destination -Force
}
$global:refused = $false
$installed = Join-Path $dir 'agent.exe'
Invoke-WeaSwap -Stop {
    Add-Content -LiteralPath $log -Value 'stop'
    if ($env:WEA_T_FAIL_STOP) { throw 'a process is still running after the services were stopped' }
} -Start {
    param($swapped)
    Add-Content -LiteralPath $log -Value "start swapped=$swapped"
} -Moves @(
    @{ From = "$installed.prev"; To = "$installed.prev.old" },
    @{ From = $installed; To = "$installed.prev" },
    @{ From = (Join-Path $dir 'agent.new.exe'); To = $installed }
)
`, h.dir)
	return harness(h.t, snippet, append([]string{"WEA_T_LOG=" + filepath.Join(h.dir, "icacls.log")}, env...)...)
}

// expect compares the files of the directory with want (name: content, ""
// for a file that must not be there) and the services log with log.
func (h *swapHost) expect(what string, want map[string]string, log string) {
	h.t.Helper()
	for name, body := range want {
		data, err := os.ReadFile(filepath.Join(h.dir, name))
		if got := string(data); got != body || (body != "" && err != nil) {
			h.t.Errorf("%s: %s holds %q, want %q", what, name, got, body)
		}
	}
	data, _ := os.ReadFile(filepath.Join(h.dir, "services.log"))
	if got := strings.Join(strings.Fields(strings.ReplaceAll(string(data), "\r", "")), " "); got != strings.Join(strings.Fields(log), " ") {
		h.t.Errorf("%s: services log %q, want %q", what, got, log)
	}
}

// S-66: an upgrade that stops between "stop the services" and "start the
// services" puts every program back where it was and starts the services.
// No path leaves the services stopped or the program's place empty.
func TestWindowsSwapPutsProgramsBackAndStartsServices(t *testing.T) {
	powershell(t)
	unchanged := map[string]string{"agent.exe": "installed", "agent.new.exe": "new", "agent.exe.prev": "kept", "agent.exe.prev.old": ""}

	h := newSwapHost(t)
	if out, ok := h.swap(); !ok {
		t.Fatalf("a swap nothing interrupts failed:\n%s", out)
	}
	h.expect("swap", map[string]string{"agent.exe": "new", "agent.new.exe": "", "agent.exe.prev": "installed", "agent.exe.prev.old": "kept"},
		"stop start swapped=True")

	// Each move in turn is refused: setting the kept program aside, keeping
	// the installed one, and putting the new one in its place (after which
	// there is no agent.exe until it is put back).
	for _, refused := range []string{"agent.exe.prev.old", "agent.exe.prev", "agent.exe"} {
		h := newSwapHost(t)
		out, ok := h.swap("WEA_T_FAIL_MOVE=" + refused)
		if ok || !strings.Contains(out, "is denied") {
			t.Errorf("move to %s refused: the swap did not report it:\n%s", refused, out)
		}
		h.expect("move to "+refused+" refused", unchanged, "stop start swapped=False")
	}

	// A process that outlives its service: nothing is moved, and the
	// services are started again.
	h = newSwapHost(t)
	if out, ok := h.swap("WEA_T_FAIL_STOP=1"); ok || !strings.Contains(out, "still running") {
		t.Errorf("a failed stop was not reported:\n%s", out)
	}
	h.expect("failed stop", unchanged, "stop start swapped=False")
}

// S-66: both upgrade scripts move programs only through Invoke-WeaSwap, so
// every move is checked and undone on failure, and the services are started
// on every path out of it.
func TestWindowsUpgradeScriptsSwapThroughTheCommonFunction(t *testing.T) {
	common := code(read(t, "wea-common.ps1"))
	for _, want := range []string{"function Invoke-WeaSwap", "finally {", "Move-Item -LiteralPath $From -Destination $To -Force -ErrorAction Stop"} {
		if !strings.Contains(common, want) {
			t.Errorf("wea-common.ps1 no longer holds %q", want)
		}
	}
	for _, name := range []string{"upgrade-frontdoor.ps1", filepath.Join("agent", "upgrade-agent.ps1")} {
		text := code(read(t, name))
		if !strings.Contains(text, "wea-common.ps1") {
			t.Errorf("%s does not load wea-common.ps1", name)
		}
		if n := strings.Count(text, "Invoke-WeaSwap "); n < 3 {
			t.Errorf("%s: %d swaps through Invoke-WeaSwap, want the upgrade, the way back and -Rollback", name, n)
		}
		if strings.Contains(text, "Move-Item") {
			t.Errorf("%s moves a program outside Invoke-WeaSwap", name)
		}
		// Stopping the services is the swap's first step, never a
		// statement of its own with nothing to start them again.
		for _, line := range strings.Split(text, "\n") {
			if l := strings.TrimSpace(line); l == "Stop-Services" || l == "Stop-AllServices" {
				t.Errorf("%s stops the services outside Invoke-WeaSwap", name)
			}
		}
	}
}

// S-74: an upgrade of the agent records the agent's program in the
// integrity record and nothing else, as the front door's upgrade does for
// its two programs; "setup.ps1 -Upgrade" records only the programs that are
// now the release's.
func TestWindowsUpgradesRecordOnlyWhatTheyReplaced(t *testing.T) {
	agent := code(read(t, filepath.Join("agent", "upgrade-agent.ps1")))
	if !strings.Contains(agent, "-accept -only binary:agent") {
		t.Error("upgrade-agent.ps1 does not record binary:agent alone")
	}
	setup := code(read(t, "setup.ps1"))
	upgrade := between(t, setup, "if ($Upgrade) {", "$det = Get-DetectedWebServers")
	if !strings.Contains(upgrade, "-accept -only $only") {
		t.Error("setup.ps1 -Upgrade does not record the upgraded programs alone")
	}
	for name, text := range map[string]string{"upgrade-agent.ps1": agent, "upgrade-frontdoor.ps1": code(read(t, "upgrade-frontdoor.ps1")), "setup.ps1 -Upgrade": upgrade} {
		if strings.Contains(text, "-accept |") || strings.Contains(text, "-accept\n") {
			t.Errorf("%s accepts the whole record", name)
		}
	}
}

// S-74: a hash in the manifest vouches for the file it is listed for,
// "HASH  windows-amd64/NAME". Another file of a release under this
// program's name is refused.
func TestWindowsManifestHashIsBoundToTheFileName(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the stand-in packsign.exe is a shell script")
	}
	allSigned := map[string]string{"packsign.exe": "Valid/AB12", "frontdoor.exe": "Valid/AB12", "attach.exe": "Valid/AB12"}
	// The bundle's packsign.exe here accepts any signature, so only the
	// lines of the manifest decide.
	r := newWinRelease(t, true)
	data, err := os.ReadFile(r.manifest)
	if err != nil {
		t.Fatal(err)
	}
	if out, ok := r.verify(t, "-ReleasePubSha256 "+r.pubSum, allSigned); !ok {
		t.Fatalf("the manifest as written was refused:\n%s", out)
	}
	for what, changed := range map[string]string{
		"two programs under each other's name": strings.NewReplacer("windows-amd64/frontdoor.exe", "windows-amd64/attach.exe",
			"windows-amd64/attach.exe", "windows-amd64/frontdoor.exe").Replace(string(data)),
		"another file's line":  strings.ReplaceAll(string(data), "windows-amd64/attach.exe", "windows-amd64/attach.exe.old"),
		"another build's line": strings.ReplaceAll(string(data), "windows-amd64/attach.exe", "linux-amd64/attach.exe"),
		"a name with a prefix": strings.ReplaceAll(string(data), "windows-amd64/attach.exe", "windows-amd64/xattach.exe"),
	} {
		if err := os.WriteFile(r.manifest, []byte(changed), 0o644); err != nil {
			t.Fatal(err)
		}
		if out, ok := r.verify(t, "-ReleasePubSha256 "+r.pubSum, allSigned); ok || !strings.Contains(out, "is not in") {
			t.Errorf("%s: want a refusal:\n%s", what, out)
		}
	}
}
