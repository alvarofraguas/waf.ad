// Package wua holds the command lines the agent runs to ask the Windows
// Update Agent of a host (SPEC.md section 11.4). It builds text; it runs
// nothing. The agent starts each command with separate arguments.
//
// The Windows Update Agent has no command-line program for what is needed
// here: it is reached through its own interface (Microsoft.Update.Session),
// and the fixed scripts below are how Windows PowerShell is told to call
// it. Every script is fixed text. The only parts that vary are update ids
// and revision numbers Windows itself printed, each checked as a GUID and
// as digits (updates.ValidUpdateID, updates.ValidRevision) before it is
// written into a script. A script holds no double quote and is one line, so
// it is one argument that reaches PowerShell as written.
//
// No script changes the update policy of the host or its update source, and
// none fetches anything itself: the download of an update is Windows
// Update's own, from the source the host is configured for.
package wua

import (
	"errors"
	"sort"
	"strconv"
	"strings"

	"web-edge-agent/internal/updates"
)

// PowerShell is Windows PowerShell below the System32 directory, and
// Shutdown the program that restarts the host. The agent gives the full
// path of each.
const (
	PowerShell = `WindowsPowerShell\v1.0\powershell.exe`
	Shutdown   = "shutdown.exe"
)

// client is how the agent names itself to Windows Update.
const client = "wea-agent"

// The exits of the install and uninstall scripts.
const (
	ExitReboot     = 3010 // done; Windows must restart to finish
	ExitNotOffered = 20   // Windows does not offer the whole set as it is in the case; nothing was changed
	ExitDownload   = 21   // the download did not finish; nothing was installed
	ExitFailed     = 22   // Windows reported the operation as failed
	ExitNone       = 23   // Windows says none of the updates can be uninstalled; nothing was changed
)

// RestartRequired is what the restart script prints when Windows says the
// host must restart to finish an update.
const RestartRequired = "restart-required"

// ErrTarget is the error of an update id that is not a GUID or a revision
// that is not digits.
var ErrTarget = errors.New("an update id or a revision is not what Windows Update names an update by")

const head = `$ErrorActionPreference = 'Stop';
try { [Console]::OutputEncoding = [System.Text.Encoding]::UTF8; } catch { };
$session = New-Object -ComObject Microsoft.Update.Session;
$session.ClientApplicationID = '` + client + `';
$searcher = $session.CreateUpdateSearcher();`

// scanScript lists what Windows Update offers and has not installed:
// software only, nothing the operator hid. Which of it is a security update
// is decided by the reader, from the ids of the classifications and the
// rating, not here.
const scanScript = head + `
$list = @();
foreach ($u in $searcher.Search('IsInstalled=0 and Type=''Software'' and IsHidden=0').Updates) {
 $kbs = @();
 foreach ($k in $u.KBArticleIDs) { $kbs += [string]$k; };
 $classes = @();
 $products = @();
 foreach ($c in $u.Categories) {
  if ($c.Type -eq 'UpdateClassification') { $classes += [string]$c.CategoryID; };
  if ($c.Type -eq 'Product') { $products += [string]$c.Name; };
 };
 $reboot = 0;
 $ask = $false;
 if ($u.InstallationBehavior) {
  $reboot = [int]$u.InstallationBehavior.RebootBehavior;
  $ask = [bool]$u.InstallationBehavior.CanRequestUserInput;
 };
 $list += @{ id = [string]$u.Identity.UpdateID; revision = [int]$u.Identity.RevisionNumber; title = [string]$u.Title; kbs = $kbs; severity = [string]$u.MsrcSeverity; classes = $classes; products = $products; type = [int]$u.Type; hidden = [bool]$u.IsHidden; browse_only = [bool]$u.BrowseOnly; action = [int]$u.DeploymentAction; reboot = $reboot; user_input = $ask; pending_reboot = [bool]$u.RebootRequired; uninstallable = [bool]$u.IsUninstallable; };
};
$build = '';
$cv = Get-ItemProperty -Path 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion';
if ($null -ne $cv.CurrentMajorVersionNumber -and $null -ne $cv.UBR) {
 $build = [string]$cv.CurrentMajorVersionNumber + '.' + [string]$cv.CurrentMinorVersionNumber + '.' + [string]$cv.CurrentBuildNumber + '.' + [string]$cv.UBR;
};
$sys = New-Object -ComObject Microsoft.Update.SystemInfo;
@{ v = 1; build = $build; reboot_required = [bool]$sys.RebootRequired; updates = $list; } | ConvertTo-Json -Compress -Depth 5;`

// installScript installs the updates of $want and nothing else. It takes
// them from what Windows offers now, each by its id and its revision, and
// stops before any change when one is missing. The licence terms are
// accepted for the updates of the set only. The download is Windows
// Update's own, from the source the host is configured for.
const installScript = `
$set = New-Object -ComObject Microsoft.Update.UpdateColl;
foreach ($u in $searcher.Search('IsInstalled=0 and Type=''Software'' and IsHidden=0').Updates) {
 $id = ([string]$u.Identity.UpdateID).ToLower();
 if ($want.ContainsKey($id) -and $want[$id] -eq [int]$u.Identity.RevisionNumber) { [void]$set.Add($u); };
};
if ($set.Count -ne $want.Count) { exit 20; };
foreach ($u in $set) {
 if (-not $u.EulaAccepted) { $u.AcceptEula(); };
};
$loader = $session.CreateUpdateDownloader();
$loader.Updates = $set;
$loaded = $loader.Download();
if ($loaded.ResultCode -ne 2 -and $loaded.ResultCode -ne 3) { exit 21; };
$installer = $session.CreateUpdateInstaller();
$installer.AllowSourcePrompts = $false;
$installer.Updates = $set;
$done = $installer.Install();
if ($done.ResultCode -ne 2 -and $done.ResultCode -ne 3) { exit 22; };
if ($done.RebootRequired) { exit 3010; };
exit 0;`

// uninstallScript takes the updates of $want out again, those of them
// Windows says can be uninstalled, and nothing else.
const uninstallScript = `
$set = New-Object -ComObject Microsoft.Update.UpdateColl;
foreach ($u in $searcher.Search('IsInstalled=1 and Type=''Software''').Updates) {
 $id = ([string]$u.Identity.UpdateID).ToLower();
 if ($want.ContainsKey($id) -and $want[$id] -eq [int]$u.Identity.RevisionNumber -and $u.IsUninstallable) { [void]$set.Add($u); };
};
if ($set.Count -eq 0) { exit 23; };
$installer = $session.CreateUpdateInstaller();
$installer.AllowSourcePrompts = $false;
$installer.Updates = $set;
$done = $installer.Uninstall();
if ($done.ResultCode -ne 2 -and $done.ResultCode -ne 3) { exit 22; };
if ($done.RebootRequired) { exit 3010; };
exit 0;`

// stateScript says what Windows records of the updates of $want: which
// of them it still offers, and the newest entry of the update history of
// each. It changes nothing.
const stateScript = `
$pending = @();
foreach ($u in $searcher.Search('IsInstalled=0 and Type=''Software''').Updates) {
 $id = ([string]$u.Identity.UpdateID).ToLower();
 if ($want.ContainsKey($id) -and -not $u.RebootRequired) { $pending += $id; };
};
$history = @();
$seen = @{};
$count = $searcher.GetTotalHistoryCount();
if ($count -gt 0) {
 $entries = @($searcher.QueryHistory(0, $count)) | Sort-Object -Property Date -Descending;
 foreach ($h in $entries) {
  if ($h.UpdateIdentity) {
   $id = ([string]$h.UpdateIdentity.UpdateID).ToLower();
   if ($want.ContainsKey($id) -and -not $seen.ContainsKey($id)) {
    $seen[$id] = $true;
    $history += @{ id = $id; revision = [int]$h.UpdateIdentity.RevisionNumber; operation = [int]$h.Operation; result = [int]$h.ResultCode; };
   };
  };
 };
};
$sys = New-Object -ComObject Microsoft.Update.SystemInfo;
@{ v = 1; reboot_required = [bool]$sys.RebootRequired; pending = $pending; history = $history; } | ConvertTo-Json -Compress -Depth 5;`

// restartScript asks Windows whether the host must restart to finish an
// update. It prints one of two fixed words.
const restartScript = `$ErrorActionPreference = 'Stop';
if ((New-Object -ComObject Microsoft.Update.SystemInfo).RebootRequired) { '` + RestartRequired + `'; } else { 'no-restart'; };`

// bootScript prints a number that is the same for the whole of one boot
// of the host and another on the next: when the first process of the boot
// was made, or else when Windows says it started.
const bootScript = `$ErrorActionPreference = 'Stop';
$made = (Get-CimInstance -ClassName Win32_Process -Filter 'ProcessId=4').CreationDate;
if ($null -eq $made) { $made = (Get-CimInstance -ClassName Win32_OperatingSystem).LastBootUpTime; };
[string]$made.ToFileTimeUtc();`

// oneLine joins a script to one line. The scripts end every statement with
// a semicolon and hold no text that depends on its spacing.
func oneLine(script string) string { return strings.Join(strings.Fields(script), " ") }

// argv runs one fixed script with Windows PowerShell, whose full path the
// agent gives.
func argv(powershell, script string) []string {
	return []string{powershell, "-NoProfile", "-NonInteractive", "-Command", oneLine(script)}
}

// Target is one update an install or an uninstall names.
type Target struct{ ID, Revision string }

// Targets returns the updates of a job, sorted by id. Each id must be a
// GUID and each revision digits; with one that is not, there is no job.
func Targets(versions map[string]string) ([]Target, error) {
	targets := make([]Target, 0, len(versions))
	for id, revision := range versions {
		if !updates.ValidUpdateID(id) || !updates.ValidRevision(revision) {
			return nil, ErrTarget
		}
		targets = append(targets, Target{id, revision})
	}
	if len(targets) == 0 || len(targets) > updates.MaxPackages {
		return nil, ErrTarget
	}
	sort.Slice(targets, func(i, j int) bool { return targets[i].ID < targets[j].ID })
	return targets, nil
}

// want is the line that names the updates of a job to a script. It is
// written only for targets that pass the check again.
func want(targets []Target) (string, error) {
	var b strings.Builder
	b.WriteString("$want = @{")
	for _, t := range targets {
		n, err := strconv.Atoi(t.Revision)
		if err != nil || !updates.ValidUpdateID(t.ID) || !updates.ValidRevision(t.Revision) {
			return "", ErrTarget
		}
		b.WriteString(" '" + t.ID + "' = " + strconv.Itoa(n) + ";")
	}
	if len(targets) == 0 {
		return "", ErrTarget
	}
	b.WriteString(" };")
	return b.String(), nil
}

func forTargets(powershell string, targets []Target, script string) ([]string, error) {
	line, err := want(targets)
	if err != nil {
		return nil, err
	}
	return argv(powershell, head+" "+line+script), nil
}

// ScanArgv lists what Windows Update offers and has not installed.
func ScanArgv(powershell string) []string { return argv(powershell, scanScript) }

// InstallArgv installs exactly the targets.
func InstallArgv(powershell string, targets []Target) ([]string, error) {
	return forTargets(powershell, targets, installScript)
}

// UninstallArgv takes the targets out again, those Windows says can be.
func UninstallArgv(powershell string, targets []Target) ([]string, error) {
	return forTargets(powershell, targets, uninstallScript)
}

// StateArgv asks what Windows records of the targets. It changes nothing.
func StateArgv(powershell string, targets []Target) ([]string, error) {
	return forTargets(powershell, targets, stateScript)
}

// RestartArgv asks whether Windows says the host must restart.
func RestartArgv(powershell string) []string { return argv(powershell, restartScript) }

// BootArgv asks for the number of the boot the host is in.
func BootArgv(powershell string) []string { return argv(powershell, bootScript) }

// ShutdownArgv restarts the host after half a minute, with the reason
// Windows files a planned security fix under and a comment for its log.
// The program is shutdown.exe by its full path.
func ShutdownArgv(shutdown string) []string {
	return []string{shutdown, "/r", "/t", "30", "/d", "p:2:18", "/c", "Restart to finish security updates"}
}
