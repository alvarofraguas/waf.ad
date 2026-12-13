<#
.SYNOPSIS
Take the front door out from in front of the site (an IIS site, or the web
server install.ps1 -Other attached) and remove it.

.DESCRIPTION
Order, and why:
  1. The supervisor service stops, so nothing moves the site again.
  2. The front door services stop. The public port must be free before
     HTTP.sys can take it back.
  3. "attach detach" restores the recorded bindings and certificate bindings,
     then compares the host with the record. Any difference is drift: the
     script stops with a non-zero status and removes nothing else, so the
     record and the programs are still there for the operator.
     For a web server that is not IIS, "attach detach" writes the recorded
     listen line back, restarts the service, waits for the public port and
     verifies that the file hashes to the recorded SHA-256. A file that
     changed outside the agent's own edit is drift too, and is not edited.
  4. Services, firewall rule and programs are removed. The record is kept.
     The read access install.ps1 gave the front door's account to the key of
     the site's certificate (-TlsThumbprint) is taken away: exactly the
     entries listed in key-grants.txt ("SID|FILE"; a line that is only a
     file is the LOCAL SERVICE grant of an older install), and no other.
The scheduled tasks of an install from before the programs were services
(wea-frontdoor-PORT, wea-attach-supervise) are stopped and removed the same
way. The read access install.ps1 -Tls gave on certificate files
(tls-file-grants.txt) is taken away too. The logs stay in the data directory
unless -Purge is given.

.EXAMPLE
.\uninstall.ps1
#>
[CmdletBinding()]
param(
    [string] $InstallDir = (Join-Path $env:ProgramFiles 'wea'),
    [string] $DataDir = (Join-Path $env:ProgramData 'wea'),
    # Only needed when record.json.move is missing: the map given to install.ps1.
    [Alias('Map')] [string[]] $MapList = @(),
    # Also remove the pack, the state and the record.
    [switch] $Purge
)

# -Map takes a list, so that 80:8080,443:8443 may be written without quotes:
# PowerShell reads the comma as a list of two values.
[string] $Map = @($MapList | Where-Object { $_ }) -join ','

Set-StrictMode -Version 2
$ErrorActionPreference = 'Stop'

$identity = [Security.Principal.WindowsPrincipal] [Security.Principal.WindowsIdentity]::GetCurrent()
if (-not $identity.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { throw 'run from an elevated PowerShell' }
if ($Map -ne '' -and $Map -notmatch '^[0-9]+:[0-9]+(,[0-9]+:[0-9]+)*$') { throw "-Map '$Map' is not PUBLIC:LOOPBACK[,PUBLIC:LOOPBACK..]" }

$attachExe = Join-Path $InstallDir 'attach.exe'
$record = Join-Path $DataDir 'record.json'

# Grant (or with -Remove take away) one account's access by its SID. icacls
# resolves "*SID" to a name first and refuses the SID of a service that does
# not exist yet (NT SERVICE\NAME before the service is created, or after it
# is deleted); the access list API takes the SID as it is.
function Set-SidAccess([string] $Path, [string] $Sid, [string] $Rights = 'Read', [switch] $Inherit, [switch] $Remove) {
    $item = Get-Item -LiteralPath $Path -Force
    $acl = $item.GetAccessControl('Access')
    $id = New-Object Security.Principal.SecurityIdentifier($Sid)
    if ($Remove) {
        $acl.PurgeAccessRules($id)
    } else {
        $flags = [Security.AccessControl.InheritanceFlags]::None
        if ($Inherit -and $item.PSIsContainer) { $flags = [Security.AccessControl.InheritanceFlags]'ContainerInherit, ObjectInherit' }
        $rule = New-Object Security.AccessControl.FileSystemAccessRule($id, [Security.AccessControl.FileSystemRights]$Rights, $flags, [Security.AccessControl.PropagationFlags]::None, [Security.AccessControl.AccessControlType]::Allow)
        $acl.SetAccessRule($rule)
    }
    $item.SetAccessControl($acl)
}

function Invoke-Sc([string[]] $Arguments) {
    # Standard output only: under 'Stop', Windows PowerShell 5.1 turns a
    # native program's standard error line into a terminating error.
    $output = & sc.exe @Arguments
    if ($LASTEXITCODE -ne 0) { throw "sc.exe $($Arguments -join ' ') failed with status ${LASTEXITCODE}: $($output -join ' ')" }
}

# 1 and 2. The supervisor first, then the front door. Stop-Service returns
# when the service has stopped. The tasks are those of an older install.
$supervisor = Get-Service -Name 'wea-attach-supervise' -ErrorAction SilentlyContinue
if ($supervisor -and $supervisor.Status -ne 'Stopped') { Stop-Service -Name $supervisor.Name -Force }
$doors = @(Get-Service -Name 'wea-frontdoor-*' -ErrorAction SilentlyContinue)
foreach ($door in $doors) { if ($door.Status -ne 'Stopped') { Stop-Service -Name $door.Name -Force } }
$supervisorTask = Get-ScheduledTask -TaskName 'wea-attach-supervise' -ErrorAction SilentlyContinue
if ($supervisorTask) { $supervisorTask | Stop-ScheduledTask }
$doorTasks = @(Get-ScheduledTask -TaskName 'wea-frontdoor-*' -ErrorAction SilentlyContinue)
foreach ($task in $doorTasks) { $task | Stop-ScheduledTask }

# 3. Restore and compare.
$attached = (Test-Path -LiteralPath "$record.move") -or ($Map -ne '')
if ((Test-Path -LiteralPath $record) -and -not $attached) {
    # A listen-line record says by the file itself whether the line is on
    # loopback, so its detach is always run: it edits nothing when the file
    # is as recorded.
    $kind = (Get-Content -LiteralPath $record -Raw | ConvertFrom-Json).PSObject.Properties['kind']
    if ($kind -and $kind.Value -eq 'other') { $attached = $true }
}
if ((Test-Path -LiteralPath $record) -and $attached) {
    if (-not (Test-Path -LiteralPath $attachExe -PathType Leaf)) { throw "$attachExe is missing; the site was not restored" }
    $arguments = @('detach', '-record', $record)
    if ($Map -ne '') { $arguments += @('-map', $Map) }
    & $attachExe @arguments
    $status = $LASTEXITCODE
    if ($status -eq 3) { throw "the host does not match the record after the restore (drift, listed above). Nothing else was removed." }
    if ($status -ne 0) { throw "attach detach failed with status $status. Nothing else was removed." }
} elseif (Test-Path -LiteralPath $record) {
    Write-Warning "$record.move is missing, so the site is taken as not attached and nothing was restored. If the site is still on loopback, run again with -Map."
} elseif (Test-Path -LiteralPath "$record.backup") {
    Write-Warning "record.json is missing; restoring bindings from the backup copy"
    Copy-Item -LiteralPath "$record.backup" -Destination $record -Force
    if (-not (Test-Path -LiteralPath $attachExe -PathType Leaf)) { throw "$attachExe is missing; the site was not restored" }
    $arguments = @('detach', '-record', $record)
    if ($Map -ne '') { $arguments += @('-map', $Map) }
    & $attachExe @arguments
    $status = $LASTEXITCODE
    if ($status -eq 3) { throw "the host does not match the record after the restore from backup (drift, listed above). Nothing else was removed." }
    if ($status -ne 0) { throw "attach detach failed with status $status. Nothing else was removed." }
} else {
    Write-Warning "no record at ${record}: the site was never moved by this install"
}

# 4. Remove.
if ($supervisor) { Invoke-Sc @('delete', $supervisor.Name) }
foreach ($door in $doors) { Invoke-Sc @('delete', $door.Name) }
if ($supervisorTask) { $supervisorTask | Unregister-ScheduledTask -Confirm:$false }
foreach ($task in $doorTasks) { $task | Unregister-ScheduledTask -Confirm:$false }
Get-NetFirewallRule -Name 'wea-frontdoor' -ErrorAction SilentlyContinue | Remove-NetFirewallRule
# The block rules of the bypass limit, if the supervisor was stopped while
# the host was bypassed.
Get-NetFirewallRule -DisplayName 'wea-bypass-limit' -ErrorAction SilentlyContinue | Remove-NetFirewallRule
# The key grants of install.ps1 -TlsThumbprint. Only a file of the machine
# key store is touched, whatever the list says.
$grants = Join-Path $DataDir 'key-grants.txt'
if (Test-Path -LiteralPath $grants -PathType Leaf) {
    $keyDirectories = @(
        (Join-Path $env:ProgramData 'Microsoft\Crypto\Keys'),
        (Join-Path $env:ProgramData 'Microsoft\Crypto\RSA\MachineKeys'))
    foreach ($line in @(Get-Content -LiteralPath $grants | Where-Object { $_ } | Sort-Object -Unique)) {
        # "SID|FILE": the account of one front door service. A line that is
        # only a file is from an older install, which granted LOCAL SERVICE.
        $sid, $keyFile = 'S-1-5-19', $line
        if ($line.Contains('|')) { $sid, $keyFile = $line.Split('|', 2) }
        if ($sid -ne 'S-1-5-19' -and $sid -notmatch '^S-1-5-80(-[0-9]{1,10}){5}$') {
            throw "$grants lists '$sid', which is not the account of a service. No grant was removed for that line; the list is kept."
        }
        $inStore = $keyDirectories | Where-Object { (Split-Path -Parent $keyFile) -eq $_ }
        if (-not $inStore -or (Split-Path -Leaf $keyFile) -notmatch '^[A-Za-z0-9_.{}-]+$') {
            throw "$grants lists '$keyFile', which is not a file of the machine key store. No grant was removed from it; the list is kept."
        }
        if (-not (Test-Path -LiteralPath $keyFile -PathType Leaf)) { continue } # the key is gone, and its grant with it
        try { Set-SidAccess $keyFile $sid -Remove } catch { throw "could not remove the grant of $sid from $keyFile ($_); the list $grants is kept." }
    }
    Remove-Item -LiteralPath $grants -Force
}
# The read access install.ps1 -Tls gave a front door account on the
# certificate and key files. Only the account of a service is removed, and
# only from the files listed.
$fileGrants = Join-Path $DataDir 'tls-file-grants.txt'
if (Test-Path -LiteralPath $fileGrants -PathType Leaf) {
    foreach ($line in @(Get-Content -LiteralPath $fileGrants | Where-Object { $_ } | Sort-Object -Unique)) {
        $sid, $pemFile = $line.Split('|', 2)
        if ($sid -notmatch '^S-1-5-80(-[0-9]{1,10}){5}$' -or -not $pemFile) {
            throw "$fileGrants holds the line '$line', which is not SID|FILE for the account of a service. No grant was removed for it; the list is kept."
        }
        if (-not (Test-Path -LiteralPath $pemFile -PathType Leaf)) { continue } # the file is gone, and its grant with it
        try { Set-SidAccess $pemFile $sid -Remove } catch { throw "could not remove the grant of $sid from $pemFile ($_); the list $fileGrants is kept." }
    }
    Remove-Item -LiteralPath $fileGrants -Force
}
# A process may outlive its service or task for a moment: wait for it, and
# stop what is left, before the removal (live finding 2026-12-06).
foreach ($name in 'frontdoor.exe', 'attach.exe') {
    $path = Join-Path $InstallDir $name
    Get-Process -ErrorAction SilentlyContinue | Where-Object { $_.Path -eq $path } | Stop-Process -Force -ErrorAction SilentlyContinue
    for ($i = 0; $i -lt 50 -and (Get-Process -ErrorAction SilentlyContinue | Where-Object { $_.Path -eq $path }); $i++) { Start-Sleep -Milliseconds 200 }
    # The copies upgrade-frontdoor.ps1 keeps for a rollback go too
    # (left behind before; live finding 2026-12-09).
    foreach ($file in $path, "$path.prev", "$path.prev.old") {
        if (Test-Path -LiteralPath $file) { Remove-Item -LiteralPath $file -Force }
    }
}
if ((Test-Path -LiteralPath $InstallDir) -and -not (Get-ChildItem -LiteralPath $InstallDir -Force)) { Remove-Item -LiteralPath $InstallDir -Force }
if ($Purge -and (Test-Path -LiteralPath $DataDir)) {
    Remove-Item -LiteralPath $DataDir -Recurse -Force
    Write-Output 'removed, with the pack, the state and the record'
} else {
    Write-Output "removed. $DataDir is kept (-Purge removes it)"
}
