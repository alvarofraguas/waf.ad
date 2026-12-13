<#
.SYNOPSIS
Replace the front door programs on a Windows host, and put the previous ones
back if the new ones do not run.

.DESCRIPTION
Order, and why:
  1. The new frontdoor.exe and attach.exe are hashed and compared with
     -Sha256Frontdoor and -Sha256Attach, the values the build host printed
     (Get-FileHash -Algorithm SHA256). Pass them by another path than the
     files themselves. A file with another hash is refused and nothing on
     the host changes. Either or both hashes may be given; a program whose
     hash is not given is not replaced.
  2. Each file is copied beside the installed program, the copy is hashed
     again, and the copy is run once: frontdoor.exe with -version, attach.exe
     with "fail-mode" against the installed pack and key to see it starts
     on this host.
  3. The supervisor service stops, then all front door services: Windows does
     not replace a program that is running. Each installed program is kept as
     NAME.prev and the copy takes its place.
  4. The front door services start, then the supervisor.
  5. The check: all services running, the same frontdoor.exe processes before
     and after the settle time.
After an upgrade or a rollback the agent's integrity record is updated for
the programs that were replaced, and only those ("agent.exe integrity
-accept -only binary:frontdoor,binary:attach"), so the agent does not report
the operator's own upgrade as drift. The record is written as soon as the
programs are in place, before the check, and again when a failed check puts
the previous programs back.

A failed check stops all services, puts NAME.prev back, starts them and runs
the same check.

Between "the services stop" and "the services start" every step is undone
when one fails: a move that a file lock or another program refuses puts each
file back where it was and starts the services again (Invoke-WeaSwap in
wea-common.ps1). The services are never left stopped and neither program is
ever left missing.

Exit status: 0 upgraded; 1 refused, nothing changed; 3 the new programs
failed, or the upgrade stopped half way, and the previous ones are running
again; 4 the previous ones do not pass the check either.

The site stays attached throughout. While the services restart, the redirect
table is loaded (the supervisor loaded it at its start) and the site answers
on its own bindings. A fail-open site is bypassed if the restart outlasts the
supervisor's missed probes; a fail-closed site is unreachable for that time.

.EXAMPLE
.\upgrade-frontdoor.ps1 -Sha256Frontdoor 3f0c...9a1e -Sha256Attach 7b2d...4c8f -BinDir .\out\windows

.EXAMPLE
.\upgrade-frontdoor.ps1 -Sha256Frontdoor 3f0c...9a1e -BinDir .\out\windows

.EXAMPLE
.\upgrade-frontdoor.ps1 -Rollback
#>
[CmdletBinding()]
param(
    # SHA-256 of the new frontdoor.exe, 64 hex digits.
    [string] $Sha256Frontdoor = '',
    # SHA-256 of the new attach.exe, 64 hex digits.
    [string] $Sha256Attach = '',
    # Directory holding the new frontdoor.exe and attach.exe.
    [string] $BinDir = $PSScriptRoot,
    [string] $InstallDir = (Join-Path $env:ProgramFiles 'wea'),
    [string] $DataDir = (Join-Path $env:ProgramData 'wea'),
    # How long all services must stay up before the upgrade counts.
    [ValidateRange(1, 600)] [int] $SettleSeconds = 5,
    # Put back the programs kept by the last upgrade (NAME.prev).
    [switch] $Rollback,
    # The agent's data directory, which holds its integrity record.
    [string] $AgentDataDir = (Join-Path $env:ProgramData 'wea-agent')
)

Set-StrictMode -Version 2
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'wea-common.ps1')

$identity = [Security.Principal.WindowsPrincipal] [Security.Principal.WindowsIdentity]::GetCurrent()
if (-not $identity.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { throw 'run from an elevated PowerShell' }

$frontdoorExe = Join-Path $InstallDir 'frontdoor.exe'
$attachExe = Join-Path $InstallDir 'attach.exe'

function Get-Sha256([string] $Path) { (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash.ToLowerInvariant() }

function Refuse([string] $Message) {
    Write-Output "upgrade-frontdoor.ps1: $Message Nothing was changed."
    exit 1
}

# Record the replaced programs in the agent's integrity record, on a host
# where the agent is installed and has written one. The agent hashes the
# programs beside its own, which are the ones this script replaces. A
# failure leaves the programs in place: the agent then reports them as
# drift, which is what it is for.
function Save-Integrity([string[]] $Items) {
    if ($Items.Count -eq 0) { return }
    $agentExe = Join-Path $InstallDir 'agent.exe'
    $agentCfg = Join-Path $AgentDataDir 'agent.json'
    if (-not ((Test-Path -LiteralPath $agentExe -PathType Leaf) -and (Test-Path -LiteralPath $agentCfg -PathType Leaf) -and
            (Test-Path -LiteralPath (Join-Path $AgentDataDir 'integrity.json') -PathType Leaf))) { return }
    $only = $Items -join ','
    & $agentExe integrity -dir $AgentDataDir -config $agentCfg -accept -only $only | Out-Null
    if ($LASTEXITCODE -eq 0) {
        Write-Output "upgrade-frontdoor.ps1: integrity record updated for $only"
    } else {
        Write-Output "upgrade-frontdoor.ps1: warning: the integrity record was not updated; until it is, the agent reports $only as drift: & '$agentExe' integrity -dir '$AgentDataDir' -config '$agentCfg' -accept -only $only"
    }
}

function Get-PackHost {
    $envFiles = @(Get-ChildItem -LiteralPath $DataDir -Filter '*.env' -File -ErrorAction SilentlyContinue)
    foreach ($f in $envFiles) {
        foreach ($line in (Get-Content -LiteralPath $f.FullName -ErrorAction SilentlyContinue)) {
            if ($line -match '^PACK_HOST=(.+)$') { return $Matches[1] }
        }
    }
    return $null
}

$doorServices = @(Get-Service -Name 'wea-frontdoor-*' -ErrorAction SilentlyContinue | ForEach-Object { $_.Name })
$supervisorService = 'wea-attach-supervise'

function Stop-AllServices {
    Stop-Service -Name $supervisorService -Force -ErrorAction SilentlyContinue
    foreach ($name in $doorServices) { Stop-Service -Name $name -Force -ErrorAction SilentlyContinue }
    for ($i = 0; $i -lt 50; $i++) {
        $procs = @(Get-Process -Name 'frontdoor', 'attach' -ErrorAction SilentlyContinue |
            Where-Object { try { $_.Path -and ($_.Path -eq $frontdoorExe -or $_.Path -eq $attachExe) } catch { $false } })
        if ($procs.Count -eq 0) { break }
        Start-Sleep -Milliseconds 200
    }
}

function Start-AllServices {
    foreach ($name in $doorServices) { Start-Service -Name $name -ErrorAction SilentlyContinue }
    Start-Service -Name $supervisorService -ErrorAction SilentlyContinue
}

function Get-FrontdoorProcessIds {
    @(Get-Process -Name 'frontdoor' -ErrorAction SilentlyContinue |
        Where-Object { try { $_.Path -eq $frontdoorExe } catch { $false } } |
        Sort-Object Id | ForEach-Object { $_.Id })
}

function Test-Healthy {
    Start-Sleep -Seconds 3
    $before = @(Get-FrontdoorProcessIds)
    Start-Sleep -Seconds $SettleSeconds
    foreach ($name in @($doorServices) + @($supervisorService)) {
        $svc = Get-Service -Name $name -ErrorAction SilentlyContinue
        if (-not $svc -or $svc.Status -ne 'Running') { Write-Warning "service $name is not running"; return $false }
    }
    $after = @(Get-FrontdoorProcessIds)
    if ($after.Count -eq 0 -or ($before -join ' ') -ne ($after -join ' ')) {
        Write-Warning "the frontdoor.exe processes changed during the settle time ($($before -join ' '), then $($after -join ' '))"
        return $false
    }
    return $true
}

# A swap that stopped half way was undone and the services were started
# (Invoke-WeaSwap): say so, check, and leave with the status of a failed
# upgrade.
function Exit-AfterFailedSwap([string] $Reason) {
    Write-Output "upgrade-frontdoor.ps1: the programs could not be exchanged: $Reason"
    Write-Output 'upgrade-frontdoor.ps1: every file was put back where it was and the services were started'
    if (Test-Healthy) {
        Write-Output 'upgrade-frontdoor.ps1: the programs that were installed are running again'
        exit 3
    }
    Write-Output "upgrade-frontdoor.ps1: the programs that were installed do not pass the check. Logs: $(Join-Path $DataDir 'logs')"
    exit 4
}

if (-not (Test-Path -LiteralPath $frontdoorExe -PathType Leaf)) { Refuse "$frontdoorExe is not installed: install.ps1 installs, this script only upgrades." }
if (-not (Test-Path -LiteralPath $attachExe -PathType Leaf)) { Refuse "$attachExe is not installed: install.ps1 installs, this script only upgrades." }
if ($doorServices.Count -eq 0) { Refuse 'no wea-frontdoor-* service is registered: install.ps1 installs, this script only upgrades.' }
if (-not (Get-Service -Name $supervisorService -ErrorAction SilentlyContinue)) { Refuse "the service $supervisorService is not registered." }

$frontdoorPrev = "$frontdoorExe.prev"
$frontdoorOlder = "$frontdoorExe.prev.old"
$frontdoorStaged = Join-Path $InstallDir 'frontdoor.new.exe'
$attachPrev = "$attachExe.prev"
$attachOlder = "$attachExe.prev.old"
$attachStaged = Join-Path $InstallDir 'attach.new.exe'

if ($Rollback) {
    if ($Sha256Frontdoor -ne '' -or $Sha256Attach -ne '') { Refuse '-Rollback takes no -Sha256Frontdoor or -Sha256Attach.' }
    $hasFrontdoorPrev = Test-Path -LiteralPath $frontdoorPrev -PathType Leaf
    $hasAttachPrev = Test-Path -LiteralPath $attachPrev -PathType Leaf
    if (-not $hasFrontdoorPrev -and -not $hasAttachPrev) { Refuse 'no .prev file exists: no upgrade kept a previous program.' }
    if ($hasFrontdoorPrev) {
        $instF = Get-Sha256 $frontdoorExe; $prevF = Get-Sha256 $frontdoorPrev
        Write-Output "upgrade-frontdoor.ps1: frontdoor.exe installed $instF, previous $prevF"
        if ($instF -eq $prevF) { Write-Output 'upgrade-frontdoor.ps1: frontdoor.exe: the kept program is the installed one' }
    }
    if ($hasAttachPrev) {
        $instA = Get-Sha256 $attachExe; $prevA = Get-Sha256 $attachPrev
        Write-Output "upgrade-frontdoor.ps1: attach.exe installed $instA, previous $prevA"
        if ($instA -eq $prevA) { Write-Output 'upgrade-frontdoor.ps1: attach.exe: the kept program is the installed one' }
    }
    # Each program and its kept one change places, so a second -Rollback
    # undoes the first.
    $moves = @()
    if ($hasFrontdoorPrev) {
        $moves += @{ From = $frontdoorExe; To = $frontdoorStaged }
        $moves += @{ From = $frontdoorPrev; To = $frontdoorExe }
        $moves += @{ From = $frontdoorStaged; To = $frontdoorPrev }
    }
    if ($hasAttachPrev) {
        $moves += @{ From = $attachExe; To = $attachStaged }
        $moves += @{ From = $attachPrev; To = $attachExe }
        $moves += @{ From = $attachStaged; To = $attachPrev }
    }
    try {
        Invoke-WeaSwap -Stop { Stop-AllServices } -Moves $moves -Start {
            param($swapped)
            # The programs in place are the operator's choice either way.
            if ($swapped) { Save-Integrity @(@(if ($hasFrontdoorPrev) { 'binary:frontdoor' }) + @(if ($hasAttachPrev) { 'binary:attach' })) }
            Start-AllServices
        }
    } catch {
        Exit-AfterFailedSwap "$_"
    }
    if (-not (Test-Healthy)) {
        Write-Output 'upgrade-frontdoor.ps1: the programs that were put back do not pass the check; run -Rollback again for the other ones'
        exit 4
    }
    Write-Output 'upgrade-frontdoor.ps1: rolled back'
    exit 0
}

if ($Sha256Frontdoor -eq '' -and $Sha256Attach -eq '') { Refuse 'at least one of -Sha256Frontdoor or -Sha256Attach is required.' }

$doFrontdoor = $false
$doAttach = $false

if ($Sha256Frontdoor -ne '') {
    $wantF = $Sha256Frontdoor.ToLowerInvariant()
    if ($wantF -notmatch '^[0-9a-f]{64}$') { Refuse '-Sha256Frontdoor is not 64 hex digits.' }
    $newFrontdoor = Join-Path $BinDir 'frontdoor.exe'
    if (-not (Test-Path -LiteralPath $newFrontdoor -PathType Leaf)) { Refuse "frontdoor.exe was not found in $BinDir." }
    $gotF = Get-Sha256 $newFrontdoor
    if ($gotF -ne $wantF) { Refuse "frontdoor.exe has SHA-256 $gotF, not the expected $wantF." }
    $oldF = Get-Sha256 $frontdoorExe
    if ($oldF -eq $wantF) {
        Write-Output "upgrade-frontdoor.ps1: frontdoor.exe already has that SHA-256."
    } else {
        $doFrontdoor = $true
    }
}

if ($Sha256Attach -ne '') {
    $wantA = $Sha256Attach.ToLowerInvariant()
    if ($wantA -notmatch '^[0-9a-f]{64}$') { Refuse '-Sha256Attach is not 64 hex digits.' }
    $newAttach = Join-Path $BinDir 'attach.exe'
    if (-not (Test-Path -LiteralPath $newAttach -PathType Leaf)) { Refuse "attach.exe was not found in $BinDir." }
    $gotA = Get-Sha256 $newAttach
    if ($gotA -ne $wantA) { Refuse "attach.exe has SHA-256 $gotA, not the expected $wantA." }
    $oldA = Get-Sha256 $attachExe
    if ($oldA -eq $wantA) {
        Write-Output "upgrade-frontdoor.ps1: attach.exe already has that SHA-256."
    } else {
        $doAttach = $true
    }
}

if (-not $doFrontdoor -and -not $doAttach) {
    Write-Output 'upgrade-frontdoor.ps1: nothing to change.'
    exit 0
}

if ($doFrontdoor) {
    Copy-Item -LiteralPath $newFrontdoor -Destination $frontdoorStaged -Force
    $gotF = Get-Sha256 $frontdoorStaged
    if ($gotF -ne $wantF) {
        Remove-Item -LiteralPath $frontdoorStaged -Force
        Refuse "the copy of frontdoor.exe has SHA-256 $gotF, not the expected $wantF."
    }
    $ranHere = $true
    try {
        & $frontdoorStaged -version | Out-Null
        if ($LASTEXITCODE -ne 0) { $ranHere = $false }
    } catch { $ranHere = $false }
    if (-not $ranHere) {
        Remove-Item -LiteralPath $frontdoorStaged -Force
        Refuse 'the new frontdoor.exe does not run "-version" on this host (wrong build for this machine?).'
    }
    Write-Output "upgrade-frontdoor.ps1: frontdoor.exe installed $oldF"
    Write-Output "upgrade-frontdoor.ps1: frontdoor.exe new       $wantF"
}

if ($doAttach) {
    Copy-Item -LiteralPath $newAttach -Destination $attachStaged -Force
    $gotA = Get-Sha256 $attachStaged
    if ($gotA -ne $wantA) {
        if ($doFrontdoor) { Remove-Item -LiteralPath $frontdoorStaged -Force -ErrorAction SilentlyContinue }
        Remove-Item -LiteralPath $attachStaged -Force
        Refuse "the copy of attach.exe has SHA-256 $gotA, not the expected $wantA."
    }
    $packPath = Join-Path $DataDir 'host.pack'
    $pubPath = Join-Path $DataDir 'signing.pub'
    $packHost = Get-PackHost
    if ($packHost -and (Test-Path -LiteralPath $packPath) -and (Test-Path -LiteralPath $pubPath)) {
        $ranHere = $true
        try {
            & $attachStaged fail-mode -pack $packPath -pub $pubPath -host $packHost | Out-Null
            if ($LASTEXITCODE -ne 0) { $ranHere = $false }
        } catch { $ranHere = $false }
        if (-not $ranHere) {
            if ($doFrontdoor) { Remove-Item -LiteralPath $frontdoorStaged -Force -ErrorAction SilentlyContinue }
            Remove-Item -LiteralPath $attachStaged -Force
            Refuse 'the new attach.exe does not verify the installed pack on this host (wrong build for this machine?).'
        }
    }
    Write-Output "upgrade-frontdoor.ps1: attach.exe installed $oldA"
    Write-Output "upgrade-frontdoor.ps1: attach.exe new       $wantA"
}

# The programs kept by the upgrade before this one are set aside, and come
# back if this upgrade fails: a failed upgrade leaves the host as it was.
$moves = @()
if ($doFrontdoor) {
    if (Test-Path -LiteralPath $frontdoorOlder) { Remove-Item -LiteralPath $frontdoorOlder -Force }
    if (Test-Path -LiteralPath $frontdoorPrev) { $moves += @{ From = $frontdoorPrev; To = $frontdoorOlder } }
    $moves += @{ From = $frontdoorExe; To = $frontdoorPrev }
    $moves += @{ From = $frontdoorStaged; To = $frontdoorExe }
}
if ($doAttach) {
    if (Test-Path -LiteralPath $attachOlder) { Remove-Item -LiteralPath $attachOlder -Force }
    if (Test-Path -LiteralPath $attachPrev) { $moves += @{ From = $attachPrev; To = $attachOlder } }
    $moves += @{ From = $attachExe; To = $attachPrev }
    $moves += @{ From = $attachStaged; To = $attachExe }
}

Write-Output 'upgrade-frontdoor.ps1: stopping the services, exchanging the programs, starting the front door services, then the supervisor'
try {
    Invoke-WeaSwap -Stop { Stop-AllServices } -Start { Start-AllServices } -Moves $moves
} catch {
    $reason = "$_"
    # A copy is of no use once the installed program is back in place.
    if ($doFrontdoor -and (Test-Path -LiteralPath $frontdoorExe -PathType Leaf) -and (Get-Sha256 $frontdoorExe) -eq $oldF) {
        Remove-Item -LiteralPath $frontdoorStaged -Force -ErrorAction SilentlyContinue
    }
    if ($doAttach -and (Test-Path -LiteralPath $attachExe -PathType Leaf) -and (Get-Sha256 $attachExe) -eq $oldA) {
        Remove-Item -LiteralPath $attachStaged -Force -ErrorAction SilentlyContinue
    }
    Exit-AfterFailedSwap $reason
}
# The record follows the programs at once, before the check: the agent
# compares the two all the time, and would report the new programs as
# changed for as long as the check takes.
$replacedItems = @(@(if ($doFrontdoor) { 'binary:frontdoor' }) + @(if ($doAttach) { 'binary:attach' }))
Save-Integrity $replacedItems
if (Test-Healthy) {
    if ($doFrontdoor -and (Test-Path -LiteralPath $frontdoorOlder)) { Remove-Item -LiteralPath $frontdoorOlder -Force }
    if ($doAttach -and (Test-Path -LiteralPath $attachOlder)) { Remove-Item -LiteralPath $attachOlder -Force }
    Write-Output "upgrade-frontdoor.ps1: upgraded. The previous programs are kept as .prev (-Rollback puts them back)."
    exit 0
}

Write-Output 'upgrade-frontdoor.ps1: the new programs failed the check; putting the previous ones back'
# The failed programs are set aside, not deleted, until the previous ones
# are in their place: were the way back to stop half way, they are put
# back, so there is always a program at each path.
$moves = @()
if ($doFrontdoor) {
    $moves += @{ From = $frontdoorExe; To = $frontdoorStaged }
    $moves += @{ From = $frontdoorPrev; To = $frontdoorExe }
    if (Test-Path -LiteralPath $frontdoorOlder) { $moves += @{ From = $frontdoorOlder; To = $frontdoorPrev } }
}
if ($doAttach) {
    $moves += @{ From = $attachExe; To = $attachStaged }
    $moves += @{ From = $attachPrev; To = $attachExe }
    if (Test-Path -LiteralPath $attachOlder) { $moves += @{ From = $attachOlder; To = $attachPrev } }
}
try {
    Invoke-WeaSwap -Stop { Stop-AllServices } -Start { Start-AllServices } -Moves $moves
} catch {
    Write-Output "upgrade-frontdoor.ps1: the previous programs could not be put back: $_"
    Write-Output "upgrade-frontdoor.ps1: the new programs are still installed and the services were started. Logs: $(Join-Path $DataDir 'logs')"
    exit 4
}
Remove-Item -LiteralPath $frontdoorStaged, $attachStaged -Force -ErrorAction SilentlyContinue
Save-Integrity $replacedItems
if (Test-Healthy) {
    Write-Output "upgrade-frontdoor.ps1: the previous programs are running again"
    exit 3
}
Write-Output "upgrade-frontdoor.ps1: the previous programs do not pass the check either. Logs: $(Join-Path $DataDir 'logs')"
exit 4
