<#
.SYNOPSIS
Replace the host agent's program on a Windows host, and put the previous one
back if the new one does not run.

.DESCRIPTION
Order, and why:
  1. The new agent.exe is hashed and compared with -Sha256, the value the
     build host printed (Get-FileHash -Algorithm SHA256). Pass it by another
     path than the file itself. A file with another hash is refused and
     nothing on the host changes.
  2. The file is copied beside the installed program, the copy is hashed
     again, and the copy is run once ("status") to see it starts here.
  3. The notifier service stops, then the agent service: Windows does not
     replace a program that is running. The installed program is kept as
     agent.exe.prev and the copy takes its place.
  4. The agent service starts, then the notifier service.
  5. The check: both services running, the same agent.exe processes before
     and after the settle time, and "agent.exe status" answering.
A failed check stops both services, puts agent.exe.prev back, starts them
and runs the same check.

Between "the services stop" and "the services start" every step is undone
when one fails: a process that outlives its service, or a move that a file
lock or another program refuses, puts each file back where it was and
starts both services again (Invoke-WeaSwap in ..\wea-common.ps1). The
services are never left stopped and agent.exe is never left missing.

Before the agent starts, its integrity record is updated for the program
that was replaced, and only for it ("agent.exe integrity -accept -only
binary:agent"), so the agent does not report the operator's own upgrade as
drift and still reports any other change.

Exit status: 0 upgraded; 1 refused, nothing changed; 3 the new program
failed, or the upgrade stopped half way, and the previous one is running
again; 4 the previous one does not pass the check either.

The site and the front door do not depend on these two services. While they
are stopped, front-door hits wait in the hit queue and notices wait in the
outbox. Cases, the pack in force and the keyring are in the data directory
and are not touched. The services themselves are not touched: a release
that changes them says so, and install-agent.ps1 registers them. A host
that still runs the two programs as scheduled tasks (an install from before
they were services) is refused: run install-agent.ps1 from this release,
which installs the new program and the services.

.EXAMPLE
.\upgrade-agent.ps1 -Sha256 3f0c...9a1e -BinDir .\out\windows

.EXAMPLE
.\upgrade-agent.ps1 -Rollback
#>
[CmdletBinding()]
param(
    # SHA-256 of the new agent.exe, 64 hex digits.
    [string] $Sha256 = '',
    # Directory holding the new agent.exe.
    [string] $BinDir = $PSScriptRoot,
    [string] $InstallDir = (Join-Path $env:ProgramFiles 'wea'),
    [string] $DataDir = (Join-Path $env:ProgramData 'wea-agent'),
    # How long both services must stay up before the upgrade counts.
    [ValidateRange(1, 600)] [int] $SettleSeconds = 10,
    # Put back the program kept by the last upgrade (agent.exe.prev).
    [switch] $Rollback,
    # Instead of -Sha256: the signed release manifest names the hash.
    # SHA256SUMS.sig beside it must verify with the pinned release key, and
    # agent.exe must be Authenticode-signed and listed (..\wea-common.ps1).
    [string] $Manifest = '',
    # The release public key, release.pub.
    [string] $ReleasePub = '',
    # Pin another release key (after a key rotation).
    [string] $ReleasePubSha256 = '',
    # A packsign from another source than -BinDir.
    [string] $Packsign = '',
    # The thumbprint of the code-signing certificate of the programs.
    [string] $SignerThumbprint = ''
)

Set-StrictMode -Version 2
$ErrorActionPreference = 'Stop'
$common = Join-Path (Split-Path -Parent $PSScriptRoot) 'wea-common.ps1'
if (-not (Test-Path -LiteralPath $common -PathType Leaf)) { $common = Join-Path $PSScriptRoot 'wea-common.ps1' }
. $common

$identity = [Security.Principal.WindowsPrincipal] [Security.Principal.WindowsIdentity]::GetCurrent()
if (-not $identity.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { throw 'run from an elevated PowerShell' }

$agentExe = Join-Path $InstallDir 'agent.exe'
$prevExe = "$agentExe.prev"
$olderExe = "$agentExe.prev.old"
$stagedExe = Join-Path $InstallDir 'agent.new.exe'
$serviceNames = 'wea-agent', 'wea-notify'

function Get-Sha256([string] $Path) { (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash.ToLowerInvariant() }

function Refuse([string] $Message) {
    Write-Output "upgrade-agent.ps1: $Message Nothing was changed."
    exit 1
}

function Stop-Services {
    # The notifier first, then the agent. Stop-Service returns when the
    # service has stopped.
    foreach ($name in 'wea-notify', 'wea-agent') { Stop-Service -Name $name -Force -ErrorAction SilentlyContinue }
    # The process ends a moment after the service reports "stopped".
    for ($i = 0; $i -lt 50 -and @(Get-AgentProcessIds).Count -gt 0; $i++) { Start-Sleep -Milliseconds 200 }
    if (@(Get-AgentProcessIds).Count -gt 0) { throw "a process of $agentExe is still running after both services were stopped" }
}

# The program changed: record it in the agent's integrity record before the
# agent starts, and record nothing else, so any other file that differs
# from the record stays drift for the agent to report. With no record yet
# there is nothing to update: the agent writes the first one on its first
# pass.
function Save-Integrity {
    if (-not (Test-Path -LiteralPath (Join-Path $DataDir 'integrity.json') -PathType Leaf)) { return }
    $failed = $false
    try {
        & $agentExe integrity -dir $DataDir -config (Join-Path $DataDir 'agent.json') -accept -only binary:agent | Out-Null
        if ($LASTEXITCODE -ne 0) { $failed = $true }
        # The keys this run placed are recorded too, and only those.
        if (-not $failed) { Save-Keys }
    } catch { $failed = $true }
    if ($failed) {
        Write-Output "upgrade-agent.ps1: warning: the integrity record was not updated; until it is, the agent reports binary:agent as drift: & '$agentExe' integrity -dir '$DataDir' -config '$(Join-Path $DataDir 'agent.json')' -accept -only binary:agent"
    }
}

# Each key this run placed or replaced is recorded in the agent's
# integrity record, and no other file is.
function Save-Keys {
    if (-not (Test-Path -LiteralPath (Join-Path $DataDir 'integrity.json') -PathType Leaf)) { return }
    foreach ($key in @(@('rules.pub', $script:rulesPlaced), @('telemetry.pub', $script:telemetryPlaced), @('rules-auto.pub', $script:autoPlaced))) {
        if ($key[1] -eq '') { continue }
        & $agentExe integrity -dir $DataDir -config (Join-Path $DataDir 'agent.json') -accept -only "key:$($key[0])" | Out-Null
        if ($LASTEXITCODE -ne 0) { throw "integrity -accept -only key:$($key[0]) exited $LASTEXITCODE" }
    }
}

# Each key this run placed or replaced is named, so that who reads the
# output knows which keys of the host are the release's from now on.
function Write-Keys {
    if ($script:rulesPlaced -ne '') {
        Write-Output "upgrade-agent.ps1: $($script:rulesPlaced) the release key, which rules updates are verified with: $(Join-Path $DataDir 'rules.pub')"
    }
    if ($script:telemetryPlaced -ne '') {
        Write-Output "upgrade-agent.ps1: $($script:telemetryPlaced) the key telemetry is sealed to: $(Join-Path $DataDir 'telemetry.pub')"
    }
    if ($script:autoPlaced -ne '') {
        Write-Output "upgrade-agent.ps1: $($script:autoPlaced) the automation key, which automated rules updates are verified with: $(Join-Path $DataDir 'rules-auto.pub')"
    }
}

# Puts a key of the release where the agent reads it when the host has
# none or another one, and answers "placed", "replaced" or "".
function Set-Key([string] $From, [string] $Name) {
    $to = Join-Path $DataDir $Name
    $how = 'placed'
    if (Test-Path -LiteralPath $to -PathType Leaf) {
        if ((Get-Sha256 $to) -eq (Get-Sha256 $From)) { return '' }
        $how = 'replaced'
    }
    Copy-Item -LiteralPath $From -Destination $to -Force
    return $how
}

# $Swapped: the program at $agentExe is another one than before the stop.
function Start-Services([bool] $Swapped) {
    if ($Swapped) { Save-Integrity }
    # The agent first, because the notifier connects to its pipes. Start-
    # Service returns when the service runs, and wea-notify depends on
    # wea-agent, so no pause is needed between the two. A program that does
    # not start is the check's to report, not an error here.
    foreach ($name in 'wea-agent', 'wea-notify') { Start-Service -Name $name -ErrorAction SilentlyContinue }
}

function Get-AgentProcessIds {
    @(Get-Process -Name 'agent' -ErrorAction SilentlyContinue |
        Where-Object { try { $_.Path -eq $agentExe } catch { $false } } |
        Sort-Object Id | ForEach-Object { $_.Id })
}

# Both services running, the same processes across the settle time, and the
# agent answering. The service manager starts a failed service again after
# a second, so the process ids are compared and not only the service state.
# What it finds goes to the warning stream: its output is its answer.
function Test-Healthy {
    Start-Sleep -Seconds 3
    $before = @(Get-AgentProcessIds)
    Start-Sleep -Seconds $SettleSeconds
    foreach ($name in $serviceNames) {
        $state = (Get-Service -Name $name).Status
        if ($state -ne 'Running') { Write-Warning "service $name is $state"; return $false }
    }
    $after = @(Get-AgentProcessIds)
    if ($after.Count -lt 2 -or ($before -join ' ') -ne ($after -join ' ')) {
        Write-Warning "the agent.exe processes changed during the settle time ($($before -join ' '), then $($after -join ' '))"
        return $false
    }
    & $agentExe status -dir $DataDir | Out-Null
    if ($LASTEXITCODE -ne 0) { Write-Warning '"agent.exe status" failed'; return $false }
    return $true
}

# A swap that stopped half way was undone and the services were started
# (Invoke-WeaSwap): say so, check, and leave with the status of a failed
# upgrade.
function Exit-AfterFailedSwap([string] $Reason) {
    Write-Output "upgrade-agent.ps1: the programs could not be exchanged: $Reason"
    Write-Output 'upgrade-agent.ps1: every file was put back where it was and the services were started'
    if (Test-Healthy) {
        Write-Output "upgrade-agent.ps1: the program that was installed ($(Get-Sha256 $agentExe)) is running again"
        exit 3
    }
    Write-Output "upgrade-agent.ps1: the program that was installed does not pass the check. Logs: $(Join-Path $DataDir 'logs') (wea-agent\agent.log, wea-notify\notify.log)"
    exit 4
}

if (-not (Test-Path -LiteralPath $agentExe -PathType Leaf)) { Refuse "$agentExe is not installed: install-agent.ps1 installs, this script only upgrades." }
foreach ($name in $serviceNames) {
    if (-not (Get-Service -Name $name -ErrorAction SilentlyContinue)) {
        if (Get-ScheduledTask -TaskName $name -ErrorAction SilentlyContinue) {
            Refuse "$name is a scheduled task of an older install, not a service: run install-agent.ps1 from this release, which installs the program and the services."
        }
        Refuse "the service $name is not registered."
    }
}

if ($Rollback) {
    if ($Sha256 -ne '') { Refuse '-Rollback takes no -Sha256.' }
    if (-not (Test-Path -LiteralPath $prevExe -PathType Leaf)) { Refuse "$prevExe does not exist: no upgrade kept a previous program." }
    $installed = Get-Sha256 $agentExe
    $previous = Get-Sha256 $prevExe
    Write-Output "upgrade-agent.ps1: installed $installed, previous $previous"
    if ($installed -eq $previous) { Refuse 'the kept program is the installed one.' }
    # The two change places, so a second -Rollback undoes the first.
    try {
        Invoke-WeaSwap -Stop { Stop-Services } -Start { param($swapped) Start-Services $swapped } -Moves @(
            @{ From = $agentExe; To = $stagedExe },
            @{ From = $prevExe; To = $agentExe },
            @{ From = $stagedExe; To = $prevExe })
    } catch {
        Exit-AfterFailedSwap "$_"
    }
    if (-not (Test-Healthy)) {
        Write-Output 'upgrade-agent.ps1: the program that was put back does not pass the check; run -Rollback again for the other one'
        exit 4
    }
    Write-Output "upgrade-agent.ps1: rolled back to $(Get-Sha256 $agentExe)"
    exit 0
}

# --- release manifest verification ---------------------------------------------------

# Set by the manifest when one is given, otherwise taken from -Sha256 below.
$want = ''
# How each key was put on the host by this run: "placed", "replaced", or
# "" for one that was left as it is.
$script:rulesPlaced = ''
$script:telemetryPlaced = ''
$script:autoPlaced = ''
if ($Manifest -ne '') {
    $newExe = Join-Path $BinDir 'agent.exe'
    if (-not (Test-Path -LiteralPath $newExe -PathType Leaf)) { Refuse "agent.exe was not found in $BinDir." }
    try {
        $line = Invoke-WeaReleaseVerify -Manifest $Manifest -ReleasePub $ReleasePub -ReleasePubSha256 $ReleasePubSha256 `
            -Packsign $Packsign -SignerThumbprint $SignerThumbprint -BinDir $BinDir -Files @($newExe)
        # Every key of the release is checked before one is placed: the
        # key telemetry is sealed to, and the automation key of a release
        # that has one, for automated rules updates.
        $telemetryPub = Get-WeaTelemetryKey $Manifest $BinDir
        $rulesAutoPub = Get-WeaRulesAutoKey $Manifest
    } catch { Refuse "$_" }
    Write-Output "upgrade-agent.ps1: $line"
    $want = Get-Sha256 $newExe
    # The release key that was just verified against its pin is the key
    # rules updates are verified with (SPEC section 11.6).
    if (Test-Path -LiteralPath $DataDir -PathType Container) {
        $script:rulesPlaced = Set-Key $ReleasePub 'rules.pub'
        # The same for the key telemetry is sealed to: without it nothing
        # is sent.
        if ($telemetryPub -ne '') { $script:telemetryPlaced = Set-Key $telemetryPub 'telemetry.pub' }
        # A release without an automation key leaves the host's file as it is.
        if ($rulesAutoPub -ne '') { $script:autoPlaced = Set-Key $rulesAutoPub 'rules-auto.pub' }
    }
} elseif ($ReleasePub -ne '') {
    Refuse '-ReleasePub requires -Manifest.'
}

if ($want -eq '') {
    $want = $Sha256.ToLowerInvariant()
}
if ($want -notmatch '^[0-9a-f]{64}$') { Refuse '-Sha256 is required: the 64 hex digits the build host printed for the new agent.exe.' }
$newExe = Join-Path $BinDir 'agent.exe'
if (-not (Test-Path -LiteralPath $newExe -PathType Leaf)) { Refuse "agent.exe was not found in $BinDir." }
$got = Get-Sha256 $newExe
if ($got -ne $want) { Refuse "$newExe has SHA-256 $got, not the expected $want." }
$old = Get-Sha256 $agentExe
if ($old -eq $want) {
    # The program is the release's already; a key of the release the host
    # did not have is in place all the same, recorded and named.
    if ("$($script:rulesPlaced)$($script:telemetryPlaced)$($script:autoPlaced)" -eq '') {
        Write-Output "upgrade-agent.ps1: $agentExe already has that SHA-256. Nothing was changed."
        exit 0
    }
    try { Save-Keys } catch {
        Write-Output "upgrade-agent.ps1: warning: the integrity record was not updated; until it is, the agent reports the keys named below as drift"
    }
    Write-Output "upgrade-agent.ps1: $agentExe already has that SHA-256 and was left as it is."
    Write-Keys
    exit 0
}

# The copy is what gets installed, so the copy is what is checked.
Copy-Item -LiteralPath $newExe -Destination $stagedExe -Force
$got = Get-Sha256 $stagedExe
if ($got -ne $want) {
    Remove-Item -LiteralPath $stagedExe -Force
    Refuse "the copy of $newExe has SHA-256 $got, not the expected $want."
}
$ranHere = $true
try {
    & $stagedExe status -dir $DataDir | Out-Null
    if ($LASTEXITCODE -ne 0) { $ranHere = $false }
} catch { $ranHere = $false }
if (-not $ranHere) {
    Remove-Item -LiteralPath $stagedExe -Force
    Refuse 'the new program does not run "status" on this host (wrong build for this machine?).'
}

Write-Output "upgrade-agent.ps1: installed $old"
Write-Output "upgrade-agent.ps1: new       $want"
# The program kept by the upgrade before this one is set aside, and comes
# back if this upgrade fails: a failed upgrade leaves the host as it was.
if (Test-Path -LiteralPath $olderExe) { Remove-Item -LiteralPath $olderExe -Force }
$moves = @()
if (Test-Path -LiteralPath $prevExe) { $moves += @{ From = $prevExe; To = $olderExe } }
$moves += @{ From = $agentExe; To = $prevExe }
$moves += @{ From = $stagedExe; To = $agentExe }
Write-Output 'upgrade-agent.ps1: stopping the services, exchanging the programs, starting the wea-agent service, then the wea-notify service'
try {
    Invoke-WeaSwap -Stop { Stop-Services } -Start { param($swapped) Start-Services $swapped } -Moves $moves
} catch {
    $reason = "$_"
    # The copy is of no use once the installed program is back in place.
    if ((Test-Path -LiteralPath $agentExe -PathType Leaf) -and (Get-Sha256 $agentExe) -eq $old) {
        Remove-Item -LiteralPath $stagedExe -Force -ErrorAction SilentlyContinue
    }
    Exit-AfterFailedSwap $reason
}
if (Test-Healthy) {
    if (Test-Path -LiteralPath $olderExe) { Remove-Item -LiteralPath $olderExe -Force }
    Show-WeaAgentStatus $agentExe $DataDir
    Write-Output "upgrade-agent.ps1: upgraded. The previous program is kept as $prevExe (-Rollback puts it back)."
    Write-Keys
    exit 0
}

Write-Output 'upgrade-agent.ps1: the new program failed the check; putting the previous program back'
# The failed program is set aside, not deleted, until the previous one is
# in its place: were the way back to stop half way, it is put back, so
# there is always a program at $agentExe.
$moves = @(@{ From = $agentExe; To = $stagedExe }, @{ From = $prevExe; To = $agentExe })
if (Test-Path -LiteralPath $olderExe) { $moves += @{ From = $olderExe; To = $prevExe } }
try {
    Invoke-WeaSwap -Stop { Stop-Services } -Start { param($swapped) Start-Services $swapped } -Moves $moves
} catch {
    Write-Output "upgrade-agent.ps1: the previous program could not be put back: $_"
    Write-Output "upgrade-agent.ps1: the new program is still installed and the services were started. Logs: $(Join-Path $DataDir 'logs') (wea-agent\agent.log, wea-notify\notify.log)"
    exit 4
}
Remove-Item -LiteralPath $stagedExe -Force -ErrorAction SilentlyContinue
if (Test-Healthy) {
    Write-Output "upgrade-agent.ps1: the previous program ($(Get-Sha256 $agentExe)) is running again"
    exit 3
}
Write-Output "upgrade-agent.ps1: the previous program does not pass the check either. Logs: $(Join-Path $DataDir 'logs') (wea-agent\agent.log, wea-notify\notify.log)"
exit 4
