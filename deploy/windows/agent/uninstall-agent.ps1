<#
.SYNOPSIS
Remove the host agent and its notifier from a Windows host.

.DESCRIPTION
Order, and why:
  1. The notifier service stops, then the agent service, so nothing applies
     the egress rules again.
  2. "agent egress -remove" deletes the agent's outbound firewall group and
     nothing else. A failure stops the script with the program still
     installed.
  2c. "agent profiles -remove" takes back the permission profiles the agent
     applied to application pools and services.
  3. The services and the program are removed. The front door and its site
     bindings are not touched: deploy\windows\uninstall.ps1 removes those.
The scheduled tasks of an install from before the programs were services
(wea-agent, wea-notify) are stopped and removed the same way.
-Purge also removes the cases, the pack state, the logs, the notifier's
secrets file, and the notifier's watcher state directory
(WEA_NOTIFY_STATE_DIR from notify.env). When the data directory holds
quarantined files or the agent held a service, -Purge refuses and lists
them unless -DiscardQuarantine is also given.

.EXAMPLE
.\uninstall-agent.ps1

.EXAMPLE
.\uninstall-agent.ps1 -Purge -DiscardQuarantine
#>
[CmdletBinding()]
param(
    [string] $InstallDir = (Join-Path $env:ProgramFiles 'wea'),
    [string] $DataDir = (Join-Path $env:ProgramData 'wea-agent'),
    # Also remove the cases, the pack state, the logs and notify.env.
    [switch] $Purge,
    # With -Purge: destroy quarantined files and hold records without
    # listing them first.
    [switch] $DiscardQuarantine
)

Set-StrictMode -Version 2
$ErrorActionPreference = 'Stop'

$identity = [Security.Principal.WindowsPrincipal] [Security.Principal.WindowsIdentity]::GetCurrent()
if (-not $identity.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { throw 'run from an elevated PowerShell' }

$agentExe = Join-Path $InstallDir 'agent.exe'

# 1. The notifier first, then the agent. Stop-Service returns when the
#    service has stopped. The tasks are those of an older install.
$services = @()
$tasks = @()
foreach ($name in 'wea-notify', 'wea-agent') {
    $service = Get-Service -Name $name -ErrorAction SilentlyContinue
    if ($service) {
        if ($service.Status -ne 'Stopped') { Stop-Service -Name $name -Force }
        $services += $name
    }
    $task = Get-ScheduledTask -TaskName $name -ErrorAction SilentlyContinue
    if ($task) { $task | Stop-ScheduledTask; $tasks += $task }
}

# 2. The egress rules.
if (Test-Path -LiteralPath $agentExe -PathType Leaf) {
    & $agentExe egress -dir $DataDir -remove
    if ($LASTEXITCODE -ne 0) { throw 'the egress firewall group was not removed. Nothing else was removed.' }
} else {
    Write-Warning "$agentExe is missing; the egress firewall group was not removed by this script"
}

# 2b. The block_ip firewall rules the agent still has in force. A unit the
#     agent holds stays stopped and a quarantined file stays in the data
#     directory: the operator starts the unit and moves the file back.
if (Test-Path -LiteralPath $agentExe -PathType Leaf) {
    & $agentExe blocks -dir $DataDir -remove
    if ($LASTEXITCODE -ne 0) { throw 'the block_ip firewall rules were not removed. Nothing else was removed.' }
}

# 2c. The permission profiles the agent applied to application pools and
#     services: the access-list entries it added are removed and the
#     recorded pool identity, service SID type and privileges are set again.
if (Test-Path -LiteralPath $agentExe -PathType Leaf) {
    & $agentExe profiles -dir $DataDir -remove
    if ($LASTEXITCODE -ne 0) { throw 'a permission profile was not taken back completely. Nothing else was removed. Run "agent profiles -remove" again after fixing what it names.' }
}

# 3. Remove.
foreach ($name in $services) {
    $output = & sc.exe delete $name
    if ($LASTEXITCODE -ne 0) { throw "sc.exe delete $name failed with status ${LASTEXITCODE}: $($output -join ' ')" }
}
foreach ($task in $tasks) { $task | Unregister-ScheduledTask -Confirm:$false }
# A process may outlive its service for a moment.
for ($i = 0; $i -lt 50 -and (Get-Process -ErrorAction SilentlyContinue | Where-Object { $_.Path -eq $agentExe }); $i++) { Start-Sleep -Milliseconds 200 }
Get-Process -ErrorAction SilentlyContinue | Where-Object { $_.Path -eq $agentExe } | Stop-Process -Force -ErrorAction SilentlyContinue
# The program, and what upgrade-agent.ps1 kept beside it.
foreach ($file in $agentExe, "$agentExe.prev", "$agentExe.prev.old", "$agentExe.new", (Join-Path $InstallDir 'agent.new.exe')) {
    if (Test-Path -LiteralPath $file) { Remove-Item -LiteralPath $file -Force }
}
if ((Test-Path -LiteralPath $InstallDir) -and -not (Get-ChildItem -LiteralPath $InstallDir -Force)) { Remove-Item -LiteralPath $InstallDir -Force }
if ($Purge) {
    # Guard: quarantined files and hold records are listed and the purge
    # refuses unless -DiscardQuarantine says the operator accepts the loss.
    $quarantineDir = Join-Path $DataDir 'quarantine'
    $holdsDir = Join-Path $DataDir 'holds'
    $held = @()
    if (Test-Path -LiteralPath $quarantineDir -PathType Container) {
        $held += @(Get-ChildItem -LiteralPath $quarantineDir -Recurse -File -ErrorAction SilentlyContinue | Select-Object -ExpandProperty FullName)
    }
    if (Test-Path -LiteralPath $holdsDir -PathType Container) {
        $held += @(Get-ChildItem -LiteralPath $holdsDir -Filter '*.json' -File -ErrorAction SilentlyContinue | Select-Object -ExpandProperty FullName)
    }
    if ($held.Count -gt 0 -and -not $DiscardQuarantine) {
        Write-Error (-join @(
            "uninstall-agent.ps1: -Purge would destroy these quarantined files and hold records:`n",
            ($held -join "`n"),
            "`nadd -DiscardQuarantine to confirm, or move the files first"))
        exit 1
    }

    # The notifier's watcher state directory (WEA_NOTIFY_STATE_DIR from
    # notify.env) holds its client certificate and private key. Remove it
    # on purge.
    $notifyEnv = Join-Path $DataDir 'notify.env'
    $notifierStateDir = ''
    if (Test-Path -LiteralPath $notifyEnv -PathType Leaf) {
        foreach ($line in @(Get-Content -LiteralPath $notifyEnv)) {
            if ($line -match '^WEA_NOTIFY_STATE_DIR=(.+)$') {
                $notifierStateDir = $Matches[1]
            }
        }
    }

    if (Test-Path -LiteralPath $DataDir) {
        Remove-Item -LiteralPath $DataDir -Recurse -Force
    }
    if ($notifierStateDir -ne '' -and (Test-Path -LiteralPath $notifierStateDir -PathType Container)) {
        Remove-Item -LiteralPath $notifierStateDir -Recurse -Force
    }
    Write-Output 'removed, with the cases, the pack state, the logs, the secrets file and the watcher state'
} else {
    Write-Output "removed. $DataDir is kept (-Purge removes it)"
}
