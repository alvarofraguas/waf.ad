<#
.SYNOPSIS
Install the host agent and its notifier on a Windows host.

.DESCRIPTION
Two Windows services run the same program:
  wea-agent    "agent run" as SYSTEM. It reads the front door's hit queue,
               keeps cases and the host record, runs the scheduled checks,
               and serves a pair of named pipes for the notifier. It makes no
               network call and holds no bot token.
  wea-notify   "agent notify" as the notifier account: the service's own
               account NT SERVICE\wea-notify, which has no password and
               belongs to that service alone, or the dedicated local account
               given with -NotifierAccount. It is the only process that
               talks to Telegram and Ollama. It starts after wea-agent.

The notifier's account is not the front door's (SPEC.md section 5). The
front door parses what an attacker sends, and each front door service runs
as its own account, NT SERVICE\wea-frontdoor-PORT. This script refuses a
-NotifierAccount that is the account of a front door service, the account of
any other service, LOCAL SERVICE or NETWORK SERVICE (accounts that other
programs on the host share), SYSTEM, or an administrator.

The pipes carry a DACL for SYSTEM, Administrators and the notifier account.

The notifier's configuration is environment variables only. They are kept in
notify.env in the data directory, with an access list for SYSTEM,
Administrators and the notifier account and no one else. The notifier reads
that file itself ("agent notify -env-file"); nothing else starts it and the
values are not put in any process environment:
  WEA_TELEGRAM_BOT_TOKEN, WEA_TELEGRAM_CHAT_ID, WEA_TELEGRAM_ALLOW_USER_IDS,
  WEA_OLLAMA_ENDPOINT, WEA_OLLAMA_MODEL, OLLAMA_API_KEY
With no bot token the notifier logs each notice and sends nothing.

The notifier's state directory (-NotifierStateDir) is the one directory
outside its log the notifier account may write: the cases that wait for a
tap and, with a fleet watcher, its client certificate and key. This script
creates it, owned by Administrators, with an access list for SYSTEM,
Administrators and the notifier account and no one else (an entry an older
install left for LOCAL SERVICE goes with the old list), and names it in
notify.env as WEA_NOTIFY_STATE_DIR.

With -WatchUrl and -WatchCa the notifier reports to the fleet watcher
(SPEC.md section 13.1): the watcher's ca.crt is copied to watch-ca.crt in the
data directory and notify.env gets WEA_WATCH_URL and WEA_WATCH_CA. The file
WEA_WATCH_CA names is given to the notifier account to read, and an entry
for LOCAL SERVICE on it is removed. No icacls by hand. The one-time
enrollment token is a secret and is not a parameter: put it in notify.env as
WEA_WATCH_ENROLL_TOKEN (the line is there, empty) and restart the wea-notify
service.

Services. Each service starts at boot and is started again by the service
manager one second after it ends by itself, without a limit on the number
of restarts. The scheduled tasks of an older install (wea-agent, wea-notify)
and its starter script run-notify.ps1 are removed.

Logs. A service has no console, so each program is started with -log-file:
  logs\wea-agent\agent.log     the agent
  logs\wea-notify\notify.log   the notifier, the one directory it may write
Each log is two files, NAME and NAME.1, of at most 20 MiB over both; the
oldest lines are dropped. NAME.crash beside a log holds what the program
printed when it last died; it is copied to the log at the next start.

This script writes no secret and creates no key. It installs no Sysmon, no
audit log and no database engine.

.EXAMPLE
.\install-agent.ps1 -HostName web-01 -Pub .\signing.pub -Sites 'Default-Web-Site:80:C:\inetpub\wwwroot'

.EXAMPLE
.\install-agent.ps1 -HostName web-01 -Pub .\signing.pub -Sites 'Default-Web-Site:80' -WatchUrl https://10.0.0.6:8444 -WatchCa .\ca.crt
#>
[CmdletBinding()]
param(
    # Host name the pack's site part is for.
    [Parameter(Mandatory = $true)] [string] $HostName,
    # Operator public key from "packsign keygen".
    [Parameter(Mandatory = $true)] [string] $Pub,
    # Each mapped site as "NAME:PORT" or "NAME:PORT:ROOT": its name in the
    # pack's unit map, its public web port, and the directory it is served
    # from.
    [Parameter(Mandatory = $true)] [string[]] $Sites,
    # Signed pack to put in force now (optional).
    [string] $Pack = '',
    # Directory holding agent.exe.
    [string] $BinDir = $PSScriptRoot,
    [string] $InstallDir = (Join-Path $env:ProgramFiles 'wea'),
    [string] $DataDir = (Join-Path $env:ProgramData 'wea-agent'),
    # Data directory of the front door (deploy\windows\install.ps1).
    [string] $FrontDoorDataDir = (Join-Path $env:ProgramData 'wea'),
    # Account of the notifier service. Default: the service's own account.
    # A dedicated local account must exist and be allowed to log on as a
    # service; its password is asked for and kept by the service manager.
    [string] $NotifierAccount = 'NT SERVICE\wea-notify',
    # The fleet watcher's address, such as https://10.0.0.6:8444. With
    # -WatchCa.
    [string] $WatchUrl = '',
    # The watcher's ca.crt, copied from the watcher host. Never ca.key.
    [string] $WatchCa = '',
    # The notifier's state directory. Default: the directory notify.env
    # already names, else wea-notify-state in ProgramData.
    [string] $NotifierStateDir = '',
    # SHA256SUMS of the signed release. Required unless -Unverified:
    # SHA256SUMS.sig beside it must verify with the pinned release key, and
    # agent.exe must be Authenticode-signed and listed in it
    # (..\wea-common.ps1 says how).
    [string] $Manifest = '',
    # The release public key, release.pub, whose SHA-256 must be the pinned
    # one, or -ReleasePubSha256 after a key rotation.
    [string] $ReleasePub = '',
    [string] $ReleasePubSha256 = '',
    # A packsign from another source than -BinDir; without it the bundle's
    # packsign.exe is used only when its Authenticode signature is valid.
    [string] $Packsign = '',
    # The thumbprint of the code-signing certificate of the programs.
    [string] $SignerThumbprint = '',
    # Install an agent no signed manifest vouches for.
    [switch] $Unverified,
    # Register wea-notify without starting it yet (used by setup.ps1 for
    # ordered startup after health checks pass).
    [switch] $NoStartNotify
)

Set-StrictMode -Version 2
$ErrorActionPreference = 'Stop'
$common = Join-Path (Split-Path -Parent $PSScriptRoot) 'wea-common.ps1'
if (-not (Test-Path -LiteralPath $common -PathType Leaf)) { $common = Join-Path $PSScriptRoot 'wea-common.ps1' }
. $common

function Assert-Plain([string] $Value, [string] $What) {
    # These values become part of a service's command line, inside double
    # quotes. A backslash before the closing quote would escape it.
    if ($Value -match '["\r\n`$%]' -or $Value.Length -eq 0 -or $Value.EndsWith('\')) { throw "$What '$Value' holds a character a service command line cannot carry, or ends with a backslash" }
}

# Set one NAME=VALUE line of an environment file and keep every other line.
# -IfEmpty leaves a line that already has a value. Returns the value in
# force. The file keeps its access list: it is written in place.
function Set-EnvLine([string] $Path, [string] $Name, [string] $Value, [switch] $IfEmpty) {
    $out = New-Object Collections.Generic.List[string]
    $found = $false
    $inForce = $Value
    foreach ($line in @([IO.File]::ReadAllLines($Path))) {
        if (-not $line.StartsWith("$Name=", [StringComparison]::Ordinal)) { $out.Add($line); continue }
        if ($found) { continue }
        $found = $true
        $old = $line.Substring($Name.Length + 1).Trim()
        if ($IfEmpty -and $old -ne '') { $inForce = $old; $out.Add($line) } else { $out.Add("$Name=$Value") }
    }
    if (-not $found) { $out.Add("$Name=$Value") }
    [IO.File]::WriteAllLines($Path, $out.ToArray(), (New-Object Text.UTF8Encoding($false)))
    return $inForce
}

# The SID of a service's own account, NT SERVICE\NAME: S-1-5-80 and the
# SHA-1 of the upper-case name. It is the same on every host and can be put
# on an access list before the service exists.
function Get-ServiceSid([string] $Name) {
    $sha = [Security.Cryptography.SHA1]::Create()
    try { $hash = $sha.ComputeHash([Text.Encoding]::Unicode.GetBytes($Name.ToUpperInvariant())) } finally { $sha.Dispose() }
    $parts = for ($i = 0; $i -lt 20; $i += 4) { [BitConverter]::ToUInt32($hash, $i) }
    return 'S-1-5-80-' + ($parts -join '-')
}

# Replace the access list of a file or directory with exactly $Sddl. Entries
# an older install left (LOCAL SERVICE, an earlier notifier account) go with it.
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

function Set-Dacl([string] $Path, [string] $Sddl) {
    if (Test-Path -LiteralPath $Path -PathType Container) {
        $acl = New-Object Security.AccessControl.DirectorySecurity
    } else {
        $acl = New-Object Security.AccessControl.FileSecurity
    }
    $acl.SetSecurityDescriptorSddlForm($Sddl)
    Set-Acl -LiteralPath $Path -AclObject $acl
}

function Invoke-Sc([string[]] $Arguments) {
    # Standard output only: under 'Stop', Windows PowerShell 5.1 turns a
    # native program's standard error line into a terminating error.
    $output = & sc.exe @Arguments
    if ($LASTEXITCODE -ne 0) { throw "sc.exe $($Arguments -join ' ') failed with status ${LASTEXITCODE}: $($output -join ' ')" }
}

# Register one service, or bring an existing one to this configuration. It is
# not started here. Recovery: started again one second after it ends by
# itself, every time (the last action repeats), also when it ends with an
# error status instead of dying. $Credential is for an account that has a
# password; the service manager keeps it, this script does not.
function Install-Service([string] $Name, [string] $DisplayName, [string] $Description, [string] $CommandLine,
    [string] $Account, [string[]] $DependsOn = @(), [string] $Privileges = '', [pscredential] $Credential = $null) {
    $existing = Get-CimInstance -ClassName Win32_Service -Filter "Name='$Name'"
    if ($existing) {
        $changed = Invoke-CimMethod -InputObject $existing -MethodName Change -Arguments @{ PathName = $CommandLine; DisplayName = $DisplayName }
        if ($changed.ReturnValue -ne 0) { throw "the service $Name could not be changed (Win32_Service.Change returned $($changed.ReturnValue))" }
    } else {
        # Created as LocalSystem and not started; the account is set next.
        New-Service -Name $Name -BinaryPathName $CommandLine -DisplayName $DisplayName -StartupType Automatic | Out-Null
    }
    $depend = '/'
    if ($DependsOn.Count -gt 0) { $depend = $DependsOn -join '/' }
    if ($Credential) {
        Invoke-Sc @('config', $Name, 'start=', 'auto', 'depend=', $depend)
        # Through the management interface, so the password is not on a command line.
        $service = Get-CimInstance -ClassName Win32_Service -Filter "Name='$Name'"
        $changed = Invoke-CimMethod -InputObject $service -MethodName Change -Arguments @{ StartName = $Account; StartPassword = $Credential.GetNetworkCredential().Password }
        if ($changed.ReturnValue -ne 0) { throw "the service $Name could not be set to run as $Account (Win32_Service.Change returned $($changed.ReturnValue); 22 is an account that is unknown or has another password)" }
    } else {
        Invoke-Sc @('config', $Name, 'start=', 'auto', 'obj=', $Account, 'depend=', $depend)
    }
    Invoke-Sc @('description', $Name, $Description)
    Invoke-Sc @('sidtype', $Name, 'unrestricted')
    if ($Privileges -ne '') { Invoke-Sc @('privs', $Name, $Privileges) }
    Invoke-Sc @('failure', $Name, 'reset=', '86400', 'actions=', 'restart/1000/restart/1000/restart/1000')
    Invoke-Sc @('failureflag', $Name, '1')
    # The service must not start under any other account than the one asked for.
    $now = Get-CimInstance -ClassName Win32_Service -Filter "Name='$Name'"
    $nowSid = ''
    if ($now) { $nowSid = Resolve-AccountSid $now.StartName }
    if ($nowSid -eq '' -or $nowSid -ne (Resolve-AccountSid $Account)) { throw "the service $Name is set to run as '$($now.StartName)', not '$Account'; it was not started" }
}

# The resource caps of a service (SPEC.md section 16). Written to the service's
# registry Environment value so internal/service puts the process in a job
# object and sets GOMEMLIMIT below the hard memory cap.
function Set-ServiceCaps([string] $Name, [long] $MemoryBytes, [int] $CpuPercent) {
    $key = "HKLM:\SYSTEM\CurrentControlSet\Services\$Name"
    if (-not (Test-Path -LiteralPath $key)) { throw "the service $Name has no registry key; its caps were not set" }
    $values = [string[]] @("WEA_MEMORY_MAX=$MemoryBytes", "WEA_CPU_QUOTA=$CpuPercent")
    New-ItemProperty -LiteralPath $key -Name 'Environment' -PropertyType MultiString -Value $values -Force | Out-Null
    $now = @((Get-ItemProperty -LiteralPath $key -Name 'Environment').Environment)
    if (($now -join ';') -ne ($values -join ';')) { throw "the caps of the service $Name were not written; it was not started" }
}

# An account name as a SID; '' when the host does not know it. The account
# of a service is derived from the service name, so it resolves before the
# service exists.
function Resolve-AccountSid([string] $Account) {
    if ($Account -match '^NT SERVICE\\(.+)$') { return (Get-ServiceSid $Matches[1]) }
    if ($Account -eq 'LocalSystem') { return 'S-1-5-18' }
    # The service manager writes a local account as .\NAME.
    if ($Account.StartsWith('.\')) { $Account = $env:COMPUTERNAME + $Account.Substring(1) }
    try { return (ConvertTo-Sid $Account) } catch { return '' }
}

# The host's own answer for an account name. It throws for a name the host
# does not know.
function ConvertTo-Sid([string] $Account) {
    return (New-Object Security.Principal.NTAccount($Account)).Translate([Security.Principal.SecurityIdentifier]).Value
}

# The accounts the front door runs as on this host: the own account of every
# wea-frontdoor-PORT service, and whatever such a service or an older
# install's task is set to run as.
function Get-FrontDoorSids {
    $sids = @()
    foreach ($door in @(Get-CimInstance -ClassName Win32_Service -Filter "Name LIKE 'wea-frontdoor-%'")) {
        $sids += Get-ServiceSid $door.Name
        $sids += Resolve-AccountSid $door.StartName
    }
    foreach ($task in @(Get-ScheduledTask -TaskName 'wea-frontdoor-*' -ErrorAction SilentlyContinue)) {
        $sids += Resolve-AccountSid $task.Principal.UserId
    }
    return @($sids | Where-Object { $_ } | Sort-Object -Unique)
}

function Get-FileSha256([string] $Path) { (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash.ToLowerInvariant() }

$identity = [Security.Principal.WindowsPrincipal] [Security.Principal.WindowsIdentity]::GetCurrent()
if (-not $identity.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { throw 'run from an elevated PowerShell' }
if ($HostName -notmatch '^[A-Za-z0-9._-]+$') { throw "-HostName '$HostName' is not a host name" }
if (-not (Test-Path -LiteralPath (Join-Path $BinDir 'agent.exe') -PathType Leaf)) { throw "agent.exe was not found in $BinDir" }
foreach ($file in @($Pub) + @($Pack | Where-Object { $_ -ne '' })) {
    if (-not (Test-Path -LiteralPath $file -PathType Leaf)) { throw "$file not found" }
}
Assert-Plain $InstallDir '-InstallDir'
Assert-Plain $DataDir '-DataDir'
# The fleet watcher's settings are checked before anything is changed.
if (($WatchUrl -ne '') -ne ($WatchCa -ne '')) { throw '-WatchUrl and -WatchCa go together' }
if ($WatchUrl -ne '') {
    if ($WatchUrl -notmatch '^https://([A-Za-z0-9.-]+|\[[0-9A-Fa-f:.]+\])(:[0-9]{1,5})?$') { throw "-WatchUrl '$WatchUrl' is not https://ADDRESS[:PORT]" }
    if (-not (Test-Path -LiteralPath $WatchCa -PathType Leaf)) { throw "-WatchCa $WatchCa not found" }
    $caText = [IO.File]::ReadAllText($WatchCa)
    if ($caText -notmatch 'BEGIN CERTIFICATE') { throw "-WatchCa $WatchCa holds no certificate: it is the watcher's ca.crt" }
    # ca.key stays on the watcher. A host that held it could make a
    # certificate for any other host.
    if ($caText -match 'PRIVATE KEY') { throw "-WatchCa $WatchCa holds a key: copy the watcher's ca.crt, never ca.key" }
}
if ($NotifierStateDir -ne '' -and ($NotifierStateDir -match '[\r\n*?"<>|]' -or -not [IO.Path]::IsPathRooted($NotifierStateDir))) { throw "-NotifierStateDir '$NotifierStateDir' is not a full path" }

# The notifier account, as a SID: it goes into the pipe's DACL and the ACLs.
# Everything below is refused before anything on the host is changed.
$ownAccount = $NotifierAccount -match '^NT SERVICE\\wea-notify$'
if ($NotifierAccount -match '^NT SERVICE\\' -and -not $ownAccount) {
    throw "-NotifierAccount '$NotifierAccount' is the account of another service. The notifier runs as its own account, NT SERVICE\wea-notify, or as a dedicated local account; it never shares the front door's account."
}
$sid = Resolve-AccountSid $NotifierAccount
if ($sid -eq '') { throw "-NotifierAccount '$NotifierAccount' is not an account on this host" }
if ($sid -in 'S-1-5-18', 'S-1-5-32-544' -or $sid -like 'S-1-5-21-*-500') { throw 'the notifier must not run as SYSTEM or as an administrator' }
if ($sid -in 'S-1-5-19', 'S-1-5-20') {
    throw "-NotifierAccount '$NotifierAccount' is an account other programs on this host run as, and the one an older install ran the front door as. The notifier holds the bot token: it runs as its own account (leave -NotifierAccount out) or as a dedicated local account."
}
if ($sid -in (Get-FrontDoorSids)) {
    throw "-NotifierAccount '$NotifierAccount' ($sid) is the account a front door on this host runs as. The front door parses what an attacker sends and must not be able to read the bot token or open the agent's pipes. Nothing was changed."
}
$credential = $null
if (-not $ownAccount) {
    $credential = Get-Credential -UserName $NotifierAccount -Message 'Password of the notifier account (kept by the service manager, not by this script)'
}

$siteList = @(foreach ($entry in $Sites) {
    if ($entry -notmatch '^([A-Za-z0-9][A-Za-z0-9._-]*):([0-9]+)(?::(.+))?$') { throw "-Sites '$entry' is not NAME:PORT[:ROOT]" }
    $site = [ordered]@{ name = $Matches[1]; port = [int] $Matches[2]
        hit_queue = (Join-Path (Join-Path (Join-Path $FrontDoorDataDir 'state') $Matches[2]) 'hits') }
    if ($site.port -lt 1 -or $site.port -gt 65535) { throw "-Sites '$entry': the port is not a port" }
    if ($Matches[3]) {
        if (-not (Test-Path -LiteralPath $Matches[3] -PathType Container)) { throw "-Sites '$entry': $($Matches[3]) is not a directory" }
        $site.root = $Matches[3]
    }
    $site
})

# --- release manifest verification ---------------------------------------------------

# Verification is the default.
$telemetryPub = ''
if ($Manifest -ne '') {
    if ($Unverified) { throw '-Manifest and -Unverified do not go together' }
    $line = Invoke-WeaReleaseVerify -Manifest $Manifest -ReleasePub $ReleasePub -ReleasePubSha256 $ReleasePubSha256 `
        -Packsign $Packsign -SignerThumbprint $SignerThumbprint -BinDir $BinDir -Files @(Join-Path $BinDir 'agent.exe')
    Write-Output "install-agent.ps1: $line"
    # Every key of the release is checked before anything is placed.
    $telemetryPub = Get-WeaTelemetryKey $Manifest $BinDir
    $rulesAutoPub = Get-WeaRulesAutoKey $Manifest
} elseif ($Unverified) {
    if ($ReleasePub -ne '') { throw '-ReleasePub requires -Manifest' }
    Write-Warning "-Unverified: $(Join-Path $BinDir 'agent.exe') is installed without a signed release manifest"
} else {
    throw 'pass -Manifest SHA256SUMS -ReleasePub release.pub to verify the release, or -Unverified to install an agent no signed manifest vouches for. Nothing was changed.'
}

# Programs and data. Everything the agent keeps is for SYSTEM and
# Administrators only. A directory already there may have been made by
# anyone: it must hold no link, and Administrators own it and what is
# in it before its access list is replaced below. The programs' directory
# gets the access Program Files gives, also when -InstallDir is elsewhere.
foreach ($dir in $InstallDir, $DataDir) { Initialize-WeaDirectory $dir }
Set-Dacl $InstallDir 'D:PAI(A;OICI;FA;;;BA)(A;OICI;FA;;;SY)(A;OICI;0x1200a9;;;BU)'
# A reinstall: the previous agent and notifier may still hold agent.exe. Stop
# their services and processes before the copy.
# The scheduled tasks of an older install are removed: the services take
# their place.
foreach ($name in 'wea-notify', 'wea-agent') {
    $service = Get-Service -Name $name -ErrorAction SilentlyContinue
    if ($service -and $service.Status -ne 'Stopped') { Stop-Service -Name $name -Force -ErrorAction SilentlyContinue }
    Get-ScheduledTask -TaskName $name -ErrorAction SilentlyContinue | ForEach-Object {
        Stop-ScheduledTask -TaskName $_.TaskName -ErrorAction SilentlyContinue
        Unregister-ScheduledTask -TaskName $_.TaskName -Confirm:$false
    }
}
$oldAgent = Join-Path $InstallDir 'agent.exe'
Get-Process -ErrorAction SilentlyContinue | Where-Object { $_.Path -eq $oldAgent } | Stop-Process -Force -ErrorAction SilentlyContinue
for ($i = 0; $i -lt 50 -and (Get-Process -ErrorAction SilentlyContinue | Where-Object { $_.Path -eq $oldAgent }); $i++) { Start-Sleep -Milliseconds 200 }
$agentExe = Join-Path $InstallDir 'agent.exe'
$stagedExe = "$agentExe.staged"
$srcExe = Join-Path $BinDir 'agent.exe'
$srcHash = Get-FileSha256 $srcExe
$backupDir = Join-Path $DataDir 'install-backup'

Copy-Item -LiteralPath $srcExe -Destination $stagedExe -Force
$stagedHash = Get-FileSha256 $stagedExe
if ($stagedHash -ne $srcHash) {
    Remove-Item -LiteralPath $stagedExe -Force -ErrorAction SilentlyContinue
    throw "staged agent.exe has SHA-256 $stagedHash, source has ${srcHash}: the copy is corrupt"
}
if (Test-Path -LiteralPath $agentExe -PathType Leaf) {
    New-Item -ItemType Directory -Force -Path $backupDir | Out-Null
    Copy-Item -LiteralPath $agentExe -Destination (Join-Path $backupDir 'agent.exe') -Force
}
Move-Item -LiteralPath $stagedExe -Destination $agentExe -Force
# The access list of the data directory, whole: Administrators and SYSTEM in
# full. The notifier may pass through the directory (0x1200a0: traverse, not
# inherited) to the file it reads and the log it writes; it cannot list it
# and cannot read the cases or the pack state. No front door account and no
# LOCAL SERVICE entry is on the list.
$fullSddl = '(A;OICI;FA;;;BA)(A;OICI;FA;;;SY)'
Set-Dacl $DataDir ("D:PAI$fullSddl(A;;0x1200a0;;;$sid)")
$logDir = Join-Path $DataDir 'logs'
$agentLogDir = Join-Path $logDir 'wea-agent'
$notifyLogDir = Join-Path $logDir 'wea-notify'
foreach ($dir in $logDir, $agentLogDir, $notifyLogDir) { Initialize-WeaDirectory $dir }
Set-Dacl $logDir ("D:PAI$fullSddl(A;;0x1200a0;;;$sid)")
# The notifier's own log directory, the one place it may write (0x1301bf: modify).
Set-Dacl $notifyLogDir ("D:PAI$fullSddl(A;OICI;0x1301bf;;;$sid)")
Copy-Item -LiteralPath $Pub -Destination (Join-Path $DataDir 'signing.pub') -Force
# The release key that was just verified against its pin is the key rules
# updates are verified with (SPEC section 11.6). An unverified install
# places none, and that host takes no rules update.
if ($Manifest -ne '') { Copy-Item -LiteralPath $ReleasePub -Destination (Join-Path $DataDir 'rules.pub') -Force }
# The same for the key telemetry is sealed to: without it nothing is sent.
if ($telemetryPub -ne '') { Copy-Item -LiteralPath $telemetryPub -Destination (Join-Path $DataDir 'telemetry.pub') -Force }
# The automation key of a release that has one (rules-auto.pub beside the
# manifest, listed in it): the key automated rules updates are verified
# with. A release without one places none, and the host takes no automated
# update.
if ($Manifest -ne '' -and $rulesAutoPub -ne '') { Copy-Item -LiteralPath $rulesAutoPub -Destination (Join-Path $DataDir 'rules-auto.pub') -Force }
# Update packages for the "msu" installer kind: the operator puts the
# downloaded package of a KB the snapshot names here as <KB>.msu. The agent
# downloads nothing. The directory inherits the data directory's access list.
New-Item -ItemType Directory -Force -Path (Join-Path $DataDir 'updates') | Out-Null

$config = [ordered]@{ host = $HostName; notifier_sid = $sid; sites = $siteList }
$attachRecord = Join-Path $FrontDoorDataDir 'record.json'
if (Test-Path -LiteralPath $attachRecord -PathType Leaf) { $config['attach_records'] = @($attachRecord) }
$frontDoorPack = Join-Path $FrontDoorDataDir 'host.pack'
if (Test-Path -LiteralPath $FrontDoorDataDir -PathType Container) {
    $config.front_door_pack = $frontDoorPack
    $config.supervisor_log = (Join-Path $FrontDoorDataDir 'supervisor.jsonl')
}
$configPath = Join-Path $DataDir 'agent.json'
[IO.File]::WriteAllText($configPath, ($config | ConvertTo-Json -Depth 5), (New-Object Text.UTF8Encoding($false)))

# The secrets file: SYSTEM, Administrators and the notifier account.
$envPath = Join-Path $DataDir 'notify.env'
if (-not (Test-Path -LiteralPath $envPath)) {
    $template = @(
        '# Environment of the wea-notify service. ACL: SYSTEM, Administrators and the notifier account.',
        '# With no bot token, notices are logged and nothing is sent.',
        'WEA_TELEGRAM_BOT_TOKEN=', 'WEA_TELEGRAM_CHAT_ID=', 'WEA_TELEGRAM_ALLOW_USER_IDS=',
        '# Empty model or "off": the fixed template summarizes and no model call is made.',
        'WEA_OLLAMA_ENDPOINT=', 'WEA_OLLAMA_MODEL=', 'OLLAMA_API_KEY=')
    [IO.File]::WriteAllLines($envPath, $template, (New-Object Text.UTF8Encoding($false)))
}
# Its access list, whole: the notifier account reads it, and no front door
# account and no LOCAL SERVICE entry is on it.
Set-Dacl $envPath ("D:PAI(A;;FA;;;BA)(A;;FA;;;SY)(A;;FR;;;$sid)")

# The notifier's state directory, the one directory outside its log its
# account may write. A directory that is already there may have been made by
# anyone (every user may create one in ProgramData), so it must be a real
# directory, its owner is set, and its whole access list is replaced:
# Administrators and SYSTEM in full, the notifier account with modify
# (0x1301bf), nothing inherited from above. An entry for LOCAL SERVICE or an
# earlier notifier account goes with the old list; what the directory holds
# inherits the new one.
if ($NotifierStateDir -ne '') {
    $stateDir = Set-EnvLine $envPath 'WEA_NOTIFY_STATE_DIR' $NotifierStateDir
} else {
    $stateDir = Set-EnvLine $envPath 'WEA_NOTIFY_STATE_DIR' (Join-Path $env:ProgramData 'wea-notify-state') -IfEmpty
}
if (-not [IO.Path]::IsPathRooted($stateDir) -or $stateDir -match '[*?"<>|]') { throw "WEA_NOTIFY_STATE_DIR in $envPath is '$stateDir', not a full path" }
# Its access list is replaced, so it is a directory of its own.
foreach ($kept in $DataDir, $logDir, $InstallDir, $FrontDoorDataDir, $env:ProgramData, $env:ProgramFiles, $env:SystemRoot, [IO.Path]::GetPathRoot($stateDir)) {
    if ($kept -and $stateDir.TrimEnd('\') -ieq $kept.TrimEnd('\')) { throw "the notifier's state directory must not be $kept" }
}
# Neither it nor anything in it may be a link to another place.
Initialize-WeaDirectory $stateDir
Set-Dacl $stateDir ("D:PAI$fullSddl(A;OICI;0x1301bf;;;$sid)")

# The fleet watcher: its certificate authority, beside notify.env, and its
# address. The copy inherits the data directory's list (Administrators and
# SYSTEM); the notifier account is given read below.
if ($WatchUrl -ne '') {
    $caPath = Join-Path $DataDir 'watch-ca.crt'
    if ([IO.Path]::GetFullPath($WatchCa) -ine [IO.Path]::GetFullPath($caPath)) { Copy-Item -LiteralPath $WatchCa -Destination $caPath -Force }
    [void] (Set-EnvLine $envPath 'WEA_WATCH_URL' $WatchUrl)
    [void] (Set-EnvLine $envPath 'WEA_WATCH_CA' $caPath)
    [void] (Set-EnvLine $envPath 'WEA_WATCH_ENROLL_TOKEN' '' -IfEmpty)
}
# The file WEA_WATCH_CA names, whoever wrote the line: the notifier account
# reads it, and an entry for LOCAL SERVICE from an older install is removed.
# Only this name is read here; no value is printed.
foreach ($line in [IO.File]::ReadAllLines($envPath)) {
    if ($line -notmatch '^WEA_WATCH_CA=(.+)$') { continue }
    $path = $Matches[1].Trim()
    if (-not [IO.Path]::IsPathRooted($path) -or $path -match '[*?"<>|]') { Write-Warning "WEA_WATCH_CA: '$path' is not a full path; its access list was not changed"; continue }
    if (-not (Test-Path -LiteralPath $path -PathType Leaf)) { Write-Warning "WEA_WATCH_CA: $path does not exist"; continue }
    & icacls.exe $path /remove:g '*S-1-5-19' | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "icacls on $path (WEA_WATCH_CA) failed" }
    try { Set-SidAccess $path $sid 'Read' } catch { throw "granting the notifier read on $path (WEA_WATCH_CA) failed: $_" }
}

# The starter script and the log file of an older install: the notifier now
# reads notify.env itself and writes the capped log in logs\wea-notify.
$oldStarter = Join-Path $DataDir 'run-notify.ps1'
if (Test-Path -LiteralPath $oldStarter) { Remove-Item -LiteralPath $oldStarter -Force }
$notifyLog = Join-Path $notifyLogDir 'notify.log'
$oldLog = Join-Path $DataDir 'notify.log'
if (Test-Path -LiteralPath $oldLog) { Write-Output "$oldLog is the log of the older install: it is no longer written and can be deleted." }

if ($Pack -ne '') {
    & $agentExe addpack -dir $DataDir -host $HostName $Pack
    if ($LASTEXITCODE -ne 0) { throw 'the pack was refused; nothing was started' }
}

# 1. The agent, as SYSTEM.
$agentArguments = @(('"' + $agentExe + '"'), '-log-file', ('"' + (Join-Path $agentLogDir 'agent.log') + '"'),
    'run', '-dir', ('"' + $DataDir + '"'), '-config', ('"' + $configPath + '"'))
Install-Service -Name 'wea-agent' -DisplayName 'web_agent host agent' `
    -Description 'Host agent of web_agent_v1.0: keeps cases and applies the controls the operator approved in the signed pack. Makes no network call.' `
    -CommandLine ($agentArguments -join ' ') -Account 'LocalSystem'
Set-ServiceCaps -Name 'wea-agent' -MemoryBytes 268435456 -CpuPercent 25

# 2. The notifier, as its own account, never elevated: it keeps the one
#    privilege every process needs and no other. It starts after the agent,
#    because it connects to the agent's pipes.
$pipe = '\\.\pipe\wea-agent'
$notifyArguments = @(('"' + $agentExe + '"'), '-log-file', ('"' + $notifyLog + '"'),
    'notify', '-socket', $pipe, '-env-file', ('"' + $envPath + '"'))
Install-Service -Name 'wea-notify' -DisplayName 'web_agent notifier' `
    -Description 'Notifier of web_agent_v1.0: the only process that talks to Telegram and Ollama. Runs as its own unprivileged account.' `
    -CommandLine ($notifyArguments -join ' ') -Account $NotifierAccount -DependsOn @('wea-agent') -Privileges 'SeChangeNotifyPrivilege' -Credential $credential
Set-ServiceCaps -Name 'wea-notify' -MemoryBytes 134217728 -CpuPercent 25

function Restore-Backup {
    if (-not (Test-Path -LiteralPath $backupDir -PathType Container)) { return }
    $backupExe = Join-Path $backupDir 'agent.exe'
    if (Test-Path -LiteralPath $backupExe -PathType Leaf) {
        foreach ($name in 'wea-notify', 'wea-agent') { Stop-Service -Name $name -Force -ErrorAction SilentlyContinue }
        Copy-Item -LiteralPath $backupExe -Destination $agentExe -Force
        Start-Service -Name 'wea-agent' -ErrorAction SilentlyContinue
        Start-Service -Name 'wea-notify' -ErrorAction SilentlyContinue
    }
    Write-Output "install-agent.ps1: restored from $backupDir"
}

# Save install arguments for reinstall.
$argsPath = Join-Path $DataDir 'install.args'
[IO.File]::WriteAllText($argsPath, ($MyInvocation.Line), (New-Object Text.UTF8Encoding($false)))

# The operator changed the agent's own files and services just now: record
# them again.
& $agentExe integrity -dir $DataDir -config $configPath -accept | Out-Null
if ($LASTEXITCODE -ne 0) { throw 'the integrity record could not be written' }
Start-Service -Name 'wea-agent'
if (-not $NoStartNotify) { Start-Service -Name 'wea-notify' }

Start-Sleep -Seconds 3
$agentOk = (Get-Service -Name 'wea-agent' -ErrorAction SilentlyContinue).Status -eq 'Running'
$notifyOk = $NoStartNotify -or ((Get-Service -Name 'wea-notify' -ErrorAction SilentlyContinue).Status -eq 'Running')
if (-not $agentOk -or -not $notifyOk) {
    Write-Output "install-agent.ps1: a service is not running (wea-agent=$agentOk, wea-notify=$notifyOk); restoring backup"
    Restore-Backup
    throw 'the installed agent did not start; backup restored'
}

if (Test-Path -LiteralPath $backupDir) { Remove-Item -LiteralPath $backupDir -Recurse -Force }

Show-WeaAgentStatus $agentExe $DataDir
Write-Output "installed. Put the bot token, chat id and allowlist in $envPath, then restart the wea-notify service (Restart-Service wea-notify). Logs: $logDir"
if ($WatchUrl -ne '') {
    Write-Output "The notifier reports to the fleet watcher at $WatchUrl and keeps its certificate in $stateDir. To enroll, put the one-time token (""wea-watch token -host $HostName"" on the watcher) in $envPath as WEA_WATCH_ENROLL_TOKEN, then: Restart-Service wea-notify"
}
