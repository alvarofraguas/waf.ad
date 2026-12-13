<#
.SYNOPSIS
Install the front door on a Windows host and put it in front of one IIS
(HTTP.sys) site, or with -Other in front of a web server that is not IIS
(Apache httpd, nginx, Tomcat and the like).

.DESCRIPTION
Order, and why:
  1. "attach record" writes the site's bindings and the HTTP.sys certificate
     bindings to record.json. Removal restores from that file alone.
  2. One Windows service per public web port, wea-frontdoor-PORT, starts the
     front door with -forward-header, a loopback -health listener and
     -wait-for-port. Each service runs as its own account,
     NT SERVICE\wea-frontdoor-PORT, which has no password and belongs to that
     service alone. The site still holds the public port, so the front door
     waits. The script goes on only when every health listener answers the
     health request.
  3. "attach attach" moves the site's public bindings to loopback. The front
     door takes the public port.
  4. The service wea-attach-supervise runs "attach supervise" as SYSTEM. It sends each
     health listener a request every second; three in a row without the
     answer mean the front door is down (SPEC.md section 6.4).
     Fail open: the bindings are restored, and while the site is served
     directly the supervisor keeps Windows Firewall block rules named
     "wea-bypass-limit" for sources that open connections faster than
     -BypassRate / -BypassBurst. It moves the site back after the front door
     has stayed up for the bypass time, doubling that time after each further
     failure, up to ten minutes; the rules are removed then.
     Fail closed: the site stays on loopback, unreachable, until the front
     door answers again.

The fail mode comes from the signed pack: "attach fail-mode" verifies the pack
and answers fail closed when its site part arms hold_service for any rule,
fail open otherwise. -FailClosed or -FailOpen is the operator's choice
against the pack; either is recorded in fail-mode.json in the data directory.

Nothing of the site is moved before step 3, and a failure in step 3 runs
"attach detach".

The site must be configured to trust loopback as a forwarding hop, or its own
logs name 127.0.0.1 (SPEC.md section 6.3).

An https port is attached with -TlsThumbprint PORT=THUMBPRINT. The front door
then serves the site's certificate from the certificate store and signs
through the store; the private key is not exported and not copied (SPEC.md
section 6.3). For that, the account of that port's front door is granted
read access to the key of that one certificate and to nothing else. The
grant is written to key-grants.txt in the data directory as "SID|FILE", and
uninstall.ps1 removes exactly what is listed there. After a renewal that makes a new key, run uninstall.ps1 and
install.ps1 again with the new thumbprint: until then the front door keeps
serving the certificate it can use.

With -Other the site is not an IIS site and nothing of HTTP.sys is touched
(SPEC.md section 6.2). The site part of the signed pack names, per public
port, the one configuration line that sets the listen address: allowlist
"listen-line:<port>" = [file path, exact line, Windows service name]. The
order is the same:
  1. "attach record-other" verifies the pack with -Pub and writes, per port,
     the file, its SHA-256, the line, the service and the loopback address to
     record.json. A line that is not present exactly once stops here.
  2. The front door services, as above.
  3. "attach attach" rewrites that one line to the loopback address and
     restarts the service. The script then waits until the front door has
     the public port.
  4. The supervisor, as above: its bypass writes the recorded line back and
     restarts the service.
No file, line or service is given to this script: they come from the pack.

Accounts and access (SPEC.md section 5, "Privileges"). The front door is the
program that parses what an attacker sends, so its account can read the data
directory (the pack and the public key), write its own state\PORT and its
own log directory, and nothing else of the product: it is not on the access
list of the notifier's secrets file or of the agent's pipes. No access is
given to LOCAL SERVICE; entries an older install gave it are removed.

Services. Each service starts at boot and is started again by the service
manager one second after it ends by itself, without a limit on the number
of restarts ("sc.exe qfailure NAME" prints the actions). The scheduled tasks
of an older install (wea-frontdoor-PORT, wea-attach-supervise) are removed.

Caps (SPEC.md section 16). Each front door is held to 512 MiB of memory and
half of one processor. The values are in the Environment value of the
service's registry key and the program puts itself in a job object with them
at its start; its log says "resource caps in force". A front door that goes
past its memory cap ends ("out of memory" in NAME.crash) and the service
manager starts it again one second later; the supervisor acts in between
(section 6.4). The supervisor has no cap on Windows: the programs it starts
to move the site would share it, and that has not been measured.

Logs. A service has no console, so each program is started with -log-file:
  logs\wea-frontdoor-PORT\frontdoor.log   the front door of that port
  logs\wea-attach-supervise\attach.log    the supervisor's own messages
  supervisor.jsonl                        the supervisor's notices
Each log is two files, NAME and NAME.1. A front door or supervisor log holds
at most 20 MiB over both and supervisor.jsonl at most 2 MiB; the oldest lines
are dropped. NAME.crash beside a log holds what the program printed when it
last died; it is copied to the log at the next start. A front door that
refuses its pack writes the reason to its log.

.EXAMPLE
.\install.ps1 -Site "Default Web Site" -HostName web-01 -Map 80:8080 -Pack .\host.pack -Pub .\signing.pub

.EXAMPLE
.\install.ps1 -Site "Default Web Site" -HostName web-01 -Map 80:8080,443:8443 -Pack .\host.pack -Pub .\signing.pub -TlsThumbprint 443=0123456789abcdef0123456789abcdef01234567

.EXAMPLE
.\install.ps1 -Other -HostName web-01 -Map 80:8080 -Pack .\host.pack -Pub .\signing.pub
#>
[CmdletBinding()]
param(
    # Name of the IIS site. Not given with -Other.
    [string] $Site = '',
    # The web server is not IIS: attach by the listen line the pack names
    # for each public port of -Map.
    [switch] $Other,
    # Host name the pack's site part is for.
    [Parameter(Mandatory = $true)] [string] $HostName,
    # PUBLIC:LOOPBACK[,PUBLIC:LOOPBACK..]: each public web port of the site
    # and the free loopback port the site moves to.
    [Parameter(Mandatory = $true)] [Alias('Map')] [string[]] $MapList,
    # Signed pack for this host, and the operator public key.
    [Parameter(Mandatory = $true)] [string] $Pack,
    [Parameter(Mandatory = $true)] [string] $Pub,
    # Directory holding frontdoor.exe and attach.exe.
    [string] $BinDir = $PSScriptRoot,
    [string] $InstallDir = (Join-Path $env:ProgramFiles 'wea'),
    [string] $DataDir = (Join-Path $env:ProgramData 'wea'),
    # For each https port: "PORT=CERTFILE|KEYFILE", the site's certificate
    # and key as PEM files.
    [string[]] $Tls = @(),
    # For each https port: "PORT=THUMBPRINT", the SHA-1 thumbprint of the
    # site's certificate in the LocalMachine certificate store. The key stays
    # in the store.
    [string[]] $TlsThumbprint = @(),
    # The LocalMachine store of those certificates, when the site's recorded
    # certificate binding does not name one.
    [ValidatePattern('^[A-Za-z0-9]{1,64}$')] [string] $TlsStore = 'My',
    # First loopback port of the health listeners; one per public port.
    [ValidateRange(1024, 65000)] [int] $HealthPort = 47100,
    # Keep the site on loopback while the front door is down. Default: the
    # signed pack decides (fail closed when it arms hold_service).
    [switch] $FailClosed,
    # Serve the site directly, rate-limited, while the front door is down,
    # even when the pack arms hold_service. Recorded in fail-mode.json.
    [switch] $FailOpen,
    # While bypassed: new connections per second one source may open, and
    # how many at once (0: twice the rate). The limit cannot be turned off.
    [ValidateRange(1, 10000)] [int] $BypassRate = 50,
    [ValidateRange(0, 10000)] [int] $BypassBurst = 0,
    # SHA256SUMS of the signed release. Required unless -Unverified:
    # SHA256SUMS.sig beside it must verify with the pinned release key, and
    # each program must be Authenticode-signed and listed in it
    # (wea-common.ps1 says how).
    [string] $Manifest = '',
    # The release public key, release.pub. Its SHA-256 must be the pinned
    # one (docs\release.md), or -ReleasePubSha256 after a key rotation.
    [string] $ReleasePub = '',
    [string] $ReleasePubSha256 = '',
    # A packsign from another source than -BinDir. Without it the bundle's
    # packsign.exe is used only when its Authenticode signature is valid.
    [string] $Packsign = '',
    # The thumbprint of the code-signing certificate the programs must be
    # signed with. Empty: any valid signature.
    [string] $SignerThumbprint = '',
    # Install programs no signed manifest vouches for (a build of your own).
    [switch] $Unverified
)

# -Map takes a list, so that 80:8080,443:8443 may be written without quotes:
# PowerShell reads the comma as a list of two values.
[string] $Map = @($MapList | Where-Object { $_ }) -join ','

Set-StrictMode -Version 2
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'wea-common.ps1')

function Assert-Plain([string] $Value, [string] $What) {
    # These values become part of a service's command line, inside double
    # quotes. A backslash before the closing quote would escape it.
    if ($Value -match '["\r\n`$%]' -or $Value.Length -eq 0 -or $Value.EndsWith('\')) { throw "$What '$Value' holds a character a service command line cannot carry, or ends with a backslash" }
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
# an older install left (LOCAL SERVICE, a front door that is gone) go with it.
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
# error status instead of dying.
function Install-Service([string] $Name, [string] $DisplayName, [string] $Description, [string] $CommandLine,
    [string] $Account, [string[]] $DependsOn = @(), [string] $Privileges = '') {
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
    Invoke-Sc @('config', $Name, 'start=', 'auto', 'obj=', $Account, 'depend=', $depend)
    Invoke-Sc @('description', $Name, $Description)
    Invoke-Sc @('sidtype', $Name, 'unrestricted')
    if ($Privileges -ne '') { Invoke-Sc @('privs', $Name, $Privileges) }
    Invoke-Sc @('failure', $Name, 'reset=', '86400', 'actions=', 'restart/1000/restart/1000/restart/1000')
    Invoke-Sc @('failureflag', $Name, '1')
    # The service must not start under any other account than the one asked for.
    $now = Get-CimInstance -ClassName Win32_Service -Filter "Name='$Name'"
    if (-not $now -or $now.StartName -ne $Account) { throw "the service $Name is set to run as '$($now.StartName)', not '$Account'; it was not started" }
}

# The resource caps of a service (SPEC.md section 16). A Windows service has
# no memory or CPU setting, so the program puts itself in a job object at its
# start (internal/service/limits_windows.go) with the two values written
# here to the service's own environment. Only an administrator can change
# the key, and a process cannot leave its job. A front door past its memory
# cap is refused the memory and ends; the restart action above starts it
# again and NAME.crash beside its log says "out of memory".
function Set-ServiceCaps([string] $Name, [long] $MemoryBytes, [int] $CpuPercent) {
    $key = "HKLM:\SYSTEM\CurrentControlSet\Services\$Name"
    if (-not (Test-Path -LiteralPath $key)) { throw "the service $Name has no registry key; its caps were not set" }
    $values = [string[]] @("WEA_MEMORY_MAX=$MemoryBytes", "WEA_CPU_QUOTA=$CpuPercent")
    New-ItemProperty -LiteralPath $key -Name 'Environment' -PropertyType MultiString -Value $values -Force | Out-Null
    $now = @((Get-ItemProperty -LiteralPath $key -Name 'Environment').Environment)
    if (($now -join ';') -ne ($values -join ';')) { throw "the caps of the service $Name were not written; it was not started" }
}

# Stop a service of the product if it exists. Stop-Service returns when it
# has stopped.
function Stop-OwnService([string] $Name) {
    $service = Get-Service -Name $Name -ErrorAction SilentlyContinue
    if ($service -and $service.Status -ne 'Stopped') { Stop-Service -Name $Name -Force -ErrorAction SilentlyContinue }
}

# The scheduled tasks of an install from before the programs were services.
function Remove-LegacyTasks([string[]] $Names) {
    Get-ScheduledTask -TaskName $Names -ErrorAction SilentlyContinue | ForEach-Object {
        Stop-ScheduledTask -TaskName $_.TaskName -ErrorAction SilentlyContinue
        Unregister-ScheduledTask -TaskName $_.TaskName -Confirm:$false
    }
}

function Invoke-Attach([string[]] $Arguments) {
    # Its output goes to the console, not into the return value.
    & $script:AttachExe @Arguments | Out-Host
    return $LASTEXITCODE
}

# The supervisor's probe: the fixed health request, answered with the fixed
# response. An accepted connection alone is not an answer.
function Test-Health([int] $Port) {
    $client = New-Object System.Net.Sockets.TcpClient
    try {
        $client.ReceiveTimeout = 800
        $client.SendTimeout = 800
        $client.Connect('127.0.0.1', $Port)
        $stream = $client.GetStream()
        $request = [Text.Encoding]::ASCII.GetBytes("WEA-HEALTH 1`n")
        $stream.Write($request, 0, $request.Length)
        $buffer = New-Object byte[] 64
        $text = ''
        while ($text.Length -lt 64) {
            $read = $stream.Read($buffer, 0, $buffer.Length)
            if ($read -le 0) { break }
            $text += [Text.Encoding]::ASCII.GetString($buffer, 0, $read)
        }
        return $text -ceq "WEA-HEALTH-OK 1`n"
    } catch { return $false } finally { $client.Close() }
}

function Test-Accepts([int] $Port) {
    $client = New-Object System.Net.Sockets.TcpClient
    try { $client.Connect('127.0.0.1', $Port); return $true } catch { return $false } finally { $client.Close() }
}

# The file of a certificate's private key in the machine key store. The key
# is opened to learn its name and closed again; it is not read or exported.
function Get-KeyFile([System.Security.Cryptography.X509Certificates.X509Certificate2] $Certificate) {
    $key = [System.Security.Cryptography.X509Certificates.RSACertificateExtensions]::GetRSAPrivateKey($Certificate)
    if (-not $key) { $key = [System.Security.Cryptography.X509Certificates.ECDsaCertificateExtensions]::GetECDsaPrivateKey($Certificate) }
    if (-not $key) { throw "certificate $($Certificate.Thumbprint): its key is neither RSA nor ECDSA" }
    try {
        $name = $null
        if ($key -is [System.Security.Cryptography.RSACng] -or $key -is [System.Security.Cryptography.ECDsaCng]) {
            $name = $key.Key.UniqueName
        } elseif ($key -is [System.Security.Cryptography.RSACryptoServiceProvider]) {
            $name = $key.CspKeyContainerInfo.UniqueKeyContainerName
        }
    } finally { $key.Dispose() }
    if (-not $name -or $name -notmatch '^[A-Za-z0-9_.{}-]+$') {
        throw "certificate $($Certificate.Thumbprint): the name of its key file could not be read"
    }
    foreach ($directory in $script:KeyDirectories) {
        $path = Join-Path $directory $name
        if (Test-Path -LiteralPath $path -PathType Leaf) { return $path }
    }
    throw "certificate $($Certificate.Thumbprint): its key is not a file of the machine key store (a hardware or third-party key provider). Grant the front door's account (NT SERVICE\wea-frontdoor-PORT) use of that key with the provider's own tool."
}

# Whether the account already holds an allow entry of its own on the file.
function Test-SidEntry([string] $Path, [string] $AccountSid) {
    $sid = New-Object Security.Principal.SecurityIdentifier $AccountSid
    $rules = (Get-Acl -LiteralPath $Path).GetAccessRules($true, $false, [Security.Principal.SecurityIdentifier])
    return [bool] @($rules | Where-Object { $_.IdentityReference -eq $sid -and $_.AccessControlType -eq 'Allow' }).Count
}

$script:KeyDirectories = @(
    (Join-Path $env:ProgramData 'Microsoft\Crypto\Keys'),
    (Join-Path $env:ProgramData 'Microsoft\Crypto\RSA\MachineKeys'))

$identity = [Security.Principal.WindowsPrincipal] [Security.Principal.WindowsIdentity]::GetCurrent()
if (-not $identity.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { throw 'run from an elevated PowerShell' }

if ($FailClosed -and $FailOpen) { throw '-FailClosed and -FailOpen do not go together' }
if ($Other -and $Site -ne '') { throw '-Site names an IIS site and does not go with -Other' }
if (-not $Other -and $Site -eq '') { throw 'pass -Site NAME for an IIS site, or -Other for a web server that is not IIS' }
if ($Map -notmatch '^[0-9]+:[0-9]+(,[0-9]+:[0-9]+)*$') { throw "-Map '$Map' is not PUBLIC:LOOPBACK[,PUBLIC:LOOPBACK..]" }
if ($HostName -notmatch '^[A-Za-z0-9._-]+$') { throw "-HostName '$HostName' is not a host name" }
foreach ($name in 'frontdoor.exe', 'attach.exe') {
    if (-not (Test-Path -LiteralPath (Join-Path $BinDir $name) -PathType Leaf)) { throw "$name was not found in $BinDir" }
}
foreach ($file in $Pack, $Pub) {
    if (-not (Test-Path -LiteralPath $file -PathType Leaf)) { throw "$file not found" }
}
Assert-Plain $InstallDir '-InstallDir'
Assert-Plain $DataDir '-DataDir'

$pairs = @(foreach ($entry in $Map.Split(',')) {
    $public, $loopback = $entry.Split(':')
    [pscustomobject]@{ Public = [int] $public; Loopback = [int] $loopback }
})
$tlsFiles = @{}
foreach ($entry in $Tls) {
    if ($entry -notmatch '^([0-9]+)=([^|]+)\|([^|]+)$') { throw "-Tls '$entry' is not PORT=CERTFILE|KEYFILE" }
    $port, $certFile, $keyFile = [int] $Matches[1], $Matches[2], $Matches[3]
    Assert-Plain $certFile '-Tls certificate'
    Assert-Plain $keyFile '-Tls key'
    foreach ($file in $certFile, $keyFile) {
        if (-not (Test-Path -LiteralPath $file -PathType Leaf)) { throw "-Tls: $file not found" }
    }
    if (-not ($pairs | Where-Object { $_.Public -eq $port })) { throw "-Tls port $port is not a public port of the map" }
    $tlsFiles[$port] = @($certFile, $keyFile)
}

$tlsThumbprints = @{}
foreach ($entry in $TlsThumbprint) {
    if ($entry -notmatch '^([0-9]+)=([0-9A-Fa-f]{40})$') { throw "-TlsThumbprint '$entry' is not PORT=THUMBPRINT (40 hex digits)" }
    $port, $thumbprint = [int] $Matches[1], $Matches[2].ToLowerInvariant()
    if (-not ($pairs | Where-Object { $_.Public -eq $port })) { throw "-TlsThumbprint port $port is not a public port of the map" }
    if ($tlsFiles.ContainsKey($port)) { throw "port $port has both -Tls and -TlsThumbprint; pass one" }
    if ($tlsThumbprints.ContainsKey($port)) { throw "-TlsThumbprint names port $port twice" }
    $tlsThumbprints[$port] = $thumbprint
}

$record = Join-Path $DataDir 'record.json'
if (Test-Path -LiteralPath "$record.move") {
    throw "$record.move exists: the site is already attached. Run uninstall.ps1 first."
}

# Preflight: OS version and UI language (the netsh parser needs English).
$osBuild = [Environment]::OSVersion.Version
if ($osBuild.Major -lt 10 -or ($osBuild.Major -eq 10 -and $osBuild.Build -lt 17763)) {
    throw "unsupported Windows version $osBuild (need Windows Server 2019 / build 17763 or later)"
}
$hasHttps = ($tlsFiles.Count -gt 0 -or $tlsThumbprints.Count -gt 0)
if ($hasHttps) {
    $uiLang = (Get-UICulture).Name
    if ($uiLang -notlike 'en-*' -and $uiLang -ne 'en') {
        throw "the Windows UI language is '$uiLang', not English. The netsh parser of the attach program needs English output for HTTPS bindings. Install the English language pack or use -Tls instead of -TlsThumbprint."
    }
}

# One service and one account per public port.
$doors = @(foreach ($pair in $pairs) {
    $name = "wea-frontdoor-$($pair.Public)"
    [pscustomobject]@{ Port = $pair.Public; Name = $name; Account = "NT SERVICE\$name"; Sid = (Get-ServiceSid $name) }
})
$supervisorService = 'wea-attach-supervise'

# --- release manifest verification ---------------------------------------------------

# Verification is the default (S-49).
if ($Manifest -ne '') {
    if ($Unverified) { throw '-Manifest and -Unverified do not go together' }
    $line = Invoke-WeaReleaseVerify -Manifest $Manifest -ReleasePub $ReleasePub -ReleasePubSha256 $ReleasePubSha256 `
        -Packsign $Packsign -SignerThumbprint $SignerThumbprint -BinDir $BinDir `
        -Files @((Join-Path $BinDir 'frontdoor.exe'), (Join-Path $BinDir 'attach.exe'))
    Write-Output "install.ps1: $line"
} elseif ($Unverified) {
    if ($ReleasePub -ne '') { throw '-ReleasePub requires -Manifest' }
    Write-Warning "-Unverified: the programs in $BinDir are installed without a signed release manifest"
} else {
    throw 'pass -Manifest SHA256SUMS -ReleasePub release.pub to verify the release, or -Unverified to install programs no signed manifest vouches for. Nothing was changed.'
}
function Get-FileSha256([string] $Path) { (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash.ToLowerInvariant() }

# Programs and data. The data directory is readable by the front door
# accounts; each writes only its own state\PORT and its own log directory.
$stateDir = Join-Path $DataDir 'state'
$logDir = Join-Path $DataDir 'logs'
# A directory already there may have been made by anyone (every user may
# create one in ProgramData; S-47): it must hold no link, and Administrators
# own it and what is in it before its access list is replaced below.
foreach ($dir in $InstallDir, $DataDir, $stateDir, $logDir) { Initialize-WeaDirectory $dir }
# The programs' directory, whole: Administrators and SYSTEM in full, users
# (the front door accounts among them) read and execute, as Program Files
# gives. An -InstallDir elsewhere would otherwise keep what its parent
# allows, such as any user creating files in C:\ (S-54).
Set-Dacl $InstallDir 'D:PAI(A;OICI;FA;;;BA)(A;OICI;FA;;;SY)(A;OICI;0x1200a9;;;BU)'

# Verify the pack BEFORE stopping services or copying files. A pack that
# does not verify stops the install with nothing changed on the host.
$verifyAttach = Join-Path $BinDir 'attach.exe'
$verifyPack = $Pack
$verifyPub = $Pub
$verifyModeArgs = @('fail-mode', '-pack', $verifyPack, '-pub', $verifyPub, '-host', $HostName)
if ($FailClosed) { $verifyModeArgs += @('-override', 'closed') }
if ($FailOpen) { $verifyModeArgs += @('-override', 'open') }
$verifyResult = [string] (& $verifyAttach @verifyModeArgs | Select-Object -Last 1)
if ($LASTEXITCODE -ne 0 -or $verifyResult -notin 'open', 'closed') {
    throw "the pack does not verify: $verifyResult. Nothing on the host was changed."
}

# Snapshot the current programs and pack so a failed install can be restored.
$backupDir = Join-Path $DataDir 'install-backup'
if (Test-Path -LiteralPath $backupDir) { Remove-Item -LiteralPath $backupDir -Recurse -Force }
New-Item -ItemType Directory -Force -Path $backupDir | Out-Null
foreach ($exe in 'frontdoor.exe', 'attach.exe') {
    $existing = Join-Path $InstallDir $exe
    if (Test-Path -LiteralPath $existing -PathType Leaf) {
        Copy-Item -LiteralPath $existing -Destination (Join-Path $backupDir $exe) -Force
    }
}
foreach ($dataFile in 'host.pack', 'signing.pub') {
    $existing = Join-Path $DataDir $dataFile
    if (Test-Path -LiteralPath $existing -PathType Leaf) {
        Copy-Item -LiteralPath $existing -Destination (Join-Path $backupDir $dataFile) -Force
    }
}

# A reinstall: the services of the previous install may still hold the
# programs. Stop them, and their processes, before the copy (live finding
# 2026-12-06). The supervisor first, so it does not act on a stopped front
# door. The scheduled tasks of an older install are removed: the services
# take their place.
Stop-OwnService $supervisorService
Get-Service -Name 'wea-frontdoor-*' -ErrorAction SilentlyContinue | ForEach-Object { Stop-OwnService $_.Name }
Remove-LegacyTasks @('wea-frontdoor-*', 'wea-attach-supervise')
# A front door service of a port that is no longer in the map.
Get-Service -Name 'wea-frontdoor-*' -ErrorAction SilentlyContinue | Where-Object { $_.Name -notin @($doors | ForEach-Object { $_.Name }) } |
    ForEach-Object { Invoke-Sc @('delete', $_.Name) }
foreach ($exe in 'frontdoor.exe', 'attach.exe') {
    $path = Join-Path $InstallDir $exe
    Get-Process -ErrorAction SilentlyContinue | Where-Object { $_.Path -eq $path } | Stop-Process -Force -ErrorAction SilentlyContinue
}
for ($i = 0; $i -lt 50 -and (Get-Process -ErrorAction SilentlyContinue | Where-Object { $_.Path -and $_.Path.StartsWith($InstallDir) -and $_.Name -in 'frontdoor', 'attach' }); $i++) { Start-Sleep -Milliseconds 200 }

# Stage the programs in the install directory, then verify their hashes.
$stagedFd = Join-Path $InstallDir 'frontdoor.exe.staged'
$stagedAt = Join-Path $InstallDir 'attach.exe.staged'
Copy-Item -LiteralPath (Join-Path $BinDir 'frontdoor.exe') -Destination $stagedFd -Force
Copy-Item -LiteralPath (Join-Path $BinDir 'attach.exe') -Destination $stagedAt -Force
$originFdHash = Get-FileSha256 (Join-Path $BinDir 'frontdoor.exe')
$originAtHash = Get-FileSha256 (Join-Path $BinDir 'attach.exe')
$stagedFdHash = Get-FileSha256 $stagedFd
$stagedAtHash = Get-FileSha256 $stagedAt
if ($stagedFdHash -ne $originFdHash) {
    Remove-Item -LiteralPath $stagedFd, $stagedAt -Force -ErrorAction SilentlyContinue
    throw "the copy of frontdoor.exe has SHA-256 $stagedFdHash, not $originFdHash."
}
if ($stagedAtHash -ne $originAtHash) {
    Remove-Item -LiteralPath $stagedFd, $stagedAt -Force -ErrorAction SilentlyContinue
    throw "the copy of attach.exe has SHA-256 $stagedAtHash, not $originAtHash."
}
# Atomic swap: rename staged files into place.
Move-Item -LiteralPath $stagedFd -Destination (Join-Path $InstallDir 'frontdoor.exe') -Force
Move-Item -LiteralPath $stagedAt -Destination (Join-Path $InstallDir 'attach.exe') -Force
Copy-Item -LiteralPath $Pack -Destination (Join-Path $DataDir 'host.pack') -Force
Copy-Item -LiteralPath $Pub -Destination (Join-Path $DataDir 'signing.pub') -Force
$script:AttachExe = Join-Path $InstallDir 'attach.exe'
$frontdoorExe = Join-Path $InstallDir 'frontdoor.exe'
# The access list of the data directory, whole: Administrators and SYSTEM in
# full, each front door account read-only (0x1200a9: read and execute), and
# no one else. The notifier's account is not on it, so it cannot write the
# hit queue; LOCAL SERVICE, which an older install listed, is not either.
$dataSddl = 'D:PAI(A;OICI;FA;;;BA)(A;OICI;FA;;;SY)' + (($doors | ForEach-Object { "(A;OICI;0x1200a9;;;$($_.Sid))" }) -join '')
Set-Dacl $DataDir $dataSddl
# What an older install gave LOCAL SERVICE on the state directory itself.
& icacls.exe $stateDir /remove:g '*S-1-5-19' /T /C /Q | Out-Null
if ($LASTEXITCODE -ne 0) { throw "icacls could not remove the LOCAL SERVICE entry from the state directory" }
foreach ($door in $doors) {
    # Modify, for this front door alone, on its state and its log.
    foreach ($own in (Join-Path $stateDir ([string] $door.Port)), (Join-Path $logDir $door.Name)) {
        Initialize-WeaDirectory $own
        try { Set-SidAccess $own $door.Sid 'Modify' -Inherit } catch { throw "granting $($door.Name) access to $own failed: $_" }
    }
}
Initialize-WeaDirectory (Join-Path $logDir $supervisorService)

# The fail mode was verified before anything was copied. Record the decision
# beside the pack with the installed programs.
$modeArguments = @('fail-mode', '-pack', (Join-Path $DataDir 'host.pack'), '-pub', (Join-Path $DataDir 'signing.pub'),
    '-host', $HostName, '-out', (Join-Path $DataDir 'fail-mode.json'))
if ($FailClosed) { $modeArguments += @('-override', 'closed') }
if ($FailOpen) { $modeArguments += @('-override', 'open') }
$failMode = [string] (& $script:AttachExe @modeArguments | Select-Object -Last 1)
if ($LASTEXITCODE -ne 0 -or $failMode -notin 'open', 'closed') { throw "the fail mode could not be recorded" }
Write-Output "fail $failMode (record: $(Join-Path $DataDir 'fail-mode.json'))"

# 1. The record, before anything moves. An older record is kept beside it.
if (Test-Path -LiteralPath $record) {
    Move-Item -LiteralPath $record -Destination ("$record.previous-" + (Get-Date).ToUniversalTime().ToString('yyyyMMddTHHmmssZ'))
}
if ($Other) {
    # The file, the line and the service of each port come from the signed
    # pack. Nothing is edited here.
    $recordArguments = @('record-other', '-pack', (Join-Path $DataDir 'host.pack'), '-pub', (Join-Path $DataDir 'signing.pub'),
        '-host', $HostName, '-map', $Map, '-out', $record)
    if ((Invoke-Attach $recordArguments) -ne 0) { throw "attach record-other failed (needs_help, above); nothing was edited" }
    if ((Invoke-Attach @('print', '-record', $record)) -ne 0) { throw "the record could not be read back; nothing was edited" }
} else {
    if ((Invoke-Attach @('record', '-site', $Site, '-out', $record)) -ne 0) { throw "attach record failed; nothing was moved" }
    if ((Invoke-Attach @('print', '-record', $record, '-map', $Map)) -ne 0) { throw "the map does not fit the recorded site; nothing was moved" }
}

# A second copy of the record for disaster recovery. When record.json is
# deleted (such as by -Purge), uninstall.ps1 falls back to this copy to
# restore the bindings.
Copy-Item -LiteralPath $record -Destination "$record.backup" -Force

# An https port needs the site's certificate: from the certificate store
# (-TlsThumbprint, the key stays in the store) or as files (-Tls).
$recorded = Get-Content -LiteralPath $record -Raw | ConvertFrom-Json
# With -Other the record holds no binding: an https port is one the operator
# names with -Tls or -TlsThumbprint.
$recordedBindings = @()
$recordedCerts = @()
$backends = @{}
if ($Other) {
    # The loopback address each server moves to, as recorded.
    foreach ($entry in $recorded.ports) {
        if ($entry.loopback -notmatch '^(127\.0\.0\.1|\[::1\]):[0-9]+$') { throw "the record names '$($entry.loopback)' as a loopback address. Nothing was edited." }
        $backends[[int] $entry.public] = $entry.loopback
    }
} else {
    $recordedBindings = @($recorded.bindings)
    $recordedCerts = @($recorded.sslcerts)
}
foreach ($binding in $recordedBindings) {
    if ($binding.protocol -ne 'https') { continue }
    $parts = $binding.info.Split(':')
    $port = [int] $parts[$parts.Length - 2]
    if (($pairs | Where-Object { $_.Public -eq $port }) -and -not $tlsFiles.ContainsKey($port) -and -not $tlsThumbprints.ContainsKey($port)) {
        throw "port $port is https: pass -TlsThumbprint '$port=THUMBPRINT' (the key stays in the certificate store) or -Tls '$port=CERTFILE|KEYFILE'. Nothing was moved."
    }
}

# The certificate of each -TlsThumbprint: it must be the one the site's own
# binding names, be in the store, and have a key. Every port is checked
# before any grant is made.
$storeCerts = @{}
foreach ($port in @($tlsThumbprints.Keys)) {
    $thumbprint = $tlsThumbprints[$port]
    $store = $TlsStore
    $bound = @($recordedCerts | Where-Object { $_ -and $_.ipport -match ":$port`$" })
    if ($bound.Count -gt 0) {
        $match = @($bound | Where-Object { $_.certificate_hash -eq $thumbprint })
        if ($match.Count -eq 0) {
            throw "-TlsThumbprint ${port}: the site's certificate binding on port $port names $(($bound | ForEach-Object { $_.certificate_hash }) -join ', '), not $thumbprint. Nothing was moved."
        }
        $store = $match[0].store
        if ($store -notmatch '^[A-Za-z0-9]{1,64}$') { throw "the recorded certificate store '$store' of port $port is not a store name. Nothing was moved." }
    }
    $certPath = "Cert:\LocalMachine\$store\$thumbprint"
    if (-not (Test-Path -LiteralPath $certPath)) { throw "-TlsThumbprint ${port}: no certificate $thumbprint in LocalMachine\$store. Nothing was moved." }
    $certificate = Get-Item -LiteralPath $certPath
    if (-not $certificate.HasPrivateKey) { throw "-TlsThumbprint ${port}: certificate $thumbprint has no private key in the store. Nothing was moved." }
    $storeCerts[$port] = [pscustomobject]@{ Store = $store; Thumbprint = $thumbprint; KeyFile = (Get-KeyFile $certificate) }
}

# Read access for the account of that port's front door to those key files,
# and to nothing else. A file it could already read is left alone and not
# listed, so uninstall.ps1 takes away only what this script gave. A line is
# "SID|FILE".
$grants = Join-Path $DataDir 'key-grants.txt'
foreach ($port in @($storeCerts.Keys)) {
    $keyFile = $storeCerts[$port].KeyFile
    $sid = ($doors | Where-Object { $_.Port -eq $port }).Sid
    if (Test-SidEntry $keyFile $sid) { continue }
    # Listed before it is granted: a grant is never made without its line.
    Add-Content -LiteralPath $grants -Value "$sid|$keyFile" -Encoding UTF8
    try { Set-SidAccess $keyFile $sid 'Read' } catch { throw "granting read on the key of certificate $($storeCerts[$port].Thumbprint) failed ($_). Nothing was moved; run uninstall.ps1." }
}

# The same for a certificate given as files (-Tls): the account of that
# port's front door reads the two files. What is granted is listed in
# tls-file-grants.txt as "SID|FILE", and uninstall.ps1 takes away exactly
# that. A file the account already has an entry on is left alone.
$fileGrants = Join-Path $DataDir 'tls-file-grants.txt'
foreach ($port in @($tlsFiles.Keys)) {
    $sid = ($doors | Where-Object { $_.Port -eq $port }).Sid
    foreach ($pemFile in $tlsFiles[$port]) {
        $pemFile = (Resolve-Path -LiteralPath $pemFile).ProviderPath
        if (Test-SidEntry $pemFile $sid) { continue }
        Add-Content -LiteralPath $fileGrants -Value "$sid|$pemFile" -Encoding UTF8
        try { Set-SidAccess $pemFile $sid 'Read' } catch { throw "granting read on $pemFile failed ($_). Nothing was moved; run uninstall.ps1." }
    }
}

# 2. The front door, one service per public port, each as its own account.
#    It keeps the one privilege every process needs and no other: it cannot
#    impersonate a client of its pipe.
$probes = @()
$doorServices = @()
$index = 0
foreach ($pair in $pairs) {
    $health = $HealthPort + $index
    $index++
    $door = $doors | Where-Object { $_.Port -eq $pair.Public }
    $state = Join-Path $stateDir ([string] $pair.Public)
    $backend = '127.0.0.1:' + $pair.Loopback
    if ($backends.ContainsKey($pair.Public)) { $backend = $backends[$pair.Public] }
    $arguments = @(
        ('"' + $frontdoorExe + '"'), '-log-file', ('"' + (Join-Path (Join-Path $logDir $door.Name) 'frontdoor.log') + '"'),
        '-listen', (':' + $pair.Public), '-backend', $backend, '-host', $HostName,
        '-pack', ('"' + (Join-Path $DataDir 'host.pack') + '"'), '-pub', ('"' + (Join-Path $DataDir 'signing.pub') + '"'),
        '-state', ('"' + $state + '"'), '-forward-header', '-health', ('127.0.0.1:' + $health), '-wait-for-port')
    if ($tlsFiles.ContainsKey($pair.Public)) {
        # The site keeps its protocol on loopback; the front door checks it
        # presents this same certificate.
        $arguments += @('-cert', ('"' + $tlsFiles[$pair.Public][0] + '"'), '-certkey', ('"' + $tlsFiles[$pair.Public][1] + '"'), '-backend-tls')
    } elseif ($storeCerts.ContainsKey($pair.Public)) {
        # The same, with the certificate and its key left in the store.
        $arguments += @('-cert-store', ('LocalMachine/' + $storeCerts[$pair.Public].Store),
            '-cert-thumbprint', $storeCerts[$pair.Public].Thumbprint, '-backend-tls')
    }
    Install-Service -Name $door.Name -DisplayName "web_agent front door, port $($pair.Public)" `
        -Description 'Front door of web_agent_v1.0: filters the requests to the site on this port with the signed pack.' `
        -CommandLine ($arguments -join ' ') -Account $door.Account -DependsOn @('Tcpip', 'Afd') -Privileges 'SeChangeNotifyPrivilege'
    # SPEC.md section 16: 512 MiB and half of one processor.
    Set-ServiceCaps -Name $door.Name -MemoryBytes 536870912 -CpuPercent 50
    $doorServices += $door.Name
    $probes += "127.0.0.1:$health"
}

# The Windows Firewall rules of IIS allow only the System program.
$publicPorts = @($pairs | ForEach-Object { [string] $_.Public })
Get-NetFirewallRule -Name 'wea-frontdoor' -ErrorAction SilentlyContinue | Remove-NetFirewallRule
New-NetFirewallRule -Name 'wea-frontdoor' -DisplayName 'web_agent front door' -Direction Inbound -Action Allow `
    -Protocol TCP -LocalPort $publicPorts -Program $frontdoorExe | Out-Null

foreach ($service in $doorServices) { Start-Service -Name $service }
# Before the move a front door cannot be healthy: the site still holds the
# public port and the front door waits for it (-wait-for-port), and its
# health answer is withheld until it listens there. What can be checked now
# is that it runs with the pack loaded: its health listener, opened after
# the pack verifies, accepts a connection. The full answer is checked after
# the move.
$deadline = (Get-Date).AddSeconds(20)
$index = 0
foreach ($pair in $pairs) {
    $health = $HealthPort + $index
    $index++
    while (-not (Test-Accepts $health)) {
        if ((Get-Date) -gt $deadline) {
            throw "the front door for port $($pair.Public) did not start (health listener 127.0.0.1:$health). The site was not moved. Its log, $(Join-Path (Join-Path $logDir "wea-frontdoor-$($pair.Public)") 'frontdoor.log'), says why. Run uninstall.ps1 to remove the services."
        }
        Start-Sleep -Milliseconds 250
    }
}

# 3. The move. A failure restores the record.
$moveArguments = @('-record', $record, '-map', $Map)
if ((Invoke-Attach (@('attach') + $moveArguments)) -ne 0) {
    foreach ($service in $doorServices) { Stop-OwnService $service }
    $restored = Invoke-Attach (@('detach') + $moveArguments)
    throw "attach failed; attach detach ended with status $restored (0: the site matches the record)"
}
if ($Other) {
    # The server left the public port only if no other line of its
    # configuration still names it. The front door must now hold it.
    $deadline = (Get-Date).AddSeconds(30)
    foreach ($pair in $pairs) {
        while (-not (Test-Accepts $pair.Public)) {
            if ((Get-Date) -gt $deadline) {
                foreach ($service in $doorServices) { Stop-OwnService $service }
                $restored = Invoke-Attach (@('detach') + $moveArguments)
                throw "the front door did not get port $($pair.Public) after the move: another line of the server's configuration may still listen on it. attach detach ended with status $restored (0: the file matches the record)"
            }
            Start-Sleep -Milliseconds 250
        }
    }
}

# Now each front door holds its public port and answers health; if one does
# not, the site is put back on its own ports.
$deadline = (Get-Date).AddSeconds(30)
$index = 0
foreach ($pair in $pairs) {
    $health = $HealthPort + $index
    $index++
    while (-not (Test-Health $health)) {
        if ((Get-Date) -gt $deadline) {
            foreach ($service in $doorServices) { Stop-OwnService $service }
            $restored = Invoke-Attach (@('detach') + $moveArguments)
            throw "the front door for port $($pair.Public) is not healthy after the move (health 127.0.0.1:$health); the site was put back, attach detach ended with status $restored (0: the site matches the record). Its log, $(Join-Path (Join-Path $logDir "wea-frontdoor-$($pair.Public)") 'frontdoor.log'), says why."
        }
        Start-Sleep -Milliseconds 250
    }
}

# 4. The supervisor, as SYSTEM: it moves the site's bindings. It does not
#    depend on the front door services: it must run when they do not.
$supervisorLog = Join-Path (Join-Path $logDir $supervisorService) 'attach.log'
$superviseArguments = @(('"' + $script:AttachExe + '"'), '-log-file', ('"' + $supervisorLog + '"'),
    'supervise', '-record', ('"' + $record + '"'), '-probe', ($probes -join ','),
    '-log', ('"' + (Join-Path $DataDir 'supervisor.jsonl') + '"'))
$superviseArguments += @('-bypass-rate', [string] $BypassRate)
if ($BypassBurst -gt 0) { $superviseArguments += @('-bypass-burst', [string] $BypassBurst) }
if ($failMode -eq 'closed') { $superviseArguments += '-fail-closed' }
Install-Service -Name $supervisorService -DisplayName 'web_agent front door supervisor' `
    -Description 'Supervisor of web_agent_v1.0 (SPEC.md section 6.4): probes the front door and serves the site directly, or keeps it closed, while the front door is down.' `
    -CommandLine ($superviseArguments -join ' ') -Account 'LocalSystem'
Start-Service -Name $supervisorService

# The install succeeded: clean the backup.
if (Test-Path -LiteralPath $backupDir) { Remove-Item -LiteralPath $backupDir -Recurse -Force }

$what = "site '$Site'"
if ($Other) { $what = 'the web server of ' + (@($recorded.ports | ForEach-Object { $_.file } | Sort-Object -Unique) -join ', ') }
Write-Output "attached $what ($Map), fail $failMode. Record: $record. Supervisor notices: $(Join-Path $DataDir 'supervisor.jsonl'). Logs: $logDir"
