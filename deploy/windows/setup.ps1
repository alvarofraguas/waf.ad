<#
.SYNOPSIS
Guided setup wizard for WAF.ad on Windows (interactive and automated).

.DESCRIPTION
Auto-detects installed web servers (IIS sites and LocalMachine\My TLS
certificate thumbprints, or Apache httpd / nginx on Windows), active HTTP and
HTTPS ports, and document roots. Guides the operator through:
  - Mode 0 (Approve) vs Mode 1 (Auto + rollback)
  - Telegram notifier configuration (WEA_TELEGRAM_BOT_TOKEN,
    WEA_TELEGRAM_CHAT_ID, WEA_TELEGRAM_ALLOW_USER_IDS)
  - Optional Ollama configuration (WEA_OLLAMA_ENDPOINT, WEA_OLLAMA_MODEL,
    OLLAMA_API_KEY)
  - Importing signed host.pack and signing.pub
  - Verifying the release first: SHA256SUMS.sig with the pinned
    release key, the Authenticode signature of each program, and that the
    manifest lists it (wea-common.ps1). -Unverified installs a build of
    your own instead.

Performs a quiet, ordered startup:
  1. Attaches frontdoor + attach via install.ps1
  2. Installs agent via agent\install-agent.ps1 -NoStartNotify
  3. Writes agent.json with loopback HTTP health probes and detected wiring
  4. Writes notify.env restricted to SYSTEM, Administrators, and the notifier
  5. Records initial integrity (agent.exe integrity -accept) and starts
     wea-agent to write the initial baseline
  6. Verifies local HTTP/HTTPS health and agent.exe status
  7. Starts wea-notify ONLY after all checks pass

Supports -DetectOnly, -Upgrade, and -Uninstall.

.EXAMPLE
.\setup.ps1

.EXAMPLE
.\setup.ps1 -DetectOnly -Json

.EXAMPLE
.\setup.ps1 -NonInteractive -HostName web-01 -Site "Default Web Site" -Map 80:8080,443:8443 -TlsThumbprint 443=0123456789abcdef0123456789abcdef01234567 -Pack .\host.pack -Pub .\signing.pub

.EXAMPLE
.\setup.ps1 -Upgrade -BinDir .\dist\v1.0.0\windows-amd64 -Manifest .\dist\v1.0.0\SHA256SUMS -ReleasePub .\release.pub

.EXAMPLE
.\setup.ps1 -Uninstall
#>
[CmdletBinding()]
param(
    [switch] $NonInteractive,
    [switch] $DetectOnly,
    [switch] $Json,
    [switch] $Upgrade,
    [switch] $Uninstall,
    [switch] $Purge,
    [switch] $DiscardQuarantine,
    [string] $ConfigFile = '',
    [string] $HostName = '',
    [string] $Site = '',
    [switch] $Other,
    [Alias('Map')] [string[]] $MapList = @(),
    [string[]] $Sites = @(),
    [string[]] $Tls = @(),
    [string[]] $TlsThumbprint = @(),
    [ValidatePattern('^[A-Za-z0-9]{1,64}$')] [string] $TlsStore = 'My',
    [string[]] $Probes = @(),
    [ValidateSet('0', '1', 'approve', 'auto', 'Approve', 'Auto')] [string] $Mode = 'approve',
    [switch] $FailClosed,
    [switch] $FailOpen,
    [ValidateRange(1024, 65000)] [int] $HealthPort = 47100,
    [string] $Pack = '',
    [string] $Pub = '',
    [string] $BinDir = '',
    [string] $InstallDir = (Join-Path $env:ProgramFiles 'wea'),
    [string] $DataDir = (Join-Path $env:ProgramData 'wea-agent'),
    [string] $FrontDoorDataDir = (Join-Path $env:ProgramData 'wea'),
    [string] $Manifest = '',
    [string] $ReleasePub = '',
    [string] $ReleasePubSha256 = '',
    [string] $Packsign = '',
    [string] $SignerThumbprint = '',
    [switch] $Unverified,
    [string] $NotifyEnvFile = '',
    [string] $TelegramChatId = '',
    [string] $TelegramAllowUsers = '',
    [string] $OllamaEndpoint = '',
    [string] $OllamaModel = '',
    [string] $WatchUrl = '',
    [string] $WatchCa = '',
    [string] $NotifierAccount = 'NT SERVICE\wea-notify',
    [switch] $SkipHealthCheck
)

# -Map takes a list, so that 80:8080,443:8443 may be written without quotes:
# PowerShell reads the comma as a list of two values.
[string] $Map = @($MapList | Where-Object { $_ }) -join ','

Set-StrictMode -Version 2
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'wea-common.ps1')

function Write-Info([string] $Message) { Write-Output "wea-setup: $Message" }

function Convert-SecureToPlain([Security.SecureString] $Secure) {
    if (-not $Secure -or $Secure.Length -eq 0) { return '' }
    $bstr = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($Secure)
    try { return [Runtime.InteropServices.Marshal]::PtrToStringBSTR($bstr) }
    finally { [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($bstr) }
}

function Get-ServiceSid([string] $Name) {
    $sha = [Security.Cryptography.SHA1]::Create()
    try { $hash = $sha.ComputeHash([Text.Encoding]::Unicode.GetBytes($Name.ToUpperInvariant())) } finally { $sha.Dispose() }
    $parts = for ($i = 0; $i -lt 20; $i += 4) { [BitConverter]::ToUInt32($hash, $i) }
    return 'S-1-5-80-' + ($parts -join '-')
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

function Set-EnvLine([string] $Path, [string] $Name, [string] $Value) {
    $out = New-Object Collections.Generic.List[string]
    $found = $false
    foreach ($line in @([IO.File]::ReadAllLines($Path))) {
        if (-not $line.StartsWith("$Name=", [StringComparison]::Ordinal)) { $out.Add($line); continue }
        if ($found) { continue }
        $found = $true
        $out.Add("$Name=$Value")
    }
    if (-not $found) { $out.Add("$Name=$Value") }
    [IO.File]::WriteAllLines($Path, $out.ToArray(), (New-Object Text.UTF8Encoding($false)))
}

function Get-FileSha256([string] $Path) {
    return (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash.ToLowerInvariant()
}

function Read-ConfigFile([string] $Path) {
    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) { throw "config file not found: $Path" }
    $values = @{}
    foreach ($raw in [IO.File]::ReadAllLines($Path)) {
        $line = $raw.Trim()
        if ($line -eq '' -or $line.StartsWith('#')) { continue }
        $idx = $line.IndexOf('=')
        if ($idx -lt 1) { continue }
        $k = $line.Substring(0, $idx).Trim()
        $v = $line.Substring($idx + 1).Trim()
        if (($v.StartsWith('"') -and $v.EndsWith('"')) -or ($v.StartsWith("'") -and $v.EndsWith("'"))) {
            if ($v.Length -ge 2) { $v = $v.Substring(1, $v.Length - 2) }
        }
        $values[$k] = $v
    }
    return $values
}

function Get-FreeLoopbackPort([int] $PublicPort) {
    $candidate = switch ($PublicPort) {
        80 { 8080 }
        443 { 8443 }
        default { $PublicPort + 10000 }
    }
    if ($candidate -gt 60000) { $candidate = 20000 + ($PublicPort % 10000) }
    $listeners = @()
    try {
        $listeners = @([Net.NetworkInformation.IPGlobalProperties]::GetIPGlobalProperties().GetActiveTcpListeners() | ForEach-Object { $_.Port })
    } catch { $listeners = @() }
    while ($candidate -in $listeners) { $candidate++ }
    return $candidate
}

# Auto-detect IIS sites, LocalMachine\My certificate bindings, and Apache/nginx.
function Get-DetectedWebServers {
    $servers = New-Object Collections.Generic.List[string]
    $iisSites = New-Object Collections.Generic.List[object]
    $httpPorts = New-Object Collections.Generic.List[int]
    $httpsPorts = New-Object Collections.Generic.List[int]
    $docRoots = New-Object Collections.Generic.List[string]
    $thumbprints = @{}
    $configs = New-Object Collections.Generic.List[object]

    # 1. IIS via appcmd.exe
    $appcmd = Join-Path $env:SystemRoot 'System32\inetsrv\appcmd.exe'
    if (Test-Path -LiteralPath $appcmd -PathType Leaf) {
        try {
            $xmlText = (& $appcmd list site /xml 2>$null) -join "`n"
            if ($LASTEXITCODE -eq 0 -and $xmlText -match '<SITE') {
                [xml] $doc = $xmlText
                $servers.Add('iis')
                foreach ($node in @($doc.appcmd.SITE)) {
                    $sName = [string] $node.'SITE.NAME'
                    $bindings = [string] $node.bindings
                    $physPath = ''
                    try {
                        $vdirXml = (& $appcmd list vdir "$sName/" /xml 2>$null) -join "`n"
                        if ($LASTEXITCODE -eq 0 -and $vdirXml -match 'physicalPath=') {
                            [xml] $vdoc = $vdirXml
                            $physPath = [Environment]::ExpandEnvironmentVariables([string] $vdoc.appcmd.VDIR.physicalPath)
                        }
                    } catch { $physPath = '' }
                    if ($physPath -ne '' -and -not $docRoots.Contains($physPath)) { $docRoots.Add($physPath) }
                    $webConfig = if ($physPath -ne '') { Join-Path $physPath 'web.config' } else { '' }
                    if ($webConfig -ne '' -and (Test-Path -LiteralPath $webConfig -PathType Leaf)) {
                        $configs.Add([ordered]@{ kind = 'iis'; path = $webConfig; service = 'W3SVC' })
                    }
                    $sPorts = @()
                    foreach ($b in ($bindings -split ',')) {
                        if ($b -match '^(https?)/[^:]*:([0-9]+):') {
                            $proto = $Matches[1].ToLowerInvariant()
                            $p = [int] $Matches[2]
                            $sPorts += $p
                            if ($proto -eq 'https') {
                                if (-not $httpsPorts.Contains($p)) { $httpsPorts.Add($p) }
                            } else {
                                if (-not $httpPorts.Contains($p)) { $httpPorts.Add($p) }
                            }
                        }
                    }
                    $iisSites.Add([ordered]@{ name = $sName; ports = $sPorts; root = $physPath; bindings = $bindings })
                }
            }
        } catch {
            Write-Verbose "IIS appcmd detection skipped: $_"
        }
    }

    # 2. HTTP.sys SSL bindings (netsh) + LocalMachine\My certificate store
    if ($httpsPorts.Count -gt 0 -or $servers.Contains('iis')) {
        try {
            $netshOut = & netsh.exe http show sslcert 2>$null
            $curPort = 0
            foreach ($line in @($netshOut)) {
                if ($line -match 'IP:port\s*:\s*\S+:([0-9]+)\s*$') {
                    $curPort = [int] $Matches[1]
                } elseif ($curPort -gt 0 -and $line -match 'Certificate Hash\s*:\s*([0-9A-Fa-f]{40})\s*$') {
                    $hash = $Matches[1].ToLowerInvariant()
                    $certPath = "Cert:\LocalMachine\$TlsStore\$hash"
                    if (Test-Path -LiteralPath $certPath) {
                        $cert = Get-Item -LiteralPath $certPath -ErrorAction SilentlyContinue
                        if ($cert -and $cert.HasPrivateKey) {
                            $thumbprints[[string] $curPort] = $hash
                            if (-not $httpsPorts.Contains($curPort)) { $httpsPorts.Add($curPort) }
                        }
                    }
                    $curPort = 0
                }
            }
        } catch {
            Write-Verbose "netsh SSL detection skipped: $_"
        }
        # Fallback: if HTTPS port detected with no netsh hash match, inspect LocalMachine\My.
        if ($httpsPorts.Count -gt 0 -and $thumbprints.Count -eq 0) {
            try {
                $certs = @(Get-ChildItem -Path "Cert:\LocalMachine\$TlsStore" -ErrorAction SilentlyContinue |
                    Where-Object { $_.HasPrivateKey -and $_.NotAfter -gt (Get-Date) } |
                    Sort-Object NotAfter -Descending)
                if ($certs.Count -gt 0) {
                    $thumbprints[[string] $httpsPorts[0]] = $certs[0].Thumbprint.ToLowerInvariant()
                }
            } catch {
                Write-Verbose "LocalMachine\$TlsStore inspection skipped: $_"
            }
        }
    }

    # 3. Non-IIS servers: Apache httpd and nginx on Windows
    foreach ($apacheConf in 'C:\Apache24\conf\httpd.conf', 'C:\xampp\apache\conf\httpd.conf') {
        if (Test-Path -LiteralPath $apacheConf -PathType Leaf) {
            if (-not $servers.Contains('apache')) { $servers.Add('apache') }
            $configs.Add([ordered]@{ kind = 'apache'; path = $apacheConf; service = 'Apache2.4' })
            foreach ($line in [IO.File]::ReadAllLines($apacheConf)) {
                if ($line -match '^\s*Listen\s+(?:\S+:)?([0-9]+)') {
                    $p = [int] $Matches[1]
                    if ($p -eq 443 -or $p -eq 8443) { if (-not $httpsPorts.Contains($p)) { $httpsPorts.Add($p) } }
                    else { if (-not $httpPorts.Contains($p)) { $httpPorts.Add($p) } }
                } elseif ($line -match '^\s*DocumentRoot\s+"?([^"\r\n]+)"?') {
                    $r = $Matches[1].Trim()
                    if (-not $docRoots.Contains($r)) { $docRoots.Add($r) }
                }
            }
        }
    }
    foreach ($nginxConf in 'C:\nginx\conf\nginx.conf', 'C:\tools\nginx\conf\nginx.conf') {
        if (Test-Path -LiteralPath $nginxConf -PathType Leaf) {
            if (-not $servers.Contains('nginx')) { $servers.Add('nginx') }
            $configs.Add([ordered]@{ kind = 'nginx'; path = $nginxConf; service = 'nginx' })
            foreach ($line in [IO.File]::ReadAllLines($nginxConf)) {
                if ($line -match '^\s*listen\s+(?:\S+:)?([0-9]+)(.*);') {
                    $p = [int] $Matches[1]
                    $rest = $Matches[2]
                    if ($rest -match '\bssl\b' -or $p -eq 443 -or $p -eq 8443) { if (-not $httpsPorts.Contains($p)) { $httpsPorts.Add($p) } }
                    else { if (-not $httpPorts.Contains($p)) { $httpPorts.Add($p) } }
                } elseif ($line -match '^\s*root\s+([^;\r\n]+);') {
                    $r = $Matches[1].Trim()
                    if (-not $docRoots.Contains($r)) { $docRoots.Add($r) }
                }
            }
        }
    }

    $allPorts = @($httpPorts.ToArray() + $httpsPorts.ToArray() | Sort-Object -Unique)
    $mapPairs = @(foreach ($p in $allPorts) { "${p}:$(Get-FreeLoopbackPort $p)" })
    return [ordered]@{
        servers       = @($servers.ToArray())
        iis_sites     = @($iisSites.ToArray())
        http_ports    = @($httpPorts.ToArray())
        https_ports   = @($httpsPorts.ToArray())
        doc_roots     = @($docRoots.ToArray())
        thumbprints   = $thumbprints
        configs       = @($configs.ToArray())
        suggested_map = ($mapPairs -join ',')
    }
}

function Resolve-BinaryDir([string] $Requested) {
    if ($Requested -ne '') {
        foreach ($exe in 'frontdoor.exe', 'attach.exe', 'agent.exe') {
            if (-not (Test-Path -LiteralPath (Join-Path $Requested $exe) -PathType Leaf)) {
                throw "-BinDir $Requested is missing $exe"
            }
        }
        return $Requested
    }
    foreach ($candidate in $PSScriptRoot, $InstallDir) {
        if ((Test-Path -LiteralPath (Join-Path $candidate 'frontdoor.exe') -PathType Leaf) -and
            (Test-Path -LiteralPath (Join-Path $candidate 'attach.exe') -PathType Leaf) -and
            (Test-Path -LiteralPath (Join-Path $candidate 'agent.exe') -PathType Leaf)) {
            return $candidate
        }
    }
    throw "could not locate frontdoor.exe, attach.exe, and agent.exe; install the MSI or pass -BinDir"
}

function Assert-Elevated {
    $id = [Security.Principal.WindowsPrincipal] [Security.Principal.WindowsIdentity]::GetCurrent()
    if (-not $id.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        throw 'run from an elevated PowerShell (Run as Administrator)'
    }
}

# --- Detect-only mode (no elevation required) --------------------------------

if ($DetectOnly) {
    $det = Get-DetectedWebServers
    if ($Json) {
        $det | ConvertTo-Json -Depth 6
        exit 0
    }
    Write-Output '=== WAF.ad Windows Host Auto-Detection ==='
    Write-Output ("Web servers  : " + ($(if ($det.servers.Count -gt 0) { $det.servers -join ', ' } else { 'none detected' })))
    if ($det.iis_sites.Count -gt 0) {
        foreach ($s in $det.iis_sites) {
            Write-Output ("IIS site     : $($s.name) (ports: $($s.ports -join ','), root: $($s.root))")
        }
    }
    Write-Output ("HTTP ports   : " + ($(if ($det.http_ports.Count -gt 0) { $det.http_ports -join ', ' } else { 'none' })))
    Write-Output ("HTTPS ports  : " + ($(if ($det.https_ports.Count -gt 0) { $det.https_ports -join ', ' } else { 'none' })))
    Write-Output ("Doc roots    : " + ($(if ($det.doc_roots.Count -gt 0) { $det.doc_roots -join ', ' } else { 'none' })))
    if ($det.thumbprints.Count -gt 0) {
        foreach ($k in $det.thumbprints.Keys) {
            Write-Output ("TLS cert     : port $k -> $($det.thumbprints[$k]) (LocalMachine\$TlsStore)")
        }
    } else {
        Write-Output 'TLS cert     : none'
    }
    Write-Output ("Port map     : " + $det.suggested_map)
    exit 0
}

# --- Load optional config file -----------------------------------------------

$tgBotToken = if ($env:WEA_TELEGRAM_BOT_TOKEN) { $env:WEA_TELEGRAM_BOT_TOKEN } else { '' }
$ollamaApiKey = if ($env:OLLAMA_API_KEY) { $env:OLLAMA_API_KEY } else { '' }
if ($TelegramChatId -eq '' -and $env:WEA_TELEGRAM_CHAT_ID) { $TelegramChatId = $env:WEA_TELEGRAM_CHAT_ID }
if ($TelegramAllowUsers -eq '' -and $env:WEA_TELEGRAM_ALLOW_USER_IDS) { $TelegramAllowUsers = $env:WEA_TELEGRAM_ALLOW_USER_IDS }
if ($OllamaEndpoint -eq '' -and $env:WEA_OLLAMA_ENDPOINT) { $OllamaEndpoint = $env:WEA_OLLAMA_ENDPOINT }
if ($OllamaModel -eq '' -and $env:WEA_OLLAMA_MODEL) { $OllamaModel = $env:WEA_OLLAMA_MODEL }

if ($ConfigFile -ne '') {
    $cfg = Read-ConfigFile $ConfigFile
    if ($HostName -eq '' -and $cfg.ContainsKey('HOST')) { $HostName = $cfg['HOST'] }
    if ($Site -eq '' -and $cfg.ContainsKey('SITE')) { $Site = $cfg['SITE'] }
    if (-not $Other -and $cfg.ContainsKey('OTHER') -and $cfg['OTHER'] -in '1', 'true', 'yes') { $Other = $true }
    if ($Map -eq '' -and $cfg.ContainsKey('MAP')) { $Map = $cfg['MAP'] }
    if ($Pack -eq '' -and $cfg.ContainsKey('PACK')) { $Pack = $cfg['PACK'] }
    if ($Pub -eq '' -and $cfg.ContainsKey('PUB')) { $Pub = $cfg['PUB'] }
    if ($BinDir -eq '' -and $cfg.ContainsKey('BIN_DIR')) { $BinDir = $cfg['BIN_DIR'] }
    if ($Manifest -eq '' -and $cfg.ContainsKey('MANIFEST')) { $Manifest = $cfg['MANIFEST'] }
    if ($ReleasePub -eq '' -and $cfg.ContainsKey('RELEASE_PUB')) { $ReleasePub = $cfg['RELEASE_PUB'] }
    if ($ReleasePubSha256 -eq '' -and $cfg.ContainsKey('RELEASE_PUB_SHA256')) { $ReleasePubSha256 = $cfg['RELEASE_PUB_SHA256'] }
    if ($Packsign -eq '' -and $cfg.ContainsKey('PACKSIGN')) { $Packsign = $cfg['PACKSIGN'] }
    if ($SignerThumbprint -eq '' -and $cfg.ContainsKey('SIGNER_THUMBPRINT')) { $SignerThumbprint = $cfg['SIGNER_THUMBPRINT'] }
    if (-not $Unverified -and $cfg.ContainsKey('UNVERIFIED') -and $cfg['UNVERIFIED'] -in '1', 'true', 'yes') { $Unverified = $true }
    if ($cfg.ContainsKey('MODE')) { $Mode = $cfg['MODE'] }
    if ($tgBotToken -eq '' -and $cfg.ContainsKey('WEA_TELEGRAM_BOT_TOKEN')) { $tgBotToken = $cfg['WEA_TELEGRAM_BOT_TOKEN'] }
    if ($TelegramChatId -eq '' -and $cfg.ContainsKey('WEA_TELEGRAM_CHAT_ID')) { $TelegramChatId = $cfg['WEA_TELEGRAM_CHAT_ID'] }
    if ($TelegramAllowUsers -eq '' -and $cfg.ContainsKey('WEA_TELEGRAM_ALLOW_USER_IDS')) { $TelegramAllowUsers = $cfg['WEA_TELEGRAM_ALLOW_USER_IDS'] }
    if ($OllamaEndpoint -eq '' -and $cfg.ContainsKey('WEA_OLLAMA_ENDPOINT')) { $OllamaEndpoint = $cfg['WEA_OLLAMA_ENDPOINT'] }
    if ($OllamaModel -eq '' -and $cfg.ContainsKey('WEA_OLLAMA_MODEL')) { $OllamaModel = $cfg['WEA_OLLAMA_MODEL'] }
    if ($ollamaApiKey -eq '' -and $cfg.ContainsKey('OLLAMA_API_KEY')) { $ollamaApiKey = $cfg['OLLAMA_API_KEY'] }
    if ($WatchUrl -eq '' -and $cfg.ContainsKey('WATCH_URL')) { $WatchUrl = $cfg['WATCH_URL'] }
    if ($WatchCa -eq '' -and $cfg.ContainsKey('WATCH_CA')) { $WatchCa = $cfg['WATCH_CA'] }
}

$normalizedMode = if ($Mode -in '1', 'auto', 'Auto') { 'auto' } else { 'approve' }

# The programs in $Dir are the release's, by the signed manifest, before
# anything on the host changes. Verification is the default.
function Assert-Release([string] $Dir) {
    if ($Manifest -ne '') {
        if ($Unverified) { throw '-Manifest and -Unverified do not go together' }
        $line = Invoke-WeaReleaseVerify -Manifest $Manifest -ReleasePub $ReleasePub -ReleasePubSha256 $ReleasePubSha256 `
            -Packsign $Packsign -SignerThumbprint $SignerThumbprint -BinDir $Dir `
            -Files @((Join-Path $Dir 'frontdoor.exe'), (Join-Path $Dir 'attach.exe'), (Join-Path $Dir 'agent.exe'))
        Write-Info $line
        # Every key of the release is checked here, before anything on the host
        # changes: the key telemetry is sealed to (SPEC section 6.11) and the
        # automation key of a release that has one (SPEC section 11.6).
        Get-WeaTelemetryKey $Manifest $Dir | Out-Null
        Get-WeaRulesAutoKey $Manifest | Out-Null
    } elseif ($Unverified) {
        if ($ReleasePub -ne '') { throw '-ReleasePub requires -Manifest' }
        Write-Warning "-Unverified: the programs in $Dir are installed without a signed release manifest"
    } else {
        throw 'pass -Manifest SHA256SUMS -ReleasePub release.pub to verify the release, or -Unverified to install programs no signed manifest vouches for. Nothing was changed.'
    }
}

# What install.ps1 and install-agent.ps1 are told about it.
function Add-ReleaseParams([hashtable] $Params) {
    if ($Manifest -ne '') {
        $Params['Manifest'] = $Manifest; $Params['ReleasePub'] = $ReleasePub
        if ($ReleasePubSha256 -ne '') { $Params['ReleasePubSha256'] = $ReleasePubSha256 }
        if ($Packsign -ne '') { $Params['Packsign'] = $Packsign }
        if ($SignerThumbprint -ne '') { $Params['SignerThumbprint'] = $SignerThumbprint }
    } else {
        $Params['Unverified'] = $true
    }
}

# --- Action: Uninstall -------------------------------------------------------

if ($Uninstall) {
    Assert-Elevated
    $agentUninst = Join-Path $PSScriptRoot 'agent\uninstall-agent.ps1'
    $fdUninst = Join-Path $PSScriptRoot 'uninstall.ps1'
    if (Test-Path -LiteralPath $agentUninst -PathType Leaf) {
        $hasAgent = (Get-Service -Name 'wea-agent' -ErrorAction SilentlyContinue) -or (Get-Service -Name 'wea-notify' -ErrorAction SilentlyContinue)
        if ($hasAgent) {
            Write-Info 'stopping and removing host agent + notifier'
            $uParams = @{ InstallDir = $InstallDir; DataDir = $DataDir }
            if ($Purge) { $uParams['Purge'] = $true }
            if ($DiscardQuarantine) { $uParams['DiscardQuarantine'] = $true }
            & $agentUninst @uParams
        }
    }
    if (Test-Path -LiteralPath $fdUninst -PathType Leaf) {
        $hasFd = (Get-Service -Name 'wea-frontdoor-*' -ErrorAction SilentlyContinue) -or
                 (Get-Service -Name 'wea-attach-supervise' -ErrorAction SilentlyContinue) -or
                 (Test-Path -LiteralPath (Join-Path $FrontDoorDataDir 'record.json.move'))
        if ($hasFd) {
            Write-Info 'detaching and removing front door + supervisor'
            $fParams = @{ InstallDir = $InstallDir; DataDir = $FrontDoorDataDir }
            if ($Purge) { $fParams['Purge'] = $true }
            & $fdUninst @fParams
        }
    }
    Write-Info 'uninstall complete'
    exit 0
}

# --- Action: Upgrade ---------------------------------------------------------

if ($Upgrade) {
    Assert-Elevated
    $resolvedBin = Resolve-BinaryDir $BinDir
    Assert-Release $resolvedBin
    $upFd = Join-Path $PSScriptRoot 'upgrade-frontdoor.ps1'
    $upAg = Join-Path $PSScriptRoot 'agent\upgrade-agent.ps1'
    if ((Test-Path -LiteralPath $upFd -PathType Leaf) -and (Get-Service -Name 'wea-frontdoor-*' -ErrorAction SilentlyContinue)) {
        Write-Info 'upgrading front door and attach binaries'
        & $upFd -Sha256Frontdoor (Get-FileSha256 (Join-Path $resolvedBin 'frontdoor.exe')) `
                -Sha256Attach (Get-FileSha256 (Join-Path $resolvedBin 'attach.exe')) `
                -BinDir $resolvedBin -InstallDir $InstallDir -DataDir $FrontDoorDataDir
    }
    if ((Test-Path -LiteralPath $upAg -PathType Leaf) -and (Get-Service -Name 'wea-agent' -ErrorAction SilentlyContinue)) {
        Write-Info 'upgrading agent binary'
        $agParams = @{ BinDir = $resolvedBin; InstallDir = $InstallDir; DataDir = $DataDir }
        if ($Manifest -ne '') {
            # The agent's own upgrade checks the new agent.exe against the
            # signed manifest as well.
            Add-ReleaseParams $agParams
        } else {
            $agParams['Sha256'] = Get-FileSha256 (Join-Path $resolvedBin 'agent.exe')
        }
        & $upAg @agParams
    }
    $agentExe = Join-Path $InstallDir 'agent.exe'
    $agentCfg = Join-Path $DataDir 'agent.json'
    if ((Test-Path -LiteralPath $agentExe -PathType Leaf) -and (Test-Path -LiteralPath $agentCfg -PathType Leaf)) {
        # Only what this upgrade put in place is recorded: each installed
        # program that is now the release's program. Anything else that
        # differs from the record is left for the agent to report. With no
        # record yet the agent writes the first one on its first pass.
        $items = @()
        foreach ($name in 'agent', 'frontdoor', 'attach') {
            $installed = Join-Path $InstallDir "$name.exe"
            $released = Join-Path $resolvedBin "$name.exe"
            if ((Test-Path -LiteralPath $installed -PathType Leaf) -and (Test-Path -LiteralPath $released -PathType Leaf) -and
                    (Get-FileSha256 $installed) -eq (Get-FileSha256 $released)) { $items += "binary:$name" }
        }
        if ($items.Count -gt 0 -and (Test-Path -LiteralPath (Join-Path $DataDir 'integrity.json') -PathType Leaf)) {
            $only = $items -join ','
            & $agentExe integrity -dir $DataDir -config $agentCfg -accept -only $only | Out-Null
            if ($LASTEXITCODE -ne 0) { throw 'failed to update integrity record' }
            Write-Info "integrity record updated for $only"
        }
        & $agentExe status -dir $DataDir
    }
    Write-Info 'upgrade complete'
    exit 0
}

# --- Action: Install (interactive wizard or non-interactive) -----------------

Assert-Elevated
$det = Get-DetectedWebServers

if ($HostName -eq '') { $HostName = $env:COMPUTERNAME.ToLowerInvariant() }
if ($Map -eq '' -and $det.suggested_map -ne '') { $Map = $det.suggested_map }
if (-not $Other -and $Site -eq '' -and $det.iis_sites.Count -gt 0) {
    $Site = $det.iis_sites[0].name
} elseif (-not $Other -and $Site -eq '' -and ($det.servers -contains 'apache' -or $det.servers -contains 'nginx')) {
    $Other = $true
}
if ($TlsThumbprint.Count -eq 0 -and $Tls.Count -eq 0 -and $det.thumbprints.Count -gt 0) {
    $TlsThumbprint = @(foreach ($k in $det.thumbprints.Keys) { "$k=$($det.thumbprints[$k])" })
}

function Read-Prompt([string] $Label, [string] $Default = '') {
    $suffix = if ($Default -ne '') { " [$Default]" } else { '' }
    $ans = Read-Host -Prompt "$Label$suffix"
    if ([string]::IsNullOrWhiteSpace($ans)) { return $Default }
    return $ans.Trim()
}

if (-not $NonInteractive -and [Environment]::UserInteractive) {
    Write-Output ''
    Write-Output '============================================================'
    Write-Output '  WAF.ad - Guided Windows Setup Wizard'
    Write-Output '============================================================'
    Write-Output ("Detected servers : " + ($(if ($det.servers.Count -gt 0) { $det.servers -join ', ' } else { 'none' })))
    Write-Output ("Suggested map    : " + $Map)
    Write-Output ''

    $HostName = Read-Prompt 'Host name (must match signed pack site part)' $HostName
    if (-not $Other) {
        $Site = Read-Prompt 'IIS Site name (leave blank for non-IIS -Other)' $Site
        if ($Site -eq '') { $Other = $true }
    }
    $Map = Read-Prompt 'Port map PUBLIC:LOOPBACK[,...]' ($(if ($Map -ne '') { $Map } else { '80:8080' }))

    if ($TlsThumbprint.Count -gt 0) {
        $tpIn = Read-Prompt 'TLS Thumbprint PORT=THUMBPRINT (blank for none)' ($TlsThumbprint -join ',')
        if ($tpIn -ne '') { $TlsThumbprint = @($tpIn.Split(',') | ForEach-Object { $_.Trim() }) } else { $TlsThumbprint = @() }
    }

    Write-Output ''
    Write-Output 'Fix Mode:'
    Write-Output '  0) Approve (default) - code fixes, approve-tier posture fixes & patches wait for Telegram tap.'
    Write-Output '  1) Auto + rollback   - validated fixes & patches for sites in signed auto-sites apply automatically.'
    $modeDefault = if ($normalizedMode -eq 'auto') { '1' } else { '0' }
    $modeIn = Read-Prompt 'Select fix mode (0=Approve, 1=Auto)' $modeDefault
    $normalizedMode = if ($modeIn -in '1', 'auto', 'Auto') { 'auto' } else { 'approve' }

    Write-Output ''
    $Pack = Read-Prompt 'Path to signed host.pack' $Pack
    $Pub = Read-Prompt 'Path to operator signing.pub' $Pub
    if ($Manifest -eq '' -and -not $Unverified) {
        $Manifest = Read-Prompt "Release SHA256SUMS manifest (type 'unverified' for a build of your own)" ''
        if ($Manifest -eq 'unverified') { $Manifest = ''; $Unverified = $true }
    }
    if ($Manifest -ne '' -and $ReleasePub -eq '') { $ReleasePub = Read-Prompt 'Release public key (release.pub)' '' }

    Write-Output ''
    Write-Output 'Telegram Notifier (ACL: SYSTEM, Administrators, NT SERVICE\wea-notify only):'
    if ($tgBotToken -eq '') {
        $sec = Read-Host -Prompt 'WEA_TELEGRAM_BOT_TOKEN (input hidden, Enter to skip)' -AsSecureString
        $tgBotToken = Convert-SecureToPlain $sec
    }
    $TelegramChatId = Read-Prompt 'WEA_TELEGRAM_CHAT_ID' $TelegramChatId
    $TelegramAllowUsers = Read-Prompt 'WEA_TELEGRAM_ALLOW_USER_IDS (comma-separated)' $TelegramAllowUsers

    Write-Output ''
    Write-Output 'Optional Ollama (blank disables):'
    $OllamaEndpoint = Read-Prompt 'WEA_OLLAMA_ENDPOINT' $OllamaEndpoint
    $OllamaModel = Read-Prompt 'WEA_OLLAMA_MODEL' $OllamaModel
    if ($OllamaModel -ne '' -and $OllamaModel -ne 'off' -and $ollamaApiKey -eq '') {
        $secKey = Read-Host -Prompt 'OLLAMA_API_KEY (input hidden, Enter to skip)' -AsSecureString
        $ollamaApiKey = Convert-SecureToPlain $secKey
    }

    Write-Output ''
    Write-Output '--- Configuration Summary ---'
    Write-Output "  Host      : $HostName"
    Write-Output ("  Server    : " + ($(if ($Other) { 'Non-IIS (-Other)' } else { "IIS ($Site)" })))
    Write-Output "  Map       : $Map"
    Write-Output "  Fix Mode  : $normalizedMode"
    Write-Output "  Pack      : $Pack"
    Write-Output "  Pub Key   : $Pub"
    Write-Output ("  Telegram  : " + ($(if ($tgBotToken -ne '') { 'configured (token hidden)' } else { 'local log only' })))
    Write-Output ("  Ollama    : " + ($(if ($OllamaModel -ne '') { $OllamaModel } else { 'disabled' })))
    $confirm = Read-Prompt 'Proceed with installation? (yes/no)' 'yes'
    if ($confirm -notin 'y', 'Y', 'yes', 'YES') { throw 'aborted by operator' }
}

if ($Map -eq '') { throw '-Map PUBLIC:LOOPBACK[,...] is required' }
if ($Pack -eq '' -or -not (Test-Path -LiteralPath $Pack -PathType Leaf)) { throw '-Pack FILE is required and must exist' }
if ($Pub -eq '' -or -not (Test-Path -LiteralPath $Pub -PathType Leaf)) { throw '-Pub FILE is required and must exist' }
$resolvedBin = Resolve-BinaryDir $BinDir
Assert-Release $resolvedBin

# Build default -Sites and loopback HTTP -Probes from map + detection.
$mapPairs = @(foreach ($entry in $Map.Split(',')) {
    $parts = $entry.Split(':')
    [pscustomobject]@{ Public = [int] $parts[0]; Loopback = [int] $parts[1] }
})
if ($Sites.Count -eq 0) {
    $siteSlug = if ($Site -ne '') { ($Site -replace '[^A-Za-z0-9._-]', '-') } else { 'site' }
    $firstPort = $mapPairs[0].Public
    $firstRoot = if ($det.doc_roots.Count -gt 0) { $det.doc_roots[0] } else { '' }
    $Sites = @($(if ($firstRoot -ne '') { "${siteSlug}:${firstPort}:${firstRoot}" } else { "${siteSlug}:${firstPort}" }))
}
# A mapped port that no site names gets a front door and no site of its own:
# say so now, the result is easy to miss later.
foreach ($pair in $mapPairs) {
    $named = @($Sites | Where-Object { ($_ -split ':')[1] -eq [string] $pair.Public })
    if ($named.Count -eq 0) {
        Write-Warning "port $($pair.Public) is mapped but no -Sites entry names it; add 'NAME:$($pair.Public)[:ROOT]' for the site on that port"
    }
}
if ($Probes.Count -eq 0) {
    $tlsPorts = @()
    foreach ($t in $Tls) { if ($t -match '^([0-9]+)=') { $tlsPorts += [int] $Matches[1] } }
    foreach ($t in $TlsThumbprint) { if ($t -match '^([0-9]+)=') { $tlsPorts += [int] $Matches[1] } }
    # After the attach the public port is the front door, which refuses a
    # Host that is not one of the site's; the web server itself answers on
    # its loopback port. The probes measure the web server (as on Linux,
    # where 127.0.0.1:PUBLIC reaches it directly).
    foreach ($pair in $mapPairs) {
        if (($pair.Public -notin $tlsPorts) -and ($pair.Public -ne 443) -and ($pair.Public -ne 8443)) {
            $Probes += "http://127.0.0.1:$($pair.Loopback)/"
        }
    }
}

# --- Step 1: Attach front door + supervisor ----------------------------------
Write-Info 'attaching front door and supervisor'
$fdScript = Join-Path $PSScriptRoot 'install.ps1'
$fdParams = @{
    HostName   = $HostName
    Map        = $Map
    Pack       = $Pack
    Pub        = $Pub
    BinDir     = $resolvedBin
    InstallDir = $InstallDir
    DataDir    = $FrontDoorDataDir
    TlsStore   = $TlsStore
    HealthPort = $HealthPort
}
if ($Other) { $fdParams['Other'] = $true } else { $fdParams['Site'] = $Site }
if ($Tls.Count -gt 0) { $fdParams['Tls'] = $Tls }
if ($TlsThumbprint.Count -gt 0) { $fdParams['TlsThumbprint'] = $TlsThumbprint }
if ($FailClosed) { $fdParams['FailClosed'] = $true }
if ($FailOpen) { $fdParams['FailOpen'] = $true }
Add-ReleaseParams $fdParams
& $fdScript @fdParams

# --- Step 2: Install agent WITHOUT starting wea-notify yet -------------------
Write-Info 'installing host agent (holding wea-notify until health checks pass)'
$agScript = Join-Path $PSScriptRoot 'agent\install-agent.ps1'
$agParams = @{
    HostName         = $HostName
    Pub              = $Pub
    Pack             = $Pack
    Sites            = $Sites
    BinDir           = $resolvedBin
    InstallDir       = $InstallDir
    DataDir          = $DataDir
    FrontDoorDataDir = $FrontDoorDataDir
    NotifierAccount  = $NotifierAccount
    NoStartNotify    = $true
}
if ($WatchUrl -ne '') { $agParams['WatchUrl'] = $WatchUrl; $agParams['WatchCa'] = $WatchCa }
Add-ReleaseParams $agParams
& $agScript @agParams

# --- Step 3: Enrich agent.json with loopback health probes & wiring ----------
$configPath = Join-Path $DataDir 'agent.json'
$agentConfig = Get-Content -LiteralPath $configPath -Raw | ConvertFrom-Json
$hasHttps = ($Tls.Count -gt 0 -or $TlsThumbprint.Count -gt 0)
foreach ($siteObj in @($agentConfig.sites)) {
    if ($Probes.Count -gt 0) {
        $siteObj | Add-Member -NotePropertyName 'probes' -NotePropertyValue @($Probes) -Force
    }
    if ($hasHttps) {
        $siteObj | Add-Member -NotePropertyName 'https' -NotePropertyValue $true -Force
    }
    if (-not $Other -and $Site -ne '') {
        $siteObj | Add-Member -NotePropertyName 'service' -NotePropertyValue 'W3SVC' -Force
    }
    if ($det.configs.Count -gt 0) {
        $siteObj | Add-Member -NotePropertyName 'configs' -NotePropertyValue @($det.configs) -Force
    }
}
[IO.File]::WriteAllText($configPath, ($agentConfig | ConvertTo-Json -Depth 6), (New-Object Text.UTF8Encoding($false)))

$modePath = Join-Path $DataDir 'setup.mode'
[IO.File]::WriteAllLines($modePath, @(
    '# Recorded by setup.ps1. Signed pack auto-sites remains authoritative.',
    "WEA_FIX_MODE=$normalizedMode"
), (New-Object Text.UTF8Encoding($false)))
if ($normalizedMode -eq 'auto') {
    Write-Info 'Mode 1 (Auto + rollback) selected: ensure your signed site.json lists site(s) in "auto-sites".'
}

# --- Step 4: Configure notify.env with strict SYSTEM/Admins/notifier ACL -----
$envPath = Join-Path $DataDir 'notify.env'
if ($NotifyEnvFile -ne '') {
    if (-not (Test-Path -LiteralPath $NotifyEnvFile -PathType Leaf)) { throw "-NotifyEnvFile $NotifyEnvFile not found" }
    Copy-Item -LiteralPath $NotifyEnvFile -Destination $envPath -Force
}
if ($tgBotToken -ne '') { Set-EnvLine $envPath 'WEA_TELEGRAM_BOT_TOKEN' $tgBotToken }
if ($TelegramChatId -ne '') { Set-EnvLine $envPath 'WEA_TELEGRAM_CHAT_ID' $TelegramChatId }
if ($TelegramAllowUsers -ne '') { Set-EnvLine $envPath 'WEA_TELEGRAM_ALLOW_USER_IDS' $TelegramAllowUsers }
if ($OllamaEndpoint -ne '') { Set-EnvLine $envPath 'WEA_OLLAMA_ENDPOINT' $OllamaEndpoint }
if ($OllamaModel -ne '') { Set-EnvLine $envPath 'WEA_OLLAMA_MODEL' $OllamaModel }
if ($ollamaApiKey -ne '') { Set-EnvLine $envPath 'OLLAMA_API_KEY' $ollamaApiKey }

$notifierSid = if ($NotifierAccount -match '^NT SERVICE\\(.+)$') {
    Get-ServiceSid $Matches[1]
} else {
    (New-Object Security.Principal.NTAccount($NotifierAccount)).Translate([Security.Principal.SecurityIdentifier]).Value
}
Set-Dacl $envPath ("D:PAI(A;;FA;;;BA)(A;;FA;;;SY)(A;;FR;;;$notifierSid)")

# --- Step 5: Accept integrity & restart wea-agent for baseline ---------------
$agentExe = Join-Path $InstallDir 'agent.exe'
Write-Info 'accepting initial self-integrity record'
& $agentExe integrity -dir $DataDir -config $configPath -accept | Out-Null
if ($LASTEXITCODE -ne 0) { throw 'agent.exe integrity -accept failed' }

Write-Info 'restarting wea-agent with enriched configuration'
Restart-Service -Name 'wea-agent'
Start-Sleep -Seconds 2
if ((Get-Service -Name 'wea-agent').Status -ne 'Running') {
    throw 'wea-agent service is not running; wea-notify was NOT started'
}

# --- Step 6: Verify local HTTP/HTTPS health + agent status -------------------
if (-not $SkipHealthCheck) {
    Write-Info 'verifying local HTTP health probes'
    foreach ($pu in $Probes) {
        try {
            $resp = Invoke-WebRequest -Uri $pu -UseBasicParsing -TimeoutSec 5 -ErrorAction Stop
            if ($resp.StatusCode -ge 500) { throw "HTTP $($resp.StatusCode)" }
        } catch {
            throw "local health probe failed for ${pu}: $_ (wea-notify was NOT started)"
        }
    }
}

Write-Info 'checking agent status'
& $agentExe status -dir $DataDir
if ($LASTEXITCODE -ne 0) { throw 'agent.exe status failed; wea-notify was NOT started' }

# --- Step 7: Start wea-notify ONLY after all checks pass ---------------------
Write-Info 'all health and integrity checks passed; starting wea-notify'
Start-Service -Name 'wea-notify'
Start-Sleep -Seconds 2
if ((Get-Service -Name 'wea-notify').Status -ne 'Running') {
    throw 'wea-notify failed to start; inspect logs\wea-notify\notify.log'
}
Write-Info 'setup complete! Services running: wea-frontdoor-*, wea-attach-supervise, wea-agent, wea-notify'
