<#
.SYNOPSIS
Acceptance test of the Windows services on a lab host or a Windows runner
where install.ps1 and install-agent.ps1 have run (findings P-O6, P-O7 and
P-O17 of the production-readiness audit of 2026-12-06).

.DESCRIPTION
Run it on a test host, elevated. It does not contact any site and sends no
request to the web server. What it does to the host:
  - The supervisor and the notifier are stopped while the identities are
    probed, and each probed service is stopped for up to a minute. The site
    is not served through the front door in that time.
  - The front door process of the first port is killed -Crashes + 1 times.
Everything is put back when it ends, also when a check fails.

Checks, in order:
  1. Services. "Get-Service wea-*" shows the front door service(s), the
     supervisor, the agent and the notifier, all running, each with the
     restart-after-one-second recovery, and no wea-* scheduled task is left.
     The front door and the notifier do not run as the same account.
  2. Identities. A process running as the front door's account gets access
     denied on notify.env and on both of the agent's pipes. A process
     running as the notifier's account cannot write under the front door's
     state directory. The process is started by the service manager itself
     as that service's account: the service's command line is replaced by
     the probe for one start, and put back. Each probe also does one thing
     its account is allowed to do, so "denied" is known to come from the
     access list and not from a probe that did not run.
  3. Refusal. install-agent.ps1 refuses a notifier account that is the
     front door's, and LOCAL SERVICE, and changes nothing.
  4. A reason on disk. A front door started with a pack that does not verify
     leaves a readable reason in its -log-file.
  5. Recovery. Killing frontdoor.exe brings it back, answering its health
     request, within 5 seconds (measured), and after -Crashes consecutive
     kills the service is running.
The measurements and every check are written to -Out as JSON.

With -AfterUninstall it checks only that no wea-* service and no wea-*
scheduled task is left, for a run after uninstall.ps1 and
uninstall-agent.ps1.

Exit status: 0 every check passed; 1 a check failed; 2 the host is not set
up for the test.

.EXAMPLE
.\Test-Services.ps1 -Out .\wea-service-test.json

.EXAMPLE
.\Test-Services.ps1 -Crashes 20

.EXAMPLE
.\Test-Services.ps1 -AfterUninstall
#>
[CmdletBinding()]
param(
    [string] $InstallDir = (Join-Path $env:ProgramFiles 'wea'),
    # Data directory of the front door (install.ps1).
    [string] $DataDir = (Join-Path $env:ProgramData 'wea'),
    # Data directory of the agent (install-agent.ps1).
    [string] $AgentDataDir = (Join-Path $env:ProgramData 'wea-agent'),
    [string] $InstallAgentScript = (Join-Path (Join-Path (Split-Path -Parent $PSScriptRoot) 'agent') 'install-agent.ps1'),
    # Consecutive forced crashes of the front door.
    [ValidateRange(0, 100000)] [int] $Crashes = 1000,
    # The most one restart may take, in seconds.
    [ValidateRange(1, 60)] [int] $RestartSeconds = 5,
    [string] $Out = (Join-Path (Get-Location) 'wea-service-test.json'),
    [switch] $AfterUninstall
)

Set-StrictMode -Version 2
$ErrorActionPreference = 'Stop'

$identity = [Security.Principal.WindowsPrincipal] [Security.Principal.WindowsIdentity]::GetCurrent()
if (-not $identity.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { Write-Output 'run from an elevated PowerShell'; exit 2 }

$script:Checks = @()
$script:Measured = [ordered]@{}
function Add-Check([string] $Name, [bool] $Passed, [string] $Detail = '') {
    $script:Checks += [pscustomobject]@{ name = $Name; passed = $Passed; detail = $Detail }
    $word = 'FAIL'
    if ($Passed) { $word = 'ok  ' }
    Write-Output "$word $Name $Detail"
}

function Complete-Test {
    $failed = @($script:Checks | Where-Object { -not $_.passed })
    $report = [ordered]@{
        at = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ'); host = $env:COMPUTERNAME
        passed = ($failed.Count -eq 0); measured = $script:Measured; checks = $script:Checks
    }
    [IO.File]::WriteAllText($Out, ($report | ConvertTo-Json -Depth 6), (New-Object Text.UTF8Encoding($false)))
    Write-Output "$($script:Checks.Count) checks, $($failed.Count) failed. Record: $Out"
    if ($failed.Count -gt 0) { exit 1 }
    exit 0
}

# The same derivation as the installers: S-1-5-80 and the SHA-1 of the
# upper-case service name.
function Get-ServiceSid([string] $Name) {
    $sha = [Security.Cryptography.SHA1]::Create()
    try { $hash = $sha.ComputeHash([Text.Encoding]::Unicode.GetBytes($Name.ToUpperInvariant())) } finally { $sha.Dispose() }
    $parts = for ($i = 0; $i -lt 20; $i += 4) { [BitConverter]::ToUInt32($hash, $i) }
    return 'S-1-5-80-' + ($parts -join '-')
}

function Get-OwnService([string] $Name) { Get-CimInstance -ClassName Win32_Service -Filter "Name='$Name'" }

# The supervisor's probe: the fixed health request, answered with the fixed
# response.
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

# --- after uninstall --------------------------------------------------------

$leftTasks = @(Get-ScheduledTask -TaskName 'wea-*' -ErrorAction SilentlyContinue | ForEach-Object { $_.TaskName })
if ($AfterUninstall) {
    $leftServices = @(Get-Service -Name 'wea-*' -ErrorAction SilentlyContinue | ForEach-Object { $_.Name })
    Add-Check 'uninstall: no wea-* service is left' ($leftServices.Count -eq 0) ($leftServices -join ', ')
    Add-Check 'uninstall: no wea-* scheduled task is left' ($leftTasks.Count -eq 0) ($leftTasks -join ', ')
    Complete-Test
}

# --- 1. services ------------------------------------------------------------

$doors = @(Get-CimInstance -ClassName Win32_Service -Filter "Name LIKE 'wea-frontdoor-%'" | Sort-Object Name)
if ($doors.Count -eq 0) { Write-Output 'no wea-frontdoor-PORT service: run install.ps1 first'; exit 2 }
foreach ($name in 'wea-attach-supervise', 'wea-agent', 'wea-notify') {
    if (-not (Get-OwnService $name)) { Write-Output "no $name service: run install.ps1 and install-agent.ps1 first"; exit 2 }
}
$fixed = 'wea-attach-supervise', 'wea-agent', 'wea-notify'
$all = @($doors | ForEach-Object { $_.Name }) + $fixed
$shown = @(Get-Service -Name 'wea-*' | ForEach-Object { $_.Name })
Add-Check 'services: Get-Service wea-* shows the front door, the supervisor, the agent and the notifier' (@($all | Where-Object { $_ -notin $shown }).Count -eq 0) ($shown -join ', ')
Add-Check 'services: no wea-* scheduled task is left' ($leftTasks.Count -eq 0) ($leftTasks -join ', ')
foreach ($name in $all) {
    $service = Get-OwnService $name
    Add-Check "services: $name is running and starts at boot" ($service.State -eq 'Running' -and $service.StartMode -eq 'Auto') "$($service.State), $($service.StartMode), as $($service.StartName)"
    $recovery = (& sc.exe qfailure $name 8192) -join "`n"
    $restarts = [regex]::Matches($recovery, 'RESTART -- Delay = 1000 milliseconds').Count
    Add-Check "services: $name is started again one second after it ends, every time" ($restarts -eq 3) "$restarts restart actions"
    Add-Check "services: the program path of $name is quoted" ($service.PathName.StartsWith('"')) ''
}
$notify = Get-OwnService 'wea-notify'
foreach ($door in $doors) {
    Add-Check "accounts: $($door.Name) runs as its own account" ($door.StartName -eq "NT SERVICE\$($door.Name)") $door.StartName
    Add-Check "accounts: wea-notify does not run as the account of $($door.Name)" ($notify.StartName -ne $door.StartName) $notify.StartName
}
Add-Check 'accounts: wea-notify does not run as LOCAL SERVICE, SYSTEM or NETWORK SERVICE' ($notify.StartName -notmatch '^(LocalSystem|NT AUTHORITY\\(LocalService|NetworkService|SYSTEM|LOCAL SERVICE|NETWORK SERVICE))$') $notify.StartName

# --- 2. identities ----------------------------------------------------------

# The probe. It reports what the account it runs as may do, one line each:
# KIND|TARGET|ALLOWED, DENIED or ERROR. It reads nothing it opens and what it
# writes is one empty file that it deletes.
$probeText = @'
param([Parameter(Mandatory = $true)] [string] $Out, [string] $Read = '', [string] $Pipe = '', [string] $Write = '')
function Get-Outcome([scriptblock] $Attempt) {
    try { & $Attempt; return 'ALLOWED' } catch {
        $e = $_.Exception
        while ($e.InnerException) { $e = $e.InnerException }
        if ($e -is [UnauthorizedAccessException]) { return 'DENIED' }
        return 'ERROR ' + $e.GetType().Name + ': ' + $e.Message
    }
}
$lines = @('identity|' + [Security.Principal.WindowsIdentity]::GetCurrent().User.Value + '|' + [Security.Principal.WindowsIdentity]::GetCurrent().Name)
foreach ($path in @($Read.Split(';') | Where-Object { $_ })) {
    $lines += "read|$path|" + (Get-Outcome { $stream = [IO.File]::Open($path, 'Open', 'Read', 'ReadWrite'); $stream.Dispose() })
}
foreach ($entry in @($Pipe.Split(';') | Where-Object { $_ })) {
    $name, $direction = $entry.Split(':')
    $lines += "pipe|$name|" + (Get-Outcome {
        $client = New-Object IO.Pipes.NamedPipeClientStream('.', $name, [IO.Pipes.PipeDirection] $direction)
        try { $client.Connect(3000) } finally { $client.Dispose() }
    })
}
foreach ($path in @($Write.Split(';') | Where-Object { $_ })) {
    $lines += "write|$path|" + (Get-Outcome {
        $file = Join-Path $path ('wea-acl-probe-' + [Guid]::NewGuid().ToString('N') + '.tmp')
        [IO.File]::WriteAllText($file, '')
        Remove-Item -LiteralPath $file -Force
    })
}
[IO.File]::WriteAllLines($Out, $lines)
'@

# Run the probe as the account of $Service: the service manager starts it in
# the place of the service's program, once. The probe does not answer the
# service manager, so the start "fails" after the probe has finished; that
# is expected. The service's own command line is put back and it is started
# again, whatever happened.
function Invoke-AsService([string] $Service, [string] $ScriptPath, [string] $ResultPath, [string] $Arguments) {
    $original = (Get-OwnService $Service).PathName
    [IO.File]::WriteAllText($ScriptPath, $probeText, (New-Object Text.UTF8Encoding($false)))
    if (Test-Path -LiteralPath $ResultPath) { Remove-Item -LiteralPath $ResultPath -Force }
    Stop-Service -Name $Service -Force
    try {
        $command = '"' + (Join-Path $PSHOME 'powershell.exe') + '" -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "' + $ScriptPath + '" -Out "' + $ResultPath + '" ' + $Arguments
        $changed = Invoke-CimMethod -InputObject (Get-OwnService $Service) -MethodName Change -Arguments @{ PathName = $command }
        if ($changed.ReturnValue -ne 0) { throw "the command line of $Service could not be replaced by the probe ($($changed.ReturnValue))" }
        & sc.exe start $Service | Out-Null
        for ($i = 0; $i -lt 240 -and -not (Test-Path -LiteralPath $ResultPath); $i++) { Start-Sleep -Milliseconds 250 }
        Start-Sleep -Milliseconds 500
        # The service manager gives up on the probe after its start timeout.
        for ($i = 0; $i -lt 240 -and (Get-Service -Name $Service).Status -ne 'Stopped'; $i++) { Start-Sleep -Milliseconds 250 }
        if (Test-Path -LiteralPath $ResultPath) { return @([IO.File]::ReadAllLines($ResultPath)) }
        return @()
    } finally {
        $restored = Invoke-CimMethod -InputObject (Get-OwnService $Service) -MethodName Change -Arguments @{ PathName = $original }
        if ($restored.ReturnValue -ne 0) { Write-Warning "THE COMMAND LINE OF $Service WAS NOT PUT BACK. It was: $original" }
        foreach ($file in $ScriptPath, $ResultPath) { if (Test-Path -LiteralPath $file) { Remove-Item -LiteralPath $file -Force } }
    }
}

function Get-ProbeOutcome([string[]] $Lines, [string] $Kind, [string] $Target) {
    foreach ($line in $Lines) {
        $parts = $line.Split('|', 3)
        if ($parts.Count -eq 3 -and $parts[0] -eq $Kind -and $parts[1] -eq $Target) { return $parts[2] }
    }
    return 'no answer from the probe'
}

$envPath = Join-Path $AgentDataDir 'notify.env'
$packPath = Join-Path $DataDir 'host.pack'
$notifyLogDir = Join-Path (Join-Path $AgentDataDir 'logs') 'wea-notify'
$pipes = 'wea-agent-notices:In;wea-agent-taps:Out'
$wasRunning = @('wea-attach-supervise', 'wea-notify' | Where-Object { (Get-Service -Name $_).Status -eq 'Running' })
try {
    # The supervisor does not move the site while a front door is probed,
    # and the notifier leaves the agent's pipes free: a busy pipe answers
    # "busy" before the access list is asked.
    Stop-Service -Name 'wea-attach-supervise' -Force
    Stop-Service -Name 'wea-notify' -Force

    foreach ($door in $doors) {
        $port = $door.Name.Substring('wea-frontdoor-'.Length)
        $state = Join-Path (Join-Path $DataDir 'state') $port
        $lines = Invoke-AsService $door.Name (Join-Path $DataDir 'wea-acl-probe.ps1') (Join-Path $state 'wea-acl-probe.txt') `
            ('-Read "' + $envPath + ';' + $packPath + '" -Pipe "' + $pipes + '" -Write "' + $state + '"')
        $who = Get-ProbeOutcome $lines 'identity' (Get-ServiceSid $door.Name)
        Add-Check "identity: the probe of $($door.Name) ran as that service's account" ($who -ne 'no answer from the probe') (($lines | Where-Object { $_ -like 'identity|*' }) -join ' ')
        # What it may do: the access list is what answers.
        Add-Check "identity: $($door.Name) can read its pack" ((Get-ProbeOutcome $lines 'read' $packPath) -eq 'ALLOWED') (Get-ProbeOutcome $lines 'read' $packPath)
        Add-Check "identity: $($door.Name) can write its own state directory" ((Get-ProbeOutcome $lines 'write' $state) -eq 'ALLOWED') (Get-ProbeOutcome $lines 'write' $state)
        # What it must not do (finding P-O6).
        Add-Check "identity: $($door.Name) is denied notify.env" ((Get-ProbeOutcome $lines 'read' $envPath) -eq 'DENIED') (Get-ProbeOutcome $lines 'read' $envPath)
        foreach ($pipe in 'wea-agent-notices', 'wea-agent-taps') {
            Add-Check "identity: $($door.Name) is denied the pipe $pipe" ((Get-ProbeOutcome $lines 'pipe' $pipe) -eq 'DENIED') (Get-ProbeOutcome $lines 'pipe' $pipe)
        }
        Start-Service -Name $door.Name
    }

    $stateRoot = Join-Path $DataDir 'state'
    $doorStates = @($doors | ForEach-Object { Join-Path $stateRoot $_.Name.Substring('wea-frontdoor-'.Length) })
    $lines = Invoke-AsService 'wea-notify' (Join-Path $notifyLogDir 'wea-acl-probe.ps1') (Join-Path $notifyLogDir 'wea-acl-probe.txt') `
        ('-Read "' + $envPath + ';' + $packPath + '" -Pipe "' + $pipes + '" -Write "' + ((@($notifyLogDir, $stateRoot, $DataDir) + $doorStates) -join ';') + '"')
    $notifySid = ($lines | Where-Object { $_ -like 'identity|*' } | ForEach-Object { $_.Split('|')[1] } | Select-Object -First 1)
    Add-Check 'identity: the probe of wea-notify ran' ([bool] $notifySid) (($lines | Where-Object { $_ -like 'identity|*' }) -join ' ')
    Add-Check 'identity: wea-notify is not the account of a front door' ($notifySid -and $notifySid -notin @($doors | ForEach-Object { Get-ServiceSid $_.Name })) ([string] $notifySid)
    Add-Check 'identity: wea-notify can read notify.env' ((Get-ProbeOutcome $lines 'read' $envPath) -eq 'ALLOWED') (Get-ProbeOutcome $lines 'read' $envPath)
    Add-Check 'identity: wea-notify can write its own log directory' ((Get-ProbeOutcome $lines 'write' $notifyLogDir) -eq 'ALLOWED') (Get-ProbeOutcome $lines 'write' $notifyLogDir)
    foreach ($pipe in 'wea-agent-notices', 'wea-agent-taps') {
        Add-Check "identity: wea-notify can open the pipe $pipe" ((Get-ProbeOutcome $lines 'pipe' $pipe) -eq 'ALLOWED') (Get-ProbeOutcome $lines 'pipe' $pipe)
    }
    foreach ($path in @($stateRoot, $DataDir) + $doorStates) {
        Add-Check "identity: wea-notify cannot write $path" ((Get-ProbeOutcome $lines 'write' $path) -eq 'DENIED') (Get-ProbeOutcome $lines 'write' $path)
    }
    Add-Check 'identity: wea-notify cannot read the front door pack' ((Get-ProbeOutcome $lines 'read' $packPath) -eq 'DENIED') (Get-ProbeOutcome $lines 'read' $packPath)
} finally {
    foreach ($door in $doors) { Start-Service -Name $door.Name -ErrorAction SilentlyContinue }
    foreach ($name in 'wea-notify', 'wea-attach-supervise') {
        if ($name -in $wasRunning) { Start-Service -Name $name -ErrorAction SilentlyContinue }
    }
}

# --- 3. refusal -------------------------------------------------------------

if (Test-Path -LiteralPath $InstallAgentScript -PathType Leaf) {
    $config = Get-Content -LiteralPath (Join-Path $AgentDataDir 'agent.json') -Raw | ConvertFrom-Json
    $firstPort = $doors[0].Name.Substring('wea-frontdoor-'.Length)
    $before = (Get-OwnService 'wea-notify').StartName
    foreach ($account in "NT SERVICE\$($doors[0].Name)", 'NT AUTHORITY\LOCAL SERVICE') {
        # The refusal arrives on the child's standard error. Under 'Stop',
        # Windows PowerShell 5.1 would end this script at its first line.
        $ErrorActionPreference = 'Continue'
        $output = & (Join-Path $PSHOME 'powershell.exe') -NoProfile -NonInteractive -ExecutionPolicy Bypass -File $InstallAgentScript `
            -HostName $config.host -Pub (Join-Path $AgentDataDir 'signing.pub') -Sites "probe:$firstPort" `
            -BinDir $InstallDir -InstallDir $InstallDir -DataDir $AgentDataDir -FrontDoorDataDir $DataDir -NotifierAccount $account 2>&1
        $status = $LASTEXITCODE
        $ErrorActionPreference = 'Stop'
        $after = (Get-OwnService 'wea-notify')
        Add-Check "refusal: install-agent.ps1 refuses the notifier account '$account'" ($status -ne 0 -and (($output -join ' ') -match 'NotifierAccount')) "status $status"
        Add-Check "refusal: after '$account' the notifier still runs as before" ($after.StartName -eq $before -and $after.State -eq 'Running') $after.StartName
    }
} else {
    Add-Check 'refusal: install-agent.ps1 is beside this script' $false $InstallAgentScript
}

# --- 4. a reason on disk ----------------------------------------------------

$scratch = Join-Path ([IO.Path]::GetTempPath()) ('wea-test-' + [Guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Force -Path $scratch | Out-Null
try {
    # Not a pack: forty bytes that no key signed.
    [IO.File]::WriteAllText((Join-Path $scratch 'bad.pack'), 'this file is not a pack and is not signed')
    $log = Join-Path $scratch 'frontdoor.log'
    # The reason also goes to standard error, which is not an error of this script.
    $ErrorActionPreference = 'Continue'
    & (Join-Path $InstallDir 'frontdoor.exe') -log-file $log -listen 127.0.0.1:0 -backend 127.0.0.1:9 -host test-host `
        -pack (Join-Path $scratch 'bad.pack') -pub (Join-Path $DataDir 'signing.pub') -state $scratch 2>&1 | Out-Null
    $status = $LASTEXITCODE
    $ErrorActionPreference = 'Stop'
    $reason = ''
    if (Test-Path -LiteralPath $log) { $reason = ([IO.File]::ReadAllText($log)).Trim() }
    Add-Check 'log: a front door with an unverifiable pack does not start' ($status -ne 0) "status $status"
    Add-Check 'log: it leaves a readable reason in its log file' ($reason -match '^\d{4}-\d\d-\d\dT[0-9:.]+Z frontdoor: .{10,}') $reason
} finally {
    Remove-Item -LiteralPath $scratch -Recurse -Force -ErrorAction SilentlyContinue
}

# --- 5. recovery ------------------------------------------------------------

$door = Get-OwnService $doors[0].Name
if ($door.PathName -notmatch '-health 127\.0\.0\.1:([0-9]+)') { Add-Check "recovery: $($door.Name) has a health listener" $false $door.PathName; Complete-Test }
$healthPort = [int] $Matches[1]

# Kill the front door and wait until a new process answers the health
# request. Returns the milliseconds that took, or -1 when it did not come
# back in 30 seconds.
function Measure-Restart([string] $Name, [int] $Port) {
    for ($i = 0; $i -lt 120 -and -not (Test-Health $Port); $i++) { Start-Sleep -Milliseconds 250 }
    $old = (Get-OwnService $Name).ProcessId
    if (-not $old) { return -1 }
    $watch = [Diagnostics.Stopwatch]::StartNew()
    Stop-Process -Id $old -Force
    while ($watch.ElapsedMilliseconds -lt 30000) {
        $now = (Get-OwnService $Name).ProcessId
        if ($now -and $now -ne $old -and (Test-Health $Port)) { return [int] $watch.ElapsedMilliseconds }
        Start-Sleep -Milliseconds 50
    }
    return -1
}

# One kill with the supervisor running, as on a host in service.
$first = Measure-Restart $door.Name $healthPort
$script:Measured['restart_ms_with_supervisor'] = $first
Add-Check "recovery: a killed front door answers again within $RestartSeconds s" ($first -ge 0 -and $first -le $RestartSeconds * 1000) "$first ms"

if ($Crashes -gt 0) {
    $supervised = (Get-Service -Name 'wea-attach-supervise').Status -eq 'Running'
    $times = @()
    $lost = 0
    try {
        # The supervisor is stopped for the loop, so that a thousand
        # failures in a row do not move the site a thousand times.
        if ($supervised) { Stop-Service -Name 'wea-attach-supervise' -Force }
        for ($n = 1; $n -le $Crashes; $n++) {
            $ms = Measure-Restart $door.Name $healthPort
            if ($ms -lt 0) { $lost++; break }
            $times += $ms
            if ($n % 100 -eq 0) { Write-Output "     $n forced crashes, slowest restart so far $(($times | Measure-Object -Maximum).Maximum) ms" }
        }
    } finally {
        if ($supervised) { Start-Service -Name 'wea-attach-supervise' -ErrorAction SilentlyContinue }
    }
    $stats = $times | Measure-Object -Maximum -Average -Minimum
    $script:Measured['crashes'] = $times.Count
    $script:Measured['restart_ms_min'] = $stats.Minimum
    $script:Measured['restart_ms_avg'] = [int] $stats.Average
    $script:Measured['restart_ms_max'] = $stats.Maximum
    $end = Get-OwnService $door.Name
    Add-Check "recovery: $Crashes consecutive forced crashes were each followed by a restart" ($lost -eq 0 -and $times.Count -eq $Crashes) "$($times.Count) restarts"
    Add-Check "recovery: after $Crashes forced crashes the service is running and answers" ($end.State -eq 'Running' -and (Test-Health $healthPort)) $end.State
    Add-Check "recovery: the slowest of them took at most $RestartSeconds s" ($times.Count -gt 0 -and $stats.Maximum -le $RestartSeconds * 1000) "$($stats.Maximum) ms"
}

Complete-Test
