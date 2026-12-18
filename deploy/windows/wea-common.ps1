<#
Functions the Windows install scripts share. Dot-sourced, not run:
install.ps1, setup.ps1 and upgrade-frontdoor.ps1 read it from beside them,
agent\install-agent.ps1 and agent\upgrade-agent.ps1 from the directory above
theirs.

Release verification. What is checked, in this order:
  1. The release public key is the pinned one: its SHA-256 is
     $WeaReleasePubPin below, or the one the operator passed with
     -ReleasePubSha256 after a key rotation (docs\keys.md).
  2. SHA256SUMS.sig, beside the manifest, verifies over SHA256SUMS with that
     key. Windows has no Ed25519 of its own, so packsign.exe checks it. The
     packsign.exe is the one the operator names with -Packsign, which must
     not be in the bundle, or else the bundle's own, and then only when its
     Authenticode signature is valid (and made by -SignerThumbprint, when
     given): an unsigned packsign.exe could say "verified" to anything.
  3. Each program to install has a valid Authenticode signature (the
     Windows programs of a release ship signed; docs\release.md), made by
     -SignerThumbprint when given, and its SHA-256 on the line of the
     manifest that names it ("HASH  windows-amd64/NAME").

Data and program directories. Every user may create a
directory in ProgramData, and an -InstallDir outside Program Files inherits
whatever its parent allows. A directory the scripts use is therefore made
theirs before anything goes in it: it must not be, or hold, a link to
another place (junction, symbolic link, mount point); its owner and the
owner of everything in it become Administrators; and its access list is
replaced whole by the caller.
#>

# SHA-256 of the release public key (release.pub, the PEM file) of this
# project. docs\release.md and README.md print the same value.
$WeaReleasePubPin = '6663443dcd4963d7c6ff9b19379e98170182dc3d67046ace947a30738b5f5ce9'

function Get-WeaSha256([string] $Path) { (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash.ToLowerInvariant() }

# True when $Path is $Dir or inside it, after resolving both.
function Test-WeaInside([string] $Path, [string] $Dir) {
    $p = [IO.Path]::GetFullPath($Path).TrimEnd('\', '/')
    $d = [IO.Path]::GetFullPath($Dir).TrimEnd('\', '/')
    return ($p -ieq $d) -or $p.StartsWith($d + [IO.Path]::DirectorySeparatorChar, [StringComparison]::OrdinalIgnoreCase)
}

function Assert-WeaAuthenticode([string] $Path, [string] $SignerThumbprint) {
    $signature = Get-AuthenticodeSignature -LiteralPath $Path
    if ([string] $signature.Status -ne 'Valid') {
        throw "$Path has no valid Authenticode signature (status $($signature.Status)). The Windows programs of a release are signed; nothing was changed."
    }
    if ($SignerThumbprint -ne '') {
        $got = [string] $signature.SignerCertificate.Thumbprint
        if ($got -ine $SignerThumbprint) { throw "$Path is signed by certificate $got, not $SignerThumbprint. Nothing was changed." }
    }
}

# Verify a release bundle. Returns the line that says what checked the
# signature. Throws, with nothing changed, on any failure.
function Invoke-WeaReleaseVerify {
    param(
        [Parameter(Mandatory = $true)] [string] $Manifest,
        [string] $ReleasePub = '',
        [string] $ReleasePubSha256 = '',
        [string] $Packsign = '',
        [string] $SignerThumbprint = '',
        # The bundle's directory: the programs to install are in it.
        [Parameter(Mandatory = $true)] [string] $BinDir,
        [Parameter(Mandatory = $true)] [string[]] $Files
    )
    if (-not (Test-Path -LiteralPath $Manifest -PathType Leaf)) { throw "manifest $Manifest not found" }
    if ($ReleasePub -eq '') { throw '-ReleasePub FILE is required with -Manifest' }
    if (-not (Test-Path -LiteralPath $ReleasePub -PathType Leaf)) { throw "release public key $ReleasePub not found" }
    $sigFile = Join-Path (Split-Path -Parent $Manifest) 'SHA256SUMS.sig'
    if (-not (Test-Path -LiteralPath $sigFile -PathType Leaf)) { throw "$sigFile not found: a manifest without its signature proves nothing about the release. Nothing was changed." }

    $pin = $WeaReleasePubPin
    if ($ReleasePubSha256 -ne '') {
        if ($ReleasePubSha256 -notmatch '^[0-9A-Fa-f]{64}$') { throw '-ReleasePubSha256: not 64 hex digits' }
        $pin = $ReleasePubSha256.ToLowerInvariant()
    }
    $got = Get-WeaSha256 $ReleasePub
    if ($got -ne $pin) { throw "$ReleasePub has SHA-256 $got, not the pinned release key $pin. Nothing was changed." }

    if ($Packsign -ne '') {
        if (-not (Test-Path -LiteralPath $Packsign -PathType Leaf)) { throw "-Packsign $Packsign not found" }
        if (Test-WeaInside $Packsign $BinDir) { throw "-Packsign $Packsign is in the bundle being verified; use one from another source" }
        $verifier = $Packsign
    } else {
        $verifier = Join-Path $BinDir 'packsign.exe'
        if (-not (Test-Path -LiteralPath $verifier -PathType Leaf)) { throw "packsign.exe was not found in $BinDir; pass -Packsign FILE naming a packsign from another source. Nothing was changed." }
        # The bundle's packsign decides only when its signature says who made it.
        Assert-WeaAuthenticode $verifier $SignerThumbprint
    }
    & $verifier verify-manifest -pub $ReleasePub -manifest $Manifest -sig $sigFile | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "SHA256SUMS.sig does not verify against $ReleasePub. Nothing was changed." }

    foreach ($file in $Files) {
        Assert-WeaAuthenticode $file $SignerThumbprint
        $sum = Get-WeaSha256 $file
        # A line vouches for the file it names: the hash must be listed for
        # this program, not for another file of a release.
        $name = Split-Path -Leaf $file
        $listed = "$sum  windows-amd64/$name"
        if (-not (@(Get-Content -LiteralPath $Manifest) -ccontains $listed)) {
            throw "$file SHA-256 $sum is not in $Manifest as windows-amd64/$name. The release is not authentic. Nothing was changed."
        }
    }
    return "release manifest signature verified ($verifier, key $pin)"
}

# The automation key of the release, the key automated rules updates are
# verified with (SPEC section 11.6). A release that has one ships it beside
# the manifest as rules-auto.pub, and the signed manifest lists it on a line
# "HASH  rules-auto.pub". Call it after Invoke-WeaReleaseVerify: it returns
# the file, or '' for a release without one. A file that is there and that
# the manifest does not list is not the release's.
function Get-WeaRulesAutoKey([string] $Manifest) {
    $file = Join-Path (Split-Path -Parent $Manifest) 'rules-auto.pub'
    if (-not (Test-Path -LiteralPath $file -PathType Leaf)) {
        # A manifest that lists the key ships it: without the file the
        # release is not whole.
        if (@(Get-Content -LiteralPath $Manifest) -cmatch '^[0-9a-f]{64}  rules-auto\.pub$') {
            throw "$Manifest lists rules-auto.pub and $file is not there. The release is not whole. Nothing was changed."
        }
        return ''
    }
    $sum = Get-WeaSha256 $file
    if (-not (@(Get-Content -LiteralPath $Manifest) -ccontains "$sum  rules-auto.pub")) {
        throw "$file SHA-256 $sum is not in $Manifest as rules-auto.pub. The release is not authentic. Nothing was changed."
    }
    return $file
}

# The key telemetry is sealed to (SPEC section 6.11) comes with a release:
# telemetry.pub beside the programs, listed in the manifest by its name. It
# is not a program, so it carries no Authenticode signature; the signed
# manifest alone vouches for it. Call this after Invoke-WeaReleaseVerify.
# Returns the file, or '' when the release has none. Throws, with nothing
# changed, when the file is there and the manifest does not list it, and
# when the manifest lists it and the file is not there.
function Get-WeaTelemetryKey([string] $Manifest, [string] $BinDir) {
    $file = Join-Path $BinDir 'telemetry.pub'
    if (-not (Test-Path -LiteralPath $file -PathType Leaf)) {
        # A manifest that lists the key ships it: without the file the
        # release is not whole.
        if (@(Get-Content -LiteralPath $Manifest) -cmatch '^[0-9a-f]{64}  windows-amd64/telemetry\.pub$') {
            throw "$Manifest lists windows-amd64/telemetry.pub and $file is not there. The release is not whole. Nothing was changed."
        }
        return ''
    }
    $sum = Get-WeaSha256 $file
    if (-not (@(Get-Content -LiteralPath $Manifest) -ccontains "$sum  windows-amd64/telemetry.pub")) {
        throw "$file SHA-256 $sum is not in $Manifest as windows-amd64/telemetry.pub. The release is not authentic. Nothing was changed."
    }
    return $file
}

# Print "agent.exe status", and after it a short notice when the telemetry
# level in force is 2: what is sent, and how to turn it off. On a host whose
# pack pins the host settings the settings command changes nothing, so the
# notice names the setting of the pack instead.
function Show-WeaAgentStatus([string] $AgentExe, [string] $DataDir) {
    $lines = @(& $AgentExe status -dir $DataDir)
    $lines
    if (@($lines | Where-Object { $_ -clike 'telemetry: 2 *' }).Count -eq 0) { return }
    'telemetry is on (level 2). The agent says so in a case, and the first'
    '  messages leave on the first day (UTC) that begins 24 hours after that.'
    '  No miss and no count recorded before that case''s day ended is sent; a'
    '  refusal you mark as wrong is sent as marked. At least once a day, more'
    '  often when there is much to send, this host then sends the project'
    '  three things, sealed: the shapes of request values, of paths and of'
    '  header values that passed after a refusal, and of refusals counted as'
    '  wrong (no request, no address; of a value'
    '  only its punctuation and words of a fixed public list of the keywords'
    '  and names the published rules look for; of a path, how deep it goes and'
    '  the system directories of that list it names; of a header, one of four'
    '  kinds and never its name), for each published rule that matched in a'
    '  day what the host did, the range it was seen in and the range of its'
    '  refusals counted as wrong (one of four ranges; your own rules together'
    '  are one record with no name), and once a day a usage record of five'
    '  words (operating system, version,'
    '  whether a rules update is in force, kind of web server, age range of'
    '  the install).'
    "    what would be sent:     & '$AgentExe' misses -dir '$DataDir'"
    if (@($lines | Where-Object { $_ -clike 'telemetry off: the pack in force pins *' }).Count -gt 0) {
        '    keep it on this host, or turn it off: the pack in force pins the host'
        '      settings, so "agent.exe settings" changes nothing here. Set "telemetry"'
        '      to 1 or to 0 in the thresholds of the pack.'
        return
    }
    "    keep it on this host:   & '$AgentExe' settings -dir '$DataDir' telemetry 1"
    "    turn it off:            & '$AgentExe' settings -dir '$DataDir' telemetry 0"
}

# Move one file and see that it moved: a move that a file lock or another
# program refuses must not pass for done.
function Move-WeaFile([string] $From, [string] $To) {
    Move-Item -LiteralPath $From -Destination $To -Force -ErrorAction Stop
    if ((Test-Path -LiteralPath $From) -or -not (Test-Path -LiteralPath $To -PathType Leaf)) { throw "$From was not moved to $To" }
}

# Replace programs while their services are stopped. $Stop stops the
# services, $Moves are done in order (each @{ From = ...; To = ... }), and
# $Start starts the services. $Start runs on every path out of here, with
# $true when every move was done and $false otherwise. When $Stop or a move
# fails, the moves already done are undone, last first, so each program is
# back where it was before the services start again, and the error is
# thrown to the caller. No path leaves the services stopped or a program's
# place empty.
function Invoke-WeaSwap {
    param(
        [Parameter(Mandatory = $true)] [scriptblock] $Stop,
        [Parameter(Mandatory = $true)] [scriptblock] $Start,
        [object[]] $Moves = @()
    )
    $done = New-Object Collections.Generic.Stack[object]
    $swapped = $false
    try {
        & $Stop
        foreach ($move in $Moves) {
            Move-WeaFile $move.From $move.To
            $done.Push($move)
        }
        $swapped = $true
    } finally {
        if (-not $swapped) {
            while ($done.Count -gt 0) {
                $move = $done.Pop()
                try { Move-WeaFile $move.To $move.From } catch { Write-Warning "could not put $($move.From) back: $_" }
            }
        }
        try { & $Start $swapped } catch { Write-Warning "starting the services: $_" }
    }
}

# Every link to another place at or below $Path. The walk does not enter a
# link, so it cannot be led out of the tree.
function Get-WeaReparsePoints([string] $Path) {
    $found = New-Object Collections.Generic.List[string]
    $pending = New-Object Collections.Generic.Stack[string]
    if (([IO.File]::GetAttributes($Path) -band [IO.FileAttributes]::ReparsePoint) -ne 0) { $found.Add($Path); return $found }
    $pending.Push($Path)
    while ($pending.Count -gt 0) {
        $dir = $pending.Pop()
        foreach ($entry in [IO.Directory]::EnumerateFileSystemEntries($dir)) {
            $attributes = [IO.File]::GetAttributes($entry)
            if (($attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) {
                $found.Add($entry)
            } elseif (($attributes -band [IO.FileAttributes]::Directory) -ne 0) {
                $pending.Push($entry)
            }
        }
    }
    return $found
}

# Make $Path a directory of the product's own: create it, or take over one
# that is already there only when neither it nor anything in it is a link;
# then Administrators own it and everything in it. The caller sets its access
# list (Set-Dacl replaces it whole).
function Initialize-WeaDirectory([string] $Path) {
    if (Test-Path -LiteralPath $Path) {
        if (-not (Test-Path -LiteralPath $Path -PathType Container)) { throw "$Path exists and is not a directory" }
    } else {
        New-Item -ItemType Directory -Force -Path $Path | Out-Null
    }
    $links = @(Get-WeaReparsePoints $Path)
    if ($links.Count -gt 0) {
        throw "$Path is, or holds, a link to another place ($($links[0])). It was not made by this product: remove it and run this script again. Nothing was changed in it."
    }
    # A directory made before the install keeps its creator as owner, and an
    # owner may always change the access list again. /T: everything in it.
    & icacls.exe $Path /setowner '*S-1-5-32-544' /T /C /Q | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "icacls /setowner on $Path failed" }
}
