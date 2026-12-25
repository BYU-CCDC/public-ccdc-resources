# Shared artifact resolver: internet pull first, local BYU-CCDC repo copy as an offline fallback.
# Used by the domain GPO import (GPO-Core/GPO-Additional/draft zips), the local policy bundle
# (LocalPolicy.zip) and loader.ps1 (WindowsHardening.zip). Keep this file free of module-only
# dependencies: loader.ps1 dot-sources it from a local repo copy.

$script:CcdcArtifactStaleAfterDays = 14

# The download base URL lives in Data/Distribution.psd1 (and loader.ps1, which runs before the module exists).
# This file is also dot-sourced by loader.ps1 from a local repo copy, so it reads the data file relative to itself.
function Get-CcdcBaseUrl {
    [CmdletBinding()]
    param()
    $dataFile = Join-Path (Split-Path -Path $PSScriptRoot -Parent) 'Data/Distribution.psd1'
    $url = [string](Import-PowerShellDataFile -LiteralPath $dataFile).CcdcBaseUrl
    if (-not $url) { throw "CcdcBaseUrl is missing from $dataFile" }
    return $url.TrimEnd('/')
}

$script:CcdcBaseUrl = Get-CcdcBaseUrl

function Write-CcdcArtifactMessage {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][string]$Message,
        [ValidateSet('Info', 'Success', 'Warning', 'Error')][string]$Level = 'Info',
        [object]$State
    )
    if (Get-Command -Name Write-Status -CommandType Function -ErrorAction SilentlyContinue) {
        if ($State) { Write-Status -Level $Level $Message -State $State } else { Write-Status -Level $Level $Message }
        return
    }
    # Loader / standalone use: console always; warnings also on the warning stream.
    $color = switch ($Level) { 'Warning' { 'Yellow' } 'Error' { 'Red' } 'Success' { 'Green' } default { 'Cyan' } }
    Write-Host "[$Level] $Message" -ForegroundColor $color
}

# Ordered, de-duplicated list of directories that may hold a local repo copy.
function Get-CcdcLocalRepoRoot {
    [CmdletBinding()]
    param([string[]]$ExtraRoot = @())

    $raw = [System.Collections.Generic.List[string]]::new()
    foreach ($r in @($ExtraRoot)) { if ($r) { $raw.Add($r) } }
    if ($env:CCDC_REPO_ROOT) { foreach ($r in ($env:CCDC_REPO_ROOT -split [IO.Path]::PathSeparator)) { if ($r) { $raw.Add($r) } } }
    # Beside the module: <repo>\WindowsHardening\Private -> <repo>; also the folder holding the repo.
    if ($PSScriptRoot) {
        $moduleDir = Split-Path -Path $PSScriptRoot -Parent
        $repoDir = Split-Path -Path $moduleDir -Parent
        if ($repoDir) { $raw.Add($repoDir) }
    }
    $raw.Add((Get-Location).Path)
    foreach ($h in @($env:USERPROFILE, $env:HOME | Where-Object { $_ })) { foreach ($sub in 'Desktop', 'Downloads') { $raw.Add((Join-Path $h $sub)) } }
    if ($env:SystemDrive) { $raw.Add((Join-Path ($env:SystemDrive + '\') 'CCDC')) }
    if ($env:TEMP) { $raw.Add($env:TEMP) }

    $seen = @{}; $result = [System.Collections.Generic.List[string]]::new()
    foreach ($r in $raw) {
        if (-not $r -or -not (Test-Path -LiteralPath $r -PathType Container -ErrorAction SilentlyContinue)) { continue }
        $full = (Resolve-Path -LiteralPath $r -ErrorAction SilentlyContinue).Path
        if ($full -and -not $seen.ContainsKey($full.ToLowerInvariant())) { $seen[$full.ToLowerInvariant()] = $true; $result.Add($full) }
    }
    return ,@($result)
}

# Resolve one artifact. Returns [pscustomobject] Name, Path, Source (Url|Local), Origin, Sha256,
# LastWriteTimeUtc, AgeDays, Stale. Throws one clear message when neither source works.
function Resolve-CcdcArtifact {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][string]$Name,                # e.g. GPO-Core.zip
        [Parameter(Mandatory = $true)][string]$DestinationPath,     # where the caller will read it
        [string]$Uri,                                               # omit to go straight to local
        [string]$PackageLabel,
        [string[]]$RelativePath,                                    # repo-relative candidates; default: root\<Name>
        [string[]]$LocalRoot = @(),                                 # explicit roots searched first
        [object]$State
    )

    $StaleAfterDays = $script:CcdcArtifactStaleAfterDays
    if (-not $PackageLabel) { $PackageLabel = $Name }
    if (-not $RelativePath) { $RelativePath = @($Name) }
    $destDir = Split-Path -Path $DestinationPath -Parent
    if ($destDir) { New-Item -Path $destDir -ItemType Directory -Force -ErrorAction Stop | Out-Null }

    $downloadError = $null
    if ($Uri) {
        $tmp = "$DestinationPath.download"
        try {
            [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
            Invoke-WebRequest -Uri $Uri -OutFile $tmp -UseBasicParsing -ErrorAction Stop
            if (-not (Test-Path -LiteralPath $tmp -PathType Leaf) -or (Get-Item -LiteralPath $tmp -ErrorAction Stop).Length -eq 0) { throw 'The downloaded file is empty.' }
            Move-Item -LiteralPath $tmp -Destination $DestinationPath -Force -ErrorAction Stop
            $hash = (Get-FileHash -LiteralPath $DestinationPath -Algorithm SHA256 -ErrorAction Stop).Hash
            Write-CcdcArtifactMessage -Level Info -State $State -Message "Artifact $Name ($PackageLabel) source: URL $Uri; SHA-256 $hash"
            return [pscustomobject]@{ Name = $Name; Path = $DestinationPath; Source = 'Url'; Origin = $Uri; Sha256 = $hash; LastWriteTimeUtc = [datetime]::UtcNow; AgeDays = 0; Stale = $false }
        } catch {
            Remove-Item -LiteralPath $tmp -Force -ErrorAction Ignore
            $downloadError = $_.Exception.Message
            Write-CcdcArtifactMessage -Level Warning -State $State -Message "Could not download $Name ($PackageLabel) from '$Uri': $downloadError. Trying a local repository copy."
        }
    }

    $searched = [System.Collections.Generic.List[string]]::new()
    foreach ($root in (Get-CcdcLocalRepoRoot -ExtraRoot $LocalRoot)) {
                # Up to two nested levels (e.g. <root>\BYU-CCDC\CCDC-Win-Module) whose folder names look like the repo.
        $bases = [System.Collections.Generic.List[string]]::new(); $bases.Add($root)
        $namePattern = 'CCDC|BYU|Win-?Module|WindowsHardening'
        foreach ($d1 in @(Get-ChildItem -LiteralPath $root -Directory -ErrorAction SilentlyContinue | Where-Object { $_.Name -match $namePattern })) {
            $bases.Add($d1.FullName)
            foreach ($d2 in @(Get-ChildItem -LiteralPath $d1.FullName -Directory -ErrorAction SilentlyContinue | Where-Object { $_.Name -match $namePattern })) { $bases.Add($d2.FullName) }
        }
        foreach ($base in $bases) {
            foreach ($rel in $RelativePath) {
                $candidate = Join-Path $base $rel
                $searched.Add($candidate)
                if (-not (Test-Path -LiteralPath $candidate -PathType Leaf)) { continue }
                $item = Get-Item -LiteralPath $candidate -ErrorAction Stop
                if ($item.Length -eq 0) { continue }
                $sameFile = (Test-Path -LiteralPath $DestinationPath -PathType Leaf) -and ((Resolve-Path -LiteralPath $DestinationPath).Path -eq $item.FullName)
                if (-not $sameFile) { Copy-Item -LiteralPath $item.FullName -Destination $DestinationPath -Force -ErrorAction Stop }
                $hash = (Get-FileHash -LiteralPath $item.FullName -Algorithm SHA256 -ErrorAction Stop).Hash
                $age = [math]::Floor(([datetime]::UtcNow - $item.LastWriteTimeUtc).TotalDays)
                $stale = ($age -gt $StaleAfterDays)
                $why = if ($downloadError) { 'offline fallback' } else { 'local only' }
                Write-CcdcArtifactMessage -Level Warning -State $State -Message "Artifact $Name ($PackageLabel) source: LOCAL COPY $($item.FullName) ($why); SHA-256 $hash; last modified $($item.LastWriteTimeUtc.ToString('u')) ($age day(s) old). This is not the current online version; confirm the repo copy is up to date."
                if ($stale) {
                    Write-CcdcArtifactMessage -Level Warning -State $State -Message "STALE LOCAL COPY: $Name is $age days old (threshold $StaleAfterDays). Refresh the repo copy before relying on it."
                }
                return [pscustomobject]@{ Name = $Name; Path = $DestinationPath; Source = 'Local'; Origin = $item.FullName; Sha256 = $hash; LastWriteTimeUtc = $item.LastWriteTimeUtc; AgeDays = $age; Stale = $stale }
            }
        }
    }

    $reason = if ($Uri) { "download from '$Uri' failed ($downloadError)" } else { 'no URL given' }
    throw "Could not obtain $PackageLabel ($Name): $reason, and no local repository copy was found. Copy $Name from the BYU-CCDC repo to this host (set CCDC_REPO_ROOT to the repo folder or place it beside the script) and retry. Searched $($searched.Count) location(s)."
}
