<#
.SYNOPSIS
    Downloads and imports the WindowsHardening module ZIP from the hyper-lang/CCDC-Win-Module repository.
.DESCRIPTION
    Downloads WindowsHardening.zip from this repository, validates the archive contains the
    WindowsHardening module, and replaces only that module under -Destination.
    Requires an elevated Windows PowerShell 5.1 session. Unsigned scripts are
    allowed for this session only (Process scope).
.PARAMETER ModuleZipUri
    Direct URL to the module ZIP. Defaults to WindowsHardening.zip in this repository.
.PARAMETER Destination
    Parent folder for the WindowsHardening module. Default is the all-users
    Windows PowerShell module directory under Program Files.
.NOTES
    The loader installs the module only. Invoke-LocalHardening renders the policy catalog itself and needs no
    other download (except LGPO.exe, which it fetches or takes from -LgpoPath).
.EXAMPLE
    irm https://raw.githubusercontent.com/BYU-CCDC/public-ccdc-resources/main/windows/loader.ps1 | iex
#>
[CmdletBinding()]
param(
    [string]$ModuleZipUri,
    [string]$Destination = (Join-Path $env:ProgramFiles 'WindowsPowerShell\Modules')
)

# Run in a child scope so helper variables do not leak into the caller when piped to iex.
& {
    # Download base URL. Only here and in WindowsHardening/Data/Distribution.psd1 (tests keep the two equal).
    $CcdcBaseUrl = 'https://raw.githubusercontent.com/BYU-CCDC/public-ccdc-resources/main/windows'
    if (-not $ModuleZipUri) { $ModuleZipUri = "$CcdcBaseUrl/WindowsHardening.zip" }

    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = New-Object Security.Principal.WindowsPrincipal($identity)
    if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        throw 'Run this loader from an elevated Windows PowerShell 5.1 session to install WindowsHardening for all users.'
    }

    [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
    $ProgressPreference = 'SilentlyContinue'
    try { Set-ExecutionPolicy Bypass -Scope Process -Force -ErrorAction Stop }
    catch { Write-Warning "Could not set Process execution policy: $($_.Exception.Message)" }

    $work = Join-Path ([IO.Path]::GetTempPath()) "CCDC-Win-Module-$([guid]::NewGuid().ToString('N'))"
    $zip = Join-Path $work 'WindowsHardening.zip'
    $stagedModule = Join-Path (Join-Path $work 'extracted') 'WindowsHardening'
    $moduleDestination = Join-Path $Destination 'WindowsHardening'
    $previousModule = Join-Path $Destination "WindowsHardening.previous-$([guid]::NewGuid().ToString('N'))"

    try {
        New-Item -ItemType Directory -Path $work -Force -ErrorAction Stop | Out-Null
        Write-Host "Downloading WindowsHardening from $ModuleZipUri" -ForegroundColor Cyan
        # Offline fallback: when this loader runs from a local repo copy, the shared resolver (also used by
        # the GPO and local-bundle paths) tries the URL first, then WindowsHardening.zip from the repo copy.
        $resolverPath = if ($PSScriptRoot) { Join-Path $PSScriptRoot 'WindowsHardening/Private/ArtifactResolver.ps1' } else { $null }
        if ($resolverPath -and (Test-Path -LiteralPath $resolverPath -PathType Leaf)) {
            . $resolverPath
            $roots = @($PSScriptRoot)
            $resolved = Resolve-CcdcArtifact -Name 'WindowsHardening.zip' -Uri $ModuleZipUri -DestinationPath $zip -PackageLabel 'WindowsHardening module' -LocalRoot $roots
            $ModuleZipUri = if ($resolved.Source -eq 'Local') { $resolved.Origin } else { $ModuleZipUri }
        } else {
            try { Invoke-WebRequest -Uri $ModuleZipUri -OutFile $zip -UserAgent 'WindowsHardening-loader' -UseBasicParsing -ErrorAction Stop }
            catch {
                throw "Could not download WindowsHardening.zip from '$ModuleZipUri': $($_.Exception.Message). No offline fallback is available when the loader is piped from the web; run loader.ps1 from a local copy of the BYU-CCDC repo."
            }
        }
        if ((Get-Item -LiteralPath $zip -ErrorAction Stop).Length -eq 0) { throw 'The downloaded module ZIP is empty.' }

        # .NET extraction (same as the module's Expand-Zip; the loader runs before the module exists, so it is inlined).
        # Faster than Expand-Archive on 5.1 and works for any file name. ExtractToDirectory cannot overwrite, so it
        # extracts into a fresh sub-folder of the work folder.
        $extractRoot = Join-Path $work 'extracted'
        try {
            Add-Type -AssemblyName System.IO.Compression.FileSystem -ErrorAction Stop
            [IO.Compression.ZipFile]::ExtractToDirectory($zip, $extractRoot)
        } catch {
            throw "Could not extract the module ZIP (it may be corrupt or incomplete): $($_.Exception.Message)"
        }
        if (-not (Test-Path -LiteralPath (Join-Path $stagedModule 'WindowsHardening.psd1') -PathType Leaf)) {
            throw 'The archive must contain WindowsHardening/WindowsHardening.psd1 at its root.'
        }
        Test-ModuleManifest -Path (Join-Path $stagedModule 'WindowsHardening.psd1') -ErrorAction Stop | Out-Null

        New-Item -ItemType Directory -Path $Destination -Force -ErrorAction Stop | Out-Null
        if (Test-Path -LiteralPath $moduleDestination) {
            Move-Item -LiteralPath $moduleDestination -Destination $previousModule -ErrorAction Stop
        }
        try {
            Move-Item -LiteralPath $stagedModule -Destination $moduleDestination -ErrorAction Stop
        } catch {
            if (Test-Path -LiteralPath $previousModule) {
                Move-Item -LiteralPath $previousModule -Destination $moduleDestination -ErrorAction Stop
            }
            throw
        }

        try {
            if ($env:OS -eq 'Windows_NT') {
                Get-ChildItem -LiteralPath $moduleDestination -Recurse -File | Unblock-File
            }
            Import-Module (Join-Path $moduleDestination 'WindowsHardening.psd1') -Force -Global -ErrorAction Stop
        } catch {
            Remove-Module -Name WindowsHardening -Force -ErrorAction Ignore
            Remove-Item -LiteralPath $moduleDestination -Recurse -Force -ErrorAction Ignore
            if (Test-Path -LiteralPath $previousModule) {
                Move-Item -LiteralPath $previousModule -Destination $moduleDestination -ErrorAction Stop
            }
            throw
        }
        Remove-Item -LiteralPath $previousModule -Recurse -Force -ErrorAction Ignore

        $module = Get-Module WindowsHardening
        Write-Host "Loaded WindowsHardening $($module.Version) from $ModuleZipUri" -ForegroundColor Green
        Write-Host 'Run Invoke-WindowsHardening to start, or Get-Command -Module WindowsHardening to list commands.' -ForegroundColor Green
    } finally {
        Remove-Item -LiteralPath $zip -Force -ErrorAction Ignore
        Remove-Item -LiteralPath $work -Recurse -Force -ErrorAction Ignore
    }
}
