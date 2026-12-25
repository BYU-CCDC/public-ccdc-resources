#Requires -Version 5.1

function Install-HardeningKitty {
    <#
    .SYNOPSIS
        Installs HardeningKitty into the AllUsers Windows PowerShell module directory.
    .PARAMETER Version
        Optional HardeningKitty release version, such as 0.9.4. Defaults to the latest release.
    .PARAMETER InstallerPath
        Optional path to a local HardeningKitty release ZIP.
    .PARAMETER InstallerUrl
        Optional direct ZIP URL override.
    #>
    [CmdletBinding()]
    param(
        [string]$Version,
        [string]$InstallerPath,
        [string]$InstallerUrl
    )

    Invoke-HardeningOperation -OperationName 'Install HardeningKitty' -ProgressMessage 'Installing the HardeningKitty PowerShell module' -ScriptBlock {
        [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
        $releaseTag = $null
        $downloadUrl = $InstallerUrl
        if (-not $downloadUrl -and -not $InstallerPath) {
            if ($Version) {
                $releaseTag = if ($Version -match '^v') { $Version } else { "v.$Version" }
                $downloadUrl = "https://codeload.github.com/scipag/HardeningKitty/zip/refs/tags/$releaseTag"
            } else {
                try {
                    $release = Invoke-RestMethod -Uri 'https://api.github.com/repos/scipag/HardeningKitty/releases/latest' -Headers @{ 'User-Agent' = 'WindowsHardening-Install-HardeningKitty' } -ErrorAction Stop
                    $releaseTag = $release.tag_name
                    if (-not $releaseTag) { throw 'The latest release response did not include a tag.' }
                    $downloadUrl = "https://codeload.github.com/scipag/HardeningKitty/zip/refs/tags/$releaseTag"
                } catch {
                    throw "Could not resolve the latest HardeningKitty release. Supply -Version and -InstallerPath (or -InstallerUrl). $($_.Exception.Message)"
                }
            }
        }

        if ($InstallerPath) {
            if (-not (Test-Path -LiteralPath $InstallerPath -PathType Leaf)) { throw "HardeningKitty archive not found: $InstallerPath" }
            $zip = (Resolve-Path -LiteralPath $InstallerPath).Path
        } else {
            $zip = Join-Path $env:TEMP 'HardeningKitty-release.zip'
            try {
                if (-not (Get-FileFromUrl -Url $downloadUrl -OutputPath $zip)) { throw 'The download helper reported failure.' }
            } catch { throw "Could not download the HardeningKitty release ZIP from '$downloadUrl'. $($_.Exception.Message)" }
        }
        if (-not (Test-Path -LiteralPath $zip -PathType Leaf) -or (Get-Item -LiteralPath $zip).Length -lt 10000) {
            throw 'The HardeningKitty archive is missing or too small to be valid.'
        }
        $stream = [IO.File]::OpenRead($zip)
        try {
            $signature = New-Object byte[] 4
            [void]$stream.Read($signature, 0, $signature.Length)
            if ([BitConverter]::ToString($signature) -ne '50-4B-03-04') { throw 'The HardeningKitty download is not a ZIP archive.' }
        } finally { $stream.Dispose() }

        $extractRoot = Join-Path $env:TEMP 'HardeningKitty-extracted'
        try { Expand-Zip -Path $zip -Destination $extractRoot }
        catch { throw "Could not extract the HardeningKitty archive: $($_.Exception.Message)" }
        $moduleManifest = Get-ChildItem -Path $extractRoot -Filter 'HardeningKitty.psd1' -File -Recurse | Select-Object -First 1
        if (-not $moduleManifest) { throw 'HardeningKitty.psd1 was not found in the extracted release.' }
        $moduleSource = $moduleManifest.Directory.FullName
        $moduleScript = Join-Path $moduleSource 'HardeningKitty.psm1'
        $listsSource = Join-Path $moduleSource 'lists'
        if (-not (Test-Path -LiteralPath $moduleScript -PathType Leaf)) { throw 'HardeningKitty.psm1 was not found beside the module manifest.' }
        if (-not (Test-Path -LiteralPath $listsSource -PathType Container)) { throw 'The required HardeningKitty lists directory was not found in the release.' }

        $moduleData = Import-PowerShellDataFile -Path $moduleManifest.FullName -ErrorAction Stop
        $installVersion = $moduleData.ModuleVersion
        if (-not $installVersion) {
            if ($Version) { $installVersion = $Version -replace '^v\.?','' }
            elseif ($releaseTag) { $installVersion = $releaseTag -replace '^v\.?','' }
            else { throw 'Could not determine the HardeningKitty module version from its manifest or release tag.' }
        }
        $versionPath = Join-Path (Join-Path (Join-Path $env:ProgramFiles 'WindowsPowerShell\Modules') 'HardeningKitty') ([string]$installVersion)
        if (-not (Test-Path -LiteralPath $versionPath -PathType Container)) { New-Item -Path $versionPath -ItemType Directory -Force | Out-Null }
        Copy-Item -LiteralPath $moduleManifest.FullName -Destination $versionPath -Force -ErrorAction Stop
        Copy-Item -LiteralPath $moduleScript -Destination $versionPath -Force -ErrorAction Stop
        Copy-Item -LiteralPath $listsSource -Destination $versionPath -Recurse -Force -ErrorAction Stop

        $installedManifest = Join-Path $versionPath 'HardeningKitty.psd1'
        $installedScript = Join-Path $versionPath 'HardeningKitty.psm1'
        $installedLists = Join-Path $versionPath 'lists'
        if (-not (Test-Path -LiteralPath $installedManifest -PathType Leaf) -or -not (Test-Path -LiteralPath $installedScript -PathType Leaf)) {
            throw "HardeningKitty module files were not installed correctly at '$versionPath'."
        }
        if (-not (Get-ChildItem -Path $installedLists -Filter '*.csv' -File -Recurse | Select-Object -First 1)) {
            throw "No CSV finding lists were installed under '$installedLists'."
        }
        $module = Get-Module -ListAvailable -Name HardeningKitty | Where-Object { $_.ModuleBase -eq $versionPath } | Select-Object -First 1
        if (-not $module) { throw "Get-Module -ListAvailable could not find HardeningKitty at '$versionPath'." }
        try { Import-Module -Name $installedManifest -Force -ErrorAction Stop }
        catch { throw "HardeningKitty was installed, but Import-Module failed: $($_.Exception.Message)" }
        if (-not (Get-Command -Name Invoke-HardeningKitty -ErrorAction SilentlyContinue)) {
            throw 'HardeningKitty imported, but Invoke-HardeningKitty was not found.'
        }
        Write-Status -Level Success "HardeningKitty $installVersion is installed for all users at $versionPath."
    }
}
