#Requires -Version 5.1

function Install-Clamav {
    <#
    .SYNOPSIS
        Downloads and installs ClamAV 1.4.7, configures it, and updates signatures.
    .DESCRIPTION
        Uses the official portable Windows ZIP for the operating system's architecture.
        Tries clamav.net first, then Cisco Talos's matching GitHub release.
        Uses curl.exe with a progress bar when installed, otherwise Invoke-WebRequest.
        Extracts and copies the files to InstallPath and verifies version 1.4.7.
        Does not use Windows Installer or register an installed application. Prepares
        freshclam.conf and clamd.conf while preserving existing settings, then
        runs FreshClam once to download detection databases. After a successful
        update, asks y/n whether to scan Windows System32 and its subfolders once.
        Reports detections without removing files. Does not schedule tasks or
        start a scanning service.
    .PARAMETER InstallPath
        Absolute installation directory. Defaults to the native Program Files
        directory's ClamAV folder, including in a 32-bit PowerShell session.
    .PARAMETER SkipSignatureUpdate
        Skip the initial FreshClam database download, for example when offline.
        Also skips the scan prompt. Detection databases must be available before scanning.
    .EXAMPLE
        Install-Clamav
        Installs version 1.4.7, configures it, downloads detection databases,
        and offers a one-time scan of Windows System32.
    .EXAMPLE
        Install-Clamav -InstallPath 'C:\Tools\ClamAV' -SkipSignatureUpdate
        Uses a custom directory without downloading detection databases.
    .EXAMPLE
        Install-Clamav -WhatIf
        Previews the operation without downloading or changing the system.
    #>
    [CmdletBinding(SupportsShouldProcess = $true)]
    param(
        [ValidateNotNullOrEmpty()]
        [ValidateScript({ $_ -match '^[A-Za-z]:\\' -and $_ -notmatch '["\r\n]' })]
        [string]$InstallPath = "$(if ($env:ProgramW6432) { $env:ProgramW6432 } else { $env:ProgramFiles })\ClamAV",

        [switch]$SkipSignatureUpdate
    )

    $version = '1.4.7'
    $InstallPath = [IO.Path]::GetFullPath($InstallPath).TrimEnd('\')
    if ($InstallPath -notmatch '^[A-Za-z]:\\') { throw 'Choose an installation folder, not the drive root.' }
    $nativeArchitecture = if ($env:PROCESSOR_ARCHITEW6432) { $env:PROCESSOR_ARCHITEW6432 } else { $env:PROCESSOR_ARCHITECTURE }
    $architecture = switch ($nativeArchitecture) {
        'AMD64' { 'x64' }
        'ARM64' { 'arm64' }
        'x86'   { 'win32' }
        default { throw "Unsupported Windows architecture '$nativeArchitecture'." }
    }
    $action = if ($SkipSignatureUpdate) { "Install and configure ClamAV $version ($architecture)" } else { "Install and configure ClamAV $version ($architecture), then update detection databases" }
    if (-not $PSCmdlet.ShouldProcess($InstallPath, $action)) { return }

    # The operation runner catches errors; continue only after a verified install.
    $state = @{ Installed = $false }
    $workPath = Join-Path $env:TEMP ("clamav-" + [guid]::NewGuid().ToString('N'))
    Invoke-HardeningOperation -OperationName "Install ClamAV $version" -ScriptBlock {
        if (-not (Test-IsAdministrator)) { throw 'Run PowerShell as Administrator.' }
        New-Item -Path $workPath -ItemType Directory -ErrorAction Stop | Out-Null
        $packageName = "clamav-$version.win.$architecture.zip"
        $downloadUrl = "https://www.clamav.net/downloads/production/$packageName"
        $archivePath = Join-Path $workPath $packageName
        $extractPath = Join-Path $workPath 'extracted'
        $previousProgressPreference = $ProgressPreference
        try {
            Write-Status "Downloading $downloadUrl"
            # Show download progress, then restore the caller's preference in finally.
            $ProgressPreference = 'Continue'
            [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
            # Checks for curl.exe. If the version is too old it defaults to iwr
            # Application excludes PowerShell's curl alias and any same-named functions.
            $curlCommand = Get-Command -Name 'curl.exe' -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
            if ($curlCommand) {
                Write-Status "Using curl.exe: $($curlCommand.Path)"
            } else {
                Write-Status 'curl.exe was not found; using Invoke-WebRequest.'
            }
            $downloadArchive = {
                param([string]$Uri)
                if ($curlCommand) {
                    & $curlCommand.Path --fail --location --progress-bar --output $archivePath $Uri
                    if ($LASTEXITCODE -ne 0) {
                        throw "curl.exe download failed with exit code $LASTEXITCODE for $Uri"
                    }
                } else {
                    Invoke-WebRequest -Uri $Uri -OutFile $archivePath -UseBasicParsing -ErrorAction Stop
                }
            }
            try {
                & $downloadArchive -Uri $downloadUrl
            } catch {
                $releaseUrl = "https://github.com/Cisco-Talos/clamav/releases/download/clamav-$version/$packageName"
                Write-Status -Level Warning "clamav.net download failed; trying the official release: $releaseUrl"
                & $downloadArchive -Uri $releaseUrl
            }

            Write-Status "Extracting ClamAV $version"
            Expand-Archive -LiteralPath $archivePath -DestinationPath $extractPath -ErrorAction Stop
            # CPack releases may have a top-level folder; also accept a flat ZIP.
            $payloadPath = $extractPath
            if (-not (Test-Path -LiteralPath (Join-Path $payloadPath 'clamscan.exe') -PathType Leaf)) {
                $payloadFolders = @(Get-ChildItem -LiteralPath $extractPath -Directory -ErrorAction Stop |
                    Where-Object { Test-Path -LiteralPath (Join-Path $_.FullName 'clamscan.exe') -PathType Leaf })
                if ($payloadFolders.Count -ne 1) { throw 'The ClamAV ZIP does not contain a single recognizable installation.' }
                $payloadPath = $payloadFolders[0].FullName
            }
            $scanner = Join-Path $payloadPath 'clamscan.exe'
            $updater = Join-Path $payloadPath 'freshclam.exe'
            foreach ($executable in @($scanner, $updater)) {
                if (-not (Test-Path -LiteralPath $executable -PathType Leaf)) {
                    throw "Required executable '$executable' was not found in the ClamAV ZIP."
                }
            }
            $versionOutput = Join-Path $workPath 'version.txt'
            $versionError = Join-Path $workPath 'version-error.txt'
            $process = Start-Process -FilePath $scanner -ArgumentList '--version' -WindowStyle Hidden -Wait -PassThru -RedirectStandardOutput $versionOutput -RedirectStandardError $versionError -ErrorAction Stop
            $installedVersion = Get-Content -LiteralPath $versionOutput -Raw -ErrorAction Stop
            if ($process.ExitCode -ne 0 -or $installedVersion -notmatch '(?m)^ClamAV 1\.4\.7(?:/|\s|$)') {
                throw "Could not verify ClamAV $version in the extracted ZIP. See $versionOutput and $versionError"
            }
            Write-Status "Copying ClamAV $version to '$InstallPath'"
            New-Item -Path $InstallPath -ItemType Directory -Force -ErrorAction Stop | Out-Null
            foreach ($item in Get-ChildItem -LiteralPath $payloadPath -Force -ErrorAction Stop) {
                # Preserve local configuration and databases if an archive includes them.
                if ($item.Name -in @('freshclam.conf', 'clamd.conf', 'database')) { continue }
                Copy-Item -LiteralPath $item.FullName -Destination $InstallPath -Recurse -Force -ErrorAction Stop
            }
            $state.Installed = $true
        } finally {
            $ProgressPreference = $previousProgressPreference
            # Keep diagnostic logs; remove the downloaded ZIP and extracted staging files.
            Remove-Item -LiteralPath $archivePath -Force -ErrorAction SilentlyContinue
            if (Test-Path -LiteralPath $extractPath -PathType Container) {
                $resolvedExtractPath = (Resolve-Path -LiteralPath $extractPath).Path
                $expectedExtractPath = Join-Path ([IO.Path]::GetFullPath($workPath)) 'extracted'
                if ($resolvedExtractPath -eq $expectedExtractPath) {
                    Remove-Item -LiteralPath $resolvedExtractPath -Recurse -Force -ErrorAction SilentlyContinue
                }
            }
        }
    }
    if (-not $state.Installed) { return }

    # Configuration has its own operation entry. Stop if its runner reports failure.
    $failuresBefore = $script:OperationResults.Failed
    Initialize-ClamAVConfiguration -InstallPath $InstallPath -Confirm:$false
    if ($script:OperationResults.Failed -gt $failuresBefore) { return }

    if ($SkipSignatureUpdate) {
        Write-Status -Level Skip 'Initial detection database download skipped (-SkipSignatureUpdate).'
        return
    }

    $failuresBefore = $script:OperationResults.Failed
    Invoke-HardeningOperation -OperationName 'Update ClamAV detection databases' -ScriptBlock {
        $databasePath = Join-Path $InstallPath 'database'
        New-Item -Path $databasePath -ItemType Directory -Force -ErrorAction Stop | Out-Null
        $updateOutput = Join-Path $workPath 'freshclam-output.log'
        $updateError = Join-Path $workPath 'freshclam-error.log'
        $configPath = Join-Path $InstallPath 'freshclam.conf'
        $arguments = "--config-file=`"$configPath`" --datadir=`"$databasePath`""
        Write-Status 'Downloading or updating ClamAV detection databases.'
        $process = Start-Process -FilePath (Join-Path $InstallPath 'freshclam.exe') -ArgumentList $arguments -WorkingDirectory $InstallPath -WindowStyle Hidden -Wait -PassThru -RedirectStandardOutput $updateOutput -RedirectStandardError $updateError -ErrorAction Stop
        if ($process.ExitCode -ne 0) {
            throw "FreshClam failed with exit code $($process.ExitCode). See $updateOutput and $updateError"
        }
        Write-Status "Detection databases are ready. Logs: $workPath"
    }
    if ($script:OperationResults.Failed -gt $failuresBefore) { return }

    $scanPath = Join-Path $env:SystemRoot 'System32'
    if ((Read-YesNo -Message "Run a one-time scan of '$scanPath' and its subfolders now? (y/n) ") -ne 'y') {
        Write-Status -Level Skip 'One-time ClamAV scan skipped.'
        return
    }

    Invoke-HardeningOperation -OperationName 'One-time ClamAV scan' -ScriptBlock {
        $scanLog = Join-Path $workPath 'scan.log'
        $scanOutput = Join-Path $workPath 'scan-output.log'
        $scanError = Join-Path $workPath 'scan-error.log'
        $databasePath = Join-Path $InstallPath 'database'
        $arguments = "--recursive --infected --database=`"$databasePath`" --log=`"$scanLog`" `"$scanPath`""
        Write-Status "Scanning '$scanPath'. This may take a while. Results: $scanLog"
        $process = Start-Process -FilePath (Join-Path $InstallPath 'clamscan.exe') -ArgumentList $arguments -WorkingDirectory $InstallPath -WindowStyle Hidden -Wait -PassThru -RedirectStandardOutput $scanOutput -RedirectStandardError $scanError -ErrorAction Stop
        Get-Content -LiteralPath $scanOutput -ErrorAction SilentlyContinue | ForEach-Object { Write-Host $_ }
        switch ($process.ExitCode) {
            0 { Write-Status "Scan finished with no detections. Report: $scanLog" }
            1 {
                $message = "ClamAV detected potentially infected files. Review $scanLog. No files were removed."
                Write-Status -Level Warning $message
                $script:OperationResults.Warnings += $message
            }
            default { throw "ClamAV scan failed with exit code $($process.ExitCode). See $scanLog and $scanError" }
        }
    }
}
