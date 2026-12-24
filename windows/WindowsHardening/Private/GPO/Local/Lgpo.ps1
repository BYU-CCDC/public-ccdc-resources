#Requires -Version 5.1

# Finds or downloads Microsoft's LGPO.exe (not bundled) and runs it.
# A copy is used only if it has a valid Authenticode signature from Microsoft.

$script:LGPODownloadUri = 'https://download.microsoft.com/download/8/5/C/85C25433-A1B0-4FFA-9429-7E023E7DA8D8/LGPO.zip'

function Assert-LGPOExecutable {
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)][string]$ExecutablePath)

    if (-not (Test-Path -LiteralPath $ExecutablePath -PathType Leaf)) { throw "LGPO executable was not found: $ExecutablePath" }
    $signature = Get-AuthenticodeSignature -FilePath $ExecutablePath -ErrorAction Stop
    if ($signature.Status -ne 'Valid') {
        throw "LGPO executable '$ExecutablePath' does not have a valid Authenticode signature (status: $($signature.Status))."
    }
    if ([string]$signature.SignerCertificate.Subject -notmatch '(?i)(^|,\s*)CN\s*=\s*Microsoft Corporation(?:,|$)') {
        throw "LGPO executable '$ExecutablePath' is not signed by Microsoft Corporation (signer: '$($signature.SignerCertificate.Subject)')."
    }
}

function Invoke-LgpoProcess {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][string]$ExecutablePath,
        [Parameter(Mandatory = $true)][string[]]$ArgumentList
    )

    # Windows PowerShell 5.1 turns each stderr write under '2>&1' into its own
    # ErrorRecord and fragments LGPO's banner, so capture each stream whole.
    $out = [IO.Path]::GetTempFileName(); $err = [IO.Path]::GetTempFileName()
    try {
        $quoted = @($ArgumentList | ForEach-Object { if ($_ -match '[\s"]' -or $_ -eq '') { '"' + ($_ -replace '"', '\"') + '"' } else { $_ } })
        $process = Start-Process -FilePath $ExecutablePath -ArgumentList $quoted -Wait -PassThru -NoNewWindow `
            -RedirectStandardOutput $out -RedirectStandardError $err -ErrorAction Stop
        return [pscustomobject]@{ ExitCode = [int]$process.ExitCode; StdOut = [IO.File]::ReadAllText($out); StdErr = [IO.File]::ReadAllText($err) }
    } catch {
        throw "Could not run LGPO executable '$ExecutablePath': $($_.Exception.Message)"
    } finally {
        Remove-Item -LiteralPath $out, $err -Force -ErrorAction SilentlyContinue
    }
}

function Install-LGPO {
    <#
    .SYNOPSIS
        Returns the path of a signature-checked LGPO.exe: the explicit path, the cache, or a copy next to the
        package; otherwise downloads it from Microsoft (not with -NoDownload).
    #>
    [CmdletBinding()]
    param(
        [Alias('InstallerPath')][string]$LGPOPath,
        [string]$CachePath,
        [switch]$NoDownload
    )

    if ([string]::IsNullOrWhiteSpace($LGPOPath)) { $LGPOPath = $script:ConfiguredLGPOPath }
    if (-not [string]::IsNullOrWhiteSpace($LGPOPath)) {
        $path = [IO.Path]::GetFullPath($LGPOPath)
        try { Assert-LGPOExecutable -ExecutablePath $path } catch { throw "The configured LGPO executable '$path' could not be validated: $($_.Exception.Message)" }
        return $path
    }

    if ([string]::IsNullOrWhiteSpace($CachePath)) { $CachePath = $script:ConfiguredLGPOCachePath }
    if ([string]::IsNullOrWhiteSpace($CachePath)) { $CachePath = Join-Path ([Environment]::GetFolderPath('LocalApplicationData')) 'LocalHardening/LGPO' }
    $cacheDirectory = [IO.Path]::GetFullPath($CachePath)
    $cacheExecutable = Join-Path $cacheDirectory 'LGPO.exe'
    $packageExecutable = Join-Path (Split-Path -Parent (Split-Path -Parent (Split-Path -Parent $PSScriptRoot))) 'LGPO.exe'
    $errors = @()
    foreach ($candidate in @($cacheExecutable, [IO.Path]::GetFullPath($packageExecutable))) {
        if (-not (Test-Path -LiteralPath $candidate -PathType Leaf)) { continue }
        try { Assert-LGPOExecutable -ExecutablePath $candidate; return [IO.Path]::GetFullPath($candidate) }
        catch { $errors += "$candidate : $($_.Exception.Message)" }
    }

    if ($WhatIfPreference -or $NoDownload) {
        throw "LGPO.exe is not available in the explicit, package, or cache locations and downloading is disabled. $($errors -join '; ')"
    }

    $work = Join-Path $cacheDirectory ('LGPO-download-' + [guid]::NewGuid().ToString('N'))
    try {
        New-Item -ItemType Directory -Path $work -Force -ErrorAction Stop | Out-Null
        Invoke-WebRequest -Uri $script:LGPODownloadUri -OutFile "$work.zip" -UseBasicParsing -ErrorAction Stop
        Expand-Zip -Path "$work.zip" -Destination $work
        $found = @(Get-ChildItem -LiteralPath $work -Filter 'LGPO.exe' -File -Recurse -ErrorAction Stop)
        if ($found.Count -ne 1) { throw "Expected one LGPO.exe in Microsoft's archive; found $($found.Count)." }
        Assert-LGPOExecutable -ExecutablePath $found[0].FullName
        Move-Item -LiteralPath $found[0].FullName -Destination $cacheExecutable -Force -ErrorAction Stop
        return [IO.Path]::GetFullPath($cacheExecutable)
    } catch {
        throw "Could not acquire LGPO.exe from Microsoft's Security Compliance Toolkit: $($_.Exception.Message)"
    } finally {
        Remove-Item -LiteralPath $work, "$work.zip" -Recurse -Force -ErrorAction SilentlyContinue
    }
}
