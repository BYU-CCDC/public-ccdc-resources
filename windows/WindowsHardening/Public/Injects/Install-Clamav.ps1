#Requires -Version 5.1

function Install-Clamav {
    <#
    .SYNOPSIS
        Prepares configuration files for an existing ClamAV installation.
    .DESCRIPTION
        ClamAV must already be installed. Creates missing freshclam.conf and
        clamd.conf from conf_examples and comments out their Example directive.
        Preserves existing settings and backs up a config before changing it.
        Does not install ClamAV, update signatures, or schedule scans.
    .PARAMETER InstallPath
        ClamAV installation directory; independent of the current directory.
    .EXAMPLE
        Install-Clamav -InstallPath 'C:\Program Files\ClamAV'
    #>
    [CmdletBinding(SupportsShouldProcess = $true)]
    param(
        [ValidateNotNullOrEmpty()]
        [string]$InstallPath = "$env:ProgramFiles\ClamAV"
    )

    if (-not $PSCmdlet.ShouldProcess($InstallPath, 'Configure ClamAV')) { return }

    # Checks for admin privlage and previous installation of ClamAV
    Invoke-HardeningOperation -OperationName 'Configure ClamAV' -ScriptBlock {
        if (-not (Test-IsAdministrator)) { throw 'Run PowerShell as Administrator.' }
        if (-not (Test-Path -LiteralPath (Join-Path $InstallPath 'clamscan.exe') -PathType Leaf)) {
            throw "ClamAV was not found in '$InstallPath'. Install it first or specify -InstallPath."
        }

        $InstallPath = (Get-Item -LiteralPath $InstallPath -ErrorAction Stop).FullName

        # Validates both inputs before changing either configuration file
        foreach ($name in @('freshclam', 'clamd')) {
            $config = Join-Path $InstallPath "$name.conf"
            $sample = Join-Path $InstallPath "conf_examples\$name.conf.sample"
            if (-not (Test-Path -LiteralPath $config -PathType Leaf) -and
                -not (Test-Path -LiteralPath $sample -PathType Leaf)) {
                throw "Missing configuration and sample for '$name' in '$InstallPath'."
            }
        }

        foreach ($name in @('freshclam', 'clamd')) {
            $config = Join-Path $InstallPath "$name.conf"
            if (-not (Test-Path -LiteralPath $config -PathType Leaf)) {
                Copy-Item -LiteralPath (Join-Path $InstallPath "conf_examples\$name.conf.sample") -Destination $config -ErrorAction Stop
            }
            $content = [System.IO.File]::ReadAllText($config)
            $updated = $content -replace '(?m)^([ \t]*)Example[ \t]*\r?$', '${1}#Example'
            if ($updated -cne $content) {
                $backup = "$config.$([guid]::NewGuid().ToString('N')).bak"
                Copy-Item -LiteralPath $config -Destination $backup -ErrorAction Stop
                [System.IO.File]::WriteAllText($config, $updated, (New-Object System.Text.UTF8Encoding($false)))
                Write-Status "Updated $config (backup: $backup)"
            } else {
                Write-Status "$config is already configured."
            }
        }
    }
}

# Create a Scheduled Task for ClamAV to scan every 30 minutes
# schtasks /create /tn "Clam_30min_scan" /tr "\"C:\Program Files\ClamAV\clamscan.exe\" -r -i --log=\"C:\temp\System_scan.log\" \"C:\Windows\System32\"" /sc minute /mo 30 /ru System /rl highest

