#Requires -Version 5.1

function Install-SysInternals {
    <#
    .SYNOPSIS
        Installs the official Microsoft Sysinternals Suite and adds it to the machine PATH.
    .PARAMETER InstallPath
        Destination directory. Defaults to the Sysinternals directory under Program Files.
    .PARAMETER InstallerUrl
        Optional direct ZIP URL. Defaults to Microsoft's current Sysinternals Suite archive.
    .PARAMETER InstallerPath
        Optional path to a local Sysinternals Suite ZIP.
    #>
    [CmdletBinding()]
    param(
        [string]$InstallPath = (Join-Path $env:ProgramFiles 'Sysinternals'),
        [string]$InstallerUrl = 'https://download.sysinternals.com/files/SysinternalsSuite.zip',
        [string]$InstallerPath
    )

    Invoke-HardeningOperation -OperationName 'Install Sysinternals' -ProgressMessage 'Installing the Sysinternals Suite' -ScriptBlock {
        if ($InstallerPath) {
            if (-not (Test-Path -LiteralPath $InstallerPath -PathType Leaf)) { throw "Sysinternals archive not found: $InstallerPath" }
            $zip = (Resolve-Path -LiteralPath $InstallerPath).Path
        } else {
            $zip = Join-Path $env:TEMP 'SysinternalsSuite.zip'
            try {
                if (-not (Get-FileFromUrl -Url $InstallerUrl -OutputPath $zip)) { throw 'The download helper reported failure.' }
            } catch {
                throw "Could not download the official Sysinternals Suite. Supply -InstallerPath or a direct -InstallerUrl. $($_.Exception.Message)"
            }
        }
        if (-not (Test-Path -LiteralPath $InstallPath -PathType Container)) { New-Item -Path $InstallPath -ItemType Directory -Force | Out-Null }
        # InstallPath may already hold other tools: extract to a temp folder, then copy over it.
        $extractTemp = Join-Path ([IO.Path]::GetTempPath()) ('Sysinternals-' + [guid]::NewGuid().ToString('N'))
        try { Expand-Zip -Path $zip -Destination $extractTemp; Copy-Item -Path (Join-Path $extractTemp '*') -Destination $InstallPath -Recurse -Force -ErrorAction Stop }
        catch { throw "Could not extract the Sysinternals Suite to '$InstallPath': $($_.Exception.Message)" }
        finally { Remove-Item -LiteralPath $extractTemp -Recurse -Force -ErrorAction SilentlyContinue }

        $requiredTools = @(
            @{ Name = 'PsExec'; Files = @('PsExec.exe','PsExec64.exe') },
            @{ Name = 'Process Explorer'; Files = @('procexp.exe','procexp64.exe') },
            @{ Name = 'Autoruns'; Files = @('Autoruns.exe','Autoruns64.exe') },
            @{ Name = 'Process Monitor'; Files = @('Procmon.exe','Procmon64.exe') }
        )
        $verifiedTools = @()
        $missingTools = @()
        foreach ($tool in $requiredTools) {
            $foundTool = $tool.Files | ForEach-Object { Join-Path $InstallPath $_ } | Where-Object { Test-Path -LiteralPath $_ -PathType Leaf } | Select-Object -First 1
            if ($foundTool) { $verifiedTools += (Split-Path -Leaf $foundTool) } else { $missingTools += $tool.Name }
        }
        if ($missingTools.Count -gt 0) { throw "Sysinternals extraction is missing required tool(s): $($missingTools -join ', ')." }

        $environmentKey = 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\Environment'
        $machinePath = (Get-ItemProperty -LiteralPath $environmentKey -Name Path -ErrorAction Stop).Path
        $pathEntries = @($machinePath -split ';' | ForEach-Object { $_.Trim().TrimEnd('\') })
        if ($pathEntries -notcontains $InstallPath.TrimEnd('\')) {
            $newPath = if ([string]::IsNullOrEmpty($machinePath)) { $InstallPath } else { "$machinePath;$InstallPath" }
            Set-ItemProperty -LiteralPath $environmentKey -Name Path -Value $newPath -ErrorAction Stop
            try {
                Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
public static class SysInternalsEnvironmentBroadcast {
    [DllImport("user32.dll", CharSet = CharSet.Auto, SetLastError = true)]
    public static extern IntPtr SendMessageTimeout(IntPtr hWnd, uint Msg, UIntPtr wParam, string lParam, uint fuFlags, uint uTimeout, out UIntPtr lpdwResult);
}
'@ -ErrorAction Stop
                $result = [UIntPtr]::Zero
                [void][SysInternalsEnvironmentBroadcast]::SendMessageTimeout([IntPtr]0xffff, 0x001A, [UIntPtr]::Zero, 'Environment', 2, 5000, [ref]$result)
            } catch { Write-Status -Level Warning 'The machine PATH was updated, but the environment change broadcast failed.' }
        }

        $eulaKeys = @('PsExec','Process Explorer','Autoruns','Process Monitor')
        foreach ($keyName in $eulaKeys) {
            $eulaPath = "HKCU:\Software\Sysinternals\$keyName"
            if (-not (Test-Path -LiteralPath $eulaPath)) { New-Item -Path $eulaPath -Force | Out-Null }
            New-ItemProperty -LiteralPath $eulaPath -Name EulaAccepted -PropertyType DWord -Value 1 -Force -ErrorAction Stop | Out-Null
        }
        Write-Status -Level Success "Sysinternals is installed at $InstallPath. Verified tools: $($verifiedTools -join ', ')."
    }
}
