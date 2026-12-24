#Requires -Version 5.1

function Install-Edge {
    <#
    .SYNOPSIS
        Installs Microsoft Edge Stable 64-bit from the official Microsoft Enterprise MSI.
    .PARAMETER InstallerPath
        Optional path to a local Microsoft Edge MSI.
    .PARAMETER InstallerUrl
        Optional direct MSI URL. Defaults to Microsoft's current Edge Enterprise x64 link.
    #>
    [CmdletBinding()]
    param(
        [string]$InstallerPath,
        [string]$InstallerUrl = 'https://go.microsoft.com/fwlink/?LinkID=2093437'
    )

    Invoke-HardeningOperation -OperationName 'Install Edge' -ProgressMessage 'Installing Microsoft Edge Stable' -ScriptBlock {
        $edgePaths = @(
            (Join-Path $env:ProgramFiles 'Microsoft\Edge\Application\msedge.exe')
        )
        if (${env:ProgramFiles(x86)}) {
            $edgePaths += Join-Path ${env:ProgramFiles(x86)} 'Microsoft\Edge\Application\msedge.exe'
        }
        $existingEdge = $edgePaths | Where-Object { Test-Path -LiteralPath $_ -PathType Leaf } | Select-Object -First 1

        if ($InstallerPath) {
            if (-not (Test-Path -LiteralPath $InstallerPath -PathType Leaf)) { throw "Edge installer not found: $InstallerPath" }
            $msi = (Resolve-Path -LiteralPath $InstallerPath).Path
        } elseif ($existingEdge) {
            Write-Status 'Microsoft Edge is already installed; verifying its executable.'
            $msi = $null
        } else {
            $msi = Join-Path $env:TEMP 'MicrosoftEdgeEnterpriseX64.msi'
            try {
                [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
                if (-not (Get-FileFromUrl -Url $InstallerUrl -OutputPath $msi)) { throw 'The download helper reported failure.' }
            } catch {
                throw "Could not download the official Microsoft Edge MSI. Supply -InstallerPath or a direct -InstallerUrl. $($_.Exception.Message)"
            }
            if (-not (Test-Path -LiteralPath $msi -PathType Leaf) -or (Get-Item -LiteralPath $msi).Length -le 1MB) {
                throw 'The Edge download is missing or is not larger than 1 MB. Supply a valid MSI with -InstallerPath or -InstallerUrl.'
            }
            $stream = [IO.File]::OpenRead($msi)
            try {
                $signature = New-Object byte[] 8
                [void]$stream.Read($signature, 0, $signature.Length)
                if ([BitConverter]::ToString($signature) -ne 'D0-CF-11-E0-A1-B1-1A-E1') { throw 'The download is not an MSI file.' }
            } finally { $stream.Dispose() }
        }

        if ($msi) {
            Write-Status "Installing Microsoft Edge from $msi"
            $msiLog = Join-Path $env:TEMP 'edge-install.log'
            $installerArgs = @('/i', "`"$msi`"", '/qn', '/norestart', '/l*v', "`"$msiLog`"")
            $install = Start-Process -FilePath "$env:SystemRoot\System32\msiexec.exe" -ArgumentList $installerArgs -Wait -PassThru
            if ($install.ExitCode -notin @(0,3010,1641)) {
                throw "Edge MSI installation failed with exit code $($install.ExitCode). See $msiLog for details."
            }
            if ($install.ExitCode -in @(3010,1641)) { Write-Status -Level Warning 'Microsoft Edge installed successfully; a reboot is required.' }
        }

        $edgeExe = $edgePaths | Where-Object { Test-Path -LiteralPath $_ -PathType Leaf } | Select-Object -First 1
        if (-not $edgeExe) { throw 'Microsoft Edge installation completed, but msedge.exe was not found under either Program Files directory.' }
        Write-Status -Level Success "Microsoft Edge Stable is installed and verified at $edgeExe."
    }
}
