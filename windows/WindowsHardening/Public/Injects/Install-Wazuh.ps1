#Requires -Version 5.1

function Install-Wazuh {
    <#
    .SYNOPSIS
        Downloads and installs a Wazuh agent and starts its service.
    .PARAMETER ManagerAddress
        Wazuh manager IP address or DNS name. The menu prompts for this value.
    .PARAMETER Version
        Agent version to deploy. Defaults to the original script's 4.7.5.
        Choose a version supported by your Wazuh manager.
    .EXAMPLE
        Install-Wazuh -ManagerAddress '192.0.2.10' -Version '4.7.5'
    #>
    [CmdletBinding(SupportsShouldProcess = $true)]
    param(
        [Parameter(Mandatory = $true)]
        [ValidateNotNullOrEmpty()]
        [string]$ManagerAddress,

        [ValidatePattern('^\d+\.\d+\.\d+$')]
        [string]$Version = '4.7.5'
    )

    $ManagerAddress = $ManagerAddress.Trim()
    if (-not (Test-HostAddress -Address $ManagerAddress)) {
        throw "Invalid Wazuh manager address '$ManagerAddress'. Supply an IP address or DNS name."
    }
    if (-not $PSCmdlet.ShouldProcess($env:COMPUTERNAME, "Install Wazuh $Version using manager $ManagerAddress")) { return }

    Invoke-HardeningOperation -OperationName 'Install Wazuh' -ScriptBlock {
        if (-not (Test-IsAdministrator)) { throw 'Run PowerShell as Administrator.' }

        $downloadUrl = "https://packages.wazuh.com/4.x/windows/wazuh-agent-$Version-1.msi"
        $tempFolder = Join-Path $env:TEMP ("wazuh-" + [guid]::NewGuid().ToString('N'))
        $installerPath = Join-Path $tempFolder 'wazuh-agent.msi'
        $installerLog = Join-Path $tempFolder 'wazuh-install.log'
        New-Item -Path $tempFolder -ItemType Directory -ErrorAction Stop | Out-Null

        try {
            Write-Status "Downloading Wazuh agent $Version"
            [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
            try {
                Start-BitsTransfer -Source $downloadUrl -Destination $installerPath -ErrorAction Stop
            } catch {
                Write-Status -Level Warning 'BITS transfer failed; trying Invoke-WebRequest.'
                Invoke-WebRequest -Uri $downloadUrl -OutFile $installerPath -UseBasicParsing -ErrorAction Stop
            }

            $installArgs = "/i `"$installerPath`" /qn /norestart /L*V `"$installerLog`" WAZUH_MANAGER=`"$ManagerAddress`""
            $process = Start-Process -FilePath 'msiexec.exe' -ArgumentList $installArgs -WindowStyle Hidden -Wait -PassThru -ErrorAction Stop
            if ($process.ExitCode -notin @(0, 3010)) {
                throw "MSI installation failed (exit code $($process.ExitCode)). See $installerLog"
            }
            if ($process.ExitCode -eq 3010) {
                Write-Status -Level Warning 'Wazuh installation requires a restart; restart was deferred.'
            }

            $service = Get-Service -Name 'WazuhSvc' -ErrorAction Stop
            if ($service.Status -ne 'Running') {
                Start-Service -Name 'WazuhSvc' -ErrorAction Stop
                $service.WaitForStatus([System.ServiceProcess.ServiceControllerStatus]::Running, [TimeSpan]::FromSeconds(30))
            }
            Write-Status "Wazuh service is running. Installer log: $installerLog. Verify agent enrollment on the manager."
        } finally {
            # Retain the MSI log for troubleshooting.
            Remove-Item -LiteralPath $installerPath -Force -ErrorAction SilentlyContinue
        }
    }
}
