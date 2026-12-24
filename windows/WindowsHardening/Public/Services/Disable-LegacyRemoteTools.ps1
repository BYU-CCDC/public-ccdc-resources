#Requires -Version 5.1

function Disable-LegacyRemoteTools {
    <#
    .SYNOPSIS
        Stops the Remote Registry service and removes the Telnet client (task 059).
    .DESCRIPTION
        Replaces the two always-on parts of the removed Remove-RemoteManagement step (task 039) that the user
        wants kept. A failure in either part stops the step and is reported as an error.
          - Remote Registry: a running service is stopped and its startup type set to Disabled. The Start=4 value is
            also a catalog entry (CommonBaseline.RemoteRegistryDisabled), which is what section restore covers;
            this step makes the live state match without waiting for a restart.
            Skipped with -SkipRemoteRegistry (the local run passes it when the CommonBaseline section is not selected).
          - Telnet client: the optional feature (Windows 10/11, TelnetClient) or Windows feature (Windows Server,
            Telnet-Client) is removed when present, without a restart. The prior state is written to the log. There is
            no automatic restore for the Telnet client; re-add it with Enable-WindowsOptionalFeature -FeatureName
            TelnetClient (or Install-WindowsFeature Telnet-Client on a server).
        SSH, RDP and WinRM are never touched.
    .PARAMETER SkipRemoteRegistry
        Leave the Remote Registry service alone.
    .PARAMETER SkipTelnet
        Leave the Telnet client alone.
    #>
    [CmdletBinding()]
    param(
        [switch]$SkipRemoteRegistry,
        [switch]$SkipTelnet,
        [object]$State = $null,
        [string]$StepLabel
    )
    if (-not $State) { $State = Resolve-HardeningState -State $State }

    Invoke-HardeningOperation -State $State -StepLabel $StepLabel -OperationName 'Disable Legacy Remote Tools' -ScriptBlock {
        if ($SkipRemoteRegistry) {
            Write-Status -Level Skip 'Remote Registry left alone (CommonBaseline section not selected)' -State $State
        } else {
            $svc = Get-Service -Name 'RemoteRegistry' -ErrorAction SilentlyContinue
            if (-not $svc) {
                Write-Status 'Remote Registry service not present; nothing to disable' -State $State
            } else {
                $before = "$($svc.Status)/$($svc.StartType)"
                if ($svc.Status -ne 'Stopped') {
                    Stop-Service -Name 'RemoteRegistry' -Force -ErrorAction Stop
                    $svc.WaitForStatus('Stopped', [TimeSpan]::FromSeconds(30))
                }
                Set-Service -Name 'RemoteRegistry' -StartupType Disabled -ErrorAction Stop
                Write-Status -Level Success "Remote Registry stopped and disabled (was $before)" -State $State
            }
        }

        if ($SkipTelnet) {
            Write-Status -Level Skip 'Telnet client left alone' -State $State
        } else {
            $isServerFeature = [bool](Get-Command -Name Get-WindowsFeature -ErrorAction SilentlyContinue)
            $isInstalled = {
                if ($isServerFeature) { $f = Get-WindowsFeature -Name 'Telnet-Client' -ErrorAction Stop; return [bool]($f -and $f.Installed) }
                $f = Get-WindowsOptionalFeature -Online -FeatureName 'TelnetClient' -ErrorAction Stop
                return [bool]($f -and [string]$f.State -eq 'Enabled')
            }
            if (& $isInstalled) {
                Write-Status 'Telnet client is installed; removing it (no restart)' -State $State
                if ($isServerFeature) { Uninstall-WindowsFeature -Name 'Telnet-Client' -ErrorAction Stop | Out-Null }
                else { Disable-WindowsOptionalFeature -Online -FeatureName 'TelnetClient' -NoRestart -ErrorAction Stop | Out-Null }
                Write-Status -Level Success 'Telnet client removed' -State $State
            } else {
                Write-Status 'Telnet client is not installed; nothing to remove' -State $State
            }
        }
    }
}
