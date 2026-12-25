@{
    RootModule        = 'WindowsHardening.psm1'
    ModuleVersion     = '1.0.0'
    GUID              = 'a5b6951f-2e85-4915-bfd1-4fc3a779d13c'
    Author            = 'Aaron-M-Anderson, echo8358, deltabluejay, TheBushWookiee, zinkozapper, hyper-lang'
    CompanyName       = 'BYU CCDC'
    Description       = 'Windows hardening module for local systems and Active Directory domains, with user management, Group Policy deployment, firewall configuration, and service hardening.'

    PowerShellVersion = '5.1'

    FunctionsToExport = @(
        # -- Public/ - entry points ------------------------------------------
        'Invoke-WindowsHardening'
        'Invoke-DomainHardening'
        'Invoke-HardeningMenu'
        'Invoke-LocalHardening'

        # -- Public/GPO/Local/ ---------------------------------------------------
        'Restore-LocalHardeningSection'

        # -- Public/Backups/ --------------------------------------------------
        'New-HardeningVssSnapshot'

        # -- Public/GPO/Domain/ -----------------------------------------------------
        'Backup-DomainGpos'
        'Link-DomainAdvancedAuditGpos'
        'Link-ServerServiceGpo'
        'Add-DomainFirewallPortRule'
        'Remove-DomainFirewallPortRule'

        # -- Public/Users/ ---------------------------------------------------
        'Set-ZuluPassword'
        'Write-ZuluLog'
        'Set-UserPassword'
        'Set-AdministratorPassword'
        'Create-CCDCUsers'
        'New-ADUserAccount'
        'Remove-AdminUsers'

        # -- Public/Network/ -------------------------------------------------
        'Set-FirewallConfiguration'

        # -- Public/Services/ ------------------------------------------------
        'Enable-Defender'
        'Disable-LegacyRemoteTools'
        'Install-AppControl'

        # -- Public/TH-IR/ ----------------------------------------------------
        'Install-Splunk'
        'Install-SysInternals'
        'Install-Fibratus'
        'Start-FibratusHunt'
        'Get-FibratusCase'
        'Install-NXLog'
        'Invoke-Autoruns'

        # -- Public/Inject/ ---------------------------------------------------
        'Install-Edge'

        # -- Public/Patching/ ------------------------------------------------

        # -- Public/Messages/ - logging & prompts ----------------------------
        'Start-HardeningLog'
        'Write-Status'
        'Set-OperationStatus'
        'Reset-OperationStatus'
        'Show-OperationSummary'
        'Read-YesNo'
        'Read-Choice'
        'Read-HostAddress'
        'Write-Banner'
        'Read-SecretInput'

        # -- Public/Helpers/ -------------------------------------------------
        'Initialize-System'
        'Initialize-Context'
        'Test-Prerequisites'
        'Test-IsDomainController'
        'Get-OperatingSystemInfo'
        'Invoke-HardeningOperation'
        'Get-FileFromUrl'
        'Set-RegistryValue'
        'New-Password'
        'ConvertTo-WordIndex'
        'Test-IsAdministrator'
        'ConvertTo-PortList'
        'Test-HostAddress'

        # -- Public/Injects - Inject Scripts ---------------------------------------------
        'Set-Banner'
        'Install-Clamav'
        'Initialize-ClamAVConfiguration'
        'Install-Wazuh'

        # -- Dev/ - experimental ---------------------------------------------
        'Install-HardeningKitty'
    )

    AliasesToExport = @()

    PrivateData = @{
        PSData = @{
            Tags       = @('Hardening', 'Security', 'Windows', 'Firewall', 'ActiveDirectory')
            ProjectUri = 'https://github.com/BYU-CCDC/public-ccdc-resources'
        }
    }
}
