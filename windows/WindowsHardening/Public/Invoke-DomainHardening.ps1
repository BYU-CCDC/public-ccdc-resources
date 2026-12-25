function Invoke-DomainHardening {
    <#
    .SYNOPSIS
        Hardens a domain controller and links the competition GPOs for the domain.
    .DESCRIPTION
        Imports the Group Policy and Active Directory modules, loads the gpo-v1 GPO backup
        package, then runs the account and policy sequence. Domain firewall and baseline
        GPOs are linked to the selected domain scopes; role GPOs are security
        filtered to the selected computer accounts. The run ends by refreshing policy,
        configuring Splunk when requested, and creating CCDC accounts.

        Role policies are linked at the domain root and filtered to the exact selected
        computer accounts. The common MSSQL, web server, WinRM, SSH, RDP, FTP, SMB, and
        mail roles are prompted interactively, followed by an optional additional-GPO
        picker. Additional GPOs picked there link immediately, before the common
        baseline GPOs (AD CS links right after the firewall baseline). Domain Splunk
        outbound applies to Domain Computers and Domain Controllers, scoped to the
        specified Splunk address. The domain firewall policy (default Block in and out, plus
        NTP) applies to every computer; the combined DC baseline adds AD and SYSVOL
        replication rules plus DC-only directory-service settings. The domain-wide links are enforced so
        OU-linked GPOs and Block Inheritance cannot override them.
        WinRM is left running by this sequence.

        Microsoft Defender Attack Surface Reduction (ASR) rules are applied by default:
        the GPO phase links the ASR GPO right after the Domain Common Baseline GPO (which carries the Defender policy values). Use
        -SkipAsr to leave ASR out.
    .PARAMETER SkipPasswordChange
        Skip the Administrator password change, Zulu rotation, and CCDC account creation.
    .PARAMETER SkipAdminUserRemoval
        Skip administrator-group membership cleanup without skipping GPO processing.
    .PARAMETER SaltPhrase
        Salt phrase for generated passwords. If omitted, password functions prompt.
    .PARAMETER GpoCachePath
        Folder used for downloaded packages and extracted backups.
    .PARAMETER GpoBackupPath
        Parent folder for the timestamped backup of the domain's existing GPOs.
        Defaults to the hardening log folder.
    .PARAMETER RoleServers
        Hashtable mapping role names to computer names. Prompts cover MSSQL (Database),
        Web, WinRM, SSH, RDP, and SMB. FTP, Mail and the other optional roles can be selected in the
        additional-GPO prompt or supplied explicitly. Web browsing is automatically
        linked to all Domain Computers and Domain Controllers.
        Each service role imports a draft GPO containing its static firewall, registry,
        service-startup, and security-template settings where supported. Web and Mail use
        their bundled GPOs. RDP, SSH, and WinRM add Domain Users to their native local
        access groups. The optional LinuxSSH entry links a GPO containing the Remote
        Interactive logon right for Domain Users and Domain Admins. SSSD can evaluate this
        right for SSH when AD GPO access control is enabled on the Linux computer.
        SQL logins, share ACLs, certificate-template enrollment rights, and application
        access remain product-specific. XAMPP opens TCP 80/443; MySQLMariaDB opens TCP
        3306 and 33060. These two roles are firewall-only and do not configure services.
        If omitted, the run offers computer selections for each common role, then asks
        whether to link additional GPO profiles; picked profiles link immediately and it
        asks again after each pass until no profiles remain or the answer is no, and only
        then links the common baseline GPOs. Use -NoPrompt to skip role assignments
        when running unattended.
    .PARAMETER NoPrompt
        Skip server role selection prompts. If Splunk is not skipped, pass -SplunkIP.
    .PARAMETER SplunkIP
        Splunk indexer address. Prompts if omitted and Splunk installation is enabled.
    .PARAMETER SkipSplunk
        Skip the final Splunk installation step.
    .PARAMETER SkipSplunkOutbound
        Skip linking the domain Splunk outbound firewall GPO without changing the final
        Splunk installation step. It does not remove an existing GPO link.
    .PARAMETER FirewallPortRulesToAdd
        Optional hashtables passed to Add-DomainFirewallPortRule. Each needs Name,
        ComputerName, and Port (ports and/or ranges such as '50000-50100'); Protocol,
        Direction, and RemoteAddress are optional.
    .PARAMETER FirewallPortRulesToRemove
        Names of previously added domain port rules to remove.
    .PARAMETER AuditGpoSourcePath
        Optional folder holding AuditGpoBackupIndex.json and manifest.xml for the advanced
        auditing GPOs. Default: Backups/DomainAudit in the active GPO package. A bad path fails the
        audit step before any change; it never falls back to the bundled backups.
    .PARAMETER AuditDeploymentParameter
        Optional hashtable of advanced-auditing deployment parameters (see AuditGpoSpec.psd1).
        Unsupplied values stay unconfigured and are reported; nothing prompts.
    .PARAMETER AuditTranscriptionOutputDirectory
        Optional PowerShell transcription output directory for the auditing GPOs.
    .PARAMETER AuditEventLogReaderSid
        Optional SID granted event log read access by the auditing GPOs.
    .PARAMETER AuditEventLogReaderSddl
        Optional SDDL alternative to -AuditEventLogReaderSid.
    .PARAMETER SkipAsr
        Skip linking the Attack Surface Reduction GPO. ASR is applied by default; this
        does not remove an existing ASR GPO link.
    .PARAMETER AsrBackupPath
        Folder holding the ASR GPO backup. Defaults to the bundled
        Backups/DomainAsr folder in the active GPO package.
    .PARAMETER LogPath
        Path for log files. Default: C:\Windows\Logs\Hardening.
    .EXAMPLE
        Invoke-DomainHardening -SaltPhrase 'competition seed phrase' -SkipSplunk
        # Runs on a DC and interactively selects servers for role firewall policies.
    .EXAMPLE
        Invoke-DomainHardening -NoPrompt -RoleServers @{ Database = @('DB01'); Web = @('WEB01') } -SplunkIP '192.0.2.20'
        # Supplies server roles and Splunk address without prompts.
    .EXAMPLE
        Invoke-DomainHardening -SkipSplunkOutbound -SkipSplunk
        # Skips both the domain Splunk egress GPO link and Splunk installation.
    #>
    [CmdletBinding()]
    param(
        [switch]$SkipPasswordChange,
        [string]$SaltPhrase,
        [string]$GpoCachePath,
        [string]$GpoBackupPath,
        [hashtable]$RoleServers = @{},
        [switch]$SkipAdminUserRemoval,
        [switch]$NoPrompt,
        [string]$SplunkIP,
        [switch]$SkipSplunk,
        [switch]$SkipSplunkOutbound,
        [switch]$SkipAsr,
        [string]$AsrBackupPath,
        [hashtable[]]$FirewallPortRulesToAdd = @(),
        [string[]]$FirewallPortRulesToRemove = @(),
        [string]$LogPath,
        [string]$AuditGpoSourcePath,
        [hashtable]$AuditDeploymentParameter,
        [string]$AuditTranscriptionOutputDirectory,
        [string]$AuditEventLogReaderSid,
        [string]$AuditEventLogReaderSddl,
        [object]$State = $null
    )

    if (-not $State) { $State = Resolve-HardeningState -State $State }

    if (-not $State.Context.OS -or -not $State.Context.OS.IsDomainController) {
        throw 'Invoke-DomainHardening must be run on a domain controller.'
    }
    if ($NoPrompt -and -not $SkipSplunk -and -not $SplunkIP) {
        throw 'Pass -SplunkIP or -SkipSplunk when using -NoPrompt.'
    }
    if ($SplunkIP -and -not (Test-HostAddress ($SplunkIP -replace ':\d+$', ''))) {
        throw "Invalid -SplunkIP '$SplunkIP': not an IP address or host name"
    }

    Start-HardeningRun -State $State -Title 'Domain Hardening' -LogPath $LogPath -PrerequisiteFailurePrefix 'Domain hardening pre-flight failed'

    if ($SkipPasswordChange) {
        Write-Status -Level Skip 'Administrator password change, Zulu rotation, and CCDC account creation skipped (-SkipPasswordChange)' -State $State
    } else {
        $State.NextStepLabel = 'Domain 1/18'
        Set-AdministratorPassword -SaltPhrase $SaltPhrase -State $State
        $State.NextStepLabel = 'Domain 2/18'
        Set-ZuluPassword -SaltPhrase $SaltPhrase -State $State
    }

    # Run password operations before downloading the draft GPO package or
    # explicitly importing the GroupPolicy/ActiveDirectory modules for GPO setup.
    $gpoReady = $false
    $script:CcdcGpoRunState = $State
    try {
        $backupRoot = Initialize-CcdcGpoDraftEnvironment -CachePath $GpoCachePath
        $script:CcdcGpoActiveBackupRoot = $backupRoot
        $domainGpoBackup = Backup-DomainGpos -Path $GpoBackupPath -State $State
        Write-Status "Pre-hardening domain GPO backup: $domainGpoBackup" -State $State
        $gpoReady = $true
    } catch {
        Write-Status -Level Warning "GPO preparation failed; skipping GPO linking. Non-GPO hardening will continue. $($_.Exception.Message)" -State $State
    }
    # Advanced auditing GPOs (all domain computers). The old 'CCDC v1 Domain Audit' GPO is gone (task 080); delete one left by an older build by hand.
    $auditReady = $gpoReady
    if ($gpoReady) {
        $auditDraftPath = if ($AuditGpoSourcePath) { $AuditGpoSourcePath } else { Join-Path $backupRoot 'DomainAudit' }
    }

    if ($SkipAdminUserRemoval) {
        Write-Status -Level Skip 'Administrator-group membership cleanup skipped (-SkipAdminUserRemoval)' -State $State
    } else {
        $State.NextStepLabel = 'Domain 3/18'
        Remove-AdminUsers -State $State -StepLabel 'Domain 3/18'
    }

    Write-Banner 'Pre-linking VSS snapshot' -Style Inline -Log -State $State
    $null = New-HardeningVssSnapshot -State $State

    $roleDefinitions = @(
        @{ Role = 'Database'; Label = 'MSSQL database'; Step = 'Domain 13/18' }
        @{ Role = 'Web';      Label = 'Web server'; Step = 'Domain 13/18' }
        @{ Role = 'WinRM';    Label = 'WinRM management'; Step = 'Domain 13/18' }
        @{ Role = 'SSH';      Label = 'SSH'; Step = 'Domain 13/18' }
        @{ Role = 'RDP';      Label = 'RDP'; Step = 'Domain 13/18' }
        @{ Role = 'SMB';      Label = 'SMB file sharing'; Step = 'Domain 13/18' }
    )
    $selectedCoreRoleServers = @{}
    if ($gpoReady) {
        foreach ($definition in $roleDefinitions) {
            $servers = @()
            $roleKey = $definition.Role
            if ($RoleServers.ContainsKey($roleKey)) {
                $servers = @($RoleServers[$roleKey] | Where-Object { $_ })
            } elseif (-not $NoPrompt) {
                $computers = @(Get-ADComputer -Filter * -Properties OperatingSystem, Enabled, PrimaryGroupID -ErrorAction Stop |
                    Where-Object {
                        if (-not $_.Enabled) { return $false }
                        return $_.OperatingSystem -match '^Windows (Server|10|11)\b'
                    } |
                    Sort-Object Name)
                if ($computers.Count -gt 0) {
                    $optionNumber = 0
                    $options = @($computers | ForEach-Object {
                        $optionNumber++
                        $dcMarker = if ($_.PrimaryGroupID -eq 516) { ' - domain controller' } else { '' }
                        @{ Key = "$optionNumber"; Label = "{0}{1}{2}" -f $_.Name, $(if ($_.OperatingSystem) { " - $($_.OperatingSystem)" } else { '' }), $dcMarker; Value = $_.Name }
                    })
                    $servers = Read-Choice -Title "$($definition.Label) servers" `
                        -Prompt "Select computers that need the $($definition.Label) policy" `
                        -Options $options -Multiple -AllowEmpty -Hint 'Enter one or more option numbers (for example 1,3)' -State $State
                    if ($null -eq $servers) { $servers = @() }
                }
            }
            $selectedCoreRoleServers[$roleKey] = @($servers)
        }
    }

    $additionalDefinitions = @(
        @{ Role = 'LinuxSSH'; Label = 'Linux SSH access (SSSD GPO)'; Step = 'Domain 13/18' }
        @{ Role = 'Ping'; Label = 'Ping'; Step = 'Domain 13/18' }
        @{ Role = 'SNMP'; Label = 'SNMP'; Step = 'Domain 13/18' }
        @{ Role = 'ADCS'; Label = 'AD CS Certificate Authority'; Step = 'Domain 13/18' }
        @{ Role = 'XAMPP'; Label = 'XAMPP web ports'; Step = 'Domain 13/18' }
        @{ Role = 'MySQLMariaDB'; Label = 'MySQL/MariaDB ports'; Step = 'Domain 13/18' }
        @{ Role = 'SQLBrowser'; Label = 'SQL Browser'; Step = 'Domain 13/18' }
        @{ Role = 'FTP'; Label = 'FTP (IIS FTP service)'; Step = 'Domain 13/18' }
        @{ Role = 'Mail'; Label = 'Mail'; Step = 'Domain 13/18' }
    )
    $selectedAdditionalRoleServers = @{}
    foreach ($definition in $additionalDefinitions) {
        if ($RoleServers.ContainsKey($definition.Role)) {
            $selectedAdditionalRoleServers[$definition.Role] = @($RoleServers[$definition.Role] | Where-Object { $_ })
        }
    }

    # Prompts for one pass of additional GPOs: pick roles from $PromptDefinitions, then the computers for each.
    # Returns a hashtable of Role -> selected computer names (roles with no selection are omitted).
    $selectAdditionalRoles = {
        param([object[]]$PromptDefinitions)
        $picked = @{}
        $optionNumber = 0
        $additionalOptions = @($PromptDefinitions | ForEach-Object {
            $optionNumber++
            @{ Key = "$optionNumber"; Label = $_.Label; Value = $_.Role }
        })
        $additionalRoles = Read-Choice -Title 'Additional GPOs' `
            -Prompt 'Select additional GPOs to link' -Options $additionalOptions `
            -Multiple -AllowEmpty -Hint 'Enter one or more option numbers (for example 1,3)' -State $State

        foreach ($roleKey in @($additionalRoles)) {
            $definition = $PromptDefinitions | Where-Object Role -eq $roleKey | Select-Object -First 1
            if (-not $definition) { continue }
            $isLinuxRole = $roleKey -eq 'LinuxSSH'
            $computers = @(Get-ADComputer -Filter * -Properties OperatingSystem, Enabled, PrimaryGroupID -ErrorAction Stop |
                Where-Object {
                    if (-not $_.Enabled) { return $false }
                    $osName = [string]$_.OperatingSystem
                    if ($isLinuxRole) {
                        # Include unknown OS metadata so Linux computer objects without
                        # an OperatingSystem attribute remain selectable.
                        return ($osName -match 'Linux|Ubuntu|Red Hat|CentOS|Debian|SUSE|Rocky|AlmaLinux') -or
                            [string]::IsNullOrWhiteSpace($osName)
                    }
                    return $osName -match '^Windows (Server|10|11)\b'
                } |
                Sort-Object Name)

            if ($computers.Count -eq 0) {
                Write-Status -Level Skip "No enabled computers found for $($definition.Label)" -State $State
                continue
            }

            $optionNumber = 0
            $computerOptions = @($computers | ForEach-Object {
                $optionNumber++
                $osLabel = if ($_.OperatingSystem) { " - $($_.OperatingSystem)" } else { ' - OS not recorded' }
                $dcMarker = if ($_.PrimaryGroupID -eq 516) { ' - domain controller' } else { '' }
                @{ Key = "$optionNumber"; Label = "{0}{1}{2}" -f $_.Name, $osLabel, $dcMarker; Value = $_.Name }
            })
            $servers = Read-Choice -Title "$($definition.Label) servers" `
                -Prompt "Select computers that need the $($definition.Label) GPO" `
                -Options $computerOptions -Multiple -AllowEmpty `
                -Hint 'Enter one or more option numbers (for example 1,3)' -State $State
            if (-not $servers -or @($servers).Count -eq 0) { continue }
            $picked[$roleKey] = @($servers)
        }
        return $picked
    }

    # Roles picked in the prompt link immediately, before the common baselines, except those listed here: they edit
    # the 'Domain Allow AD + Core + Default Block' GPO (AD CS adds its enrollment RPC rule to it), which the baseline
    # step imports and would overwrite. Those link right after the firewall baseline instead (task 082).
    $deferredAdditionalRoles = @('ADCS')
    $deferredAdditionalSelection = @{}

    # Links one set of additional roles (Role -> computers) with the same per-role handling for every pass.
    # -Prompted links picks made in the prompt (before the baselines): deferred roles are held back, and the step
    # label is the baseline-start label because these links now run before Domain 4/18 (-Deferred is the later link of
    # the held-back roles, labelled Domain 5/18).
    $linkAdditionalRoles = {
        param([hashtable]$Selection, [switch]$Prompted, [switch]$Deferred)
        foreach ($definition in $additionalDefinitions) {
            $roleKey = $definition.Role
            if (-not $Selection.ContainsKey($roleKey)) { continue }
            if ($Prompted -and $roleKey -in $deferredAdditionalRoles) {
                $deferredAdditionalSelection[$roleKey] = $Selection[$roleKey]
                continue
            }
            $servers = @($Selection[$roleKey] | Where-Object { $_ })
            if ($servers.Count -eq 0) {
                Write-Status -Level Skip "No $($definition.Label) servers selected; role GPO not linked" -State $State
                continue
            }
            $State.NextStepLabel = if ($Prompted) { 'Domain 4/18' } elseif ($Deferred) { 'Domain 5/18' } else { $definition.Step }
            if ($roleKey -eq 'LinuxSSH') {
                Write-Status -Level Info 'This GPO supplies the SSH logon right for SSSD. The Linux host must use SSSD AD GPO access control in enforcing mode for it to control SSH access.' -State $State
            }
            Link-ServerServiceGpo -Role $roleKey -ComputerName $servers -State $State
        }
    }

    # Interactive additional GPOs (task 082): after 'Link additional GPOs? (y/n)' = y, the picked roles link right away,
    # then 'Link more additional GPOs?' repeats (offering only roles not yet linked, never ones supplied through
    # -RoleServers) until the answer is no or none remain. Only then do the common baselines link. Backups were taken
    # before any linking and are not repeated. Roles supplied through -RoleServers keep linking after the common roles.
    $additionalPromptAccepted = $false
    $interactiveAdditionalRoles = @{}
    if ($gpoReady -and -not $NoPrompt -and (Read-YesNo -Message 'Link additional GPOs? (y/n): ') -eq 'y') {
        $additionalPromptAccepted = $true
        $firstPromptPass = $true
        while ($true) {
            $remainingDefinitions = @($additionalDefinitions | Where-Object {
                -not $RoleServers.ContainsKey($_.Role) -and -not $interactiveAdditionalRoles.ContainsKey($_.Role)
            })
            if ($remainingDefinitions.Count -eq 0) { break }
            if (-not $firstPromptPass -and (Read-YesNo -Message 'Link more additional GPOs? (y/n): ') -ne 'y') { break }
            $pass = @(& $selectAdditionalRoles $remainingDefinitions | Where-Object { $_ -is [hashtable] } | Select-Object -Last 1)[0]
            if (-not $pass -or $pass.Count -eq 0) { break }
            try {
                Initialize-CcdcAdditionalGpoDraftEnvironment | Out-Null
            } catch {
                if ($firstPromptPass) {
                    Write-Status -Level Warning "Additional draft GPO package unavailable; skipping all GPO linking. $($_.Exception.Message)" -State $State
                    $gpoReady = $false
                } else {
                    Write-Status -Level Warning "Additional draft GPO package unavailable; no more additional GPOs will be linked. $($_.Exception.Message)" -State $State
                }
                break
            }
            if ($firstPromptPass) { Write-Banner 'Link additional GPOs' -Style Inline -Log -State $State }
            $firstPromptPass = $false
            foreach ($roleKey in $pass.Keys) { $interactiveAdditionalRoles[$roleKey] = $pass[$roleKey] }
            & $linkAdditionalRoles $pass -Prompted
        }
    }

    $hasSelectedAdditionalRole = @($selectedAdditionalRoleServers.Values | Where-Object { @($_).Count -gt 0 }).Count -gt 0
    if ($gpoReady -and ($hasSelectedAdditionalRole -or $FirewallPortRulesToAdd.Count -gt 0)) {
        try {
            Initialize-CcdcAdditionalGpoDraftEnvironment | Out-Null
        } catch {
            Write-Status -Level Warning "Additional draft GPO package unavailable; skipping all GPO linking. $($_.Exception.Message)" -State $State
            $gpoReady = $false
        }
    }

    if ($gpoReady) {
    Write-Banner 'Link domain policies' -Style Inline -Log -State $State
    $script:CcdcFirewallBaselineLinked = $false
    $State.NextStepLabel = 'Domain 4/18'
    Invoke-CcdcDomainGpoLink -Key DcBaseline -BackupRoot $backupRoot -State $State

    $State.NextStepLabel = 'Domain 5/18'
    Invoke-CcdcDomainGpoLink -Key Firewall -BackupRoot $backupRoot -State $State

    # Additional roles that must follow the firewall baseline (AD CS edits that GPO; see $deferredAdditionalRoles).
    if ($deferredAdditionalSelection.Count -gt 0) {
        & $linkAdditionalRoles $deferredAdditionalSelection -Deferred
    }

    # The audit GPOs do not set Windows Defender Firewall state (the domain firewall baseline GPO is its only owner), so audit linking
    # no longer depends on the firewall step. The firewall GPOs are still linked first (unchanged order); a failed firewall step is
    # reported by the Firewall link row itself.
    $State.NextStepLabel = 'Domain 6/18'
    if ($auditReady) {
        $auditParams = @{
            BackupPath = $domainGpoBackup; SourcePath = $auditDraftPath
            DeploymentParameter = $AuditDeploymentParameter; TranscriptionOutputDirectory = $AuditTranscriptionOutputDirectory
            EventLogReaderSid = $AuditEventLogReaderSid; EventLogReaderSddl = $AuditEventLogReaderSddl
            State = $State
        }
        $auditOutcome = Invoke-CcdcDomainAuditDeployment @auditParams
        if (-not $auditOutcome.Applied) {
            # Later GPO steps do not depend on audit GPO contents, so they continue (with this warning) instead of leaving
            # firewall/baseline hardening undone; the failure stays visible in the log and run summary.
            Write-Status -Level Warning "Advanced auditing was not applied ($($auditOutcome.Status)); continuing with later GPO steps." -State $State
        }
    } else {
        Write-Status -Level Skip 'Advanced auditing GPOs skipped: audit preparation did not complete' -State $State
    }

    $State.NextStepLabel = 'Domain 7/18'
    Invoke-CcdcDomainGpoLink -Key Web -BackupRoot $backupRoot -State $State

    $State.NextStepLabel = 'Domain 8/18'
    Invoke-CcdcDomainGpoLink -Key UpdateInterval -BackupRoot $backupRoot -State $State

    $State.NextStepLabel = 'Domain 9/18'
    Invoke-CcdcDomainGpoLink -Key Common -BackupRoot $backupRoot -State $State
    Invoke-CcdcDomainGpoLink -Key UserRights -BackupRoot $backupRoot -State $State

    # Best-effort local Defender enable on this DC, attempted only after the Common Baseline GPO link step above (the Common Baseline carries the Defender values).
    # Enable-Defender defaults to -Mode Audit and stands down when another AV is active; a skip or failure is
    # logged and never stops the run.
    try {
        $State.NextStepLabel = 'Domain 11/18'
        Enable-Defender -State $State
    } catch {
        Write-Status -Level Warning "Enable-Defender did not complete ($($_.Exception.Message)); continuing." -State $State
    }

    # ASR is its own step (Domain 12/18). Advanced auditing is set up above.
    if ($SkipAsr) {
        Write-Status -Level Skip 'ASR GPO skipped (-SkipAsr)' -State $State
    } else {
        Invoke-CcdcDomainGpoLink -Key Asr -BackupRoot $backupRoot -AsrBackupPath $AsrBackupPath -State $State
    }

    foreach ($definition in $roleDefinitions) {
        $roleKey = $definition.Role
        $servers = @($selectedCoreRoleServers[$roleKey])

        if ($servers.Count -gt 0) {
            $State.NextStepLabel = $definition.Step
            Link-ServerServiceGpo -Role $roleKey -ComputerName $servers -State $State
        } else {
            Write-Status -Level Skip "No $($definition.Label) servers selected; role GPO not linked" -LogMessage "No $($definition.Role) role servers selected" -State $State
        }
    }

    & $linkAdditionalRoles $selectedAdditionalRoleServers

    $State.NextStepLabel = 'Domain 14/18'
    foreach ($portRule in $FirewallPortRulesToAdd) {
        Add-DomainFirewallPortRule @portRule -State $State
    }
    foreach ($portRuleName in $FirewallPortRulesToRemove) {
        Remove-DomainFirewallPortRule -Name $portRuleName -State $State
    }
    if ($FirewallPortRulesToAdd.Count -eq 0 -and $FirewallPortRulesToRemove.Count -eq 0) {
        Write-Status -Level Skip 'No additional domain firewall port rules requested' -State $State
    }

    $State.NextStepLabel = 'Domain 15/18'
    if (-not $SkipSplunk -and -not $SplunkIP) {
        $SplunkIP = Read-HostAddress -Prompt 'Splunk server IP' -State $State
    }
    if ($SkipSplunkOutbound) {
        Write-Status -Level Skip 'Domain Splunk outbound firewall GPO skipped (-SkipSplunkOutbound)' -State $State
    } else {
        Invoke-CcdcDomainGpoLink -Key Splunk -BackupRoot $backupRoot -SplunkIp $SplunkIP -State $State
    }

    Write-Banner 'Refresh Group Policy' -Style Inline -Log -State $State
    $State.NextStepLabel = 'Domain 16/18'
    Invoke-HardeningOperation -State $State -OperationName 'Refresh Group Policy' -ScriptBlock {
        try {
            Invoke-CcdcGpUpdate
            Write-Status -Level Success 'gpupdate /force completed successfully' -State $State
        } catch {
            Write-Status -Level Warning "gpupdate /force failed; continuing: $($_.Exception.Message)" -LogMessage "gpupdate /force failed: $($_.Exception.Message)" -State $State
            throw
        }
    }
    } else {
        Write-Status -Level Skip 'GPO linking and gpupdate skipped because the draft package was unavailable or invalid' -State $State
    }

    Write-Banner 'Final configuration' -Style Inline -Log -State $State
    if ($SkipSplunk) {
        Write-Status -Level Skip 'Splunk installation skipped (-SkipSplunk)' -State $State
    } else {
        if (-not $SplunkIP) { $SplunkIP = Read-HostAddress -Prompt 'Splunk server IP' -State $State }
        $State.NextStepLabel = 'Domain 17/18'
        Install-Splunk -IP $SplunkIP -State $State
    }

    if ($SkipPasswordChange) {
        Write-Status -Level Skip 'CCDC account creation skipped (-SkipPasswordChange)' -State $State
    } else {
        $State.NextStepLabel = 'Domain 18/18'
        Create-CCDCUsers -SaltPhrase $SaltPhrase -State $State
    }

    Complete-HardeningRun -State $State -Title 'Domain Hardening Complete'
}
