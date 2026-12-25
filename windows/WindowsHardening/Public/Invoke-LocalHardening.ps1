#Requires -Version 5.1

# Invoke-LocalHardening.ps1 - Guarded bulk-import local hardening for non-domain-controller machines.
#
# Sequence (no journal, no ownership tracking, no Restore; the one-shot backup is a manual escape hatch):
#   1. Validate inputs, then Assert-LocalHardeningAllowed (refuses DCs / ambiguous roles) BEFORE any startup.
#   2. Start-HardeningRun (shared root, once). Startup audit: Initialize-System/Initialize-Context only
#      create the log folder, fetch missing module data files and set process-level TLS; Test-Prerequisites
#      is read-only. None of that changes host security configuration, so no shared boundary was altered.
#   3. Select-LocalSection -> Install-LGPO (read-only / acquisition). Select-LocalSection already leaves out entries the OS does not support.
#   4. New-LocalHardeningBackup, deliberately OUTSIDE Invoke-HardeningOperation (which swallows errors):
#      a capture failure throws and no hardening step runs.
#   5. Shared steps (passwords, admin cleanup, VSS, CCDC users, Splunk) are called, never copied.
#      It writes the firewall to the LOCAL GPO store like the domain GPO.
#      Import-LocalPolicy gets the capture token. There is no readback step in production.
#      The remote-access prompt (when it fires) is asked at the firewall step (Local 4/9); it only
#      chooses which firewall allows stay and never changes the policy selection.
#   Domain-only work (AD/OU, Backup-GPO, GPO linking) is never called. Remove-RemoteManagement no longer exists
#   (removed in task 039), so SSH, RDP and WinRM stay as they are. Its two always-on parts that were kept
#   (Remote Registry off, Telnet client removed) are Disable-LegacyRemoteTools at Local 7/9 (task 059). NetBIOS is no longer
#   switched off per adapter (task 085); only the NameResolution catalog entry NodeType = 2 applies.

function Invoke-LocalHardening {
    <#
    .SYNOPSIS
        Applies the curated local policy catalog in bulk to a non-domain-controller machine.
    .DESCRIPTION
        Refuses domain controllers. Takes one pre-run backup (Registry.pol copy, firewall export, catalog values)
        before any change, then runs the shared account steps, the firewall (SSH 22, RDP 3389 and WinRM
        5985/5986 are separate choices; none is forced open), and the LGPO bulk import. When the run is interactive (a console is
        available) and the operator has not already given -ManagementPorts, -AccessRestriction or -FirewallPorts,
        it asks at the firewall step (Local 4/9) which remote access the box needs (SSH, RDP, WinRM; Enter or None
        closes all of them, with a warning that closing a channel cuts off anyone connected over it) and applies
        exactly that: only the chosen ports stay open. The local path never disables or reconfigures RDP,
        WinRM or sshd itself; the choice only decides which firewall allows stay. With -NoPrompt, or with no console to answer, nothing remote stays open unless
        -ManagementPorts names it (e.g. 22,3389) and it never waits on input. There is no Restore of the whole run;
        use Restore-LocalHardeningSection with the backup folder for a per-section revert.
        Machinery*Stub fixture sections are only used with -AllowFixtureSections.
    .PARAMETER BackupPath
        Parent folder for the one-shot backup. Default: LocalBackup under the hardening log folder.
    .PARAMETER AllowFixtureSections
        Include Machinery*Stub fixture sections. Never use on a real competition machine.
    .PARAMETER OptIn
        Opt-in catalog sections to apply (for example StrictAuth). Off by default.
    .PARAMETER SkipSection
        Catalog sections to leave out. Skips beat opt-ins.
    .PARAMETER SkipChannel
        Policy channels to leave out: RegistryPolicy, SecurityTemplate, Firewall.
    .PARAMETER AccessRestriction
        Access channels (RDP, WinRM, SSH) whose gated catalog sections are applied. Never on by default and
        -NoPrompt does not enable them. The shipped catalog has no such section, so this selects nothing today.
    .PARAMETER SkipFirewall
        Leave the firewall unchanged. -SkipChannel Firewall does the same.
    .PARAMETER OutboundPorts
        Policy mode: extra outbound TCP ports to allow (for example 9997 for a Splunk forwarder), each as its
        own CCDC-Allow-Out-TCP-<port> rule.
    .PARAMETER FirewallProfiles
        Service profiles to allow inbound (Web, Mail, DNS, FTP, SMB, MSSQL, MySQL, PostgreSQL, SNMP, Ping; see
        Data/FirewallProfiles.psd1). Validated before anything runs. Without it (and without -NoPrompt) the
        firewall step asks which profiles to allow; with -NoPrompt none are allowed. The baseline is always allowed.
    .PARAMETER IncludeOptionalPorts
        Also allow the chosen profiles' optional entries (SQL Browser UDP 1434, MySQL X 33060, SNMP traps out 162).
    .PARAMETER ManagementPorts
        Remote-access ports to keep open (passed to Set-FirewallConfiguration):
        22 = SSH, 3389 = RDP, 5985/5986 = WinRM, each its own rule. Defaults to none: nothing remote stays
        open, so a session over a closed channel is cut off. Pass e.g. 22,3389,5985,5986 to keep all of them. When given, the interactive remote-access prompt is skipped; the prompt's answer
        is exactly this parameter.
    .PARAMETER LgpoPath
        Operator-supplied LGPO.exe. Otherwise a usable local copy is used, or the official download after
        validation. LGPO is never bundled and offline hosts need this parameter.
    .PARAMETER PolicyPath
        Machine Registry.pol path override (tests and lab).
    .PARAMETER CatalogPath
        Alternate catalog folder.
    .NOTES
        Each chosen remote-access port (22, 3389, 5985/5986) is allowed and verified before the firewall
        is restricted. The run is refused before any change when a GPO-delivered block rule covers a chosen port or
        local firewall rules cannot merge. Policy takes effect in the stored policy first; some settings
        need a service restart or later policy refresh, and a domain GPO still wins on domain members.
        No full-run Restore exists. See docs/local-step-disposition.md and docs/local-section-restore.md.
    .EXAMPLE
        Invoke-LocalHardening -NoPrompt -SplunkIP 192.0.2.5 -OptIn StrictAuth -SkipSection SmbAccess
    .EXAMPLE
        Invoke-LocalHardening -SkipPasswordChange -SkipSplunk -SkipVss -LgpoPath C:\Tools\LGPO.exe
    #>
    [CmdletBinding()]
    param(
        [switch]$SkipPasswordChange,
        [switch]$SkipAdminUserRemoval,
        [switch]$SkipVss,
        [switch]$SkipFirewall,
        [string[]]$FirewallPorts,
        [string[]]$AdditionalPorts,
        [string[]]$FirewallProfiles,
        [switch]$IncludeOptionalPorts,
        [int[]]$ManagementPorts = @(),
        [int[]]$OutboundPorts,
        [switch]$NoPrompt,
        [string]$SaltPhrase,
        [string]$SplunkIP,
        [switch]$SkipSplunk,
        [string]$LogPath,
        [string]$BackupPath,
        [string]$CatalogPath,
        [string[]]$OptIn = @(),
        [string[]]$SkipSection = @(),
        [string[]]$SkipChannel = @(),
        [string[]]$AccessRestriction = @(),
        [switch]$AllowFixtureSections,
        [string]$LgpoPath,
        [string]$PolicyPath,
        [object]$State = $null
    )

    if (-not $State) { $State = Resolve-HardeningState -State $State }

    # ---- input validation and the DC refusal: nothing below has run yet ----
    if ($NoPrompt -and -not $SkipSplunk -and -not $SplunkIP) { throw 'Pass -SplunkIP or -SkipSplunk when using -NoPrompt.' }
    if ($SplunkIP -and -not (Test-HostAddress ($SplunkIP -replace ':\d+$', ''))) {
        throw "Invalid -SplunkIP '$SplunkIP': not an IP address or host name"
    }
    $ports = @(); $extraPorts = @(); $profileNames = @()
    if (-not $SkipFirewall) {
        try { $profileNames = @(Resolve-FirewallProfileName -Name $FirewallProfiles) } catch { throw "Invalid -FirewallProfiles: $($_.Exception.Message)" }
        try {
            $ports = ConvertTo-PortList -Ports $FirewallPorts
            $extraPorts = ConvertTo-PortList -Ports $AdditionalPorts
        } catch { throw "Invalid FirewallPorts parameter: $($_.Exception.Message)" }
    }
    Assert-LocalHardeningAllowed -State $State

    Start-HardeningRun -State $State -Title 'Local Hardening' -LogPath $LogPath -PrerequisiteFailurePrefix 'Local hardening pre-flight failed'
    # Startup refreshes OS facts; confirm the role again with them.
    Assert-LocalHardeningAllowed -State $State
    # ---- remote-access prompt eligibility (task 031a): decided here, asked at the firewall step ----
    # The prompt is asked at the firewall step (Local 4/9), where the operator expects it. It only
    # chooses which remote-access firewall allows stay; it never changes the policy selection.
    # The prompt fires only with a real console to answer it. Under -NoPrompt, or when input is not an
    # interactive console (remote SSH, WinRM, scheduled task), it never waits: Read-Host would block
    # forever there (a December 2026 lab run stalled at the Splunk prompt). An explicit -ManagementPorts,
    # -AccessRestriction or -FirewallPorts also skips it: the operator already chose by parameter.
    $promptEligible = (-not $NoPrompt -and -not $PSBoundParameters.ContainsKey('ManagementPorts') -and -not $PSBoundParameters.ContainsKey('AccessRestriction') -and -not $PSBoundParameters.ContainsKey('FirewallPorts'))
    $promptWillFire = ($promptEligible -and (Test-ConsoleInteractive))
    $promptSetManagementPorts = $false

    # ---- read-only resolution: selection, LGPO ----
    if (-not $State.Context.OS) { throw 'Local hardening needs detected OS facts; OS detection failed.' }
    $selectArgs = @{ OsFacts = $State.Context.OS; OptIn = $OptIn; SkipSection = $SkipSection; SkipChannel = $SkipChannel; AccessRestriction = @($AccessRestriction) }
    if ($CatalogPath) { $selectArgs.CatalogPath = $CatalogPath }
    if ($NoPrompt) { $selectArgs.NoPrompt = $true }
    if ($AllowFixtureSections) { $selectArgs.AllowFixtureSections = $true }
    $selection = Select-LocalSection @selectArgs
    # ---- what will actually mutate (skips apply to policy and direct mechanisms alike) ----
    $firewallSkipped = [bool]($SkipFirewall -or ($SkipChannel -ccontains 'Firewall'))
    $policyChannels = @(@('RegistryPolicy', 'SecurityTemplate') | Where-Object { $SkipChannel -cnotcontains $_ })
    $policyEntries = @(@($selection.Selected) | ForEach-Object { @($_.Entries) } | Where-Object { $_ -and ($policyChannels -ccontains [string]$_.Channel) })
    $policyWillRun = ($policyEntries.Count -gt 0)
    $mutating = @()
    if (-not $SkipPasswordChange) { $mutating += 'passwords/accounts' }
    if (-not $SkipAdminUserRemoval) { $mutating += 'admin cleanup' }
    if (-not $SkipVss) { $mutating += 'vss' }
    if (-not $firewallSkipped) { $mutating += 'firewall' }
    if ($policyWillRun) { $mutating += 'policy' }
    if (-not $SkipSplunk) { $mutating += 'splunk' }
    $needBackup = ($mutating.Count -gt 0)
    $skippedNote = @()
    if ($SkipSection) { $skippedNote += "sections: $((@($SkipSection) | Where-Object { $_ }) -join ',')" }
    if ($SkipChannel) { $skippedNote += "channels: $((@($SkipChannel) | Where-Object { $_ }) -join ',')" }
    if ($skippedNote.Count -gt 0) { Write-Status -Level Skip "Skipped by operator - $($skippedNote -join '; ')" -State $State }

    $lgpo = $null
    if ($needBackup -or $policyWillRun) {
        $lgpoArgs = @{}
        if ($LgpoPath) { $lgpoArgs.LGPOPath = $LgpoPath }
        $lgpo = Install-LGPO @lgpoArgs
    }

    # ---- mandatory one-shot capture (whenever anything will mutate), outside the swallowing operation wrapper ----
    $capture = $null
    if ($needBackup) {
        if (-not $BackupPath) {
            $logDir = if ($State.LogFile) { Split-Path -Parent $State.LogFile } else { $script:DefaultLogPath }
            $BackupPath = Join-Path $logDir 'LocalBackup'
        }
        Write-Banner 'Local pre-run backup' -Style Inline -Log -State $State
        $backupArgs = @{ Selection = $selection; BackupRoot = $BackupPath }
        if ($PolicyPath) { $backupArgs.PolicyRoot = $PolicyPath }
        try {
            $capture = New-LocalHardeningBackup @backupArgs
        } catch {
            Write-Status -Level Error "Pre-run backup failed; no hardening step was run: $($_.Exception.Message)" -State $State
            Flush-HardeningLog -State $State
            throw
        }
        Write-Status "Pre-run backup: $($capture.Path)" -State $State
    } else {
        Write-Status -Level Skip 'Pre-run backup skipped: every mutating step and channel is skipped, so nothing will change.' -State $State
    }

    # ---- shared steps (single implementations) ----
    if ($SkipPasswordChange) {
        Write-Status -Level Skip 'Administrator password change, Zulu rotation, and CCDC account creation skipped (-SkipPasswordChange)' -State $State
    } else {
        Set-AdministratorPassword -SaltPhrase $SaltPhrase -State $State -StepLabel 'Local 1/9'
    }
    # Admin cleanup deliberately runs BEFORE the CCDC users are created (Local 9/9): on a first run ccdcuser1 does not
    # exist yet, so Remove-AdminUsers' exemption of 'Administrator' and 'ccdcuser1' only matters on a RE-RUN, where it
    # keeps the previous run's ccdcuser1 from being stripped out of Administrators.
    if ($SkipAdminUserRemoval) {
        Write-Status -Level Skip 'Administrator-group membership cleanup skipped (-SkipAdminUserRemoval)' -State $State
    } else {
        Remove-AdminUsers -State $State -StepLabel 'Local 2/9'
    }
    if (-not $SkipPasswordChange) { Set-ZuluPassword -SaltPhrase $SaltPhrase -State $State -StepLabel 'Local 3/9' }
    if ($SkipVss) {
        Write-Status -Level Skip 'VSS snapshot skipped (-SkipVss)' -State $State
    } else {
        Write-Banner 'Pre-hardening VSS snapshot' -Style Inline -Log -State $State
        $null = New-HardeningVssSnapshot -State $State
    }

    # ---- one profile + remote-access prompt (031a, task 057), asked at the firewall step ----
    # Remote access is no longer a separate question: SSH, RDP and WinRM are entries in the single
    # firewall-profile list (Read-FirewallProfileChoice). The choice is expressed with the existing
    # -ManagementPorts parameter for the firewall allows. A channel not chosen only loses its
    # firewall allow; RDP, WinRM and sshd themselves are never touched. The chosen profiles are
    # handed to Set-FirewallConfiguration; the additional-ports question follows at the firewall step.
    $promptProfiles = $null
    $promptIncludeOptional = $false
    if ($promptEligible -and -not $promptWillFire) {
        Write-Status -Level Skip 'Remote-access prompt skipped (no interactive console); no remote-access port stays open unless -ManagementPorts names it (22 = SSH, 3389 = RDP, 5985/5986 = WinRM).' -State $State
    }
    if ($promptWillFire) {
        Write-Banner 'Local 4/9 - firewall profiles and remote access' -Style Inline -Log -State $State
        try {
            Write-FirewallBaselineNotice -State $State -SplunkAddress $SplunkAddress
            $answer = Read-FirewallProfileChoice -State $State -IncludeOptionalPorts:$IncludeOptionalPorts
            $promptProfiles = @($answer.Profiles)
            $promptIncludeOptional = [bool]$answer.IncludeOptional
            $remoteAccess = @($answer.RemoteAccess)
            $newPorts = @(Get-FirewallRemoteProfilePort -Profile $remoteAccess)
            if ($newPorts.Count -gt 0) {
                $ManagementPorts = $newPorts
                $promptSetManagementPorts = $true
            }
            $keptPorts = @(@($ManagementPorts) | Sort-Object -Unique)
            $chosenText = if ($remoteAccess.Count -gt 0) { $remoteAccess -join ', ' } else { 'none' }
            Write-Status "Remote access chosen: $chosenText; firewall keeps $(if ($keptPorts.Count -gt 0) { 'TCP ' + ($keptPorts -join ', ') } else { 'no remote-access port' })" -State $State
        } catch {
            Write-Status -Level Warning "Firewall profile / remote-access prompt failed ($($_.Exception.Message)); failing closed: ALL remote access (SSH 22, RDP 3389, WinRM 5985/5986) is being closed. Re-run and choose a channel, or pass -ManagementPorts, to keep one open." -State $State
            $ManagementPorts = @(); $promptSetManagementPorts = $true; $promptProfiles = $null
        }
    }

    # ---- firewall: the chosen remote-access ports (22, 3389, 5985/5986) kept ----
    if ($firewallSkipped) {
        Write-Status -Level Skip 'Firewall configuration skipped (-SkipFirewall or -SkipChannel Firewall)' -State $State
    } else {
        # The additional-ports question lives here, with the profile question: Set-FirewallConfiguration never prompts.
        if (-not $NoPrompt) {
            try {
                $typedPorts = Read-Choice -Title 'Additional Ports' -Prompt 'Any additional ports to open' -Options @() -State $State `
                    -Multiple -AllowCustom -AllowEmpty -Hint 'enter port numbers separated by commas' `
                    -ValidateCustom { param($value) (ConvertTo-PortList -Ports $value)[0] }
                $extraPorts = @(@($extraPorts) + @($typedPorts | Where-Object { $null -ne $_ }))
            } catch {
                Write-Status -Level Warning 'Cannot ask for extra ports in this session; using the ports given by parameter only (pass -NoPrompt to skip the question)' -State $State
            }
        }
        # -ManagementPorts is passed only when the operator set it (explicitly, or through the
        # prompt): otherwise Set-FirewallConfiguration keeps its own default (none: nothing remote stays open).
        $firewallArgs = @{
            State           = $State
            StepLabel       = 'Local 4/9'
        }
        if ($PSBoundParameters.ContainsKey('ManagementPorts') -or $promptSetManagementPorts) { $firewallArgs.ManagementPorts = $ManagementPorts }
        if ($OutboundPorts) { $firewallArgs.OutboundPorts = $OutboundPorts }
        if ($PSBoundParameters.ContainsKey('FirewallProfiles')) { $firewallArgs.FirewallProfiles = $profileNames }
        # The profile answer given at the combined prompt is handed on.
        if ($null -ne $promptProfiles) { $firewallArgs.FirewallProfiles = @($promptProfiles) }
        if ($IncludeOptionalPorts -or $promptIncludeOptional) { $firewallArgs.IncludeOptionalPorts = $true }
        if (-not $SkipSplunk -and $SplunkIP) { $firewallArgs.SplunkAddress = ($SplunkIP -replace ':\d+$', '') }
        $firewallArgs.AdditionalPorts = @(@($ports) + @($extraPorts))
        Set-FirewallConfiguration @firewallArgs
        # Invoke-HardeningOperation swallows the step's exception and records a Failed result: stop on it, so a failed
        # firewall step (write error, domain GPO forbidding local rules) never carries on to the bulk import.
        if (@($State.Results | Where-Object { $_.Operation -eq 'Configure Firewall' -and $_.Status -eq 'Failed' }).Count -gt 0) {
            Write-Status -Level Error 'Firewall step failed: stopping before the bulk policy import. Nothing after the firewall step was run.' -State $State
            Flush-HardeningLog -State $State
            throw 'Local hardening stopped: the firewall step failed. The bulk policy import was not run.'
        }
    }

    # ---- bulk policy import ----
    $channels = $policyChannels
    $importHolder = @{ Result = $null }
    if (-not $policyWillRun) {
        Write-Status -Level Skip 'No local policy entries selected (sections, channels or OS support); bulk import skipped' -State $State
    } else {
        Invoke-HardeningOperation -State $State -StepLabel 'Local 5/9' -OperationName 'Import Local Policy' -ScriptBlock {
            $importArgs = @{ Selection = $selection; Capture = $capture; LgpoPath = $lgpo; Channel = $channels }
            $logImport = {
                param($Records)
                foreach ($r in @($Records)) {
                    $out = ("$($r.StdOut) $($r.StdErr)").Trim()
                    if ($out.Length -gt 2000) { $out = $out.Substring(0, 2000) + '...' }
                    Write-Status "Import: $($r.Label) args [$(@($r.Arguments) -join ' ')] ExitCode $($r.ExitCode) Status $($r.Status)$(if ($out) { " Output: $out" })" -State $State
                }
            }
            try {
                $imp = Import-LocalPolicy @importArgs
            } catch {
                # A later command (e.g. the gpupdate refresh) can fail after /t and /s already ran: keep and log those records.
                $partial = @($_.Exception.Data['LocalImportResults'] | Where-Object { $null -ne $_ })
                if ($partial.Count -gt 0) {
                    $importHolder.Result = [pscustomobject]@{ Imported = @($partial | Where-Object { $_.Channel -ne 'Refresh' -and $_.Status -eq 'Succeeded' }).Count; Refreshed = $false; Results = $partial; CapturePath = [string]$capture.Path }
                    & $logImport $partial
                }
                throw
            }
            $importHolder.Result = $imp
            & $logImport $imp.Results
        }
    }

    # Best-effort Defender enable, attempted after the bulk import (which applies the default-on DefenderBaseline
    # section). Enable-Defender defaults to -Mode Audit and stands down when another AV is
    # active; a skip or failure is logged and never stops the run.
    try {
        $State.NextStepLabel = 'Local 6/9'
        Enable-Defender -State $State
    } catch {
        Write-Status -Level Warning "Enable-Defender did not complete ($($_.Exception.Message)); continuing." -State $State
    }

    # Remote Registry stop and Telnet client removal (task 059): the two always-on parts of the old
    # Remove-RemoteManagement step. Failure is reported and the run continues. The Remote Registry part follows the
    # CommonBaseline section (that section carries the Start=4 catalog entry); SSH, RDP and WinRM are untouched.
    try {
        Disable-LegacyRemoteTools -SkipRemoteRegistry:(@($selection.SelectedIds) -notcontains 'CommonBaseline') -State $State -StepLabel 'Local 7/9'
    } catch {
        Write-Status -Level Warning "Disable-LegacyRemoteTools did not complete ($($_.Exception.Message)); continuing." -State $State
    }

    if ($SkipSplunk) {
        Write-Status -Level Skip 'Splunk configuration skipped (-SkipSplunk)' -State $State
    } else {
        if ([string]::IsNullOrEmpty($SplunkIP)) {
            try { $SplunkIP = Read-HostAddress -Prompt 'Splunk server IP' -State $State }
            catch {
                $SplunkIP = $null
                Write-Status -Level Warning "Splunk address prompt failed ($($_.Exception.Message)); Splunk step skipped, everything else continues." -State $State
            }
        }
        if ([string]::IsNullOrEmpty($SplunkIP)) {
            Write-Status -Level Skip 'Splunk configuration skipped (no address)' -State $State
        } else {
            Install-Splunk -IP $SplunkIP -State $State -StepLabel 'Local 8/9'
        }
    }
    if (-not $SkipPasswordChange) { Create-CCDCUsers -SaltPhrase $SaltPhrase -State $State -StepLabel 'Local 9/9' }

    if ($capture) {
        Write-Status -Level Warning "No automatic restore exists. Pre-run backup: $($capture.Path) (see Restore-LocalHardeningSection)." -State $State
    } else {
        Write-Status -Level Warning 'No automatic restore exists and no pre-run backup was taken (nothing was changed).' -State $State
    }
    Complete-HardeningRun -State $State -Title 'Local Hardening Completed'
    $summary = Get-HardeningSummarySnapshot -State $State

    return [pscustomobject]@{
        SelectedSections = [string[]]@($selection.SelectedIds)
        BackupPath       = $(if ($capture) { [string]$capture.Path } else { $null })
        Import           = $importHolder.Result
        Summary          = $summary
    }
}
