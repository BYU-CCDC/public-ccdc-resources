#Requires -Version 5.1

function Invoke-WindowsHardening {
    <#
    .SYNOPSIS
        Role dispatcher: hardens a domain controller or a local (non-DC) machine.
    .DESCRIPTION
        Run this on every machine. It detects the role from ProductType and DomainRole
        (Resolve-HardeningRole) and calls one entry point with one shared run state:

          Domain controller -> Invoke-DomainHardening (GPO import and linking)
          Anything else     -> Invoke-LocalHardening  (bulk-imported local policy)

        Role detection fails closed: missing, non-numeric or contradictory facts stop the run
        before anything starts. -Role Domain or -Role Local overrides detection only when the
        machine agrees; Local on a domain controller is always refused. Parameters that only
        make sense for the other role are rejected when explicitly supplied, never ignored.
        All validation happens before the run starts, and the target prints the single
        completion summary.

        The legacy 13-step local sequence that used to live here is gone. There is no restore of a
        whole run; Invoke-LocalHardening takes a one-shot pre-run backup (see its help and
        Restore-LocalHardeningSection).
    .PARAMETER Role
        Auto (default) detects the role. Domain or Local asserts it; a mismatch throws.
    .PARAMETER SkipPasswordChange
        Both roles. Skip the Administrator password change, Zulu rotation and CCDC accounts. Alias: -sp.
    .PARAMETER SkipAdminUserRemoval
        Both roles. Skip administrator-group membership cleanup.
    .PARAMETER SaltPhrase
        Both roles. Salt phrase for generated passwords. Alias: -s.
    .PARAMETER NoPrompt
        Both roles. Do not prompt.
    .PARAMETER SplunkIP
        Both roles. Splunk server address.
    .PARAMETER SkipSplunk
        Both roles. Skip the Splunk installation step.
    .PARAMETER LogPath
        Both roles. Path for log files.
    .PARAMETER State
        Existing run state to thread through (default: a fresh state for this run).
    .PARAMETER SkipFirewall
        Local only. Leave the firewall unchanged.
    .PARAMETER FirewallPorts
        Local only. Ports to allow. Alias: -f. On a domain controller use -FirewallPortRulesToAdd.
    .PARAMETER AdditionalPorts
        Local only. Extra ports to allow. Alias: -ap.
    .PARAMETER FirewallProfiles
        Local only. Service profiles to allow inbound: Web, Mail, DNS, FTP, SMB, MSSQL, MySQL, PostgreSQL, SNMP, Ping. Asked at the firewall step when omitted (none with -NoPrompt).
    .PARAMETER IncludeOptionalPorts
        Local only. Also allow the chosen profiles' optional entries (SQL Browser 1434, MySQL X 33060, SNMP traps out 162).
    .PARAMETER ManagementPorts
        Local only. Remote-access ports to keep open: 22 = SSH, 3389 = RDP, 5985/5986 = WinRM (each its own rule).
        Defaults to none (nothing remote stays open); pass e.g. 22,3389,5985,5986 to keep all of them.
    .PARAMETER OutboundPorts
        Local only. Extra outbound TCP ports to allow in policy mode (for example 9997 for Splunk).
    .PARAMETER SkipVss
        Local only. Skip the pre-hardening VSS snapshot.
    .PARAMETER OptIn
        Local only. Opt-in catalog sections to apply.
    .PARAMETER SkipSection
        Local only. Catalog sections to skip.
    .PARAMETER SkipChannel
        Local only. Policy channels to skip (RegistryPolicy, SecurityTemplate, Firewall).
    .PARAMETER AccessRestriction
        Local only. Access channels (RDP, WinRM, SSH) whose restricting sections to apply.
    .PARAMETER BackupPath
        Local only. Parent folder for the one-shot backup.
    .PARAMETER CatalogPath
        Local only. Alternate catalog folder.
    .PARAMETER LgpoPath
        Local only. Operator-supplied LGPO.exe.
    .PARAMETER PolicyPath
        Local only. Machine Registry.pol path override (tests and lab).
    .PARAMETER AllowFixtureSections
        Local only. Include Machinery*Stub fixture sections. Never on a real machine.
    .PARAMETER GpoCachePath
        Domain only. Folder for downloaded packages.
    .PARAMETER GpoBackupPath
        Domain only. Parent folder for the pre-run GPO backup.
    .PARAMETER RoleServers
        Domain only. Hashtable of role name to computer names.
    .PARAMETER SkipSplunkOutbound
        Domain only. Skip the Splunk outbound firewall GPO link.
    .PARAMETER FirewallPortRulesToAdd
        Domain only. Domain firewall port rules to add.
    .PARAMETER FirewallPortRulesToRemove
        Domain only. Domain firewall port rules to remove.
    .EXAMPLE
        Invoke-WindowsHardening -SaltPhrase 'a long passphrase' -SkipSplunk -NoPrompt
        # Detects the role and runs without prompts.
    .EXAMPLE
        Invoke-WindowsHardening -Role Local -OptIn StrictAuth -SplunkIP 192.0.2.20 -NoPrompt
    .EXAMPLE
        Invoke-WindowsHardening -SkipFirewall -SkipSection SmbAccess -SkipPasswordChange
    #>
    [CmdletBinding()]
    param(
        [ValidateSet('Auto', 'Domain', 'Local')][string]$Role = 'Auto',

        # ---- shared by both roles ----
        [Alias('sp')][switch]$SkipPasswordChange,
        [switch]$SkipAdminUserRemoval,
        [Alias('s')][string]$SaltPhrase,
        [switch]$NoPrompt,
        [string]$SplunkIP,
        [switch]$SkipSplunk,
        [string]$LogPath,
        [object]$State = $null,

        # ---- local only ----
        [switch]$SkipFirewall,
        [Alias('f')][string[]]$FirewallPorts,
        [Alias('ap')][string[]]$AdditionalPorts,
        [string[]]$FirewallProfiles,
        [switch]$IncludeOptionalPorts,
        [int[]]$ManagementPorts = @(),
        [int[]]$OutboundPorts,
        [switch]$SkipVss,
        [string[]]$OptIn,
        [string[]]$SkipSection,
        [string[]]$SkipChannel,
        [string[]]$AccessRestriction,
        [string]$BackupPath,
        [string]$CatalogPath,
        [string]$LgpoPath,
        [string]$PolicyPath,
        [switch]$AllowFixtureSections,

        # ---- domain only ----
        [string]$GpoCachePath,
        [string]$GpoBackupPath,
        [hashtable]$RoleServers,
        [switch]$SkipSplunkOutbound,
        [hashtable[]]$FirewallPortRulesToAdd,
        [string[]]$FirewallPortRulesToRemove
    )

    $bound = $PSBoundParameters
    $isSupplied = { param([string]$Name) $bound.ContainsKey($Name) -and -not ($bound[$Name] -is [switch] -and -not $bound[$Name].IsPresent) }

    if (-not $State) { $State = Resolve-HardeningState -State $State }

    # ---- 1. role facts: fail closed before anything starts ----
    $detected = Resolve-HardeningRole -State $State -Role $Role

    # Populate OS/role facts on the shared state: the domain entry point guards on
    # State.Context.OS.IsDomainController before it starts, so it must exist and agree.
    if (-not $State.Context.OS) {
        try { $null = Get-OperatingSystemInfo -State $State } catch { Write-Verbose "OS fact refresh failed: $($_.Exception.Message)" }
    }
    $os = $State.Context.OS
    if (-not $os) {
        throw "Hardening role $detected resolved, but OS facts are unavailable on the run state; refusing to start without them."
    }
    $wantDc = ($detected -eq 'Domain')
    if ($os.PSObject.Properties['IsDomainController']) {
        if ([bool]$os.IsDomainController -ne $wantDc) {
            throw "Hardening role facts contradict each other: ProductType/DomainRole say $detected but IsDomainController=$($os.IsDomainController). Refusing to guess."
        }
    } else {
        $os | Add-Member -MemberType NoteProperty -Name IsDomainController -Value $wantDc
    }

    # ---- 2. arguments: reject what the resolved role cannot honor ----
    $target = if ($detected -eq 'Domain') { 'Invoke-DomainHardening' } else { 'Invoke-LocalHardening' }
    $targetParams = (Get-Command -Name $target -CommandType Function).Parameters
    $dispatcherOnly = @('Role')
    $forward = @{}
    $rejected = @()
    foreach ($name in @($bound.Keys)) {
        if ($name -in $dispatcherOnly -or $name -eq 'State') { continue }
        if (-not (& $isSupplied $name)) { continue }
        if ($targetParams.ContainsKey($name)) { $forward[$name] = $bound[$name] } else { $rejected += "-$name" }
    }
    if ($rejected.Count -gt 0) {
        throw "Role $detected does not accept: $($rejected -join ', '). Remove them or run on a machine of the other role (-Role is only an assertion, it cannot change what this machine is)."
    }
    $forward.State = $State

    # ---- 3. dispatch once; the target owns Start/Complete-HardeningRun ----
    if ($detected -eq 'Domain') {
        Invoke-DomainHardening @forward
    } else {
        Invoke-LocalHardening @forward
    }
}
