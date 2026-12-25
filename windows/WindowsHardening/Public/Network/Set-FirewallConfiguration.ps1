#Requires -Version 5.1

<#
.SYNOPSIS
    Configures Windows Firewall: default inbound Block plus Allow rules for chosen ports.

.DESCRIPTION
    Writes the CCDC firewall to the LOCAL GROUP POLICY store (-PolicyStore localhost), mirroring the
    domain baseline: every profile enabled, inbound and outbound Block, local firewall and IPsec rules
    ignored (AllowLocalFirewallRules and AllowLocalIPsecRules False), dropped-packet logging. There is no
    "Deny All" rule and no rule priority: Windows Firewall has no priorities. Inbound traffic is allowed
    only when an enabled Allow rule matches it, and an enabled Block rule that matches always wins.

    The module is always run fresh: nothing is backed up, rolled back or cleaned up here. Never prompts;
    Invoke-LocalHardening is the only place that asks questions. Domain-vs-Local branching is driven by
    $State.Context.OS.IsDomainController (the AD baseline is allowed on a domain controller).

.NOTES
    Remote access (SSH 22, RDP 3389, WinRM 5985/5986) is chosen with -ManagementPorts or as ordinary
    profiles; none is forced open. Because outbound is Block, explicit CCDC-Allow-Out-* rules are written:
    DNS, DHCP, NTP, HTTP, HTTPS and ICMPv4 echo always; Kerberos, kpasswd, LDAP, LDAPS, SMB, Global Catalog
    and RPC (135 and 49152-65535, scoped to the discovered domain controllers, open to any address if they
    cannot be found) on a domain-joined machine. No outbound WinRM. IPv6 is contained with six CCDC-IPv6-*
    rules (block protocol 41 and Teredo UDP 3544 outbound; block routable IPv6 in and out, scoped to exclude
    ::, ::1, fe80::/10 and ff02::/16 because Block beats Allow; allow ICMPv6 types 1-4 and 133-137 on
    link-local; no loopback rule: Windows Firewall does not filter loopback). DHCPv6 stays blocked by the
    Block default. A domain GPO that sets AllowLocalFirewallRules False stops this (edit the domain GPO).

.PARAMETER AdditionalPorts
    Extra inbound TCP ports to allow, each as CCDC-Allow-TCP-<port> - e.g. a database or web port the box
    is known to need.

.PARAMETER OutboundPorts
    Extra outbound TCP ports to allow (for example 9997 for a Splunk forwarder), each as its own
    CCDC-Allow-Out-TCP-<port> rule.

.PARAMETER SplunkAddress
    Splunk server address. Adds CCDC-Allow-Out-Splunk-9997 and -8000, scoped to it when it is an IPv4
    address (open to any address otherwise).

.PARAMETER FirewallProfiles
    Service profiles to allow inbound (names from Data/FirewallProfiles.psd1: Web, Mail, DNS, FTP, SMB, MSSQL,
    MySQL, PostgreSQL, SNMP, Ping). Each port gets its own CCDC-Allow-<Profile>-<Proto>-<port> rule; the
    profile's outbound entries (mail 25, FTP active 20) get CCDC-Allow-Out-<Profile>-... rules. The baseline
    (DNS, DHCP, NTP, web, ICMP echo, AD set when domain joined, Splunk with an address) is always allowed.

.PARAMETER IncludeOptionalPorts
    Also allow the profiles' optional entries (SQL Browser UDP 1434, MySQL X 33060, SNMP traps out 162).

.PARAMETER ManagementPorts
    The remote-access ports to keep open. Another way of choosing the SSH (22), RDP (3389) and WinRM
    (5985/5986) profiles, which are written like any profile. Defaults to none (nothing remote stays open:
    a session over a closed channel is cut off). Pass 22,3389,5985,5986 to keep all of them.
#>
function Set-FirewallConfiguration {
    [CmdletBinding()]
    param(
        [int[]]$AdditionalPorts,
        [int[]]$OutboundPorts,
        [string]$SplunkAddress,
        [int[]]$ManagementPorts = @(),
        [string[]]$FirewallProfiles,
        [switch]$IncludeOptionalPorts,
        [object]$State = $null,
        [string]$StepLabel
    )
    if (-not $State) { $State = Resolve-HardeningState -State $State }

    # A throw is recorded by Invoke-HardeningOperation as a Failed result; Invoke-LocalHardening reads that and stops.
    Invoke-HardeningOperation -State $State -StepLabel $StepLabel -OperationName "Configure Firewall" -ScriptBlock {
        $isDC = [bool]$State.Context.OS.IsDomainController
        $profilesChosen = @(Resolve-FirewallProfileName -Name $FirewallProfiles)
        # -ManagementPorts is just another way of choosing the remote-management profiles (SSH/RDP/WinRM).
        $profilesChosen = @(@($profilesChosen) + @(ConvertTo-FirewallRemoteProfileName -Port @($ManagementPorts)) | Where-Object { $_ } | Select-Object -Unique)
        if ($profilesChosen.Count -gt 0) {
            Write-Status "Firewall profiles: $($profilesChosen -join ', ')$(if ($IncludeOptionalPorts) { ' (with optional extras)' })" -LogMessage "Firewall profiles: $($profilesChosen -join ', '); optional=$([bool]$IncludeOptionalPorts)" -State $State
        }

        # Validates, de-duplicates, drops blanks
        $portsToAllow = @((ConvertTo-PortList -Ports (@($AdditionalPorts | Where-Object { $null -ne $_ } | ForEach-Object { "$_" }))) | Sort-Object -Unique)
        if ($portsToAllow.Count -gt 0) {
            Write-Status "Additional ports: $($portsToAllow -join ', ')" -LogMessage "Additional firewall ports: $($portsToAllow -join ', ')" -State $State
        }

        $guardPorts = @(Get-FirewallRemoteProfilePort -Profile $profilesChosen)
        $os = $State.Context.OS
        $joined = [bool]($os -and $os.PSObject.Properties['IsDomainJoined'] -and $os.IsDomainJoined)
        $domainName = if ($joined -and $os.PSObject.Properties['Domain']) { [string]$os.Domain } else { '' }
        if ($guardPorts.Count -eq 0) { Write-Status -Level Warning 'No remote-access port (SSH 22, RDP 3389, WinRM 5985/5986) was chosen: none stays open, so anyone connected remotely loses access when the firewall is restricted' -State $State }
        $policy = Invoke-FirewallPolicyConfiguration -OtherPorts @($portsToAllow) -OutboundPorts @($OutboundPorts | Where-Object { $null -ne $_ }) -SplunkAddress $SplunkAddress `
            -DomainJoined $joined -IsDC $isDC -Domain $domainName -Profiles $profilesChosen -IncludeOptional:$IncludeOptionalPorts -State $State
        Write-Status -Level Success "Firewall policy written to the local policy store: $($policy.Rules.Count) rule(s); inbound ports kept: $((@($guardPorts) + @($portsToAllow) | Sort-Object -Unique) -join ', ')$(if ($profilesChosen.Count -gt 0) { '; profiles: ' + ($profilesChosen -join ', ') }); outbound Block with explicit allows; local rules ignored" -State $State
        Write-Status -Level Success "Firewall configured successfully" -LogMessage "Firewall configuration completed" -State $State
    }
}
