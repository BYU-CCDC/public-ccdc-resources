#Requires -Version 5.1

# FirewallPolicy.ps1 - Local firewall policy rule builders (not exported) behind Set-FirewallConfiguration.

# Local-path helpers (not exported; see Set-FirewallConfiguration).

# ---------------------------------------------------------------------------------------------
# The CCDC rules and profile settings are written to the LOCAL
# GROUP POLICY store (-PolicyStore localhost), the same HKLM\SOFTWARE\Policies\Microsoft\WindowsFirewall
# shape a domain GPO uses. Local (persistent-store) rules are then ignored (AllowLocalFirewallRules
# False) instead of being disabled one by one. Not exported; see Set-FirewallConfiguration.
# ---------------------------------------------------------------------------------------------

$script:FirewallPolicyStore = 'localhost'
$script:FirewallPolicyProfiles = @('Domain', 'Private', 'Public')

# Creates one CCDC rule in the Local GPO store.
function Set-FirewallPolicyRule {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][string]$Name,
        [string]$DisplayName,
        [ValidateSet('Inbound', 'Outbound')][string]$Direction = 'Inbound',
        [Parameter(Mandatory = $true)][string]$Protocol,
        [string[]]$LocalPort,
        [string[]]$RemotePort,
        [string[]]$RemoteAddress = @('Any'),
        [string[]]$IcmpType,
        [ValidateSet('Allow', 'Block')][string]$Action = 'Allow'
    )
    if (-not $DisplayName) { $DisplayName = $Name }
    $params = @{ PolicyStore = $script:FirewallPolicyStore; Direction = $Direction; Action = $Action; Enabled = 'True'; Profile = 'Any'; Protocol = $Protocol; RemoteAddress = @($RemoteAddress); Description = 'CCDC local hardening (local policy)' }
    if ($LocalPort -and $LocalPort.Count -gt 0) { $params.LocalPort = @($LocalPort) }
    if ($RemotePort -and $RemotePort.Count -gt 0) { $params.RemotePort = @($RemotePort) }
    if ($IcmpType) { $params.IcmpType = @($IcmpType) }
    New-NetFirewallRule -Name $Name -DisplayName $DisplayName @params -ErrorAction Stop | Out-Null
}

# Domain controller IPv4 addresses for scoping the RPC rules: DNS SRV first, the logon server as
# fallback. Returns an empty array when nothing can be resolved (the caller then fails open).
function Get-FirewallDomainControllerAddress {
    [CmdletBinding()]
    param([string]$Domain)
    $addresses = New-Object 'System.Collections.Generic.List[string]'
    $hosts = @()
    try {
        if ($Domain) {
            $hosts = @(Resolve-DnsName -Name "_ldap._tcp.dc._msdcs.$Domain" -Type SRV -ErrorAction Stop | Where-Object { $_.NameTarget } | ForEach-Object { [string]$_.NameTarget })
        }
    } catch { $hosts = @() }
    if ($hosts.Count -eq 0 -and $env:LOGONSERVER) { $hosts = @(([string]$env:LOGONSERVER).TrimStart('\')) }
    foreach ($h in ($hosts | Where-Object { $_ } | Select-Object -Unique)) {
        try {
            foreach ($rec in @(Resolve-DnsName -Name $h -Type A -ErrorAction Stop)) {
                $ip = [string]$rec.IPAddress
                if ($ip -match '^\d{1,3}(\.\d{1,3}){3}$' -and -not $addresses.Contains($ip)) { $addresses.Add($ip) }
            }
        } catch { }
    }
    return $addresses.ToArray()
}

# Rule-name fragment for a catalog entry name ("Web browsing" -> "Webbrowsing").
function ConvertTo-FirewallRuleSlug {
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)][string]$Text)
    return ($Text -replace '[^A-Za-z0-9]', '')
}

# Resolves profile names against the catalog (case-insensitive) to their canonical names; unknown name throws.
function Resolve-FirewallProfileName {
    [CmdletBinding()]
    param([string[]]$Name)
    $valid = @(Get-FirewallProfileNames)
    $out = New-Object 'System.Collections.Generic.List[string]'
    foreach ($n in @($Name | Where-Object { $_ -and "$_".Trim() })) {
        $hit = @($valid | Where-Object { $_ -ieq "$n".Trim() })
        if ($hit.Count -eq 0) { throw "Unknown firewall profile '$n'. Valid profiles: $($valid -join ', ')" }
        if (-not $out.Contains($hit[0])) { $out.Add($hit[0]) }
    }
    return $out.ToArray()
}

# Read-Choice options for the profile prompt, straight from the catalog: Key = number, Value = profile name.
function Get-FirewallProfileOptions {
    [CmdletBinding()]
    param()
    $i = 0
    foreach ($info in @(Get-FirewallProfileInfo)) {
        $i++
        $rows = @(Get-FirewallProfilePorts -Name $info.Name -Direction Inbound)
        $ports = @($rows | ForEach-Object { "$($_.Protocol) $(($_.Ports -join ','))".Trim() }) -join '; '
        @{ Key = "$i"; Label = ("{0,-12} {1} ({2})" -f $info.Name, $info.Label, $ports); Value = $info.Name; Default = $false }
    }
}

# "Always allowed (baseline, not asked)" line shown ahead of the profile question.
function Write-FirewallBaselineNotice {
    [CmdletBinding()]
    param([object]$State = $null, [string]$SplunkAddress = '')
    $joinedNow = [bool]($State.Context.OS -and $State.Context.OS.PSObject.Properties['IsDomainJoined'] -and $State.Context.OS.IsDomainJoined)
    $baseScopes = @('All'); if ($joinedNow) { $baseScopes += 'DomainJoined' }; if ($SplunkAddress) { $baseScopes += 'Splunk' }
    $baseText = @(Get-FirewallBaselinePorts -Scope $baseScopes | Group-Object Direction | ForEach-Object { "$($_.Name.ToLower()): " + ((@($_.Group | ForEach-Object { $_.Name } | Select-Object -Unique)) -join ', ') }) -join ' | '
    Write-Status "Always allowed (baseline, not asked): $baseText" -State $State
}

# The one profile question (task 057): service profiles and remote management (SSH, RDP, WinRM) are ordinary
# entries of ONE multi-select list (all from the catalog, none pre-selected, Enter = none = fail closed).
# Prints the heads-up that the additional-ports question follows. Returns Profiles (remote ones included),
# RemoteAccess (the chosen profiles flagged Remote, for the lockout safety) and IncludeOptional.
function Read-FirewallProfileChoice {
    [CmdletBinding()]
    param(
        [object]$State = $null,
        [switch]$IncludeOptionalPorts
    )
    $options = @(Get-FirewallProfileOptions)
    $includeOptional = [bool]$IncludeOptionalPorts
    while ($true) {
        Write-Host 'Next you will be asked whether to open any additional ports.' -ForegroundColor Cyan
        Write-Host 'WARNING: remote access (SSH, RDP, WinRM) you do not choose is closed. If you are connected over one of them now, closing it disconnects you and you may not be able to get back in.' -ForegroundColor Yellow
        $picked = Read-Choice -Title 'Firewall Profiles' -Prompt 'Service profiles and remote access to allow (Enter = none)' -Options $options -State $State -Multiple -AllowEmpty -AllowQuit
        if ($null -eq $picked) { throw [System.OperationCanceledException]::new('Firewall configuration cancelled by user') }
        $profileKeys = @(@($picked) | Where-Object { $_ })
        $profiles = if ($profileKeys.Count -gt 0) { @(Resolve-FirewallProfileName -Name $profileKeys) } else { @() }
        Write-Banner 'Selected' -Style Inline -State $State
        if ($profiles.Count -gt 0) { Write-Host ($profiles -join ', ') } else { Write-Host '(none - baseline only; no remote access stays open)' }
        if ((Read-YesNo -Message 'Is this correct (y/n)? ' -State $State) -ne 'y') { continue }
        $optInfo = if ($profiles.Count -gt 0) { @(Get-FirewallProfilePorts -Name $profiles -IncludeOptional | Where-Object { $_.Optional }) } else { @() }
        if ($profiles.Count -gt 0 -and $optInfo.Count -gt 0 -and -not $includeOptional) {
            $optText = ($optInfo | ForEach-Object { "$($_.Name) $($_.Protocol) $($_.Ports -join ',') ($($_.Direction.ToLower()))" }) -join '; '
            if ((Read-YesNo -Message "Also allow the optional extras: $optText (y/n)? " -State $State) -eq 'y') { $includeOptional = $true }
        }
        return [pscustomobject]@{ Profiles = @($profiles); RemoteAccess = @($profiles | Where-Object { $_ -in @(Get-FirewallRemoteProfileNames) }); IncludeOptional = $includeOptional }
    }
}

# One flat row per port (or range) for the chosen profiles, so each gets its own CCDC-Allow-<Profile>-<Proto>-<port> rule.
function Get-FirewallProfileRuleRows {
    [CmdletBinding()]
    param([string[]]$Profiles = @(), [ValidateSet('Inbound', 'Outbound')][string]$Direction = 'Inbound', [switch]$IncludeOptional)
    if (@($Profiles).Count -eq 0) { return @() }
    $rows = New-Object 'System.Collections.Generic.List[object]'
    foreach ($r in @(Get-FirewallProfilePorts -Name $Profiles -Direction $Direction -IncludeOptional:$IncludeOptional)) {
        if ($r.Protocol -like 'ICMP*') {
            $rows.Add([pscustomobject]@{ Profile = $r.Source; Protocol = $r.Protocol; Port = $null; IcmpType = "$($r.IcmpType)"; Label = $r.Name })
        } else {
            foreach ($port in @($r.Ports)) { $rows.Add([pscustomobject]@{ Profile = $r.Source; Protocol = $r.Protocol; Port = "$port"; IcmpType = $null; Label = $r.Name }) }
        }
    }
    return $rows.ToArray()
}

# Outbound allow set (default outbound is Block), read from the catalog baseline: the All scope always, the
# DomainJoined scope on a domain-joined machine, the Splunk scope when an address is given; plus the outbound
# entries of the chosen profiles. Each entry is its own named rule. No outbound WinRM; IPv6 rules come from Get-FirewallIpv6Rules.
function Get-FirewallPolicyOutboundRules {
    [CmdletBinding()]
    param([bool]$DomainJoined, [string[]]$RpcAddress = @(), [int[]]$ExtraPorts = @(), [string]$SplunkAddress, [string[]]$Profiles = @(), [switch]$IncludeOptional)
    $rules = New-Object 'System.Collections.Generic.List[object]'
    $any = @('Any')
    $scopes = @('All'); if ($DomainJoined) { $scopes += 'DomainJoined' }; if ($SplunkAddress) { $scopes += 'Splunk' }
    foreach ($e in @(Get-FirewallBaselinePorts -Scope $scopes -Direction Outbound)) {
        $addr = $any
        if ($e.Scope -eq 'DomainJoined' -and $e.Name -like 'RPC*' -and $RpcAddress.Count -gt 0) { $addr = @($RpcAddress) }
        if ($e.Scope -eq 'Splunk' -and $SplunkAddress -match '^\d{1,3}(\.\d{1,3}){3}$') { $addr = @($SplunkAddress) }
        $slug = ConvertTo-FirewallRuleSlug -Text $e.Name
        if ($e.Protocol -like 'ICMP*') {
            $rules.Add([pscustomobject]@{ Name = "CCDC-Allow-Out-$slug-$($e.Protocol)"; Protocol = $e.Protocol; RemotePort = @(); LocalPort = @(); RemoteAddress = $addr; IcmpType = "$($e.IcmpType)" })
        } else {
            $rules.Add([pscustomobject]@{ Name = "CCDC-Allow-Out-$slug-$($e.Protocol)-$(@($e.Ports) -join '_')"; Protocol = $e.Protocol; RemotePort = @($e.Ports); LocalPort = @(); RemoteAddress = $addr; IcmpType = $null })
        }
    }
    foreach ($r in @(Get-FirewallProfileRuleRows -Profiles $Profiles -Direction Outbound -IncludeOptional:$IncludeOptional)) {
        $nm = if ($r.Protocol -like 'ICMP*') { "CCDC-Allow-Out-$($r.Profile)-$($r.Protocol)" } else { "CCDC-Allow-Out-$($r.Profile)-$($r.Protocol)-$($r.Port)" }
        $rules.Add([pscustomobject]@{ Name = $nm; Protocol = $r.Protocol; RemotePort = @(if ($r.Port) { $r.Port }); LocalPort = @(); RemoteAddress = $any; IcmpType = $r.IcmpType })
    }
    foreach ($p in @($ExtraPorts | Where-Object { $_ -gt 0 } | Sort-Object -Unique)) {
        $rules.Add([pscustomobject]@{ Name = "CCDC-Allow-Out-TCP-$p"; Protocol = 'TCP'; RemotePort = @("$p"); LocalPort = @(); RemoteAddress = $any; IcmpType = $null })
    }
    return $rules.ToArray()
}

# Inbound rule specs. SSH, RDP and WinRM are ordinary profiles (CCDC-Allow-SSH-TCP-22 ...); the catalog's inbound baseline gets CCDC-Allow-In-<Name>-<Proto>-<port>; each chosen
# profile port gets CCDC-Allow-<Profile>-<Proto>-<port> ("Allow TCP 80 (Web)"); any other typed port gets
# CCDC-Allow-TCP-<port> displayed as "Allow TCP <port>". Each spec: Name, DisplayName, Protocol, Ports, IcmpType.
function Get-FirewallPolicyInboundRules {
    [CmdletBinding()]
    param([int[]]$GuardPorts, [int[]]$OtherPorts = @(), [string[]]$Profiles = @(), [switch]$IncludeOptional, [bool]$DomainJoined = $false, [bool]$IsDC = $false, [switch]$IncludeBaseline)
    $specs = New-Object 'System.Collections.Generic.List[object]'
    $mk = { param($n, $d, $proto, $ports, $icmp, $prof) [pscustomobject]@{ Name = $n; DisplayName = $d; Protocol = $proto; Ports = @($ports); IcmpType = $icmp; Profile = $prof } }
    # -GuardPorts (the -ManagementPorts values) just selects the remote-management profiles; they are written below like any profile.
    $all = @($GuardPorts | Where-Object { $null -ne $_ } | Sort-Object -Unique)
    $Profiles = @(@($Profiles) + @(ConvertTo-FirewallRemoteProfileName -Port $all) | Where-Object { $_ } | Select-Object -Unique)
    if ($IncludeBaseline) {
        $scopes = @('All'); if ($IsDC) { $scopes += 'DC' }
        foreach ($e in @(Get-FirewallBaselinePorts -Scope $scopes -Direction Inbound)) {
            $slug = ConvertTo-FirewallRuleSlug -Text $e.Name
            $specs.Add((& $mk "CCDC-Allow-In-$slug-$($e.Protocol)-$(@($e.Ports) -join '_')" "Allow $($e.Protocol) $(@($e.Ports) -join ',') ($($e.Name))" $e.Protocol @($e.Ports) $null))
        }
    }
    foreach ($r in @(Get-FirewallProfileRuleRows -Profiles $Profiles -Direction Inbound -IncludeOptional:$IncludeOptional)) {
        if ($r.Protocol -like 'ICMP*') {
            $specs.Add((& $mk "CCDC-Allow-$($r.Profile)-$($r.Protocol)" "Allow $($r.Protocol) echo ($($r.Profile))" $r.Protocol @() $r.IcmpType $r.Profile))
        } else {
            $specs.Add((& $mk "CCDC-Allow-$($r.Profile)-$($r.Protocol)-$($r.Port)" "Allow $($r.Protocol) $($r.Port) ($($r.Profile))" $r.Protocol @($r.Port) $null $r.Profile))
        }
    }
    $named = @(22, 3389, 5985, 5986)
    foreach ($p in @(@($all) + @($OtherPorts) | Where-Object { $null -ne $_ } | Sort-Object -Unique)) {
        if ($named -contains $p) { continue }
        $specs.Add((& $mk "CCDC-Allow-TCP-$p" "Allow TCP $p" 'TCP' @("$p") $null))
    }
    return $specs.ToArray()
}

# Writes the rules and profile settings: SSH first when chosen, restrictions last. Nothing is rolled back.
# IPv6 is contained with firewall rules instead of turning the stack off (no reboot, nothing to restore but
# the rules). Windows evaluates Block before Allow, so the "any IPv6" block is scoped to every address
# EXCEPT :: , ::1, fe80::/10 (link-local) and ff02::/16 (link-local multicast); those stay reachable for the
# allow rules below (neighbor/router discovery). Loopback needs no rule: Windows Firewall does not filter it, and New-NetFirewallRule rejects ::1 as a RemoteAddress. DHCPv6 (UDP 546/547, to ff02::1:2) is not allowed by
# any rule, so the Block default keeps it blocked. Returns one spec per rule.
function Get-FirewallIpv6Rules {
    [CmdletBinding()]
    param()
    $blockRanges = @('::2-fe7f:ffff:ffff:ffff:ffff:ffff:ffff:ffff', 'fec0::-ff01:ffff:ffff:ffff:ffff:ffff:ffff:ffff', 'ff03::-ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff')
    $linkLocal = @('::', 'fe80::/10', 'ff02::/16')
    $icmp = @('1', '2', '3', '4', '133', '134', '135', '136', '137')
    $mk = { param($n, $d, $dir, $act, $proto, $ra, $rp, $it) [pscustomobject]@{ Name = $n; DisplayName = $d; Direction = $dir; Action = $act; Protocol = $proto; RemoteAddress = @($ra); RemotePort = @($rp); IcmpType = $it } }
    @(
        (& $mk 'CCDC-IPv6-Block-Tunnel41-Out' 'Block IPv6 tunnelling (protocol 41) outbound' 'Outbound' 'Block' '41' @('Any') @() $null)
        (& $mk 'CCDC-IPv6-Block-Teredo-Out' 'Block Teredo (UDP 3544) outbound' 'Outbound' 'Block' 'UDP' @('Any') @('3544') $null)
        (& $mk 'CCDC-IPv6-Block-Any-In' 'Block routable IPv6 inbound' 'Inbound' 'Block' 'Any' $blockRanges @() $null)
        (& $mk 'CCDC-IPv6-Block-Any-Out' 'Block routable IPv6 outbound' 'Outbound' 'Block' 'Any' $blockRanges @() $null)
        (& $mk 'CCDC-IPv6-Allow-ICMPv6-In' 'Allow link-local ICMPv6 (ND, errors) inbound' 'Inbound' 'Allow' 'ICMPv6' $linkLocal @() $icmp)
        (& $mk 'CCDC-IPv6-Allow-ICMPv6-Out' 'Allow link-local ICMPv6 (ND, errors) outbound' 'Outbound' 'Allow' 'ICMPv6' $linkLocal @() $icmp)
    )
}

function Invoke-FirewallPolicyConfiguration {
    [CmdletBinding()]
    param(
        [int[]]$GuardPorts, [int[]]$OtherPorts = @(), [int[]]$OutboundPorts = @(), [string]$SplunkAddress,
        [bool]$DomainJoined = $false, [bool]$IsDC = $false, [string]$Domain, [string[]]$Profiles = @(), [switch]$IncludeOptional, [object]$State = $null
    )
    $store = $script:FirewallPolicyStore
    $written = New-Object 'System.Collections.Generic.List[string]'
    # A failure throws; the caller stops the run (nothing is rolled back: the module always runs fresh).
    # 1. The chosen remote-access rules (SSH first when chosen), in the Local GPO store.
    $inbound = @(Get-FirewallPolicyInboundRules -GuardPorts $GuardPorts -OtherPorts $OtherPorts -Profiles $Profiles -IncludeOptional:$IncludeOptional -DomainJoined $DomainJoined -IsDC $IsDC -IncludeBaseline)
    $remoteNames = @(Get-FirewallRemoteProfileNames)
    $ordered = @(@($inbound | Where-Object { $_.Profile -eq 'SSH' }) + @($inbound | Where-Object { $_.Profile -ne 'SSH' }))
    foreach ($spec in $ordered) {
        $inArgs = @{ Name = $spec.Name; DisplayName = $spec.DisplayName; Direction = 'Inbound'; Protocol = $spec.Protocol }
        if (@($spec.Ports).Count -gt 0) { $inArgs.LocalPort = @($spec.Ports) }
        if ($spec.IcmpType) { $inArgs.IcmpType = $spec.IcmpType }
        Set-FirewallPolicyRule @inArgs
        $written.Add($spec.Name)
        if ($spec.Profile -and $spec.Profile -in $remoteNames) {
            Write-Status -Level Success "$($spec.Profile) (TCP $($spec.Ports -join '/')) rule '$($spec.Name)' created in the local policy" -State $State
        }
    }
    # 4. Outbound allows (needed because outbound becomes Block).
    $rpcAddress = @()
    if ($DomainJoined) {
        $rpcAddress = @(Get-FirewallDomainControllerAddress -Domain $Domain)
        if ($rpcAddress.Count -eq 0) {
            Write-Status -Level Warning 'Could not discover domain controller addresses; the outbound RPC rules (135 and 49152-65535) are left open to any address' -State $State
        } else {
            Write-Status "Outbound RPC rules scoped to domain controller(s): $($rpcAddress -join ', ')" -State $State
        }
    }
    foreach ($o in @(Get-FirewallPolicyOutboundRules -DomainJoined $DomainJoined -RpcAddress $rpcAddress -ExtraPorts $OutboundPorts -SplunkAddress $SplunkAddress -Profiles $Profiles -IncludeOptional:$IncludeOptional)) {
        $ruleArgs = @{ Name = $o.Name; Direction = 'Outbound'; Protocol = $o.Protocol; RemoteAddress = $o.RemoteAddress }
        if ($o.LocalPort.Count -gt 0) { $ruleArgs.LocalPort = $o.LocalPort }
        if ($o.RemotePort.Count -gt 0) { $ruleArgs.RemotePort = $o.RemotePort }
        if ($o.IcmpType) { $ruleArgs.IcmpType = $o.IcmpType }
        $null = Set-FirewallPolicyRule @ruleArgs
        $written.Add($o.Name)
    }
    # 4b. IPv6 containment rules (replaces turning IPv6 off in the registry).
    foreach ($v6 in @(Get-FirewallIpv6Rules)) {
        $v6Args = @{ Name = $v6.Name; DisplayName = $v6.DisplayName; Direction = $v6.Direction; Action = $v6.Action; Protocol = $v6.Protocol; RemoteAddress = $v6.RemoteAddress }
        if ($v6.RemotePort.Count -gt 0) { $v6Args.RemotePort = $v6.RemotePort }
        if ($v6.IcmpType) { $v6Args.IcmpType = $v6.IcmpType }
        $null = Set-FirewallPolicyRule @v6Args
        $written.Add($v6.Name)
    }
    Write-Status 'IPv6 contained with firewall rules (tunnels and Teredo blocked, routable IPv6 blocked, link-local ICMPv6 allowed)' -State $State
    # 5. Profile values, mirroring the domain baseline (logging file names fixed per profile).
    foreach ($pn in $script:FirewallPolicyProfiles) {
        Set-NetFirewallProfile -PolicyStore $store -Name $pn -Enabled True -DefaultInboundAction Block -DefaultOutboundAction Block `
            -LogBlocked True -LogMaxSizeKilobytes 4096 -LogFileName ('%systemroot%\system32\LogFiles\Firewall\pfirewall_' + $pn.ToLower() + '.log') -ErrorAction Stop
    }
    # 6. Last: ignore local (persistent-store) rules and IPsec rules, as the domain baseline does.
    Set-NetFirewallProfile -PolicyStore $store -Name $script:FirewallPolicyProfiles -AllowLocalFirewallRules False -AllowLocalIPsecRules False -ErrorAction Stop
    return [pscustomobject]@{ Rules = @($written); DomainControllers = @($rpcAddress) }
}
