@{
    # Name-resolution poisoning surface (LLMNR, mDNS, WPAD, NetBIOS name service), added by user decision 2026-12-12
    # (candidates X6-X8 resolved for the local path); NetBIOS name resolution added by user decision 2026-12-20 (task 044).
    # Not frozen-step coverage: frozen step 10 (Disable Unused Network Protocols) never touched LLMNR, mDNS or WPAD
    # (it handled IPv6 and NetBIOS-over-TCP/IP; the step is gone, IPv6 is a separate firewall question), so FrozenSteps is 'New'. Kept as its own section,
    # not part of CommonBaseline, so it can be skipped independently (-SkipSection NameResolution) when a host needs
    # LLMNR, mDNS or WPAD, and because CommonBaseline mirrors only the Domain Common Baseline credential subset.
    # Domain side: the four values are folded into 'CCDC v1 Domain Common Baseline' (user decision 2026-12-12, option (i);
    # spec Data\NameResolutionGpoSpec.psd1; exported with Windows Backup-GPO on a Windows Server 2019 domain controller, import-tested there, and bundled in
    # GPO-Core.zip). DomainCounterpart is that GPO. The local section is the same hardening for non-domain machines; on
    # domain members the domain GPO wins (same values, so no conflict). See GPO-CATALOG.md (Domain name resolution).
    # Registry targets (no key is shared with another section):
    #   LLMNR  HKLM\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient            EnableMulticast = 0
    #   mDNS   HKLM\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient            EnableMDNS      = 0 (newer ADMX)
    #   mDNS   HKLM\SYSTEM\CurrentControlSet\Services\Dnscache\Parameters      EnableMDNS      = 0 (Win10 1703+/2019+)
    #   WPAD   HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Internet Settings\WinHttp  DisableWpad = 1
    #   NetBIOS name service  HKLM\SYSTEM\CurrentControlSet\Services\NetBT\Parameters  NodeType = 2 (P-node)
    # NetBIOS: NetBIOS over TCP/IP is no longer disabled per adapter (the per-interface NetbiosOptions script was removed in
    # task 085); only the global NetBT NodeType = 2 below applies. NodeType = 2 is the GPO-deliverable value (the Microsoft
    # security baseline setting 'MS Security Guide: NetBT NodeType configuration'): P-node sends no NetBIOS name-query
    # broadcasts, which closes the NBT-NS poisoning path (Responder). It does NOT close the NetBT listeners on UDP 137/138
    # and TCP 139, and this task adds no firewall block for them.
    Id                = 'NameResolution'
    DisplayName       = 'CCDC v1 Local Name Resolution'
    Title             = 'Name Resolution'
    Description       = 'Turns off the multicast and auto-discovery name-resolution protocols that enable spoofing and relay attacks: LLMNR, mDNS and WPAD proxy auto-discovery, and sets the NetBIOS node type to P-node so NetBIOS name queries are no longer broadcast.'
    Purpose           = 'Closes the LLMNR, mDNS, WPAD and NetBIOS name-service (NBT-NS) poisoning paths on a member or standalone machine. DNS (and WINS if one is configured) stays the only name-resolution path; SSH, RDP and WinRM are not changed. Fills the LLMNR/WPAD/mDNS gap that the frozen package never covered; the LLMNR, WPAD and mDNS values are also set by the domain GPO CCDC v1 Domain Common Baseline (four values, folded in 2026-12-12, spec NameResolutionGpoSpec.psd1), so domain members get them from the domain and this section covers non-domain machines. The NetBIOS node type (NodeType = 2) is also set by the domain GPO CCDC v1 Domain Common Baseline (backup {208BD30B-...}), so on domain members the domain value applies and agrees with this local one; this section covers non-domain machines (see GPO-CATALOG.md).'
    DomainCounterpart = @('CCDC v1 Domain Common Baseline')
    FrozenSteps       = 'New'
    Channels          = @('RegistryPolicy')
    Gate              = 'None'
    DefaultEnabled    = $true
    ApplySemantics    = 'Default: applied on every local hardening run unless the operator skips the NameResolution section (for example on a workgroup host that depends on LLMNR or NetBIOS broadcast name resolution, or a host that finds its proxy through WPAD). The domain GPO CCDC v1 Domain Common Baseline sets the same LLMNR, WPAD and mDNS values, so on domain members the domain GPO wins over local policy (domain precedence) with the same values and no conflict; the NetBIOS node type has no domain counterpart and applies locally on domain members too; this section is the same hardening for machines the domain GPO does not reach.'
    Verification      = 'Read-only: LGPO /parse plus registry reads of DNSClient EnableMulticast and EnableMDNS, Dnscache Parameters EnableMDNS, WinHttp DisableWpad and NetBT Parameters NodeType. Reports NoEvidence where a read cannot run; never mutates and never downloads. Readback proves stored/live values only, not that the DNS Client, WinHTTP or NetBT has picked them up.'
    BackupKeys        = @('HKLM\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient', 'HKLM\SYSTEM\CurrentControlSet\Services\Dnscache\Parameters', 'HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Internet Settings\WinHttp', 'HKLM\SYSTEM\CurrentControlSet\Services\NetBT\Parameters')
    Entries           = @(
        @{
            Id              = 'NameResolution.LlmnrOff'
            Channel         = 'RegistryPolicy'
            Key             = 'HKLM\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient'
            ValueName       = 'EnableMulticast'
            Type            = 'REG_DWORD'
            Data            = 0
            Effect          = 'Turns off LLMNR (link-local multicast name resolution) via the Turn off multicast name resolution policy, removing the name-poisoning path used by Responder-style attacks.'
            SafetyRationale = 'LLMNR is only a fallback after DNS fails for single-label names. Scored services, SSH, RDP and WinRM resolve names through DNS or IP addresses and are untouched. Disabling LLMNR is a standard Windows hardening step.'
            BreakageRisk    = @{ Level = 'Medium'; Text = 'Hosts that rely on LLMNR to resolve single-label names on a network with no working DNS (small workgroups without a DNS server) lose that fallback; DNS-resolved names are unaffected.' }
            RequiresReboot  = @{ Value = $false; Note = 'Not forced. The DNS Client service reads the value at start or policy refresh, so a running resolver may keep the old behavior until the service restarts or the host reboots. Hardening never restarts the service or reboots the machine.' }
            OsSupport       = @{
                Win10      = @{ Status = 'Supported'; Note = 'Honored by the DNS Client policy (Turn off multicast name resolution).' }
                Win11      = @{ Status = 'Supported'; Note = 'Honored by the DNS Client policy (Turn off multicast name resolution).' }
                Server2016 = @{ Status = 'Supported'; Note = 'Honored by the DNS Client policy (Turn off multicast name resolution).' }
                Server2019 = @{ Status = 'Supported'; Note = 'Honored by the DNS Client policy (Turn off multicast name resolution).' }
                Server2022 = @{ Status = 'Supported'; Note = 'Honored by the DNS Client policy (Turn off multicast name resolution).' }
                Server2025 = @{ Status = 'Supported'; Note = 'Honored by the DNS Client policy (Turn off multicast name resolution).' }
            }
            DomainPrecedence = @{ Overlaps = @('CCDC v1 Domain Common Baseline'); Interaction = 'CCDC v1 Domain Common Baseline sets this same value (domain-gpo-reference.json). On domain members the domain GPO wins over local policy; the local value only matters on standalone machines or when the domain GPO is not linked. Intentional overlap: the same hardening is applied locally on non-domain machines and via the domain GPO on domain members (see GPO-CATALOG.md and candidates.md X6-X8).' }
            Readback        = @{ Method = 'RegistryRead'; Expected = '0' }
            Default         = 'Enabled'
        },
        @{
            Id              = 'NameResolution.MdnsOffPolicy'
            Channel         = 'RegistryPolicy'
            Key             = 'HKLM\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient'
            ValueName       = 'EnableMDNS'
            Type            = 'REG_DWORD'
            Data            = 0
            Effect          = 'Turns off multicast DNS (mDNS) name resolution via the DNS Client policy value, closing the mDNS spoofing path.'
            SafetyRationale = 'mDNS is used only for .local and zeroconf-style discovery. DNS-based scored services and operator access paths are untouched. This is the policy-path counterpart of NameResolution.MdnsOffDnscache; the policy value is documented by newer ADMX templates and older builds rely on the Dnscache value.'
            BreakageRisk    = @{ Level = 'Low'; Text = 'Zeroconf and .local discovery (some printers, casting and Apple-style device discovery) stops resolving; unicast DNS names are unaffected.' }
            RequiresReboot  = @{ Value = $false; Note = 'Not forced. The DNS Client service reads the value at start or policy refresh, so a running resolver may keep the old behavior until the service restarts or the host reboots. Hardening never restarts the service or reboots the machine.' }
            OsSupport       = @{
                Win10      = @{ Status = 'Partial'; Note = 'Gap: the policy-path EnableMDNS value is not documented as honored on Windows 10; NameResolution.MdnsOffDnscache covers it. Unverified (no lab evidence).' }
                Win11      = @{ Status = 'Supported'; Note = 'Documented for newer Windows 11 builds (24H2 and later); earlier builds rely on NameResolution.MdnsOffDnscache. Unverified (no lab evidence).' }
                Server2016 = @{ Status = 'Partial'; Note = 'Gap: Server 2016 does not document the policy-path EnableMDNS value, and its client predates the Windows 10 1703 mDNS resolver; unverified (no lab evidence).' }
                Server2019 = @{ Status = 'Partial'; Note = 'Gap: the policy-path EnableMDNS value is not documented as honored on Server 2019; NameResolution.MdnsOffDnscache covers it. Unverified (no lab evidence).' }
                Server2022 = @{ Status = 'Partial'; Note = 'Gap: the policy-path EnableMDNS value is not documented as honored on Server 2022; NameResolution.MdnsOffDnscache covers it. Unverified (no lab evidence).' }
                Server2025 = @{ Status = 'Supported'; Note = 'Documented for Server 2025 ADMX; unverified (no lab evidence).' }
            }
            DomainPrecedence = @{ Overlaps = @('CCDC v1 Domain Common Baseline'); Interaction = 'CCDC v1 Domain Common Baseline sets this same value (domain-gpo-reference.json). On domain members the domain GPO wins over local policy; the local value only matters on standalone machines or when the domain GPO is not linked. Intentional overlap: the same hardening is applied locally on non-domain machines and via the domain GPO on domain members (see GPO-CATALOG.md and candidates.md X6-X8).' }
            Readback        = @{ Method = 'RegistryRead'; Expected = '0' }
            Default         = 'Enabled'
        },
        @{
            Id              = 'NameResolution.MdnsOffDnscache'
            Channel         = 'RegistryPolicy'
            Key             = 'HKLM\SYSTEM\CurrentControlSet\Services\Dnscache\Parameters'
            ValueName       = 'EnableMDNS'
            Type            = 'REG_DWORD'
            Data            = 0
            Effect          = 'Turns off the DNS Client mDNS resolver through its service parameter, the value honored by Windows 10 1703 and later and Server 2019 and later.'
            SafetyRationale = 'Same exposure reduction as NameResolution.MdnsOffPolicy. Only .local and zeroconf discovery is affected; DNS-based scored services and operator access paths are untouched. Written through the registry policy bundle like the other service-parameter entries.'
            BreakageRisk    = @{ Level = 'Low'; Text = 'Zeroconf and .local discovery (some printers, casting and Apple-style device discovery) stops resolving; unicast DNS names are unaffected.' }
            RequiresReboot  = @{ Value = $false; Note = 'Not forced. The DNS Client service reads the value at start or policy refresh, so a running resolver may keep the old behavior until the service restarts or the host reboots. Hardening never restarts the service or reboots the machine.' }
            OsSupport       = @{
                Win10      = @{ Status = 'Supported'; Note = 'Honored from Windows 10 1703 (the first release with the mDNS resolver). Unverified (no lab evidence).' }
                Win11      = @{ Status = 'Supported'; Note = 'Honored. Unverified (no lab evidence).' }
                Server2016 = @{ Status = 'Partial'; Note = 'Gap: Server 2016 is based on Windows 10 1607, which predates the mDNS resolver, so the value has no documented effect there; unverified (no lab evidence).' }
                Server2019 = @{ Status = 'Supported'; Note = 'Honored (1809 base). Unverified (no lab evidence).' }
                Server2022 = @{ Status = 'Supported'; Note = 'Honored. Unverified (no lab evidence).' }
                Server2025 = @{ Status = 'Supported'; Note = 'Honored. Unverified (no lab evidence).' }
            }
            DomainPrecedence = @{ Overlaps = @('CCDC v1 Domain Common Baseline'); Interaction = 'CCDC v1 Domain Common Baseline sets this same value (domain-gpo-reference.json). On domain members the domain GPO wins over local policy; the local value only matters on standalone machines or when the domain GPO is not linked. Intentional overlap: the same hardening is applied locally on non-domain machines and via the domain GPO on domain members (see GPO-CATALOG.md and candidates.md X6-X8).' }
            Readback        = @{ Method = 'RegistryRead'; Expected = '0' }
            Default         = 'Enabled'
        },
        @{
            Id              = 'NameResolution.WpadAutoDetectOff'
            Channel         = 'RegistryPolicy'
            Key             = 'HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Internet Settings\WinHttp'
            ValueName       = 'DisableWpad'
            Type            = 'REG_DWORD'
            Data            = 1
            Effect          = 'Turns off WPAD proxy auto-discovery in WinHTTP (DisableWpad=1, the machine-wide value from Microsoft MS16-077 guidance), removing the rogue-proxy / WPAD-spoofing path.'
            SafetyRationale = 'Machines that use a fixed or no proxy are unaffected. Scored services, SSH, RDP and WinRM do not depend on proxy auto-discovery. Covers WinHTTP callers (services, Windows Update); per-user Internet Explorer Automatically detect settings is a user hive value and is not changed here.'
            BreakageRisk    = @{ Level = 'Medium'; Text = 'Hosts that reach the network only through a proxy discovered by WPAD (WinHTTP callers such as Windows Update or a forwarder behind a proxy) lose auto-discovery and need an explicit proxy; hosts with direct internet or a configured proxy are unaffected.' }
            RequiresReboot  = @{ Value = $false; Note = 'Not forced. WinHTTP reads the value when a session starts, so already running processes may keep the old behavior until restarted. Hardening never restarts services or reboots the machine.' }
            OsSupport       = @{
                Win10      = @{ Status = 'Supported'; Note = 'Honored by WinHTTP (inbox on Windows 10 and later; backported by MS16-077).' }
                Win11      = @{ Status = 'Supported'; Note = 'Honored by WinHTTP (inbox on Windows 10 and later; backported by MS16-077).' }
                Server2016 = @{ Status = 'Supported'; Note = 'Honored by WinHTTP (inbox on Windows 10 and later; backported by MS16-077).' }
                Server2019 = @{ Status = 'Supported'; Note = 'Honored by WinHTTP (inbox on Windows 10 and later; backported by MS16-077).' }
                Server2022 = @{ Status = 'Supported'; Note = 'Honored by WinHTTP (inbox on Windows 10 and later; backported by MS16-077).' }
                Server2025 = @{ Status = 'Supported'; Note = 'Honored by WinHTTP (inbox on Windows 10 and later; backported by MS16-077).' }
            }
            DomainPrecedence = @{ Overlaps = @('CCDC v1 Domain Common Baseline'); Interaction = 'CCDC v1 Domain Common Baseline sets this same value (domain-gpo-reference.json). On domain members the domain GPO wins over local policy; the local value only matters on standalone machines or when the domain GPO is not linked. Intentional overlap: the same hardening is applied locally on non-domain machines and via the domain GPO on domain members (see GPO-CATALOG.md and candidates.md X6-X8).' }
            Readback        = @{ Method = 'RegistryRead'; Expected = '1' }
            Default         = 'Enabled'
        },
        @{
            Id              = 'NameResolution.NetbtNodeTypePNode'
            Channel         = 'RegistryPolicy'
            Key             = 'HKLM\SYSTEM\CurrentControlSet\Services\NetBT\Parameters'
            ValueName       = 'NodeType'
            Type            = 'REG_DWORD'
            Data            = 2
            Effect          = 'Sets the NetBIOS node type to P-node (point-to-point: WINS only). NetBT stops broadcasting NetBIOS name queries on every interface, which closes the NBT-NS poisoning path used by Responder-style attacks. This is the machine-wide, GPO-deliverable setting; it does not unbind NetBIOS over TCP/IP and does not close UDP 137/138 or TCP 139.'
            SafetyRationale = 'Scored services, SSH, RDP, WinRM and SMB over TCP 445 use DNS names or IP addresses and do not need NetBIOS broadcast resolution. The value is the Microsoft security baseline setting (MS Security Guide: NetBT NodeType configuration = P-node). Per-adapter NetbiosOptions (value 2 disables NetBIOS over TCP/IP) is deliberately not used: it lives under a subkey per adapter GUID, cannot be written by a registry policy, and DHCP option 001 can override it. Setting the NetBT service Start value to 4 (driver disabled) is also not used: unsupported edit, needs a reboot and can break legacy name registration.'
            BreakageRisk    = @{ Level = 'Medium'; Text = 'Legacy NetBIOS name resolution by broadcast stops working: single-label names and Network Neighborhood browsing on networks with no DNS and no WINS server, and old clients or appliances that find hosts only by NetBIOS name. DNS-resolved names, IP addresses and SMB over TCP 445 are unaffected. A WINS server, if configured, still works.' }
            RequiresReboot  = @{ Value = $false; Note = 'Not forced (a default-on entry may not set reboot-required). NetBT reads NodeType when the driver loads or an interface is (re)bound, so a restart of the machine or adapter (or a DHCP renewal that rebinds NetBT) is needed before it takes effect; a running NetBT keeps broadcasting until then. Hardening never restarts services or reboots the machine, so the value is stored but not live until then.' }
            OsSupport       = @{
                Win10      = @{ Status = 'Supported'; Note = 'Honored by the NetBT driver (NodeType is a long-standing NetBT parameter; the Microsoft security baseline sets it as P-node). Unverified (no lab evidence).' }
                Win11      = @{ Status = 'Supported'; Note = 'Honored by the NetBT driver (NodeType is a long-standing NetBT parameter; the Microsoft security baseline sets it as P-node). Unverified (no lab evidence).' }
                Server2016 = @{ Status = 'Supported'; Note = 'Honored by the NetBT driver (NodeType is a long-standing NetBT parameter; the Microsoft security baseline sets it as P-node). Unverified (no lab evidence).' }
                Server2019 = @{ Status = 'Supported'; Note = 'Honored by the NetBT driver (NodeType is a long-standing NetBT parameter; the Microsoft security baseline sets it as P-node). Unverified (no lab evidence).' }
                Server2022 = @{ Status = 'Supported'; Note = 'Honored by the NetBT driver (NodeType is a long-standing NetBT parameter; the Microsoft security baseline sets it as P-node). Unverified (no lab evidence).' }
                Server2025 = @{ Status = 'Supported'; Note = 'Honored by the NetBT driver (NodeType is a long-standing NetBT parameter; the Microsoft security baseline sets it as P-node). Unverified (no lab evidence).' }
            }
            DomainPrecedence = @{ Overlaps = @('CCDC v1 Domain Common Baseline'); Interaction = 'CCDC v1 Domain Common Baseline sets NodeType = 2 too (task 062). On domain members the domain GPO wins over local policy and both agree; the local value matters on standalone machines or when the domain GPO is not linked.' }
            Readback        = @{ Method = 'RegistryRead'; Expected = '2' }
            Default         = 'Enabled'
        }
    )
}
