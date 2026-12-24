@{
    # Disposition of everything the removed Protect-Mimikatz step (task 039) did (frozen step 8, "Patch Mimikatz"):
    #   1. WDigest UseLogonCredential=0 (Set-RegistryValue)         -> entry CommonBaseline.WDigestUseLogonCredentialOff
    #   2. Check-SeDebugPrivilege (secedit /export USER_RIGHTS,     -> dropped: it was a read-only audit, replaced
    #      reports SeDebugPrivilege holders, changes nothing)          by SeDebugPrivilege enforcement (domain GPO) and RunAsPPL.
    #   Protect-Mimikatz sets NO other values: no LSA RunAsPPL, no Negotiate, no credential caching limits.
    #   RunAsPPL is separately cataloged in LsaProtection; Negotiate and credential-caching entries are listed in candidates.md.
    #   Accept-Default candidates C1-C5 are cataloged here; OptIn candidates go to separate OptIn:* sections.
    Id                = 'CommonBaseline'
    DisplayName       = 'CCDC v1 Local Common Baseline'
    Title             = 'Common Baseline'
    Description       = 'Credential-protection and safe-default subset of the common baseline: WDigest caching off (frozen step 8, Patch Mimikatz), no LM hash storage, no cleartext SMB client passwords, the legacy SMB1 client signing-enable value retained for parity, no automatic update reboot while users are logged on, and the Remote Registry service disabled.'
    Purpose           = 'Baseline credential hardening on a member or standalone machine. Mirrors only the reviewed Accept-Default values of CCDC v1 Domain Common Baseline (all already OS defaults except the update-reboot guard); the rest of that large baseline is not copied.'
    DomainCounterpart = @('CCDC v1 Domain Common Baseline')
    FrozenSteps       = @(8)
    Channels          = @('RegistryPolicy')
    Gate              = 'None'
    DefaultEnabled    = $true
    ApplySemantics    = 'Catalog default: machinery is planned to apply this section unless skipped; the existing module contract has -SkipMimikatz for its shared step. The WDigest value overlaps CCDC v1 Domain Common Baseline. Precedence: on domain members the domain GPO wins over local policy.'
    Verification      = 'Read-only: LGPO /parse plus registry reads for WDigest UseLogonCredential/Negotiate, Lsa NoLMHash, Workstation EnablePlainTextPassword/EnableSecuritySignature, and RemoteRegistry Start. Reports NoEvidence where a read cannot run; never mutates and never downloads. Readback proves stored/live values only, not delayed activation or runtime behavior.'
    BackupKeys        = @('HKLM\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest', 'HKLM\SYSTEM\CurrentControlSet\Control\Lsa', 'HKLM\SYSTEM\CurrentControlSet\Services\LanmanWorkstation\Parameters', 'HKLM\SYSTEM\CurrentControlSet\Services\RemoteRegistry')
    Entries           = @(
        @{
            Id              = 'CommonBaseline.WDigestUseLogonCredentialOff'
            Channel         = 'RegistryPolicy'
            Key             = 'HKLM\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest'
            ValueName       = 'UseLogonCredential'
            Type            = 'REG_DWORD'
            Data            = 0
            Effect          = 'Stops WDigest from keeping reusable plaintext logon credentials in LSASS memory, which removes the cleartext passwords Mimikatz sekurlsa::wdigest would read.'
            SafetyRationale = 'The value is already 0 by default on Windows 10, Windows 11 and Server 2016 and later, so on these releases the explicit policy only guards against something re-enabling it. It affects only WDigest HTTP digest authentication that needs cached cleartext; NTLM, Kerberos, SSH, RDP and WinRM paths are untouched.'
            BreakageRisk    = @{ Level = 'Low'; Text = 'Only applications that still use WDigest digest authentication with cached credentials (legacy IIS digest auth, old SSO components) could prompt again. Scored services on supported releases do not depend on it.' }
            RequiresReboot  = @{ Value = $false; Note = 'Not forced. The removed Protect-Mimikatz step only recommended a restart; credentials already cached in memory stay until the user logs off or the host reboots. Hardening never reboots the machine.' }
            OsSupport       = @{
                Win10      = @{ Status = 'Supported'; Note = 'Default is already 0; explicit policy guards against re-enable.' }
                Win11      = @{ Status = 'Supported'; Note = 'Default is already 0; explicit policy guards against re-enable.' }
                Server2016 = @{ Status = 'Supported'; Note = 'Default is already 0 (the KB2871997 behavior is built in on 2016); no 2016 gap for this value.' }
                Server2019 = @{ Status = 'Supported'; Note = 'Default is already 0.' }
                Server2022 = @{ Status = 'Supported'; Note = 'Default is already 0.' }
                Server2025 = @{ Status = 'Supported'; Note = 'Default is already 0.' }
            }
            DomainPrecedence = @{ Overlaps = @('CCDC v1 Domain Common Baseline'); Interaction = 'CCDC v1 Domain Common Baseline sets this same value. On domain members the domain GPO wins over local policy; the local value only matters on standalone machines or when the domain GPO is not linked.' }
            Readback        = @{ Method = 'RegistryRead'; Expected = '0' }
            Default         = 'Enabled'
        },
        @{
            Id              = 'CommonBaseline.WDigestNegotiateOff'
            Channel         = 'RegistryPolicy'
            Key             = 'HKLM\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest'
            ValueName       = 'Negotiate'
            Type            = 'REG_DWORD'
            Data            = 0
            Effect          = 'Stops the WDigest provider from being negotiated for authentication, completing the WDigest credential-caching protection.'
            SafetyRationale = 'Companion to UseLogonCredential=0. Value 0 is the OS default on supported releases, so the policy only guards against re-enable. SSH, RDP, WinRM, NTLM and Kerberos paths are untouched.'
            BreakageRisk    = @{ Level = 'Low'; Text = 'Only legacy WDigest digest-authentication consumers could be affected; scored services on supported releases do not use WDigest.' }
            RequiresReboot  = @{ Value = $false; Note = 'Not forced. Hardening never reboots the machine.' }
            OsSupport       = @{
                Win10      = @{ Status = 'Supported'; Note = 'Default is already off.' }
                Win11      = @{ Status = 'Supported'; Note = 'Default is already off.' }
                Server2016 = @{ Status = 'Supported'; Note = 'Honored on 2016; default already off.' }
                Server2019 = @{ Status = 'Supported'; Note = '' }
                Server2022 = @{ Status = 'Supported'; Note = '' }
                Server2025 = @{ Status = 'Supported'; Note = '' }
            }
            DomainPrecedence = @{ Overlaps = @('CCDC v1 Domain Common Baseline'); Interaction = 'CCDC v1 Domain Common Baseline sets this same value. On domain members the domain GPO wins over local policy; the local value only matters on standalone machines or when the domain GPO is not linked.' }
            Readback        = @{ Method = 'RegistryRead'; Expected = '0' }
            Default         = 'Enabled'
        },
        @{
            Id              = 'CommonBaseline.LsaNoLMHash'
            Channel         = 'RegistryPolicy'
            Key             = 'HKLM\SYSTEM\CurrentControlSet\Control\Lsa'
            ValueName       = 'NoLMHash'
            Type            = 'REG_DWORD'
            Data            = 1
            Effect          = 'Stops Windows storing the weak LM password hash for new or changed passwords.'
            SafetyRationale = 'Default since Vista, so it guards against re-enable. Only affects how the next password is stored; no logon path, SSH, RDP or WinRM access changes.'
            BreakageRisk    = @{ Level = 'Low'; Text = 'Pre-Vista clients that authenticate with LM hashes only could fail after a password change; none are expected on scored hosts.' }
            RequiresReboot  = @{ Value = $false; Note = 'No reboot. Applies at the next password change; existing stored hashes are not rewritten. Hardening never reboots the machine.' }
            OsSupport       = @{
                Win10      = @{ Status = 'Supported'; Note = 'Default is already 1.' }
                Win11      = @{ Status = 'Supported'; Note = 'Default is already 1.' }
                Server2016 = @{ Status = 'Supported'; Note = 'Honored on 2016; default already 1.' }
                Server2019 = @{ Status = 'Supported'; Note = '' }
                Server2022 = @{ Status = 'Supported'; Note = '' }
                Server2025 = @{ Status = 'Supported'; Note = '' }
            }
            DomainPrecedence = @{ Overlaps = @('CCDC v1 Domain Common Baseline'); Interaction = 'CCDC v1 Domain Common Baseline sets this same value. On domain members the domain GPO wins over local policy; the local value only matters on standalone machines or when the domain GPO is not linked.' }
            Readback        = @{ Method = 'RegistryRead'; Expected = '1' }
            Default         = 'Enabled'
        },
        @{
            Id              = 'CommonBaseline.WorkstationPlainTextPasswordOff'
            Channel         = 'RegistryPolicy'
            Key             = 'HKLM\SYSTEM\CurrentControlSet\Services\LanmanWorkstation\Parameters'
            ValueName       = 'EnablePlainTextPassword'
            Type            = 'REG_DWORD'
            Data            = 0
            Effect          = 'Blocks the SMB client from sending cleartext passwords to SMB servers that ask for them.'
            SafetyRationale = 'Value 0 is the OS default, so it pins the safe value. Modern SMB servers never require cleartext passwords; client access to scored services is unchanged.'
            BreakageRisk    = @{ Level = 'Low'; Text = 'Very old non-Microsoft SMB servers that only accept plaintext passwords would refuse this client; none are expected on a scored box.' }
            RequiresReboot  = @{ Value = $false; Note = 'Not forced. Hardening never reboots the machine.' }
            OsSupport       = @{
                Win10      = @{ Status = 'Supported'; Note = 'Default is already 0.' }
                Win11      = @{ Status = 'Supported'; Note = 'Default is already 0.' }
                Server2016 = @{ Status = 'Supported'; Note = 'Honored on 2016; default already 0.' }
                Server2019 = @{ Status = 'Supported'; Note = '' }
                Server2022 = @{ Status = 'Supported'; Note = '' }
                Server2025 = @{ Status = 'Supported'; Note = '' }
            }
            DomainPrecedence = @{ Overlaps = @('CCDC v1 Domain Common Baseline'); Interaction = 'CCDC v1 Domain Common Baseline sets this same value. On domain members the domain GPO wins over local policy; the local value only matters on standalone machines or when the domain GPO is not linked.' }
            Readback        = @{ Method = 'RegistryRead'; Expected = '0' }
            Default         = 'Enabled'
        },
        @{
            Id              = 'CommonBaseline.WorkstationSigningEnable'
            Channel         = 'RegistryPolicy'
            Key             = 'HKLM\SYSTEM\CurrentControlSet\Services\LanmanWorkstation\Parameters'
            ValueName       = 'EnableSecuritySignature'
            Type            = 'REG_DWORD'
            Data            = 1
            Effect          = 'Legacy SMB1 client signing-enable value retained for frozen step parity. Microsoft documents that EnableSecuritySignature is ignored for SMB2 and later.'
            SafetyRationale = 'Retained for frozen step parity. This value alone does not require signing, and Microsoft documents that SMB2/3 ignores it; RequireSecuritySignature controls whether modern SMB signing is required. It does not cut off clients by itself.'
            BreakageRisk    = @{ Level = 'Low'; Text = 'No SMB2/3 effect from this value alone; no server is refused by it. Runtime impact on SMB1 is untested.' }
            RequiresReboot  = @{ Value = $false; Note = 'No reboot is forced. Microsoft documents this legacy setting as SMB1-only; the Workstation service may need restarting for registry changes to take effect. Hardening never restarts it.' }
            OsSupport       = @{
                Win10      = @{ Status = 'Supported'; Note = 'SMB2+ ignores this value; effect is limited to SMB1.' }
                Win11      = @{ Status = 'Supported'; Note = 'SMB2+ ignores this value; effect is limited to SMB1.' }
                Server2016 = @{ Status = 'Supported'; Note = 'SMB2+ ignores this value; effect is limited to SMB1.' }
                Server2019 = @{ Status = 'Supported'; Note = '' }
                Server2022 = @{ Status = 'Supported'; Note = '' }
                Server2025 = @{ Status = 'Supported'; Note = '' }
            }
            DomainPrecedence = @{ Overlaps = @('CCDC v1 Domain Common Baseline'); Interaction = 'CCDC v1 Domain Common Baseline sets this same value. On domain members the domain GPO wins over local policy; the local value only matters on standalone machines or when the domain GPO is not linked.' }
            Readback        = @{ Method = 'RegistryRead'; Expected = '1' }
            Default         = 'Enabled'
        },
        @{
            Id              = 'CommonBaseline.RemoteRegistryDisabled'
            Channel         = 'RegistryPolicy'
            Key             = 'HKLM\SYSTEM\CurrentControlSet\Services\RemoteRegistry'
            ValueName       = 'Start'
            Type            = 'REG_DWORD'
            Data            = 4
            Effect          = 'Disables the Remote Registry service (startup type Disabled), so nobody can read or change this machine registry over the network. Replaces the RemoteRegistry half of the removed Remove-RemoteManagement step (task 059).'
            SafetyRationale = 'Remote Registry is an attacker lateral-movement and enumeration path and no scored service needs it. It is off by default on clients and Automatic (trigger start) on servers. SSH, RDP, WinRM and SMB are untouched.'
            BreakageRisk    = @{ Level = 'Low'; Text = 'Remote management tools that read the registry over the network (some inventory, backup and monitoring agents, remote regedit) stop working against this machine.' }
            RequiresReboot  = @{ Value = $false; Note = 'No reboot is forced. A running service is stopped by the Disable-LegacyRemoteTools step of the local run; the value keeps it from starting again. Hardening never reboots the machine.' }
            OsSupport       = @{
                Win10      = @{ Status = 'Supported'; Note = '' }
                Win11      = @{ Status = 'Supported'; Note = '' }
                Server2016 = @{ Status = 'Supported'; Note = '' }
                Server2019 = @{ Status = 'Supported'; Note = '' }
                Server2022 = @{ Status = 'Supported'; Note = '' }
                Server2025 = @{ Status = 'Supported'; Note = '' }
            }
            DomainPrecedence = @{ Overlaps = @('CCDC v1 Domain Common Baseline'); Interaction = 'CCDC v1 Domain Common Baseline sets Remote Registry to Disabled (security template, task 062). On domain members the domain GPO wins over local policy; the local value only matters on standalone machines or when the domain GPO is not linked.' }
            Readback        = @{ Method = 'RegistryRead'; Expected = '4' }
            Default         = 'Enabled'
        }    )
}
