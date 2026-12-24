@{
    Id                = 'SmbAccess'
    DisplayName       = 'CCDC v1 Local SMB Access'
    Title             = 'SMB Access'
    Description       = 'Disables the SMB1 server protocol and the SMB1 client driver, keeps SMB2/SMB3 on, and requires SMB signing. The legacy EnableSecuritySignature value is retained for frozen step 6 parity but is ignored by SMB2 and later.'
    Purpose           = 'SMB server hardening on a member or standalone machine: removes the SMB1 attack surface and requires signing. This does not change SSH, RDP or WinRM, but may reject SMB clients or scored services that cannot sign or depend on anonymous access.'
    DomainCounterpart = @('CCDC v1 SMB Access', 'CCDC v1 Domain Common Baseline')
    FrozenSteps       = @(6)
    Channels          = @('RegistryPolicy', 'SecurityTemplate')
    Gate              = 'None'
    DefaultEnabled    = $true
    ApplySemantics    = 'Default: applied on every local hardening run unless the operator skips the SmbAccess section (for example when a non-signing SMB client must keep working). The domain counterpart CCDC v1 SMB Access does not set SMB1/SMB2; the SMB1 server disable is set domain-wide by CCDC v1 Domain Common Baseline instead. Overlap is declared against two domain GPOs: CCDC v1 Domain Common Baseline also sets SMB1=0, both signing values and the RestrictAnonymous, RestrictAnonymousSAM, EveryoneIncludesAnonymous and RestrictNullSessAccess values (see the domain precedence of each entry), and CCDC v1 SMB Access sets the anonymous-access values and the Guest account. Precedence: on domain members the domain GPO wins over local policy.'
    Verification      = 'Read-only: LGPO /parse and registry reads of LanmanServer SMB1, SMB2 and signing values; Lsa RestrictAnonymous, RestrictAnonymousSAM and EveryoneIncludesAnonymous; LanmanServer RestrictNullSessAccess; plus a security-template export/readback for System Access EnableGuestAccount. Reports NoEvidence where a read cannot run. Stored policy, live values, service activation, and demonstrated behavior remain distinct; verification never mutates or downloads.'
    BackupKeys        = @('HKLM\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters', 'HKLM\SYSTEM\CurrentControlSet\Control\Lsa', 'HKLM\SYSTEM\CurrentControlSet\Services\mrxsmb10', 'HKLM\SYSTEM\CurrentControlSet\Services\LanmanWorkstation')
    Entries           = @(
        @{
            Id              = 'SmbAccess.Smb1Off'
            Channel         = 'RegistryPolicy'
            Key             = 'HKLM\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters'
            ValueName       = 'SMB1'
            Type            = 'REG_DWORD'
            Data            = 0
            Effect          = 'Disables the SMB1 server protocol (EternalBlue and related exploits target SMB1).'
            SafetyRationale = 'Scored services and the team use SMB2 or later. SMB1 is only needed by pre-Vista clients. It does not touch SSH, RDP or WinRM paths.'
            BreakageRisk    = @{ Level = 'Low'; Text = 'Legacy SMB1-only clients (XP, old embedded or NAS devices) can no longer connect to shares on this machine.' }
            RequiresReboot  = @{ Value = $false; Note = 'No reboot is forced. SMB1/SMB2 stored-policy activation and live protocol state are untested here; hardening only recommends a restart. Hardening never restarts the service or reboots the machine.' }
            OsSupport       = @{
                Win10      = @{ Status = 'Supported'; Note = '' }
                Win11      = @{ Status = 'Supported'; Note = '' }
                Server2016 = @{ Status = 'Partial'; Note = 'SMB1 is enabled by default on 2016 RTM, so this value matters there. The LanmanServer SMB1 value is honored on 2016; Set-SmbServerConfiguration is the live equivalent.' }
                Server2019 = @{ Status = 'Supported'; Note = '' }
                Server2022 = @{ Status = 'Supported'; Note = '' }
                Server2025 = @{ Status = 'Supported'; Note = '' }
            }
            DomainPrecedence = @{ Overlaps = @('CCDC v1 Domain Common Baseline'); Interaction = 'CCDC v1 Domain Common Baseline sets this same value (SMB1=0). On domain members the domain GPO wins over local policy; the local value only matters on standalone machines or when the domain GPO is not linked.' }
            Readback        = @{ Method = 'RegistryRead'; Expected = '0' }
            Default         = 'Enabled'
        },
        @{
            Id              = 'SmbAccess.Smb2On'
            Channel         = 'RegistryPolicy'
            Key             = 'HKLM\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters'
            ValueName       = 'SMB2'
            Type            = 'REG_DWORD'
            Data            = 1
            Effect          = 'Keeps the SMB2/SMB3 server protocol enabled so SMB1 can be turned off without losing file sharing.'
            SafetyRationale = 'SMB2 is already on by default on every supported release, so this only pins the safe value. Disabling SMB1 depends on SMB2 staying on.'
            BreakageRisk    = @{ Level = 'Low'; Text = 'None expected; the value matches the OS default. Setting it to 0 elsewhere would break SMB sharing.' }
            RequiresReboot  = @{ Value = $false; Note = 'No reboot is forced. SMB1/SMB2 stored-policy activation and live protocol state are untested here; hardening only recommends a restart. Hardening never restarts the service or reboots the machine.' }
            OsSupport       = @{
                Win10      = @{ Status = 'Supported'; Note = '' }
                Win11      = @{ Status = 'Supported'; Note = '' }
                Server2016 = @{ Status = 'Supported'; Note = 'SMB2 and SMB3 share this value on 2016 and later.' }
                Server2019 = @{ Status = 'Supported'; Note = '' }
                Server2022 = @{ Status = 'Supported'; Note = '' }
                Server2025 = @{ Status = 'Supported'; Note = '' }
            }
            DomainPrecedence = @{ Overlaps = @('None'); Interaction = 'No CCDC v1 domain GPO sets this value (domain-gpo-reference.json), so nothing overrides it. On domain members the domain GPO wins over local policy, but there is no conflict here.' }
            Readback        = @{ Method = 'RegistryRead'; Expected = '1' }
            Default         = 'Enabled'
        },
        @{
            Id              = 'SmbAccess.SigningEnable'
            Channel         = 'RegistryPolicy'
            Key             = 'HKLM\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters'
            ValueName       = 'EnableSecuritySignature'
            Type            = 'REG_DWORD'
            Data            = 1
            Effect          = 'Legacy SMB server signing enable value retained from frozen step 6. Microsoft documents that EnableSecuritySignature is ignored for SMB2 and later; RequireSecuritySignature controls required signing on modern SMB.'
            SafetyRationale = 'Retained for frozen step 6 parity. On SMB2/3 this legacy enable value is ignored; it does not itself require signing or cut off clients. RequireSecuritySignature is the effective modern server control.'
            BreakageRisk    = @{ Level = 'Low'; Text = 'No modern SMB2/3 signing effect from this legacy value alone. The paired RequireSecuritySignature entry can reject non-signing peers and can affect performance on some RDMA workloads.' }
            RequiresReboot  = @{ Value = $false; Note = 'No reboot is forced. Microsoft registry-change guidance calls for restarting the Server service before signing changes are active; hardening only recommends a restart. Hardening never restarts the service or reboots the machine.' }
            OsSupport       = @{
                Win10      = @{ Status = 'Supported'; Note = '' }
                Win11      = @{ Status = 'Supported'; Note = '' }
                Server2016 = @{ Status = 'Supported'; Note = 'Honored on 2016; SMB2 and later negotiate signing regardless of this legacy value.' }
                Server2019 = @{ Status = 'Supported'; Note = '' }
                Server2022 = @{ Status = 'Supported'; Note = '' }
                Server2025 = @{ Status = 'Supported'; Note = '' }
            }
            DomainPrecedence = @{ Overlaps = @('CCDC v1 Domain Common Baseline'); Interaction = 'CCDC v1 Domain Common Baseline sets this same value. On domain members the domain GPO wins over local policy; the local value only matters on standalone machines or when the domain GPO is not linked.' }
            Readback        = @{ Method = 'RegistryRead'; Expected = '1' }
            Default         = 'Enabled'
        },
        @{
            Id              = 'SmbAccess.SigningRequire'
            Channel         = 'RegistryPolicy'
            Key             = 'HKLM\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters'
            ValueName       = 'RequireSecuritySignature'
            Type            = 'REG_DWORD'
            Data            = 1
            Effect          = 'Requires SMB message signing on the SMB server, which blocks SMB relay attacks.'
            SafetyRationale = 'Recorded decision: stays Default Enabled in this Gate None section, with a whole-section skip available. This default has a known compatibility risk and conflicts with the general exclusion of settings that can break scored services; retain the recorded choice for explicit user review, not as proof that scoring clients are unaffected. Microsoft documents that a peer requiring signing cannot connect to a peer that does not support or require it. This does not change SSH, RDP or WinRM. Source: https://learn.microsoft.com/en-us/windows-server/storage/file-server/smb-signing-overview.'
            BreakageRisk    = @{ Level = 'High'; AcceptedDefaultOn = $true; Text = 'Any client or scored probe that cannot negotiate SMB signing can be refused; test scored SMB services before applying. The recorded default remains subject to user review. Accepted risk, keep default-on: the user accepted default-on for this entry despite its high breakage risk.' }
            RequiresReboot  = @{ Value = $false; Note = 'No reboot is forced. Microsoft registry-change guidance calls for restarting the Server service before signing changes are active; hardening only recommends a restart. Hardening never restarts the service or reboots the machine.' }
            OsSupport       = @{
                Win10      = @{ Status = 'Supported'; Note = '' }
                Win11      = @{ Status = 'Supported'; Note = '' }
                Server2016 = @{ Status = 'Supported'; Note = 'Honored on 2016. Servers 2016+ default to signing required only on DCs; member and standalone servers do not, so this changes behavior there.' }
                Server2019 = @{ Status = 'Supported'; Note = '' }
                Server2022 = @{ Status = 'Supported'; Note = '' }
                Server2025 = @{ Status = 'Supported'; Note = '' }
            }
            DomainPrecedence = @{ Overlaps = @('CCDC v1 Domain Common Baseline'); Interaction = 'CCDC v1 Domain Common Baseline sets this same value. On domain members the domain GPO wins over local policy; the local value only matters on standalone machines or when the domain GPO is not linked.' }
            Readback        = @{ Method = 'RegistryRead'; Expected = '1' }
            Default         = 'Enabled'
        },
        @{
            Id              = 'SmbAccess.RestrictAnonymous'
            Channel         = 'RegistryPolicy'
            Key             = 'HKLM\SYSTEM\CurrentControlSet\Control\Lsa'
            ValueName       = 'RestrictAnonymous'
            Type            = 'REG_DWORD'
            Data            = 1
            Effect          = 'Blocks anonymous (null session) enumeration of SAM accounts and shares.'
            SafetyRationale = 'Recorded default-on decision retained for user review. This can break a scored workflow that depends on anonymous SAM/share enumeration, so it conflicts with the general default exclusion for scored-service breakage. Authenticated access and SSH/RDP/WinRM are not directly changed. Check dependencies before applying or skip the section.'
            BreakageRisk    = @{ Level = 'High'; AcceptedDefaultOn = $true; Text = 'Legacy inventory, trust, or scored-service workflows that enumerate shares or accounts anonymously can fail; inspect the competition service requirements before applying. Accepted risk, keep default-on: the user accepted default-on for this entry despite its high breakage risk.' }
            RequiresReboot  = @{ Value = $false; Note = 'Not forced. Hardening never reboots the machine.' }
            OsSupport       = @{
                Win10      = @{ Status = 'Supported'; Note = '' }
                Win11      = @{ Status = 'Supported'; Note = '' }
                Server2016 = @{ Status = 'Supported'; Note = 'Honored on 2016.' }
                Server2019 = @{ Status = 'Supported'; Note = '' }
                Server2022 = @{ Status = 'Supported'; Note = '' }
                Server2025 = @{ Status = 'Supported'; Note = '' }
            }
            DomainPrecedence = @{ Overlaps = @('CCDC v1 Domain Common Baseline', 'CCDC v1 SMB Access'); Interaction = 'CCDC v1 Domain Common Baseline and CCDC v1 SMB Access set this same value. On domain members the domain GPO wins over local policy; the local value only matters on standalone machines or when the domain GPO is not linked.' }
            Readback        = @{ Method = 'RegistryRead'; Expected = '1' }
            Default         = 'Enabled'
        },
        @{
            Id              = 'SmbAccess.RestrictAnonymousSam'
            Channel         = 'RegistryPolicy'
            Key             = 'HKLM\SYSTEM\CurrentControlSet\Control\Lsa'
            ValueName       = 'RestrictAnonymousSAM'
            Type            = 'REG_DWORD'
            Data            = 1
            Effect          = 'Blocks anonymous enumeration of SAM accounts.'
            SafetyRationale = 'Recorded default-on decision retained for user review. Although this is the OS default, pinning it can break a scored workflow that depends on anonymous SAM enumeration; this conflicts with the general default exclusion for scored-service breakage. Check dependencies before applying or skip the section.'
            BreakageRisk    = @{ Level = 'High'; AcceptedDefaultOn = $true; Text = 'Anonymous account enumeration by legacy inventory or scored-service tooling is refused. Accepted risk, keep default-on: the user accepted default-on for this entry despite its high breakage risk.' }
            RequiresReboot  = @{ Value = $false; Note = 'Not forced. Hardening never reboots the machine.' }
            OsSupport       = @{
                Win10      = @{ Status = 'Supported'; Note = 'Default is already 1.' }
                Win11      = @{ Status = 'Supported'; Note = 'Default is already 1.' }
                Server2016 = @{ Status = 'Supported'; Note = 'Honored on 2016; default already 1.' }
                Server2019 = @{ Status = 'Supported'; Note = '' }
                Server2022 = @{ Status = 'Supported'; Note = '' }
                Server2025 = @{ Status = 'Supported'; Note = '' }
            }
            DomainPrecedence = @{ Overlaps = @('CCDC v1 Domain Common Baseline', 'CCDC v1 SMB Access'); Interaction = 'CCDC v1 Domain Common Baseline and CCDC v1 SMB Access set this same value. On domain members the domain GPO wins over local policy; the local value only matters on standalone machines or when the domain GPO is not linked.' }
            Readback        = @{ Method = 'RegistryRead'; Expected = '1' }
            Default         = 'Enabled'
        },
        @{
            Id              = 'SmbAccess.EveryoneExcludesAnonymous'
            Channel         = 'RegistryPolicy'
            Key             = 'HKLM\SYSTEM\CurrentControlSet\Control\Lsa'
            ValueName       = 'EveryoneIncludesAnonymous'
            Type            = 'REG_DWORD'
            Data            = 0
            Effect          = 'Keeps the anonymous user out of the Everyone group, so Everyone ACLs do not grant anonymous access.'
            SafetyRationale = 'Recorded default-on decision retained for user review. This is the OS default, but a scored share or service relying on anonymous access through Everyone can fail; this conflicts with the general default exclusion for scored-service breakage. Check dependencies before applying or skip the section.'
            BreakageRisk    = @{ Level = 'High'; AcceptedDefaultOn = $true; Text = 'A scored share or service that depends on anonymous access via Everyone stops working for unauthenticated clients. Accepted risk, keep default-on: the user accepted default-on for this entry despite its high breakage risk.' }
            RequiresReboot  = @{ Value = $false; Note = 'Not forced. Hardening never reboots the machine.' }
            OsSupport       = @{
                Win10      = @{ Status = 'Supported'; Note = 'Default is already 0.' }
                Win11      = @{ Status = 'Supported'; Note = 'Default is already 0.' }
                Server2016 = @{ Status = 'Supported'; Note = 'Honored on 2016; default already 0.' }
                Server2019 = @{ Status = 'Supported'; Note = '' }
                Server2022 = @{ Status = 'Supported'; Note = '' }
                Server2025 = @{ Status = 'Supported'; Note = '' }
            }
            DomainPrecedence = @{ Overlaps = @('CCDC v1 Domain Common Baseline', 'CCDC v1 SMB Access'); Interaction = 'CCDC v1 Domain Common Baseline and CCDC v1 SMB Access set this same value. On domain members the domain GPO wins over local policy; the local value only matters on standalone machines or when the domain GPO is not linked.' }
            Readback        = @{ Method = 'RegistryRead'; Expected = '0' }
            Default         = 'Enabled'
        },
        @{
            Id              = 'SmbAccess.RestrictNullSessAccess'
            Channel         = 'RegistryPolicy'
            Key             = 'HKLM\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters'
            ValueName       = 'RestrictNullSessAccess'
            Type            = 'REG_DWORD'
            Data            = 1
            Effect          = 'Restricts null-session (anonymous) access to named pipes and shares on the SMB server.'
            SafetyRationale = 'Recorded default-on decision retained for user review. Value 1 is the OS default, but a scored share or service that depends on null-session access can fail; this conflicts with the general default exclusion for scored-service breakage. Check dependencies before applying or skip the section. Authenticated SMB, SSH, RDP and WinRM are not directly changed.'
            BreakageRisk    = @{ Level = 'High'; AcceptedDefaultOn = $true; Text = 'Anonymous clients lose access to named pipes and shares exposed via null session; a scored share that relies on it can break. The recorded default remains subject to user review. Accepted risk, keep default-on: the user accepted default-on for this entry despite its high breakage risk.' }
            RequiresReboot  = @{ Value = $false; Note = 'No reboot is forced. Microsoft documentation does not establish the activation timing of this specific restriction after policy import; live values and runtime behavior are Untested. Hardening never restarts services or reboots the machine.' }
            OsSupport       = @{
                Win10      = @{ Status = 'Supported'; Note = 'Default is already 1.' }
                Win11      = @{ Status = 'Supported'; Note = 'Default is already 1.' }
                Server2016 = @{ Status = 'Supported'; Note = 'Honored on 2016; default already 1.' }
                Server2019 = @{ Status = 'Supported'; Note = '' }
                Server2022 = @{ Status = 'Supported'; Note = '' }
                Server2025 = @{ Status = 'Supported'; Note = '' }
            }
            DomainPrecedence = @{ Overlaps = @('CCDC v1 Domain Common Baseline', 'CCDC v1 SMB Access'); Interaction = 'CCDC v1 Domain Common Baseline and CCDC v1 SMB Access set this same value. On domain members the domain GPO wins over local policy; the local value only matters on standalone machines or when the domain GPO is not linked.' }
            Readback        = @{ Method = 'RegistryRead'; Expected = '1' }
            Default         = 'Enabled'
        },
        @{
            Id              = 'SmbAccess.Smb1ClientDriverDisabled'
            Channel         = 'RegistryPolicy'
            Key             = 'HKLM\SYSTEM\CurrentControlSet\Services\mrxsmb10'
            ValueName       = 'Start'
            Type            = 'REG_DWORD'
            Data            = 4
            Effect          = 'Disables the SMB1 client driver (mrxsmb10) so this machine cannot connect out over SMB1. Replaces the client side of the removed Mitigate-EternalBlue step.'
            SafetyRationale = 'Paired with SmbAccess.Smb1ClientDependency, which drops mrxsmb10 from the Workstation service dependencies so the Workstation service still starts. Microsoft documents this pair as the way to turn off the SMB1 client. It does not touch SMB2/3, SSH, RDP or WinRM.'
            BreakageRisk    = @{ Level = 'Low'; Text = 'Outbound connections from this machine to SMB1-only servers (XP, old NAS or embedded devices) fail.' }
            RequiresReboot  = @{ Value = $false; Note = 'No reboot is forced. The SMB1 client driver and Workstation service dependency list are read at service start, so a restart is recommended; hardening never restarts services or reboots the machine. Live driver state is Untested here.' }
            OsSupport       = @{
                Win10      = @{ Status = 'Supported'; Note = 'Applies when the SMB1 client optional feature is installed; otherwise the driver is already absent.' }
                Win11      = @{ Status = 'Supported'; Note = 'The SMB1 client is not installed by default on current builds; the value is a guard.' }
                Server2016 = @{ Status = 'Supported'; Note = 'SMB1 client is present by default on 2016, so this matters there.' }
                Server2019 = @{ Status = 'Supported'; Note = '' }
                Server2022 = @{ Status = 'Supported'; Note = '' }
                Server2025 = @{ Status = 'Supported'; Note = '' }
            }
            DomainPrecedence = @{ Overlaps = @('None'); Interaction = 'No CCDC v1 domain GPO sets this value (domain-gpo-reference.json), so nothing overrides it. On domain members the domain GPO wins over local policy, but there is no conflict here.' }
            Readback        = @{ Method = 'RegistryRead'; Expected = '4' }
            Default         = 'Enabled'
        },
        @{
            Id              = 'SmbAccess.Smb1ClientDependency'
            Channel         = 'RegistryPolicy'
            Key             = 'HKLM\SYSTEM\CurrentControlSet\Services\LanmanWorkstation'
            ValueName       = 'DependOnService'
            Type            = 'REG_MULTI_SZ'
            Data            = @('Bowser', 'MRxSmb20', 'NSI')
            Effect          = 'Sets the Workstation (SMB client) service dependencies to Bowser, MRxSmb20 and NSI, without MRxSmb10, so the SMB1 client driver can stay disabled.'
            SafetyRationale = 'Without this, disabling mrxsmb10 can stop the Workstation service from starting where the SMB1 client is installed. The list matches the default on builds that do not ship the SMB1 client.'
            BreakageRisk    = @{ Level = 'Low'; Text = 'If a future OS adds a required Workstation dependency this list would omit it; supported releases use exactly these three.' }
            RequiresReboot  = @{ Value = $false; Note = 'No reboot is forced. The SMB1 client driver and Workstation service dependency list are read at service start, so a restart is recommended; hardening never restarts services or reboots the machine. Live driver state is Untested here.' }
            OsSupport       = @{
                Win10      = @{ Status = 'Supported'; Note = 'Applies when the SMB1 client optional feature is installed; otherwise the driver is already absent.' }
                Win11      = @{ Status = 'Supported'; Note = 'The SMB1 client is not installed by default on current builds; the value is a guard.' }
                Server2016 = @{ Status = 'Supported'; Note = 'SMB1 client is present by default on 2016, so this matters there.' }
                Server2019 = @{ Status = 'Supported'; Note = '' }
                Server2022 = @{ Status = 'Supported'; Note = '' }
                Server2025 = @{ Status = 'Supported'; Note = '' }
            }
            DomainPrecedence = @{ Overlaps = @('None'); Interaction = 'No CCDC v1 domain GPO sets this value (domain-gpo-reference.json), so nothing overrides it. On domain members the domain GPO wins over local policy, but there is no conflict here.' }
            Readback        = @{ Method = 'RegistryRead'; Expected = 'Bowser;MRxSmb20;NSI' }
            Default         = 'Enabled'
        },
        @{
            Id              = 'SmbAccess.GuestAccountDisabled'
            Channel         = 'SecurityTemplate'
            TemplateSection = 'System Access'
            TemplateKey     = 'EnableGuestAccount'
            TemplateValue   = '0'
            RestoreSource   = 'LGPO /b security-template backup: System Access\EnableGuestAccount'
            Effect          = 'Disables the built-in Guest account through the local security template.'
            SafetyRationale = 'Recorded default-on decision retained for user review. Microsoft recommends disabling guest SMB access where it is not already disabled by default, but that guidance concerns SMB guest logons and is not the same setting as this local built-in Guest account control. This changes only Guest, not Administrator or operator accounts, but can break a scored workflow that explicitly depends on Guest; verify dependencies before applying or skip the section.'
            BreakageRisk    = @{ Level = 'High'; AcceptedDefaultOn = $true; Text = 'A scored service or workflow explicitly using the built-in Guest account can fail; default OS state and runtime behavior have not been verified in this catalog. Accepted risk, keep default-on: the user accepted default-on for this entry despite its high breakage risk.' }
            RequiresReboot  = @{ Value = $false; Note = 'No reboot is forced. Security-template readback can confirm the stored setting, but activation timing and Guest-dependent runtime behavior are Untested. Hardening never reboots the machine.' }
            OsSupport       = @{
                Win10      = @{ Status = 'Supported'; Note = '' }
                Win11      = @{ Status = 'Supported'; Note = '' }
                Server2016 = @{ Status = 'Supported'; Note = 'System Access EnableGuestAccount is supported by the security template.' }
                Server2019 = @{ Status = 'Supported'; Note = '' }
                Server2022 = @{ Status = 'Supported'; Note = '' }
                Server2025 = @{ Status = 'Supported'; Note = '' }
            }
            DomainPrecedence = @{ Overlaps = @('CCDC v1 SMB Access'); Interaction = 'CCDC v1 SMB Access sets this same System Access value. On domain members the domain GPO wins over local policy; the local setting applies on standalone machines or where that GPO is not linked.' }
            Readback        = @{ Method = 'SecEditExport'; Expected = '0' }
            Default         = 'Enabled'
        }
    )
}
