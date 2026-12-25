@{
    # Opt-in strict authentication values split out of the common baseline (candidates C6-C9, C11, C12, task 10).
    # They cannot live in CommonBaseline (Gate None holds only Default Enabled entries); the operator passes the
    # StrictAuth switch to apply them. Every value can break scored-service clients, so none is a default.
    # C10 (RunAsPPL) is in LsaProtection (default-on since task 044) because it needs a reboot and has a UEFI-lock caveat.
    Id                = 'CommonBaselineStrict'
    DisplayName       = 'CCDC v1 Local Common Baseline (Strict)'
    Title             = 'Common Baseline (Strict)'
    Description       = 'Opt-in strict authentication subset of the common baseline: SMB client signing required, NTLMv2-only (LmCompatibilityLevel 5), NTLM 128-bit session security for client and server, remote SAM restricted to Administrators, and LDAP client signing required.'
    Purpose           = 'Stronger authentication hardening for machines whose scored services and clients are known to handle SMB signing, NTLMv2 and LDAP signing. Mirrors the reviewed Accept-OptIn rows of CCDC v1 Domain Common Baseline; never applied by default.'
    DomainCounterpart = @('CCDC v1 Domain Common Baseline')
    FrozenSteps       = 'New'
    Channels          = @('RegistryPolicy')
    Gate              = 'OptIn:StrictAuth'
    DefaultEnabled    = $false
    ApplySemantics    = 'Opt-in switch StrictAuth, default off: applied only when the operator passes StrictAuth. Test scored services (Samba/NAS shares, printers, scanners, old clients) first. Precedence: on domain members the domain GPO wins over local policy.'
    Verification      = 'Read-only: LGPO /parse of the machine policy plus registry reads of each value. Reports NoEvidence where the read cannot run; never mutates and never downloads.'
    BackupKeys        = @('HKLM\SYSTEM\CurrentControlSet\Services\LanmanWorkstation\Parameters', 'HKLM\SYSTEM\CurrentControlSet\Control\Lsa', 'HKLM\SYSTEM\CurrentControlSet\Control\Lsa\MSV1_0', 'HKLM\SYSTEM\CurrentControlSet\Services\LDAP')
    Entries           = @(
        @{
            Id              = 'CommonBaselineStrict.SmbClientSigningRequired'
            Channel         = 'RegistryPolicy'
            Key             = 'HKLM\SYSTEM\CurrentControlSet\Services\LanmanWorkstation\Parameters'
            ValueName       = 'RequireSecuritySignature'
            Type            = 'REG_DWORD'
            Data            = 1
            Effect          = 'Makes the SMB client refuse to talk to servers that do not sign SMB traffic, blocking SMB relay and tamper attacks from the client side.'
            SafetyRationale = 'OptIn only. The client can no longer connect to SMB servers that do not support signing, so it is not a silent default. Local SSH, RDP and WinRM access and inbound SMB are unchanged. Pairs with the Default-enabled client signing value (EnableSecuritySignature=1) in CommonBaseline.'
            BreakageRisk    = @{ Level = 'High'; Text = 'Scored boxes that read files from Samba, NAS appliances, old printers or scanners with SMB signing off lose that connection (shares fail with an access or signing error).' }
            RequiresReboot  = @{ Value = $false; Note = 'No reboot is forced. Microsoft registry-change guidance calls for restarting the Workstation service; policy/live activation is not immediate evidence. Hardening never restarts the service.' }
            OsSupport       = @{
                Win10      = @{ Status = 'Supported'; Note = 'Honored.' }
                Win11      = @{ Status = 'Supported'; Note = 'Honored.' }
                Server2016 = @{ Status = 'Supported'; Note = 'Honored.' }
                Server2019 = @{ Status = 'Supported'; Note = 'Honored.' }
                Server2022 = @{ Status = 'Supported'; Note = 'Honored.' }
                Server2025 = @{ Status = 'Supported'; Note = 'Honored.' }
            }
            DomainPrecedence = @{ Overlaps = @('CCDC v1 Domain Common Baseline'); Interaction = 'CCDC v1 Domain Common Baseline sets this same value. On domain members the domain GPO wins over local policy; the local value only matters on standalone machines or when the domain GPO is not linked.' }
            Readback        = @{ Method = 'RegistryRead'; Expected = '1' }
            Default         = 'OptIn'
        }
        @{
            Id              = 'CommonBaselineStrict.LmCompatibilityLevel5'
            Channel         = 'RegistryPolicy'
            Key             = 'HKLM\SYSTEM\CurrentControlSet\Control\Lsa'
            ValueName       = 'LmCompatibilityLevel'
            Type            = 'REG_DWORD'
            Data            = 5
            Effect          = 'Sends and accepts NTLMv2 only; domain controllers (and this host) refuse LM and NTLMv1 authentication.'
            SafetyRationale = 'OptIn only. Removes the weak LM/NTLMv1 challenge-response paths that make captured hashes easy to crack. Kerberos, SSH, RDP and WinRM (Kerberos/NTLMv2) are unaffected, but old clients are cut off, so it must be a deliberate switch.'
            BreakageRisk    = @{ Level = 'High'; Text = 'Old Samba (pre-3.0 style), scanners, printers, legacy appliances and any scored service that authenticates with LM or NTLMv1 stop logging in.' }
            RequiresReboot  = @{ Value = $false; Note = 'No reboot is forced. Hardening never reboots the machine.' }
            OsSupport       = @{
                Win10      = @{ Status = 'Supported'; Note = 'Honored; level 5 is the strictest client+server setting.' }
                Win11      = @{ Status = 'Supported'; Note = 'Honored; level 5 is the strictest client+server setting.' }
                Server2016 = @{ Status = 'Supported'; Note = 'Honored; level 5 is the strictest client+server setting.' }
                Server2019 = @{ Status = 'Supported'; Note = 'Honored; level 5 is the strictest client+server setting.' }
                Server2022 = @{ Status = 'Supported'; Note = 'Honored; level 5 is the strictest client+server setting.' }
                Server2025 = @{ Status = 'Supported'; Note = 'Honored; level 5 is the strictest client+server setting.' }
            }
            DomainPrecedence = @{ Overlaps = @('None'); Interaction = 'No domain GPO in this repo sets this value, so there is no precedence conflict. On domain members a domain GPO or a non-CCDC policy could still set it and would win over local policy.' }
            Readback        = @{ Method = 'RegistryRead'; Expected = '5' }
            Default         = 'OptIn'
        }
        @{
            Id              = 'CommonBaselineStrict.NtlmMinClientSec128'
            Channel         = 'RegistryPolicy'
            Key             = 'HKLM\SYSTEM\CurrentControlSet\Control\Lsa\MSV1_0'
            ValueName       = 'NTLMMinClientSec'
            Type            = 'REG_DWORD'
            Data            = 537395200
            Effect          = 'Requires NTLMv2 session security and 128-bit encryption for outbound NTLM (0x20080000 = 537395200).'
            SafetyRationale = 'OptIn only. Raises the floor for NTLM sessions this host starts, same breakage class as LmCompatibilityLevel=5. Kerberos and SSH paths are untouched.'
            BreakageRisk    = @{ Level = 'High'; Text = 'Outbound NTLM connections to servers that cannot negotiate NTLMv2 with 128-bit security (old Samba, NAS, appliances) fail.' }
            RequiresReboot  = @{ Value = $false; Note = 'No reboot is forced. Hardening never reboots the machine.' }
            OsSupport       = @{
                Win10      = @{ Status = 'Supported'; Note = 'Honored.' }
                Win11      = @{ Status = 'Supported'; Note = 'Honored.' }
                Server2016 = @{ Status = 'Supported'; Note = 'Honored.' }
                Server2019 = @{ Status = 'Supported'; Note = 'Honored.' }
                Server2022 = @{ Status = 'Supported'; Note = 'Honored.' }
                Server2025 = @{ Status = 'Supported'; Note = 'Honored.' }
            }
            DomainPrecedence = @{ Overlaps = @('CCDC v1 Domain Common Baseline'); Interaction = 'CCDC v1 Domain Common Baseline sets this same value. On domain members the domain GPO wins over local policy; the local value only matters on standalone machines or when the domain GPO is not linked.' }
            Readback        = @{ Method = 'RegistryRead'; Expected = '537395200' }
            Default         = 'OptIn'
        }
        @{
            Id              = 'CommonBaselineStrict.NtlmMinServerSec128'
            Channel         = 'RegistryPolicy'
            Key             = 'HKLM\SYSTEM\CurrentControlSet\Control\Lsa\MSV1_0'
            ValueName       = 'NTLMMinServerSec'
            Type            = 'REG_DWORD'
            Data            = 537395200
            Effect          = 'Requires NTLMv2 session security and 128-bit encryption for inbound NTLM (0x20080000 = 537395200).'
            SafetyRationale = 'OptIn only. Server side of NTLMMinClientSec. It rejects weak inbound NTLM clients, so it can cut off scored-service clients and is not a default. SSH, Kerberos, RDP with NLA over Kerberos and WinRM Kerberos paths are unaffected.'
            BreakageRisk    = @{ Level = 'High'; Text = 'Clients of scored services that only offer NTLMv1 or 56-bit sessions (old Samba clients, scanners, legacy apps) are rejected.' }
            RequiresReboot  = @{ Value = $false; Note = 'No reboot is forced. Hardening never reboots the machine.' }
            OsSupport       = @{
                Win10      = @{ Status = 'Supported'; Note = 'Honored.' }
                Win11      = @{ Status = 'Supported'; Note = 'Honored.' }
                Server2016 = @{ Status = 'Supported'; Note = 'Honored.' }
                Server2019 = @{ Status = 'Supported'; Note = 'Honored.' }
                Server2022 = @{ Status = 'Supported'; Note = 'Honored.' }
                Server2025 = @{ Status = 'Supported'; Note = 'Honored.' }
            }
            DomainPrecedence = @{ Overlaps = @('CCDC v1 Domain Common Baseline'); Interaction = 'CCDC v1 Domain Common Baseline sets this same value. On domain members the domain GPO wins over local policy; the local value only matters on standalone machines or when the domain GPO is not linked.' }
            Readback        = @{ Method = 'RegistryRead'; Expected = '537395200' }
            Default         = 'OptIn'
        }
        @{
            Id              = 'CommonBaselineStrict.RestrictRemoteSamAdminsOnly'
            Channel         = 'RegistryPolicy'
            Key             = 'HKLM\SYSTEM\CurrentControlSet\Control\Lsa'
            ValueName       = 'RestrictRemoteSAM'
            Type            = 'REG_SZ'
            Data            = 'O:BAG:BAD:(A;;RC;;;BA)'
            Effect          = 'Limits remote SAM enumeration (SAMR calls) to members of Administrators, which blocks anonymous and low-privilege account and group enumeration.'
            SafetyRationale = 'OptIn only. The value is the OS default on Windows 10 1607+/Server 2016+, so on supported releases this mostly guards against re-widening. Administrator access, SSH, RDP and WinRM are untouched; only non-admin remote SAMR callers are affected.'
            BreakageRisk    = @{ Level = 'Medium'; Text = 'Non-admin tools or services that enumerate local users and groups remotely through SAMR fail; scored services rarely do this.' }
            RequiresReboot  = @{ Value = $false; Note = 'No reboot is forced. Hardening never reboots the machine.' }
            OsSupport       = @{
                Win10      = @{ Status = 'Supported'; Note = 'Honored; default is already admin-only.' }
                Win11      = @{ Status = 'Supported'; Note = 'Honored; default is already admin-only.' }
                Server2016 = @{ Status = 'Supported'; Note = 'Honored on 2016 (build 1607+); the default is already admin-only, so no 2016 gap.' }
                Server2019 = @{ Status = 'Supported'; Note = 'Honored; default is already admin-only.' }
                Server2022 = @{ Status = 'Supported'; Note = 'Honored; default is already admin-only.' }
                Server2025 = @{ Status = 'Supported'; Note = 'Honored; default is already admin-only.' }
            }
            DomainPrecedence = @{ Overlaps = @('CCDC v1 Domain Common Baseline'); Interaction = 'CCDC v1 Domain Common Baseline sets this same value. On domain members the domain GPO wins over local policy; the local value only matters on standalone machines or when the domain GPO is not linked.' }
            Readback        = @{ Method = 'RegistryRead'; Expected = 'O:BAG:BAD:(A;;RC;;;BA)' }
            Default         = 'OptIn'
        }
        @{
            Id              = 'CommonBaselineStrict.LdapClientIntegrityRequireSigning'
            Channel         = 'RegistryPolicy'
            Key             = 'HKLM\SYSTEM\CurrentControlSet\Services\LDAP'
            ValueName       = 'LDAPClientIntegrity'
            Type            = 'REG_DWORD'
            Data            = 2
            Effect          = 'Requires LDAP signing for LDAP binds made from this host (2 = require signing).'
            SafetyRationale = 'OptIn only. Prevents unsigned LDAP binds from this client being tampered with or relayed. Only outbound LDAP from this machine is affected; SSH, RDP, WinRM and SMB paths are untouched.'
            BreakageRisk    = @{ Level = 'Medium'; Text = 'Applications on this host that perform simple LDAP binds to directory servers that do not support signing fail to bind.' }
            RequiresReboot  = @{ Value = $false; Note = 'No reboot is forced. Hardening never reboots the machine.' }
            OsSupport       = @{
                Win10      = @{ Status = 'Supported'; Note = 'Honored.' }
                Win11      = @{ Status = 'Supported'; Note = 'Honored.' }
                Server2016 = @{ Status = 'Supported'; Note = 'Honored.' }
                Server2019 = @{ Status = 'Supported'; Note = 'Honored.' }
                Server2022 = @{ Status = 'Supported'; Note = 'Honored.' }
                Server2025 = @{ Status = 'Supported'; Note = 'Honored.' }
            }
            DomainPrecedence = @{ Overlaps = @('CCDC v1 Domain Common Baseline'); Interaction = 'CCDC v1 Domain Common Baseline sets this same value. On domain members the domain GPO wins over local policy; the local value only matters on standalone machines or when the domain GPO is not linked.' }
            Readback        = @{ Method = 'RegistryRead'; Expected = '2' }
            Default         = 'OptIn'
        }
    )
}
