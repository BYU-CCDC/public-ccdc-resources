@{
    # LSA protection (candidate C10, task 10). Own section because it needs a reboot and has a UEFI-lock caveat, so it can
    # be skipped independently (-SkipSection LsaProtection). Default-on since 2026-12-20 (task 044, user ruling: local
    # hardening enables RunAsPPL like the domain Common Baseline does); it was opt-in before.
    # Decision: Data = 2 (no UEFI lock). The shipped domain Common Baseline backup ({208BD30B-...}, domain-gpo-reference.json)
    # also sets 2, so local and domain agree and deleting the policy undoes it. (The older report
    # gpo-v1/.../Reports/CCDC_v1_Domain_Common_Baseline.xml still shows 1; it predates the re-export and is not the bundled backup.)
    # Microsoft documents value 2 enforcement on Windows 11 22H2+; enforcement on other listed OS families (value 1 is the
    # documented mode there) is not established by that source and remains unverified, so on those hosts the value is stored
    # but protection is not proven.
    Id                = 'LsaProtection'
    DisplayName       = 'CCDC v1 Local LSA Protection'
    Title             = 'LSA Protection'
    Description       = 'Default-on LSASS protected-process mode (RunAsPPL=2, no UEFI lock), matching the domain Common Baseline value and documented as enforced on Windows 11 22H2 and later. Requires a reboot to take effect.'
    Purpose           = 'Where RunAsPPL=2 is enforced, it protects LSASS from unsigned plug-ins and credential-dumping access. Microsoft documents value 2 enforcement for Windows 11 22H2 and later, not server releases; other OS support remains unestablished, so on those hosts this matches the domain GPO value without proving protection.'
    DomainCounterpart = @('CCDC v1 Domain Common Baseline')
    FrozenSteps       = 'New'
    Channels          = @('RegistryPolicy')
    Gate              = 'None'
    DefaultEnabled    = $true
    ApplySemantics    = 'Default: applied on every local hardening run (user ruling 2026-12-20: local matches the domain Common Baseline, which sets the same RunAsPPL=2) unless the operator skips the LsaProtection section (-SkipSection LsaProtection), for example on a host with non-Microsoft-signed LSA plug-ins. Enforcement is documented only for Windows 11 22H2 and later; on other OS families the value is stored but protection is not established. A reboot is required before protection can take effect; hardening never reboots. Precedence: the domain GPO CCDC v1 Domain Common Baseline sets the same value 2, so on domain members the domain GPO wins with the same value and no conflict; this section covers machines it does not reach.'
    Verification      = 'Read-only: LGPO /parse of the machine policy plus a registry read of Lsa RunAsPPL. Reports NoEvidence where the read cannot run; never mutates and never downloads.'
    BackupKeys        = @('HKLM\SYSTEM\CurrentControlSet\Control\Lsa')
    Entries           = @(
        @{
            Id              = 'LsaProtection.RunAsPplUnlocked'
            Channel         = 'RegistryPolicy'
            Key             = 'HKLM\SYSTEM\CurrentControlSet\Control\Lsa'
            ValueName       = 'RunAsPPL'
            Type            = 'REG_DWORD'
            Data            = 2
            Effect          = 'Requests LSASS Protected Process Light without configuring a UEFI variable (same value as the domain Common Baseline). Protection behavior is documented for Windows 11 22H2 and later only; setting the stored value on other OS families is not evidence of protection.'
            SafetyRationale = 'Default-on by user ruling 2026-12-20 so local matches the domain. Value 2 (not 1) by decision: value 1 configures a UEFI variable that deleting the policy does not undo, and the domain Common Baseline also uses 2. Known gap: enforcement of value 2 is documented only for Windows 11 22H2 and later; on Windows 10 and server releases the value is stored and the effect is unestablished (value 1 is the documented mode there), same as the domain GPO. Microsoft states value 2 is enforced on Windows 11 22H2 and later and requires restart. Source: [Microsoft Learn Configure added LSA protection](https://learn.microsoft.com/windows-server/security/credentials-protection-and-management/configuring-additional-lsa-protection). Stored policy or registry readback does not prove LSASS started protected. SSH, RDP and WinRM are unaffected.'
            BreakageRisk    = @{ Level = 'High'; AcceptedDefaultOn = $true; Text = 'Needs a reboot. Accepted risk, keep default-on: the user ruled 2026-12-20 that local hardening enables RunAsPPL like the domain Common Baseline. After it, LSA plug-ins that are not Microsoft-signed (some AV, smart-card and SSO modules, custom password filters) fail to load, and the first boot can show LSA load failures in the event log.' }
            RequiresReboot  = @{ Value = $false; Note = 'A reboot is required before LSASS runs protected (a default-on entry cannot set RequiresReboot, so it is recorded here). Hardening never reboots the machine; the operator must schedule the restart, outside scored uptime windows.' }
            OsSupport       = @{
                Win10      = @{ Status = 'Partial'; MinBuild = 1; Note = 'Microsoft documents value 2 enforcement only for Windows 11 22H2+; do not substitute value 1. Applied by default for domain parity (MinBuild = 1 only lets selection apply it; it is not a support claim) but protection is not established on this OS.' }
                Win11      = @{ Status = 'Partial'; MinBuild = 22000; Note = 'Value 2 is honored on 22H2 and later only; on 21H2 the value is not honored (LSA stays unprotected), so confirm the build first.' }
                Server2016 = @{ Status = 'Partial'; MinBuild = 1; Note = 'Microsoft documents the LSA protection feature for Server 2016, but does not establish RunAsPPL value 2 enforcement there. Applied by default for domain parity but protection is not established here (no native evidence).' }
                Server2019 = @{ Status = 'Partial'; MinBuild = 1; Note = 'Microsoft documents the LSA protection feature for Server 2019, but does not establish RunAsPPL value 2 enforcement there. Applied by default for domain parity but protection is not established here (no native evidence).' }
                Server2022 = @{ Status = 'Partial'; MinBuild = 1; Note = 'Microsoft documents the LSA protection feature for Server 2022, but does not establish RunAsPPL value 2 enforcement there. Applied by default for domain parity but protection is not established here (no native evidence).' }
                Server2025 = @{ Status = 'Partial'; MinBuild = 1; Note = 'Microsoft documents the LSA protection feature for Server 2025, but does not establish RunAsPPL value 2 enforcement there. Applied by default for domain parity but protection is not established here (no native evidence).' }
            }
            DomainPrecedence = @{ Overlaps = @('CCDC v1 Domain Common Baseline'); Interaction = 'CCDC v1 Domain Common Baseline sets this same value 2 (domain-gpo-reference.json). On domain members the domain GPO wins over local policy; the local value only matters on standalone machines or when the domain GPO is not linked. Intentional overlap: local hardening enables RunAsPPL like the domain does (user ruling 2026-12-20).' }
            Readback        = @{ Method = 'RegistryRead'; Expected = '2' }
            Default         = 'Enabled'
        }
    )
}
