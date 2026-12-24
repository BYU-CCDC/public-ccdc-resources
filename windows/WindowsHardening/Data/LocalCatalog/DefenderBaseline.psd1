@{
    # Default-on local Defender policy keys (candidates D1-D13, task 19; default-on by user direction 2026-12-14). Mirrors CCDC v1 Domain Common Baseline as local policy.
    # Policy keys pin these settings: the module Enable-Defender Set-MpPreference calls can no longer change them while
    # the section is applied. Not frozen-step coverage (FrozenSteps New). ASR, Network Protection and Controlled Folder
    # Access (D15, D16) are held or excluded; see docs/local-catalog/candidates.md.
    Id                = 'DefenderBaseline'
    DisplayName       = 'CCDC v1 Local Defender Baseline'
    Title             = 'Defender Baseline'
    Description       = 'Default-on Defender policy keys: real-time, behavior, IOAV, on-access and script scanning on; heuristics, archive and removable-drive scanning on; MAPS Advanced; block at first sight; PUA protection; automatic server-role exclusions kept; update signatures on startup.'
    Purpose           = 'Policy-key equivalent of the module Enable-Defender preference calls, mirroring the CCDC v1 Domain Common Baseline GPO subset that is safe to review per entry. Gives standalone machines the same Defender posture as domain members.'
    DomainCounterpart = @('CCDC v1 Domain Common Baseline')
    FrozenSteps       = 'New'
    Channels          = @('RegistryPolicy')
    Gate              = 'None'
    DefaultEnabled    = $true
    ApplySemantics    = 'Default-on (Gate None, user direction 2026-12-14): applied on every local run unless skipped with -SkipSection DefenderBaseline. KNOWN THIRD-PARTY AV TENSION: these registry policy pins keep Defender real-time and behavior monitoring on and cannot be overridden by Set-MpPreference, so on a box with a third-party AV they force Defender on alongside it; the Enable-Defender gate (2026-12-14) stands down in that case but the policy pins still apply, and the machinery must warn. The policy keys pin these settings, so the module Enable-Defender Set-MpPreference calls can no longer change them while the section is applied (Enable-Defender reports them as policy-managed). With a third-party AV registered the module leaves real-time and behavior monitoring alone; the machinery must warn before pinning them on. Precedence: on domain members the CCDC v1 Domain Common Baseline GPO wins over local policy.'
    Verification      = 'Read-only: LGPO /parse of the machine policy plus registry reads of each value under the Defender policy keys. Reports NoEvidence where the read cannot run; never mutates and never downloads.'
    BackupKeys        = @(
        'HKLM\SOFTWARE\Policies\Microsoft\Windows Defender',
        'HKLM\SOFTWARE\Policies\Microsoft\Windows Defender\Real-Time Protection',
        'HKLM\SOFTWARE\Policies\Microsoft\Windows Defender\Scan',
        'HKLM\SOFTWARE\Policies\Microsoft\Windows Defender\Spynet',
        'HKLM\SOFTWARE\Policies\Microsoft\Windows Defender\Signature Updates'
    )
    Entries           = @(
        @{
            Id              = 'DefenderBaseline.RtpDisableRealtimeMonitoring'
            Channel         = 'RegistryPolicy'
            Key             = 'HKLM\SOFTWARE\Policies\Microsoft\Windows Defender\Real-Time Protection'
            ValueName       = 'DisableRealtimeMonitoring'
            Type            = 'REG_DWORD'
            Data            = 0
            Effect          = 'Pins Defender real-time monitoring on (DisableRealtimeMonitoring=0), so it cannot be switched off from the UI or Set-MpPreference.'
            SafetyRationale = 'Default-on with the section (user direction 2026-12-14). Real-time protection pins Defender RTP on, so Set-MpPreference cannot override it. WARNING: with a third-party AV registered the Enable-Defender gate stands down, but this policy pin still forces Defender RTP on next to the other AV. Local SSH, RDP and WinRM are unaffected.'
            BreakageRisk    = @{ Level = 'High'; AcceptedDefaultOn = $true; Text = 'Real-time scanning can quarantine scored web content, scripts or service binaries it flags, and adds CPU and disk load on small scored boxes. Accepted risk, keep default-on: the user directed this section default-on 2026-12-14.' }
            RequiresReboot  = @{ Value = $false; Note = 'Not forced. Defender reads policy on the next policy refresh; hardening never reboots the machine.' }
            OsSupport       = @{
                Win10      = @{ Status = 'Supported'; Note = 'Honored by Defender policy.' }
                Win11      = @{ Status = 'Supported'; Note = 'Honored by Defender policy.' }
                Server2016 = @{ Status = 'Supported'; Note = 'Honored by the inbox Defender policy.' }
                Server2019 = @{ Status = 'Supported'; Note = 'Honored by Defender policy.' }
                Server2022 = @{ Status = 'Supported'; Note = 'Honored by Defender policy.' }
                Server2025 = @{ Status = 'Supported'; Note = 'Honored by Defender policy.' }
            }
            DomainPrecedence = @{ Overlaps = @('CCDC v1 Domain Common Baseline'); Interaction = 'CCDC v1 Domain Common Baseline sets this same value. On domain members the domain GPO wins over local policy; the local value only matters on standalone machines or when the domain GPO is not linked.' }
            Readback        = @{ Method = 'RegistryRead'; Expected = '0' }
            Default         = 'Enabled'
        }
        @{
            Id              = 'DefenderBaseline.RtpDisableBehaviorMonitoring'
            Channel         = 'RegistryPolicy'
            Key             = 'HKLM\SOFTWARE\Policies\Microsoft\Windows Defender\Real-Time Protection'
            ValueName       = 'DisableBehaviorMonitoring'
            Type            = 'REG_DWORD'
            Data            = 0
            Effect          = 'Pins Defender behavior monitoring on.'
            SafetyRationale = 'Default-on with the section (user direction 2026-12-14). Same class as real-time monitoring: it pins a setting the module sets through Set-MpPreference, and with a third-party AV registered the module leaves behavior monitoring alone, so the machinery must warn. Operator access paths are unaffected.'
            BreakageRisk    = @{ Level = 'Medium'; Text = 'Adds CPU load and can flag legitimate admin tooling as suspicious behavior.' }
            RequiresReboot  = @{ Value = $false; Note = 'Not forced. Defender reads policy on the next policy refresh; hardening never reboots the machine.' }
            OsSupport       = @{
                Win10      = @{ Status = 'Supported'; Note = 'Honored by Defender policy.' }
                Win11      = @{ Status = 'Supported'; Note = 'Honored by Defender policy.' }
                Server2016 = @{ Status = 'Supported'; Note = 'Honored by the inbox Defender policy.' }
                Server2019 = @{ Status = 'Supported'; Note = 'Honored by Defender policy.' }
                Server2022 = @{ Status = 'Supported'; Note = 'Honored by Defender policy.' }
                Server2025 = @{ Status = 'Supported'; Note = 'Honored by Defender policy.' }
            }
            DomainPrecedence = @{ Overlaps = @('CCDC v1 Domain Common Baseline'); Interaction = 'CCDC v1 Domain Common Baseline sets this same value. On domain members the domain GPO wins over local policy; the local value only matters on standalone machines or when the domain GPO is not linked.' }
            Readback        = @{ Method = 'RegistryRead'; Expected = '0' }
            Default         = 'Enabled'
        }
        @{
            Id              = 'DefenderBaseline.RtpDisableIoavProtection'
            Channel         = 'RegistryPolicy'
            Key             = 'HKLM\SOFTWARE\Policies\Microsoft\Windows Defender\Real-Time Protection'
            ValueName       = 'DisableIOAVProtection'
            Type            = 'REG_DWORD'
            Data            = 0
            Effect          = 'Pins scanning of downloaded files and attachments on.'
            SafetyRationale = 'Default-on with the section (user direction 2026-12-14). Scans files as they are downloaded or opened from attachments; the module also enables this through Set-MpPreference. Operator access paths are unaffected.'
            BreakageRisk    = @{ Level = 'Medium'; Text = 'A downloaded file that Defender flags is blocked or quarantined, which can remove a scored-service payload or an operator tool.' }
            RequiresReboot  = @{ Value = $false; Note = 'Not forced. Defender reads policy on the next policy refresh; hardening never reboots the machine.' }
            OsSupport       = @{
                Win10      = @{ Status = 'Supported'; Note = 'Honored by Defender policy.' }
                Win11      = @{ Status = 'Supported'; Note = 'Honored by Defender policy.' }
                Server2016 = @{ Status = 'Supported'; Note = 'Honored by the inbox Defender policy.' }
                Server2019 = @{ Status = 'Supported'; Note = 'Honored by Defender policy.' }
                Server2022 = @{ Status = 'Supported'; Note = 'Honored by Defender policy.' }
                Server2025 = @{ Status = 'Supported'; Note = 'Honored by Defender policy.' }
            }
            DomainPrecedence = @{ Overlaps = @('CCDC v1 Domain Common Baseline'); Interaction = 'CCDC v1 Domain Common Baseline sets this same value. On domain members the domain GPO wins over local policy; the local value only matters on standalone machines or when the domain GPO is not linked.' }
            Readback        = @{ Method = 'RegistryRead'; Expected = '0' }
            Default         = 'Enabled'
        }
        @{
            Id              = 'DefenderBaseline.RtpDisableOnAccessProtection'
            Channel         = 'RegistryPolicy'
            Key             = 'HKLM\SOFTWARE\Policies\Microsoft\Windows Defender\Real-Time Protection'
            ValueName       = 'DisableOnAccessProtection'
            Type            = 'REG_DWORD'
            Data            = 0
            Effect          = 'Pins on-access file scanning on.'
            SafetyRationale = 'Default-on with the section (user direction 2026-12-14). Same class as real-time monitoring (D1). Third-party AV warning applies: Defender on-access scanning next to another AV can duplicate scanning and slow file I/O. Operator access paths are unaffected.'
            BreakageRisk    = @{ Level = 'High'; AcceptedDefaultOn = $true; Text = 'On-access scanning can quarantine scored content and slow disk-heavy scored services. Accepted risk, keep default-on: the user directed this section default-on 2026-12-14.' }
            RequiresReboot  = @{ Value = $false; Note = 'Not forced. Defender reads policy on the next policy refresh; hardening never reboots the machine.' }
            OsSupport       = @{
                Win10      = @{ Status = 'Supported'; Note = 'Honored by Defender policy.' }
                Win11      = @{ Status = 'Supported'; Note = 'Honored by Defender policy.' }
                Server2016 = @{ Status = 'Supported'; Note = 'Honored by the inbox Defender policy.' }
                Server2019 = @{ Status = 'Supported'; Note = 'Honored by Defender policy.' }
                Server2022 = @{ Status = 'Supported'; Note = 'Honored by Defender policy.' }
                Server2025 = @{ Status = 'Supported'; Note = 'Honored by Defender policy.' }
            }
            DomainPrecedence = @{ Overlaps = @('CCDC v1 Domain Common Baseline'); Interaction = 'CCDC v1 Domain Common Baseline sets this same value. On domain members the domain GPO wins over local policy; the local value only matters on standalone machines or when the domain GPO is not linked.' }
            Readback        = @{ Method = 'RegistryRead'; Expected = '0' }
            Default         = 'Enabled'
        }
        @{
            Id              = 'DefenderBaseline.RtpDisableScriptScanning'
            Channel         = 'RegistryPolicy'
            Key             = 'HKLM\SOFTWARE\Policies\Microsoft\Windows Defender\Real-Time Protection'
            ValueName       = 'DisableScriptScanning'
            Type            = 'REG_DWORD'
            Data            = 0
            Effect          = 'Pins AMSI script scanning on.'
            SafetyRationale = 'Default-on with the section (user direction 2026-12-14). Script scanning can block PowerShell or script tools that Defender flags as malicious, including operator utilities, so it is a deliberate switch. SSH, RDP and WinRM transport themselves are unaffected.'
            BreakageRisk    = @{ Level = 'Medium'; Text = 'Operator PowerShell tools or scored-service scripts that match Defender signatures are blocked at run time.' }
            RequiresReboot  = @{ Value = $false; Note = 'Not forced. Defender reads policy on the next policy refresh; hardening never reboots the machine.' }
            OsSupport       = @{
                Win10      = @{ Status = 'Supported'; Note = 'Honored by Defender policy.' }
                Win11      = @{ Status = 'Supported'; Note = 'Honored by Defender policy.' }
                Server2016 = @{ Status = 'Supported'; Note = 'Honored by the inbox Defender policy.' }
                Server2019 = @{ Status = 'Supported'; Note = 'Honored by Defender policy.' }
                Server2022 = @{ Status = 'Supported'; Note = 'Honored by Defender policy.' }
                Server2025 = @{ Status = 'Supported'; Note = 'Honored by Defender policy.' }
            }
            DomainPrecedence = @{ Overlaps = @('CCDC v1 Domain Common Baseline'); Interaction = 'CCDC v1 Domain Common Baseline sets this same value. On domain members the domain GPO wins over local policy; the local value only matters on standalone machines or when the domain GPO is not linked.' }
            Readback        = @{ Method = 'RegistryRead'; Expected = '0' }
            Default         = 'Enabled'
        }
        @{
            Id              = 'DefenderBaseline.ScanDisableRemovableDriveScanning'
            Channel         = 'RegistryPolicy'
            Key             = 'HKLM\SOFTWARE\Policies\Microsoft\Windows Defender\Scan'
            ValueName       = 'DisableRemovableDriveScanning'
            Type            = 'REG_DWORD'
            Data            = 0
            Effect          = 'Pins scanning of removable drives (USB media) on during full scans.'
            SafetyRationale = 'Default-on with the section (user direction 2026-12-14). Low risk: only affects scans that include removable media. Operator access paths are unaffected.'
            BreakageRisk    = @{ Level = 'Low'; Text = 'Full scans take longer when removable media is attached; otherwise no effect.' }
            RequiresReboot  = @{ Value = $false; Note = 'Not forced. Defender reads policy on the next policy refresh; hardening never reboots the machine.' }
            OsSupport       = @{
                Win10      = @{ Status = 'Supported'; Note = 'Honored by Defender policy.' }
                Win11      = @{ Status = 'Supported'; Note = 'Honored by Defender policy.' }
                Server2016 = @{ Status = 'Supported'; Note = 'Honored by the inbox Defender policy.' }
                Server2019 = @{ Status = 'Supported'; Note = 'Honored by Defender policy.' }
                Server2022 = @{ Status = 'Supported'; Note = 'Honored by Defender policy.' }
                Server2025 = @{ Status = 'Supported'; Note = 'Honored by Defender policy.' }
            }
            DomainPrecedence = @{ Overlaps = @('CCDC v1 Domain Common Baseline'); Interaction = 'CCDC v1 Domain Common Baseline sets this same value. On domain members the domain GPO wins over local policy; the local value only matters on standalone machines or when the domain GPO is not linked.' }
            Readback        = @{ Method = 'RegistryRead'; Expected = '0' }
            Default         = 'Enabled'
        }
        @{
            Id              = 'DefenderBaseline.ScanDisableHeuristics'
            Channel         = 'RegistryPolicy'
            Key             = 'HKLM\SOFTWARE\Policies\Microsoft\Windows Defender\Scan'
            ValueName       = 'DisableHeuristics'
            Type            = 'REG_DWORD'
            Data            = 0
            Effect          = 'Pins Defender heuristic detection on.'
            SafetyRationale = 'Default-on with the section (user direction 2026-12-14). Heuristics raise detection coverage but also the false-positive rate, which can quarantine scored files or operator tools. Operator access paths are unaffected.'
            BreakageRisk    = @{ Level = 'Medium'; Text = 'Higher false-positive rate: a scored service binary or script can be quarantined by a heuristic match.' }
            RequiresReboot  = @{ Value = $false; Note = 'Not forced. Defender reads policy on the next policy refresh; hardening never reboots the machine.' }
            OsSupport       = @{
                Win10      = @{ Status = 'Supported'; Note = 'Honored by Defender policy.' }
                Win11      = @{ Status = 'Supported'; Note = 'Honored by Defender policy.' }
                Server2016 = @{ Status = 'Supported'; Note = 'Honored by the inbox Defender policy.' }
                Server2019 = @{ Status = 'Supported'; Note = 'Honored by Defender policy.' }
                Server2022 = @{ Status = 'Supported'; Note = 'Honored by Defender policy.' }
                Server2025 = @{ Status = 'Supported'; Note = 'Honored by Defender policy.' }
            }
            DomainPrecedence = @{ Overlaps = @('CCDC v1 Domain Common Baseline'); Interaction = 'CCDC v1 Domain Common Baseline sets this same value. On domain members the domain GPO wins over local policy; the local value only matters on standalone machines or when the domain GPO is not linked.' }
            Readback        = @{ Method = 'RegistryRead'; Expected = '0' }
            Default         = 'Enabled'
        }
        @{
            Id              = 'DefenderBaseline.ScanDisableArchiveScanning'
            Channel         = 'RegistryPolicy'
            Key             = 'HKLM\SOFTWARE\Policies\Microsoft\Windows Defender\Scan'
            ValueName       = 'DisableArchiveScanning'
            Type            = 'REG_DWORD'
            Data            = 0
            Effect          = 'Pins scanning inside archive files (zip, cab) on.'
            SafetyRationale = 'Default-on with the section (user direction 2026-12-14). The module Enable-Defender sets this same preference through Set-MpPreference; it is not in the domain Defender baseline, so no domain GPO sets it. Operator access paths are unaffected.'
            BreakageRisk    = @{ Level = 'Low'; Text = 'Scans of large archives take longer and can add disk and CPU load.' }
            RequiresReboot  = @{ Value = $false; Note = 'Not forced. Defender reads policy on the next policy refresh; hardening never reboots the machine.' }
            OsSupport       = @{
                Win10      = @{ Status = 'Supported'; Note = 'Honored by Defender policy.' }
                Win11      = @{ Status = 'Supported'; Note = 'Honored by Defender policy.' }
                Server2016 = @{ Status = 'Supported'; Note = 'Honored by the inbox Defender policy.' }
                Server2019 = @{ Status = 'Supported'; Note = 'Honored by Defender policy.' }
                Server2022 = @{ Status = 'Supported'; Note = 'Honored by Defender policy.' }
                Server2025 = @{ Status = 'Supported'; Note = 'Honored by Defender policy.' }
            }
            DomainPrecedence = @{ Overlaps = @('None'); Interaction = 'No domain GPO in this repo sets this value, so there is no precedence conflict. On domain members a domain GPO or a non-CCDC policy could still set it and would win over local policy.' }
            Readback        = @{ Method = 'RegistryRead'; Expected = '0' }
            Default         = 'Enabled'
        }
        @{
            Id              = 'DefenderBaseline.SpynetReportingAdvanced'
            Channel         = 'RegistryPolicy'
            Key             = 'HKLM\SOFTWARE\Policies\Microsoft\Windows Defender\Spynet'
            ValueName       = 'SpynetReporting'
            Type            = 'REG_DWORD'
            Data            = 2
            Effect          = 'Sets Microsoft MAPS cloud reporting to Advanced (2), the same level the module Enable-Defender sets.'
            SafetyRationale = 'Default-on with the section (user direction 2026-12-14). User decision 2026-12-12: SpynetReporting=2 (Advanced MAPS), matching the module Enable-Defender (MAPSReporting Advanced). This now matches the domain Defender Baseline value, also 2 (Advanced MAPS) per the same user decision; domain and local are aligned. On domain members the domain GPO still wins over local policy. Pinning 2 keeps policy from holding MAPS below the Advanced level the module sets. Needs internet for cloud lookups and is harmless offline; Advanced sends additional file-level metadata to Microsoft.'
            BreakageRisk    = @{ Level = 'Low'; Text = 'Advanced MAPS sends more cloud telemetry to Microsoft than Basic (a data-egress consideration). Offline hosts see no change.' }
            RequiresReboot  = @{ Value = $false; Note = 'Not forced. Defender reads policy on the next policy refresh; hardening never reboots the machine.' }
            OsSupport       = @{
                Win10      = @{ Status = 'Supported'; Note = 'Honored by Defender policy.' }
                Win11      = @{ Status = 'Supported'; Note = 'Honored by Defender policy.' }
                Server2016 = @{ Status = 'Supported'; Note = 'Honored by the inbox Defender policy.' }
                Server2019 = @{ Status = 'Supported'; Note = 'Honored by Defender policy.' }
                Server2022 = @{ Status = 'Supported'; Note = 'Honored by Defender policy.' }
                Server2025 = @{ Status = 'Supported'; Note = 'Honored by Defender policy.' }
            }
            DomainPrecedence = @{ Overlaps = @('CCDC v1 Domain Common Baseline'); Interaction = 'CCDC v1 Domain Common Baseline sets this same value, also 2 (Advanced), per user decision 2026-12-12; domain and local are aligned. On domain members the domain GPO wins over local policy; the local value only matters on standalone machines or when the domain GPO is not linked.' }
            Readback        = @{ Method = 'RegistryRead'; Expected = '2' }
            Default         = 'Enabled'
        }
        @{
            Id              = 'DefenderBaseline.SpynetDisableBlockAtFirstSeen'
            Channel         = 'RegistryPolicy'
            Key             = 'HKLM\SOFTWARE\Policies\Microsoft\Windows Defender\Spynet'
            ValueName       = 'DisableBlockAtFirstSeen'
            Type            = 'REG_DWORD'
            Data            = 0
            Effect          = 'Pins block-at-first-sight (cloud-delivered blocking of new files) on.'
            SafetyRationale = 'Default-on with the section (user direction 2026-12-14). Needs MAPS cloud reporting; block-at-first-sight can hold a never-seen file while the cloud verdict returns, which can delay or block a scored payload. Server 2016 support is Partial and unverified.'
            BreakageRisk    = @{ Level = 'Medium'; Text = 'New or rare files can be blocked or delayed pending a cloud verdict.' }
            RequiresReboot  = @{ Value = $false; Note = 'Not forced. Defender reads policy on the next policy refresh; hardening never reboots the machine.' }
            OsSupport       = @{
                Win10      = @{ Status = 'Supported'; Note = 'Honored by Defender policy.' }
                Win11      = @{ Status = 'Supported'; Note = 'Honored by Defender policy.' }
                Server2016 = @{ Status = 'Partial'; Note = 'Gap: the Server 2016 inbox Defender may not honor this policy value; support is unverified (no lab evidence).' }
                Server2019 = @{ Status = 'Supported'; Note = 'Honored by Defender policy.' }
                Server2022 = @{ Status = 'Supported'; Note = 'Honored by Defender policy.' }
                Server2025 = @{ Status = 'Supported'; Note = 'Honored by Defender policy.' }
            }
            DomainPrecedence = @{ Overlaps = @('CCDC v1 Domain Common Baseline'); Interaction = 'CCDC v1 Domain Common Baseline sets this same value. On domain members the domain GPO wins over local policy; the local value only matters on standalone machines or when the domain GPO is not linked.' }
            Readback        = @{ Method = 'RegistryRead'; Expected = '0' }
            Default         = 'Enabled'
        }
        @{
            Id              = 'DefenderBaseline.PuaProtectionEnabled'
            Channel         = 'RegistryPolicy'
            Key             = 'HKLM\SOFTWARE\Policies\Microsoft\Windows Defender'
            ValueName       = 'PUAProtection'
            Type            = 'REG_DWORD'
            Data            = 1
            Effect          = 'Blocks potentially unwanted applications (PUA protection Enabled, value 1).'
            SafetyRationale = 'Default-on with the section (user direction 2026-12-14). PUA blocking can block admin and security tools the operators use. The module uses Enabled (Enforced mode) or AuditMode (Audit, the default); this entry pins the blocking value 1, so it is stricter than the module default. No domain GPO sets it. Server 2016 support is Partial and unverified.'
            BreakageRisk    = @{ Level = 'High'; AcceptedDefaultOn = $true; Text = 'Legitimate admin tools, key generators and bundled installers that Defender classes as PUA are blocked or removed. Accepted risk, keep default-on: the user directed this section default-on 2026-12-14.' }
            RequiresReboot  = @{ Value = $false; Note = 'Not forced. Defender reads policy on the next policy refresh; hardening never reboots the machine.' }
            OsSupport       = @{
                Win10      = @{ Status = 'Supported'; Note = 'Honored by Defender policy.' }
                Win11      = @{ Status = 'Supported'; Note = 'Honored by Defender policy.' }
                Server2016 = @{ Status = 'Partial'; Note = 'Gap: the Server 2016 inbox Defender may not honor this policy value; support is unverified (no lab evidence).' }
                Server2019 = @{ Status = 'Supported'; Note = 'Honored by Defender policy.' }
                Server2022 = @{ Status = 'Supported'; Note = 'Honored by Defender policy.' }
                Server2025 = @{ Status = 'Supported'; Note = 'Honored by Defender policy.' }
            }
            DomainPrecedence = @{ Overlaps = @('None'); Interaction = 'No domain GPO in this repo sets this value, so there is no precedence conflict. On domain members a domain GPO or a non-CCDC policy could still set it and would win over local policy.' }
            Readback        = @{ Method = 'RegistryRead'; Expected = '1' }
            Default         = 'Enabled'
        }
        @{
            Id              = 'DefenderBaseline.SignatureUpdateOnStartup'
            Channel         = 'RegistryPolicy'
            Key             = 'HKLM\SOFTWARE\Policies\Microsoft\Windows Defender\Signature Updates'
            ValueName       = 'UpdateOnStartUp'
            Type            = 'REG_DWORD'
            Data            = 1
            Effect          = 'Checks for Defender signature updates at startup.'
            SafetyRationale = 'Default-on with the section (user direction 2026-12-14). Only triggers an update check at boot; does not require internet to succeed.'
            BreakageRisk    = @{ Level = 'Low'; Text = 'None expected; a failed update check at startup is harmless.' }
            RequiresReboot  = @{ Value = $false; Note = 'Not forced. Defender reads policy on the next policy refresh; hardening never reboots the machine.' }
            OsSupport       = @{
                Win10      = @{ Status = 'Supported'; Note = 'Honored by Defender policy.' }
                Win11      = @{ Status = 'Supported'; Note = 'Honored by Defender policy.' }
                Server2016 = @{ Status = 'Supported'; Note = 'Honored by the inbox Defender policy.' }
                Server2019 = @{ Status = 'Supported'; Note = 'Honored by Defender policy.' }
                Server2022 = @{ Status = 'Supported'; Note = 'Honored by Defender policy.' }
                Server2025 = @{ Status = 'Supported'; Note = 'Honored by Defender policy.' }
            }
            DomainPrecedence = @{ Overlaps = @('CCDC v1 Domain Common Baseline'); Interaction = 'CCDC v1 Domain Common Baseline sets this same value. On domain members the domain GPO wins over local policy; the local value only matters on standalone machines or when the domain GPO is not linked.' }
            Readback        = @{ Method = 'RegistryRead'; Expected = '1' }
            Default         = 'Enabled'
        }
    )
}
