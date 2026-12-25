#Requires -Version 5.1

function Enable-Defender {
    <#
    .SYNOPSIS
        Enables Microsoft Defender Antivirus protections and configures audit or enforced modes.
    .DESCRIPTION
        Enables core Defender protections, schedules, and the Microsoft recommended ASR rules.
        First checks that Defender is the active antivirus (SecurityCenter2 productState plus Get-MpComputerStatus):
        with an active third-party AV and Defender passive it stands down (skipped, nothing changed); with no
        antivirus registered or active it fails safe without changing anything.
        Audit is the default for controlled folder access, network protection, ASR, and PUA.
    .PARAMETER Mode
        Audit (default) or Enforced mode for enforcement-sensitive protections.
    .EXAMPLE
        Enable-Defender
    .EXAMPLE
        Enable-Defender -Mode Enforced
    #>
    [CmdletBinding()]
    param(
        [ValidateSet('Audit','Enforced')]
        [string]$Mode = 'Audit',
        [object]$State = $null
    )

    if (-not $State) { $State = Resolve-HardeningState -State $State }
    if (-not $State.Context.OS) { $State.Context.OS = Get-OperatingSystemInfo }

    $compatible = @('Client10','Client11','Server2016','Server2019','Server2022','Server2025')
    Invoke-HardeningOperation -State $State -OperationName 'Enable Defender' -OSCompatibility $compatible -ProgressMessage "Configuring Microsoft Defender Antivirus ($Mode mode)" -ScriptBlock {
        $required = [Collections.Generic.List[object]]::new()
        $causes = @{}

        # ---- Active-antivirus gate: runs before anything is read or changed ----
        # SecurityCenter2 productState 0x1000 = On. It does not exist on Server, so a failed query means "unknown", not "none".
        $sc2 = $true; $thirdParty = @(); $thirdPartyActive = @()
        try {
            $av = @(Get-CimInstance -Namespace root/SecurityCenter2 -ClassName AntiVirusProduct -ErrorAction Stop | Where-Object { $_.displayName })
            $others = @($av | Where-Object { $_.displayName -notmatch 'Microsoft Defender|Windows Defender' })
            $thirdParty = @($others | ForEach-Object { [string]$_.displayName } | Sort-Object -Unique)
            $thirdPartyActive = @($others | Where-Object { ([int]$_.productState -band 0xF000) -eq 0x1000 } | ForEach-Object { [string]$_.displayName } | Sort-Object -Unique)
        } catch { $sc2 = $false; $av = @(); Write-Status -Level Warning "SecurityCenter2 antivirus query unavailable ($($_.Exception.Message)); relying on Get-MpComputerStatus." }
        $mp = $null
        if (Get-Command Get-MpComputerStatus -ErrorAction SilentlyContinue) { try { $mp = Get-MpComputerStatus -ErrorAction Stop } catch { Write-Status -Level Warning "Get-MpComputerStatus failed during the antivirus gate: $($_.Exception.Message)" } }
        $defenderActive = [bool]($mp -and $mp.AMServiceEnabled -and $mp.AntivirusEnabled -and ($mp.PSObject.Properties.Match('AMRunningMode').Count -eq 0 -or [string]$mp.AMRunningMode -notmatch 'Passive|EDR Block'))
        Write-Status "Antivirus gate: registered [$(@($av | ForEach-Object { [string]$_.displayName }) -join ', ')]; Defender active: $defenderActive"
        if ($thirdPartyActive.Count -and -not $defenderActive) { throw [System.OperationCanceledException]::new("Skipped: $($thirdPartyActive -join ', ') is the active antivirus and Microsoft Defender is passive; no Defender settings were changed.") }
        if (-not $defenderActive -and -not $thirdPartyActive.Count -and (($sc2 -and -not $av.Count) -or (-not $sc2 -and -not (Get-Service -Name WinDefend -ErrorAction SilentlyContinue)))) {
            throw 'No antivirus is registered or active (SecurityCenter2 lists no product and Microsoft Defender is not active); nothing was changed. Install or enable an antivirus.'
        }
        if ($thirdParty.Count) { Write-Status -Level Warning "Third-party antivirus registered ($($thirdParty -join ', ')); Microsoft Defender is configured." }

        foreach ($cmd in 'Set-MpPreference','Get-MpPreference','Get-MpComputerStatus') {
            if (-not (Get-Command $cmd -ErrorAction SilentlyContinue)) { throw "Required Defender cmdlet '$cmd' is unavailable." }
        }
        $service = Get-Service -Name WinDefend -ErrorAction SilentlyContinue
        if (-not $service) { throw 'WinDefend service does not exist; Microsoft Defender Antivirus is not installed.' }

        $osFamily = $State.Context.OS.OSFamily
        $skip = @{}
        if ($osFamily -in @('Server2016','Server2019')) { $skip.Tamper = 'Tamper protection is not supported on this server version.' }
        if ($osFamily -eq 'Server2016') { $skip.CFA = 'Controlled folder access is not supported on Server 2016.'; $skip.Network = 'Network protection is not supported on Server 2016.'; $skip.ASR = 'ASR rules are not supported on Server 2016.' }

        $policyRoot = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows Defender'
        $mapsPinnedBelowAdvanced = $false
        $policyNames = @('DisableRealtimeMonitoring','DisableBehaviorMonitoring','MAPSReporting','SpynetReporting','SubmitSamplesConsent','DisableBlockAtFirstSeen','DisableScriptScanning','DisableIOAVProtection','DisableIntrusionPreventionSystem','DisableArchiveScanning','DisableRemovableDriveScanning','DisableEmailScanning','DisableCatchupFullScan','DisableCatchupQuickScan','ScanScheduleDay','ScanScheduleTime','DisableAntiSpyware','DisableAntiVirus','DisableTamperProtection','EnableControlledFolderAccess','EnableNetworkProtection','PUAProtection','AttackSurfaceReductionRules')
        $managed = @{}
        if (Test-Path $policyRoot) {
            $keys = @((Get-Item $policyRoot -ErrorAction SilentlyContinue)) + @(Get-ChildItem $policyRoot -Recurse -ErrorAction SilentlyContinue)
            foreach ($key in $keys) {
                if (-not $key) { continue }
                foreach ($name in $policyNames) {
                    try { if ($null -ne $key.GetValue($name,$null)) { $managed[$name] = $true; Write-Status -Level Warning "Policy-managed Defender setting detected: $($key.Name)\$name; final verification will determine whether it overrides this setting." } } catch { }
                }
            }
            $spynetKey = Join-Path $policyRoot 'Spynet'
            if (Test-Path $spynetKey) {
                try {
                    $spynetValue = (Get-ItemProperty -Path $spynetKey -Name SpynetReporting -ErrorAction Stop).SpynetReporting
                    $managed.MAPSReporting = $true
                    if ([int]$spynetValue -in @(0,1)) { $mapsPinnedBelowAdvanced = $true }
                    Write-Status -Level Warning "Policy-managed Defender setting detected: $spynetKey\SpynetReporting; MAPS cloud protection is policy-managed."
                } catch { }
            }
        }

        $serviceError = $null
        $serviceNow = Get-Service WinDefend -ErrorAction SilentlyContinue
        if ($serviceNow -and $serviceNow.StartType -ne 'Automatic') {
            try { Set-Service -Name WinDefend -StartupType Automatic -ErrorAction Stop } catch {
                try { & sc.exe config WinDefend start= auto | Out-Null; if ($LASTEXITCODE -ne 0) { throw "sc.exe config exited with code $LASTEXITCODE" } }
                catch { $serviceError = $_.Exception.Message }
            }
        }
        try { $serviceNow = Get-Service WinDefend -ErrorAction Stop; if ($serviceNow.Status -ne 'Running') { Start-Service WinDefend -ErrorAction Stop } } catch { if (-not $serviceError) { $serviceError = $_.Exception.Message } }
        $serviceNow = Get-Service WinDefend -ErrorAction SilentlyContinue
        if (-not $serviceNow -or $serviceNow.Status -ne 'Running' -or $serviceNow.StartType -ne 'Automatic') { $required.Add([pscustomobject]@{Name='WinDefend service';Ok=$false;Expected='Automatic and Running';Actual="$(if ($serviceNow) { "$($serviceNow.StartType), $($serviceNow.Status)" } else { 'missing' })";Cause=$(if($serviceError){$serviceError}else{'service state mismatch'})}) }
        else { Write-Status -Level Success 'WinDefend service: Automatic and Running' }

        $rtpOn = $true
        $base = @{
            MAPSReporting = 'Advanced'; DisableBlockAtFirstSeen = $false; SubmitSamplesConsent = $(if ($osFamily -eq 'Server2016') { 'Always' } else { 'SendSafeSamples' })
            DisableScriptScanning = $false; DisableIOAVProtection = $false; DisableIntrusionPreventionSystem = $false
            DisableArchiveScanning = $false; DisableRemovableDriveScanning = $false; DisableEmailScanning = $false
            DisableCatchupFullScan = $false; DisableCatchupQuickScan = $false; ScanScheduleDay = 0; ScanScheduleTime = '02:00'
            PUAProtection = $(if ($Mode -eq 'Audit') { 'AuditMode' } else { 'Enabled' })
        }
        if ($rtpOn) { $base.DisableRealtimeMonitoring = $false; $base.DisableBehaviorMonitoring = $false }
        if (-not $skip.ContainsKey('Tamper')) { $skip.Tamper = 'Tamper protection cannot be configured by Set-MpPreference; manage it through Intune, the Defender portal, or Group Policy.' }
        $cfaMode = if ($Mode -eq 'Audit') { 'AuditMode' } else { 'Enabled' }
        if (-not $skip.ContainsKey('CFA')) { $base.EnableControlledFolderAccess = $cfaMode }
        if (-not $skip.ContainsKey('Network')) { $base.EnableNetworkProtection = $cfaMode }

        $asrIds = @('56a863a9-875e-4185-98a7-b882c64b5ce5','9e6c4e1f-7d60-472f-ba1a-a39ef669e4b2','e6db77e5-3df2-4cf1-b95a-636979351e5b','7674ba52-37eb-4a4f-a9a1-f0f9a1619a2c','d4f940ab-401b-4efc-aadc-ad5f3c50688a','be9ba2d9-53ea-4cdc-84e5-9b1eeee46550','01443614-cd74-433a-b99e-2ecdc07bfc25','5beb7efe-fd9a-4556-801d-275e5ffc04cc','d3e037e1-3eb8-44c8-a917-57927947596d','3b576869-a4ec-4529-8536-b80a7769e899','75668c1f-73b5-4cf0-bb93-3ecf5cb7cc84','26190899-1602-49e8-8b27-eb1d0a1ce869','d1e49aac-8f56-4280-b9ba-993a6d77406c','33ddedf1-c6e0-47cb-833e-de6133960387','b2b3f03d-6a65-4f7b-a9c7-1c7ef74a9ba4','c0033c00-d16d-4114-a5a0-dc9b3a7d2ceb','a8f5898e-1dc8-49a9-9878-85004b8a61e6','92e97fa1-2edf-4476-bdd6-9dd0b4dddc7b','c1db55ab-c21a-4637-bb3f-a12568109d35')
        if (-not $skip.ContainsKey('ASR')) {
            $base.AttackSurfaceReductionRules_Ids = $asrIds
            $base.AttackSurfaceReductionRules_Actions = @($asrIds | ForEach-Object { if ($Mode -eq 'Audit') { 'AuditMode' } else { 'Enabled' } })
        }

        $asrIdsToApply = $base.AttackSurfaceReductionRules_Ids
        $asrActionsToApply = $base.AttackSurfaceReductionRules_Actions
        $base.Remove('AttackSurfaceReductionRules_Ids'); $base.Remove('AttackSurfaceReductionRules_Actions')
        foreach ($setting in $base.Keys) {
            $onePreference = @{}; $onePreference[$setting] = $base[$setting]
            try { Set-MpPreference @onePreference -ErrorAction Stop; Write-Status -Level Success "Applied Defender preference: $setting" }
            catch { $causes[$setting] = $_.Exception.Message; Write-Status -Level Error "Set-MpPreference failed for ${setting}: $($_.Exception.Message)" }
        }
        if ($null -ne $asrIdsToApply) {
            try { Set-MpPreference -AttackSurfaceReductionRules_Ids $asrIdsToApply -AttackSurfaceReductionRules_Actions $asrActionsToApply -ErrorAction Stop; Write-Status -Level Success 'Applied Defender preference: ASR rule IDs and actions' }
            catch { $causes.AttackSurfaceReductionRules_Ids = $_.Exception.Message; Write-Status -Level Error "Set-MpPreference failed for ASR rules: $($_.Exception.Message)" }
        }
        foreach ($setting in $base.Keys) {
            if ($managed.ContainsKey($setting)) { $causes[$setting] = 'policy-managed setting' }
        }
        foreach ($feature in $skip.Keys) { Write-Status -Level Warning "${feature}: skipped-unsupported. $($skip[$feature])" }

        try { $prefs = Get-MpPreference -ErrorAction Stop; $status = Get-MpComputerStatus -ErrorAction Stop }
        catch { throw "Final Defender verification could not read preferences/status: $($_.Exception.Message)" }
        $checks = @(
            @{Name='Real-time protection';Property='RealTimeProtectionEnabled';Want=$true;CauseKey='DisableRealtimeMonitoring'},
            @{Name='Behavior monitoring';Property='BehaviorMonitorEnabled';Want=$true;CauseKey='DisableBehaviorMonitoring'},
            @{Name='Cloud protection';Property='MAPSReporting';Want=2;CauseKey='MAPSReporting'},
            @{Name='Block at First Sight';Property='DisableBlockAtFirstSeen';Want=$false;CauseKey='DisableBlockAtFirstSeen'},
            @{Name='Script scanning';Property='DisableScriptScanning';Want=$false;CauseKey='DisableScriptScanning'},
            @{Name='IOAV protection';Property='DisableIOAVProtection';Want=$false;CauseKey='DisableIOAVProtection'},
            @{Name='Intrusion prevention';Property='NISEnabled';Want=$true;CauseKey='DisableIntrusionPreventionSystem'},
            @{Name='Archive scanning';Property='DisableArchiveScanning';Want=$false;CauseKey='DisableArchiveScanning'},
            @{Name='Removable-drive scanning';Property='DisableRemovableDriveScanning';Want=$false;CauseKey='DisableRemovableDriveScanning'},
            @{Name='Email scanning';Property='DisableEmailScanning';Want=$false;CauseKey='DisableEmailScanning'},
            @{Name='Catch-up full scan';Property='DisableCatchupFullScan';Want=$false;CauseKey='DisableCatchupFullScan'},
            @{Name='Catch-up quick scan';Property='DisableCatchupQuickScan';Want=$false;CauseKey='DisableCatchupQuickScan'},
            @{Name='Scan schedule day';Property='ScanScheduleDay';Want=0;CauseKey='ScanScheduleDay'},
            @{Name='Scan schedule time';Property='ScanScheduleTime';Want='02:00:00';CauseKey='ScanScheduleTime'},
            @{Name='Sample submission';Property='SubmitSamplesConsent';Want=1;CauseKey='SubmitSamplesConsent'},
            @{Name='PUA protection';Property='PUAProtection';Want=$(if($Mode -eq 'Audit'){2}else{1});CauseKey='PUAProtection'}
        )
        if ($mapsPinnedBelowAdvanced) { Write-Status -Level Warning 'Cloud protection: skipped-policy-managed. Group Policy pins MAPS below Advanced.'; $checks = @($checks | Where-Object { $_.CauseKey -ne 'MAPSReporting' }) }
        if (-not $skip.ContainsKey('Tamper')) { $checks += @{Name='Tamper protection';Property='IsTamperProtected';Want=$true;CauseKey='DisableTamperProtection'} }
        if (-not $skip.ContainsKey('CFA')) { $checks += @{Name='Controlled folder access';Property='EnableControlledFolderAccess';Want=$(if($Mode -eq 'Audit'){2}else{1});CauseKey='EnableControlledFolderAccess'} }
        if (-not $skip.ContainsKey('Network')) { $checks += @{Name='Network protection';Property='EnableNetworkProtection';Want=$(if($Mode -eq 'Audit'){2}else{1});CauseKey='EnableNetworkProtection'} }
        foreach ($check in $checks) {
            $actual = if ($check.Property -in @('RealTimeProtectionEnabled','BehaviorMonitorEnabled','NISEnabled','IsTamperProtected')) { $status.($check.Property) } else { $prefs.($check.Property) }
            $ok = $actual -eq $check.Want
            if ($ok) { Write-Status -Level Success "$($check.Name): enabled/configured ($actual)" }
            else {
                $cause = if($causes.ContainsKey($check.CauseKey)){$causes[$check.CauseKey]}else{'preference did not take effect'}
                # Tolerance: when Group Policy pins a mode setting to Enabled (1),
                # Set-MpPreference cannot change it to AuditMode (2) and the check would
                # fail the whole Enable-Defender step. Enabled is a stricter posture
                # than AuditMode, so tolerate the policy-managed value instead of failing.
                # Any other value (e.g. Disabled/0) or a non-policy-managed cause
                # still fails below. Covers PUA protection, Controlled folder access,
                # and Network protection, which GPO can pin to Enabled.
                $strictPolicyManaged = @('PUAProtection','EnableControlledFolderAccess','EnableNetworkProtection')
                if ($check.CauseKey -in $strictPolicyManaged -and $cause -eq 'policy-managed setting' -and $actual -eq 1 -and $check.Want -eq 2) {
                    Write-Status -Level Warning "$($check.Name): policy-managed (Enabled); requested '$($check.Want)' (AuditMode) cannot be applied by Set-MpPreference, tolerated because Enabled is stricter than AuditMode"
                } else {
                    Write-Status -Level Error "$($check.Name): FAILED; expected '$($check.Want)', got '$actual' ($cause)"
                    $required.Add([pscustomobject]@{Name=$check.Name;Ok=$false;Expected=$check.Want;Actual=$actual;Cause=$cause})
                }
            }
        }
        if (-not $skip.ContainsKey('ASR')) {
            $failedRules = @()
            for ($i=0; $i -lt $asrIds.Count; $i++) {
                $index = [array]::IndexOf([string[]]$prefs.AttackSurfaceReductionRules_Ids,$asrIds[$i])
                $wantedAction = if($Mode -eq 'Audit'){2}else{1}
                if ($index -lt 0 -or [int]$prefs.AttackSurfaceReductionRules_Actions[$index] -ne $wantedAction) { $failedRules += $asrIds[$i] }
            }
            if ($failedRules.Count) {
                # ASR tolerance: when Group Policy pins ASR rules to Block (1),
                # Set-MpPreference cannot change them to Audit (2). Block is stricter
                # than Audit, so tolerate policy-managed rules that read back Block
                # when Audit was requested. A rule is policy-managed if its GUID is a
                # value under the ASR policy key. Any other outcome (Disabled/0,
                # missing rule, or a non-policy-managed rule) still fails below.
                $asrPolicyKey = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows Defender\Windows Defender Exploit Guard\ASR\Rules'
                $asrPolicyManaged = @{}
                if (Test-Path $asrPolicyKey) {
                    try {
                        $asrKey = Get-Item $asrPolicyKey -ErrorAction SilentlyContinue
                        if ($asrKey) { foreach ($gid in $asrIds) { if ($null -ne $asrKey.GetValue($gid, $null)) { $asrPolicyManaged[$gid] = $true } } }
                    } catch { }
                }
                $toleratedRules = @(); $realFailedRules = @()
                foreach ($gid in $failedRules) {
                    $idx = [array]::IndexOf([string[]]$prefs.AttackSurfaceReductionRules_Ids, $gid)
                    $actualAction = if ($idx -ge 0) { [int]$prefs.AttackSurfaceReductionRules_Actions[$idx] } else { $null }
                    $wantedAction = if ($Mode -eq 'Audit') { 2 } else { 1 }
                    if ($asrPolicyManaged.ContainsKey($gid) -and $actualAction -eq 1 -and $wantedAction -eq 2) { $toleratedRules += $gid } else { $realFailedRules += $gid }
                }
                if ($toleratedRules.Count) { Write-Status -Level Warning "ASR rules: policy-managed (Block); requested 'Audit' cannot be applied by Set-MpPreference for $($toleratedRules.Count) rule(s), tolerated because Block is stricter than Audit" }
                if ($realFailedRules.Count) { $cause = if($causes.ContainsKey('AttackSurfaceReductionRules_Ids')){'policy-managed setting'}else{'preference did not take effect'}; Write-Status -Level Error "ASR rules: FAILED ($($realFailedRules -join ', ')); $cause"; $required.Add([pscustomobject]@{Name='ASR rules';Ok=$false;Expected=$Mode;Actual=($realFailedRules -join ', ');Cause=$cause}) }
            }
            else { Write-Status -Level Success "ASR rules: $Mode mode for all $($asrIds.Count) Microsoft-documented rules" }
        }
        if ($required.Count) { throw ('Defender requirements not met: ' + (($required | ForEach-Object { "$($_.Name): $($_.Cause) (expected $($_.Expected), got $($_.Actual))" }) -join '; ')) }
    }
}
