#Requires -Version 5.1

# AppControlPolicies.ps1 - WDAC and AppLocker installers (not exported) behind Install-AppControl.

function Install-WdacAppControl {
    param($Mode, $PolicyPath, $PolicyUrl, $PolicyUri, $OS, $EditionId, $Build, $HotSwap, $CiToolPath)
        $workDir = Join-Path $env:TEMP ('AppControl-' + [Guid]::NewGuid().ToString('N'))
        New-Item -Path $workDir -ItemType Directory -Force -ErrorAction Stop | Out-Null
        try {
            $source = $PolicyPath
            if ($PolicyUrl) {
                $source = Join-Path $workDir 'custom-policy'
                if (-not (Get-FileFromUrl -Url $PolicyUrl -OutputPath $source)) { throw "Could not download policy from $PolicyUrl." }
                $urlExtension = [IO.Path]::GetExtension($policyUri.AbsolutePath)
                if ($urlExtension -notin @('.xml','.cip')) { throw '-PolicyUrl must end in .xml or .cip.' }
                $renamedSource = "$source$urlExtension"
                Move-Item -LiteralPath $source -Destination $renamedSource -ErrorAction Stop
                $source = $renamedSource
            }
            $xmlPath = Join-Path $workDir 'policy.xml'
            $cipPath = Join-Path $workDir 'policy.cip'
            if ($source) {
                if ([IO.Path]::GetExtension($source) -eq '.xml') {
                    Copy-Item -LiteralPath $source -Destination $xmlPath -Force -ErrorAction Stop
                    [xml]$policyXml = Get-Content -LiteralPath $xmlPath -Raw -ErrorAction Stop
                    $ruleOptions = @($policyXml.SiPolicy.Rules.Rule | ForEach-Object { $_.Option })
                    if ($ruleOptions -contains 'Enabled:Audit Mode') {
                        if ($Mode -eq 'Enforced') { $policyXml.SiPolicy.Rules.Rule | Where-Object Option -eq 'Enabled:Audit Mode' | ForEach-Object { $_.ParentNode.RemoveChild($_) | Out-Null } }
                    } elseif ($Mode -eq 'Audit') {
                        $rule = $policyXml.CreateElement('Rule'); $option = $policyXml.CreateElement('Option'); $option.InnerText = 'Enabled:Audit Mode'; [void]$rule.AppendChild($option); [void]$policyXml.SiPolicy.Rules.AppendChild($rule)
                    }
                    $policyXml.Save($xmlPath)
                } elseif ($Mode -eq 'Audit') {
                    throw 'A compiled .cip policy cannot be safely changed to Audit mode; supply XML or choose -Mode Enforced.'
                } else { $cipPath = $source }
            } else {
                $basePolicy = Join-Path $env:SystemRoot 'schemas\CodeIntegrity\ExamplePolicies\DefaultWindows_Audit.xml'
                if (-not (Test-Path -LiteralPath $basePolicy -PathType Leaf)) { throw "WDAC base policy template was not found: $basePolicy" }
                Copy-Item -LiteralPath $basePolicy -Destination $xmlPath -Force -ErrorAction Stop
                Set-CIPolicyIdInfo -FilePath $xmlPath -PolicyName 'CCDC AppControl' -ErrorAction Stop
                $blockUrl = 'https://download.microsoft.com/download/75bf7aa6-7700-43cc-bbac-9dfc0cc4ed50/VulnerableDriverBlockList.zip'
                $blockPath = Join-Path $workDir 'driver-block-rules.zip'
                if (Get-FileFromUrl -Url $blockUrl -OutputPath $blockPath) {
                    try {
                        $blockExtractDir = Join-Path $workDir 'driver-block-rules'
                        Expand-Zip -Path $blockPath -Destination $blockExtractDir
                        $blockPath = Join-Path $blockExtractDir 'VulnerableDriverBlockList\DriverPolicy_Enforced.xml'
                        if (-not (Test-Path -LiteralPath $blockPath -PathType Leaf)) { throw 'The Microsoft driver block list download did not contain DriverPolicy_Enforced.xml.' }
                        Merge-CIPolicy -PolicyPaths @($xmlPath,$blockPath) -OutputFilePath (Join-Path $workDir 'merged.xml') -ErrorAction Stop
                        Move-Item -LiteralPath (Join-Path $workDir 'merged.xml') -Destination $xmlPath -Force -ErrorAction Stop
                    }
                    catch { Write-Status -Level Warning "Recommended driver block rules could not be merged; continuing without them: $($_.Exception.Message)" }
                } else { Write-Status -Level Warning 'Recommended driver block rules were unreachable; continuing without them.' }
                [xml]$policyXml = Get-Content -LiteralPath $xmlPath -Raw -ErrorAction Stop
                $ruleOptions = @($policyXml.SiPolicy.Rules.Rule | ForEach-Object { $_.Option })
                if ($ruleOptions -notcontains 'Enabled:Audit Mode') {
                    $auditRule = $policyXml.CreateElement('Rule'); $auditOption = $policyXml.CreateElement('Option'); $auditOption.InnerText = 'Enabled:Audit Mode'; [void]$auditRule.AppendChild($auditOption); [void]$policyXml.SiPolicy.Rules.AppendChild($auditRule)
                }
                $policyXml.Save($xmlPath)
                if ($Mode -eq 'Enforced') {
                    [xml]$policyXml = Get-Content -LiteralPath $xmlPath -Raw -ErrorAction Stop
                    $policyXml.SiPolicy.Rules.Rule | Where-Object Option -eq 'Enabled:Audit Mode' | ForEach-Object { $_.ParentNode.RemoveChild($_) | Out-Null }
                    $policyXml.Save($xmlPath)
                }
            }
            if ($xmlPath -and (Test-Path -LiteralPath $xmlPath)) {
                ConvertFrom-CIPolicy -XmlFilePath $xmlPath -BinaryFilePath $cipPath -ErrorAction Stop | Out-Null
                if ($Mode -eq 'Audit') { Set-CIPolicyIdInfo -FilePath $xmlPath -PolicyName 'CCDC AppControl' -ErrorAction Stop }
            }
            if (-not (Test-Path -LiteralPath $cipPath -PathType Leaf)) { throw 'WDAC policy compilation did not produce a .cip file.' }
            $policyId = $null
            if (Test-Path -LiteralPath $xmlPath) {
                $policyId = ([xml](Get-Content -LiteralPath $xmlPath -Raw -ErrorAction Stop)).SiPolicy.PolicyID
            } else {
                $policyId = [IO.Path]::GetFileNameWithoutExtension($cipPath)
            }
            if ($hotSwap) {
                "" | & $ciToolPath --update-policy $cipPath
                if ($LASTEXITCODE -ne 0) { throw "CiTool --update-policy failed with exit code $LASTEXITCODE." }
                Write-Status -Level Info 'WDAC policy deployed with CiTool hot swap; no reboot is required.'
            } else {
                $ciDir = Join-Path $env:SystemRoot 'System32\CodeIntegrity\CiPolicies\Active'
                New-Item -Path $ciDir -ItemType Directory -Force -ErrorAction Stop | Out-Null
                $dest = Join-Path $ciDir ($policyId + '.cip')
                Copy-Item -LiteralPath $cipPath -Destination $dest -Force -ErrorAction Stop
                Write-Status -Level Warning 'WDAC policy deployed through the legacy CodeIntegrity path; a reboot may be required.'
            }
            $active = "" | & $ciToolPath -lp 2>&1 | Out-String
            $policyIdForMatch = if ($policyId) { $policyId.Trim('{}') } else { $null }
            if ($LASTEXITCODE -ne 0 -or ($policyIdForMatch -and $active -notmatch [Regex]::Escape($policyIdForMatch))) { throw "WDAC policy verification failed; policy $policyId was not listed as active. $active" }
            $version = $null
            if (Test-Path -LiteralPath $xmlPath) {
                $version = ([xml](Get-Content -LiteralPath $xmlPath -Raw -ErrorAction Stop)).SiPolicy.VersionEx
            }
            Write-Status -Level Success "WDAC policy active: ID $policyId, version $version, mode $Mode."
        } finally { Remove-Item -LiteralPath $workDir -Recurse -Force -ErrorAction SilentlyContinue }
}

function Install-AppLockerAppControl {
    param($Mode, $PolicyPath, $PolicyUrl, $OS, $EditionId)
    $workDir = Join-Path $env:TEMP ('AppLocker-' + [Guid]::NewGuid().ToString('N'))
    New-Item -Path $workDir -ItemType Directory -Force -ErrorAction Stop | Out-Null
    try {
        $service = Get-Service -Name AppIDSvc -ErrorAction Stop
        & sc.exe config AppIDSvc start= auto | Out-Null
        if ($LASTEXITCODE -ne 0) { throw "sc.exe config AppIDSvc start= auto failed with exit code $LASTEXITCODE." }
        if ($service.Status -ne 'Running') { Start-Service -Name AppIDSvc -ErrorAction Stop }
        $enforceEdition = $editionId -match 'Enterprise|Education|Server' -or $os.Caption -match 'Enterprise|Education|Server'
        $actualMode = if ($Mode -eq 'Enforced' -and $enforceEdition) { 'Enforced' } else { 'AuditOnly' }
        # The AppLocker XML schema (EnforcementModeType) accepts 'Enabled',
        # 'AuditOnly', and 'NotConfigured' — 'Enforced' is not a valid value.
        $xmlMode = if ($actualMode -eq 'Enforced') { 'Enabled' } else { 'AuditOnly' }
        if ($Mode -eq 'Enforced' -and -not $enforceEdition) { Write-Status -Level Warning "AppLocker enforcement is unavailable on $($os.Edition); applying AuditOnly." }
        if ($PolicyPath -or $PolicyUrl) {
            $appPolicy = $PolicyPath
            if ($PolicyUrl) {
                $appPolicy = Join-Path $workDir 'custom-policy.xml'
                if (-not (Get-FileFromUrl -Url $PolicyUrl -OutputPath $appPolicy)) { throw "Could not download policy from $PolicyUrl." }
            }
            Set-AppLockerPolicy -XmlPolicy $appPolicy -ErrorAction Stop
        } else {
            $appXml = Join-Path $workDir 'default-policy.xml'
            $defaultPolicyTemplate = Join-Path $PSScriptRoot '..\Data\Default-AppLocker-Policy.xml'
            if (-not (Test-Path -LiteralPath $defaultPolicyTemplate -PathType Leaf)) { throw "Default AppLocker policy template was not found: $defaultPolicyTemplate" }
            Copy-Item -LiteralPath $defaultPolicyTemplate -Destination $appXml -Force -ErrorAction Stop
            [xml]$appPolicyXml = Get-Content -LiteralPath $appXml -Raw -ErrorAction Stop
            foreach ($collection in $appPolicyXml.AppLockerPolicy.RuleCollection) { $collection.SetAttribute('EnforcementMode', $xmlMode) }
            $appPolicyXml.Save($appXml)
            Set-AppLockerPolicy -XmlPolicy $appXml -ErrorAction Stop
            Remove-Item -LiteralPath $appXml -Force -ErrorAction SilentlyContinue
        }
        $effective = Get-AppLockerPolicy -Effective -ErrorAction Stop
        $service = Get-Service -Name AppIDSvc -ErrorAction Stop
        if (-not $effective -or $service.Status -ne 'Running' -or $service.StartType -ne 'Automatic') { throw 'AppLocker verification failed: effective policy or AppIDSvc state is incorrect.' }
        # The effective policy can lag behind Set-AppLockerPolicy, so
        # re-read it a few times before concluding the mode did not apply.
        $badModes = @()
        for ($verifyAttempt = 1; $verifyAttempt -le 10; $verifyAttempt++) {
            $effectiveXml = [xml](Get-AppLockerPolicy -Effective -Xml -ErrorAction Stop)
            $badModes = @($effectiveXml.AppLockerPolicy.RuleCollection | Where-Object { $_.EnforcementMode -ne $xmlMode })
            if (-not $badModes) { break }
            Start-Sleep -Seconds 2
        }
        if ($badModes) { throw "AppLocker verification failed: expected EnforcementMode '$xmlMode' for mode '$actualMode' but found $(($badModes | ForEach-Object { "$($_.Type): $($_.EnforcementMode)" }) -join ', ')." }
        Write-Status -Level Success "AppLocker effective policy verified; AppIDSvc is Automatic and Running. Mode in effect: $actualMode."
    } finally { Remove-Item -LiteralPath $workDir -Recurse -Force -ErrorAction SilentlyContinue }
}
