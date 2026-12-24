# Internal local-catalog accessor and validator (docs/local-catalog/SCHEMA.md
# sections 4 and 5). These functions are NOT in FunctionsToExport. They are
# read-only: no registry, LGPO or network access. A missing or empty catalog
# folder is a valid, empty catalog.

# The single constant for the catalog data folder.
$script:LocalCatalogPath = Join-Path $script:DataPath 'LocalCatalog'

function Resolve-LocalCatalogPath {
    param([string]$CatalogPath)
    if ($CatalogPath) { return $CatalogPath }
    return $script:LocalCatalogPath
}

function Get-LocalCatalogFile {
    param([string]$CatalogPath)
    $path = Resolve-LocalCatalogPath -CatalogPath $CatalogPath
    if (-not (Test-Path -LiteralPath $path -PathType Container)) { return @() }
    return @(Get-ChildItem -LiteralPath $path -Filter '*.psd1' -File | Sort-Object Name)
}

function ConvertTo-LocalCatalogObject {
    param([hashtable]$Table)
    $o = [ordered]@{}
    foreach ($k in $Table.Keys) { $o[$k] = $Table[$k] }
    return [pscustomobject]$o
}

# Loads every section file as a raw hashtable (sorted by Id). Throws with the
# file name when a file cannot be loaded.
function Read-LocalCatalogData {
    param([string]$CatalogPath)
    $items = @()
    foreach ($file in (Get-LocalCatalogFile -CatalogPath $CatalogPath)) {
        try { $data = Import-PowerShellDataFile -LiteralPath $file.FullName }
        catch { throw "Local catalog file '$($file.Name)' failed to load: $($_.Exception.Message)" }
        if ($data -isnot [hashtable]) { throw "Local catalog file '$($file.Name)' is not a hashtable." }
        $items += [pscustomobject]@{ File = $file.Name; Data = $data }
    }
    return @($items | Sort-Object { [string]$_.Data.Id })
}

function Get-LocalCatalogSection {
    [CmdletBinding()]
    param([string[]]$Id, [string]$CatalogPath)
    foreach ($item in (Read-LocalCatalogData -CatalogPath $CatalogPath)) {
        $d = $item.Data
        if ($Id -and ($Id -notcontains [string]$d.Id)) { continue }
        $section = ConvertTo-LocalCatalogObject -Table $d
        $section.Entries = @(foreach ($e in @($d.Entries)) { if ($e) { ConvertTo-LocalCatalogObject -Table $e } })
        $section
    }
}

# ---- validator ----

function Test-LocalCatalogStringArray {
    param($Value)
    if ($null -eq $Value -or $Value -is [string]) { return $false }
    if ($Value -isnot [array]) { return $false }
    foreach ($v in $Value) { if ($v -isnot [string] -or -not $v) { return $false } }
    return $Value.Count -gt 0
}

function Test-LocalCatalogText {
    param($Value)
    return ($Value -is [string]) -and ($Value.Trim().Length -gt 0)
}

function Test-LocalCatalogData {
    [CmdletBinding()]
    param([object[]]$Items)

    $errors = New-Object System.Collections.Generic.List[string]
    $sectionChannels = 'RegistryPolicy', 'SecurityTemplate', 'AuditPolicy', 'Firewall'
    $entryChannels = 'RegistryPolicy', 'SecurityTemplate', 'AuditPolicy'
    $sectionFields = 'Id', 'DisplayName', 'Title', 'Description', 'Purpose', 'DomainCounterpart', 'FrozenSteps',
        'Channels', 'Gate', 'DefaultEnabled', 'ApplySemantics', 'Verification', 'BackupKeys', 'Entries'
    $entryFields = 'Id', 'Channel', 'Key', 'ValueName', 'Type', 'Data', 'TemplateSection', 'TemplateKey',
        'TemplateValue', 'RestoreSource', 'Effect', 'SafetyRationale', 'BreakageRisk', 'RequiresReboot', 'OsSupport',
        'DomainPrecedence', 'Evidence', 'Readback', 'Default'
    $osKeys = 'Win10', 'Win11', 'Server2016', 'Server2019', 'Server2022', 'Server2025'
    $osStatus = 'Supported', 'Unsupported', 'Partial'
    $seenSectionIds = @{}
    $seenDisplay = @{}
    $seenEntryIds = @{}
    $seenValues = @{}

    foreach ($item in $Items) {
        $f = $item.File
        $s = $item.Data
        $sid = [string]$s.Id
        $where = "Section '$sid' ($f)"

        foreach ($k in $s.Keys) {
            if ($sectionFields -cnotcontains $k) { $errors.Add("$where : unknown field '$k'") }
        }
        foreach ($k in 'Id', 'DisplayName', 'Title', 'Description', 'Purpose', 'ApplySemantics', 'Verification', 'Gate') {
            if (-not (Test-LocalCatalogText $s[$k])) { $errors.Add("$where : required field '$k' is missing or empty") }
        }

        # Invariant 1: Id format, uniqueness, file name.
        if ($sid -and $sid -cnotmatch '^[A-Za-z][A-Za-z0-9]*$') { $errors.Add("$where : Id '$sid' must match ^[A-Za-z][A-Za-z0-9]*$") }
        if ($sid) {
            if ($seenSectionIds.ContainsKey($sid)) { $errors.Add("$where : duplicate section Id '$sid' (also in $($seenSectionIds[$sid]))") }
            else { $seenSectionIds[$sid] = $f }
            if ([IO.Path]::GetFileNameWithoutExtension($f) -cne $sid) { $errors.Add("$where : file name must equal Id '$sid'") }
        }

        # Invariant 8: DisplayName.
        $dn = [string]$s.DisplayName
        if ($dn) {
            if ($dn -cnotmatch '^CCDC v1 Local .+') { $errors.Add("$where : DisplayName '$dn' must match ^CCDC v1 Local .+") }
            if ($seenDisplay.ContainsKey($dn)) { $errors.Add("$where : duplicate DisplayName '$dn' (also in $($seenDisplay[$dn]))") }
            else { $seenDisplay[$dn] = $f }
        }

        if (-not (Test-LocalCatalogStringArray $s.DomainCounterpart)) { $errors.Add("$where : DomainCounterpart must be a non-empty string array (or @('None'))") }
        $fs = $s.FrozenSteps
        if ($fs -is [string]) {
            if ($fs -cne 'New') { $errors.Add("$where : FrozenSteps string must be 'New'") }
        } elseif ($fs -is [array] -and $fs.Count -gt 0) {
            foreach ($n in $fs) { if ($n -isnot [int] -or $n -lt 1 -or $n -gt 13) { $errors.Add("$where : FrozenSteps values must be integers 1-13") ; break } }
        } else { $errors.Add("$where : FrozenSteps must be int[] (1-13) or 'New'") }

        # Channels.
        $channels = @()
        if (Test-LocalCatalogStringArray $s.Channels) {
            $channels = @($s.Channels)
            foreach ($c in $channels) { if ($sectionChannels -cnotcontains $c) { $errors.Add("$where : Channels value '$c' is not one of $($sectionChannels -join ', ')") } }
        } else { $errors.Add("$where : Channels must be a non-empty string array") }

        # Gate / DefaultEnabled.
        $gate = [string]$s.Gate
        if ($gate -and $gate -cnotmatch '^(None|RDP|WinRM|SSH|OptIn:[A-Za-z][A-Za-z0-9]*)$') {
            $errors.Add("$where : Gate '$gate' must be None, RDP, WinRM, SSH or OptIn:<Name>")
        }
        if ($s.DefaultEnabled -isnot [bool]) { $errors.Add("$where : DefaultEnabled must be a boolean") }
        elseif ($s.DefaultEnabled -and $gate -cne 'None') { $errors.Add("$where : DefaultEnabled is `$true but Gate is '$gate' (only Gate None may be default-enabled)") }
        $sectionDefault = ($s.DefaultEnabled -eq $true)

        if (($s.ApplySemantics -is [string]) -and (($s.ApplySemantics -notmatch '(?i)domain') -or ($s.ApplySemantics -notmatch '(?i)wins|precedence'))) {
            $errors.Add("$where : ApplySemantics must state that the domain GPO wins over local policy (domain precedence)")
        }

        # BackupKeys.
        $backupKeys = @()
        if ($s.BackupKeys -is [array]) {
            foreach ($k in $s.BackupKeys) {
                if ($k -isnot [string] -or $k -cnotmatch '^HKLM\\[^:]+$') { $errors.Add("$where : BackupKeys entry '$k' must be an HKLM\... path without a colon") }
                else { $backupKeys += $k.TrimEnd('\') }
            }
        } else { $errors.Add("$where : BackupKeys must be a string array") }

        $entries = @()
        if ($null -ne $s.Entries) { $entries = @($s.Entries) }
        if ($channels -contains 'Firewall' -and $entries.Count -gt 0) { $errors.Add("$where : Firewall sections must have no entries") }

        $entryChannelsUsed = @{}
        foreach ($e in $entries) {
            if ($e -isnot [hashtable]) { $errors.Add("$where : every entry must be a hashtable"); continue }
            $eid = [string]$e.Id
            $ew = "Entry '$eid' (section $sid)"
            foreach ($k in $e.Keys) { if ($entryFields -cnotcontains $k) { $errors.Add("$ew : unknown field '$k'") } }
            foreach ($k in 'Id', 'Channel', 'Effect', 'SafetyRationale', 'Default') {
                if (-not (Test-LocalCatalogText $e[$k])) { $errors.Add("$ew : required field '$k' is missing or empty") }
            }
            # Invariant 1: entry id.
            if ($eid) {
                if ($sid -and $eid -cnotmatch ('^' + [regex]::Escape($sid) + '\.[A-Za-z0-9]+$')) { $errors.Add("$ew : Id must be '<SectionId>.<Name>' prefixed with '$sid.'") }
                if ($seenEntryIds.ContainsKey($eid)) { $errors.Add("$ew : duplicate entry Id (also in section $($seenEntryIds[$eid]))") }
                else { $seenEntryIds[$eid] = $sid }
            }
            $ch = [string]$e.Channel
            if ($ch) {
                $entryChannelsUsed[$ch] = $true
                if ($entryChannels -cnotcontains $ch) { $errors.Add("$ew : Channel '$ch' is not one of $($entryChannels -join ', ')") }
                elseif ($channels -cnotcontains $ch) { $errors.Add("$ew : Channel '$ch' is not listed in the section Channels") }
                if ($ch -ceq 'AuditPolicy') { $errors.Add("$ew : AuditPolicy entries are not allowed in the first pass (held)") }
            }

            # Registry fields.
            $hasKey = $e.ContainsKey('Key')
            $needsRegistry = ($ch -ceq 'RegistryPolicy') -or ($ch -ceq 'SecurityTemplate' -and $e.TemplateSection -ceq 'Registry Values') -or $hasKey
            if ($ch -ceq 'SecurityTemplate') {
                foreach ($k in 'TemplateSection', 'TemplateKey', 'TemplateValue') {
                    if (-not (Test-LocalCatalogText $e[$k])) { $errors.Add("$ew : SecurityTemplate entry requires '$k'") }
                }
                if (-not (Test-LocalCatalogText $e.RestoreSource) -or [string]$e.RestoreSource -match '^(HKLM|HKEY_LOCAL_MACHINE)\\') {
                    $errors.Add("$ew : SecurityTemplate entry requires a non-registry RestoreSource")
                }
                $templateSection = [string]$e.TemplateSection
                $templateKey = [string]$e.TemplateKey
                $templateValue = [string]$e.TemplateValue
                if ($templateSection -cnotin 'Registry Values', 'System Access', 'Privilege Rights') {
                    $errors.Add("$ew : SecurityTemplate section '$templateSection' is unsupported")
                }
                if ($templateSection -ceq 'System Access') {
                    if ($templateKey -match '(?i)password|lockout' -or $templateKey -ceq 'EnableAdminAccount') {
                        $errors.Add("$ew : System Access password, lockout, and Administrator account settings are not allowed")
                    } elseif ($templateKey -cne 'EnableGuestAccount' -or $templateValue -cne '0') {
                        $errors.Add("$ew : System Access supports only EnableGuestAccount=0")
                    }
                }
                if ($templateSection -ceq 'Privilege Rights' -and $templateKey -match '(?i)^SeDeny') {
                    $errors.Add("$ew : Privilege Rights deny assignments can block operator access and are not allowed")
                }
            }
            if ($needsRegistry) {
                foreach ($k in 'Key', 'ValueName', 'Type') {
                    if (-not (Test-LocalCatalogText $e[$k])) { $errors.Add("$ew : registry field '$k' is missing or empty") }
                }
                if (-not $e.ContainsKey('Data') -or $null -eq $e.Data) { $errors.Add("$ew : registry field 'Data' is missing") }
                $key = [string]$e.Key
                if ($key) {
                    if ($key -cnotmatch '^HKLM\\[^:]+$') { $errors.Add("$ew : Key '$key' must start with HKLM\ and contain no colon") }
                    else {
                        $k2 = $key.TrimEnd('\')
                        $covered = $false
                        foreach ($b in $backupKeys) {
                            if ($k2 -ieq $b -or $k2.StartsWith($b + '\', [StringComparison]::OrdinalIgnoreCase)) { $covered = $true; break }
                        }
                        if (-not $covered) { $errors.Add("$ew : Key '$key' is not covered by the section BackupKeys") }
                    }
                    if ($e.ValueName -is [string]) {
                        $dup = ($key.TrimEnd('\').ToLowerInvariant() + '|' + $e.ValueName.ToLowerInvariant())
                        if ($seenValues.ContainsKey($dup)) { $errors.Add("$ew : duplicate registry target '$key' value '$($e.ValueName)' (also $($seenValues[$dup]))") }
                        else { $seenValues[$dup] = $eid }
                    }
                }
                # Type / Data.
                $type = [string]$e.Type
                $data = $e.Data
                switch -CaseSensitive ($type) {
                    'REG_DWORD' {
                        $isNum = ($data -is [int] -or $data -is [long] -or $data -is [uint32])
                        if (-not $isNum -or $data -lt 0 -or $data -gt 4294967295) { $errors.Add("$ew : REG_DWORD Data must be an integer 0-4294967295") }
                    }
                    'REG_SZ' { if ($data -isnot [string]) { $errors.Add("$ew : REG_SZ Data must be a string") } }
                    'REG_EXPAND_SZ' { if ($data -isnot [string]) { $errors.Add("$ew : REG_EXPAND_SZ Data must be a string") } }
                    'REG_MULTI_SZ' {
                        $ok = ($data -is [array])
                        if ($ok) { foreach ($v in $data) { if ($v -isnot [string]) { $ok = $false } } }
                        if (-not $ok) { $errors.Add("$ew : REG_MULTI_SZ Data must be a string array") }
                    }
                    default { if ($type) { $errors.Add("$ew : Type '$type' must be REG_DWORD, REG_SZ, REG_MULTI_SZ or REG_EXPAND_SZ") } }
                }
            }

            # Nested objects.
            $br = $e.BreakageRisk
            $riskHigh = $false
            if ($br -is [hashtable] -and $br.Level -cin 'Low', 'Medium', 'High' -and (Test-LocalCatalogText $br.Text)) {
                $riskHigh = ($br.Level -ceq 'High')
                # Explicit recorded exception: a High-risk entry may stay default-on only when the user accepted that risk.
                if ($riskHigh -and $br.AcceptedDefaultOn -eq $true -and $br.Text -match 'Accepted risk, keep default-on') { $riskHigh = $false }
            }
            else { $errors.Add("$ew : BreakageRisk must be @{ Level = Low/Medium/High; Text = '...' }") }
            $rr = $e.RequiresReboot
            $reboot = $false
            if ($rr -is [hashtable] -and $rr.Value -is [bool] -and $rr.Note -is [string]) { $reboot = $rr.Value }
            else { $errors.Add("$ew : RequiresReboot must be @{ Value = <bool>; Note = '...' }") }
            $os = $e.OsSupport
            if ($os -is [hashtable]) {
                foreach ($ok in $osKeys) {
                    $o = $os[$ok]
                    if ($o -isnot [hashtable]) { $errors.Add("$ew : OsSupport is missing key '$ok'") }
                    elseif ($osStatus -cnotcontains $o.Status -or $o.Note -isnot [string]) { $errors.Add("$ew : OsSupport.$ok needs Status (Supported/Unsupported/Partial) and a Note string") }
                    elseif ($ok -ceq 'Server2016' -and $o.Status -cne 'Supported' -and -not $o.Note) { $errors.Add("$ew : OsSupport.Server2016 gap must be explained in Note") }
                }
                foreach ($k in $os.Keys) { if ($osKeys -cnotcontains $k) { $errors.Add("$ew : OsSupport has unknown key '$k'") } }
            } else { $errors.Add("$ew : OsSupport must be a hashtable with keys $($osKeys -join ', ')") }
            $dp = $e.DomainPrecedence
            if ($dp -is [hashtable] -and (Test-LocalCatalogStringArray $dp.Overlaps) -and (Test-LocalCatalogText $dp.Interaction)) {
                if (($dp.Interaction -notmatch '(?i)domain') -or ($dp.Interaction -notmatch '(?i)wins|precedence')) { $errors.Add("$ew : DomainPrecedence.Interaction must state that the domain GPO wins on domain members") }
            } else { $errors.Add("$ew : DomainPrecedence must be @{ Overlaps = string[]; Interaction = '...' }") }
            $ev = $e.Evidence
            if ($null -eq $ev) {
                # No evidence claim: a catalog without evidence metadata is valid.
                # Presence is enforced by the build-repo data tests, not by this
                # gate, so the product export can ship no Evidence at all.
            } elseif ($ev -is [hashtable] -and $ev.Status -cin 'Untested', 'FrozenPackageLab', 'LabReadOnly', 'LabImport' -and $ev.Reference -is [string]) {
                if ($ev.Status -cne 'Untested' -and -not $ev.Reference.Trim()) { $errors.Add("$ew : Evidence.Reference is required unless Status is Untested") }
                if ($ev.Status -cin 'FrozenPackageLab', 'LabReadOnly', 'LabImport' -and $ev.Reference -notmatch '(?i)(?:^|[/\\])[^/\\]*(?:result|transcript|run[-_ ]?log)[^/\\]*\.(?:txt|log|json|csv|md)$') { $errors.Add("$ew : lab evidence reference must identify a completed result artifact, not a definition or expected-results procedure") }
            } else { $errors.Add("$ew : Evidence must be @{ Status = Untested/FrozenPackageLab/LabReadOnly/LabImport; Reference = '...' }") }
            $rb = $e.Readback
            if (-not ($rb -is [hashtable] -and $rb.Method -cin 'RegistryRead', 'LgpoParse', 'SecEditExport' -and (Test-LocalCatalogText $rb.Expected))) {
                $errors.Add("$ew : Readback must be @{ Method = RegistryRead/LgpoParse/SecEditExport; Expected = '...' }")
            }

            # Default / invariants 3, 4, 5.
            $def = [string]$e.Default
            if ($def -and $def -cnotin 'Enabled', 'OptIn') { $errors.Add("$ew : Default '$def' must be Enabled or OptIn") }
            if ($def -ceq 'Enabled' -and $gate -cne 'None') { $errors.Add("$ew : Enabled entries are only allowed in Gate None sections (Gate is '$gate')") }
            if ($def -cne 'Enabled' -and $gate -ceq 'None') { $errors.Add("$ew : Gate None sections may only hold Default Enabled entries (sections are the only opt-in unit; OptIn entries belong in OptIn:* sections)") }
            if ($def -cne 'OptIn' -and -not $sectionDefault) { $errors.Add("$ew : Default must be OptIn when the section is not DefaultEnabled") }
            if ($riskHigh -and ($def -cne 'OptIn' -or $sectionDefault)) { $errors.Add("$ew : High breakage risk requires Default OptIn in a non-default section") }
            if ($reboot -and $def -cne 'OptIn') { $errors.Add("$ew : RequiresReboot requires Default OptIn") }
            $closes = $false
            if ($e.Key -is [string] -and $e.ValueName -is [string]) {
                if ($e.Key -match '(?i)Terminal Services' -and $e.ValueName -ceq 'fDenyTSConnections' -and "$($e.Data)" -eq '1') { $closes = $true }
                if ($e.Key -match '(?i)WinRM' -and $e.ValueName -ceq 'AllowAutoConfig' -and "$($e.Data)" -eq '0') { $closes = $true }
                if ($e.Key -match '(?i)sshd?' -and $e.ValueName -ceq 'Start' -and "$($e.Data)" -eq '4') { $closes = $true }
            }
            if ($closes) {
                if ($gate -ceq 'None' -or $sectionDefault -or $def -ceq 'Enabled') { $errors.Add("$ew : entry restricts an operator access path (RDP/WinRM/SSH) and must sit in a channel-gated or OptIn section as OptIn") }
                elseif ($e.SafetyRationale -is [string] -and $e.SafetyRationale -notmatch '(?i)operator|opt-in|gate') { $errors.Add("$ew : SafetyRationale must say the operator access path is restricted and gated") }
            }
        }

        # Channel / entry agreement (invariants 7, 8).
        foreach ($c in 'RegistryPolicy', 'SecurityTemplate') {
            if ($channels -contains $c -and -not $entryChannelsUsed.ContainsKey($c)) { $errors.Add("$where : Channels lists '$c' but the section has no $c entries") }
        }
    }
    return $errors
}

function Test-LocalCatalog {
    [CmdletBinding()]
    param([string]$CatalogPath)

    $items = @()
    $loadErrors = New-Object System.Collections.Generic.List[string]
    foreach ($file in (Get-LocalCatalogFile -CatalogPath $CatalogPath)) {
        try {
            $data = Import-PowerShellDataFile -LiteralPath $file.FullName
            if ($data -isnot [hashtable]) { $loadErrors.Add("File '$($file.Name)' is not a hashtable"); continue }
            $items += [pscustomobject]@{ File = $file.Name; Data = $data }
        } catch { $loadErrors.Add("File '$($file.Name)' failed to load: $($_.Exception.Message)") }
    }
    $all = New-Object System.Collections.Generic.List[string]
    foreach ($m in $loadErrors) { $all.Add($m) }
    if ($items.Count -gt 0) { foreach ($m in (Test-LocalCatalogData -Items $items)) { $all.Add($m) } }
    [pscustomobject]@{ Valid = ($all.Count -eq 0); Errors = [string[]]$all.ToArray() }
}
