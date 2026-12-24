# Pure section selection for the bulk local path (internal, not exported).
#
# Consumes the catalog contract through Get-LocalCatalogSection (no parallel
# schema) and decides which sections / entries apply. It performs NO registry,
# file-write, process or network access; it only reads catalog files through
# the accessor. Every invalid input throws before anything is returned.
#
# Precedence (most to least powerful):
#   1. Skip      : -SkipSection, then -SkipChannel, always exclude.
#   2. Selection : -OptIn <Name> selects Gate 'OptIn:<Name>' sections;
#                  -AccessRestriction RDP|WinRM|SSH selects that channel gate.
#   3. Default   : Gate 'None' sections apply when DefaultEnabled is $true.
# Access gates (RDP/WinRM/SSH; the shipped catalog has no gated access section since task 076) are never on by default; -NoPrompt does not
# turn them on. Fixture (machinery stub) sections need -AllowFixtureSections.
# The AuditPolicy channel is held: a section that would be selected with
# AuditPolicy in its effective channels is rejected (throw) unless the
# operator skips that channel.

$script:LocalSectionChannels = @('RegistryPolicy', 'SecurityTemplate', 'AuditPolicy', 'Firewall')
$script:LocalSectionAccessGates = @('RDP', 'WinRM', 'SSH')

function ConvertTo-LocalCatalogOsKey {
    # Maps Get-OperatingSystemInfo OsFamily names to catalog OsSupport keys.
    param([string]$OsFamily)
    switch -Regex ($OsFamily) {
        '^Client10$' { return 'Win10' }
        '^Client11$' { return 'Win11' }
        '^Server(2016|2019|2022|2025)$' { return $OsFamily }
        default { return $null }
    }
}

function Get-LocalSectionOsFact {
    param($OsFacts)
    if ($null -eq $OsFacts) { throw 'Select-LocalSection: -OsFacts is required.' }
    $get = {
        param($names)
        foreach ($n in $names) {
            if ($OsFacts -is [System.Collections.IDictionary]) {
                foreach ($k in $OsFacts.Keys) { if ([string]$k -ieq $n) { return $OsFacts[$k] } }
            } elseif ($OsFacts.PSObject.Properties[$n]) { return $OsFacts.PSObject.Properties[$n].Value }
        }
        return $null
    }
    $family = [string](& $get @('OsFamily', 'OSFamily'))
    $buildRaw = & $get @('BuildNumber', 'Build')
    $ptRaw = & $get @('ProductType')
    $key = ConvertTo-LocalCatalogOsKey -OsFamily $family
    if (-not $key) { throw "Select-LocalSection: OS family '$family' is not supported (expected Client10, Client11, Server2016, Server2019, Server2022 or Server2025)." }
    $build = $null
    if ($null -ne $buildRaw -and "$buildRaw" -ne '') {
        $parsed = 0
        if (-not [int]::TryParse("$buildRaw", [ref]$parsed)) { throw "Select-LocalSection: build '$buildRaw' is not an integer." }
        $build = $parsed
    }
    $pt = $null
    if ($null -ne $ptRaw -and "$ptRaw" -ne '') {
        $p = 0
        if (-not [int]::TryParse("$ptRaw", [ref]$p) -or $p -notin 1, 2, 3) { throw "Select-LocalSection: ProductType '$ptRaw' must be 1, 2 or 3." }
        $pt = $p
    }
    $isServer = $key -like 'Server*'
    if ($null -ne $pt) {
        if ($isServer -and $pt -eq 1) { throw "Select-LocalSection: contradictory OS facts ($family with ProductType 1)." }
        if (-not $isServer -and $pt -ne 1) { throw "Select-LocalSection: contradictory OS facts ($family with ProductType $pt)." }
    }
    if ($null -ne $build) {
        if ($key -eq 'Win10' -and $build -ge 22000) { throw "Select-LocalSection: contradictory OS facts (Client10 with build $build)." }
        if ($key -eq 'Win11' -and $build -lt 22000) { throw "Select-LocalSection: contradictory OS facts (Client11 with build $build)." }
    }
    return [pscustomobject]@{ OsKey = $key; Build = $build; ProductType = $pt }
}

function Test-LocalSectionIsFixture {
    param($Section, [string]$CatalogPath)
    if ([string]$Section.Id -cmatch '^Machinery[A-Za-z0-9]*Stub$') { return $true }
    foreach ($f in @(Get-LocalCatalogFile -CatalogPath $CatalogPath)) {
        if ([IO.Path]::GetFileNameWithoutExtension($f.Name) -ceq [string]$Section.Id) {
            $head = @(Get-Content -LiteralPath $f.FullName -TotalCount 5 -ErrorAction Stop)
            if (($head -join "`n") -match 'MACHINERY STUB ONLY') { return $true }
        }
    }
    return $false
}

function Resolve-LocalEntryOsSupport {
    # Returns $null when the entry is available, else a reason code.
    param($Entry, [string]$OsKey, $Build)
    $support = $Entry.OsSupport
    if ($null -eq $support) { return 'OsSupportMissing' }
    $cell = $null
    if ($support -is [System.Collections.IDictionary]) { if ($support.Contains($OsKey)) { $cell = $support[$OsKey] } }
    elseif ($support.PSObject.Properties[$OsKey]) { $cell = $support.PSObject.Properties[$OsKey].Value }
    if ($null -eq $cell) { return 'OsSupportMissing' }
    $status = [string]$cell.Status
    if ($status -ceq 'Supported') {
        # Some catalog rows need a build floor/ceiling despite broad OS
        # support. Treat these structured limits the same for Supported and
        # Partial rows; never infer a limit from Note prose.
        $min = $cell.MinBuild; $max = $cell.MaxBuild
        if (($null -ne $min -and $min -isnot [int]) -or ($null -ne $max -and $max -isnot [int])) { return 'OsBuildRestrictionInvalid' }
        if ($null -ne $min -or $null -ne $max) {
            if ($null -eq $Build) { return 'OsBuildUnresolved' }
            if (($null -ne $min -and $Build -lt $min) -or ($null -ne $max -and $Build -gt $max)) { return 'OsBuildRestricted' }
        }
        return $null
    }
    if ($status -ceq 'Unsupported') { return 'OsUnsupported' }
    if ($status -ceq 'Partial') {
        # Structured metadata only: optional integer MinBuild/MaxBuild on the cell.
        $min = $cell.MinBuild; $max = $cell.MaxBuild
        if (($min -is [int]) -or ($max -is [int])) {
            if ($null -eq $Build) { return 'OsPartialUnresolved' }
            if (($min -is [int]) -and $Build -lt $min) { return 'OsPartialUnresolved' }
            if (($max -is [int]) -and $Build -gt $max) { return 'OsPartialUnresolved' }
            return $null
        }
        return 'OsPartialUnresolved'
    }
    return 'OsSupportMissing'
}

function Select-LocalSection {
    [CmdletBinding()]
    param(
        [string]$CatalogPath,
        $OsFacts,
        [string[]]$OptIn = @(),
        [string[]]$SkipSection = @(),
        [string[]]$SkipChannel = @(),
        [string[]]$AccessRestriction = @(),
        [switch]$NoPrompt,
        [switch]$AllowFixtureSections
    )

    $os = Get-LocalSectionOsFact -OsFacts $OsFacts
    $sections = @(Get-LocalCatalogSection -CatalogPath $CatalogPath)

    # ---- validate names (before any decision) ----
    $optInNames = @($OptIn | Where-Object { $_ } | ForEach-Object { ([string]$_) -replace '^(?i)OptIn:', '' })
    $knownOptIn = @()
    foreach ($s in $sections) {
        $g = [string]$s.Gate
        if ($g -cmatch '^OptIn:([A-Za-z][A-Za-z0-9]*)$') { $knownOptIn += $Matches[1] }
        elseif ($g -ne 'None' -and ($script:LocalSectionAccessGates -cnotcontains $g)) {
            throw "Select-LocalSection: section '$($s.Id)' has unrecognized Gate '$g'."
        }
        if ($g -ne 'None' -and $s.DefaultEnabled -ne $false) {
            throw "Select-LocalSection: section '$($s.Id)' is gated ($g) but DefaultEnabled is not `$false."
        }
        if ($s.DefaultEnabled -isnot [bool]) { throw "Select-LocalSection: section '$($s.Id)' DefaultEnabled must be boolean." }
    }
    foreach ($n in $optInNames) {
        if ($script:LocalSectionAccessGates -icontains $n) { throw "Select-LocalSection: '$n' is an access channel; use -AccessRestriction, not -OptIn." }
        if ($knownOptIn -cnotcontains $n) { throw "Select-LocalSection: unknown opt-in name '$n' (known: $((($knownOptIn | Sort-Object -Unique) -join ', ')))." }
    }
    $ids = @($sections | ForEach-Object { [string]$_.Id })
    $skipIds = @($SkipSection | Where-Object { $_ })
    foreach ($n in $skipIds) { if ($ids -cnotcontains $n) { throw "Select-LocalSection: unknown section '$n' in -SkipSection." } }
    $skipChannels = @($SkipChannel | Where-Object { $_ })
    foreach ($n in $skipChannels) { if ($script:LocalSectionChannels -cnotcontains $n) { throw "Select-LocalSection: unknown channel '$n' in -SkipChannel." } }
    $access = @($AccessRestriction | Where-Object { $_ })
    foreach ($n in $access) { if ($script:LocalSectionAccessGates -cnotcontains $n) { throw "Select-LocalSection: unknown access channel '$n' in -AccessRestriction (expected RDP, WinRM, SSH)." } }

    # ---- resolve ----
    $results = @()
    foreach ($s in $sections) {
        $id = [string]$s.Id
        $gate = [string]$s.Gate
        $r = [ordered]@{
            SectionId = $id; Selected = $false; ExclusionReason = $null; ExclusionDetail = $null
            Gate = $gate; SelectionBasis = $null; Section = $s; Channels = @(); Entries = @(); ExcludedEntries = @()
        }
        $exclude = {
            param($code, $detail)
            $r.ExclusionReason = $code; $r.ExclusionDetail = $detail
        }

        if ((Test-LocalSectionIsFixture -Section $s -CatalogPath $CatalogPath) -and -not $AllowFixtureSections) {
            & $exclude 'Fixture' 'Machinery stub section; pass -AllowFixtureSections to include.'
        }
        elseif ($skipIds -ccontains $id) { & $exclude 'SkippedSection' '-SkipSection named this section (skip beats opt-in and default).' }
        else {
            $declared = @($s.Channels)
            $effective = @($declared | Where-Object { $skipChannels -cnotcontains $_ })
            if ($declared.Count -gt 0 -and $effective.Count -eq 0) {
                & $exclude 'SkippedChannel' 'Every channel of this section was skipped by -SkipChannel (skip beats opt-in and default).'
            }
            else {
                $basis = $null
                if ($gate -ceq 'None') {
                    if ($s.DefaultEnabled -eq $true) { $basis = 'Default' }
                    else { & $exclude 'NotDefaultEnabled' 'Gate None with DefaultEnabled false.' }
                }
                elseif ($gate -cmatch '^OptIn:(.+)$') {
                    if ($optInNames -ccontains $Matches[1]) { $basis = "OptIn:$($Matches[1])" }
                    else { & $exclude 'GateNotSelected' "Requires -OptIn $($Matches[1])." }
                }
                else {
                    if ($access -ccontains $gate) { $basis = "AccessChannel:$gate" }
                    else { & $exclude 'GateNotSelected' "Access gate $gate is off unless -AccessRestriction $gate is given." }
                }

                if ($basis) {
                    if ($effective -ccontains 'AuditPolicy') {
                        throw "Select-LocalSection: section '$id' uses the held AuditPolicy channel; use -SkipChannel AuditPolicy or -SkipSection $id."
                    }
                    $keep = @(); $drop = @()
                    foreach ($e in @($s.Entries)) {
                        if ($effective -cnotcontains [string]$e.Channel) {
                            if ($skipChannels -ccontains [string]$e.Channel) { $drop += [pscustomobject]@{ EntryId = [string]$e.Id; Reason = 'SkippedChannel' }; continue }
                        }
                        $why = Resolve-LocalEntryOsSupport -Entry $e -OsKey $os.OsKey -Build $os.Build
                        if ($why) { $drop += [pscustomobject]@{ EntryId = [string]$e.Id; Reason = $why } } else { $keep += $e }
                    }
                    if (@($s.Entries).Count -gt 0 -and $keep.Count -eq 0) {
                        $codes = @($drop | ForEach-Object { $_.Reason } | Select-Object -Unique)
                        if ($codes.Count -eq 1) { $reason = $codes[0] } else { $reason = 'NoApplicableEntries' }
                        & $exclude $reason ("No entry applies on $($os.OsKey): " + (($drop | ForEach-Object { "$($_.EntryId)=$($_.Reason)" }) -join '; '))
                        $r.ExcludedEntries = $drop
                    }
                    else {
                        $r.Selected = $true; $r.SelectionBasis = $basis; $r.Channels = $effective
                        $r.Entries = $keep; $r.ExcludedEntries = $drop
                    }
                }
            }
        }
        $results += [pscustomobject]$r
    }

    $selected = @($results | Where-Object { $_.Selected })
    $excluded = @($results | Where-Object { -not $_.Selected })
    return [pscustomobject]@{
        OsKey = $os.OsKey; Build = $os.Build; CatalogPath = (Resolve-LocalCatalogPath -CatalogPath $CatalogPath)
        Selected = $selected
        Excluded = $excluded
        All = $results
        SelectedIds = [string[]]@($selected | ForEach-Object { $_.SectionId })
    }
}
