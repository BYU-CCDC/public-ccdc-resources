# Pure deterministic serializers for catalog-selected policy. They return text
# only; callers own file creation and native process execution.

function Get-LocalPolicySelectedEntries {
    param([Parameter(Mandatory=$true)]$Selection, [string]$Channel)
    $rows = @()
    if ($null -eq $Selection -or $null -eq $Selection.Selected) { throw 'Renderer requires a Select-LocalSection result.' }
    foreach ($selected in @($Selection.Selected)) {
        if (@($selected.Channels) -cnotcontains $Channel) { continue }
        foreach ($entry in @($selected.Entries)) {
            if ($entry.Channel -ceq $Channel) {
                $rows += [pscustomobject]@{ SectionId = [string]$selected.SectionId; Entry = $entry }
            }
        }
    }
    return @($rows | Sort-Object { [string]$_.Entry.Key }, { [string]$_.Entry.ValueName }, { [string]$_.Entry.Id })
}

function ConvertTo-LocalPolicyInvariantString {
    param([string]$Value, [string]$Field)
    if ($null -eq $Value) { throw "$Field cannot be null." }
    if ($Value -match '[\x00-\x1f\x7f]') { throw "$Field contains a control character not representable in a policy payload." }
    return $Value
}

function Get-LocalPolicyTargetMap {
    param([object[]]$Rows, [bool]$Template)
    $seen = @{}
    foreach ($row in $Rows) {
        $e = $row.Entry
        if ($Template) { $target = [string]$e.TemplateSection + '|' + [string]$e.TemplateKey }
        else { $target = ([string]$e.Key).TrimEnd('\') + '|' + [string]$e.ValueName }
        $folded = $target.ToLowerInvariant()
        if ($seen.ContainsKey($folded)) { throw "Conflicting policy target '$target' in entries '$($seen[$folded])' and '$($e.Id)'." }
        $seen[$folded] = [string]$e.Id
    }
}

function ConvertTo-LgpoRegistryText {
    [CmdletBinding()]
    param([Parameter(Mandatory=$true)]$Selection)
    $rows = @(Get-LocalPolicySelectedEntries -Selection $Selection -Channel RegistryPolicy)
    if ($rows.Count -eq 0) { return '' }
    Get-LocalPolicyTargetMap -Rows $rows -Template $false
    $lines = New-Object 'System.Collections.Generic.List[string]'
    foreach ($row in $rows) {
        $e = $row.Entry
        $registryKey = ConvertTo-LocalPolicyInvariantString -Value ([string]$e.Key) -Field 'Registry key'
        if ($registryKey -notmatch '^(?i:HKLM)\\.+' -or $registryKey -match '[;\r\n]') { throw "Entry '$($e.Id)' must use a representable HKLM registry key." }
        $key = $registryKey.Substring(5).TrimEnd('\')
        $name = ConvertTo-LocalPolicyInvariantString -Value ([string]$e.ValueName) -Field 'ValueName'
        $data = $e.Data
        switch -CaseSensitive ([string]$e.Type) {
            'REG_DWORD' {
                if ($data -isnot [int] -and $data -isnot [long] -and $data -isnot [uint32] -or $data -lt 0 -or [decimal]$data -gt 4294967295) { throw "Entry '$($e.Id)' has invalid DWORD data." }
                $rendered = ([decimal]$data).ToString([Globalization.CultureInfo]::InvariantCulture)
                $type = 'DWORD'
            }
            'REG_SZ' { $rendered = ConvertTo-LocalPolicyInvariantString -Value ([string]$data) -Field 'REG_SZ'; $type = 'SZ' }
            'REG_EXPAND_SZ' { $rendered = ConvertTo-LocalPolicyInvariantString -Value ([string]$data) -Field 'REG_EXPAND_SZ'; $type = 'EXSZ' }
            'REG_MULTI_SZ' {
                $parts = @(); foreach ($part in @($data)) {
                    $part = ConvertTo-LocalPolicyInvariantString -Value ([string]$part) -Field 'REG_MULTI_SZ'
                    if ($part -match '[|"=]' -or $part.Contains('\0')) { throw "Entry '$($e.Id)' contains a delimiter not representable in LGPO multi-string text." }
                    $parts += $part
                }
                $rendered = $parts -join '\0'; $type = 'MULTISZ'  # real LGPO syntax: MULTISZ:a\0b (verified natively 2026-12-12)
            }
            default { throw "Entry '$($e.Id)' uses unsupported registry type '$($e.Type)'." }
        }
        if ($rendered -match '[\r\n]' -or $name -match '[\r\n]' -or $key -match '[\r\n]') { throw "Entry '$($e.Id)' contains a line delimiter not representable in LGPO text." }
        $payload = if ($type -eq 'DWORD') { 'DWORD:0x{0:X8}' -f [uint32]([decimal]$data) } else { $type + ':' + $rendered }
        $lines.Add('Computer')
        $lines.Add($key)
        $lines.Add($name)
        $lines.Add($payload)
        $lines.Add('')
    }
    return ($lines -join "`r`n") + "`r`n"
}

function ConvertTo-LgpoSecurityTemplateText {
    [CmdletBinding()]
    param([Parameter(Mandatory=$true)]$Selection)
    $rows = @(Get-LocalPolicySelectedEntries -Selection $Selection -Channel SecurityTemplate)
    if ($rows.Count -eq 0) { return '' }
    Get-LocalPolicyTargetMap -Rows $rows -Template $true
    $lines = New-Object 'System.Collections.Generic.List[string]'
    $lines.Add('[Unicode]')
    $lines.Add('Unicode=yes')
    $lines.Add('[Version]')
    $lines.Add('signature="$CHICAGO$"')
    $lines.Add('Revision=1')
    # Get-LocalPolicySelectedEntries sorts by target across the whole
    # selection. Preserve first-seen section order, then emit every sorted row
    # in that section together so a later interleaved row cannot inherit the
    # wrong INI header.
    $sectionOrder = @($rows | ForEach-Object { [string]$_.Entry.TemplateSection } | Select-Object -Unique)
    foreach ($sec in $sectionOrder) {
        $sectionRows = @($rows | Where-Object { [string]$_.Entry.TemplateSection -ceq $sec })
        $sec = ConvertTo-LocalPolicyInvariantString -Value $sec -Field 'TemplateSection'
        if ($sec -notin @('Registry Values','System Access','Privilege Rights')) { throw "Unsupported security-template section '$sec'." }
        $lines.Add('[' + $sec + ']')
        foreach ($row in $sectionRows) {
        $e = $row.Entry
        $key = ConvertTo-LocalPolicyInvariantString -Value ([string]$e.TemplateKey) -Field 'TemplateKey'
        if ($key -match '[\[\]=,;\x22]') { throw "Entry '$($e.Id)' has an unrepresentable security-template key." }
        if ($sec -ceq 'Registry Values') {
            if ($key -notmatch '^MACHINE\\.+') { throw "Entry '$($e.Id)' Registry Values TemplateKey must begin MACHINE\* and name a value." }
            $registryKey = ConvertTo-LocalPolicyInvariantString -Value ([string]$e.Key) -Field 'Registry key'
            $valueName = ConvertTo-LocalPolicyInvariantString -Value ([string]$e.ValueName) -Field 'ValueName'
            if ($registryKey -notmatch '^(?i:HKLM)\\.+' -or $valueName -eq '' -or $registryKey -match '[;,\r\n]' -or $valueName -match '[;,=\r\n]') { throw "Entry '$($e.Id)' has unrepresentable registry target metadata." }
            $expectedKey = 'MACHINE\' + $registryKey.Substring(5).TrimEnd('\') + '\' + $valueName
            if ($key -cne $expectedKey) { throw "Entry '$($e.Id)' TemplateKey '$key' conflicts with registry target '$expectedKey'." }
            if ($e.Type -ceq 'REG_DWORD') {
                if ($e.Data -isnot [int] -and $e.Data -isnot [long] -and $e.Data -isnot [uint32] -or $e.Data -lt 0 -or [decimal]$e.Data -gt 4294967295) { throw "Entry '$($e.Id)' has invalid DWORD data." }
            }
            if ($e.Type -ceq 'REG_SZ' -or $e.Type -ceq 'REG_EXPAND_SZ') { $null = ConvertTo-LocalPolicyInvariantString -Value ([string]$e.Data) -Field ([string]$e.Type) }
            if ($e.Type -ceq 'REG_MULTI_SZ') {
                foreach ($part in @($e.Data)) {
                    $part = ConvertTo-LocalPolicyInvariantString -Value ([string]$part) -Field 'REG_MULTI_SZ'
                    if ($part -match ',') { throw "Entry '$($e.Id)' contains a delimiter not representable in security-template multi-string text." }
                }
            }
            if ($e.Type -ceq 'REG_BINARY' -and ([string]$e.Data -notmatch '^(?:[0-9A-Fa-f]{2})*$')) { throw "Entry '$($e.Id)' has invalid binary data." }
            $expected = switch -CaseSensitive ([string]$e.Type) {
                'REG_SZ' { '1,' + [string]$e.Data }
                'REG_EXPAND_SZ' { '2,' + [string]$e.Data }
                'REG_BINARY' { '3,' + [string]$e.Data }
                'REG_DWORD' { '4,' + ([decimal]$e.Data).ToString([Globalization.CultureInfo]::InvariantCulture) }
                'REG_MULTI_SZ' { '7,' + (@($e.Data) -join ',') }
                default { throw "Entry '$($e.Id)' has unsupported Registry Values type '$($e.Type)'." }
            }
            if ([string]$e.TemplateValue -cne $expected) { throw "Entry '$($e.Id)' TemplateValue '$($e.TemplateValue)' conflicts with typed value '$expected'." }
            $value = $expected
        } else {
            $value = ConvertTo-LocalPolicyInvariantString -Value ([string]$e.TemplateValue) -Field 'TemplateValue'
            if ($value -match '[\[\];\x22]') { throw "Entry '$($e.Id)' has an unrepresentable security-template value." }
        }
        $lines.Add($key + '=' + $value)
        }
    }
    return ($lines -join "`r`n") + "`r`n"
}

function ConvertTo-LocalPolicyPayloadBytes {
    [CmdletBinding()]
    param([Parameter(Mandatory=$true)][string]$Text, [ValidateSet('Registry','SecurityTemplate')][string]$Format='Registry')
    if ($Format -eq 'SecurityTemplate') { return ,([Text.UnicodeEncoding]::new($false,$true).GetPreamble() + [Text.UnicodeEncoding]::new($false,$true).GetBytes($Text)) }
    return ,([Text.UTF8Encoding]::new($false).GetBytes($Text))
}
