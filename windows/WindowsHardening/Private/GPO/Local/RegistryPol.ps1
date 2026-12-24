# Bounded native Registry.pol record boundary. This supports the machine
# policy record shape used by this module; it is not a general LGPO parser.
function Get-LocalRegistryPolRecords {
    [CmdletBinding()]
    param([string]$Path,[byte[]]$Bytes)
    if ($PSBoundParameters.ContainsKey('Bytes')) { $bytes = $Bytes; $source = '<memory>' }
    else {
        if (-not $Path) { throw 'Supply either -Path or -Bytes.' }
        if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) { return @() }
        $bytes = [IO.File]::ReadAllBytes($Path); $source = $Path
    }
    if ($bytes.Length -lt 8 -or [Text.Encoding]::ASCII.GetString($bytes,0,4) -cne 'PReg') { throw "Malformed Registry.pol '$source': invalid signature or truncated header." }
    $version = [BitConverter]::ToUInt32($bytes,4)
    if ($version -ne 1) { throw "Malformed Registry.pol '$source': unsupported version $version (expected 1)." }
    $records = New-Object 'System.Collections.Generic.List[object]'
    $i = 8
    while ($i -lt $bytes.Length) {
        $start = $i
        if ($bytes.Length - $i -lt 2 -or $bytes[$i] -ne 0x5b -or $bytes[$i+1] -ne 0) { throw "Malformed Registry.pol '$source': expected record start at byte $start." }
        $i += 2
        $fields = New-Object 'System.Collections.Generic.List[string]'
        foreach ($fieldName in @('key','value')) {
            $begin = $i
            while ($i + 1 -lt $bytes.Length -and -not ($bytes[$i] -eq 0 -and $bytes[$i+1] -eq 0)) { $i += 2 }
            if ($i + 3 -ge $bytes.Length -or (($i - $begin) % 2) -ne 0 -or $bytes[$i+2] -ne 0x3b -or $bytes[$i+3] -ne 0) { throw "Malformed Registry.pol '$source': unterminated or malformed null-terminated UTF-16LE $fieldName field." }
            $fields.Add([Text.Encoding]::Unicode.GetString($bytes,$begin,$i-$begin)); $i += 4
        }
        if ($i + 6 -gt $bytes.Length -or $bytes[$i+4] -ne 0x3b -or $bytes[$i+5] -ne 0) { throw "Malformed Registry.pol '$source': truncated type or missing delimiter." }
        $type = [BitConverter]::ToUInt32($bytes,$i); $i += 6
        if ($i + 6 -gt $bytes.Length -or $bytes[$i+4] -ne 0x3b -or $bytes[$i+5] -ne 0) { throw "Malformed Registry.pol '$source': truncated data size or missing delimiter." }
        $size = [BitConverter]::ToUInt32($bytes,$i); $i += 6
        if ($size -gt [int]::MaxValue -or [long]$i + [long]$size + 2 -gt $bytes.Length) { throw "Malformed Registry.pol '$source': data length exceeds remaining record bytes." }
        $dataStart = $i; $i += [int]$size
        if ($i + 2 -gt $bytes.Length -or $bytes[$i] -ne 0x5d -or $bytes[$i+1] -ne 0) { throw "Malformed Registry.pol '$source': invalid record end." }
        $i += 2
        $data = if ($size -eq 0) { [byte[]]@() } else { [byte[]]$bytes[$dataStart..($dataStart+[int]$size-1)] }
        $records.Add([pscustomobject]@{ Key=$fields[0]; ValueName=$fields[1]; Type=$type; Data=$data; Bytes=[byte[]]$bytes[$start..($i-1)] })
    }
    return $records.ToArray()
}

function ConvertTo-LocalRegistryPolKey {
    [CmdletBinding()]
    param([Parameter(Mandatory=$true)][string]$Key)
    if ($Key -match '^(?i:HKLM)\\(.+)$') { return $Matches[1] }
    if ($Key -match '^(?i:MACHINE)\\(.+)$') { return $Matches[1] }
    throw "Registry.pol key '$Key' must be rooted at HKLM\ or MACHINE\."
}

function Set-LocalRegistryPolRecord {
    # RecordBytes replaces the named stored record. Null removes it. This edits
    # stored policy only; it never writes a Registry.pol deletion directive.
    [CmdletBinding()]
    param([Parameter(Mandatory=$true)][string]$Path,[Parameter(Mandatory=$true)][string]$Key,
          [Parameter(Mandatory=$true)][AllowEmptyString()][string]$ValueName,[AllowNull()][byte[]]$RecordBytes)
    $relative = ConvertTo-LocalRegistryPolKey $Key
    $records = @(Get-LocalRegistryPolRecords -Path $Path)
    $matches = @($records | Where-Object { $_.Key -ieq $relative -and $_.ValueName -ieq $ValueName })
    if ($matches.Count -gt 1) { throw "Registry.pol contains duplicate records for $Key\$ValueName." }
    $output = New-Object 'System.Collections.Generic.List[byte]'
    $output.AddRange([byte[]](0x50,0x52,0x65,0x67,1,0,0,0))
    foreach ($record in $records) {
        if ($record.Key -ieq $relative -and $record.ValueName -ieq $ValueName) { continue }
        $output.AddRange([byte[]]$record.Bytes)
    }
    if ($null -ne $RecordBytes) {
        $parsedPath = Join-Path ([IO.Path]::GetTempPath()) ('registry-pol-validate-' + [guid]::NewGuid().ToString('N'))
        try {
            $tmp = New-Object 'System.Collections.Generic.List[byte]'; $tmp.AddRange([byte[]](0x50,0x52,0x65,0x67,1,0,0,0)); $tmp.AddRange($RecordBytes)
            [IO.File]::WriteAllBytes($parsedPath,$tmp.ToArray())
            $newRecord = @(Get-LocalRegistryPolRecords -Path $parsedPath)
            if ($newRecord.Count -ne 1 -or $newRecord[0].Key -ine $relative -or $newRecord[0].ValueName -ine $ValueName) { throw 'Replacement bytes must contain exactly the named Registry.pol record.' }
        } finally { Remove-Item -LiteralPath $parsedPath -Force -ErrorAction SilentlyContinue }
        $output.AddRange($RecordBytes)
    }
    [IO.File]::WriteAllBytes($Path,$output.ToArray())
}
