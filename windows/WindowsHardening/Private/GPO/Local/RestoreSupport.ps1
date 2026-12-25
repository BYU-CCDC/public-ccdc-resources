#Requires -Version 5.1

# RestoreSupport.ps1 - Registry and security-value helpers (not exported) behind Restore-LocalHardeningSection.

function Set-LocalRestoreRegistryValue {
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)][string]$Key, [Parameter(Mandatory = $true)][AllowEmptyString()][string]$ValueName,
          [Parameter(Mandatory = $true)][string]$Kind, [AllowNull()]$Value)
    if ($Key -notmatch '^(?i:HKLM)\\(.+)$') { throw "Unsupported registry root in '$Key'." }
    $base = $null; $k = $null
    try {
        $base = [Microsoft.Win32.RegistryKey]::OpenBaseKey([Microsoft.Win32.RegistryHive]::LocalMachine, [Microsoft.Win32.RegistryView]::Registry64)
        $k = $base.CreateSubKey($Matches[1])
        $k.SetValue($ValueName, $Value, [Microsoft.Win32.RegistryValueKind]$Kind)
    } finally { if ($k) { $k.Dispose() }; if ($base) { $base.Dispose() } }
}

function Remove-LocalRestoreRegistryValue {
    # Removes only the named value; the key (which may pre-exist) is left alone.
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)][string]$Key, [Parameter(Mandatory = $true)][AllowEmptyString()][string]$ValueName)
    if ($Key -notmatch '^(?i:HKLM)\\(.+)$') { throw "Unsupported registry root in '$Key'." }
    $base = $null; $k = $null
    try {
        $base = [Microsoft.Win32.RegistryKey]::OpenBaseKey([Microsoft.Win32.RegistryHive]::LocalMachine, [Microsoft.Win32.RegistryView]::Registry64)
        $k = $base.OpenSubKey($Matches[1], $true)
        if ($null -ne $k) { $k.DeleteValue($ValueName, $false) }
    } finally { if ($k) { $k.Dispose() }; if ($base) { $base.Dispose() } }
}

function Test-LocalRestoreProtectedValue {
    # A service's own definition (DependOnService, ImagePath, Start, ...) under CurrentControlSet\Services\<name> is never
    # deleted, even when the capture says absent: stock Windows always has it (QA main-ee84ba8: LanmanWorkstation lost
    # DependOnService and the secure channel died).
    param([string]$Key, [string]$ValueName)
    return ($Key -match '^(?i:HKLM)\\SYSTEM\\(CurrentControlSet|ControlSet\d+)\\Services\\[^\\]+$') -and ($ValueName -in 'DependOnService', 'DependOnGroup', 'ImagePath', 'Start', 'Type', 'ObjectName', 'ErrorControl')
}

function ConvertTo-LocalRestoreData {
    # JSON gives numbers and arrays; the registry wants the exact .NET type for the recorded kind. Arrays are returned
    # with the unary comma: a plain return would unroll them into object[] (or a bare string for one element) and
    # SetValue rejects that for MultiString/Binary.
    param([string]$Kind, $Data)
    switch ($Kind) {
        'DWord' { return [int]$Data }
        'QWord' { return [long]$Data }
        'MultiString' { if ($null -eq $Data) { return ,([string[]]@()) }; return ,([string[]]@($Data)) }
        'Binary' { if ($null -eq $Data) { return ,([byte[]]@()) }; return ,([byte[]]@($Data)) }
        default { return [string]$Data }
    }
}

function Get-LocalRestoreSecurityValue {
    # Reads "Key = value" under [Section] from the backed-up security.inf; $null when it is not there.
    param([string]$Path, [string]$Section, [string]$Key)
    $in = $false
    foreach ($line in [IO.File]::ReadAllLines($Path)) {
        $t = $line.Trim()
        if ($t -match '^\[(.+)\]$') { $in = ($Matches[1] -ieq $Section); continue }
        if ($in -and $t -match '^([^=]+?)\s*=\s*(.*)$' -and $Matches[1] -ieq $Key) { return $Matches[2] }
    }
    return $null
}
