#Requires -Version 5.1

# Read-Choice.ps1 - Numbered/keyed prompt for menus and lists.

function Read-Choice {
    # Shows options and reads one choice (or several with -Multiple). Options are strings or hashtables:
    # Key (typed; default = position), Label, Value (returned; default = Key), Section (header printed when it
    # changes), Hidden (not listed, still typeable). -Multiple accepts "1,3 5-8" (ranges select numeric keys);
    # -AllowCustom passes unlisted input through -ValidateCustom (may normalise or throw); -AllowEmpty returns
    # an empty selection on Enter; -Default keys are selected on Enter (marked *); -AllowQuit: Q returns $null. Bad input re-prompts.
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string]$Prompt,

        [object[]]$Options = @(),

        [string]$Title,

        [switch]$Multiple,

        [switch]$AllowCustom,

        [scriptblock]$ValidateCustom,

        # Keys selected when the user just presses Enter.
        [string[]]$Default,

        # With -Multiple: Enter (and no -Default) returns an empty array instead of re-prompting.
        [switch]$AllowEmpty,

        # Replaces the generated input hint shown under the list.
        [string]$Hint,

        [switch]$AllowQuit,

        [string]$QuitLabel = 'Cancel',

        [object]$State = $null
    )

    # -- Normalize options ---------------------------------------------------
    $items = @()
    $position = 0
    foreach ($option in $Options) {
        $position++
        if ($option -is [System.Collections.IDictionary]) {
            $key = if ($null -ne $option.Key) { "$($option.Key)" } else { "$position" }
            $items += [PSCustomObject]@{
                Key     = $key
                Label   = "$($option.Label)"
                Value   = if ($option.Contains('Value')) { $option.Value } else { $key }
                Section = $option.Section
                Hidden  = [bool]$option.Hidden
            }
        } else {
            $items += [PSCustomObject]@{ Key = "$position"; Label = "$option"; Value = "$option"; Section = $null; Hidden = $false }
        }
    }
    if ($items.Count -eq 0 -and -not $AllowCustom) {
        throw "Read-Choice needs -Options or -AllowCustom"
    }
    $byKey = @{}
    foreach ($item in $items) { $byKey[$item.Key.ToUpper()] = $item }

    # -- Display -------------------------------------------------------------
    if ($Title) { Write-Banner $Title -Style Inline -Color Green -State $State }
    $shown = @($items | Where-Object { -not $_.Hidden })
    $keyWidth = ($shown | ForEach-Object { $_.Key.Length } | Measure-Object -Maximum).Maximum
    if ($AllowQuit -and $keyWidth -lt 1) { $keyWidth = 1 }
    $currentSection = $null
    foreach ($item in $shown) {
        if ($item.Section -and $item.Section -ne $currentSection) {
            Write-Banner $item.Section -Style Inline -State $State
            $currentSection = $item.Section
        }
        $marker = if ($Default -contains $item.Key) { ' *' } else { '' }
        Write-Host ("  {0}) {1}{2}" -f $item.Key.PadLeft($keyWidth), $item.Label, $marker)
    }
    if ($AllowQuit) {
        Write-Host ("`n  {0}) {1}" -f 'Q'.PadLeft($keyWidth), $QuitLabel) -ForegroundColor DarkGray
    }

    $hints = @()
    if ($Hint) { $hints += $Hint } elseif ($Multiple) { $hints += 'one or more, separated by commas; ranges like 5-8' }
    if ($AllowCustom -and $shown.Count -gt 0) { $hints += 'or type values not listed' }
    if ($Default) { $hints += "Enter = defaults (*)" }
    elseif ($AllowEmpty -and $Multiple) { $hints += 'Enter = none' }
    if ($hints) { Write-Host ("  (" + ($hints -join '; ') + ")") -ForegroundColor DarkGray }

    # -- Read until valid ----------------------------------------------------
    while ($true) {
        try {
            $raw = Read-Host $Prompt
        } catch {
            throw "Read-Choice: cannot prompt in this session (no interactive console). Pass the value as a parameter instead. $($_.Exception.Message)"
        }
        $raw = "$raw".Trim()

        if ($raw -eq '' -and $Default) {
            $tokens = $Default
        } elseif ($raw -eq '' -and $AllowEmpty -and $Multiple) {
            return ,@()
        } elseif ($AllowQuit -and $raw -match '^(?i)q$') {
            return $null
        } elseif ($raw -eq '') {
            Write-Host "  Please make a selection." -ForegroundColor Yellow
            continue
        } else {
            $tokens = @($raw -split '[,\s]+' | Where-Object { $_ })
        }

        if (-not $Multiple -and $tokens.Count -gt 1) {
            Write-Host "  Choose only one." -ForegroundColor Yellow
            continue
        }

        $result = New-Object System.Collections.ArrayList
        $problem = $null
        foreach ($token in $tokens) {
            $upper = $token.ToUpper()
            if ($byKey.ContainsKey($upper)) {
                [void]$result.Add($byKey[$upper].Value)
            } elseif ($Multiple -and $token -match '^(\d+)-(\d+)$') {
                $low = [int]$Matches[1]; $high = [int]$Matches[2]
                $inRange = @($items | Where-Object { $_.Key -match '^\d+$' -and [int]$_.Key -ge $low -and [int]$_.Key -le $high })
                if ($inRange.Count -eq 0) { $problem = "No listed option in range $token"; break }
                foreach ($item in $inRange) { [void]$result.Add($item.Value) }
            } elseif ($AllowCustom) {
                try {
                    $value = if ($ValidateCustom) { & $ValidateCustom $token } else { $token }
                    [void]$result.Add($value)
                } catch {
                    $problem = "'$token': $($_.Exception.Message)"; break
                }
            } else {
                $problem = "'$token' is not an option"; break
            }
        }
        if ($problem) {
            Write-Host "  $problem. Try again." -ForegroundColor Yellow
            continue
        }

        $unique = @($result | Select-Object -Unique)

        if ($Multiple) { return ,$unique }
        return $unique[0]
    }
}
