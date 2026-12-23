#Requires -Version 5.1

# Get-FibratusCase.ps1 - Lists the ccdc_hunt filament's evidence folders, or shows one.

function Get-FibratusCase {
    <#
    .SYNOPSIS
        Lists the evidence folders the ccdc_hunt filament wrote (newest first), or shows the
        summary of one.
    .DESCRIPTION
        Each alert from Start-FibratusHunt gets a folder under C:\ccdc\ccdc_hunt\cases named
        <time>_<detector>_<pid or remote IP>. With no parameters this lists the newest cases.
        With -Latest or -Name it prints that case's summary.txt (what was found and done),
        its response.txt (kill results) and the folder path. Every case folder also has an
        undo.ps1 that reverses any change made for it.
    .PARAMETER Name
        Show the case whose folder name contains this text, e.g. a pid or "beacon".
        When several match, they are listed instead.
    .PARAMETER Latest
        Show the newest case (the newest matching -Name, if given).
    .PARAMETER Last
        How many cases to list. Default 20.
    .PARAMETER Path
        Cases folder. Default C:\ccdc\ccdc_hunt\cases.
    .EXAMPLE
        Get-FibratusCase
    .EXAMPLE
        Get-FibratusCase -Latest
    .EXAMPLE
        Get-FibratusCase -Name beacon_7180
    #>
    # No mandatory parameters, so Invoke-HardeningMenu's Browse can run it as a plain list.
    [CmdletBinding()]
    param(
        [Parameter(Position = 0)]
        [string]$Name,

        [switch]$Latest,

        [ValidateRange(1, 10000)]
        [int]$Last = 20,

        [string]$Path = 'C:\ccdc\ccdc_hunt\cases'
    )

    if (-not (Test-Path -LiteralPath $Path)) {
        Write-Status -Level Warning "No cases yet: $Path does not exist" -NoLog
        return
    }
    $folders = @(Get-ChildItem -LiteralPath $Path -Directory | Sort-Object Name -Descending)
    if ($Name) { $folders = @($folders | Where-Object { $_.Name -like "*$Name*" }) }
    if ($Latest) { $folders = @($folders | Select-Object -First 1) }
    if ($folders.Count -eq 0) {
        Write-Status -Level Warning "No case folder matches '$Name' in $Path" -NoLog
        return
    }

    if (($Name -or $Latest) -and $folders.Count -eq 1) {
        $case = $folders[0].FullName
        $summary = Join-Path $case 'summary.txt'
        if (Test-Path -LiteralPath $summary) {
            Get-Content -LiteralPath $summary | ForEach-Object { Write-Host "  $_" }
        } else {
            Write-Status -Level Warning 'summary.txt is not written yet: evidence collection is still running.' -NoLog
        }
        $response = Join-Path $case 'response.txt'
        if (Test-Path -LiteralPath $response) {
            Write-Host ''
            Get-Content -LiteralPath $response | ForEach-Object { Write-Host "  $_" }
        }
        Write-Host ''
        Write-Host "  Folder: $case" -ForegroundColor Cyan
        Write-Host "  Files:  $((Get-ChildItem -LiteralPath $case -File | Select-Object -ExpandProperty Name) -join ', ')" -ForegroundColor Cyan
        return
    }

    foreach ($folder in @($folders | Select-Object -First $Last)) {
        $alert = $null
        try { $alert = Get-Content -LiteralPath (Join-Path $folder.FullName 'alert.json') -Raw | ConvertFrom-Json } catch { }

        # what the filament did or would do, then the kill results (minus their time stamp)
        $results = @($alert.done) + @($alert.notes)
        $response = Join-Path $folder.FullName 'response.txt'
        if (Test-Path -LiteralPath $response) {
            $results += Get-Content -LiteralPath $response | ForEach-Object { ($_ -split '\s+', 2)[1] }
        }
        $results = @($results | Where-Object { $_ })

        # Name is <time>_<detector>_<pid or IP>, so it comes first and carries both
        [pscustomobject]@{
            Name   = $folder.Name
            Target = if ($alert.pid) { "$($alert.exe) ($($alert.pid))" } else { $alert.remote }
            Mode   = if (-not $alert) { '' } elseif ($alert.enforce) { 'enforce' } else { 'dry-run' }
            Result = if ($results) { $results -join '; ' } else { 'evidence only' }
        }
    }
}
