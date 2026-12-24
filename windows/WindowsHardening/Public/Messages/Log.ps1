#Requires -Version 5.1

# Log.ps1 - Log file setup, Write-Log (internal; use Write-Status), counters, and the execution summary.

function Start-HardeningLog {
    [CmdletBinding()]
    param([string]$LogPath, [object]$State = $null)

    if (-not $State) { $State = Resolve-HardeningState -State $State }
    if ([string]::IsNullOrEmpty($LogPath)) { $LogPath = $script:DefaultLogPath }
    $State.Context.LogPath = $LogPath

    try {
        if (-not (Test-Path $LogPath)) { New-Item -Path $LogPath -ItemType Directory -Force | Out-Null }
        $State.LogFile = Join-Path $LogPath ("Hardening_{0}.log" -f (Get-Date -Format 'yyyyMMdd_HHmmss'))
        "Windows Hardening log, started $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss'), OS: $($State.Context.OS.OSVersion)" | Out-File -FilePath $State.LogFile -Encoding UTF8
        Write-Host "Log file created: $($State.LogFile)" -ForegroundColor Cyan
        $State.OperationResults = [pscustomobject]@{
            Total = 0; Successful = 0; Failed = 0; Skipped = 0
            Warnings = [System.Collections.Generic.List[string]]::new()
        }
        $State.Log = @{}
    } catch {
        Write-Warning "Failed to initialize logging: $($_.Exception.Message)"
        $State.LogFile = $null
    }
}

function Set-OperationStatus {
    param([string]$Key, [string]$Value, [object]$State = $null)
    if (-not $State) { $State = Resolve-HardeningState -State $State }
    $State.Log[$Key] = $Value
}
# Operations prelisted in the run summary before steps run. Standalone operations
# are added when invoked through Set-OperationStatus.
$script:TrackedOperations = @(
    "Initialize Context",
    "Link Domain Advanced Auditing GPOs",
    "Link DC Allow AD GPO", "Link Domain Firewall GPO", "Link Domain GPO Update Interval",
    "Link Domain Common Baseline GPO", "Link Splunk Server GPO", "Link Database Access GPO",
    "Link Web Server GPO", "Link Mail Server GPO", "Link WinRM Management GPO",
    "Link SSH Access GPO", "Link RDP Access GPO", "Link FTP Access GPO", "Link SMB Access GPO",
    "Refresh Group Policy",
    "Remove Admin Users", "Remove RDP Users", "Add RDP Users",
    "Change Administrator Password", "Zulu Passwords", "Add Competition Users", "Change Passwords",
    "Configure Firewall", "Disable Legacy Remote Tools",
    "Mitigate EternalBlue",
    "Configure Splunk",
    "Set Execution Policy"
)

function Reset-OperationStatus {
    param([object]$State = $null)
    if (-not $State) { $State = Resolve-HardeningState -State $State }
    foreach ($func in $script:TrackedOperations) {
        Set-OperationStatus $func "Not executed" -State $State
    }
}

function Show-OperationSummary {
    param([object]$State = $null)
    if (-not $State) { $State = Resolve-HardeningState -State $State }
    Flush-HardeningLog -State $State
    $summary = Get-HardeningSummarySnapshot -State $State
    Write-Banner "Script Execution Summary" -Width 60 -State $State

    foreach ($entry in $summary.Statuses.GetEnumerator()) {
        # First match wins: failure and skip wording is checked before success wording.
        $color = switch -Wildcard ($entry.Value) { "Failed*" { 'Red'; break } "Skipped*" { 'Yellow'; break } "*successfully*" { 'Green'; break } default { 'White' } }
        Write-Host "  $($entry.Key): " -NoNewline -ForegroundColor White
        Write-Host $entry.Value -ForegroundColor $color
        Write-Status -LogOnly "$($entry.Key): $($entry.Value)" -State $State
    }

    Write-Banner "Operation Statistics" -Width 60 -Color Cyan -State $State
    Write-Host "Total Operations Attempted: $($summary.Total)" -ForegroundColor White
    Write-Host "  Successful Operations: $($summary.Successful)" -ForegroundColor Green
    Write-Host "  Failed Operations: $($summary.Failed)" -ForegroundColor Red
    Write-Host "  Skipped Operations: $($summary.Skipped)" -ForegroundColor Yellow
    Write-Status -LogOnly "Total: $($summary.Total), Successful: $($summary.Successful), Failed: $($summary.Failed), Skipped: $($summary.Skipped)" -State $State

    if ($summary.Warnings.Count -gt 0) {
        Write-Banner "Warnings" -Style Inline -Color Yellow -State $State
        foreach ($warning in $summary.Warnings) {
            Write-Host "  - $warning" -ForegroundColor Yellow
            Write-Status -Level Warning -LogOnly "$warning" -State $State
        }
    }
    Flush-HardeningLog -State $State
}
