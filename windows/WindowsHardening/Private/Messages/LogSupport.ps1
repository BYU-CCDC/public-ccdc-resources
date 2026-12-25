#Requires -Version 5.1

# LogSupport.ps1 - Write-Log (use Write-Status), counters and summary snapshot (not exported).

function Write-Log {
    # Internal: appends one timestamped line to the log file. Call Write-Status instead.
    [CmdletBinding()]
    param(
        [Parameter(Mandatory=$true)][ValidateSet("INFO", "SUCCESS", "WARNING", "ERROR", "CRITICAL", "SKIP")][string]$Level,
        [Parameter(Mandatory=$true)][AllowEmptyString()][string]$Message,
        [object]$State = $null,
        [datetime]$Timestamp = (Get-Date)
    )

    if (-not $State -or -not $State.LogFile) { return }
    try {
        "[$($Timestamp.ToLocalTime().ToString('yyyy-MM-dd HH:mm:ss'))] [$Level] $Message" | Out-File -FilePath $State.LogFile -Append -Encoding UTF8
    } catch {
        Write-Warning "Failed to write to log file: $($_.Exception.Message)"
    }
}

function Flush-HardeningLog {
    # Drains the queued log events into the log file (the single writer for this run).
    [CmdletBinding()]
    param([object]$State = $null)

    if (-not $State) { $State = Resolve-HardeningState -State $State }
    if (-not $State.LogEvents -or -not $State.LogFile) { return }
    $event = $null
    while ($State.LogEvents.TryDequeue([ref]$event)) {
        Write-Log -Level $event.Level.ToUpperInvariant() -Message $event.Message -State $State -Timestamp $event.Timestamp
        $event = $null
    }
}

function Update-HardeningCounter {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory=$true)][object]$State,
        [Parameter(Mandatory=$true)][ValidateSet('Total', 'Successful', 'Failed', 'Skipped')][string]$Counter,
        [int]$Increment = 1
    )
    $State.OperationResults.$Counter += $Increment
}

function Add-HardeningWarning {
    [CmdletBinding()]
    param([Parameter(Mandatory=$true)][object]$State, [Parameter(Mandatory=$true)][string]$Warning)
    if ($State.OperationResults.Warnings -isnot [System.Collections.Generic.List[string]]) {
        $State.OperationResults.Warnings = [System.Collections.Generic.List[string]]::new([string[]]@($State.OperationResults.Warnings))
    }
    $State.OperationResults.Warnings.Add($Warning)
}

function Get-HardeningSummarySnapshot {
    [CmdletBinding()]
    param([Parameter(Mandatory=$true)][object]$State)
    $r = $State.OperationResults
    $statuses = @{}
    foreach ($entry in $State.Log.GetEnumerator()) { $statuses[$entry.Key] = $entry.Value }
    [pscustomobject]@{ Total = $r.Total; Successful = $r.Successful; Failed = $r.Failed; Skipped = $r.Skipped; Warnings = [string[]]@($r.Warnings); Statuses = $statuses }
}
