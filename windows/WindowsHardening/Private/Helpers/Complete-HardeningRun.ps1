#Requires -Version 5.1

function Complete-HardeningRun {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][object]$State,
        [Parameter(Mandatory = $true)][string]$Title
    )

    Write-Banner $Title -Style Inline -Color Green -Log -State $State
    Show-OperationSummary -State $State

    $newErrorCount = $global:Error.Count - $State.ErrorCountAtStart
    if ($newErrorCount -gt 0) {
        try {
            $errorFile = "$env:USERPROFILE\Desktop\errors.txt"
            $global:Error[0..($newErrorCount - 1)] | Out-File $errorFile -Append -Encoding utf8
            Write-Status "Errors written to $errorFile" -LogOnly -State $State
        } catch {
            Write-Status -Level Warning "Could not write errors to file: $($_.Exception.Message)" -State $State
        }
    }

    Write-Status -LogOnly '=== Script Execution Completed ===' -State $State
    Write-Status "Log file location: $($State.LogFile)" -State $State
    Write-Host ''
    $finalSummary = Get-HardeningSummarySnapshot -State $State
    if ($finalSummary.Failed -eq 0 -and $finalSummary.Skipped -eq 0) {
        Write-Status -Level Success "Hardening completed successfully! All $($finalSummary.Total) operation(s) completed without errors." -LogMessage '=== Hardening completed successfully ===' -State $State
    } elseif ($finalSummary.Failed -eq 0) {
        Write-Status -Level Warning "Hardening completed with warnings! All operations completed, but $($finalSummary.Skipped) operation(s) were skipped (see details above)." -LogMessage '=== Hardening completed with warnings ===' -State $State
    } else {
        Write-Status -Level Error "Hardening completed with errors - review the summary above. Failed Operations: $($finalSummary.Failed)" -LogMessage '=== Hardening completed with errors ===' -State $State
    }
    Flush-HardeningLog -State $State
}
