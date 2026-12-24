# Imports and links the two domain advanced-auditing GPOs (DC policy and server policy) from the bundled Windows-exported
# backups under Backups/DomainAudit in the active Core or full draft archive.
# An explicit -SourcePath (a local folder of backups) can be the package folder, its Backups folder, or the DomainAudit backup folder itself.
# Backup folders are found through manifest.xml (display name + policy=<Key> comment); GUID folder names change on every
# re-export and are never hard-coded. No pre-flight content checks: Import-GPO fails loudly on a bad backup, so only the lookup
# that decides what to import, the deployment-parameter validation and the Authenticated Users Read guard remain.
#
# Scope: DC policy -> Domain Controllers OU only. Server policy -> domain root with no WMI filter, so it reaches every
# domain-joined computer (member servers, DCs and workstations). A DC also processes the DC policy, linked closer, which wins.
# Security filtering is NOT used: Authenticated Users keeps Read+Apply (verified after linking) so processing never breaks.
# Links are not enforced so the DC policy, linked closer to DCs, wins on a DC.

function Link-DomainAdvancedAuditGpos {
    [CmdletBinding()]
    param(
        [string]$SourcePath,
        [string]$TranscriptionOutputDirectory,
        [string]$EventLogReaderSid,
        [string]$EventLogReaderSddl,
        [hashtable]$DeploymentParameter,
        # Pre-flight only: validate the backup source and deployment parameters (read only), change nothing, return a summary.
        [switch]$ValidateOnly,
        [object]$State = $null
    )
    if (-not $State) { $State = Resolve-HardeningState -State $State }

    # Deployment parameters: only what was supplied; unsupplied values change nothing (reported as pending).
    $supplied = @{}
    if ($DeploymentParameter) { foreach ($k in $DeploymentParameter.Keys) { $supplied[[string]$k] = $DeploymentParameter[$k] } }
    foreach ($n in 'TranscriptionOutputDirectory', 'EventLogReaderSid', 'EventLogReaderSddl') {
        if ($PSBoundParameters.ContainsKey($n)) { $supplied[$n] = $PSBoundParameters[$n] }
    }

    if ($ValidateOnly) {
        $pre = Test-CcdcAdvancedAuditGpoSource -SourcePath $SourcePath -DeploymentParameter $supplied
        return [pscustomobject]@{ Validated = $true; Policies = @('DC', 'Server' | ForEach-Object { [pscustomobject]@{ Key = $_; Name = [string]$pre.Source.Policies[$_].Name; BackupId = [string]$pre.Source.Policies[$_].BackupId } }) }
    }

    $holder = @{}
    Invoke-HardeningOperation -State $State -OperationName 'Link Domain Advanced Auditing GPOs' -ScriptBlock {
        $holder.Result = Invoke-CcdcAdvancedAuditGpoLink -SourcePath $SourcePath -DeploymentParameter $supplied
        foreach ($p in $holder.Result.Policies) {
            Write-Status -Level Success "Imported and linked '$($p.Name)' at $($p.LinkedTo)" `
                -LogMessage "Imported advanced auditing GPO '$($p.Name)' (backup $($p.BackupId)) and linked at '$($p.LinkedTo)'" -State $State
        }
        if ($holder.Result.Pending.Count -gt 0) {
            Write-Status -Level Info "Deployment parameters not supplied (left unconfigured): $($holder.Result.Pending -join ', ')" -State $State
        }
    }
    return $holder.Result
}
