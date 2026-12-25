function Backup-DomainGpos {
    <#
    .SYNOPSIS
        Backs up all current domain GPOs (read-only safety copy).
    .DESCRIPTION
        Creates a timestamped Group Policy backup (Backup-GPO -All) before Invoke-DomainHardening
        changes or links GPOs. It is a plain safety copy: nothing in this module restores from it. Use Restore-GPO or Import-GPO by hand if needed.
    .PARAMETER Path
        Parent directory for the timestamped backup folder. Defaults to the
        current hardening log directory.
    #>
    [CmdletBinding()]
    param(
        [string]$Path
    ,
        [object]$State = $null
    )
    if (-not $State) { $State = Resolve-HardeningState -State $State }

    if (-not (Get-Module -Name GroupPolicy)) {
        Import-Module GroupPolicy -ErrorAction Stop
    }
    if (-not (Get-Module -Name ActiveDirectory)) {
        Import-Module ActiveDirectory -ErrorAction Stop
    }

    if (-not $Path) {
        $Path = $State.Context.LogPath
    }
    if (-not $Path) {
        throw 'No GPO backup path was provided and the hardening log path is unavailable.'
    }

    $backupPath = Join-Path $Path "DomainGPOBackup_$(Get-Date -Format 'yyyyMMdd_HHmmss')"
    New-Item -Path $backupPath -ItemType Directory -Force -ErrorAction Stop | Out-Null

    Write-Status "Backing up all domain GPOs to $backupPath" -State $State
    $backedUpGpos = @(Backup-GPO -All -Path $backupPath `
        -Comment "Pre-hardening backup created by Invoke-DomainHardening on $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss K')" `
        -ErrorAction Stop)
    if ($backedUpGpos.Count -eq 0) {
        Write-Status -Level Warning 'The domain contains no GPOs to back up' -LogMessage "No GPOs were returned by Backup-GPO; backup directory: $backupPath" -State $State
    } else {
        Write-Status -Level Success "Backed up $($backedUpGpos.Count) domain GPO(s) to $backupPath" -State $State
    }

    return $backupPath
}
