# Table-driven domain GPO links. Each row is data; Invoke-CcdcDomainGpoLink is the one loop that runs a row through
# Invoke-HardeningOperation and the shared linker (Invoke-CcdcGpoLinkOperation). Link-ServerServiceGpo
# and Link-DomainAdvancedAuditGpos keep their own functions because their logic is not a plain import-and-link.
#
# Row fields:
#   Gpo            GPO name inside the backup (the display name after import unless TargetName is set)
#   Operation      Invoke-HardeningOperation name
#   Source         'Backup' (the package backup root) or 'DomainAsr' (the DomainAsr folder, or -AsrBackupPath)
#   TargetName     optional display name to rename the imported GPO to (keeps the deployed names of older runs)
#   Scope          'DomainRoot' or 'DomainControllersOu' (every DC OU, Get-CcdcDomainControllersOu); required on every row
#   Filter         security filter groups (@() keeps the default Authenticated Users link)
#   Enforced       required on every row; $true enforces the link
#   StepLabel      optional fixed progress label (otherwise the caller's State.NextStepLabel stands)
#   Condition      optional scriptblock; receives the context hashtable and returns $true when the row should run
#   SkipMessage    message shown when Condition returns $false
#   PostAction     optional scriptblock run after a successful link
$script:CcdcDomainGpoLinkTable = [ordered]@{
    # Imports the DC baseline backup, links it to every Domain Controllers OU (one link per OU
    # holding a DC) and security-filters it to the built-in Domain Controllers group, so non-DC computers sharing an OU are untouched.
    DcBaseline     = @{ Gpo = 'CCDC v1 Domain Controller Baseline'; TargetName = 'CCDC Domain Controller Baseline'; Operation = 'Link Domain Controller Baseline'; Source = 'Backup'
                        Scope = 'DomainControllersOu'; Filter = @('Domain Controllers'); Enforced = $true }
    # Windows-made backup of a GPO holding one security-template right: SeDebugPrivilege = *S-1-5-32-544 (Administrators only).
    # Domain root, enforced, reaches every domain computer including DCs.
    UserRights     = @{ Gpo = 'CCDC v1 User Rights'; Operation = 'Link Domain User Rights GPO'; Source = 'Backup'; Scope = 'DomainRoot'; Filter = @(); Enforced = $true
                        StepLabel = 'Domain 10/18' }
    Common         = @{ Gpo = 'CCDC v1 Domain Common Baseline'; Operation = 'Link Domain Common Baseline GPO'; Source = 'Backup'; Scope = 'DomainRoot'; Filter = @(); Enforced = $true }
    UpdateInterval = @{ Gpo = 'CCDC v1 GPO Update Interval'; TargetName = 'Domain GPO Update Interval'; Operation = 'Link Domain GPO Update Interval'; Source = 'Backup'; Scope = 'DomainRoot'; Filter = @(); Enforced = $true }
    # Applies to every computer, DCs included; the combined DC baseline adds DC rules. The explicit filter also undoes the
    # Domain Computers-only filter of older runs. Web browsing is not in this GPO (see the Web row).
    Firewall       = @{ Gpo = 'CCDC v1 Domain Firewall Baseline'; TargetName = 'Domain Allow AD + Core + Default Block'; Operation = 'Link Domain Firewall GPO'; Source = 'Backup'; Scope = 'DomainRoot'
                        Filter = @('Authenticated Users'); Enforced = $true
                        # Read by Invoke-DomainHardening before the audit GPOs (which force the firewall On) are linked.
                        PostAction = { $script:CcdcFirewallBaselineLinked = $true } }
    Web            = @{ Gpo = 'CCDC v1 Web Browsing Outbound'; Operation = 'Link Web Browsing GPO'; Source = 'Backup'; Scope = 'DomainRoot'
                        Filter = @('Domain Computers', 'Domain Controllers'); Enforced = $true }
    Splunk         = @{ Gpo = 'CCDC v1 Splunk Outbound'; TargetName = 'Domain Splomk'; Operation = 'Link Domain Splunk Outbound GPO'; Source = 'Backup'; Scope = 'DomainRoot'
                        Filter = @('Domain Computers', 'Domain Controllers'); Enforced = $true
                        Condition = { param($Context) [bool]$Context.SplunkIp }
                        SkipMessage = 'No Splunk address supplied; Splunk outbound firewall GPO skipped' }
    Asr            = @{ Gpo = 'CCDC v1 ASR Rules'; Operation = 'Link Domain ASR GPO'; Source = 'DomainAsr'; Scope = 'DomainRoot'; Filter = @(); Enforced = $true
                        StepLabel = 'Domain 12/18' }
}

function Invoke-CcdcDomainGpoLink {
    <#
    .SYNOPSIS
        Imports and links one row of the domain GPO link table.
    .PARAMETER Key
        Row name: DcBaseline, UserRights, Common, UpdateInterval, Firewall, Web, Splunk or Asr.
    .PARAMETER BackupRoot
        The active GPO package backup root.
    .PARAMETER AsrBackupPath
        Asr row only: a folder holding the Windows-exported ASR backup (default: DomainAsr under -BackupRoot).
    .PARAMETER SplunkIp
        Splunk row only: the row is skipped (with a message) when no address was given.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory=$true)][ValidateSet('DcBaseline', 'UserRights', 'Common', 'UpdateInterval', 'Firewall', 'Web', 'Splunk', 'Asr')][string]$Key,
        [Parameter(Mandatory=$true)][string]$BackupRoot,
        [string]$AsrBackupPath,
        [string]$SplunkIp,
        [object]$State = $null
    )
    if (-not $State) { $State = Resolve-HardeningState -State $State }
    $row = $script:CcdcDomainGpoLinkTable[$Key]

    if ($row.Condition -and -not (& $row.Condition @{ SplunkIp = $SplunkIp })) {
        Write-Status -Level Skip $row.SkipMessage -State $State
        return
    }

    $opArgs = @{ State = $State; OperationName = $row.Operation }
    if ($row.StepLabel) { $opArgs.StepLabel = $row.StepLabel }
    Invoke-HardeningOperation @opArgs -ScriptBlock {
        $root = $BackupRoot
        if ($row.Source -eq 'DomainAsr') {
            $root = if ($AsrBackupPath) { $AsrBackupPath } else { Join-Path $BackupRoot 'DomainAsr' }
            if (-not (Test-Path -LiteralPath $root -PathType Container)) {
                throw "ASR GPO backup folder not found: '$root'. Pass an existing ASR backup folder to -AsrBackupPath."
            }
        }
        $linkArgs = @{ Name = $row.Gpo; BackupRoot = $root; State = $State }
        if ($row.TargetName) { $linkArgs.TargetName = $row.TargetName }
        if ($row.Scope) { $linkArgs.Scope = $row.Scope }
        if ($row.Filter) { $linkArgs.SecurityFilterGroup = @($row.Filter) }
        if ($row.Enforced) { $linkArgs.Enforced = $true }
        Invoke-CcdcGpoLinkOperation @linkArgs
        if ($row.PostAction) { & $row.PostAction }
    }
}
