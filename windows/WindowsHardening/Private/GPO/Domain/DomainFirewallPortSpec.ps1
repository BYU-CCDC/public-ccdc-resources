#Requires -Version 5.1

# DomainFirewallPortSpec.ps1 - Port-spec validation (not exported) used by Add-/Remove-DomainFirewallPortRule.

function Test-CcdcPortSpec {
    # ValidateScript helper: accepts a port (N) or an inclusive range (N-M) within 1-65535.
    param([string]$Spec)

    $value = $Spec -replace '\s', ''
    if ($value -notmatch '^(\d{1,5})(?:-(\d{1,5}))?$') {
        throw "'$Spec' is not a port or range; use a number like 5432 or a range like 50000-50100."
    }
    $low = [int]$Matches[1]
    $high = if ($Matches[2]) { [int]$Matches[2] } else { $low }
    if ($low -lt 1 -or $high -gt 65535) { throw "'$Spec' is outside 1-65535." }
    if ($low -gt $high) { throw "'$Spec' has its low port above its high port." }
    $true
}
