#Requires -Version 5.1

# Resolve-HardeningRole.ps1 - Fail-closed role detection for the Domain/Local dispatcher.
# Internal helper (not in FunctionsToExport). Never defaults to Local when the role is uncertain.

function Resolve-HardeningRole {
    [CmdletBinding()]
    param(
        [object]$State = $null,
        [ValidateSet('Auto', 'Domain', 'Local')][string]$Role = 'Auto'
    )

    # Reuse cached $State.Context.OS fields where present; query only what is missing.
    $productType = $null
    $domainRole = $null
    if ($State -and $State.Context -and $State.Context.OS) {
        $os = $State.Context.OS
        if ($os.PSObject.Properties['ProductType']) { $productType = $os.ProductType }
        if ($os.PSObject.Properties['DomainRole']) { $domainRole = $os.DomainRole }
    }

    $queryErrors = @()
    if ($null -eq $productType) {
        try {
            try { $productType = (Get-CimInstance -ClassName Win32_OperatingSystem -ErrorAction Stop).ProductType }
            catch { $productType = (Get-WmiObject -Class Win32_OperatingSystem -ErrorAction Stop).ProductType }
        } catch { $queryErrors += "Win32_OperatingSystem query failed: $($_.Exception.Message)" }
    }
    if ($null -eq $domainRole) {
        try {
            try { $domainRole = (Get-CimInstance -ClassName Win32_ComputerSystem -ErrorAction Stop).DomainRole }
            catch { $domainRole = (Get-WmiObject -Class Win32_ComputerSystem -ErrorAction Stop).DomainRole }
        } catch { $queryErrors += "Win32_ComputerSystem query failed: $($_.Exception.Message)" }
    }

    $observed = "ProductType=$(if ($null -eq $productType) { '<missing>' } else { $productType }), DomainRole=$(if ($null -eq $domainRole) { '<missing>' } else { $domainRole })"
    $ambiguous = {
        param([string]$Why)
        $extra = if ($queryErrors.Count) { ' [' + ($queryErrors -join '; ') + ']' } else { '' }
        throw "Hardening role ambiguous: $Why. Observed $observed.$extra Refusing to guess; pass an explicit -Role only on a correctly detected machine."
    }

    $pt = 0; $dr = 0
    if ($null -eq $productType -or $null -eq $domainRole) { & $ambiguous 'role signals missing' }
    if (-not [int]::TryParse([string]$productType, [ref]$pt) -or -not [int]::TryParse([string]$domainRole, [ref]$dr)) {
        & $ambiguous 'role signals are not numeric'
    }

    $ptDc = ($pt -eq 2)
    $drDc = ($dr -eq 4 -or $dr -eq 5)
    if ($ptDc -ne $drDc) { & $ambiguous 'ProductType and DomainRole contradict each other' }

    if ($ptDc) {
        $detected = 'Domain'
    } elseif (($pt -eq 1 -or $pt -eq 3) -and $dr -ge 0 -and $dr -le 3) {
        $detected = 'Local'
    } else {
        & $ambiguous 'unrecognized ProductType/DomainRole combination'
    }

    if ($Role -eq 'Local' -and $detected -eq 'Domain') {
        throw "LocalHardening refuses to run on a domain controller ($observed)."
    }
    if ($Role -eq 'Domain' -and $detected -eq 'Local') {
        throw "Invoke-DomainHardening must be run on a domain controller; this machine is not one ($observed)."
    }
    return $detected
}

# Backstop called by Invoke-LocalHardening: throws on a DC or when the role is uncertain.
function Assert-LocalHardeningAllowed {
    [CmdletBinding()]
    param([object]$State = $null)
    [void](Resolve-HardeningRole -State $State -Role Local)
}
