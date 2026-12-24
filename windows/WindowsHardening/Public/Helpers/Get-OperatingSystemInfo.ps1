#Requires -Version 5.1

# Get-OperatingSystemInfo.ps1 - Operating system and DC detection (runs once at module import).

function Get-OperatingSystemInfo {
    [CmdletBinding()]
    param([object]$State = $null)

    if ($State -and $State.Context.OS) {
        return $State.Context.OS
    }
    if (-not $State -and $script:ImportOsInfo) {
        return $script:ImportOsInfo
    }

    try {
        Write-Verbose "Detecting operating system..."

        # If the query fails, keep going: the OS reports as "Unknown" but DC detection (NTDS service) does not need CIM.
        try {
            $osInfo = Get-CimInstance -ClassName Win32_OperatingSystem -ErrorAction Stop
        } catch {
            Write-Warning "CIM query failed; OS will be reported as Unknown: $($_.Exception.Message)"
            $osInfo = $null
        }

        $caption = $osInfo.Caption
        $version = $osInfo.Version
        $buildNumber = $osInfo.BuildNumber
        $productType = $osInfo.ProductType
        $isDomainController = Test-IsDomainController

        # Domain membership (a member server or workstation is joined but not a DC).
        try { $computerSystem = Get-CimInstance -ClassName Win32_ComputerSystem -ErrorAction Stop } catch { $computerSystem = $null }
        $isDomainJoined = [bool]($computerSystem -and $computerSystem.PartOfDomain)

        # Server Core comes from InstallationType ("Server Core", "Server" or "Client"). Edition is derived from
        # ProductType (1 = workstation, 2 = DC, 3 = server) rather than the SKU number, which does not map cleanly.
        $isServerCore = $false
        if ($productType -in 2, 3) {
            $installationType = (Get-ItemProperty -Path 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion' -Name InstallationType -ErrorAction Ignore).InstallationType
            $isServerCore = if ($installationType) { $installationType -eq 'Server Core' } else { $caption -match 'Server Core' }
        }
        $editionName = if ($productType -notin 2, 3) { 'Client' } elseif ($isServerCore) { 'Server Core' } else { 'Server' }

        # First match wins, so each "R2" entry sits before its plain release.
        $osVersion = 'Unknown'; $osFamily = 'Unknown'
        $known = @(
            @('Windows Server 2025', 'Server2025'), @('Windows Server 2022', 'Server2022'), @('Windows Server 2019', 'Server2019'),
            @('Windows Server 2016', 'Server2016'), @('Windows 11', 'Client11'), @('Windows 10', 'Client10'), @('Windows 7', 'Client7'),
            @('Windows Server 2012 R2', 'Server2012R2'), @('Windows Server 2012', 'Server2012'),
            @('Windows Server 2008 R2', 'Server2008R2'), @('Windows Server 2008', 'Server2008'),
            @('Windows 8', 'Client8'), @('Windows Vista', 'ClientVista'), @('Windows XP', 'ClientXP')
        )
        foreach ($entry in $known) { if ($caption -match $entry[0]) { $osVersion = $entry[0]; $osFamily = $entry[1]; break } }

        $result = [PSCustomObject]@{
            Caption      = $caption
            Version      = $version
            BuildNumber  = $buildNumber
            OSVersion    = $osVersion
            OSFamily     = $osFamily
            Edition      = $editionName
            IsServer     = ($productType -in 2, 3)
            IsServerCore = $isServerCore
            ProductType  = $productType
            DomainRole   = if ($computerSystem) { $computerSystem.DomainRole } else { $null }
            IsDomainController = $isDomainController
            IsDomainJoined     = $isDomainJoined
            Domain             = if ($isDomainJoined) { $computerSystem.Domain } else { $null }
            Workgroup          = if ($computerSystem -and -not $isDomainJoined) { $computerSystem.Workgroup } else { $null }
        }

        $role = if ($isDomainController) { "Domain Controller ($($result.Domain))" }
                elseif ($isDomainJoined) { "domain member ($($result.Domain))" }
                else { 'not domain-joined' }
        Write-Host ""
        Write-Status "OS Detection: $($result.OSVersion) (Build $($result.BuildNumber)) - $($result.Edition) - $role" -LogMessage "OS Detection: $($result.OSVersion) (Build $($result.BuildNumber)) - $($result.Edition)" -State $State
        if ($isDomainController) {
            Write-Status "Domain Controller detected - AD operations enabled" -LogOnly -State $State
        } else {
            Write-Status "Non-domain machine detected - local operations only" -LogOnly -State $State
        }

        if ($State) {
            $State.Context.OS = $result
        } else {
            # Preserve the import-time machine-information cache without storing run state.
            $script:ImportOsInfo = $result
        }
        return $result

    } catch {
        Write-Error "Failed to detect operating system: $($_.Exception.Message)"
        throw
    }
}
