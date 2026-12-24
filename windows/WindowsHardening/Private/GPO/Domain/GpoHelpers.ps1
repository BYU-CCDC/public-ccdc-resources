# Internal helpers shared by the domain GPO operations.

$script:CcdcGpoModuleRoot = $null
if ($PSScriptRoot) {
    $script:CcdcGpoModuleRoot = Split-Path -Path (Split-Path -Path (Split-Path -Path $PSScriptRoot -Parent) -Parent) -Parent  # Public/GPO/Domain -> module root (3 levels)
} elseif ($script:DataPath) {
    $script:CcdcGpoModuleRoot = Split-Path -Path $script:DataPath -Parent
}

$script:CcdcGpoRunState = $null
$script:CcdcCoreGpoArchiveUri = "$script:CcdcBaseUrl/GPO-Core.zip"
$script:CcdcAdditionalGpoArchiveUri = "$script:CcdcBaseUrl/GPO-Additional.zip"

# Backups that ship in GPO-Additional.zip; every other backup is in GPO-Core.zip.
$script:CcdcAdditionalDraftGpos = @(
    'CCDC v1 ADCS Access', 'CCDC v1 Custom Firewall Port Exception', 'CCDC v1 FTP Access'
    'CCDC v1 Linux SSH Logon', 'CCDC v1 Mail Firewall Role', 'CCDC v1 MySQL-MariaDB Ports', 'CCDC v1 Ping Access'
    'CCDC v1 SNMP Access', 'CCDC v1 SQL Browser Access', 'CCDC v1 XAMPP Ports'
)
$script:CcdcGpoAdditionalDraftBackupRoot = $null
$script:CcdcGpoArchiveExtractRoot = $null

function Get-CcdcGpoArchive {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory=$true)][string]$Uri,
        [Parameter(Mandatory=$true)][string]$Path,
        [Parameter(Mandatory=$true)][string]$PackageLabel
    )

    # Internet first; falls back to a local BYU-CCDC repo copy (see Resolve-CcdcArtifact).
    $name = [IO.Path]::GetFileName(([uri]$Uri).AbsolutePath)
    if (-not $name) { $name = Split-Path -Path $Path -Leaf }
    $resolveArgs = @{ Name = $name; Uri = $Uri; DestinationPath = $Path; PackageLabel = $PackageLabel }
    if ($script:CcdcGpoRunState) { $resolveArgs.State = $script:CcdcGpoRunState }   # set by Invoke-DomainHardening so warnings reach the run log
    $artifact = Resolve-CcdcArtifact @resolveArgs
    return $artifact.Path
}

# Extracts a GPO archive into a clean folder and returns its Backups folder (the one layout the build produces).
function Expand-CcdcGpoArchive {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory=$true)][string]$ArchivePath,
        [Parameter(Mandatory=$true)][string]$ExtractRoot,
        [Parameter(Mandatory=$true)][string]$PackageLabel
    )

    if (Test-Path -LiteralPath $ExtractRoot) { Remove-Item -LiteralPath $ExtractRoot -Recurse -Force -ErrorAction Stop }
    try { Expand-Zip -Path $ArchivePath -Destination $ExtractRoot }
    catch { throw "$PackageLabel is not a readable ZIP: $($_.Exception.Message)" }
    $backupRoot = Join-Path $ExtractRoot 'Backups'
    if (-not (Test-Path -LiteralPath $backupRoot -PathType Container)) { throw "$PackageLabel contains no Backups folder." }
    Write-Status -Level Info "GPO archive extracted: $PackageLabel to '$ExtractRoot'."
    return $backupRoot
}

function Initialize-CcdcGpoDraftEnvironment {
    [CmdletBinding()]
    param([string]$CachePath)

    foreach ($moduleName in @('ActiveDirectory', 'GroupPolicy')) {
        if (-not (Get-Module -Name $moduleName)) { Import-Module $moduleName -ErrorAction Stop }
    }
    if (-not $CachePath) { $CachePath = Join-Path ([System.IO.Path]::GetTempPath()) 'CCDC-GPO-v1' }
    New-Item -Path $CachePath -ItemType Directory -Force -ErrorAction Stop | Out-Null

    $script:CcdcGpoAdditionalDraftBackupRoot = $null
    $script:CcdcGpoArchiveExtractRoot = $CachePath
    $archivePath = Join-Path $CachePath 'GPO-Core.zip'
    Get-CcdcGpoArchive -Uri $script:CcdcCoreGpoArchiveUri -Path $archivePath -PackageLabel 'core GPO package' | Out-Null
    return Expand-CcdcGpoArchive -ArchivePath $archivePath -ExtractRoot (Join-Path $CachePath 'CoreDraft') -PackageLabel 'Core draft GPO package'
}

function Get-CcdcPackagedGpoBackupRoot {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory=$true)][ValidateSet('DomainAsr', 'DomainAudit')][string]$Folder,
        [string]$BackupRoot
    )

    if (-not $BackupRoot) { $BackupRoot = Initialize-CcdcGpoDraftEnvironment }
    $path = Join-Path $BackupRoot $Folder
    if (-not (Test-Path -LiteralPath $path -PathType Container)) {
        throw "The GPO package at '$BackupRoot' is missing '$Folder'. Use an updated Core package."
    }
    return $path
}

# Downloads and extracts GPO-Additional.zip once per run and returns its Backups folder.
function Initialize-CcdcAdditionalGpoDraftEnvironment {
    [CmdletBinding()]
    param()

    if ($script:CcdcGpoAdditionalDraftBackupRoot) { return $script:CcdcGpoAdditionalDraftBackupRoot }
    $archivePath = Join-Path $script:CcdcGpoArchiveExtractRoot 'GPO-Additional.zip'
    Get-CcdcGpoArchive -Uri $script:CcdcAdditionalGpoArchiveUri -Path $archivePath -PackageLabel 'additional GPO package' | Out-Null
    $script:CcdcGpoAdditionalDraftBackupRoot = Expand-CcdcGpoArchive -ArchivePath $archivePath `
        -ExtractRoot (Join-Path $script:CcdcGpoArchiveExtractRoot 'AdditionalDraft') -PackageLabel 'Additional draft GPO package'
    Write-Status -Level Info 'Additional GPO archive validated for the selected optional GPOs'
    return $script:CcdcGpoAdditionalDraftBackupRoot
}

function Find-CcdcGpoBackupId {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory=$true)][string]$Name,
        [Parameter(Mandatory=$true)][string]$BackupRoot
    )

    foreach ($folder in Get-ChildItem -LiteralPath $BackupRoot -Directory -ErrorAction Stop | Where-Object Name -like '{*}') {
        $metadataPath = Join-Path $folder.FullName 'Backup.xml'
        if (-not (Test-Path -LiteralPath $metadataPath -PathType Leaf)) { continue }
        try { [xml]$metadata = Get-Content -LiteralPath $metadataPath -Raw -ErrorAction Stop } catch { continue }
        $metadataName = $metadata.SelectSingleNode("//*[local-name()='DisplayName']")
        if ($metadataName -and $metadataName.InnerText -eq $Name) { return $folder.Name }
    }
    return $null
}

function Import-CcdcGpo {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory=$true)][string]$Name,
        [Parameter(Mandatory=$true)][string]$BackupRoot,
        [string]$TargetName,
        [string]$Server
    )

    $importBackupRoot = if ($Name -in $script:CcdcAdditionalDraftGpos) { Initialize-CcdcAdditionalGpoDraftEnvironment } else { $BackupRoot }
    $backupId = if (Test-Path -LiteralPath $importBackupRoot -PathType Container) {
        Find-CcdcGpoBackupId -Name $Name -BackupRoot $importBackupRoot
    } else { $null }
    if (-not $backupId) { throw "GPO package has no backup for GPO '$Name'" }
    if (-not $TargetName) { $TargetName = $Name }

    $serverParams = @{}
    if ($Server) { $serverParams.Server = $Server }
    $rpcRule = $null
    $inboundRpcScope = @()
    if ($Name -in 'CCDC v1 Domain Controller Baseline', 'CCDC v1 Domain Firewall Baseline') {
        $domain = Get-ADDomain @serverParams -ErrorAction Stop
        if (-not $Server) { $serverParams.Server = $domain.PDCEmulator }

        # Resolve every endpoint before importing, including on re-import of a linked GPO.
        $rpcRule = @{
            Direction = 'Outbound'; Protocol = 'TCP'
            RemotePort = @('135', '49152-65535')
        }
        if ($Name -eq 'CCDC v1 Domain Controller Baseline') {
            $rpcRule.Name = 'CCDC-DC-RPC-Out'
            $rpcRule.DisplayName = 'CCDC RPC to domain controllers (TCP-Out)'
            $rpcRule.RemoteAddress = @(Get-CcdcGpoRpcAddress -Role DC @serverParams)
            # Inbound RPC on DCs: the built-in allow rules already say LocalSubnet; add the DC IPs
            # so DCs on other subnets still reach each other. Never a second, wider rule.
            $inboundRpcScope = @('LocalSubnet') + @($rpcRule.RemoteAddress)
        } else {
            $rpcRule.Name = 'CCDC-ADCS-Enrollment-RPC-Out'
            $rpcRule.DisplayName = 'CCDC AD CS Enrollment RPC (TCP-Out)'
            $rpcRule.RemoteAddress = @(Get-CcdcGpoRpcAddress -Role ADCS @serverParams)
        }
    }

    Import-GPO -BackupId $backupId -Path $importBackupRoot -TargetName $TargetName `
        -CreateIfNeeded @serverParams -ErrorAction Stop | Out-Null
    if ($rpcRule) {
        # The imported rules are v2.31 entries, which NetSecurity cannot edit on every build (error 1306 on 2016/2019),
        # so the rule entries are always written through the GPO's registry policy.
        try {
            if ($rpcRule.RemoteAddress.Count -gt 0) {
                Set-CcdcGpoFirewallRuleRegistry -GpoName $TargetName -Rule $rpcRule
                if ($inboundRpcScope.Count -gt 0) {
                    Set-CcdcGpoInboundRpcScope -GpoName $TargetName -RemoteAddress $inboundRpcScope
                }
            } else {
                # Remove the placeholder rule that Import-GPO restored from the backup.
                Remove-CcdcGpoFirewallRuleRegistry -GpoName $TargetName -RuleName $rpcRule.Name
                Write-Warning "Skipping AD CS enrollment RPC in '$TargetName': no AD CS enrollment services were found in Active Directory."
            }
        } catch {
            # Never fail the whole link step over the address scope; the baseline keeps its safe placeholder/LocalSubnet values.
            Write-Warning "Could not set the RPC remote addresses in '$TargetName': $($_.Exception.Message). The GPO keeps its imported values (outbound placeholder 192.0.2.254, inbound LocalSubnet); add the domain controller addresses by hand."
        }
    }
    return (Get-GPO -Name $TargetName @serverParams -ErrorAction Stop)
}

$script:CcdcDcInboundRpcRuleNames = @('ADDS-RPC-TCP-In', 'ADDS-RPCEPMAP-TCP-In', 'DNSSrv-RPC-TCP-In')

function Set-CcdcGpoInboundRpcScope {
    # Rewrites RemoteAddress on the DC baseline's existing inbound RPC allow rules
    # (LocalSubnet -> LocalSubnet + DC IPs). Edits in place; creates no rule.
    [CmdletBinding()]
    param(
        [Parameter(Mandatory=$true)][string]$GpoName,
        [Parameter(Mandatory=$true)][string[]]$RemoteAddress
    )

    foreach ($ruleName in $script:CcdcDcInboundRpcRuleNames) {
        Set-CcdcGpoFirewallRuleAddressRegistry -GpoName $GpoName -RuleName $ruleName -RemoteAddress $RemoteAddress
    }
}


function Get-CcdcGpoRpcAddress {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory=$true)][ValidateSet('DC', 'ADCS')][string]$Role,
        [Parameter(Mandatory=$true)][string]$Server
    )

    if ($Role -eq 'DC') {
        $endpoints = @(Get-ADDomainController -Filter * -Server $Server -ErrorAction Stop)
    } else {
        $configurationDn = (Get-ADRootDSE -Server $Server -ErrorAction Stop).configurationNamingContext
        $endpoints = @(Get-ADObject -SearchBase $configurationDn -LDAPFilter '(objectClass=pKIEnrollmentService)' `
            -Properties dNSHostName -Server $Server -ErrorAction Stop)
    }
    if ($endpoints.Count -eq 0) {
        if ($Role -eq 'ADCS') { return }
        throw "Cannot import the GPO: no $Role RPC endpoints were found in Active Directory."
    }

    $addresses = foreach ($endpoint in $endpoints) {
        if ($Role -eq 'DC') {
            $address = [string]$endpoint.IPv4Address
        } else {
            $caHostName = $endpoint.DNSHostName
            $address = ''
            if ($caHostName) {
                $computers = @(Get-ADComputer -Filter { DNSHostName -eq $caHostName } -Properties IPv4Address `
                    -Server $Server -ErrorAction Stop)
                if ($computers.Count -eq 1) { $address = [string]$computers[0].IPv4Address }
            }
        }

        $parsedAddress = $null
        if (-not [ipaddress]::TryParse($address, [ref]$parsedAddress) -or
            $parsedAddress.AddressFamily -ne [System.Net.Sockets.AddressFamily]::InterNetwork -or
            $parsedAddress.ToString() -ne $address -or $address -eq '192.0.2.254' -or
            $parsedAddress.GetAddressBytes()[0] -in 0, 127 -or
            $parsedAddress.GetAddressBytes()[0] -ge 224 -or $address.StartsWith('169.254.')) {
            throw "Cannot import the GPO: $Role RPC endpoint '$($endpoint.Name)' did not resolve to a usable IPv4 address."
        }
        $parsedAddress.ToString()
    }
    $addresses | Sort-Object -Unique
}

function Set-CcdcGpoSecurityFilter {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory=$true)][string]$Name,
        [string[]]$ComputerName = @(),
        [string[]]$GroupName = @()
    )

    $existingPermissions = @(Get-GPPermission -Name $Name -All -ErrorAction Stop)

    # Keep broad principals read-only so selected computer accounts control policy application.
    foreach ($principal in @(
        @{ Name = 'Authenticated Users'; Type = 'Group' }
        @{ Name = 'Domain Computers'; Type = 'Group' }
    )) {
        $existingPrincipal = @($existingPermissions | Where-Object {
            $_.Trustee.Name -eq $principal.Name
        })
        if ($existingPrincipal) {
            Set-GPPermissions -Name $Name -TargetName $principal.Name -TargetType $principal.Type `
                -PermissionLevel GpoRead -Replace -Confirm:$false -ErrorAction Stop | Out-Null
        }
    }

    foreach ($permission in $existingPermissions) {
        $trusteeName = [string]$permission.Trustee.Name
        if ($trusteeName.EndsWith('$', [StringComparison]::Ordinal)) {
            Set-GPPermissions -Name $Name -TargetName $trusteeName -TargetType Computer `
                -PermissionLevel GpoRead -Replace -Confirm:$false -ErrorAction Stop | Out-Null
        }
    }

    foreach ($computerIdentity in @($ComputerName | ForEach-Object { [string]$_ })) {
        if ([string]::IsNullOrWhiteSpace($computerIdentity)) { continue }
        $computer = Get-ADComputer -Identity $computerIdentity -ErrorAction Stop
        Set-GPPermissions -Name $Name -TargetName ([string]$computer.SamAccountName) -TargetType Computer `
            -PermissionLevel GpoApply -Replace -Confirm:$false -ErrorAction Stop | Out-Null
    }

    foreach ($groupIdentity in @($GroupName | ForEach-Object { [string]$_ })) {
        if ([string]::IsNullOrWhiteSpace($groupIdentity)) { continue }
        Set-GPPermissions -Name $Name -TargetName $groupIdentity -TargetType Group `
            -PermissionLevel GpoApply -Replace -Confirm:$false -ErrorAction Stop | Out-Null
    }
}

function Add-CcdcGpoLink {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory=$true)][string]$Name,
        [Parameter(Mandatory=$true)][string]$Target,
        [string[]]$SecurityFilter,
        [string[]]$SecurityFilterGroup,
        [switch]$Enforced
    )

    # Enforced links win over conflicting OU-linked GPOs and ignore Block Inheritance.
    $enforcedValue = if ($Enforced) { 'Yes' } else { 'No' }
    $inheritance = Get-GPInheritance -Target $Target -ErrorAction Stop
    $existingLink = @($inheritance.GpoLinks | Where-Object { $_.DisplayName -eq $Name }) | Select-Object -First 1
    if ($existingLink) {
        Set-GPLink -Name $Name -Target $Target -LinkEnabled Yes -Enforced $enforcedValue -ErrorAction Stop | Out-Null
    } else {
        New-GPLink -Name $Name -Target $Target -LinkEnabled Yes -Enforced $enforcedValue -ErrorAction Stop | Out-Null
    }

    if ($SecurityFilter -and $SecurityFilter.Count -gt 0) {
        Set-CcdcGpoSecurityFilter -Name $Name -ComputerName $SecurityFilter -GroupName $SecurityFilterGroup
    } elseif ($SecurityFilterGroup -and $SecurityFilterGroup.Count -gt 0) {
        Set-CcdcGpoSecurityFilter -Name $Name -GroupName $SecurityFilterGroup
    }
}

function Invoke-CcdcGpoLinkOperation {
    <#
    .SYNOPSIS
        Shared linker: imports a draft backup and links it to a target.
    .DESCRIPTION
        Target is the domain root (default), the parent OU of every domain controller
        (-Scope DomainControllersOu), or explicit DNs (-Target). Role scoping is the security
        filter: -SecurityFilter takes computer accounts, -SecurityFilterGroup takes groups.
        -Enforced enforces the link. -TargetName imports under a different GPO name.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory=$true)][string]$Name,
        [Parameter(Mandatory=$true)][string]$BackupRoot,
        [string[]]$Target,
        [ValidateSet('DomainRoot', 'DomainControllersOu')][string]$Scope = 'DomainRoot',
        [string]$TargetName,
        [string[]]$SecurityFilter,
        [string[]]$SecurityFilterGroup,
        [switch]$Enforced,
        [switch]$PassThru,
        [object]$State = $null
    )

    $importArgs = @{ Name = $Name; BackupRoot = $BackupRoot }
    if ($TargetName) { $importArgs.TargetName = $TargetName }
    $gpo = Import-CcdcGpo @importArgs
    $targets = if ($Target) { @($Target) }
        elseif ($Scope -eq 'DomainControllersOu') { @(Get-CcdcDomainControllersOu) }
        else { @(Get-CcdcDomainRootDn) }
    foreach ($linkTarget in $targets) {
        Add-CcdcGpoLink -Name $gpo.DisplayName -Target $linkTarget -SecurityFilter $SecurityFilter `
            -SecurityFilterGroup $SecurityFilterGroup -Enforced:$Enforced
    }
    $filterText = @(@($SecurityFilter) + @($SecurityFilterGroup) | Where-Object { $_ })
    $suffix = $(if ($Enforced) { ', enforced' } else { '' }) + $(if ($filterText) { ", filtered to $($filterText -join ', ')" } else { '' })
    Write-Status -Level Success "Imported '$($gpo.DisplayName)' and linked it to $($targets -join '; ')$suffix" `
        -LogMessage "Imported GPO '$Name' as '$($gpo.DisplayName)' and linked to '$($targets -join "'; '")'$suffix" -State $State
    if ($PassThru) { $gpo }
}

function Get-CcdcDomainRootDn {
    (Get-ADDomain -ErrorAction Stop).DistinguishedName
}

function Get-CcdcDomainControllersOu {
    $domain = Get-ADDomain -ErrorAction Stop
    $targets = @()
    foreach ($domainController in Get-ADDomainController -Filter * -ErrorAction Stop) {
        $computerDn = $domainController.ComputerObjectDN
        if (-not $computerDn) {
            throw "Could not determine the computer object's distinguished name for domain controller '$($domainController.HostName)'"
        }
        $ouDn = $computerDn.Substring($computerDn.IndexOf(',') + 1)
        if (-not $ouDn.EndsWith($domain.DistinguishedName, [StringComparison]::OrdinalIgnoreCase)) {
            throw "Domain controller object is outside the current domain: $computerDn"
        }
        $targets += $ouDn
    }
    $uniqueTargets = @($targets | Sort-Object -Unique)
    if ($uniqueTargets.Count -eq 0) { throw 'No domain controller computer objects were found in Active Directory.' }
    return ,$uniqueTargets
}

function Invoke-CcdcGpUpdate {
    [CmdletBinding()]
    param()

    $process = Start-Process -FilePath 'gpupdate.exe' -ArgumentList '/force' -Wait -PassThru -NoNewWindow -ErrorAction Stop
    if ($process.ExitCode -ne 0) {
        throw "gpupdate /force exited with code $($process.ExitCode)"
    }
}

# ---- GPO registry policy: how firewall rule entries in imported GPOs are edited (works on every Windows Server build) ----
# A GPO stores each firewall rule as a REG_SZ under HKLM\SOFTWARE\Policies\Microsoft\WindowsFirewall\FirewallRules,
# value name = rule name, data = 'v2.31|Action=Allow|Active=TRUE|Dir=Out|Protocol=6|RPort=135|RA4=192.0.2.1|Name=...|'.
# Set-GPRegistryValue writes it and bumps the GPO version, without the NetSecurity revision check behind error 1306.
$script:CcdcFirewallRulesKey = 'HKLM\SOFTWARE\Policies\Microsoft\WindowsFirewall\FirewallRules'

function Get-CcdcGpoRegistryTarget {
    [CmdletBinding()]
    param()
    $domain = Get-ADDomain -ErrorAction Stop
    return @{ Domain = [string]$domain.DNSRoot; Server = [string]$domain.PDCEmulator }
}

function Get-CcdcGpoFirewallRuleRegistryValue {
    [CmdletBinding()]
    param([Parameter(Mandatory=$true)][string]$GpoName, [Parameter(Mandatory=$true)][string]$RuleName)
    $target = Get-CcdcGpoRegistryTarget
    $v = Get-GPRegistryValue -Name $GpoName @target -Key $script:CcdcFirewallRulesKey -ValueName $RuleName -ErrorAction Ignore
    if ($null -eq $v) { return $null }
    return [string]$v.Value
}

# Splits remote addresses into RA4/RA6 tokens: keywords (LocalSubnet, ...) go in both lists, IPv6 in RA6, the rest in RA4.
function ConvertTo-CcdcFirewallAddressTokens {
    [CmdletBinding()]
    param([Parameter(Mandatory=$true)][string[]]$RemoteAddress)
    $keywords = 'LocalSubnet', 'DNS', 'DHCP', 'WINS', 'DefaultGateway', 'Internet', 'Intranet', 'IntranetRemoteAccess', 'PlayToDevice'
    $ra4 = New-Object 'System.Collections.Generic.List[string]'
    $ra6 = New-Object 'System.Collections.Generic.List[string]'
    foreach ($a in @($RemoteAddress | Where-Object { $_ } | ForEach-Object { "$_".Trim() } | Select-Object -Unique)) {
        $kw = @($keywords | Where-Object { $_ -ieq $a })
        if ($kw.Count -gt 0) { $ra4.Add($kw[0]); $ra6.Add($kw[0]) }
        elseif ($a.Contains(':')) { $ra6.Add($a) }
        else { $ra4.Add($a) }
    }
    return @(@($ra4 | ForEach-Object { "RA4=$_" }) + @($ra6 | ForEach-Object { "RA6=$_" }))
}

# Replaces every RA4/RA6 token of a rule string with the given addresses (new tokens go before Name=).
function Set-CcdcFirewallRuleStringAddress {
    [CmdletBinding()]
    param([Parameter(Mandatory=$true)][string]$RuleString, [Parameter(Mandatory=$true)][string[]]$RemoteAddress)
    $tokens = @($RuleString -split '\|' | Where-Object { $_ -ne '' -and $_ -notmatch '^RA[46]=' })
    $new = @(ConvertTo-CcdcFirewallAddressTokens -RemoteAddress $RemoteAddress)
    $nameAt = -1
    for ($i = 0; $i -lt $tokens.Count; $i++) { if ($tokens[$i] -like 'Name=*') { $nameAt = $i; break } }
    $out = if ($nameAt -ge 0) { @($tokens[0..($nameAt - 1)]) + $new + @($tokens[$nameAt..($tokens.Count - 1)]) } else { @($tokens) + $new }
    return (($out | Where-Object { $_ }) -join '|') + '|'
}

# Builds a whole allow-rule string from New-NetFirewallRule-style parameters (Direction, Protocol, ports, addresses).
function ConvertTo-CcdcFirewallRuleString {
    [CmdletBinding()]
    param([Parameter(Mandatory=$true)][hashtable]$Rule)
    $proto = switch -Regex ([string]$Rule.Protocol) { '^TCP$' { '6' } '^UDP$' { '17' } '^\d+$' { [string]$Rule.Protocol } default { throw "Unsupported protocol '$($Rule.Protocol)' for a registry firewall rule." } }
    $dir = if ([string]$Rule.Direction -eq 'Inbound') { 'In' } else { 'Out' }
    $t = New-Object 'System.Collections.Generic.List[string]'
    $t.Add('v2.31'); $t.Add('Action=Allow'); $t.Add('Active=TRUE'); $t.Add("Dir=$dir"); $t.Add("Protocol=$proto")
    foreach ($pair in @(@('LocalPort', 'LPort'), @('RemotePort', 'RPort'))) {
        $ports = @($Rule[$pair[0]] | Where-Object { $_ })
        $single = @($ports | Where-Object { "$_" -notmatch '-' }); $range = @($ports | Where-Object { "$_" -match '-' })
        foreach ($p in $single) { $t.Add("$($pair[1])=$p") }
        if ($range.Count -gt 0) { $t.Add("$($pair[1])2_10=$($range -join ',')") }
    }
    $disp = if ($Rule.DisplayName) { [string]$Rule.DisplayName } else { [string]$Rule.Name }
    $str = ($t -join '|') + '|Name=' + $disp + '|'
    if ($Rule.RemoteAddress) { $str = Set-CcdcFirewallRuleStringAddress -RuleString $str -RemoteAddress @($Rule.RemoteAddress) }
    return $str
}

function Set-CcdcGpoFirewallRuleRegistry {
    [CmdletBinding()]
    param([Parameter(Mandatory=$true)][string]$GpoName, [Parameter(Mandatory=$true)][hashtable]$Rule)
    $target = Get-CcdcGpoRegistryTarget
    $value = ConvertTo-CcdcFirewallRuleString -Rule $Rule
    Set-GPRegistryValue -Name $GpoName @target -Key $script:CcdcFirewallRulesKey -ValueName ([string]$Rule.Name) -Type String -Value $value -ErrorAction Stop | Out-Null
}

function Set-CcdcGpoFirewallRuleAddressRegistry {
    [CmdletBinding()]
    param([Parameter(Mandatory=$true)][string]$GpoName, [Parameter(Mandatory=$true)][string]$RuleName, [Parameter(Mandatory=$true)][string[]]$RemoteAddress)
    $current = Get-CcdcGpoFirewallRuleRegistryValue -GpoName $GpoName -RuleName $RuleName
    if (-not $current) { throw "Cannot scope rule '$RuleName' in '$GpoName': it is not in the GPO registry policy." }
    $target = Get-CcdcGpoRegistryTarget
    $value = Set-CcdcFirewallRuleStringAddress -RuleString $current -RemoteAddress $RemoteAddress
    Set-GPRegistryValue -Name $GpoName @target -Key $script:CcdcFirewallRulesKey -ValueName $RuleName -Type String -Value $value -ErrorAction Stop | Out-Null
}

function Remove-CcdcGpoFirewallRuleRegistry {
    [CmdletBinding()]
    param([Parameter(Mandatory=$true)][string]$GpoName, [Parameter(Mandatory=$true)][string]$RuleName)
    $target = Get-CcdcGpoRegistryTarget
    Remove-GPRegistryValue -Name $GpoName @target -Key $script:CcdcFirewallRulesKey -ValueName $RuleName -ErrorAction Stop | Out-Null
}

# Service-role GPOs are imported from the GPO packages. Only domain-specific edits
# remain here; static service, registry, security-template, and firewall settings live
# in the corresponding backup. GpoName is the deployed display name, Backup the package backup it is imported from.
$script:CcdcServiceRoles = @{
    Web = @{ GpoName = 'Web Servers Firewall Policy'; Backup = 'CCDC v1 Web Firewall Role' }
    Mail = @{ GpoName = 'Mail Servers Firewall Policy'; Backup = 'CCDC v1 Mail Firewall Role' }
    Database = @{ GpoName = 'CCDC MSSQL Access'; Backup = 'CCDC v1 MSSQL Role' }
    SQLBrowser = @{ GpoName = 'CCDC SQL Browser Access'; Backup = 'CCDC v1 SQL Browser Access' }
    WinRM = @{ GpoName = 'CCDC Preserve WinRM'; Backup = 'CCDC v1 WinRM Access' }
    SSH = @{ GpoName = 'CCDC SSH Access'; Backup = 'CCDC v1 SSH Access' }
    LinuxSSH = @{
        GpoName = 'CCDC Linux SSH Logon'; Backup = 'CCDC v1 Linux SSH Logon'
        PrivilegeRights = @(
            @{ Name = 'SeRemoteInteractiveLogonRight'; IncludeDomainUsers = $true; IncludeDomainAdmins = $true }
        )
    }
    RDP = @{
        GpoName = 'CCDC RDP Access'; Backup = 'CCDC v1 RDP Access'
        PrivilegeRights = @(
            @{ Name = 'SeRemoteInteractiveLogonRight'; Sids = @('S-1-5-32-544', 'S-1-5-32-555'); IncludeDomainAdmins = $true }
        )
    }
    FTP = @{ GpoName = 'CCDC FTP Access'; Backup = 'CCDC v1 FTP Access' }
    SMB = @{ GpoName = 'CCDC SMB Access'; Backup = 'CCDC v1 SMB Access' }
    Ping = @{ GpoName = 'CCDC Ping Access'; Backup = 'CCDC v1 Ping Access' }
    SNMP = @{ GpoName = 'CCDC SNMP Access'; Backup = 'CCDC v1 SNMP Access' }
    ADCS = @{ GpoName = 'CCDC ADCS Access'; Backup = 'CCDC v1 ADCS Access' }
    XAMPP = @{ GpoName = 'CCDC XAMPP Ports'; Backup = 'CCDC v1 XAMPP Ports' }
    MySQLMariaDB = @{ GpoName = 'CCDC MySQL-MariaDB Ports'; Backup = 'CCDC v1 MySQL-MariaDB Ports' }
}
function Get-CcdcGptTmplLine {
    # Returns the lines of a GptTmpl.inf, or a new template header. The [Version] signature must be exactly
    # "$CHICAGO$" or secedit rejects the file as corrupted and SceCli logs 1001 on every refresh.
    [CmdletBinding()]
    param([Parameter(Mandatory=$true)][string]$InfPath)
    if (Test-Path -LiteralPath $InfPath) { return @(Get-Content -LiteralPath $InfPath) }
    return @('[Unicode]', 'Unicode=yes', '[Version]', 'signature="$CHICAGO$"', 'Revision=1')
}

function Set-CcdcGptTmplLineValue {
    # Pure: returns template lines with "Name = Value" set inside [Section] (first occurrence, header matched
    # case-insensitively and trimmed). Replaces an existing Name line, else adds it at the end of the section,
    # else appends the section. Idempotent; all other lines are kept in order.
    [CmdletBinding()]
    param(
        [Parameter(Mandatory=$true)][AllowEmptyCollection()][AllowEmptyString()][string[]]$Lines,
        [Parameter(Mandatory=$true)][string]$Section,
        [Parameter(Mandatory=$true)][string]$Name,
        [Parameter(Mandatory=$true)][string]$Value
    )
    $out = New-Object System.Collections.Generic.List[string]
    $newLine = "$Name = $Value"
    $namePattern = '^\s*' + [regex]::Escape($Name) + '\s*='
    $inTarget = $false; $found = $false; $placed = $false
    foreach ($line in $Lines) {
        if ($line -match '^\s*\[[^\]]+\]\s*$') {
            if ($inTarget -and -not $placed) { $out.Add($newLine); $placed = $true }
            $inTarget = (-not $found) -and ($line.Trim() -ieq "[$Section]")
            if ($inTarget) { $found = $true }
        } elseif ($inTarget -and $line -match $namePattern) {
            $line = $newLine; $placed = $true
        }
        $out.Add($line)
    }
    if ($inTarget -and -not $placed) { $out.Add($newLine) }
    elseif (-not $found) { $out.Add("[$Section]"); $out.Add($newLine) }
    return ,([string[]]$out.ToArray())
}

# Resolves a GPO to its SYSVOL folder and AD domain.
function Get-CcdcGpoSysvolInfo {
    [CmdletBinding()]
    param([Parameter(Mandatory=$true)][string]$GpoName)
    $gpo = Get-GPO -Name $GpoName -ErrorAction Stop
    $domain = Get-ADDomain -ErrorAction Stop
    return @{ Gpo = $gpo; Domain = $domain; Path = "\\$($domain.PDCEmulator)\SYSVOL\$($domain.DNSRoot)\Policies\{$($gpo.Id)}" }
}

# After SYSVOL files changed: registers the client-side extension pair on the GPO and bumps the machine version
# in gpt.ini and in AD so clients pick the change up.
function Update-CcdcGpoMachineVersion {
    [CmdletBinding()]
    param([Parameter(Mandatory=$true)][hashtable]$Info, [Parameter(Mandatory=$true)][string]$ExtensionPair)
    $adGpo = Get-ADObject -Identity "CN={$($Info.Gpo.Id)},CN=Policies,CN=System,$($Info.Domain.DistinguishedName)" `
        -Properties gPCMachineExtensionNames, versionNumber -ErrorAction Stop
    $extensions = [string]$adGpo.gPCMachineExtensionNames
    if (-not $extensions.Contains($ExtensionPair)) {
        Set-ADObject -Identity $adGpo.DistinguishedName -Replace @{ gPCMachineExtensionNames = ($extensions + $ExtensionPair) } -ErrorAction Stop
    }
    $gptIni = Join-Path $Info.Path 'gpt.ini'
    if (-not (Test-Path -LiteralPath $gptIni)) { throw "GPO GPT.INI is missing: $gptIni" }
    $versionText = Get-Content -LiteralPath $gptIni -Raw
    $currentVersion = [int]([regex]::Match($versionText, '(?m)^Version=(\d+)').Groups[1].Value)
    $nextVersion = (($currentVersion -band 0xFFFF0000) -bor ((($currentVersion -band 0xFFFF) + 1) -band 0xFFFF))
    Set-Content -LiteralPath $gptIni -Value ([regex]::Replace($versionText, '(?m)^Version=\d+', "Version=$nextVersion")) -Encoding ASCII
    Set-ADObject -Identity $adGpo.DistinguishedName -Replace @{ versionNumber = $nextVersion } -ErrorAction Stop
}

# Security Settings client-side extension (GptTmpl.inf) and its snap-in.
$script:CcdcSecurityExtensionPair = '[{827D319E-6EAC-11D2-A4EA-00C04F79F83A}{803E14A0-B4FB-11D0-A0D0-00A0C90F574B}]'

function Set-CcdcGpoSecurityTemplateValue {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory=$true)][string]$GpoName,
        [Parameter(Mandatory=$true)][string]$Section,
        [Parameter(Mandatory=$true)][string]$Name,
        [Parameter(Mandatory=$true)][string]$Value
    )

    $info = Get-CcdcGpoSysvolInfo -GpoName $GpoName
    $securityPath = Join-Path $info.Path 'Machine\Microsoft\Windows NT\SecEdit'
    $null = New-Item -Path $securityPath -ItemType Directory -Force
    $infPath = Join-Path $securityPath 'GptTmpl.inf'
    $lines = Set-CcdcGptTmplLineValue -Lines @(Get-CcdcGptTmplLine -InfPath $infPath) -Section $Section -Name $Name -Value $Value
    Set-Content -LiteralPath $infPath -Value $lines -Encoding Unicode
    Update-CcdcGpoMachineVersion -Info $info -ExtensionPair $script:CcdcSecurityExtensionPair
}

function Set-CcdcGpoPrivilegeRight {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory=$true)][string]$GpoName,
        [Parameter(Mandatory=$true)][string]$RightName,
        [Parameter(Mandatory=$true)][string[]]$Sid
    )

    $rightValue = (($Sid | Sort-Object -Unique | ForEach-Object { "*$_" }) -join ',')
    Set-CcdcGpoSecurityTemplateValue -GpoName $GpoName -Section 'Privilege Rights' -Name $RightName -Value $rightValue
}

function Set-CcdcGpoLocalGroupPreference {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory=$true)][string]$GpoName,
        [Parameter(Mandatory=$true)][string]$GroupSid,
        [Parameter(Mandatory=$true)][string]$MemberSid
    )

    $info = Get-CcdcGpoSysvolInfo -GpoName $GpoName
    $prefPath = Join-Path $info.Path 'Machine\Preferences\Groups'
    $null = New-Item -Path $prefPath -ItemType Directory -Force
    $groupsXml = Join-Path $prefPath 'Groups.xml'
    $xml = @"
<?xml version="1.0" encoding="utf-8"?>
<Groups clsid="{3125E937-EB16-4b4c-9934-544FC6D24D26}">
  <Group clsid="{6D4A79E4-529C-4481-ABD0-F5BD7EA93BA7}" name="Remote Desktop Users" image="2" changed="$(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')" uid="{$([guid]::NewGuid())}" userContext="0" removePolicy="0">
    <Properties action="U" groupName="Remote Desktop Users" groupSid="$GroupSid" description="" deleteAllUsers="0" deleteAllGroups="0" removeAccounts="0">
      <Members>
      <Member sid="$MemberSid" action="ADD" />
      </Members>
    </Properties>
  </Group>
</Groups>
"@
    Set-Content -LiteralPath $groupsXml -Value $xml -Encoding UTF8
    Update-CcdcGpoMachineVersion -Info $info -ExtensionPair '[{17D89FEC-5C44-4972-B12D-241CAEF74509}{B087BE9D-ED37-454F-AF9C-04291E351182}]'
}

function Add-CcdcServiceRoleGpo {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory=$true)][string]$Role,
        [Parameter(Mandatory=$true)][string[]]$ComputerName,
        [object]$State = $null
    )

    if (-not $State) { $State = Resolve-HardeningState -State $State }
    $definition = $script:CcdcServiceRoles[$Role]
    if (-not $definition) { throw "Unknown service role '$Role'" }
    $gpoName = $definition.GpoName
    $gpo = Import-CcdcGpo -Name $definition.Backup -BackupRoot $script:CcdcGpoActiveBackupRoot -TargetName $gpoName

    if ($Role -eq 'WinRM') {
        $domainUsersSid = "$((Get-ADDomain -ErrorAction Stop).DomainSID.Value)-513"
        Set-CcdcGpoSecurityTemplateValue -GpoName $gpoName -Section 'Group Membership' `
            -Name "*$domainUsersSid`__Memberof" -Value '*S-1-5-32-580'
    }
    if ($Role -eq 'RDP') {
        Set-CcdcGpoLocalGroupPreference -GpoName $gpoName -GroupSid 'S-1-5-32-555' `
            -MemberSid "$((Get-ADDomain -ErrorAction Stop).DomainSID.Value)-513"
    }
    if ($Role -eq 'ADCS') {
        $fwGpoName = 'Domain Allow AD + Core + Default Block'
        if (Get-GPO -Name $fwGpoName -ErrorAction SilentlyContinue) {
            $caAddresses = @($ComputerName | ForEach-Object {
                $comp = Get-ADComputer -Identity $_ -Properties IPv4Address -ErrorAction SilentlyContinue
                if ($comp.IPv4Address) { $comp.IPv4Address }
            } | Where-Object { $_ } | Sort-Object -Unique)
            if ($caAddresses.Count -gt 0) {
                Set-CcdcGpoFirewallRuleRegistry -GpoName $fwGpoName -Rule @{
                    Name = 'CCDC-ADCS-Enrollment-RPC-Out'
                    DisplayName = 'CCDC AD CS Enrollment RPC (TCP-Out)'
                    Direction = 'Outbound'; Protocol = 'TCP'
                    RemotePort = @('135', '49152-65535')
                    RemoteAddress = $caAddresses
                }
                Write-Status "Outbound RPC to AD CS server(s) allowed in domain firewall GPO for: $($caAddresses -join ', ')" -State $State
            }
        }
    }
    foreach ($right in @($definition.PrivilegeRights)) {
        if (-not $right) { continue }
        $domainSid = (Get-ADDomain -ErrorAction Stop).DomainSID.Value
        $rightSids = @($right.Sids)
        if ($right.IncludeDomainUsers) { $rightSids += "$domainSid-513" }
        if ($right.IncludeDomainAdmins) { $rightSids += "$domainSid-512" }
        Set-CcdcGpoPrivilegeRight -GpoName $gpoName -RightName $right.Name -Sid $rightSids
    }

    Add-CcdcGpoLink -Name $gpo.DisplayName -Target (Get-CcdcDomainRootDn) -SecurityFilter $ComputerName
    Write-Status -Level Success "Created/updated '$gpoName' for $($ComputerName -join ', ')" `
        -LogMessage "Created/updated '$gpoName' for computer account(s): $($ComputerName -join ', ')" -State $State
}
