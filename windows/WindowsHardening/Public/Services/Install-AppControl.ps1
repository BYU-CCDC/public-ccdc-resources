#Requires -Version 5.1

function Install-AppControl {
    <#
    .SYNOPSIS
        Configures application control with WDAC when supported, otherwise AppLocker.
    .DESCRIPTION
        WDAC defaults to Audit mode. Enforced mode is an explicit operator choice.
        AppLocker is enforced on Enterprise/Education editions and Windows Server;
        other editions receive an audit-only default policy.
    .PARAMETER Mode
        WDAC policy mode: Audit (default) or Enforced. AppLocker follows the same
        request where enforcement is supported.
    .PARAMETER PolicyPath
        Optional local WDAC policy (.xml or .cip) or AppLocker policy XML.
    .PARAMETER PolicyUrl
        Optional absolute HTTP/HTTPS URL for a WDAC policy or AppLocker XML.
    #>
    [CmdletBinding()]
    param(
        [ValidateSet('Audit','Enforced')]
        [string]$Mode = 'Audit',
        [string]$PolicyPath,
        [string]$PolicyUrl,
        [object]$State = $null
    )

    if (-not $State) { $State = Resolve-HardeningState -State $State }
    if (-not $State.Context.OS) { $State.Context.OS = Get-OperatingSystemInfo }

    Invoke-HardeningOperation -State $State -OperationName 'Install AppControl' -ProgressMessage 'Detecting and configuring application control' -ScriptBlock {
        if ($PolicyPath -and $PolicyUrl) { throw 'Specify only one of -PolicyPath and -PolicyUrl.' }
        if ($PolicyPath -and -not (Test-Path -LiteralPath $PolicyPath -PathType Leaf)) { throw "Policy file not found: $PolicyPath" }
        if ($PolicyPath -and [IO.Path]::GetExtension($PolicyPath) -notin @('.xml','.cip')) { throw '-PolicyPath must refer to a .xml or .cip policy file.' }
        $policyUri = $null
        if ($PolicyUrl -and (-not [Uri]::TryCreate($PolicyUrl, [UriKind]::Absolute, [ref]$policyUri) -or $policyUri.Scheme -notin @('http','https'))) {
            throw "Invalid -PolicyUrl '$PolicyUrl': provide an absolute HTTP or HTTPS URL."
        }

        $os = $State.Context.OS
        if (-not $os) { throw 'Operating system facts are unavailable in the run state.' }
        $build = 0
        if (-not [int]::TryParse([string]$os.BuildNumber, [ref]$build)) { $build = 0 }
        $isServer = [bool]$os.IsServer -or $os.OSVersion -like 'Windows Server *'
        $editionId = ''
        try { $editionId = (Get-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion' -Name EditionID -ErrorAction Stop).EditionID } catch { }
        $home = $editionId -match 'Core|Home' -or $os.Edition -eq 'Home'
        $supportedOs = if ($isServer) { $os.OSVersion -match 'Windows Server (2016|2019|2022|2025)' } else { $os.OSVersion -in @('Windows 10','Windows 11') -and -not $home }
        $ciToolPath = Join-Path $env:SystemRoot 'System32\CiTool.exe'
        $ciTool = Test-Path -LiteralPath $ciToolPath -PathType Leaf
        $configCommands = @('Get-CIPolicy','New-CIPolicy','Set-CIPolicyIdInfo','ConvertFrom-CIPolicy')
        $missingCommands = @($configCommands | Where-Object { -not (Get-Command $_ -ErrorAction SilentlyContinue) })
        $wdacAvailable = $supportedOs -and $ciTool -and $missingCommands.Count -eq 0
        $hotSwap = ($isServer -and $build -ge 17763) -or (-not $isServer -and $build -ge 18362)
        if ($wdacAvailable) {
            Write-Status -Level Info "WDAC selected: $($os.OSVersion) build $build supports policy deployment; CiTool.exe and all required ConfigCI cmdlets are present. Hot swap: $hotSwap."
            Install-WdacAppControl -Mode $Mode -PolicyPath $PolicyPath -PolicyUrl $PolicyUrl -PolicyUri $policyUri -OS $os -EditionId $editionId -Build $build -HotSwap $hotSwap -CiToolPath $ciToolPath
        } else {
            $reasons = @()
            if (-not $supportedOs) { $reasons += "unsupported OS/edition ($($os.OSVersion), $($os.Edition), build $build)" }
            if (-not $ciTool) { $reasons += 'CiTool.exe is missing' }
            if ($missingCommands.Count) { $reasons += "ConfigCI cmdlets missing: $($missingCommands -join ', ')" }
            Write-Status -Level Warning "AppLocker selected because WDAC prerequisites were not met: $($reasons -join '; ')."
            Install-AppLockerAppControl -Mode $Mode -PolicyPath $PolicyPath -PolicyUrl $PolicyUrl -OS $os -EditionId $editionId
        }
    }
}
