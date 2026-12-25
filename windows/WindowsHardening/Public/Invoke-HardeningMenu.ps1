function Invoke-HardeningMenu {
    <#
    .SYNOPSIS
        Interactive menu for the four primary hardening actions.
    .DESCRIPTION
        The four options are 1 (harden everything), A (re-run setup), B (browse folders
        and run a function), and 0 (print the execution summary). With -Force and
        -Selection <key>, runs one of these options for scripting and returns.
    #>
    [CmdletBinding()]
    param(
        [switch]$Force,

        [string]$Selection,

        [int[]]$FirewallPorts,

        [int[]]$AdditionalPorts,

        [string]$SplunkIP,

        [string]$SaltPhrase,

        # Local-role selection and skips (forwarded to the dispatcher only when supplied).
        [string[]]$OptIn,
        [string[]]$SkipSection,
        [string[]]$SkipChannel,
        [string[]]$AccessRestriction,
        [switch]$SkipFirewall,
        [switch]$SkipVss,
        [switch]$SkipPasswordChange,
        [switch]$SkipAdminUserRemoval,
        [switch]$SkipSplunk,
        [switch]$NoPrompt,

        [object]$State = $null
    )

    if (-not $State) { $State = Resolve-HardeningState -State $State }
    # Parameters the operator actually supplied; only these are forwarded to the dispatcher.
    $menuBound = $PSBoundParameters
    $menuRuntime = @{ LastRun = $null }

    # Primary menu actions. Folder contents are available through Browse.
    $menuOptions = @(
        @{ Key = '1';  Label = 'Harden Everything  - Invoke-WindowsHardening (role-detected Domain or Local, new log)' }
        @{ Key = 'A';  Label = 'Re-run setup (new log file)' }
        @{ Key = 'B';  Label = 'Browse folders and run a function' }
        @{ Key = '0';  Label = 'Print Execution Summary' }
    )

    function Invoke-FolderBrowser {
        param([object]$State = $null)
        if (-not $State) { $State = Resolve-HardeningState -State $State }
        # This function is dot-sourced from Public/, so PSScriptRoot is that
        # directory; the module root is its parent.
        $moduleRoot = Split-Path -Parent $PSScriptRoot
        $publicPath = Join-Path $moduleRoot 'Public'
        $devPath = Join-Path $moduleRoot 'Dev'
        $folders = @(
            Get-ChildItem -Path $publicPath -Directory -ErrorAction SilentlyContinue |
                Where-Object Name -ne 'GPO' |
                Sort-Object Name |
                ForEach-Object { [pscustomobject]@{ Name = "Public/$($_.Name)"; Path = $_.FullName } }
        )
        if (Test-Path -LiteralPath $devPath -PathType Container) {
            $folders += [pscustomobject]@{ Name = 'Dev'; Path = $devPath }
        }
        if (-not $folders) {
            Write-Status -Level Error 'No browsable folders were found.' -NoLog -State $State
            return
        }

        $folderOptions = @()
        for ($i = 0; $i -lt $folders.Count; $i++) {
            $folderOptions += @{ Key = "$($i + 1)"; Label = $folders[$i].Name; Value = $folders[$i].Path }
        }
        $folderPath = Read-Choice -Title 'Browse folders' -Prompt 'Folder' -Options $folderOptions -AllowQuit -QuitLabel 'Back' -State $State
        if (-not $folderPath) { return }

        $files = @(Get-ChildItem -Path $folderPath -Filter '*.ps1' -File -ErrorAction SilentlyContinue | Sort-Object Name)
        if (-not $files) {
            Write-Status -Level Warning 'No PowerShell scripts found in this folder.' -NoLog -State $State
            return
        }
        $scriptOptions = @()
        for ($i = 0; $i -lt $files.Count; $i++) {
            $functionName = $files[$i].BaseName
            $scriptOptions += @{ Key = "$($i + 1)"; Label = $functionName; Value = $functionName }
        }
        $functionName = Read-Choice -Title (Split-Path $folderPath -Leaf) -Prompt 'Function' -Options $scriptOptions -AllowQuit -QuitLabel 'Back' -State $State
        if (-not $functionName) { return }

        $command = Get-Command -Name $functionName -CommandType Function -ErrorAction SilentlyContinue
        if (-not $command) {
            Write-Status -Level Error "Function '$functionName' is not loaded in this module." -NoLog -State $State
            return
        }

        $arguments = @{}
        foreach ($parameter in $command.Parameters.Values) {
            if (-not $parameter.Attributes.Mandatory -or $parameter.Name -in @('Force','Confirm','WhatIf')) { continue }
            if ($parameter.ParameterType -eq [switch]) {
                $answer = Read-YesNo -Message "Enable -$($parameter.Name)? (y/n) "
                if ($answer -eq 'y') { $arguments[$parameter.Name] = $true }
                continue
            }
            if ($parameter.ParameterType -eq [securestring]) {
                $arguments[$parameter.Name] = Read-Host "Enter -$($parameter.Name)" -AsSecureString
                continue
            }
            $value = Read-Host "Enter -$($parameter.Name)"
            if ($parameter.ParameterType.IsArray) {
                $elementType = $parameter.ParameterType.GetElementType()
                $arguments[$parameter.Name] = @($value -split '\s*,\s*' | ForEach-Object { [System.Management.Automation.LanguagePrimitives]::ConvertTo($_, $elementType) })
            } else {
                $arguments[$parameter.Name] = [System.Management.Automation.LanguagePrimitives]::ConvertTo($value, $parameter.ParameterType)
            }
        }
        if ($command.Parameters.ContainsKey('State')) { $arguments.State = $State }
        Write-Banner "Run $functionName" -Style Inline -Color Magenta -Log -State $State
        & $functionName @arguments
    }

    function Invoke-MenuAction {
        param(
            [string]$Choice,

            [object]$State = $null
        )
        if (-not $State) { $State = Resolve-HardeningState -State $State }

        # Header from the option's label, also written to the log, so the log shows which
        # menu option ran (not only the operations inside it).
        $option = $menuOptions | Where-Object { $_.Key -eq $Choice.ToUpper() } | Select-Object -First 1
        if ($option) {
            Write-Banner ("Menu {0}: {1}" -f $option.Key, ($option.Label -replace '\s{2,}', ' ')) -Style Inline -Color Magenta -Log -State $State
        }

        switch ($Choice.ToUpper()) {
            '0'  { Show-OperationSummary -State $(if ($menuRuntime.LastRun) { $menuRuntime.LastRun } else { $State }) }
            'A'  { Initialize-System -Force -State $State }
            'B'  { Invoke-FolderBrowser -State $State }

            # -- Orchestrators ------------------------------------------------
            '1'  {
                # Each run gets a fresh State (own log, summary and root-start flag); the dispatcher
                # detects the role, so role-inappropriate arguments are rejected there, before startup.
                $runArgs = @{}
                foreach ($name in 'FirewallPorts', 'AdditionalPorts', 'SplunkIP', 'SaltPhrase',
                    'OptIn', 'SkipSection', 'SkipChannel', 'AccessRestriction', 'SkipFirewall', 'SkipVss',
                    'SkipPasswordChange', 'SkipAdminUserRemoval', 'SkipSplunk', 'NoPrompt') {
                    if (-not $menuBound.ContainsKey($name)) { continue }
                    # An absent or false switch is not forwarded: only operator-supplied settings travel.
                    if ($menuBound[$name] -is [switch] -and -not $menuBound[$name].IsPresent) { continue }
                    $runArgs[$name] = $menuBound[$name]
                }
                $runState = Resolve-HardeningState -State $null
                $menuRuntime.LastRun = $runState
                Invoke-WindowsHardening @runArgs -State $runState
            }
            Default {
                Write-Status -Level Warning "Invalid selection: '$Choice'" -NoLog -State $State
            }
        }
    }

    # Every option changes system settings; check before showing anything.
    if (-not (Test-IsAdministrator)) {
        throw "Invoke-HardeningMenu must be run as Administrator (start PowerShell with 'Run as administrator')."
    }

    if ($Force) {
        if ([string]::IsNullOrEmpty($Selection)) {
            Write-Status -Level Error "-Force requires -Selection" -NoLog -State $State
            return
        }
        try {
            Invoke-MenuAction -Choice $Selection -State $State
        } catch {
            Write-Status -Level Error "Menu option $Selection failed: $($_.Exception.Message)" -State $State
        }
        return
    }

    while ($true) {
        Write-Banner "Windows Hardening Menu" -Style Inline -Color Green -State $State
        Write-Host "Setup runs automatically on the first task; (A) re-runs it (new log file)." -ForegroundColor Yellow
        $mainOptions = @($menuOptions | ForEach-Object { @{ Key = $_.Key; Label = $_.Label; Value = $_.Key } })
        $picked = Read-Choice -Prompt "Selection" -Options $mainOptions -Multiple -AllowQuit -QuitLabel 'Quit' `
            -Hint 'choose 1, A, B, or 0; multiple selections can be comma-separated' -State $State
        if ($null -eq $picked) { break }

        $choices = @($picked)
        if ($choices.Count -eq 0) { continue }

        foreach ($choice in $choices) {
            try {
                Invoke-MenuAction -Choice $choice -State $State
            } catch {
                Write-Status -Level Error "Menu option $choice failed: $($_.Exception.Message)" -State $State
            }
        }

        Write-Host "`nPress Enter to return to menu..." -ForegroundColor DarkGray
        Read-Host | Out-Null
    }
}
