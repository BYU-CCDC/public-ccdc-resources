#Requires -Version 5.1

# Start-FibratusHunt.ps1 - Runs the ccdc_hunt filament in this window for a hunting window,
# then puts the Fibratus service (the rule engine) back.

function Start-FibratusHunt {
    <#
    .SYNOPSIS
        Runs the ccdc_hunt filament in this window until you press Q, with the Fibratus rules
        paused, then turns the Fibratus service back on.
    .DESCRIPTION
        Only one Fibratus mode can run at a time, so this stops the Fibratus service (the rules
        are OFF while hunting), runs `fibratus run -f ccdc_hunt` in this window, and restarts the
        service when you press Q or Ctrl+C. Ctrl+C is handled here because Fibratus can hang on
        Ctrl+C while a filament is loaded.

        Every alert writes an evidence folder under C:\ccdc\ccdc_hunt\cases (see
        Get-FibratusCase). Without -Respond nothing is changed on the box: each case notes what
        would have been done. With -Respond the filament suspends, kills and quarantines the
        process behind ransomware-like file activity, beaconing, DNS tunneling and large
        uploads (configured in RESPONSES in ccdc_hunt.py). It never blocks IP addresses.
        Requires Install-Fibratus.
    .PARAMETER Respond
        EXPERIMENTAL. Enforce mode: suspend, kill and quarantine as configured, instead of only
        recording evidence. Run a dry-run hunt on a normal box first, and set TEAM_SUBNETS and
        PROTECTED_PROCESSES in ccdc_hunt.py for your network and scored services.
    .PARAMETER SelfTest
        Off unless given. Also opens a second window that generates harmless activity for
        every detector, to check the filament works (e.g. on a test VM). With -Respond it runs
        only the response test: a throwaway process that should be killed. A normal hunt does
        not run any test.
    .PARAMETER TargetIP
        For -SelfTest: another machine to send the beacon and upload tests to. Traffic to this
        box's own address is usually not seen.
    .PARAMETER State
        Existing run state to thread through (default: a fresh state for this run).
    .EXAMPLE
        Start-FibratusHunt
    .EXAMPLE
        Start-FibratusHunt -Respond
    .EXAMPLE
        Start-FibratusHunt -Respond -SelfTest

        Checks that enforce mode (experimental) works: the self-test process should be killed.
    #>
    [CmdletBinding()]
    param(
        [switch]$Respond,
        [switch]$SelfTest,
        [string]$TargetIP,

        [object]$State = $null
    )
    if (-not $State) { $State = Resolve-HardeningState -State $State }

    Invoke-HardeningOperation -State $State -OperationName 'Fibratus hunt' -ScriptBlock {
        $svc = Get-CimInstance Win32_Service -Filter "Name='fibratus'"
        if (-not $svc -or $svc.PathName -notmatch '^"?([^"]*fibratus\.exe)') { throw 'Fibratus is not installed. Run Install-Fibratus first.' }
        $exe = $Matches[1]
        $testScript = Join-Path $env:ProgramData 'ccdc-fibratus\test_ccdc_hunt.ps1'
        if (-not (Test-Path -LiteralPath (Join-Path (Split-Path (Split-Path $exe -Parent) -Parent) 'Filaments\ccdc_hunt.py'))) {
            throw 'The ccdc_hunt filament is not installed. Run Install-Fibratus first.'
        }

        $wasRunning = $svc.State -eq 'Running'
        if ($wasRunning) {
            Write-Status -Level Warning 'Stopping the Fibratus service: the rules are OFF until you press Q here.' -State $State
            Stop-Service -Name fibratus -Force -ErrorAction Stop
        }

        $filament = if ($Respond) { 'ccdc_hunt,enforce' } else { 'ccdc_hunt' }
        if ($Respond) {
            Write-Status -Level Warning 'ENFORCE mode (experimental): the filament will suspend, kill and quarantine the processes it flags.' -State $State
        } else {
            Write-Status 'Dry-run mode: evidence is recorded, nothing is suspended or killed (add -Respond to enforce).' -State $State
        }
        Write-Status 'Evidence: C:\ccdc\ccdc_hunt\cases (Get-FibratusCase)   Action log: C:\ccdc\ccdc_hunt\actions.jsonl' -State $State

        if ($SelfTest) {
            $testArgs = if ($Respond) { ' -Test respond' } else { '' }
            if ($TargetIP) { $testArgs += " -TargetIP '$($TargetIP.Replace("'", "''"))'" }
            # give the filament ~20 s to start before generating activity
            $command = "Start-Sleep 20; & '$testScript'$testArgs; Write-Host ''; Read-Host 'Tests finished. Press Enter to close this window'"
            Start-Process powershell.exe -ArgumentList @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-Command', $command) | Out-Null
            Write-Status 'Opened a second window; the self-test starts in 20 seconds.' -State $State
        }

        $ctrlCWasInput = $false
        try { $ctrlCWasInput = [Console]::TreatControlCAsInput; [Console]::TreatControlCAsInput = $true } catch { }
        Write-Host '  Running the filament. Watch for [CCDC-HUNT ALERT] lines. Press Q (or Ctrl+C) to stop.' -ForegroundColor Cyan
        $proc = $null
        try {
            $proc = Start-Process -FilePath $exe -ArgumentList @('run', '-f', $filament) -NoNewWindow -PassThru
            $interactive = -not [Console]::IsInputRedirected
            while (-not $proc.HasExited) {
                if ($interactive -and [Console]::KeyAvailable) {
                    $key = [Console]::ReadKey($true)
                    if ($key.Key -eq 'Q' -or ($key.Key -eq 'C' -and ($key.Modifiers -band [ConsoleModifiers]::Control))) { break }
                }
                Start-Sleep -Milliseconds 250
            }
        } finally {
            if ($proc -and -not $proc.HasExited) {
                [Console]::WriteLine('  Stopping the filament...')
                try { $proc.Kill() } catch { }
                $proc.WaitForExit(15000) | Out-Null
            }
            try { [Console]::TreatControlCAsInput = $ctrlCWasInput } catch { }
            if ($wasRunning) {
                # ServiceController, not Start-Service: this also runs while the console is
                # still delivering the Ctrl+C that ended the hunt.
                try {
                    Add-Type -AssemblyName System.ServiceProcess
                    $sc = [System.ServiceProcess.ServiceController]::new('fibratus')
                    if ($sc.Status -ne 'Running') { $sc.Start() }
                    $sc.WaitForStatus('Running', [TimeSpan]::FromSeconds(60))
                    Write-Status -Level Success 'Fibratus service is running again: the rules are back on.' -State $State
                } catch {
                    throw "The Fibratus service did not restart ($($_.Exception.Message)). Run: Start-Service fibratus"
                }
            }
        }
    }
}
