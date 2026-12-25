<#
.SYNOPSIS
    Universal Windows Disk Space Monitor (Workstation, Server GUI, and Server Core).
    Self-installs to C:\ProgramData\CCDC as a SYSTEM Scheduled Task, logs to Windows
    Event Viewer, and broadcasts non-blocking pop-ups to all active console/RDP sessions.
#>

# Require Administrator privileges
if (-not ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    Write-Host "Error: Please run this script from an elevated (Administrator) PowerShell prompt." -ForegroundColor Red
    exit 1
}

$TaskName    = "CCDC_Disk_Monitor"
$EventSource = "CCDC_Disk_Monitor"
$InstallDir  = "$env:ProgramData\CCDC"
$InstallPath = Join-Path $InstallDir "CCDC_Disk_Monitor.ps1"
$StatePath   = Join-Path $InstallDir "alert_state.json"

# Register Windows Event Log source in Application log (for SIEM & inject evidence)
if (-not [System.Diagnostics.EventLog]::SourceExists($EventSource)) {
    New-EventLog -LogName Application -Source $EventSource -ErrorAction SilentlyContinue
}

# 1. Self-Installation Logic (Relocate to ProgramData & run every 3 min as SYSTEM)
if (-not (Get-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue)) {
    $CurrentPath = $PSCommandPath
    if (-not $CurrentPath) { $CurrentPath = $MyInvocation.MyCommand.Definition }

    if ($CurrentPath -and (Test-Path $CurrentPath)) {
        Write-Host "Scheduled task not found. Installing '$TaskName' to run every 3 minutes..." -ForegroundColor Green

        if (-not (Test-Path $InstallDir)) {
            New-Item -ItemType Directory -Path $InstallDir -Force | Out-Null
        }
        if ($CurrentPath -ne $InstallPath) {
            Copy-Item -Path $CurrentPath -Destination $InstallPath -Force
        }

        $action = New-ScheduledTaskAction -Execute "powershell.exe" `
            -Argument "-NoProfile -NonInteractive -WindowStyle Hidden -ExecutionPolicy Bypass -File `"$InstallPath`""

        # Indefinite repetition every 3 minutes starting immediately
        $trigger = New-ScheduledTaskTrigger -Once -At (Get-Date) `
            -RepetitionInterval (New-TimeSpan -Minutes 3)

        # Run as SYSTEM so monitoring works whether users are logged in, disconnected, or switched
        $principal = New-ScheduledTaskPrincipal -UserId "NT AUTHORITY\SYSTEM" `
            -LogonType ServiceAccount -RunLevel Highest

        # Allow overlapping runs / auto-kill stalled instances after 2 minutes so it never deadlocks
        $settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries `
            -StartWhenAvailable -ExecutionTimeLimit (New-TimeSpan -Minutes 2) -MultipleInstances Parallel

        Register-ScheduledTask -TaskName $TaskName -Action $action -Trigger $trigger `
            -Principal $principal -Settings $settings -Force | Out-Null

        Write-Host "Installation complete. Script installed permanently at: $InstallPath" -ForegroundColor Green
    } else {
        Write-Host "Warning: Save this script as a .ps1 file before running so it can install the Scheduled Task." -ForegroundColor Yellow
    }
}

# Helper: Non-blocking broadcast to ALL logged-in console & RDP sessions (works on Server Core too)
function Send-DiskAlert {
    param (
        [string]$Title,
        [string]$Message,
        [System.Diagnostics.EventLogEntryType]$EntryType,
        [int]$EventId
    )

    # 1. Always write to Windows Application Event Log
    Write-EventLog -LogName Application -Source $EventSource -EntryType $EntryType -EventId $EventId -Message "$Title`r`n$Message" -ErrorAction SilentlyContinue

    # 2. Broadcast non-blocking GUI modal to all active RDP/Console sessions via msg.exe
    # (/TIME:150 auto-closes old pop-ups right before the next 3-min check so windows don't stack infinitely)
    $msgExe = Join-Path $env:SystemRoot "System32\msg.exe"
    if (Test-Path $msgExe) {
        & $msgExe * /TIME:150 "[$Title] $Message" 2>$null
    } else {
        # Fallback for Windows Home editions that omit msg.exe (WScript.Shell Popup with 150s auto-timeout)
        try {
            $wshell = New-Object -ComObject WScript.Shell
            $iconCode = switch ($EntryType) {
                "Error"       { 16 } # Critical
                "Warning"     { 48 } # Exclamation
                default       { 64 } # Information
            }
            # 4096 = System Modal (TopMost)
            $null = $wshell.Popup($Message, 150, $Title, ($iconCode + 4096))
        } catch {}
    }
}

# Load previous per-drive threshold state (0 = normal, 50, 80, 90)
$alertState = @{}
if (Test-Path $StatePath) {
    try {
        $rawState = Get-Content -Path $StatePath -Raw | ConvertFrom-Json
        foreach ($prop in $rawState.PSObject.Properties) {
            $alertState[$prop.Name] = [int]$prop.Value
        }
    } catch {
        $alertState = @{}
    }
}

# 2. Disk Monitoring Logic (Fixed local hard disks: DriveType = 3)
$disks = Get-CimInstance -ClassName Win32_LogicalDisk -Filter "DriveType = 3"

foreach ($disk in $disks) {
    $driveLetter = $disk.DeviceID
    $totalSpace  = [double]$disk.Size
    $freeSpace   = [double]$disk.FreeSpace

    if ($totalSpace -gt 0) {
        $usedSpace   = $totalSpace - $freeSpace
        $percentUsed = [math]::Round(($usedSpace / $totalSpace) * 100, 2)

        $currentLevel = 0
        if ($percentUsed -ge 90) {
            $currentLevel = 90
        }
        elseif ($percentUsed -ge 80) {
            $currentLevel = 80
        }
        elseif ($percentUsed -ge 50) {
            $currentLevel = 50
        }

        $previousLevel = 0
        if ($alertState.ContainsKey($driveLetter)) {
            $previousLevel = [int]$alertState[$driveLetter]
        }

        if ($currentLevel -ne $previousLevel) {
            if ($currentLevel -eq 90) {
                Send-DiskAlert `
                    -Title "CRITICAL Disk Alert ($percentUsed%) - $driveLetter" `
                    -Message "CRITICAL: Drive $driveLetter is currently at $percentUsed% used capacity (above 90% threshold)! Immediate action is required to free up space." `
                    -EntryType Error `
                    -EventId 9090
            }
            elseif ($currentLevel -eq 80) {
                Send-DiskAlert `
                    -Title "WARNING Disk Alert ($percentUsed%) - $driveLetter" `
                    -Message "WARNING: Drive $driveLetter is currently at $percentUsed% used capacity (above 80% threshold). Please free up space soon." `
                    -EntryType Warning `
                    -EventId 8080
            }
            elseif ($currentLevel -eq 50) {
                Send-DiskAlert `
                    -Title "NOTICE Disk Alert ($percentUsed%) - $driveLetter" `
                    -Message "NOTICE: Drive $driveLetter is currently at $percentUsed% used capacity (above 50% threshold)." `
                    -EntryType Information `
                    -EventId 5050
            }

            $alertState[$driveLetter] = $currentLevel
        }
    }
}

if (-not (Test-Path $InstallDir)) {
    New-Item -ItemType Directory -Path $InstallDir -Force | Out-Null
}
$alertState | ConvertTo-Json | Set-Content -Path $StatePath -Force

# 3. Interactive Testing Instructions (Only prints when run manually in a console)
if ([Environment]::UserInteractive -and -not ($MyInvocation.Line -match '-NonInteractive')) {
    Write-Host "`n=======================================================================" -ForegroundColor Cyan
    Write-Host "                  DISK MONITOR TESTING INSTRUCTIONS                    " -ForegroundColor Cyan
    Write-Host "=======================================================================" -ForegroundColor Cyan
    Write-Host "To instantly allocate a dummy file to test 50%, 80%, or 90% thresholds:"
    Write-Host "  fsutil file createnew C:\dummy.img 10737418240" -ForegroundColor Yellow
    Write-Host "  *(10737418240 bytes = 10 GB; adjust bytes as needed)"
    Write-Host ""
    Write-Host "Trigger the Scheduled Task on demand, then delete the dummy file:"
    Write-Host "  Start-ScheduledTask -TaskName '$TaskName'" -ForegroundColor Yellow
    Write-Host "  Remove-Item C:\dummy.img -Force" -ForegroundColor Yellow
    Write-Host ""
    Write-Host "Capture screenshot evidence of the Event Log alert & Scheduled Task:"
    Write-Host "  Get-EventLog -LogName Application -Source '$EventSource' -Newest 5 | Format-List" -ForegroundColor Yellow
    Write-Host "  Get-ScheduledTask -TaskName '$TaskName' | Select-Object TaskName, State" -ForegroundColor Yellow
    Write-Host "=======================================================================`n" -ForegroundColor Cyan
}
