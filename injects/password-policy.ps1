<#
.SYNOPSIS
    Configures persistent Password and Account Lockout Policies on DCs or Local Machines.
.DESCRIPTION
- On a Domain Controller: Backs up and updates GptTmpl.inf inside the Default Domain Policy GPO
      in SYSVOL, increments the GPO version in GPT.INI and Active Directory so changes persist
      across GPO refreshes, and propagates settings to both AD domain accounts and bound member
      SAM databases.
- On a Member/Standalone Machine: Backs up secedit.sdb (if present) and applies a validated
      secedit .inf template to the local SAM.
#>

# Require Administrator privileges
if (-not ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    Write-Error "Run this script from an elevated PowerShell prompt."
    exit 1
}

# Desired Security Policy Values (Secedit / GptTmpl.inf format)
$PolicySettings = [ordered]@{
    MinimumPasswordAge    = 1    # Days (1 prevents rapid history-bypass cycling)
    MaximumPasswordAge    = 365  # Days
    MinimumPasswordLength = 12   # Characters
    PasswordComplexity    = 1    # 1 = Enabled, 0 = Disabled
    PasswordHistorySize   = 24   # Remembered passwords (CIS/DoD standard)
    ClearTextPassword     = 0    # 0 = Disable reversible encryption
    LockoutBadCount       = 5    # Invalid attempts before lockout
    ResetLockoutCount     = 60   # Observation window (minutes)
    LockoutDuration       = 60   # Lockout duration (minutes)
}

function Backup-SecurityFile {
    param (
        [Parameter(Mandatory)] [string]$SourcePath,
        [Parameter(Mandatory)] [string]$BackupDir,
        [Parameter(Mandatory)] [string]$Stamp
    )

    if (Test-Path -Path $SourcePath) {
        if (-not (Test-Path -Path $BackupDir)) {
            New-Item -ItemType Directory -Path $BackupDir -Force | Out-Null
        }
        $leafName   = Split-Path -Path $SourcePath -Leaf
        $backupPath = Join-Path $BackupDir "${leafName}.${Stamp}.bak"
        Copy-Item -Path $SourcePath -Destination $backupPath -Force
        Write-Host "Backed up $SourcePath -> $backupPath" -ForegroundColor DarkGray
    }
}

function Set-InfSystemAccess {
    param (
        [Parameter(Mandatory)] [string]$FilePath,
        [Parameter(Mandatory)] [System.Collections.Specialized.OrderedDictionary]$Settings
    )

    if (Test-Path $FilePath) {
        $lines = [System.Collections.Generic.List[string]](Get-Content -Path $FilePath -Encoding Unicode)
    } else {
        $dir = Split-Path -Path $FilePath -Parent
        if (-not (Test-Path $dir)) { New-Item -ItemType Directory -Path $dir -Force | Out-Null }
        $lines = [System.Collections.Generic.List[string]]@(
            "[Unicode]",
            "Unicode=yes",
            "[Version]",
            'signature="$CHICAGO$"',
            "Revision=1",
            "[System Access]"
        )
    }

    # Ensure [System Access] exists
    $sectionIdx = $lines.FindIndex({ param($l) $l.Trim() -ieq "[System Access]" })
    if ($sectionIdx -eq -1) {
        $lines.Add("[System Access]")
        $sectionIdx = $lines.Count - 1
    }

    # Find the end of [System Access] (next [Section] header or EOF)
    $nextSectionIdx = $lines.Count
    for ($i = $sectionIdx + 1; $i -lt $lines.Count; $i++) {
        if ($lines[$i].Trim() -match '^\[.+\]$') {
            $nextSectionIdx = $i
            break
        }
    }

    # Update existing keys in-place or insert missing keys inside [System Access]
    foreach ($key in $Settings.Keys) {
        $val = $Settings[$key]
        $matched = $false

        for ($i = $sectionIdx + 1; $i -lt $nextSectionIdx; $i++) {
            if ($lines[$i] -match "^\s*$([regex]::Escape($key))\s*=") {
                $lines[$i] = "$key = $val"
                $matched = $true
                break
            }
        }

        if (-not $matched) {
            $lines.Insert($nextSectionIdx, "$key = $val")
            $nextSectionIdx++
        }
    }

    $lines | Set-Content -Path $FilePath -Encoding Unicode
}

$backupStamp = Get-Date -Format "yyyyMMdd_HHmmss"
$backupRoot  = Join-Path $env:ProgramData "CCDC\PolicyBackups"

# DomainRole: 4 = Backup DC, 5 = Primary DC
$computerSystem = Get-CimInstance -ClassName Win32_ComputerSystem
$isDC = $computerSystem.DomainRole -ge 4

if ($isDC) {
    Write-Host "Domain Controller detected. Updating Default Domain Policy GPO in SYSVOL..." -ForegroundColor Cyan
    Import-Module ActiveDirectory -ErrorAction Stop

    # Target the PDC Emulator so SYSVOL & AD replication originate from the authoritative DC
    $adDomain = Get-ADDomain
    $dnsRoot  = $adDomain.DNSRoot
    $pdc      = $adDomain.PDCEmulator

    # Universal built-in GUID for Default Domain Policy
    $ddpGuid     = "{31B2F340-016D-11D2-945F-00C04FB984F9}"
    $gpoBasePath = "\\$pdc\SYSVOL\$dnsRoot\Policies\$ddpGuid"
    $gptTmplPath = Join-Path $gpoBasePath "MACHINE\Microsoft\Windows NT\SecEdit\GptTmpl.inf"
    $gptIniPath  = Join-Path $gpoBasePath "GPT.INI"

    # 0. Back up SYSVOL policy files before modifying
    $dcBackupDir = Join-Path $backupRoot "DC_$ddpGuid"
    Backup-SecurityFile -SourcePath $gptTmplPath -BackupDir $dcBackupDir -Stamp $backupStamp
    Backup-SecurityFile -SourcePath $gptIniPath  -BackupDir $dcBackupDir -Stamp $backupStamp

    # 1. Merge settings into GptTmpl.inf without wiping Kerberos or Event Audit settings
    Set-InfSystemAccess -FilePath $gptTmplPath -Settings $PolicySettings

    # 2. Increment Computer Configuration GPO Version (+1) in AD and GPT.INI
    # Lower 16 bits = Computer version (+1); Upper 16 bits = User version (+65536)
    $gpoADObject = Get-ADObject -Identity "CN=$ddpGuid,CN=Policies,CN=System,$($adDomain.DistinguishedName)" -Properties versionNumber -Server $pdc
    $newVersion  = [int]$gpoADObject.versionNumber + 1

    Set-ADObject -Identity $gpoADObject.DistinguishedName -Replace @{ versionNumber = $newVersion } -Server $pdc

    if (Test-Path $gptIniPath) {
        $iniContent = Get-Content -Path $gptIniPath -Encoding ASCII
        $iniContent = $iniContent -replace '(?i)^Version=\d+', "Version=$newVersion"
        $iniContent | Set-Content -Path $gptIniPath -Encoding ASCII
    } else {
        @("[General]", "Version=$newVersion") | Set-Content -Path $gptIniPath -Encoding ASCII
    }

    # 3. Trigger GPO refresh
    gpupdate.exe /force /target:computer | Out-Null
    Write-Host "Default Domain Policy GPO updated (Version $newVersion) and applied." -ForegroundColor Green

} else {
    Write-Host "Standalone or member machine detected. Applying Local Security Policy..." -ForegroundColor Cyan

    $localDbPath  = "$env:windir\security\database\secedit.sdb"
    $localBackup  = Join-Path $backupRoot "Local"
    Backup-SecurityFile -SourcePath $localDbPath -BackupDir $localBackup -Stamp $backupStamp

    $templatePath = Join-Path $env:TEMP "CustomSecPol_$([guid]::NewGuid().ToString('N')).inf"
    $dbPath       = Join-Path $env:TEMP "secedit_$([guid]::NewGuid().ToString('N')).sdb"
    $logPath      = Join-Path $env:TEMP "secedit_apply.log"
    $keepLog      = $false

    try {
        Set-InfSystemAccess -FilePath $templatePath -Settings $PolicySettings

        if (-not (Test-Path $templatePath) -or (Get-Item $templatePath).Length -eq 0) {
            throw "Generated security template is missing or empty: $templatePath"
        }

        $seceditArgs = @(
            "/configure",
            "/db", $dbPath,
            "/cfg", $templatePath,
            "/overwrite",
            "/areas", "SECURITYPOLICY",
            "/log", $logPath
        )

        & "$env:SystemRoot\System32\secedit.exe" @seceditArgs

        $logText = if (Test-Path $logPath) { Get-Content -Path $logPath -Raw } else { "" }
        $isSyntaxDump = $logText -match "The syntax of this command is:"

        if ($isSyntaxDump) {
            $keepLog = $true
            Write-Warning "secedit rejected the CLI arguments and wrote usage text to: $logPath"
        } elseif ($LASTEXITCODE -ne 0) {
            $keepLog = $true
            Write-Warning "secedit exited with code $LASTEXITCODE. Inspect log at: $logPath"
        } else {
            gpupdate.exe /force /target:computer | Out-Null
            Write-Host "Local security policy updated." -ForegroundColor Green
            Remove-Item -Path $logPath -Force -ErrorAction SilentlyContinue
        }
    } finally {
        Remove-Item -Path $templatePath -Force -ErrorAction SilentlyContinue
        Remove-Item -Path $dbPath, "$dbPath.jfm" -Force -ErrorAction SilentlyContinue
        if (-not $keepLog -and (Test-Path $logPath) -and ($LASTEXITCODE -eq 0)) {
            Remove-Item -Path $logPath -Force -ErrorAction SilentlyContinue
        }
    }
}
