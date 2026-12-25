<#
.SYNOPSIS
  Evidence collection and follow-up response for the ccdc_hunt filament.

.DESCRIPTION
  ccdc_hunt.py starts this script (hidden) for every alert, passing the case folder
  it created. The script reads alert.json from that folder and writes:

    summary.txt      what was found and what was done. Read this first.
    process.json     the process, its parent chain, its children
    network.txt      its TCP/UDP connections (or, for auth bursts, the remote IP's)
    modules.txt      DLLs loaded in the process
    binary.txt       hash and signature of the program file
    binary.zip       copy of the program file (only for programs outside Windows/Program Files)
    persistence.txt  services, scheduled tasks, Run keys and WMI consumers that start it
    logons.txt       (auth bursts) logon successes and failures from the remote IP
    response.txt     kill results, written by the filament
    undo.ps1         commands that reverse every change made for this case

  In enforce mode it also carries out the actions the filament planned:
    quarantine    zip the program into C:\ccdc\ccdc_hunt\quarantine, delete the original,
                  and disable the services / scheduled tasks / Run keys that start it
    disable_user  disable the account the process ran as (never protected or service accounts)

  It never blocks IP addresses.

  Run by hand to unfreeze a process the filament suspended:
    .\ccdc_hunt_respond.ps1 -Resume -ProcessId 1234
#>
param(
    [string]$CaseDir,
    [switch]$Resume,
    [int]$ProcessId
)

$ErrorActionPreference = 'Continue'

if ($Resume) {
    # Unfreeze a process the filament suspended (NtResumeProcess undoes NtSuspendProcess).
    Add-Type -Namespace CcdcHunt -Name Native -MemberDefinition @'
[DllImport("kernel32.dll", SetLastError = true)]
public static extern IntPtr OpenProcess(uint access, bool inherit, int pid);
[DllImport("kernel32.dll")]
public static extern bool CloseHandle(IntPtr handle);
[DllImport("ntdll.dll")]
public static extern int NtResumeProcess(IntPtr handle);
'@
    $ok = $false
    $h = [CcdcHunt.Native]::OpenProcess(0x0800, $false, $ProcessId)
    if ($h -ne [IntPtr]::Zero) {
        try { $ok = [CcdcHunt.Native]::NtResumeProcess($h) -eq 0 } finally { [CcdcHunt.Native]::CloseHandle($h) | Out-Null }
    }
    Write-Host $(if ($ok) { "Resumed pid $ProcessId" } else { "Could not resume pid $ProcessId" })
    return
}

if (-not $CaseDir -or -not (Test-Path (Join-Path $CaseDir 'alert.json'))) {
    throw 'Usage: ccdc_hunt_respond.ps1 -CaseDir <case folder with alert.json>  |  -Resume -ProcessId <pid>'
}

$alert = Get-Content (Join-Path $CaseDir 'alert.json') -Raw | ConvertFrom-Json
$enforce = [bool]$alert.enforce
$planned = @($alert.planned)
$targetPid = $alert.pid -as [int]          # $null for auth bursts (remote attacker, no local process)
$image = $alert.image
$ccdcDir = $alert.ccdc_dir

$summary = [System.Collections.Generic.List[string]]::new()
$undo = [System.Collections.Generic.List[string]]::new()

function Add-Line([string]$Line) { $summary.Add($Line) }
function Save-Text([string]$Name, $Content) {
    $Content | Out-File -FilePath (Join-Path $CaseDir $Name) -Encoding utf8 -Width 500
}
function Invoke-Section([string]$Name, [scriptblock]$Block) {
    try { & $Block } catch { Add-Line "[!] $Name failed: $($_.Exception.Message)" }
}
function Test-SystemPath([string]$Path) {
    if (-not $Path) { return $true }
    $p = $Path.ToLowerInvariant()
    $win = $env:SystemRoot.ToLowerInvariant()
    if ($p.StartsWith("$win\temp\")) { return $false }
    foreach ($root in @($win, $env:ProgramFiles, ${env:ProgramFiles(x86)})) {
        if ($root -and $p.StartsWith($root.ToLowerInvariant() + '\')) { return $true }
    }
    return $false
}

Add-Line "CCDC hunt case: $($alert.title)"
Add-Line "Time:      $($alert.time)"
Add-Line "Detector:  $($alert.detector)   Severity: $($alert.severity)"
Add-Line "Alert:     $($alert.text)"
Add-Line ("Mode:      " + $(if ($enforce) { 'ENFORCE' } else { 'dry-run (nothing was changed)' }))
if ($targetPid) { Add-Line "Process:   $($alert.exe) (pid $targetPid)  $image" }
if ($alert.remote) { Add-Line "Remote IP: $($alert.remote)" }
foreach ($d in @($alert.done)) { if ($d) { Add-Line "Done by filament: $d" } }
foreach ($n in @($alert.notes)) { if ($n) { Add-Line "Note: $n" } }
if (@($alert.done) -contains 'suspended' -and $planned -notcontains 'kill') {
    $undo.Add("& '$PSCommandPath' -Resume -ProcessId $targetPid   # unfreeze the suspended process")
}
Add-Line ''

# ---------------- process tree ----------------
$owner = $null
if ($targetPid) {
    Invoke-Section 'process tree' {
        $all = @(Get-CimInstance Win32_Process)
        $byId = @{}
        foreach ($p in $all) { $byId[[int]$p.ProcessId] = $p }

        function Get-Info($p) {
            $o = $null
            try {
                $r = Invoke-CimMethod -InputObject $p -MethodName GetOwner -ErrorAction Stop
                if ($r.User) { $o = "$($r.Domain)\$($r.User)" }
            } catch { }
            [pscustomobject]@{
                ProcessId = [int]$p.ProcessId; ParentProcessId = [int]$p.ParentProcessId
                Name = $p.Name; Path = $p.ExecutablePath; CommandLine = $p.CommandLine
                Created = $(if ($p.CreationDate) { $p.CreationDate.ToString('yyyy-MM-dd HH:mm:ss') }); Owner = $o
            }
        }

        $target = $byId[$targetPid]
        if (-not $target) { Add-Line "Process $targetPid had already exited before evidence collection."; return }
        $info = Get-Info $target
        $script:owner = $info.Owner

        $chain = @()
        $cur = $target
        for ($i = 0; $i -lt 8; $i++) {
            $parent = $byId[[int]$cur.ParentProcessId]
            # a parent created after its child means the parent pid was reused
            if (-not $parent -or $parent.CreationDate -gt $cur.CreationDate) { break }
            $chain += Get-Info $parent
            $cur = $parent
        }
        $children = @($all | Where-Object { [int]$_.ParentProcessId -eq $targetPid } | ForEach-Object { Get-Info $_ })
        $sameOwner = @()
        if ($info.Owner) {
            try {
                $sameOwner = @(Get-Process -IncludeUserName -ErrorAction Stop |
                    Where-Object { $_.UserName -eq $info.Owner -and $_.Id -ne $targetPid } |
                    Select-Object Id, ProcessName, Path)
            } catch { }   # needs admin; the filament runs as SYSTEM
        }

        Save-Text 'process.json' (([pscustomobject]@{
            Process = $info; Parents = $chain; Children = $children; OtherProcessesOfSameUser = $sameOwner
        }) | ConvertTo-Json -Depth 4)

        Add-Line "Owner:     $($info.Owner)"
        Add-Line "Started:   $($info.Created)"
        Add-Line "Command:   $($info.CommandLine)"
        Add-Line ("Parents:   " + (($chain | ForEach-Object { "$($_.Name) ($($_.ProcessId))" }) -join '  <-  '))
        if ($children) { Add-Line ("Children:  " + (($children | ForEach-Object { "$($_.Name) ($($_.ProcessId))" }) -join ', ')) }
        if ($info.Owner -and $sameOwner.Count -gt 0) {
            Add-Line "Other processes running as $($info.Owner): $($sameOwner.Count) (listed in process.json)"
        }
    }
}

# ---------------- network ----------------
Invoke-Section 'network' {
    $lines = @()
    if ($targetPid) {
        $tcp = @(Get-NetTCPConnection -OwningProcess $targetPid -ErrorAction SilentlyContinue)
        $udp = @(Get-NetUDPEndpoint -OwningProcess $targetPid -ErrorAction SilentlyContinue)
        $lines += $tcp | Format-Table LocalAddress, LocalPort, RemoteAddress, RemotePort, State -AutoSize | Out-String
        $lines += $udp | Format-Table LocalAddress, LocalPort -AutoSize | Out-String
        $remotes = @($tcp | Where-Object { $_.RemoteAddress -notin @('0.0.0.0', '::', '127.0.0.1', '::1') } |
            ForEach-Object { "$($_.RemoteAddress):$($_.RemotePort)" } | Sort-Object -Unique)
        if ($remotes) { Add-Line ("Connected to: " + ($remotes -join ', ')) }
    }
    if ($alert.remote) {
        $lines += "Connections with $($alert.remote):"
        $lines += Get-NetTCPConnection -RemoteAddress $alert.remote -ErrorAction SilentlyContinue |
            Format-Table LocalPort, RemotePort, State, OwningProcess -AutoSize | Out-String
    }
    Save-Text 'network.txt' $lines
}

# ---------------- modules + binary ----------------
$hash = $null
if ($targetPid) {
    Invoke-Section 'modules' {
        $mods = @((Get-Process -Id $targetPid -ErrorAction Stop).Modules | Select-Object -ExpandProperty FileName)
        Save-Text 'modules.txt' $mods
        $odd = @($mods | Where-Object { $_ -ne $image -and -not (Test-SystemPath $_) })
        if ($odd) { Add-Line ("DLLs from outside Windows/Program Files: " + ($odd -join ', ')) }
    }
}
if ($image -and (Test-Path -LiteralPath $image)) {
    Invoke-Section 'binary' {
        $item = Get-Item -LiteralPath $image
        $script:hash = (Get-FileHash -LiteralPath $image -Algorithm SHA256).Hash
        $sig = Get-AuthenticodeSignature -LiteralPath $image
        $signer = if ($sig.SignerCertificate) { $sig.SignerCertificate.Subject } else { 'none' }
        Save-Text 'binary.txt' @(
            "Path:     $image", "SHA256:   $hash", "Size:     $($item.Length)",
            "Created:  $($item.CreationTime)", "Modified: $($item.LastWriteTime)",
            "Signature: $($sig.Status)  $signer")
        Add-Line "Binary:    SHA256 $hash   signature: $($sig.Status)"
        if (-not (Test-SystemPath $image)) {
            Compress-Archive -LiteralPath $image -DestinationPath (Join-Path $CaseDir 'binary.zip') -Force
            Add-Line '           copy saved as binary.zip'
        }
    }
}

# ---------------- persistence that starts this binary ----------------
$persist = @()
if ($image -and -not (Test-SystemPath $image)) {
    Invoke-Section 'persistence search' {
        $needle = $image.ToLowerInvariant()
        function Test-Refers([string]$Text) {
            if (-not $Text) { return $false }
            return [Environment]::ExpandEnvironmentVariables($Text).ToLowerInvariant().Contains($needle)
        }
        foreach ($s in @(Get-CimInstance Win32_Service)) {
            if (Test-Refers $s.PathName) { $script:persist += [pscustomobject]@{ Kind = 'service'; Name = $s.Name; Detail = $s.PathName; StartMode = $s.StartMode } }
        }
        foreach ($t in @(Get-ScheduledTask -ErrorAction SilentlyContinue)) {
            foreach ($a in @($t.Actions)) {
                if ((Test-Refers $a.Execute) -or (Test-Refers $a.Arguments)) {
                    $script:persist += [pscustomobject]@{ Kind = 'task'; Name = "$($t.TaskPath)$($t.TaskName)"; Detail = "$($a.Execute) $($a.Arguments)"; TaskPath = $t.TaskPath; TaskName = $t.TaskName }
                    break
                }
            }
        }
        $runKeys = @('HKLM:\Software\Microsoft\Windows\CurrentVersion\Run', 'HKLM:\Software\Microsoft\Windows\CurrentVersion\RunOnce',
                     'HKLM:\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run')
        foreach ($sid in @(Get-ChildItem Registry::HKEY_USERS -ErrorAction SilentlyContinue | Where-Object { $_.PSChildName -match '^S-1-5-21-[\d-]+$' })) {
            $runKeys += "Registry::HKEY_USERS\$($sid.PSChildName)\Software\Microsoft\Windows\CurrentVersion\Run"
            $runKeys += "Registry::HKEY_USERS\$($sid.PSChildName)\Software\Microsoft\Windows\CurrentVersion\RunOnce"
        }
        foreach ($k in $runKeys) {
            $props = Get-ItemProperty -Path $k -ErrorAction SilentlyContinue
            if (-not $props) { continue }
            foreach ($prop in $props.PSObject.Properties) {
                if ($prop.Name -like 'PS*') { continue }
                if (Test-Refers ([string]$prop.Value)) {
                    $script:persist += [pscustomobject]@{ Kind = 'runkey'; Name = "$k\$($prop.Name)"; Detail = [string]$prop.Value; Key = $k; ValueName = $prop.Name }
                }
            }
        }
        foreach ($c in @(Get-CimInstance -Namespace root\subscription -ClassName CommandLineEventConsumer -ErrorAction SilentlyContinue)) {
            if ((Test-Refers $c.CommandLineTemplate) -or (Test-Refers $c.ExecutablePath)) {
                $script:persist += [pscustomobject]@{ Kind = 'wmi'; Name = $c.Name; Detail = "$($c.ExecutablePath) $($c.CommandLineTemplate)" }
            }
        }
        Save-Text 'persistence.txt' ($persist | Format-List | Out-String)
        foreach ($p in $persist) { Add-Line "Persistence: [$($p.Kind)] $($p.Name) -> $($p.Detail)" }
    }
}

# ---------------- logons from the remote IP (auth bursts) ----------------
if ($alert.remote) {
    Invoke-Section 'logon events' {
        $ip = [string]$alert.remote
        $xp = "*[System[(EventID=4624 or EventID=4625 or EventID=4771) and TimeCreated[timediff(@SystemTime) <= 3600000]]]" +
              " and *[EventData[Data[@Name='IpAddress']='$ip' or Data[@Name='IpAddress']='::ffff:$ip']]"
        $events = @()
        try { $events = @(Get-WinEvent -LogName Security -FilterXPath $xp -MaxEvents 5000 -ErrorAction Stop) } catch { }
        $rows = foreach ($e in $events) {
            $x = [xml]$e.ToXml()
            $data = @{}
            foreach ($d in $x.Event.EventData.Data) { $data[$d.Name] = $d.'#text' }
            [pscustomobject]@{
                Time = $e.TimeCreated; Result = $(if ($e.Id -eq 4624) { 'SUCCESS' } else { 'failed' })
                User = "$($data['TargetDomainName'])\$($data['TargetUserName'])"; LogonType = $data['LogonType']; EventId = $e.Id
            }
        }
        Save-Text 'logons.txt' ($rows | Format-Table -AutoSize | Out-String)
        if (-not $rows) {
            Add-Line "Logons from ${ip}: none in the Security log for the last hour (check that logon auditing is on)."
        } else {
            $failed = @($rows | Where-Object Result -eq 'failed')
            $ok = @($rows | Where-Object Result -eq 'SUCCESS')
            $targets = ($failed | Group-Object User | Sort-Object Count -Descending | Select-Object -First 10 |
                ForEach-Object { "$($_.Name) x$($_.Count)" }) -join ', '
            Add-Line "Logons from ${ip}: $($failed.Count) failed, $($ok.Count) successful (last hour)"
            if ($targets) { Add-Line "Accounts tried: $targets" }
            if ($ok) {
                Add-Line ("!! Accounts that logged in successfully from ${ip}: " + (($ok | Select-Object -ExpandProperty User -Unique) -join ', '))
                Add-Line '   Reset their passwords and check what they did.'
            }
        }
    }
}

# Evidence is complete: the filament may kill the process now.
New-Item -ItemType File -Path (Join-Path $CaseDir 'evidence.done') -Force | Out-Null

# ---------------- disable the account ----------------
if ($planned -contains 'disable_user') {
    Invoke-Section 'disable account' {
        if (-not $owner) { Add-Line 'Account: owner unknown, not disabled.'; return }
        $domain, $user = $owner.Split('\', 2)
        $protected = @($alert.protected_accounts | ForEach-Object { "$_".ToLowerInvariant() })
        $sid = $null
        try { $sid = [System.Security.Principal.NTAccount]::new($owner).Translate([System.Security.Principal.SecurityIdentifier]).Value } catch { }
        if ($domain -in @('NT AUTHORITY', 'NT SERVICE', 'IIS APPPOOL', 'Window Manager', 'Font Driver Host') -or
            $protected -contains $user.ToLowerInvariant() -or ($sid -and $sid -match '-500$')) {
            Add-Line "Account: $owner is a service, built-in or protected account; not disabled."
            return
        }
        if (-not $enforce) { Add-Line "[dry-run] would disable account $owner"; return }
        if ($domain -eq $env:COMPUTERNAME) {
            Disable-LocalUser -Name $user -ErrorAction Stop
            $undo.Add("Enable-LocalUser -Name '$user'")
        } elseif (Get-Command Disable-ADAccount -ErrorAction SilentlyContinue) {
            Disable-ADAccount -Identity $user -ErrorAction Stop
            $undo.Add("Enable-ADAccount -Identity '$user'")
        } else {
            $out = & net.exe user $user /active:no /domain 2>&1
            if ($LASTEXITCODE -ne 0) { throw "net user failed: $out. Disable $owner from a domain controller." }
            $undo.Add("net user $user /active:yes /domain")
        }
        Add-Line "DISABLED account $owner (existing logon sessions stay open until they log off)"
    }
}

# ---------------- quarantine the binary + disable its persistence ----------------
if ($planned -contains 'quarantine') {
    Invoke-Section 'quarantine' {
        if (-not $image -or (Test-SystemPath $image)) {
            Add-Line "Quarantine: skipped, $image is a Windows / Program Files program."
            return
        }
        if (-not $enforce) {
            Add-Line "[dry-run] would quarantine $image"
            foreach ($p in $persist) { if ($p.Kind -ne 'wmi') { Add-Line "[dry-run] would disable [$($p.Kind)] $($p.Name)" } }
            return
        }
        # persistence first, so nothing relaunches the program
        foreach ($p in $persist) {
            try {
                switch ($p.Kind) {
                    'service' {
                        Stop-Service -Name $p.Name -Force -ErrorAction SilentlyContinue
                        Set-Service -Name $p.Name -StartupType Disabled -ErrorAction Stop
                        $mode = if ($p.StartMode -eq 'Auto') { 'Automatic' } else { 'Manual' }
                        $undo.Add("Set-Service -Name '$($p.Name)' -StartupType $mode")
                        Add-Line "DISABLED service $($p.Name)"
                    }
                    'task' {
                        Disable-ScheduledTask -TaskPath $p.TaskPath -TaskName $p.TaskName -ErrorAction Stop | Out-Null
                        $undo.Add("Enable-ScheduledTask -TaskPath '$($p.TaskPath)' -TaskName '$($p.TaskName)'")
                        Add-Line "DISABLED scheduled task $($p.Name)"
                    }
                    'runkey' {
                        Remove-ItemProperty -Path $p.Key -Name $p.ValueName -ErrorAction Stop
                        $undo.Add("Set-ItemProperty -Path '$($p.Key)' -Name '$($p.ValueName)' -Value '$($p.Detail.Replace("'", "''"))'")
                        Add-Line "REMOVED Run value $($p.Name)"
                    }
                    'wmi' { Add-Line "WMI consumer $($p.Name) starts it: remove it by hand (see persistence.txt)" }
                }
            } catch {
                Add-Line "[!] could not disable [$($p.Kind)] $($p.Name): $($_.Exception.Message)"
            }
        }
        # the filament kills the process once evidence.done exists; wait for that
        if ($targetPid) { Wait-Process -Id $targetPid -Timeout 60 -ErrorAction SilentlyContinue }
        if ($targetPid -and (Get-Process -Id $targetPid -ErrorAction SilentlyContinue)) {
            Add-Line "Quarantine: skipped, pid $targetPid is still running."
            return
        }
        $qdir = Join-Path $ccdcDir 'quarantine'
        New-Item -ItemType Directory -Path $qdir -Force | Out-Null
        $tag = if ($hash) { $hash.Substring(0, 16) } else { Get-Date -Format 'yyyyMMddHHmmss' }
        $zip = Join-Path $qdir ("{0}_{1}.zip" -f $tag, (Split-Path $image -Leaf))
        Compress-Archive -LiteralPath $image -DestinationPath $zip -Force
        Remove-Item -LiteralPath $image -Force -ErrorAction Stop
        "Original path: $image`r`nSHA256: $hash`r`nCase: $CaseDir" | Out-File ($zip + '.txt') -Encoding utf8
        $undo.Add("Expand-Archive -LiteralPath '$zip' -DestinationPath '$(Split-Path $image -Parent)' -Force   # restore the program file")
        Add-Line "QUARANTINED $image -> $zip"
    }
}

# ---------------- write summary + undo ----------------
Save-Text 'summary.txt' $summary
$undoLines = @(
    "# Reverses the changes ccdc_hunt made for this case. Run in an Administrator PowerShell.",
    "# Case: $CaseDir")
if ($undo.Count -eq 0) { $undoLines += '# Nothing was changed.' } else { $undoLines += $undo }
Save-Text 'undo.ps1' $undoLines
