<#
.SYNOPSIS
  Generates harmless activity that should trip each ccdc_hunt filament detector.

.DESCRIPTION
  `Start-FibratusHunt -SelfTest` runs this in a second window for you. By hand,
  run it while the filament is running (Start-FibratusHunt, or
  `fibratus run -f ccdc_hunt`). Nothing malicious runs. Everything stays on this VM:
    - built-in discovery commands (whoami, ipconfig, ...)
    - files created, renamed and deleted under %TEMP%\ccdc_hunt_test
    - DNS lookups of random names under example.com (a reserved domain)
    - TCP connections to listeners this script opens on ports 21, 8443, 8444,
      using the VM's own IP address and 127.0.0.x

  The three network tests that need a "remote" address (beacon, auth, exfil)
  default to this VM's own LAN IP, but Windows keeps that traffic inside the
  box and the filament usually does not see it. For a real test pass
  -TargetIP <another machine>; auth then prints a command to run on that
  machine. Addresses in TEAM_SUBNETS are never treated as remote.

.EXAMPLE
  powershell -ExecutionPolicy Bypass -File .\test_ccdc_hunt.ps1
.EXAMPLE
  powershell -ExecutionPolicy Bypass -File .\test_ccdc_hunt.ps1 -Test dns
.EXAMPLE
  # with the filament in enforce mode (Start-FibratusHunt -Respond):
  powershell -ExecutionPolicy Bypass -File .\test_ccdc_hunt.ps1 -Test respond
#>
param(
    [ValidateSet('all', 'recon', 'files', 'dns', 'beacon', 'fanout', 'auth', 'exfil', 'respond')]
    [string]$Test = 'all',

    # Address the filament should treat as remote. Defaults to this VM's own LAN IP.
    # Give another machine's IP to send beacon/exfil traffic there instead (that machine
    # must be listening on -Port; see the help text this script prints).
    [string]$TargetIP,

    # Port on -TargetIP for beacon/exfil when it is another machine.
    [int]$Port = 8444
)

$ErrorActionPreference = 'Stop'

function Write-Step([string]$Name, [string]$Expect) {
    Write-Host ''
    Write-Host "=== $Name ===" -ForegroundColor Cyan
    Write-Host "Expect in the filament window: $Expect" -ForegroundColor Yellow
}

function Get-OwnIP {
    $ip = Get-NetIPAddress -AddressFamily IPv4 -ErrorAction SilentlyContinue |
        Where-Object { $_.IPAddress -notlike '127.*' -and $_.IPAddress -notlike '169.254.*' } |
        Select-Object -First 1 -ExpandProperty IPAddress
    if (-not $ip) { throw 'No non-loopback IPv4 address found. Pass -TargetIP <address>.' }
    return $ip
}

function New-Listener([int]$Port) {
    $listener = [System.Net.Sockets.TcpListener]::new([System.Net.IPAddress]::Any, $Port)
    $listener.Start()
    return $listener
}

function Connect-Once([string]$IP, [int]$Port, $Listener) {
    $client = [System.Net.Sockets.TcpClient]::new()
    $client.Connect($IP, $Port)
    $server = $Listener.AcceptTcpClient()
    $server.Close()
    $client.Close()
}

function Test-Recon {
    Write-Step 'recon_burst (behavior 24)' 'Burst of discovery commands'
    whoami | Out-Null
    hostname | Out-Null
    ipconfig | Out-Null
    tasklist | Out-Null
    net user | Out-Null
    arp -a | Out-Null
    route print | Out-Null
    Write-Host 'Ran 7 discovery tools from one parent process.'
}

function Test-Files {
    Write-Step 'file_burst (behavior 25)' 'Mass file rename/delete (ransomware-like)'
    $root = Join-Path $env:TEMP 'ccdc_hunt_test'
    if (Test-Path $root) { Remove-Item $root -Recurse -Force }
    $paths = @()
    foreach ($d in 1..15) {
        $dir = Join-Path $root "folder$d"
        New-Item -ItemType Directory -Path $dir -Force | Out-Null
        foreach ($f in 1..8) {
            $p = Join-Path $dir "document$f.txt"
            [System.IO.File]::WriteAllText($p, 'ccdc filament test file')
            $paths += $p
        }
    }
    foreach ($p in $paths) { [System.IO.File]::Move($p, "$p.locked") }
    Remove-Item $root -Recurse -Force
    Write-Host "Renamed $($paths.Count) files across 15 folders, then deleted them."
}

function Test-Dns {
    Write-Step 'dns_volume (behavior 14)' 'High volume of unique DNS subdomains'
    $tasks = foreach ($i in 1..80) {
        $label = [guid]::NewGuid().ToString('N').Substring(0, 16)
        [System.Net.Dns]::GetHostAddressesAsync("$label.example.com")
    }
    try {
        [System.Threading.Tasks.Task]::WaitAll([System.Threading.Tasks.Task[]]$tasks, 20000) | Out-Null
    } catch {
        # lookups of made-up names fail with "host not found"; that's expected
    }
    Write-Host 'Issued 80 lookups for random <name>.example.com names.'
}

function Test-Beacon([string]$IP, [bool]$Local, [int]$RemotePort) {
    Write-Step 'beacon (behavior 15)' 'Possible C2 beaconing  (takes about 60 seconds)'
    $p = if ($Local) { 8443 } else { $RemotePort }
    $listener = if ($Local) { New-Listener $p } else { $null }
    try {
        foreach ($i in 1..10) {
            if ($Local) {
                Connect-Once $IP $p $listener
            } else {
                $c = [System.Net.Sockets.TcpClient]::new()
                $c.Connect($IP, $p)
                $c.Close()
            }
            Write-Host "  connection $i to ${IP}:$p"
            if ($i -lt 10) { Start-Sleep -Milliseconds (6000 + (Get-Random -Minimum -300 -Maximum 300)) }
        }
    } finally {
        if ($listener) { $listener.Stop() }
    }
}

function Test-Fanout {
    Write-Step 'fanout (behaviors 16/24)' 'Process connecting to many hosts on auth/admin ports'
    $listener = New-Listener 21
    try {
        foreach ($n in 2..17) { Connect-Once "127.0.0.$n" 21 $listener }
    } finally {
        $listener.Stop()
    }
    Write-Host 'Connected to 16 different 127.0.0.x addresses on port 21.'
}

function Test-Auth([string]$IP, [bool]$Local) {
    Write-Step 'auth_burst (behavior 16)' 'Inbound connection burst to authentication port'
    if (-not $Local) {
        $me = Get-OwnIP
        Write-Host 'This test needs connections INTO this VM from another machine. On that machine run:' -ForegroundColor Yellow
        Write-Host "  1..45 | ForEach-Object { `$c = New-Object Net.Sockets.TcpClient; `$c.Connect('$me', 3389); `$c.Close() }"
        return
    }
    $listener = New-Listener 21
    try {
        foreach ($i in 1..45) { Connect-Once $IP 21 $listener }
    } finally {
        $listener.Stop()
    }
    Write-Host "Opened 45 connections to ${IP}:21."
}

function Test-Exfil([string]$IP, [bool]$Local, [int]$RemotePort) {
    Write-Step 'exfil (behavior 28)' 'Large outbound data transfer'
    $p = if ($Local) { 8444 } else { $RemotePort }
    $listener = if ($Local) { New-Listener $p } else { $null }
    $client = $null
    $server = $null
    try {
        $client = [System.Net.Sockets.TcpClient]::new()
        $client.Connect($IP, $p)
        if ($Local) {
            $server = $listener.AcceptTcpClient()
            $drain = $server.GetStream().CopyToAsync([System.IO.Stream]::Null)
        }
        $buffer = [byte[]]::new(1MB)
        $stream = $client.GetStream()
        foreach ($i in 1..120) { $stream.Write($buffer, 0, $buffer.Length) }
        $client.Close()
        if ($Local) { $drain.Wait(15000) | Out-Null }
        Write-Host "Sent 120 MB of zeros to ${IP}:$p."
    } finally {
        if ($client) { $client.Close() }
        if ($server) { $server.Close() }
        if ($listener) { $listener.Stop() }
    }
}

function Test-Respond {
    Write-Step 'response (needs the filament in enforce mode)' 'Mass file rename/delete, then a [CCDC-HUNT RESPONSE] line: suspended, then killed'
    $dir = Join-Path $env:TEMP 'ccdc_hunt_respond_test'
    # A separate, throwaway PowerShell that keeps renaming files, so the filament can kill it
    $code = @"
`$root = '$dir'
New-Item -ItemType Directory -Force -Path `$root | Out-Null
`$files = foreach (`$d in 1..15) {
    `$p = Join-Path `$root "folder`$d"
    New-Item -ItemType Directory -Force -Path `$p | Out-Null
    foreach (`$i in 1..10) { `$f = Join-Path `$p "doc`$i.txt"; [IO.File]::WriteAllText(`$f, 'x'); `$f }
}
`$end = (Get-Date).AddSeconds(90)
while ((Get-Date) -lt `$end) {
    foreach (`$f in `$files) { [IO.File]::Move(`$f, "`$f.locked"); [IO.File]::Move("`$f.locked", `$f) }
}
"@
    $enc = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($code))
    $child = Start-Process powershell.exe -ArgumentList @('-NoProfile', '-EncodedCommand', $enc) -WindowStyle Minimized -PassThru
    $null = $child.Handle   # keeps ExitCode readable after the process ends
    Write-Host "Started a throwaway powershell.exe (pid $($child.Id)) that renames files for up to 90s."
    if (-not $child.WaitForExit(75000)) {
        Stop-Process -Id $child.Id -Force -ErrorAction SilentlyContinue
        Write-Host 'FAIL: it was still running after 75s, so it was not killed. Was the hunt started with -Respond?' -ForegroundColor Red
    } elseif ($child.ExitCode -eq 0xCCDC) {
        Write-Host 'PASS: the filament suspended and killed it (exit code 0xCCDC).' -ForegroundColor Green
    } else {
        Write-Host "It exited with code $($child.ExitCode), not 0xCCDC, so something else ended it." -ForegroundColor Yellow
    }
    Remove-Item $dir -Recurse -Force -ErrorAction SilentlyContinue

    $cases = 'C:\ccdc\ccdc_hunt\cases'
    $case = Get-ChildItem $cases -Directory -ErrorAction SilentlyContinue |
        Where-Object { $_.Name -like "*_file_burst_$($child.Id)" } | Select-Object -First 1
    if (-not $case) { Write-Host "No evidence folder for pid $($child.Id) under $cases." -ForegroundColor Red; return }
    $summary = Join-Path $case.FullName 'summary.txt'
    for ($i = 0; $i -lt 60 -and -not (Test-Path $summary); $i++) { Start-Sleep -Seconds 1 }
    Write-Host "Evidence folder: $($case.FullName)" -ForegroundColor Green
    Get-Content $summary -ErrorAction SilentlyContinue | ForEach-Object { Write-Host "  $_" }
}

if (-not $TargetIP -and $Test -in @('all', 'beacon', 'auth', 'exfil')) { $TargetIP = Get-OwnIP }
if ($TargetIP) { Write-Host "Using $TargetIP as the 'remote' address." }
$ownIPs = @(Get-NetIPAddress -ErrorAction SilentlyContinue | Select-Object -ExpandProperty IPAddress)
$TargetIsLocal = (-not $TargetIP) -or $TargetIP -like '127.*' -or $TargetIP -eq '::1' -or ($ownIPs -contains $TargetIP)

$ran = @()
foreach ($t in @('recon', 'files', 'dns', 'fanout', 'auth', 'exfil', 'beacon', 'respond')) {
    if ($Test -eq 'all' -and $t -eq 'respond') { continue }   # only on request: it needs enforce mode
    if ($Test -ne 'all' -and $Test -ne $t) { continue }
    try {
        switch ($t) {
            'recon'  { Test-Recon }
            'files'  { Test-Files }
            'dns'    { Test-Dns }
            'fanout' { Test-Fanout }
            'auth'   { Test-Auth $TargetIP $TargetIsLocal }
            'exfil'  { Test-Exfil $TargetIP $TargetIsLocal $Port }
            'beacon' { Test-Beacon $TargetIP $TargetIsLocal $Port }
            'respond' { Test-Respond }
        }
        $ran += $t
    } catch {
        Write-Host "  $t test failed to run: $($_.Exception.Message)" -ForegroundColor Red
    }
    Start-Sleep -Seconds 3
}

Write-Host ''
Write-Host "Done. Tests run: $($ran -join ', ')" -ForegroundColor Green
Write-Host 'Check the filament window for [CCDC-HUNT ALERT] lines, or run:'
Write-Host "  Get-WinEvent -FilterHashtable @{LogName='Application'; ProviderName='Fibratus'} -MaxEvents 20 | Format-List TimeCreated, Message"
