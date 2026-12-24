# Grab services on network (TCP, UDP, IPv4 | IPv6)

Write-Host "### Analysing network connections ###"
# Get TCP IPv4/6 Connections
$processesTCP = foreach ($conn in Get-NetTCPConnection -State Listen, Established){
    $localAddr = $conn.LocalAddress
    $localPort = $conn.LocalPort
    $state = $conn.State # Get the state
    $procId = [int]$conn.OwningProcess
    $process = Get-Process -Id $procId -ErrorAction SilentlyContinue
    $path = $process.Path
    if($path){
        $procSig = Get-AuthenticodeSignature -LiteralPath $path -ErrorAction SilentlyContinue
    } else{
        $procSig = $null
    }
    $backgroundProcess = (tasklist /svc /fo csv | ConvertFrom-Csv | Where-Object PID -eq $procId).Services

    [PSCustomObject]@{
        LocalAddress = $localAddr
        LocalPort = $localPort
        RemoteAddress = $conn.RemoteAddress
        RemotePort = $conn.RemotePort
        State = $state
        ProcessName = $process.ProcessName
        PID = $procId
        Path = $path
        BackgroundProc = $backgroundProcess
        Signature = if ($procSig) { $procSig.Status } else { 'Unable to check' }
        Signer = $procSig.SignerCertificate.Subject
    }
}

$processesTCP | Sort-Object Protocol, LocalPort | Format-List * | Out-File "$env:USERPROFILE\Desktop\TCPconnections_$(Get-Date -Format 'yyyy-MM-dd_HHmmss').txt" -Width 300
$processesTCP | Sort-Object LocalPort | Out-GridView -Title "TCP connections"
Write-Host "TCP connections analyzed & results exported" -ForegroundColor Blue -BackgroundColor White

# Get UDP IPv4/6 Connections
$processesUDP = foreach ($conn in Get-NetUDPEndpoint){
    $localAddr = $conn.LocalAddress
    $localPort = $conn.LocalPort
    $procId = [int]$conn.OwningProcess
    $process = Get-Process -Id $procId -ErrorAction SilentlyContinue
    $path = $process.Path
    if($path){
        $procSig = Get-AuthenticodeSignature -LiteralPath $path -ErrorAction SilentlyContinue
    } else{
        $procSig = $null
    }
    $backgroundProcess = (tasklist /svc /fo csv | ConvertFrom-Csv | Where-Object PID -eq $procId).Services

    [PSCustomObject]@{
        LocalAddress = $localAddr
        LocalPort = $localPort
        ProcessName = $process.ProcessName
        PID = $procId
        Path = $path
        BackgroundProc = $backgroundProcess
        Signature = if ($procSig) { $procSig.Status } else { 'Unable to check' }
        Signer = $procSig.SignerCertificate.Subject
    }
}

$processesUDP | Sort-Object Protocol, LocalPort | Format-List * | Out-File "$env:USERPROFILE\Desktop\UDPconnections_$(Get-Date -Format 'yyyy-MM-dd_HHmmss').txt" -Width 300
$processesUDP | Sort-Object LocalPort | Out-GridView -Title "UDP connections"
Write-Host "UDP connections analyzed & results exported" -ForegroundColor Blue -BackgroundColor White