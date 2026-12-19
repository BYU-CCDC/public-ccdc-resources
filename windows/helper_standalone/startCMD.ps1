# Gets startup commands. Results may overlap with Registry RunKey findings
$commands = Get-CimInstance Win32_StartupCommand

foreach ($line in $commands) {
    Write-Host "Name: $($line.Name)" -ForegroundColor Yellow
    Write-Host "Command: $($line.Command)" -ForegroundColor Yellow
    Write-Host "Location: $($line.Location)" -ForegroundColor Yellow
    Write-Host "User: $($line.User)`n" -ForegroundColor Yellow
}
