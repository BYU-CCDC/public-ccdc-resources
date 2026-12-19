# Looks for modifed or new files within target directories
$cutoff = (Get-Date).AddMinutes(-120)
$excludeExt = @('.backup', '.catalogItem', '.checkpoint', '.evtx', '.etl', '.log', '.nvph', '.tmp' )
$paths = "$env:SystemDrive\Users\Public", "$env:SystemDrive\Users\Administrator", "$env:SystemDrive\inetpub\"

# Gets files modified within cutoff 
Write-Host "`t[-] Searching for recently modifed files in target directories..." -ForegroundColor Yellow
foreach ($path in $paths){
    Get-ChildItem -Path $path -File -Recurse -ErrorAction SilentlyContinue |
        Where-Object { $_.LastWriteTime -ge $cutoff -and $_.Extension -notin $excludeExt} |
        Select-Object FullName, LastWriteTime, Length |
        Sort-Object LastWriteTime -Descending |
        fl * |
        Out-Host 
}

# Finds new files created within cutoff
Write-Host "`t[-] Searching for recently created files in target directories..." -ForegroundColor Yellow
foreach ($path in $paths){
    Get-ChildItem -Path $path -File -Recurse -ErrorAction SilentlyContinue |
        Where-Object { $_.CreationTime -ge $cutoff -and $_.Extension -notin $excludeExt} |
        Select-Object FullName, CreationTime, Length |
        Sort-Object CreationTime -Descending |
        fl * |
        Out-Host
}