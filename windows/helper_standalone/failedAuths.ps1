function Get-EventFields($event) {
    $xml = [xml]$event.ToXml()
    $fields = @{}
    foreach ($tag in $xml.Event.EventData.Data) { $fields[$tag.Name] = $tag.'#text' }
    $fields
}

Write-Host "`n`t[?] Parsing Security Log for Failed User Auths"
$secEvents = Get-WinEvent -FilterHashtable @{
        LogName = "Security"
        Id = 4625
    } -ErrorAction SilentlyContinue

Write-Host "`n`t`t[!] Searching for target failed Authentications (All Time)"
foreach($event in $secEvents | Where-Object Id -eq 4625){
    $failedAuth = Get-EventFields $event
    if ($failedAuth['LogonType'] -notin '2', '3', '8'){continue}

    $user = "$($failedAuth['TargetDomainName'])\$($failedAuth['TargetUserName'])"
    if($failedAuth['SubStatus'] -eq "0xc0000064") {
        Write-Host "`t`t   [-] Attempted logon of non-existent user $user at $($event.TimeCreated)" -ForegroundColor Yellow
        if ($failedAuth['IpAddress'] -and $failedAuth['IpAddress'] -ne '-') {
            Write-Host "`t`t`t  Source IP: $($failedAuth['IpAddress'])"
        }
    } elseif ($failedAuth['SubStatus'] -eq "0xc000006a") {
        Write-Host "`t`t   [-] Failed password attempt for user $user at $($event.TimeCreated)" -ForegroundColor Yellow
        if ($failedAuth['IpAddress'] -and $failedAuth['IpAddress'] -ne '-') {
            Write-Host "`t`t`t  Source IP: $($failedAuth['IpAddress'])"
        }
    }
}