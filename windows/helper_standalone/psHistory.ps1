# Grabs each local user's PowerShell Console History

Write-Output "Searching for PowerShell script histories. Search time is $(Get-Date -Format t)"

$accounts = $(Get-ChildItem -Path "$env:SystemDrive\Users" -Directory)

foreach($account in $accounts){
    $fullPath = "$env:SystemDrive\Users\$account\AppData\Roaming\Microsoft\Windows\PowerShell\PSReadLine\ConsoleHost_history.txt"
	if(Test-Path -Path $fullPath -PathType Leaf){
        $lineCount = $(Get-Content -Path $fullPath | Measure-Object -Line).Lines

		Write-Output "`t[!] PowerShell History found for account $account"
		Write-Output "`t`t[-] Last logged PS command for $account was at $((Get-Item $fullPath).LastWriteTime)"
        if ($lineCount -gt 25){
            Write-Output "`t\t[-] Powershell history for $account exceededs 25 lines. Only displaying most recent lines:`n"
            Get-Content -Path $fullPath -Tail 25 | ForEach-Object { Write-Host $_ -ForegroundColor Yellow}
        } else{
		    Get-Content -Path $fullPath | ForEach-Object { Write-Host $_ -ForegroundColor Yellow}
        }
	}else{
		Write-Output "`t[-] No PowerShell History found for account $account `n"
	}
}