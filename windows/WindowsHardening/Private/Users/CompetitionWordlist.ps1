#Requires -Version 5.1

# CompetitionWordlist.ps1 - Wordlist loader (not exported) used by the password steps.

function Get-CompetitionWordlistData {
    param([object]$State = $null)
    if (-not $State) { $State = Resolve-HardeningState -State $State }
    $wordlistFile = Join-Path $script:DataPath 'wordlist.txt'
    if (-not (Test-Path $wordlistFile)) {
        $wordlistUrl = "$script:CcdcRepoUrl/wordlist.txt"
        Write-Status "Downloading wordlist from $wordlistUrl" -State $State
        if (-not (Get-FileFromUrl -Url $wordlistUrl -OutputPath $wordlistFile -State $State)) {
            throw "Failed to download wordlist from $wordlistUrl"
        }
    }
    return @(Get-Content $wordlistFile)
}
