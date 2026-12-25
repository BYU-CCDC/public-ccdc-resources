#Requires -Version 5.1

# Initialize-Context.ps1 - Hardening context: data files.

# -- Module constants ---------------------------------------------------------

# Missing Data files are pulled from the product repo's Data folder (base URL: Data/Distribution.psd1).
# No trailing slash: callers append "/<file>".
$script:CcdcRepoUrl = "$script:CcdcBaseUrl/WindowsHardening/Data"
$script:RequiredFiles = @('wordlist.txt')

function Initialize-Context {
    [CmdletBinding()]
    param([object]$State = $null)

    if (-not $State) { $State = Resolve-HardeningState -State $State }

    Invoke-HardeningOperation -State $State -OperationName "Initialize Context" -ScriptBlock {
        # Data files ship in the module's Data folder; download only if one is missing
        if (-not (Test-Path $script:DataPath)) {
            New-Item -Path $script:DataPath -ItemType Directory -Force | Out-Null
        }
        foreach ($file in $script:RequiredFiles) {
            $filename = $(Split-Path -Path $file -Leaf)
            $target = Join-Path $script:DataPath $filename
            if (-not (Test-Path $target)) {
                Write-Status "Downloading $filename (missing from Data\)" -State $State
                try {
                    [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
                    Invoke-WebRequest -Uri "$script:CcdcRepoUrl/$file" -OutFile $target
                    Write-Status -Level Success "Downloaded $filename" -LogOnly -State $State
                } catch {
                    # Non-fatal: each consumer checks for its own file.
                    Write-Status -Level Warning "Failed to download $filename : $($_.Exception.Message)" -State $State
                }
            } else {
                Write-Verbose "File already exists: $filename"
            }
        }
    }
}
