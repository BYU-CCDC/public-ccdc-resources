#Requires -Version 5.1

function Start-HardeningRun {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][object]$State,
        [Parameter(Mandatory = $true)][string]$Title,
        [string]$LogPath,
        [string]$PrerequisiteFailurePrefix = 'Pre-flight checks failed'
    )

    if ($State.PSObject.Properties['RootStarted'] -and $State.RootStarted) { return }
    if (-not $State.PSObject.Properties['RootStarted']) { $State | Add-Member -MemberType NoteProperty -Name RootStarted -Value $false }
    if (-not $State.PSObject.Properties['ErrorCountAtStart']) { $State | Add-Member -MemberType NoteProperty -Name ErrorCountAtStart -Value 0 }

    $State.ErrorCountAtStart = $global:Error.Count
    Write-Banner $Title -State $State
    Initialize-System -Force -LogPath $LogPath -State $State

    if (-not $State.Context.OS) {
        Write-Status -Level Error 'Failed to detect operating system.' -State $State
        if ((Read-YesNo -Message 'The script may not function correctly. Continue anyway? (y/n) ' -State $State) -ne 'y') {
            throw 'OS detection failed. Script aborted by user.'
        }
    }

    try {
        Test-Prerequisites -State $State
    } catch {
        Write-Host ''
        Write-Status -Level Error "${PrerequisiteFailurePrefix}: $($_.Exception.Message)" -State $State
        Flush-HardeningLog -State $State
        throw "${PrerequisiteFailurePrefix}: $($_.Exception.Message)"
    }

    $State.RootStarted = $true
}
