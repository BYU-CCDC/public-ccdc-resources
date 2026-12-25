#Requires -Version 5.1

# Test-ConsoleInteractive.ps1 - True only when this session has a real interactive console.
#
# A prompt (Read-Host / Read-Choice) blocks forever when stdin is not a console: over remote
# SSH, WinRM, or a scheduled task there is nobody to answer, and the stall is silent (a
# December 2026 lab run stalled at the Splunk Read-Host prompt with flat CPU and no log
# output, because that run had no console). Gate every new prompt on this, not just on
# -NoPrompt. Fail closed: any doubt (unknown host, redirected input, [Console] unavailable)
# returns $false and the caller keeps today's defaults.

function Test-ConsoleInteractive {
    [CmdletBinding()]
    param()
    try {
        if ($Host.Name -ne "ConsoleHost") { return $false }
        if ([Console]::IsInputRedirected) { return $false }
        return $true
    } catch {
        return $false
    }
}
