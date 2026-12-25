#Requires -Version 5.1

# Write-Status.ps1 - The one way the module reports what happened: a colored screen line
# plus the matching log line.

function Write-Status {
    # Screen: "  [<Tag or LEVEL>] <Message>" coloured by level. Log: the same message (or -LogMessage), queued for Flush-HardeningLog.
    # -LogOnly skips the screen, -NoLog skips the log, -Tag replaces the level label.
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true, Position = 0)]
        [AllowEmptyString()]
        [string]$Message,

        [ValidateSet('Info', 'Success', 'Warning', 'Error', 'Skip')]
        [string]$Level = 'Info',

        [string]$Tag,

        [switch]$LogOnly,

        [switch]$NoLog,

        [string]$LogMessage,

        [object]$State = $null
    )

    if (-not $LogOnly) {
        $color = switch ($Level) {
            'Success' { 'Green' }
            'Warning' { 'Yellow' }
            'Error'   { 'Red' }
            'Skip'    { 'DarkGray' }
            default   { 'White' }
        }
        $label = if ($Tag) { $Tag } else { $Level.ToUpper() }
        Write-Host "  [$label] $Message" -ForegroundColor $color
    }

    if (-not $NoLog) {
        $text = if ($PSBoundParameters.ContainsKey('LogMessage')) { $LogMessage } else { $Message }
        if ($Tag) { $text = "[$Tag] $text" }
        if ($State -and $State.LogFile) {
            $State.LogEvents.Enqueue([pscustomobject]@{
                Timestamp = [datetime]::UtcNow
                Level = $Level
                Message = $text
            })
        }
    }
}
