#Requires -Version 5.1

# Write-Banner.ps1 - Section headers: Box (boxed title, always logged) or Inline (=== Title ===, logged only with -Log).

function Write-Banner {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true, Position = 0)]
        [string]$Title,

        [string[]]$Body,

        [ValidateSet('Box', 'Inline')]
        [string]$Style = 'Box',

        [ConsoleColor]$Color,

        [ValidateRange(10, 200)]
        [int]$Width = 40,

        [switch]$Log,

        [object]$State = $null
    )

    if ($Style -eq 'Inline') {
        $titleColor = if ($PSBoundParameters.ContainsKey('Color')) { $Color } else { 'Cyan' }
        Write-Host "`n=== $Title ===" -ForegroundColor $titleColor
        if ($Log) { Write-Status "=== $Title ===" -LogOnly -State $State }
        return
    }

    $titleColor = if ($PSBoundParameters.ContainsKey('Color')) { $Color } else { 'Green' }
    $border = '=' * $Width
    Write-Host "`n$border" -ForegroundColor Cyan
    Write-Host "  $Title" -ForegroundColor $titleColor
    foreach ($line in $Body) { Write-Host "  $line" -ForegroundColor White }
    Write-Host $border -ForegroundColor Cyan

    Write-Status "===== $Title =====" -LogOnly -State $State
    foreach ($line in $Body) { Write-Status $line -LogOnly -State $State }
}
