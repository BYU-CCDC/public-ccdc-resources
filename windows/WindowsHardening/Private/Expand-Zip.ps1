#Requires -Version 5.1

# Extracts a zip into a fresh folder. Faster than Expand-Archive on Windows PowerShell 5.1.
# ZipFile cannot overwrite, so an existing Destination is removed first: never point it at a shared folder.
# Works for any file extension (Expand-Archive on 5.1 refuses names that do not end in .zip).
function Expand-Zip {
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)][string]$Path, [Parameter(Mandatory = $true)][string]$Destination)
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    $Path = $PSCmdlet.GetUnresolvedProviderPathFromPSPath($Path); $Destination = $PSCmdlet.GetUnresolvedProviderPathFromPSPath($Destination)
    if (Test-Path -LiteralPath $Destination) { Remove-Item -LiteralPath $Destination -Recurse -Force -ErrorAction Stop }
    [IO.Compression.ZipFile]::ExtractToDirectory($Path, $Destination)
}
