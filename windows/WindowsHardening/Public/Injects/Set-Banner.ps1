#Requires -Version 5.1

function Set-Banner {
    <#
    .SYNOPSIS
        Sets the local Windows sign-in legal notice.
    .PARAMETER Caption
        Title displayed above the notice.
    .PARAMETER BannerText
        Notice text. Defaults to the original organization's warning.
    .EXAMPLE
        Set-Banner
        Applies the default warning caption and notice text.
    .EXAMPLE
        Set-Banner -Caption 'AUTHORIZED ACCESS ONLY' -BannerText 'This system is monitored. Authorized users only.'
        Applies a custom caption and notice text.

        -or-

        Set-Banner
    #>
    [CmdletBinding(SupportsShouldProcess = $true)]
    param(
        [ValidateNotNullOrEmpty()]
        [string]$Caption = 'WARNING',

        [ValidateNotNullOrEmpty()]
        [string]$BannerText = @"
******** WARNING ********
This system is the property of a private organization and is for authorized use only. By accessing this system, users agree to comply with the company’s Acceptable Use Policy.

All activities on this system may be monitored, recorded, and disclosed to authorized personnel for security purposes. There is no expectation of privacy while using this system. 

Unauthorized or improper use may result in disciplinary action or legal penalties. By continuing to use this system you indicate your awareness of and consent to these terms and conditions of use.

**************************
"@
    )

    if (-not $PSCmdlet.ShouldProcess($env:COMPUTERNAME, 'Set the local sign-in banner')) { return }

    Invoke-HardeningOperation -OperationName 'Set login banner' -ScriptBlock {
        if (-not (Test-IsAdministrator)) { throw 'Run PowerShell as Administrator.' }
        $registryKey = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'
        New-ItemProperty -Path $registryKey -Name 'legalnoticecaption' -Value $Caption -PropertyType String -Force -ErrorAction Stop | Out-Null
        New-ItemProperty -Path $registryKey -Name 'legalnoticetext' -Value $BannerText -PropertyType String -Force -ErrorAction Stop | Out-Null
    }
}
