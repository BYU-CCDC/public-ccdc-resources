#Requires -Version 5.1

# Install-Fibratus.ps1 - Installs the latest Fibratus with the ccdc_hunt filament, and leaves
# the Fibratus service running.

function Install-Fibratus {
    <#
    .SYNOPSIS
        Installs or upgrades Fibratus to the latest release, with the ccdc_hunt filament,
        and starts the Fibratus service.
    .DESCRIPTION
        1. Downloads the latest full Fibratus MSI from GitHub (rabbitstack/fibratus), checks it
           against the published SHA256 checksum and its Authenticode signature, and installs it
           silently. Skipped when that version is already installed.
        2. Copies the ccdc_hunt filament into <Fibratus>\Filaments, and its evidence/response
           helper and self-test into C:\ProgramData\ccdc-fibratus.
        3. Removes the 'Fibratus Event Stream' scheduled task left by the old installer, sets the
           Fibratus service to start automatically, and restarts it.
        4. Reports where the alerts go. Rule and hunt alerts are written to the Application event
           log (source Fibratus); a Splunk UF or NXLog set up by Install-Splunk / Install-NXLog
           already forwards that log, so nothing is added to their configuration.

        The service runs Fibratus's built-in rules. To hunt with the filament use
        Start-FibratusHunt; to read its evidence use Get-FibratusCase. Downloads from
        api.github.com and github.com (release assets).
    .PARAMETER State
        Existing run state to thread through (default: a fresh state for this run).
    .EXAMPLE
        Install-Fibratus
    #>
    [CmdletBinding()]
    param(
        [object]$State = $null
    )
    if (-not $State) { $State = Resolve-HardeningState -State $State }

    Invoke-HardeningOperation -State $State -OperationName 'Install Fibratus' -ProgressMessage 'Installing the latest Fibratus with the ccdc_hunt filament' -ScriptBlock {
        $dataDir = Join-Path $script:DataPath 'Fibratus\ccdc_hunt'
        foreach ($f in 'ccdc_hunt.py', 'ccdc_hunt_respond.ps1', 'test_ccdc_hunt.ps1') {
            if (-not (Test-Path -LiteralPath (Join-Path $dataDir $f) -PathType Leaf)) { throw "Module data file missing: $(Join-Path $dataDir $f)" }
        }

        # Downloads, verifies and installs the latest full MSI unless that version is installed.
        function Install-LatestMsi {
            [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
            $release = Invoke-RestMethod -Uri 'https://api.github.com/repos/rabbitstack/fibratus/releases/latest' `
                -Headers @{ 'User-Agent' = 'WindowsHardening' } -UseBasicParsing -ErrorAction Stop
            $version = $release.tag_name.TrimStart('v')
            $msiName = "fibratus-$version-amd64.msi"      # the full MSI; the -slim one cannot run filaments
            $msiUrl = ($release.assets | Where-Object name -eq $msiName).browser_download_url
            $shaUrl = ($release.assets | Where-Object name -eq "$msiName.sha256").browser_download_url
            if (-not $msiUrl -or -not $shaUrl) { throw "Release $($release.tag_name) has no $msiName with a .sha256 checksum." }

            $installed = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*' -ErrorAction SilentlyContinue |
                Where-Object { $_.DisplayName -eq 'Fibratus' } | Select-Object -First 1
            if ($installed.DisplayVersion -eq $version) {
                Write-Status -Level Skip "Fibratus $version (latest) is already installed" -State $State
                return
            }

            $work = Join-Path $env:TEMP "fibratus-$version-$([guid]::NewGuid().ToString('N').Substring(0, 8))"
            New-Item -ItemType Directory -Path $work -Force | Out-Null
            try {
                $msi = Join-Path $work $msiName
                if (-not (Get-FileFromUrl -Url $msiUrl -OutputPath $msi -State $State)) { throw "Could not download $msiName" }
                if (-not (Get-FileFromUrl -Url $shaUrl -OutputPath "$msi.sha256" -State $State)) { throw "Could not download $msiName.sha256" }
                $expected = ((Get-Content -LiteralPath "$msi.sha256" -Raw).Trim() -split '\s+')[0]
                if ((Get-FileHash -LiteralPath $msi -Algorithm SHA256).Hash -ne $expected) { throw "$msiName does not match its published SHA256" }
                $sig = Get-AuthenticodeSignature -LiteralPath $msi
                if ($sig.Status -ne 'Valid') { throw "$msiName signature is $($sig.Status), refusing to install" }
                Write-Status -Level Success "Verified $msiName (SHA256 and signature by $($sig.SignerCertificate.GetNameInfo('SimpleName', $false)))" -State $State

                Write-Status "Installing Fibratus $version$(if ($installed) { " (upgrading from $($installed.DisplayVersion))" })" -State $State
                $log = Join-Path $env:TEMP "fibratus-$version-msiexec.log"
                $p = Start-Process -FilePath msiexec.exe -ArgumentList @('/i', "`"$msi`"", '/qn', '/norestart', '/l*v', "`"$log`"") -Wait -PassThru
                if ($p.ExitCode -notin 0, 3010) { throw "msiexec exited with code $($p.ExitCode); see $log" }
                Write-Status -Level Success "Installed Fibratus $version$(if ($p.ExitCode -eq 3010) { ' (a reboot is pending)' })" -State $State
            } finally {
                Remove-Item -LiteralPath $work -Recurse -Force -ErrorAction SilentlyContinue
            }
        }

        # Runs fibratus.exe; returns its output, and $LASTEXITCODE is left set.
        function Invoke-FibratusCli {
            $ErrorActionPreference = 'Continue'   # native stderr must not become a terminating error
            & $exe @args 2>&1 | Out-String
        }

        # ---------------- 1. Fibratus ----------------
        Install-LatestMsi
        $svc = Get-CimInstance Win32_Service -Filter "Name='fibratus'"
        if (-not $svc -or $svc.PathName -notmatch '^"?([^"]*fibratus\.exe)') { throw 'The Fibratus service was not found after installation.' }
        $exe = $Matches[1]
        $root = Split-Path (Split-Path $exe -Parent) -Parent

        # ---------------- 2. Leftovers from older installers ----------------
        # The old Install-Fibratus ran `fibratus run` from this task, which cannot run beside the service.
        if (Get-ScheduledTask -TaskName 'Fibratus Event Stream' -ErrorAction SilentlyContinue) {
            Stop-ScheduledTask -TaskName 'Fibratus Event Stream' -ErrorAction SilentlyContinue
            Unregister-ScheduledTask -TaskName 'Fibratus Event Stream' -Confirm:$false
            Get-Process -Name fibratus -ErrorAction SilentlyContinue | Where-Object { $_.Id -ne $svc.ProcessId } | Stop-Process -Force
            Write-Status -Level Success "Removed the old 'Fibratus Event Stream' scheduled task" -State $State
        }

        # ---------------- 3. Filament, helper, self-test ----------------
        $filamentDir = Join-Path $root 'Filaments'
        $toolsDir = Join-Path $env:ProgramData 'ccdc-fibratus'   # ccdc_hunt.py expects the helper here
        New-Item -ItemType Directory -Path $filamentDir, $toolsDir -Force | Out-Null
        Copy-Item -LiteralPath (Join-Path $dataDir 'ccdc_hunt.py') -Destination $filamentDir -Force
        Copy-Item -LiteralPath (Join-Path $dataDir 'ccdc_hunt_respond.ps1'), (Join-Path $dataDir 'test_ccdc_hunt.ps1') -Destination $toolsDir -Force
        Write-Status -Level Success "Installed the ccdc_hunt filament to $filamentDir and its helper to $toolsDir" -State $State

        # ---------------- 4. Service ----------------
        Set-Service -Name fibratus -StartupType Automatic
        Restart-Service -Name fibratus -Force -ErrorAction Stop
        (Get-Service -Name fibratus).WaitForStatus('Running', [TimeSpan]::FromSeconds(60))
        Write-Status -Level Success 'Fibratus service is running (alerts in the Application event log)' -State $State
        if ((Invoke-FibratusCli list filaments) -notmatch 'ccdc_hunt') {
            Write-Status -Level Warning 'Fibratus does not list the ccdc_hunt filament; Start-FibratusHunt will not work.' -State $State
        }

        # ---------------- 5. Where the alerts go ----------------
        # Rule and hunt alerts are written to the Application log as source Fibratus. The team's
        # Splunk UF (Install-Splunk) and NXLog (Install-NXLog) setups already forward that log, so
        # this only reports; a second Application input would duplicate or filter the team's.
        $uf = Get-CimInstance Win32_Service -Filter "Name='SplunkForwarder'"
        if ($uf -and $uf.PathName -match '^"?(.+?)\\bin\\splunkd\.exe') {
            $splunk = Join-Path $Matches[1] 'bin\splunk.exe'
            function Get-SplunkInput([string]$Stanza) {
                $ErrorActionPreference = 'Continue'
                & $splunk btool inputs list $Stanza 2>&1 | Out-String
            }
            $conf = Get-SplunkInput 'WinEventLog://Application'
            if ($conf -match '(?m)^disabled\s*=\s*(0|false)\s*$') {
                # The Windows add-on sets the index on the parent [WinEventLog] stanza.
                $index = '*'
                foreach ($text in $conf, (Get-SplunkInput 'WinEventLog')) {
                    if ($text -match '(?m)^index\s*=\s*(\S+)\s*$' -and $Matches[1] -ne 'default') { $index = $Matches[1]; break }
                }
                Write-Status -Level Success "Splunk UF forwards the Application log, so Fibratus alerts reach Splunk. Search: index=$index SourceName=Fibratus" -State $State
            } else {
                Write-Status -Level Warning 'Splunk UF does not collect the Application log, so Fibratus alerts will not reach Splunk. Install-Splunk sets that up.' -State $State
            }
        }
        $nx = Get-CimInstance Win32_Service -Filter "Name='nxlog'"
        if ($nx) {
            $nxRoots = @(if ($nx.PathName -match '^"?(.+?)\\nxlog\.exe') { $Matches[1] }) + @(Join-Path $env:ProgramFiles 'nxlog')
            $nxConf = $nxRoots | ForEach-Object { Join-Path $_ 'conf\nxlog.conf' } | Where-Object { Test-Path -LiteralPath $_ } | Select-Object -First 1
            if ($nxConf -and (Get-Content -LiteralPath $nxConf -Raw) -match 'im_msvistalog') {
                Write-Status -Level Success 'NXLog forwards the Windows event logs, so Fibratus alerts reach Graylog. Search: SourceName:Fibratus' -State $State
            } else {
                Write-Status -Level Warning 'NXLog does not read the Windows event logs, so Fibratus alerts will not reach Graylog. Install-NXLog sets that up.' -State $State
            }
        }
        if (-not $uf -and -not $nx) {
            Write-Status 'No Splunk UF or NXLog on this box: Fibratus alerts stay in the Application log (source Fibratus).' -State $State
        }
    }
}
