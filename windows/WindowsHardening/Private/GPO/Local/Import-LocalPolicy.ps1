# Loud bulk import for the local hardening path (internal, not exported).
#
# One LGPO /t import (registry policy) and one LGPO /s import (security
# template) per nonempty selected channel, then one computer-policy refresh.
# Boundaries: Invoke-LgpoProcess is the only native process call. There is no
# per-entry fallback: the first failing channel throws (carrying complete
# stdout, stderr and exit status) and no later channel or refresh runs.
#
# Call this inside Invoke-HardeningOperation so the wrapper records the throw
# as a failed step; it is deliberately a function that throws, never one that
# returns a failure object, so a native failure cannot look like success.
# Capture (New-LocalHardeningBackup) and preflight must happen OUTSIDE the
# wrapper; they are required inputs here.

$script:LocalImportChannelOrder = @('RegistryPolicy', 'SecurityTemplate')

function New-LocalImportException {
    param([string]$Message, [object[]]$Results)
    $ex = New-Object System.InvalidOperationException($Message)
    $ex.Data['LocalImportResults'] = @($Results)
    return $ex
}

function Format-LocalImportNativeResult {
    param([string]$Label, $Result)
    return "$Label exit code $($Result.ExitCode). StdOut: [$($Result.StdOut)] StdErr: [$($Result.StdErr)]"
}

function Assert-LocalImportCapture {
    param($Capture, $Selection)
    if ($null -eq $Capture) { throw 'Import-LocalPolicy: a capture token from New-LocalHardeningBackup is mandatory.' }
    foreach ($name in 'Path', 'StatePath') {
        if (-not $Capture.PSObject.Properties[$name] -or -not [string]$Capture.$name) { throw "Import-LocalPolicy: capture token is missing '$name'." }
    }
    if (-not (Test-Path -LiteralPath $Capture.Path -PathType Container)) { throw "Import-LocalPolicy: capture folder '$($Capture.Path)' does not exist." }
    foreach ($name in 'StatePath') {
        if (-not (Test-Path -LiteralPath $Capture.$name -PathType Leaf)) { throw "Import-LocalPolicy: capture artifact '$($Capture.$name)' does not exist." }
    }
    $state = Get-Content -LiteralPath $Capture.StatePath -Raw | ConvertFrom-Json
    $captured = @($state.Sections | ForEach-Object { [string]$_ })
    foreach ($item in @($Selection.Selected)) {
        if ($captured -cnotcontains [string]$item.SectionId) { throw "Import-LocalPolicy: section '$($item.SectionId)' is not covered by the capture token." }
    }
}

function Invoke-LocalImportNative {
    # Runs one native command and always returns a complete record. A runner
    # that throws or returns no integer exit code is a failure, never a pass.
    param([string]$Label, [string]$ExecutablePath, [string[]]$ArgumentList)
    try { $raw = Invoke-LgpoProcess -ExecutablePath $ExecutablePath -ArgumentList $ArgumentList }
    catch { return [pscustomobject]@{ Label=$Label; Status='Failed'; ExitCode=$null; StdOut=''; StdErr=[string]$_.Exception.Message; Arguments=@($ArgumentList) } }
    if ($null -eq $raw -or $null -eq $raw.ExitCode -or $raw.ExitCode -isnot [int]) {
        return [pscustomobject]@{ Label=$Label; Status='Failed'; ExitCode=$null; StdOut=[string]$raw.StdOut; StdErr="$Label returned no native exit code. $([string]$raw.StdErr)"; Arguments=@($ArgumentList) }
    }
    $status = if ($raw.ExitCode -eq 0) { 'Succeeded' } else { 'Failed' }
    return [pscustomobject]@{ Label=$Label; Status=$status; ExitCode=[int]$raw.ExitCode; StdOut=[string]$raw.StdOut; StdErr=[string]$raw.StdErr; Arguments=@($ArgumentList) }
}

function Get-LocalImportGpupdatePath {
    if ($env:windir) { return (Join-Path $env:windir 'System32\gpupdate.exe') }
    return 'gpupdate.exe'
}

function Import-LocalPolicy {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]$Selection,
        [Parameter(Mandatory = $true)]$Capture,
        [Parameter(Mandatory = $true)][string]$LgpoPath,
        [string[]]$Channel = @('RegistryPolicy', 'SecurityTemplate'),
        [string]$WorkRoot,
        [string]$GpupdatePath
    )

    if ($null -eq $Selection -or $null -eq $Selection.Selected) { throw 'Import-LocalPolicy: -Selection must be a Select-LocalSection result.' }
    foreach ($c in $Channel) {
        if ($c -ceq 'AuditPolicy') { throw 'Import-LocalPolicy: the AuditPolicy channel is held and cannot be imported.' }
        if ($c -cnotin $script:LocalImportChannelOrder) { throw "Import-LocalPolicy: unsupported channel '$c'." }
    }
    Assert-LocalImportCapture -Capture $Capture -Selection $Selection
    if (-not (Test-Path -LiteralPath $LgpoPath -PathType Leaf)) { throw "Import-LocalPolicy: LGPO executable '$LgpoPath' does not exist." }

    # Build every payload before touching the machine so an assembly or render
    # error cannot leave a half-applied run. The catalog is rendered in memory on this host.
    $plan = @()
    foreach ($ch in $script:LocalImportChannelOrder) {
        if ($Channel -cnotcontains $ch) { $plan += [pscustomobject]@{ Channel=$ch; Bytes=$null; Reason='NotRequested' }; continue }
        $text = if ($ch -ceq 'RegistryPolicy') { ConvertTo-LgpoRegistryText -Selection $Selection } else { ConvertTo-LgpoSecurityTemplateText -Selection $Selection }
        $bytes = if ([string]$text -eq '') { $null } else { [byte[]](ConvertTo-LocalPolicyPayloadBytes -Text ([string]$text) -Format $(if ($ch -ceq 'RegistryPolicy') { 'Registry' } else { 'SecurityTemplate' })) }
        $plan += [pscustomobject]@{ Channel=$ch; Bytes=$bytes; Reason=$(if ($null -eq $bytes) { 'NoEntries' } else { $null }) }
    }

    if (-not $WorkRoot) { $WorkRoot = [IO.Path]::GetTempPath() }
    $work = Join-Path $WorkRoot ('local-import-' + [guid]::NewGuid().ToString('N'))
    $results = New-Object System.Collections.Generic.List[object]
    $imported = 0
    $keepWork = $false
    try {
        New-Item -ItemType Directory -Path $work -ErrorAction Stop | Out-Null
        foreach ($p in $plan) {
            if ($p.Reason) {
                $results.Add([pscustomobject]@{ Label=$p.Channel; Channel=$p.Channel; Status='Skipped'; Reason=$p.Reason; ExitCode=$null; StdOut=''; StdErr=''; Arguments=@(); PayloadPath=$null })
                continue
            }
            if ($p.Channel -ceq 'RegistryPolicy') {
                $payload = Join-Path $work 'registry.txt'; $flag = '/t'
            } else {
                $payload = Join-Path $work 'security.inf'; $flag = '/s'
            }
            [IO.File]::WriteAllBytes($payload, [byte[]]$p.Bytes)
            $r = Invoke-LocalImportNative -Label "LGPO $flag ($($p.Channel))" -ExecutablePath $LgpoPath -ArgumentList @($flag, $payload)
            $r | Add-Member -NotePropertyName Channel -NotePropertyValue $p.Channel
            $r | Add-Member -NotePropertyName Reason -NotePropertyValue $null
            $r | Add-Member -NotePropertyName PayloadPath -NotePropertyValue $payload
            $results.Add($r)
            if ($r.Status -ne 'Succeeded') {
                $keepWork = $true
                $note = if ($imported -gt 0) { " Earlier channel(s) were already imported (partial state); backup is at '$($Capture.Path)'. No later channel and no policy refresh ran." } else { ' No later channel and no policy refresh ran.' }
                throw (New-LocalImportException -Message ("Bulk import failed: " + (Format-LocalImportNativeResult -Label $r.Label -Result $r) + " Payload kept at '$payload'.$note") -Results $results.ToArray())
            }
            $imported++
        }
        if ($imported -eq 0) {
            return [pscustomobject]@{ Imported=0; Refreshed=$false; Results=$results.ToArray(); CapturePath=[string]$Capture.Path }
        }
        if (-not $GpupdatePath) { $GpupdatePath = Get-LocalImportGpupdatePath }
        # Computer policy only; never /boot, /logoff or /force, and no service restarts.
        $refresh = Invoke-LocalImportNative -Label 'gpupdate /target:computer' -ExecutablePath $GpupdatePath -ArgumentList @('/target:computer')
        $refresh | Add-Member -NotePropertyName Channel -NotePropertyValue 'Refresh'
        $refresh | Add-Member -NotePropertyName Reason -NotePropertyValue $null
        $refresh | Add-Member -NotePropertyName PayloadPath -NotePropertyValue $null
        $results.Add($refresh)
        if ($refresh.Status -ne 'Succeeded') {
            $keepWork = $true
            throw (New-LocalImportException -Message ("Policy imports succeeded but refresh failed: " + (Format-LocalImportNativeResult -Label $refresh.Label -Result $refresh) + " Payloads kept at '$work'.") -Results $results.ToArray())
        }
        return [pscustomobject]@{ Imported=$imported; Refreshed=$true; Results=$results.ToArray(); CapturePath=[string]$Capture.Path }
    } finally {
        if (-not $keepWork -and (Test-Path -LiteralPath $work)) { Remove-Item -LiteralPath $work -Recurse -Force -ErrorAction SilentlyContinue }
    }
}
