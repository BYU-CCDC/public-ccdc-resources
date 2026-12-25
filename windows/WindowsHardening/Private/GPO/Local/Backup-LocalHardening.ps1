# Whole-state local hardening backup, taken once before anything changes. Internal helpers only.
# The folder holds a copy of the machine Registry.pol, the security template (secedit export), the netsh firewall
# export, and LocalState.json (the section list plus the live value of every
# registry target of the selected sections). Restore-LocalHardeningSection reads every section from this one copy.
# New-LocalHardeningBackup must be called OUTSIDE Invoke-HardeningOperation (which swallows exceptions).

function Get-LocalBackupRegistryRoot {
    param([string]$PolicyRoot)
    if ($PolicyRoot) { return $PolicyRoot }
    return (Join-Path $env:windir 'System32\GroupPolicy\Machine\Registry.pol')
}

function Get-LocalBackupRegistryValue {
    param([string]$Key, [string]$ValueName)
    $p = 'Registry::HKEY_LOCAL_MACHINE\' + $Key.Substring(5)
    try {
        $k = Get-Item -LiteralPath $p -ErrorAction Stop
        if ($k.GetValueNames() -notcontains $ValueName) { return [pscustomobject]@{ Exists = $false } }
        return [pscustomobject]@{ Exists = $true; Type = $k.GetValueKind($ValueName).ToString(); Data = $k.GetValue($ValueName, $null, [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames) }
    } catch [System.Management.Automation.ItemNotFoundException] { return [pscustomobject]@{ Exists = $false } }
    catch { throw "Could not read registry value '$Key\$ValueName': $($_.Exception.Message)" }
}

function Invoke-LocalBackupNative {
    param([string]$FilePath, [string[]]$ArgumentList)
    $out = @(& $FilePath @ArgumentList 2>&1)
    if ($LASTEXITCODE -ne 0) { throw "Backup command '$FilePath $($ArgumentList -join ' ')' failed with exit code ${LASTEXITCODE}: $($out -join ' ')" }
}

function New-LocalHardeningBackup {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]$Selection,
        [Parameter(Mandatory = $true)][string]$BackupRoot,
        [string]$PolicyRoot,
        [scriptblock]$RegistryReader,
        [scriptblock]$NativeRunner,
        [string]$Timestamp
    )
    if ($null -eq $Selection.Selected) { throw 'New-LocalHardeningBackup: -Selection must be a Select-LocalSection result.' }
    if (-not $RegistryReader) { $RegistryReader = { param($key, $name) Get-LocalBackupRegistryValue -Key $key -ValueName $name } }
    if (-not $NativeRunner) { $NativeRunner = { param($file, $arguments) Invoke-LocalBackupNative -FilePath $file -ArgumentList $arguments } }
    $stamp = if ($Timestamp) { $Timestamp } else { [datetime]::UtcNow.ToString('yyyyMMddTHHmmssfffZ') }
    $folder = Join-Path $BackupRoot "LocalHardening_$stamp"
    $suffix = 0
    while (Test-Path -LiteralPath $folder) { $suffix++; $folder = Join-Path $BackupRoot "LocalHardening_${stamp}_$suffix" }
    New-Item -Path $folder -ItemType Directory -Force -ErrorAction Stop | Out-Null
    try {
        # Registry.pol: a plain copy (an empty header when the machine has none yet, so restore can empty it again).
        $pol = Get-LocalBackupRegistryRoot -PolicyRoot $PolicyRoot
        $polCopy = Join-Path $folder 'Registry.pol'
        if (Test-Path -LiteralPath $pol -PathType Leaf) { Copy-Item -LiteralPath $pol -Destination $polCopy -ErrorAction Stop }
        else { [IO.File]::WriteAllBytes($polCopy, [byte[]](0x50, 0x52, 0x65, 0x67, 1, 0, 0, 0)) }
        # Security template: only when a selected entry lives in it.
        $selected = @($Selection.Selected)
        if (@($selected | ForEach-Object { @($_.Entries) } | Where-Object { $_.Channel -eq 'SecurityTemplate' }).Count -gt 0) {
            $inf = Join-Path $folder 'security.inf'
            & $NativeRunner 'secedit.exe' @('/export', '/cfg', $inf, '/areas', 'SECURITYPOLICY', 'USER_RIGHTS')
            if (-not (Test-Path -LiteralPath $inf -PathType Leaf) -or (Get-Item -LiteralPath $inf).Length -eq 0) { throw 'Security template export returned success but produced no file.' }
        }
        # Firewall: the whole-policy export.
        $wfw = Join-Path $folder 'firewall.wfw'
        & $NativeRunner 'netsh.exe' @('advfirewall', 'export', $wfw)
        if (-not (Test-Path -LiteralPath $wfw -PathType Leaf) -or (Get-Item -LiteralPath $wfw).Length -eq 0) { throw 'Firewall export returned success but produced no file.' }
        # Live values (what the machine actually has, independent of Registry.pol) for every target of the selected sections.
        $targets = @(foreach ($row in $selected) {
            foreach ($e in @($row.Entries)) {
                $live = if ($e.Channel -eq 'RegistryPolicy') { & $RegistryReader ([string]$e.Key) ([string]$e.ValueName) } else { $null }
                [pscustomobject]@{ SectionId = [string]$row.SectionId; EntryId = [string]$e.Id; Channel = [string]$e.Channel; Key = [string]$e.Key; ValueName = [string]$e.ValueName
                                   TemplateSection = [string]$e.TemplateSection; TemplateKey = [string]$e.TemplateKey; Live = $live }
            }
        })
        $state = [pscustomobject]@{ Sections = @($selected | ForEach-Object { [string]$_.SectionId }); Targets = @($targets) }
        $statePath = Join-Path $folder 'LocalState.json'
        ConvertTo-Json -InputObject $state -Depth 8 | Set-Content -LiteralPath $statePath -Encoding UTF8
        return [pscustomobject]@{ Path = $folder; CapturedAt = [datetime]::UtcNow; StatePath = $statePath }
    } catch { throw "Local hardening backup failed in '$folder': $($_.Exception.Message)" }
}
