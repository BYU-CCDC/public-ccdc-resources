function Invoke-Autoruns {
    <#
    .SYNOPSIS
        Creates and compares timestamped snapshots of Windows persistence
        entries using Microsoft Sysinternals Autoruns.

    .DESCRIPTION
        Invoke-Autoruns uses Autorunsc to collect information about common
        Windows persistence locations and identify changes over time.

        Baseline mode creates a timestamped CSV snapshot with an associated
        SHA-256 integrity file. Existing baselines are preserved.

        Compare mode collects a new snapshot and compares it against a
        selected baseline. Changes are classified as Added, Removed,
        Modified, or Ambiguous. Unchanged entries are summarized numerically.

        List mode displays available baselines without initiating a scan.

        The function validates the Autorunsc executable, baseline storage
        permissions, file integrity, CSV structure, and snapshot completeness
        thresholds before performing the applicable operations.

    .PARAMETER Mode
        Specifies the operation to perform.

        Baseline
            Creates and verifies a new timestamped baseline.

        Compare
            Compares the current system against an existing baseline.

        List
            Displays available timestamped baselines.

    .PARAMETER BaselineDirectory
        Specifies the directory used to store and retrieve baselines.

        Storage must reside on a fixed local NTFS drive and satisfy the
        required ownership and access control restrictions.

        Defaults to C:\ProgramData\Autoruns on a standard installation.

    .PARAMETER SysinternalsPath
        Specifies the directory containing autorunsc64.exe.

        Defaults to the Sysinternals directory under Program Files.

        The executable must have a valid Microsoft Corporation signature.

    .PARAMETER BaselineTimestamp
        Specifies the timestamp of an existing baseline to compare against.

        Expected format is yyyyMMdd_HHmmss.

        When omitted, Compare mode prompts the operator to select an
        available baseline.

    .PARAMETER Force
        Authorizes creation of an additional timestamped baseline when
        existing baselines are present.

        Existing baselines remain intact. This switch does not bypass
        integrity, permission, or snapshot completeness safeguards.

        Supported only in Baseline mode.

    .PARAMETER AsObject
        Returns a structured PowerShell object containing comparison
        results instead of displaying the standard console report.

        Supported only in Compare mode.

    .PARAMETER AllowIncompleteBaseline
        Authorizes saving a baseline that falls outside the configured
        snapshot completeness thresholds.

        Use only after investigating the reason for the reduced record
        count. Integrity and structural validation remain enforced.

        Supported only in Baseline mode.

    .PARAMETER MinimumRecordCount
        Specifies the minimum expected number of Autoruns records.

        The default is 100.

        Baseline mode rejects snapshots below this threshold unless
        AllowIncompleteBaseline is explicitly specified.

        Compare mode displays a warning and continues processing.

    .PARAMETER DropThresholdPercent
        Specifies the percentage reduction in record count that triggers
        a snapshot completeness safeguard.

        The default is 25 percent. Valid values range from 1 through 100.

        Compare mode uses the selected baseline as its reference.
        Subsequent baseline creation uses the most recent existing
        baseline as its reference.

    .EXAMPLE
        Invoke-Autoruns -Mode Compare

        Prompts the operator to select a baseline and displays detected
        changes alongside a numerical summary.

    .EXAMPLE
        Invoke-Autoruns -Mode Baseline

        Creates an initial timestamped baseline using the default
        Sysinternals and baseline storage directories.

    .EXAMPLE
        Invoke-Autoruns -Mode Baseline -Force

        Creates an additional timestamped baseline while preserving
        previously saved baselines.

    .EXAMPLE
        Invoke-Autoruns -Mode List

        Displays available baseline timestamps, filenames, and sizes.

    .EXAMPLE
        Invoke-Autoruns -Mode Compare -BaselineTimestamp '20261219_131820'

        Compares the current system against a specific baseline without
        prompting for interactive selection.

    .EXAMPLE
        Invoke-Autoruns -Mode Baseline -SysinternalsPath 'C:\Tools\Sysinternals'

        Creates a baseline using a custom Sysinternals installation path.

    .EXAMPLE
        $Result = Invoke-Autoruns -Mode Compare -AsObject
        $Result.Summary
        $Result.Changes
        $Result.PotentiallyIncomplete

        Stores comparison results for filtering, automation, or further
        investigation.

    .EXAMPLE
        Invoke-Autoruns -Mode Compare -Verbose

        Displays detailed execution and validation information throughout
        the comparison process.

    .INPUTS
        None.

        This function does not accept pipeline input.

    .OUTPUTS
        System.Management.Automation.PSCustomObject

        Compare mode with AsObject returns structured comparison results,
        including baseline and current record counts, change summaries,
        individual changes, and snapshot completeness warnings.

        List mode returns baseline metadata objects.

        Baseline mode and standard Compare mode display console messages
        and reports.

    .NOTES
        Author: Savannah Darling (aceofspades)
        Project: CCDC Sysinternals Autoruns
        Developed: December 2026

        Requirements
            Windows PowerShell 5.1
            Elevated administrative privileges
            Microsoft Sysinternals autorunsc64.exe
            Fixed local NTFS baseline storage

        Security considerations
            Baseline integrity verification depends on the protection
            of both the CSV and its corresponding SHA-256 file.

            An attacker with sufficient privileges may be able to modify
            both files.

            Persistence present during initial baseline creation may
            remain undetected during subsequent comparisons.

            Snapshot completeness thresholds are heuristic safeguards
            and cannot guarantee complete collection.

            Detected changes require investigation to determine whether
            they represent legitimate activity or malicious persistence.

        Tested on Windows Server 2019.

    .LINK
        https://learn.microsoft.com/en-us/sysinternals/downloads/autoruns
    #>

    [CmdletBinding()]
    param (
        [Parameter(Mandatory = $true)]
        [ValidateSet('Baseline', 'Compare', 'List')]
        [string]$Mode,

        [string]$BaselineDirectory = (
            Join-Path $env:ProgramData 'Autoruns'
        ),

        [string]$SysinternalsPath = (
            Join-Path $env:ProgramFiles 'Sysinternals'
        ),

        [string]$BaselineTimestamp,

        [switch]$Force,

        [switch]$AsObject,

        [switch]$AllowIncompleteBaseline,

        [ValidateRange(1, 2147483647)]
        [int]$MinimumRecordCount = 100,

        [ValidateRange(1, 100)]
        [int]$DropThresholdPercent = 25
    )

    # Internal helper functions

    function Resolve-AutorunsPath {
        param (
            [Parameter(Mandatory = $true)]
            [string]$Directory
        )

        $Path = Join-Path $Directory 'autorunsc64.exe'

        if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) {
            throw "Autorunsc not found at '$Path'."
        }

        $Signature = Get-AuthenticodeSignature -LiteralPath $Path

        if ($Signature.Status -ne 'Valid') {
            throw "Autorunsc signature validation failed."
        }

        if ($Signature.SignerCertificate.Subject -notmatch '(?:^|,\s*)O=Microsoft Corporation(?:,|$)') {
            throw "Autorunsc is not signed by Microsoft Corporation."
        }

        return $Path
    }

        function Test-AutorunsAdminGrant {
        param (
            [Parameter(Mandatory = $true)]
            [System.Security.Principal.SecurityIdentifier]$Sid
        )

        # Verify the current user's elevated administrator membership

        $Caller = [System.Security.Principal.WindowsIdentity]::GetCurrent()

        try {
            if ($Caller.User.Value -eq $Sid.Value) {
                $Principal = [System.Security.Principal.WindowsPrincipal]::new(
                    $Caller
                )

                return $Principal.IsInRole(
                    [System.Security.Principal.WindowsBuiltInRole]::Administrator
                )
            }
        }
        finally {
            $Caller.Dispose()
        }

        # Verify other individual administrators through group membership

        try {
            $Members = Microsoft.PowerShell.LocalAccounts\Get-LocalGroupMember `
                -SID 'S-1-5-32-544' `
                -ErrorAction Stop

            foreach ($Member in $Members) {
                if (
                    $Member.ObjectClass -eq 'User' -and
                    $Member.SID.Value -eq $Sid.Value
                ) {
                    return $true
                }
            }
        }
        catch {
            throw "Cannot verify administrator membership for SID '$Sid'. $($_.Exception.Message)"
        }

        return $false
    }

    function Initialize-AutorunsStorage {
        param (
            [Parameter(Mandatory = $true)]
            [string]$Path,

            [switch]$AllowCreate
        )

        $Directory = [System.IO.Path]::GetFullPath($Path)
        $Root = [System.IO.Path]::GetPathRoot($Directory)

        if ($Directory -ne $Root) {
            $Directory = $Directory.TrimEnd('\')
        }

        # Validate storage filesystem

        if ($Root -notmatch '^[A-Za-z]:\\$') {
            throw "Baseline storage must use a local drive."
        }

        $Drive = [System.IO.DriveInfo]::new($Root)

        if ($Drive.DriveType -ne [System.IO.DriveType]::Fixed) {
            throw "Baseline storage must use a fixed local drive."
        }

        if ($Drive.DriveFormat -ne 'NTFS') {
            throw "Baseline storage must use an NTFS filesystem."
        }

        if ($Directory -eq $Root) {
            throw "Baseline storage must use a dedicated directory."
        }

        # Define trusted identities

        $AllowedSIDs = @(
            'S-1-5-32-544' # Administrators
            'S-1-5-18'    # SYSTEM
        )

        $AllowedParentSIDs = $AllowedSIDs + @(
            'S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464' # TrustedInstaller
        )

        $DangerousRights = (
            [System.Security.AccessControl.FileSystemRights]::Delete -bor
            [System.Security.AccessControl.FileSystemRights]::DeleteSubdirectoriesAndFiles -bor
            [System.Security.AccessControl.FileSystemRights]::ChangePermissions -bor
            [System.Security.AccessControl.FileSystemRights]::TakeOwnership
        )

        # Inspect existing directories for reparse points

        $CurrentPath = $Directory

        while ($CurrentPath) {
            if (Test-Path -LiteralPath $CurrentPath) {
                $Item = Get-Item -LiteralPath $CurrentPath -Force -ErrorAction Stop

                if ($Item.Attributes -band [System.IO.FileAttributes]::ReparsePoint) {
                    throw "Reparse point detected: '$CurrentPath'."
                }

                if (-not $Item.PSIsContainer) {
                    throw "Expected a directory at '$CurrentPath'."
                }
            }

            $CurrentPath = Split-Path -Path $CurrentPath -Parent
        }

        # Validate existing parent directories

        $CurrentPath = Split-Path -Path $Directory -Parent

        while ($CurrentPath) {
            if (Test-Path -LiteralPath $CurrentPath -PathType Container) {
                $Acl = Get-Acl -LiteralPath $CurrentPath -ErrorAction Stop

                $OwnerSID = $Acl.GetOwner(
                    [System.Security.Principal.SecurityIdentifier]
                ).Value

                if ($OwnerSID -notin $AllowedParentSIDs) {
                    throw "Untrusted parent directory owner at '$CurrentPath'. SID: $OwnerSID."
                }

                $Rules = $Acl.GetAccessRules(
                    $true,
                    $true,
                    [System.Security.Principal.SecurityIdentifier]
                )

                foreach ($Rule in $Rules) {
                    if ($Rule.AccessControlType -ne 'Allow') {
                        continue
                    }

                    if ($Rule.PropagationFlags -band
                        [System.Security.AccessControl.PropagationFlags]::InheritOnly) {
                        continue
                    }

                    if ($Rule.IdentityReference.Value -in $AllowedParentSIDs) {
                        continue
                    }

                    if ($Rule.FileSystemRights -band $DangerousRights) {
                        throw "Potentially unsafe parent directory permissions at '$CurrentPath'. SID: $($Rule.IdentityReference.Value). Rights: $($Rule.FileSystemRights)."
                    }
                }
            }

            $CurrentPath = Split-Path -Path $CurrentPath -Parent
        }

        # Identify directories requiring strict validation

        $DirectoriesToValidate = @($Directory)
        $MissingDirectories = @()

        # Create missing directories with restrictive permissions

        if (-not (Test-Path -LiteralPath $Directory -ErrorAction Stop)) {
            if (-not $AllowCreate) {
                throw "Baseline directory does not exist: '$Directory'."
            }
            $Security = [System.Security.AccessControl.DirectorySecurity]::new()

            $Security.SetAccessRuleProtection($true, $false)

            $AdminSID = [System.Security.Principal.SecurityIdentifier]::new(
                'S-1-5-32-544'
            )

            $Security.SetOwner($AdminSID)

            foreach ($SID in $AllowedSIDs) {
                $Identity = [System.Security.Principal.SecurityIdentifier]::new($SID)

                $Rule = [System.Security.AccessControl.FileSystemAccessRule]::new(
                    $Identity,
                    [System.Security.AccessControl.FileSystemRights]::FullControl,
                    (
                        [System.Security.AccessControl.InheritanceFlags]::ContainerInherit -bor
                        [System.Security.AccessControl.InheritanceFlags]::ObjectInherit
                    ),
                    [System.Security.AccessControl.PropagationFlags]::None,
                    [System.Security.AccessControl.AccessControlType]::Allow
                )

                $Security.AddAccessRule($Rule)
            }

            $CurrentPath = $Directory

            while (-not (Test-Path -LiteralPath $CurrentPath)) {
                $MissingDirectories = @($CurrentPath) + $MissingDirectories
                $CurrentPath = Split-Path -Path $CurrentPath -Parent
            }

            $DirectoriesToValidate = $MissingDirectories
        }

        # Create and validate storage directories in order

        foreach ($ValidationPath in $DirectoriesToValidate) {
            if ($ValidationPath -in $MissingDirectories) {
                [System.IO.Directory]::CreateDirectory(
                    $ValidationPath,
                    $Security
                ) | Out-Null

                Write-Verbose "Prepared baseline storage directory: $ValidationPath"
            }

            $Item = Get-Item -LiteralPath $ValidationPath -Force -ErrorAction Stop

            if (-not $Item.PSIsContainer) {
                throw "Expected a directory at '$ValidationPath'."
            }

            if ($Item.Attributes -band [System.IO.FileAttributes]::ReparsePoint) {
                throw "Reparse point detected: '$ValidationPath'."
            }

            # Validate directory ownership

            $Acl = Get-Acl -LiteralPath $ValidationPath -ErrorAction Stop

            $OwnerSID = $Acl.GetOwner(
                [System.Security.Principal.SecurityIdentifier]
            ).Value

            if ($OwnerSID -notin $AllowedSIDs) {
                throw "Untrusted baseline directory owner at '$ValidationPath'. SID: $OwnerSID."
            }

            # Validate permission inheritance

            if (-not $Acl.AreAccessRulesProtected) {
                throw "Baseline directory must have permission inheritance disabled: '$ValidationPath'."
            }

            # Validate directory access rules

            $Rules = $Acl.GetAccessRules(
                $true,
                $true,
                [System.Security.Principal.SecurityIdentifier]
            )

            foreach ($Rule in $Rules) {
                if ($Rule.AccessControlType -eq 'Deny') {
                    throw "Unexpected Deny rule at '$ValidationPath'. SID: $($Rule.IdentityReference.Value)."
                }

                if (
                    $Rule.IdentityReference.Value -notin $AllowedSIDs -and
                    -not (Test-AutorunsAdminGrant -Sid $Rule.IdentityReference)
                ) {
                    throw "Unauthorized baseline directory access at '$ValidationPath'. SID: $($Rule.IdentityReference.Value)."
                }
            }

            # Verify required Full Control permissions

            $RequiredInheritance = (
                [System.Security.AccessControl.InheritanceFlags]::ContainerInherit -bor
                [System.Security.AccessControl.InheritanceFlags]::ObjectInherit
            )

            foreach ($SID in $AllowedSIDs) {
                $FullControl = $Rules | Where-Object {
                    $_.IdentityReference.Value -eq $SID -and
                    $_.AccessControlType -eq 'Allow' -and
                    $_.PropagationFlags -eq
                        [System.Security.AccessControl.PropagationFlags]::None -and
                    ($_.InheritanceFlags -band $RequiredInheritance) -eq
                        $RequiredInheritance -and
                    ($_.FileSystemRights -band
                        [System.Security.AccessControl.FileSystemRights]::FullControl) -eq
                        [System.Security.AccessControl.FileSystemRights]::FullControl
                }

                if (-not $FullControl) {
                    throw "Required inheritable Full Control permission missing at '$ValidationPath'. SID: $SID."
                }
            }

            Write-Verbose "Validated baseline storage directory: $ValidationPath"
        }
    }

    function Assert-SecureAutorunsFile {
        param (
            [Parameter(Mandatory = $true)]
            [string]$Path
        )

        # Retrieve existing file

        $Item = Get-Item -LiteralPath $Path -Force -ErrorAction Stop

        # Verify file type

        if ($Item -isnot [System.IO.FileInfo]) {
            throw "Expected a file at '$Path'."
        }

        # Reject reparse points

        if ($Item.Attributes -band [System.IO.FileAttributes]::ReparsePoint) {
            throw "Reparse point detected: '$Path'."
        }

        # Define trusted identities

        $AllowedSIDs = @(
            'S-1-5-32-544' # Administrators
            'S-1-5-18'    # SYSTEM
        )

        # Validate file ownership

        $Acl = Get-Acl -LiteralPath $Path -ErrorAction Stop

        $OwnerSID = $Acl.GetOwner(
            [System.Security.Principal.SecurityIdentifier]
        ).Value

        if ($OwnerSID -notin $AllowedSIDs) {
            throw "Untrusted file owner at '$Path'. SID: $OwnerSID."
        }

        # Validate file access rules

        $Rules = $Acl.GetAccessRules(
            $true,
            $true,
            [System.Security.Principal.SecurityIdentifier]
        )

        foreach ($Rule in $Rules) {
            if ($Rule.AccessControlType -eq 'Deny') {
                throw "Unexpected Deny rule at '$Path'. SID: $($Rule.IdentityReference.Value)."
            }
            if (
                $Rule.IdentityReference.Value -notin $AllowedSIDs -and
                -not (Test-AutorunsAdminGrant -Sid $Rule.IdentityReference)
            ) {
                throw "Unauthorized file access at '$Path'. SID: $($Rule.IdentityReference.Value)."
            }
        }

        # Verify required Full Control permissions

        foreach ($SID in $AllowedSIDs) {
            $FullControl = $Rules | Where-Object {
                $_.IdentityReference.Value -eq $SID -and
                $_.AccessControlType -eq 'Allow' -and
                $_.PropagationFlags -eq
                    [System.Security.AccessControl.PropagationFlags]::None -and
                ($_.FileSystemRights -band
                    [System.Security.AccessControl.FileSystemRights]::FullControl) -eq
                    [System.Security.AccessControl.FileSystemRights]::FullControl
            }

            if (-not $FullControl) {
                throw "Required Full Control permission missing at '$Path'. SID: $SID."
            }
        }

        Write-Verbose "Validated secure file: $Path"
    }

    function Get-AutorunsSnapshot {
        param (
            [Parameter(Mandatory = $true)]
            [string]$AutorunscPath
        )

        # Collect Autoruns output

        Write-Verbose "Collecting Autoruns snapshot..."

        $LinesRead = 0

        $RawOutput = @(
            & $AutorunscPath -accepteula -a '*' -h -s -t -c -nobanner |
                ForEach-Object {
                    $LinesRead++

                    if ($ScanProgress -and $LinesRead % 100 -eq 0) {
                        Write-Progress @ScanProgress `
                            -Status "Collecting snapshot ($LinesRead lines received)" `
                            -PercentComplete 50
                    }

                    $_
                }
        )

        $ScanExitCode = $LASTEXITCODE
        # Validate execution

        if ($ScanExitCode -ne 0) {
            throw "Autorunsc failed with exit code $ScanExitCode."
        }

        if ($RawOutput.Count -lt 2) {
            throw "Autorunsc returned insufficient snapshot data."
        }

        # Convert CSV output into PowerShell objects

        $Snapshot = @(
            $RawOutput | ConvertFrom-Csv -ErrorAction Stop
        )

        if ($Snapshot.Count -eq 0) {
            throw "Autoruns snapshot contains no records."
        }

        # Define required CSV columns

        $RequiredColumns = @(
            'Entry'
            'Entry Location'
            'Category'
            'Profile'
            'Enabled'
            'Image Path'
            'Launch String'
            'SHA-256'
            'Signer'
        )

        # Validate CSV structure

        $ActualColumns = $Snapshot[0].PSObject.Properties.Name

        foreach ($Column in $RequiredColumns) {
            if ($Column -notin $ActualColumns) {
                throw "Required Autoruns column missing: '$Column'."
            }
        }

        # Validate required record values

        foreach ($Record in $Snapshot) {
            if (
                [string]::IsNullOrWhiteSpace($Record.'Entry Location') -or
                [string]::IsNullOrWhiteSpace($Record.Category) -or
                [string]::IsNullOrWhiteSpace($Record.Profile)
            ) {
                throw "Autoruns snapshot contains a record with missing required values."
            }
        }

        # Return validated snapshot

        Write-Verbose "Collected $($Snapshot.Count) Autoruns records."

        return $Snapshot
    }

    function Test-AutorunsSnapshotCompleteness {
        param (
            [Parameter(Mandatory = $true)]
            [int]$CurrentCount,
            [int]$ReferenceCount = 0,
            [int]$MinimumCount = 100,
            [int]$DropPercent = 25
        )

        # Zero records always fail, even with the baseline override.
        if ($CurrentCount -le 0) {
            throw "Autoruns snapshot contains no records."
        }

        $Reasons = @()
        if ($CurrentCount -lt $MinimumCount) {
            $Reasons += "Received $CurrentCount records, below the minimum of $MinimumCount."
        }

        # Check the exact threshold before rounding for display.
        if ($ReferenceCount -gt 0) {
            $Loss = $ReferenceCount - $CurrentCount
            if ((100L * $Loss) -ge ([long]$DropPercent * $ReferenceCount)) {
                $Reduction = [math]::Round(100.0 * $Loss / $ReferenceCount, 2)
                $Reasons += "Records fell from $ReferenceCount to $CurrentCount ($Reduction% drop, threshold $DropPercent%)."
            }
        }

        [PSCustomObject]@{
            PotentiallyIncomplete = ($Reasons.Count -gt 0)
            Reasons               = $Reasons
        }
    }

    function Get-AutorunsBaselines {
        param (
            [Parameter(Mandatory = $true)]
            [string]$Directory
        )

        # Discover timestamped baseline files

        $Baselines = @(
            Get-ChildItem -LiteralPath $Directory `
                -Filter 'Baseline_*.csv' `
                -File -Force -ErrorAction Stop |
                Where-Object {
                    $_.Name -cmatch '^Baseline_[0-9]{8}_[0-9]{6}\.csv$'
                } |
                Sort-Object Name
        )

        return $Baselines
    }

    function Select-AutorunsBaseline {
        param (
            [Parameter(Mandatory = $true)]
            [AllowEmptyCollection()]
            [object[]]$Baselines,

            [string]$Timestamp
        )

        # Require an existing baseline

        if ($Baselines.Count -eq 0) {
            throw "No Autoruns baselines exist. Create a baseline first."
        }

        # Handle explicit timestamp selection

        if (-not [string]::IsNullOrWhiteSpace($Timestamp)) {
            if ($Timestamp -cnotmatch '^[0-9]{8}_[0-9]{6}$') {
                throw "Invalid baseline timestamp. Expected yyyyMMdd_HHmmss."
            }

            $SelectedBaseline = $Baselines | Where-Object {
                $_.BaseName -ceq "Baseline_$Timestamp"
            }

            if (-not $SelectedBaseline) {
                throw "No baseline found for timestamp '$Timestamp'."
            }

            return $SelectedBaseline
        }

        # Display interactive baseline selection

        Write-Host ""
        Write-Host "Available Autoruns baselines:"
        Write-Host ""

        for ($i = 0; $i -lt $Baselines.Count; $i++) {
            $BaselineID = $Baselines[$i].BaseName.Substring(9)

            Write-Host "[$($i + 1)] $BaselineID"
        }

        Write-Host "[0] Cancel"

        # Validate operator selection

        while ($true) {
            $Selection = Read-Host "Select a baseline"
            $SelectionNumber = 0

            if ([int]::TryParse($Selection, [ref]$SelectionNumber)) {
                if ($SelectionNumber -eq 0) {
                    return
                }

                if (
                    $SelectionNumber -ge 1 -and
                    $SelectionNumber -le $Baselines.Count
                ) {
                    return $Baselines[$SelectionNumber - 1]
                }
            }

            Write-Warning "Invalid selection. Please try again."
        }
    }

    function Save-AutorunsBaseline {
        param (
            [Parameter(Mandatory = $true)]
            [object[]]$Snapshot,

            [Parameter(Mandatory = $true)]
            [string]$Directory
        )

        # Generate timestamped filenames

        $Timestamp = Get-Date -Format 'yyyyMMdd_HHmmss'

        $CsvPath = Join-Path $Directory "Baseline_$Timestamp.csv"

        $HashPath = Join-Path $Directory "Baseline_$Timestamp.sha256"

        # Prevent filename collisions

        if (
            (Test-Path -LiteralPath $CsvPath -ErrorAction Stop) -or
            (Test-Path -LiteralPath $HashPath -ErrorAction Stop)
        ) {
            throw "A baseline file already exists for timestamp '$Timestamp'. Retry the operation."
        }

        # Generate unique temporary file paths

        $TemporaryID = [System.Guid]::NewGuid().ToString('N')

        $TempCsvPath = Join-Path $Directory "$TemporaryID.tmp.csv"

        $TempHashPath = Join-Path $Directory "$TemporaryID.tmp.sha256"

        # Track baseline publication status

        $HashPublished = $false
        $CsvPublished = $false
        $SaveCompleted = $false

        try {
            # Export snapshot to temporary CSV

            $Snapshot | Export-Csv -LiteralPath $TempCsvPath `
                -NoTypeInformation `
                -Encoding UTF8 `
                -NoClobber `
                -ErrorAction Stop

            # Validate temporary CSV security

            Assert-SecureAutorunsFile -Path $TempCsvPath

            # Calculate baseline integrity hash

            $Hash = (
                Get-FileHash -LiteralPath $TempCsvPath `
                    -Algorithm SHA256 `
                    -ErrorAction Stop
            ).Hash

            # Store hash in temporary sidecar file

            $Hash | Out-File -LiteralPath $TempHashPath `
                -Encoding ASCII `
                -NoClobber `
                -ErrorAction Stop

            # Validate temporary hash file security

            Assert-SecureAutorunsFile -Path $TempHashPath

            # Publish baseline files without overwriting

            [System.IO.File]::Move($TempHashPath, $HashPath)
            $HashPublished = $true

            [System.IO.File]::Move($TempCsvPath, $CsvPath)
            $CsvPublished = $true

            # Verify published baseline integrity and permissions

            $VerifiedSnapshot = @(
                Import-AutorunsBaseline -CsvPath $CsvPath
            )

            if ($VerifiedSnapshot.Count -ne $Snapshot.Count) {
                throw "Saved baseline record count does not match the original snapshot."
            }

            $SaveCompleted = $true
        }

        finally {
            # Identify temporary files requiring cleanup

            $CleanupPaths = @($TempCsvPath, $TempHashPath)

            # Remove incomplete baseline files

            if (-not $SaveCompleted) {
                if ($CsvPublished) {
                    $CleanupPaths += $CsvPath
                }

                if ($HashPublished) {
                    $CleanupPaths += $HashPath
                }
            }

            foreach ($CleanupPath in $CleanupPaths) {
                try {
                    if (Test-Path -LiteralPath $CleanupPath -ErrorAction Stop) {
                        Remove-Item -LiteralPath $CleanupPath `
                            -Force -ErrorAction Stop
                    }
                }
                catch {
                    Write-Warning "Failed to clean up '$CleanupPath': $_"
                }
            }
        }
    }

    function Import-AutorunsBaseline {
        param (
            [Parameter(Mandatory = $true)]
            [string]$CsvPath
        )

        # Resolve associated hash file

        $HashPath = [System.IO.Path]::ChangeExtension(
            $CsvPath,
            '.sha256'
        )

        # Validate baseline file security

        Assert-SecureAutorunsFile -Path $CsvPath
        Assert-SecureAutorunsFile -Path $HashPath

        # Read stored integrity hash

        $ExpectedHash = (
            Get-Content -LiteralPath $HashPath `
                -Raw -ErrorAction Stop
        ).Trim()

        # Validate SHA-256 hash format

        if ($ExpectedHash -notmatch '^[A-Fa-f0-9]{64}$') {
            throw "Invalid baseline hash format at '$HashPath'."
        }

        # Calculate current baseline hash

        $ActualHash = (
            Get-FileHash -LiteralPath $CsvPath `
                -Algorithm SHA256 `
                -ErrorAction Stop
        ).Hash

        # Verify baseline integrity

        if ($ActualHash -ne $ExpectedHash) {
            throw "Baseline integrity verification failed: '$CsvPath'."
        }

        Write-Verbose "Baseline integrity verified: $CsvPath"

        # Import baseline records

        $BaselineSnapshot = @(
            Import-Csv -LiteralPath $CsvPath `
                -Encoding UTF8 `
                -ErrorAction Stop
        )

        if ($BaselineSnapshot.Count -eq 0) {
            throw "Baseline contains no records."
        }

        # Define required CSV columns

        $RequiredColumns = @(
            'Entry'
            'Entry Location'
            'Category'
            'Profile'
            'Enabled'
            'Image Path'
            'Launch String'
            'SHA-256'
            'Signer'
        )

        # Validate baseline structure

        $ActualColumns = $BaselineSnapshot[0].PSObject.Properties.Name

        foreach ($Column in $RequiredColumns) {
            if ($Column -notin $ActualColumns) {
                throw "Required baseline column missing: '$Column'."
            }
        }

        # Validate required record values

        foreach ($Record in $BaselineSnapshot) {
            if (
                [string]::IsNullOrWhiteSpace($Record.'Entry Location') -or
                [string]::IsNullOrWhiteSpace($Record.Category) -or
                [string]::IsNullOrWhiteSpace($Record.Profile)
            ) {
                throw "Baseline contains a record with missing required values."
            }
        }

        Write-Verbose "Imported $($BaselineSnapshot.Count) baseline records."

        return $BaselineSnapshot
    }

    function Compare-AutorunsSnapshot {
        param (
            [Parameter(Mandatory = $true)]
            [object[]]$BaselineSnapshot,

            [Parameter(Mandatory = $true)]
            [object[]]$CurrentSnapshot
        )

        # Define entry identity properties

        $IdentityProperties = @(
            'Entry'
            'Entry Location'
            'Category'
            'Profile'
        )

        # Define monitored properties

        $MonitoredProperties = @(
            'Enabled'
            'Image Path'
            'Launch String'
            'SHA-256'
            'Signer'
        )

        # Generate a composite identity key

        function Get-AutorunsEntryKey {
            param (
                [Parameter(Mandatory = $true)]
                [object]$Record,

                [Parameter(Mandatory = $true)]
                [string[]]$Properties
            )

            $Values = @(
                foreach ($Property in $Properties) {
                    [string]$Record.$Property
                }
            )

            return (ConvertTo-Json -InputObject $Values -Compress)
        }

        # Group snapshot records by identity

        function Group-AutorunsEntries {
            param (
                [Parameter(Mandatory = $true)]
                [object[]]$Snapshot,

                [Parameter(Mandatory = $true)]
                [string[]]$Properties
            )

            $Groups = @{}

            foreach ($Record in $Snapshot) {
                $Key = Get-AutorunsEntryKey `
                    -Record $Record `
                    -Properties $Properties

                if (-not $Groups.ContainsKey($Key)) {
                    $Groups[$Key] = [System.Collections.Generic.List[object]]::new()
                }

                $Groups[$Key].Add($Record)
            }

            return $Groups
        }

        # Identify differences between two records

        function Get-AutorunsPropertyChanges {
            param (
                [Parameter(Mandatory = $true)]
                [object]$BaselineRecord,

                [Parameter(Mandatory = $true)]
                [object]$CurrentRecord,

                [Parameter(Mandatory = $true)]
                [string[]]$Properties
            )

            foreach ($Property in $Properties) {
                $OldValue = [string]$BaselineRecord.$Property
                $NewValue = [string]$CurrentRecord.$Property

                if ($OldValue -cne $NewValue) {
                    [PSCustomObject]@{
                        Property      = $Property
                        BaselineValue = $OldValue
                        CurrentValue  = $NewValue
                    }
                }
            }
        }

        # Build grouped lookup tables

        $BaselineGroups = Group-AutorunsEntries `
            -Snapshot $BaselineSnapshot `
            -Properties $IdentityProperties

        $CurrentGroups = Group-AutorunsEntries `
            -Snapshot $CurrentSnapshot `
            -Properties $IdentityProperties

        Write-Verbose "Baseline identity groups: $($BaselineGroups.Count)"
        Write-Verbose "Current identity groups: $($CurrentGroups.Count)"

        # Collect all unique identity keys

        $AllKeys = @(
            (@($BaselineGroups.Keys) + @($CurrentGroups.Keys)) |
                Sort-Object -Unique
        )

        Write-Verbose "Total unique identity groups: $($AllKeys.Count)"

        # Initialize comparison results

        $Changes = [System.Collections.Generic.List[object]]::new()

        $Summary = [ordered]@{
            Added     = 0
            Removed   = 0
            Modified  = 0
            Ambiguous = 0
            Unchanged = 0
        }

        # Compare each identity group

        $GroupsDone = 0

        foreach ($Key in $AllKeys) {
            if ($ScanProgress -and $GroupsDone % 50 -eq 0) {
                $Percent = 75 + [math]::Floor(
                    25 * $GroupsDone / $AllKeys.Count
                )

                Write-Progress @ScanProgress `
                    -Status "Comparing groups ($GroupsDone of $($AllKeys.Count) complete)" `
                    -PercentComplete $Percent
            }

            $GroupsDone++

            $BaselineRecords = @()
            $CurrentRecords = @()

            if ($BaselineGroups.ContainsKey($Key)) {
                $BaselineRecords = $BaselineGroups[$Key].ToArray()
            }

            if ($CurrentGroups.ContainsKey($Key)) {
                $CurrentRecords = $CurrentGroups[$Key].ToArray()
            }

            # Identify added entries

            if ($BaselineRecords.Count -eq 0) {
                foreach ($Record in $CurrentRecords) {
                    $Changes.Add([PSCustomObject]@{
                        ChangeType     = 'Added'
                        Entry          = $Record.Entry
                        EntryLocation  = $Record.'Entry Location'
                        Category       = $Record.Category
                        Profile        = $Record.Profile
                        BaselineRecord = $null
                        CurrentRecord  = $Record
                    })

                    $Summary.Added++
                }

                continue
            }

            # Identify removed entries

            if ($CurrentRecords.Count -eq 0) {
                foreach ($Record in $BaselineRecords) {
                    $Changes.Add([PSCustomObject]@{
                        ChangeType     = 'Removed'
                        Entry          = $Record.Entry
                        EntryLocation  = $Record.'Entry Location'
                        Category       = $Record.Category
                        Profile        = $Record.Profile
                        BaselineRecord = $Record
                        CurrentRecord  = $null
                    })

                    $Summary.Removed++
                }

                continue
            }

            # Track matched and unmatched records

            $MatchedCurrent = [bool[]]::new($CurrentRecords.Count)

            $UnmatchedBaseline = [System.Collections.Generic.List[object]]::new()

            foreach ($BaselineRecord in $BaselineRecords) {
                $MatchFound = $false

                for ($i = 0; $i -lt $CurrentRecords.Count; $i++) {
                    if ($MatchedCurrent[$i]) {
                        continue
                    }

                    $PropertyChanges = @(
                        Get-AutorunsPropertyChanges `
                            -BaselineRecord $BaselineRecord `
                            -CurrentRecord $CurrentRecords[$i] `
                            -Properties $MonitoredProperties
                    )

                    if ($PropertyChanges.Count -eq 0) {
                        $MatchedCurrent[$i] = $true
                        $MatchFound = $true
                        $Summary.Unchanged++

                        break
                    }
                }

                if (-not $MatchFound) {
                    $UnmatchedBaseline.Add($BaselineRecord)
                }
            }

            # Collect unmatched current records

            $UnmatchedCurrent = [System.Collections.Generic.List[object]]::new()

            for ($i = 0; $i -lt $CurrentRecords.Count; $i++) {
                if (-not $MatchedCurrent[$i]) {
                    $UnmatchedCurrent.Add($CurrentRecords[$i])
                }
            }

            # Skip fully matched identity groups

            if (
                $UnmatchedBaseline.Count -eq 0 -and
                $UnmatchedCurrent.Count -eq 0
            ) {
                continue
            }

            # Identify additional records within existing groups

            if ($UnmatchedBaseline.Count -eq 0) {
                foreach ($Record in $UnmatchedCurrent) {
                    $Changes.Add([PSCustomObject]@{
                        ChangeType     = 'Added'
                        Entry          = $Record.Entry
                        EntryLocation  = $Record.'Entry Location'
                        Category       = $Record.Category
                        Profile        = $Record.Profile
                        BaselineRecord = $null
                        CurrentRecord  = $Record
                    })

                    $Summary.Added++
                }

                continue
            }

            # Identify removed records within existing groups

            if ($UnmatchedCurrent.Count -eq 0) {
                foreach ($Record in $UnmatchedBaseline) {
                    $Changes.Add([PSCustomObject]@{
                        ChangeType     = 'Removed'
                        Entry          = $Record.Entry
                        EntryLocation  = $Record.'Entry Location'
                        Category       = $Record.Category
                        Profile        = $Record.Profile
                        BaselineRecord = $Record
                        CurrentRecord  = $null
                    })

                    $Summary.Removed++
                }

                continue
            }

            # Identify modified records

            if (
                $UnmatchedBaseline.Count -eq 1 -and
                $UnmatchedCurrent.Count -eq 1
            ) {
                $BaselineRecord = $UnmatchedBaseline[0]
                $CurrentRecord = $UnmatchedCurrent[0]

                $PropertyChanges = @(
                    Get-AutorunsPropertyChanges `
                        -BaselineRecord $BaselineRecord `
                        -CurrentRecord $CurrentRecord `
                        -Properties $MonitoredProperties
                )

                $Changes.Add([PSCustomObject]@{
                    ChangeType      = 'Modified'
                    Entry           = $CurrentRecord.Entry
                    EntryLocation   = $CurrentRecord.'Entry Location'
                    Category        = $CurrentRecord.Category
                    Profile         = $CurrentRecord.Profile
                    BaselineRecord  = $BaselineRecord
                    CurrentRecord   = $CurrentRecord
                    PropertyChanges = $PropertyChanges
                })

                $Summary.Modified++

                continue
            }

            # Identify ambiguous identity groups

            $Record = $UnmatchedCurrent[0]

            $Changes.Add([PSCustomObject]@{
                ChangeType       = 'Ambiguous'
                Entry            = $Record.Entry
                EntryLocation    = $Record.'Entry Location'
                Category         = $Record.Category
                Profile          = $Record.Profile
                BaselineRecords  = $UnmatchedBaseline.ToArray()
                CurrentRecords   = $UnmatchedCurrent.ToArray()
                BaselineCount    = $UnmatchedBaseline.Count
                CurrentCount     = $UnmatchedCurrent.Count
            })

            $Summary.Ambiguous++
        }

        # Return structured comparison results

        return [PSCustomObject]@{
            BaselineCount = $BaselineSnapshot.Count
            CurrentCount  = $CurrentSnapshot.Count
            Summary       = [PSCustomObject]$Summary
            Changes       = $Changes.ToArray()
        }
    }

    function Show-AutorunsComparison {
        param (
            [Parameter(Mandatory = $true)]
            [object]$Result,

            [Parameter(Mandatory = $true)]
            [string]$BaselineName
        )

        Write-Host ""
        Write-Host "AUTORUNS COMPARISON RESULTS" -ForegroundColor Cyan
        Write-Host "Baseline: $BaselineName"
        Write-Host ""
        Write-Host "Baseline records: $($Result.BaselineCount)"
        Write-Host "Current records:  $($Result.CurrentCount)"
        Write-Host ""

        Write-Host "Added:     $($Result.Summary.Added)"
        Write-Host "Removed:   $($Result.Summary.Removed)"
        Write-Host "Modified:  $($Result.Summary.Modified)"
        Write-Host "Ambiguous: $($Result.Summary.Ambiguous)"
        Write-Host "Unchanged: $($Result.Summary.Unchanged)"
        Write-Host ""

        if ($Result.Changes.Count -eq 0) {
            Write-Host "No changes detected in monitored properties."
            return
        }

        foreach ($Change in $Result.Changes) {
            Write-Host ("-" * 60)
            Write-Host "[$($Change.ChangeType.ToUpper())]" -ForegroundColor Yellow
            Write-Host ""

            Write-Host "Entry:          $($Change.Entry)"
            Write-Host "Category:       $($Change.Category)"
            Write-Host "Profile:        $($Change.Profile)"
            Write-Host "Entry Location: $($Change.EntryLocation)"
            Write-Host ""

            switch ($Change.ChangeType) {
                'Added' {
                    $Record = $Change.CurrentRecord

                    Write-Host "Enabled:       $($Record.Enabled)"
                    Write-Host "Image Path:    $($Record.'Image Path')"
                    Write-Host "Launch String: $($Record.'Launch String')"
                    Write-Host "SHA-256:       $($Record.'SHA-256')"
                    Write-Host "Signer:        $($Record.Signer)"
                }

                'Removed' {
                    $Record = $Change.BaselineRecord

                    Write-Host "Enabled:       $($Record.Enabled)"
                    Write-Host "Image Path:    $($Record.'Image Path')"
                    Write-Host "Launch String: $($Record.'Launch String')"
                    Write-Host "SHA-256:       $($Record.'SHA-256')"
                    Write-Host "Signer:        $($Record.Signer)"
                }

                'Modified' {
                    Write-Host "Changed Properties:"
                    Write-Host ""

                    foreach ($PropertyChange in $Change.PropertyChanges) {
                        Write-Host "  $($PropertyChange.Property)"
                        Write-Host "    Baseline: $($PropertyChange.BaselineValue)"
                        Write-Host "    Current:  $($PropertyChange.CurrentValue)"
                        Write-Host ""
                    }
                }

                'Ambiguous' {
                    Write-Host "Unable to reliably match records."
                    Write-Host "Unmatched baseline records: $($Change.BaselineCount)"
                    Write-Host "Unmatched current records:  $($Change.CurrentCount)"
                    Write-Host ""

                    Write-Host "Baseline Candidates:" -ForegroundColor Cyan

                    foreach ($Record in $Change.BaselineRecords) {
                        Write-Host ""
                        Write-Host "  Enabled:       $($Record.Enabled)"
                        Write-Host "  Image Path:    $($Record.'Image Path')"
                        Write-Host "  Launch String: $($Record.'Launch String')"
                        Write-Host "  SHA-256:       $($Record.'SHA-256')"
                        Write-Host "  Signer:        $($Record.Signer)"
                    }

                    Write-Host ""
                    Write-Host "Current Candidates:" -ForegroundColor Cyan

                    foreach ($Record in $Change.CurrentRecords) {
                        Write-Host ""
                        Write-Host "  Enabled:       $($Record.Enabled)"
                        Write-Host "  Image Path:    $($Record.'Image Path')"
                        Write-Host "  Launch String: $($Record.'Launch String')"
                        Write-Host "  SHA-256:       $($Record.'SHA-256')"
                        Write-Host "  Signer:        $($Record.Signer)"
                    }
                }
            }
        }
    }

    # Main execution logic

    # Validate parameter combinations

    if ($AllowIncompleteBaseline -and $Mode -ne 'Baseline') {
        throw "-AllowIncompleteBaseline is only supported in Baseline mode."
    }

    if ($Mode -eq 'List' -and (
        $PSBoundParameters.ContainsKey('MinimumRecordCount') -or
        $PSBoundParameters.ContainsKey('DropThresholdPercent')
    )) {
        throw "Snapshot thresholds are only supported in Baseline and Compare modes."
    }

    if ($Force -and $Mode -ne 'Baseline') {
        throw "-Force is only supported in Baseline mode."
    }

    if ($AsObject -and $Mode -ne 'Compare') {
        throw "-AsObject is only supported in Compare mode."
    }

    if ($PSBoundParameters.ContainsKey('BaselineTimestamp') -and
        $Mode -ne 'Compare') {
        throw "-BaselineTimestamp is only supported in Compare mode."
    }

    if ($PSBoundParameters.ContainsKey('SysinternalsPath') -and
        $Mode -eq 'List') {
        throw "-SysinternalsPath is not supported in List mode."
    }

    # Normalize and validate baseline storage

    $BaselineDirectory = [System.IO.Path]::GetFullPath(
        $BaselineDirectory
    )

    if (-not (Test-Path -LiteralPath $BaselineDirectory -ErrorAction Stop)) {
        if ($Mode -eq 'List') {
            Write-Host "No Autoruns baselines found."
            return
        }

        if ($Mode -eq 'Compare') {
            throw "Baseline directory does not exist: '$BaselineDirectory'."
        }
    }

    Initialize-AutorunsStorage -Path $BaselineDirectory `
        -AllowCreate:($Mode -eq 'Baseline')

    # Discover existing baselines

    $ExistingBaselines = @(
        Get-AutorunsBaselines -Directory $BaselineDirectory
    )

    Write-Verbose "Found $($ExistingBaselines.Count) existing baselines."

    # Require explicit authorization for additional baselines

    if ($Mode -eq 'Baseline') {
        if ($ExistingBaselines.Count -gt 0 -and -not $Force) {
            throw "A baseline already exists. Use -Force to create an additional baseline."
        }
    }

    # List available baselines

    if ($Mode -eq 'List') {
        if ($ExistingBaselines.Count -eq 0) {
            Write-Host "No Autoruns baselines found."
            return
        }

        $ExistingBaselines | Select-Object `
            @{Name = 'Timestamp'; Expression = {
                $_.BaseName.Substring(9)
            }},
            Name,
            Length

        return
    }

    # Discovery sorts timestamped names oldest first.
    $SelectedBaseline = $null
    $BaselineSnapshot = @()
    if ($Mode -eq 'Baseline' -and $ExistingBaselines.Count -gt 0) {
        $SelectedBaseline = $ExistingBaselines[-1]
    }

    if ($Mode -eq 'Compare') {
        $SelectedBaseline = Select-AutorunsBaseline `
            -Baselines $ExistingBaselines `
            -Timestamp $BaselineTimestamp

        if ($null -eq $SelectedBaseline) {
            Write-Host "Baseline comparison cancelled."
            return
        }
    }

    # Configure progress reporting

    $ScanProgress = @{
        Id       = 156
        Activity = "Autoruns - $Mode"
    }

    try {
        # Verify the reference before using its count. Never bypass integrity failures.
        if ($null -ne $SelectedBaseline) {
            Write-Progress @ScanProgress `
                -Status 'Verifying and loading baseline' `
                -PercentComplete 0

            Write-Verbose "Selected baseline: $($SelectedBaseline.Name)"

            $BaselineSnapshot = @(
                Import-AutorunsBaseline `
                    -CsvPath $SelectedBaseline.FullName
            )

            Write-Verbose "Baseline contains $($BaselineSnapshot.Count) records."
        }

        # Validate Autorunsc executable

        Write-Progress @ScanProgress `
            -Status 'Validating Autorunsc' `
            -PercentComplete 25

        $AutorunscPath = Resolve-AutorunsPath `
            -Directory $SysinternalsPath

        Write-Verbose "Validated Autorunsc executable: $AutorunscPath"

        # Collect current Autoruns snapshot

        Write-Progress @ScanProgress `
            -Status 'Collecting snapshot' `
            -PercentComplete 50

        $CurrentSnapshot = @(
            Get-AutorunsSnapshot -AutorunscPath $AutorunscPath
        )

        Write-Verbose "Current snapshot contains $($CurrentSnapshot.Count) records."

        $Check = Test-AutorunsSnapshotCompleteness `
            -CurrentCount $CurrentSnapshot.Count `
            -ReferenceCount $BaselineSnapshot.Count `
            -MinimumCount $MinimumRecordCount `
            -DropPercent $DropThresholdPercent

        if ($Check.PotentiallyIncomplete) {
            $Message = "Potentially incomplete Autoruns snapshot. " + ($Check.Reasons -join ' ')
            if ($Mode -eq 'Compare') {
                Write-Warning "$Message Verify collection before treating missing entries as removals."
            }
            elseif (-not $AllowIncompleteBaseline) {
                throw "$Message Baseline not saved. Investigate first. Use -AllowIncompleteBaseline only if intentional."
            }
            else {
                Write-Warning "$Message Saving because -AllowIncompleteBaseline was specified."
            }
        }

        # Save a new baseline

        if ($Mode -eq 'Baseline') {
            Write-Progress @ScanProgress `
                -Status 'Saving baseline' `
                -PercentComplete 75

            Save-AutorunsBaseline `
                -Snapshot $CurrentSnapshot `
                -Directory $BaselineDirectory

            Write-Progress @ScanProgress `
                -Status 'Baseline saved successfully' `
                -PercentComplete 100

            Write-Host "Autoruns baseline created successfully."

            return
        }

        # Compare snapshots and return requested output

        if ($Mode -eq 'Compare') {
            Write-Progress @ScanProgress `
                -Status 'Grouping records' `
                -PercentComplete 75

            $ComparisonResult = Compare-AutorunsSnapshot `
                -BaselineSnapshot $BaselineSnapshot `
                -CurrentSnapshot $CurrentSnapshot

            Write-Progress @ScanProgress `
                -Status 'Preparing results' `
                -PercentComplete 100

            if ($AsObject) {
                $ComparisonResult | Add-Member `
                    -NotePropertyName BaselineTimestamp `
                    -NotePropertyValue $SelectedBaseline.BaseName.Substring(9)

                $ComparisonResult | Add-Member -NotePropertyMembers @{
                    PotentiallyIncomplete = $Check.PotentiallyIncomplete
                    SnapshotWarnings      = $Check.Reasons
                }

                return $ComparisonResult
            }

            Show-AutorunsComparison `
                -Result $ComparisonResult `
                -BaselineName $SelectedBaseline.BaseName

            return
        }
    }
    finally {
        Write-Progress @ScanProgress -Completed
    }
}
