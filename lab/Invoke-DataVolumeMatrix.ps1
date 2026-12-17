<#
.SYNOPSIS
  Runs a list of data-volume attempts on one or more lab VMs at once.

.DESCRIPTION
  A case is '<name>|<arguments of Invoke-DataVolumeAttempt.ps1>', for example
  'lived-in|-Content lived-in -Check -Acceptance'. The cases are started in
  the order of the list: each VM takes the next one as soon as it is free, so
  attempts on different VMs run side by side and a long case does not hold up
  the short ones behind it. An attempt is named <Prefix>-<name> and keeps its
  records where it always does.

  One line is printed for every attempt as it ends, and at the end how the
  attempts ended and how long the whole took. The script's result is one
  object per attempt (name, vm, outcome, seconds, detail, cleanup_ok).
  A VM is available for another case only after a matching cleanup receipt.

  Every VM must have its control OS up and a scratch volume S: before this is
  started:
    lab\Invoke-BootConversionAttempt.ps1 -Name <n> -NoConvert -KeepScratch -VmId <id> -MemoryGB 12
  (a VM made by New-ServerLabVm.ps1 is started with Start-VM). A second VM
  like the reference VM is made by New-LabVmClone.ps1 in seconds. A set of
  seventy cases took 2 h 20 min on one VM; attempts mostly wait for the
  guest, so two VMs of 12 GB take about half of that.

  -Binary and -ManifestBinary name the executables to test; give a copy that
  no build will overwrite while the cases run.

  A case that changes the machine for what comes after it on the same VM
  (-Features bitlocker: Windows then writes its recovery folders to every
  volume that arrives) belongs at the end of the list.

  -ScaleMemoryLimitMiB selects the matched scale series on one VM. For each
  of 100,000, 500,000 and 2,000,000 files it runs default conversion,
  limited conversion, limited resume and limited rollback. The supplied
  limit and timeout apply consistently across the series. Each refusal or
  incomplete run retains its own verdict beside the completed attempts.
  -ScaleLayout wide places the files in one directory for the same series.
  -ScaleGuestRecordsOnScratch puts guest manifests and worker records on S:.
  -ScaleFileCounts and -ScaleModes select particular cases. The modes
  default-resume and default-rollback measure interrupted runs without
  a memory ceiling. The modes recovery-limited-resume and
  recovery-limited-rollback apply -ScaleMemoryLimitMiB to recovery alone.
  A selected subset has its own result in the report.

.EXAMPLE
  lab\Invoke-DataVolumeMatrix.ps1 -Prefix x1 -VmId $b, $c -Binary C:\frozen\ntfs2refs.exe -ManifestBinary C:\frozen\lab-volume-manifest.exe `
      -Cases 'plain|-Check', 'lived-in|-Content lived-in -Check -Acceptance', 'shared|-Siblings -Check'
#>
[CmdletBinding(DefaultParameterSetName = 'Cases')]
param(
    [Parameter(Mandatory)][string]$Prefix,
    [Parameter(Mandatory, ParameterSetName = 'Cases')][string[]]$Cases,
    [Parameter(ParameterSetName = 'Scale')][ValidateRange(1, 2147483647)][int]$ScaleMemoryLimitMiB,
    [Parameter(Mandatory, ParameterSetName = 'Scale')][ValidateRange(1, 2147483647)][int]$ScaleTimeoutMinutes,
    [Parameter(Mandatory, ParameterSetName = 'Scale')][ValidateSet('standard', 'dev-drive')][string]$ScaleTargetFormat,
    [Parameter(ParameterSetName = 'Scale')][ValidateSet('grouped', 'wide')][string]$ScaleLayout = 'grouped',
    [Parameter(ParameterSetName = 'Scale')][switch]$ScaleGuestRecordsOnScratch,
    [Parameter(ParameterSetName = 'Scale')][ValidateSet('100000', '500000', '2000000')][int[]]$ScaleFileCounts = @(100000, 500000, 2000000),
    [Parameter(ParameterSetName = 'Scale')][ValidateSet('default', 'limited', 'resume', 'rollback', 'default-resume', 'default-rollback',
        'recovery-limited-resume', 'recovery-limited-rollback')]
    [string[]]$ScaleModes = @('default', 'limited', 'resume', 'rollback'),
    # The VMs to use, by their Hyper-V id.
    [Parameter(Mandatory)][string[]]$VmId,
    [string]$Binary,
    [string]$ManifestBinary,
    # Existing host directory for the matrix's attempt records.
    [string]$RecordsDirectory,
    # The guest account's saved credential, where the VMs do not use the
    # reference VMs' (see Invoke-DataVolumeAttempt.ps1 -CredentialPath).
    [string]$CredentialPath,
    # Where each attempt's console output goes, as <Prefix>-<name>.log.
    # By default beside the binary, or in the attempts folder.
    [string]$LogDirectory,
    # Shared with the invoking gate so its finalizer can protect scratch
    # even when this matrix ends before it can return a result.
    [hashtable]$FixtureHolds = @{}
)
$ErrorActionPreference = 'Stop'; Set-StrictMode -Version Latest
. "$PSScriptRoot/FixtureObservation.ps1"
$workspace = Split-Path -Parent $PSScriptRoot
$attempt = Join-Path $PSScriptRoot 'Invoke-DataVolumeAttempt.ps1'
$attempts = if ($RecordsDirectory) { (Get-Item -LiteralPath $RecordsDirectory -ErrorAction Stop).FullName } else { Join-Path $workspace '.lab\hyperv\attempts' }
if (-not $LogDirectory) { $LogDirectory = if ($Binary) { Split-Path -Parent $Binary } else { $attempts } }
$null = New-Item -ItemType Directory -Path $LogDirectory -Force
$VmId = @($VmId | ForEach-Object { ([guid]$_).ToString('D') } | Select-Object -Unique)
if ($PSCmdlet.ParameterSetName -eq 'Scale') {
    if ($PSVersionTable.PSVersion -lt [version]'7.2') { throw 'The matched scale series requires PowerShell 7.2 or later' }
    if ($VmId.Count -ne 1) { throw 'The matched scale series requires one VM' }
    if (!$Binary -or !$ManifestBinary) { throw 'The matched scale series requires frozen converter and manifest executables' }
    $ScaleFileCounts = @($ScaleFileCounts | Select-Object -Unique)
    $ScaleModes = @($ScaleModes | ForEach-Object { $_.ToLowerInvariant() } | Select-Object -Unique)
    if (!$ScaleFileCounts.Count -or !$ScaleModes.Count) { throw 'The scale selection must contain a file count and a mode' }
    $applyLimitModes = @('limited', 'resume', 'rollback')
    $recoveryOnlyLimitModes = @('recovery-limited-resume', 'recovery-limited-rollback')
    if (!$ScaleMemoryLimitMiB -and @($ScaleModes | Where-Object { $_ -in ($applyLimitModes + $recoveryOnlyLimitModes) }).Count) {
        throw 'Scale modes with a memory ceiling need -ScaleMemoryLimitMiB'
    }
    . "$PSScriptRoot/ScaleHostStorage.ps1"
    $scaleReport = Join-Path $LogDirectory "$Prefix-scale.json"
    if (Test-Path -LiteralPath $scaleReport) { throw "Scale report already exists: $scaleReport" }
    $scaleHashes = @{ converter = (Get-FileHash -LiteralPath $Binary).Hash.ToLowerInvariant()
        manifest = (Get-FileHash -LiteralPath $ManifestBinary).Hash.ToLowerInvariant() }
    $scaleFeature = if ($ScaleLayout -eq 'wide') { 'manyfiles-wide' } else { 'manyfiles' }
    $scalePlan = @{}
    $fullSeries = $ScaleFileCounts.Count -eq 3 -and !@('default', 'limited', 'resume', 'rollback' | Where-Object { $_ -notin $ScaleModes }).Count
    $Cases = @(foreach ($count in $ScaleFileCounts) {
        $common = "-Content minimal -Features $scaleFeature -FileCount $count -TargetFormat $ScaleTargetFormat -TargetClusterBytes 4096 -Check -TimeoutMinutes $ScaleTimeoutMinutes"
        if ($ScaleGuestRecordsOnScratch) { $common += ' -GuestRecordsOnScratch' }
        foreach ($mode in $ScaleModes) {
            $name = "$count-$mode"
            $direction = switch -Wildcard ($mode) { '*resume' { 'resume' }; '*rollback' { 'rollback' } }
            $conversionLimit = if ($mode -in $applyLimitModes) { $ScaleMemoryLimitMiB }
            $recoveryOnly = $mode -in $recoveryOnlyLimitModes
            $recoveryLimit = if ($direction -and ($recoveryOnly -or $conversionLimit)) { $ScaleMemoryLimitMiB }
            $arguments = $common
            if ($conversionLimit) { $arguments += " -ConverterArgs --memory-limit=$conversionLimit" }
            $hold = if ($direction) { 'apply-mid-ranges' }
            if ($hold) { $arguments += " -InterruptAt $hold -RecoverMode $direction" }
            if ($recoveryOnly) { $arguments += " -RecoveryMemoryLimitMiB $recoveryLimit" }
            $scalePlan[$name] = @{ mode = $mode; count = $count; hold = $hold; direction = $direction
                conversion_limit = $conversionLimit; recovery_limit = $recoveryLimit }
            "$name|$arguments"
        }
    })
}
$vmNames = @{}
foreach ($id in $VmId) {
    $vm = Get-VM -Id $id
    if ($vm.State -ne 'Running') { throw "VM $($vm.Name) is not running: bring its control OS up first" }
    $vmNames[$id] = $vm.Name
}

# '<name>|-Switch -Name value ...' as a table of arguments. A value is
# whatever follows a parameter and does not start with a dash, or starts with
# two: '-ConverterArgs --recheck-everything' passes the converter an option.
$queue = New-Object System.Collections.Generic.Queue[hashtable]
$names = New-Object System.Collections.Generic.List[string]
foreach ($case in $Cases) {
    $name, $rest = $case.Split('|', 2)
    if (-not $name -or $name -notmatch '^[A-Za-z0-9][A-Za-z0-9.-]*$') { throw "A case is '<name>|<arguments>': $case" }
    $arguments = @{}
    $tokens = @("$rest".Trim() -split '\s+' | Where-Object { $_ })
    for ($i = 0; $i -lt $tokens.Count; $i++) {
        if (-not $tokens[$i].StartsWith('-') -or $tokens[$i].StartsWith('--')) { throw "Case '$name': '$($tokens[$i])' follows no parameter" }
        $key = $tokens[$i].TrimStart('-')
        if ($i + 1 -lt $tokens.Count -and (-not $tokens[$i + 1].StartsWith('-') -or $tokens[$i + 1].StartsWith('--'))) { $arguments[$key] = $tokens[$i + 1]; $i++ }
        else { $arguments[$key] = $true }
    }
    $arguments.Name = "$Prefix-$name"
    if ($Binary) { $arguments.Binary = $Binary }
    if ($ManifestBinary) { $arguments.ManifestBinary = $ManifestBinary }
    if ($arguments.ContainsKey('RecordsDirectory')) { throw 'Set -RecordsDirectory on the matrix command for all of its cases' }
    if ($RecordsDirectory) { $arguments.RecordsDirectory = $attempts }
    if ($CredentialPath -and -not $arguments.ContainsKey('CredentialPath')) { $arguments.CredentialPath = $CredentialPath }
    if ($names.Contains($arguments.Name)) { throw "Two cases are named '$name'" }
    # An attempt keeps its records under its name; an earlier one of the same
    # name would be taken for this one's.
    if (Test-Path -LiteralPath (Join-Path $attempts $arguments.Name)) { throw "An attempt named '$($arguments.Name)' exists already: choose another prefix" }
    $names.Add($arguments.Name)
    $queue.Enqueue($arguments)
}

# One attempt, in a process of its own. Its arguments come as text: tables
# do not all survive the way from one process to another as tables.
$worker = {
    param($attempt, $attempts, $logs, $vm, $caseJson)
    $case = ConvertFrom-Json -InputObject $caseJson
    $arguments = @{}
    foreach ($property in $case.PSObject.Properties) { $arguments[$property.Name] = $property.Value }
    $arguments.VmId = $vm
    $name = $arguments.Name
    $clock = [Diagnostics.Stopwatch]::StartNew()
    $threw = $null
    try { & $attempt @arguments *> (Join-Path $logs "$name.log") } catch { $threw = "$($_.Exception.Message)" }
    $outcome = if ($threw) { 'harness-threw' } else { 'no verdict' }
    $detail = $threw
    $cleaned = $false
    $file = Join-Path $attempts "$name\verdict.json"
    if (-not $threw -and (Test-Path -LiteralPath $file)) {
        $verdict = Get-Content -LiteralPath $file -Raw | ConvertFrom-Json
        $has = { param($property) [bool]$verdict.PSObject.Properties[$property] }
        $cleaned = $verdict.name -ceq $name -and $verdict.vm_id -ieq $vm -and
            (& $has 'cleanup_ok') -and $verdict.cleanup_ok -is [bool] -and $verdict.cleanup_ok
        $outcome = "$($verdict.outcome)"
        $detail = if ((& $has 'converter') -and $verdict.converter -and $verdict.converter.error) { "$($verdict.converter.error)" }
            elseif ((& $has 'error') -and $verdict.error) { "harness: $($verdict.error)" }
            elseif ((& $has 'manifest') -and $verdict.manifest) { "listing $($verdict.manifest.result)" }
            else { $threw }
    }
    [pscustomobject]@{ name = $name; vm = $vm; outcome = $outcome; seconds = [Math]::Round($clock.Elapsed.TotalSeconds); detail = $detail; cleanup_ok = $cleaned }
}

$watch = [Diagnostics.Stopwatch]::StartNew()
$results = New-Object System.Collections.Generic.List[object]
$busy = @{}
try {
    while ($queue.Count -or $busy.Count) {
        foreach ($id in $VmId) {
            if ($busy.ContainsKey($id) -and $busy[$id].job.State -notin 'NotStarted','Running') {
                $job = $busy[$id].job
                $result = @(Receive-Job -Job $job -ErrorAction SilentlyContinue | Where-Object { $_ -is [pscustomobject] -and $_.PSObject.Properties['outcome'] }) | Select-Object -Last 1
                if (-not $result) {
                    $reason = if ($job.ChildJobs[0].JobStateInfo.Reason) { "$($job.ChildJobs[0].JobStateInfo.Reason.Message)" } else { 'its process ended without a result' }
                    $result = [pscustomobject]@{ name = $busy[$id].name; vm = $id; outcome = 'no verdict'; seconds = 0; detail = $reason }
                }
                $completed = $job.State -eq 'Completed'
                Remove-Job -Job $job -Force
                if ($completed) { Complete-FixtureAssignment $FixtureHolds $id $busy[$id].name $result }
                if ($FixtureHolds.ContainsKey($id)) {
                    Write-Warning "Cleanup unconfirmed for $($FixtureHolds[$id]). Preserving $($vmNames[$id]) and its working disk."
                }
                $busy.Remove($id)
                $results.Add($result)
                $shown = if ($result.detail) { "$($result.detail)" } else { '' }
                if ($shown.Length -gt 160) { $shown = $shown.Substring(0, 160) }
                Write-Host ('{0} {1} on {2} => {3} ({4} s){5}' -f (Get-Date -Format 'HH:mm:ss'), $result.name, $vmNames[$id], $result.outcome, $result.seconds, $(if ($shown) { " | $shown" }))
            }
            if (!$busy.ContainsKey($id) -and !$FixtureHolds.ContainsKey($id) -and $queue.Count) {
                $arguments = $queue.Dequeue()
                $caseJson = ConvertTo-Json -InputObject $arguments -Depth 3 -Compress
                $FixtureHolds[$id] = $arguments.Name
                $busy[$id] = @{ name = $arguments.Name; job = (Start-Job -ScriptBlock $worker -ArgumentList $attempt, $attempts, $LogDirectory, $id, $caseJson) }
            }
        }
        if ($queue.Count -and !$busy.Count) {
            throw "No VM is safe to reuse. Preserve the fixtures for $($FixtureHolds.Values -join ', ')."
        }
        Start-Sleep -Milliseconds 500
    }
} finally {
    foreach ($id in @($busy.Keys)) { Stop-Job -Job $busy[$id].job -ErrorAction SilentlyContinue; Remove-Job -Job $busy[$id].job -Force -ErrorAction SilentlyContinue }
}
$serial = ($results | Measure-Object seconds -Sum).Sum
Write-Host ('{0} attempt(s) on {1} VM(s) in {2:N0} s; one after another they took {3:N0} s.' -f $results.Count, $VmId.Count, $watch.Elapsed.TotalSeconds, $serial)
foreach ($group in $results | Group-Object outcome | Sort-Object Count -Descending) { Write-Host ('  {0,3} {1}' -f $group.Count, $group.Name) }
if ($PSCmdlet.ParameterSetName -eq 'Scale') {
    $rows = @(& {
        # Admission refusals and incomplete runs have only some verdict fields.
        Set-StrictMode -Off
        foreach ($result in $results) {
            $file = Join-Path $attempts "$($result.name)/verdict.json"
            $planned = $scalePlan[$result.name.Substring($Prefix.Length + 1)]
            $count = $planned.count
            $interrupted = [bool]$planned.hold
            $expected = if (!$interrupted) { 'converted' } elseif ($planned.direction -eq 'rollback') { 'rolled-back' } else { 'resumed' }
            $evidence = if (Test-Path -LiteralPath $file -PathType Leaf) { Get-Content -LiteralPath $file -Raw | ConvertFrom-Json -AsHashtable }
            $identity = $evidence.converter_sha256 -ceq $scaleHashes.converter -and $evidence.listing_tool_sha256 -ceq $scaleHashes.manifest
            $wide = $evidence.source.features.'manyfiles-wide'
            $grouped = $evidence.source.features.manyfiles
            $layoutMatches = $evidence.source.fixture_layout -ceq $ScaleLayout -and
                $(if ($ScaleLayout -eq 'wide') { $wide.file_count -eq $count -and $wide.directories -eq 1 }
                    else { $grouped -match "^$count files in $($count / 1000) directories\b" })
            $workload = $layoutMatches -and $evidence.source.requested_fixture_files -eq $count -and $evidence.source.listing_before.objects -ge $count -and
                $null -ne $evidence.source.listing_before.unreadable_objects -and $evidence.source.listing_before.unreadable_objects -eq 0
            $holdMatches = !$interrupted -or ($evidence.interrupted_at -ceq $planned.hold -and $evidence.recover_mode -ceq $planned.direction)
            $traceDirectory = Split-Path -Parent $file
            $guestDirectory = if ($ScaleGuestRecordsOnScratch) { "S:\datalab\records\$($result.name)" } else { "C:\n2r\datalab\$($result.name)" }
            $processTrace = Read-ScaleWorkerEvidence (Join-Path $traceDirectory 'worker-resources.jsonl') $evidence.sampled_workers $guestDirectory $interrupted
            $recordsMatch = $evidence.guest_records_directory -ieq $guestDirectory
            $resources = if ($interrupted) { $evidence.recovery_resources } else { $evidence.resources }
            $conversionLimits = @($evidence.converter_arguments | Where-Object { $_ -like '--memory-limit*' })
            $recoveryLimits = @($evidence.recovery_arguments | Where-Object { $_ -like '--memory-limit*' })
            $conversionLimitMatches = if ($evidence.converter_arguments -isnot [array] -or !$evidence.converter_arguments.Count) { $false }
            elseif ($planned.conversion_limit) {
                $conversionLimits.Count -eq 1 -and $conversionLimits[0] -ceq "--memory-limit=$($planned.conversion_limit)" -and
                    $evidence.resources.reserved_limit_mib -gt 0 -and $evidence.resources.reserved_limit_mib -le $planned.conversion_limit
            } else { $conversionLimits.Count -eq 0 }
            $recoveryLimitMatches = if ($interrupted -and ($evidence.recovery_arguments -isnot [array] -or !$evidence.recovery_arguments.Count)) { $false }
            elseif ($planned.recovery_limit) {
                $recoveryLimits.Count -eq 1 -and $recoveryLimits[0] -ceq "--memory-limit=$($planned.recovery_limit)" -and
                    $resources.reserved_limit_mib -gt 0 -and $resources.reserved_limit_mib -le $planned.recovery_limit
            } else { $recoveryLimits.Count -eq 0 }
            $measured = $resources.ledger_complete -eq $true -and $conversionLimitMatches -and $recoveryLimitMatches -and $processTrace.complete
            $conversionPrivate = if ($processTrace.complete) { $evidence.sampled_workers.conversion[0].peak_private_bytes }
            $recoveryPrivate = if ($processTrace.complete -and $interrupted) { $evidence.sampled_workers.recovery[0].peak_private_bytes }
            $conversionPrivateWithinLimit = if ($planned.conversion_limit) {
                $processTrace.complete -and $conversionPrivate -le ([long]$planned.conversion_limit * 1MB)
            }
            $recoveryPrivateWithinLimit = if ($planned.recovery_limit) {
                $processTrace.complete -and $recoveryPrivate -le ([long]$planned.recovery_limit * 1MB)
            }
            $observed = $evidence.volume_after
            $targetMatches = $observed.health -ceq 'Healthy' -and $observed.mounted -eq $true -and
                $observed.disk_offline -eq $false -and $observed.disk_read_only -eq $false -and $(if ($planned.direction -eq 'rollback') {
                    $observed.filesystem -ceq 'NTFS'
                } else {
                    $observed.filesystem -ceq 'ReFS' -and $observed.observed_format -ceq $ScaleTargetFormat -and
                        $observed.refs_bytes_per_cluster -eq 4096 -and $observed.refs_bytes_per_sector -eq $evidence.source.observed.bytes_per_sector
                })
            $storageTrace = Read-ScaleHostStorageEvidence (Join-Path $traceDirectory 'host-storage.jsonl') $evidence.fixture_host_storage $processTrace.directories
            $platform = @{ build = $evidence.windows_build; revision = $evidence.windows_revision; edition = $evidence.windows_edition
                sector = $evidence.source.observed.bytes_per_sector; cluster = $evidence.source.observed.bytes_per_cluster }
            [ordered]@{ attempt = $result.name; file_count = $count; mode = $planned.mode; outcome = $result.outcome; verdict = $file
                candidate_matches = $identity; source_listing = $evidence.source.listing_before; worker_measurement_complete = $measured; platform = $platform
                requested_conversion_limit_mib = $planned.conversion_limit; requested_recovery_limit_mib = $planned.recovery_limit
                conversion_limit_matches = $conversionLimitMatches; recovery_limit_matches = $recoveryLimitMatches
                conversion_peak_private_bytes = $conversionPrivate; recovery_peak_private_bytes = $recoveryPrivate
                sampled_conversion_private_within_limit = $conversionPrivateWithinLimit
                sampled_recovery_private_within_limit = $recoveryPrivateWithinLimit
                observed_layout = $evidence.source.fixture_layout; layout_matches = $layoutMatches
                target_matches = $targetMatches; host_storage = $storageTrace; process_trace_matches = $processTrace.complete; process_trace_error = $processTrace.error
                hold_matches = $holdMatches; guest_records_match = $recordsMatch
                complete = $identity -and $workload -and $measured -and $holdMatches -and $recordsMatch -and $targetMatches -and $storageTrace.complete -and $result.outcome -ceq $expected -and
                    $evidence.manifest.result -ceq 'identical' -and (Test-ScaleStorageByteCount $evidence.manifest.differences) -and $evidence.manifest.differences -eq 0 -and
                    ($planned.direction -ne 'rollback' -or $evidence.manifest.exact -eq $true) -and $evidence.cleanup_ok -eq $true }
        }
    })
    $platforms = @($rows | ForEach-Object { "$($_.platform.build)/$($_.platform.revision)/$($_.platform.edition)/$($_.platform.sector)/$($_.platform.cluster)" } | Sort-Object -Unique)
    $differentListings = @($rows | Group-Object { $_.file_count } | Where-Object {
        @($_.Group | Where-Object { !$_.source_listing }).Count -gt 0 -or
            @($_.Group | ForEach-Object { "$($_.source_listing.objects)/$($_.source_listing.logical_bytes)" } | Sort-Object -Unique).Count -ne 1
    })
    $matched = $rows.Count -eq $Cases.Count -and $platforms.Count -eq 1 -and !$differentListings.Count -and
        !@($rows | Where-Object { !$_.layout_matches }).Count
    $requestedComplete = $matched -and !@($rows | Where-Object { !$_.complete }).Count
    [ordered]@{ complete = $fullSeries -and $requestedComplete; requested_cases_complete = $requestedComplete; workload_and_platform_match = $matched
        requested_file_counts = $ScaleFileCounts; requested_modes = $ScaleModes; vm_id = $VmId[0]; hashes = $scaleHashes; target_format = $ScaleTargetFormat
        requested_limit_mib = if ($ScaleMemoryLimitMiB) { $ScaleMemoryLimitMiB }; fixture_layout = $ScaleLayout; cases = $rows } |
        ConvertTo-Json -Depth 8 | Set-Content -LiteralPath $scaleReport -Encoding utf8
    Write-Host "Scale evidence: $scaleReport"
}
$results
