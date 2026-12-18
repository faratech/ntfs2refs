# Shared by the data fixture and the synthetic harness tests.
function Add-FixtureLogLine([string]$Path, [string]$Text, [int]$OpenTimeoutMs = 30000) {
    $bytes = [Text.UTF8Encoding]::new($false).GetBytes($Text + [Environment]::NewLine)
    $deadline = [Diagnostics.Stopwatch]::StartNew()
    while ($true) {
        try {
            $stream = [IO.File]::Open($Path, [IO.FileMode]::Append, [IO.FileAccess]::Write, [IO.FileShare]::Read)
            break
        } catch {
            # A tail reader may briefly deny write sharing. Only an open
            # failure guarantees that none of this observation was written.
            $errorDetail = $_.Exception.GetBaseException()
            $code = $errorDetail.HResult -band 0xffff
            if ($errorDetail -isnot [IO.IOException] -or $code -notin 32,33 -or $deadline.ElapsedMilliseconds -ge $OpenTimeoutMs) {
                throw "Opening fixture log $Path for append failed (Windows error $code). $($errorDetail.Message)"
            }
            Start-Sleep -Milliseconds 100
        }
    }
    try { $stream.Write($bytes, 0, $bytes.Length) } finally { $stream.Dispose() }
}

# When verification fails before handoff the disk may still be offline.
# Missing evidence cannot establish equality or a change. Report any
# independently proven differences even if another partition was absent.
function Get-FixtureSiblingComparison($Before, $After, [bool]$SameListing, $ComparisonExit) {
    $differ = @(); $missing = @()
    foreach ($key in 'efi', 'x', 'other') {
        $old = $Before.raw_sha256.PSObject.Properties[$key]
        $now = $After.raw_sha256.PSObject.Properties[$key]
        if (!$old -or !$now -or $old.Value -notmatch '^[0-9a-f]{64}$' -or $now.Value -notmatch '^[0-9a-f]{64}$') {
            $missing += $key
        } elseif ($old.Value -ne $now.Value) {
            $differ += $key
        }
    }
    $rawIdentical = !$missing.Count -and !$differ.Count -and !$After.raw_errors.Count
    $listing = if (!$After.a_listed) { 'unverified' }
        elseif ($SameListing) { 'identical' }
        elseif ($ComparisonExit -eq 2) { 'changed' }
        else { 'unverified' }
    $letters = $After.a -and $After.b
    $properties = $After.a_filesystem -eq 'NTFS' -and $After.b_filesystem -eq 'NTFS' -and
        $After.a_note -eq 'sibling W' -and $After.b_note -eq 'sibling X' -and
        $After.b_write_protected -is [bool] -and $After.b_write_protected
    $result = if ($letters -and $properties -and $rawIdentical -and $listing -eq 'identical') { 'kept' }
        elseif ($differ.Count -or $listing -eq 'changed' -or ($letters -and !$properties)) { 'changed' }
        else { 'unverified' }
    [pscustomobject]@{ result=$result; listing=$listing; raw_identical=$rawIdentical; different=$differ; missing=$missing }
}

# A dispatch can succeed even if its caller loses the response. A timeout,
# sampling error or worker-error.txt alone never proves the process stopped.
function Confirm-FixtureWorkerExit([hashtable]$State, [string]$Root, $Observation) {
    if (!$State.pending -or $State.pending -ine $Root -or !$Observation -or
        $Observation.stopped -isnot [bool] -or !$Observation.stopped -or
        $Observation.receipt -isnot [bool] -or !$Observation.receipt) {
        throw "Cannot confirm converter exit for $Root. Retain the fixture and its working files."
    }
    $State.pending = $null
}

# Keep a fixture if the guest's summary and the remount evidence disagree.
# A disabled channel is a named skip and cannot certify a clean shutdown.
function Test-FixtureMountObservation($Use) {
    try {
        $step = @($Use.steps | Where-Object step -eq 'ReFS remount history')
        $log = $Use.mount_log
        if ($step.Count -ne 1 -or $log.channel -ne 'Microsoft-Windows-ReFS/Operational' -or
            $Use.mount_events -isnot [Collections.IList] -or $Use.mounts -isnot [Collections.IList] -or
            !$Use.mounts.Count) { return $false }
        if ($log.status -in 'disabled','unavailable') {
            return $null -eq $step[0].ok -and $log.reads -eq 0 -and !$Use.mount_events.Count
        }
        if ($step[0].ok -isnot [bool] -or !$step[0].ok -or $log.status -ne 'checked' -or $log.reads -notin 1,2) {
            return $false
        }
        $returned = @{}
        foreach ($event in $Use.mount_events) {
            if ($event.target -isnot [bool] -or $event.provider -ne 'Microsoft-Windows-ReFS' -or
                $event.id -ne 4 -or !$event.record -or !$event.xml) { return $false }
            if (!$event.target) { continue }
            if ($event.dirty -isnot [bool] -or $event.dirty) { return $false }
            $cycle = @($Use.mounts | Where-Object round -eq $event.round)
            if ($cycle.Count -ne 1) { return $false }
            $when = [datetimeoffset]$event.time_utc
            if ($when -lt [datetimeoffset]$cycle[0].started_utc -or $when -gt [datetimeoffset]$cycle[0].online_utc) {
                return $false
            }
            if ($when -ge [datetimeoffset]$cycle[0].offline_utc) { $returned[$event.round] = $true }
        }
        return $returned.Count -eq $Use.mounts.Count
    } catch { return $false }
}

# Once the use workload has started, losing the guest or the response is
# just as important as a reported failure. Keep the disk and working files
# until the failure has been investigated. The dedicated integrity suite
# has its own before/after image capture.
function Test-CompletedFixtureUse([Collections.IDictionary]$Verdict) {
    $use = $Verdict['acceptance']
    if ($Verdict.outcome -notin 'converted','resumed','control-passed' -or !$use -or
        !$use.PSObject.Properties['passed'] -or $use.passed -isnot [bool] -or !$use.passed -or
        !$use.PSObject.Properties['steps'] -or $use.steps -isnot [Collections.IList] -or !$use.steps.Count -or
        !$use.PSObject.Properties['storage_events'] -or $use.storage_events -isnot [Collections.IList]) { return $false }
    $observation = @($use.steps | Where-Object step -eq 'ReFS events')
    if ($observation.Count -ne 1 -or !$observation[0].PSObject.Properties['ok'] -or
        $observation[0].ok -isnot [bool] -or !$observation[0].ok) { return $false }
    foreach ($event in $use.storage_events) {
        if (!$event -or !$event.PSObject.Properties['provider'] -or !$event.provider -or
            !$event.PSObject.Properties['id'] -or !$event.id -or
            ($event.provider -match 'ReFS' -and $event.id -in 50,131,134)) { return $false }
    }
    Test-FixtureMountObservation $use
}

# A record queued before removal can appear after the use script's final
# read. Its timestamp can predate the start of the detach window.
function Read-FixtureIntegrityWindow($Session, [datetimeoffset]$Start) {
    if ($Start -eq [datetimeoffset]::MinValue) { throw 'Missing guest start time for the use test' }
    $result = Invoke-Command -Session $Session -ArgumentList $Start.UtcDateTime.ToString('o') -ErrorAction Stop -ScriptBlock {
        param($since)
        $start = ([datetimeoffset]$since).LocalDateTime
        $end = Get-Date
        if ($end -lt $start) { throw 'The guest clock moved back before the start of the use test' }
        try {
            $events = @(Get-WinEvent -FilterHashtable @{LogName='System'; Id=50,131,134; StartTime=$start; EndTime=$end} -ErrorAction Stop |
                Where-Object { $_.ProviderName -match 'ReFS' } | ForEach-Object {
                    @{ provider=$_.ProviderName; id=$_.Id; record=$_.RecordId
                        time_utc=$_.TimeCreated.ToUniversalTime().ToString('o'); xml=$_.ToXml() }
                })
        } catch {
            if ($_.FullyQualifiedErrorId -notlike 'NoMatchingEventsFound*') { throw }
            $events = @()
        }
        @{ started_utc=$start.ToUniversalTime().ToString('o'); finished_utc=$end.ToUniversalTime().ToString('o')
            events=$events } | ConvertTo-Json -Depth 4 -Compress
    }
    $window = $result | ConvertFrom-Json -ErrorAction Stop
    if (!$window -or $window -is [array] -or $window.events -isnot [Collections.IList] -or
        [datetimeoffset]$window.started_utc -ne $Start -or [datetimeoffset]$window.finished_utc -lt $Start) {
        throw 'Incomplete ReFS integrity observation after use'
    }
    $window
}

# The matrix owns a VM from dispatch through a positive cleanup receipt.
# A lost worker, mismatched verdict or retained volume must not let the
# scheduler reuse the letters or the enclosing round delete the scratch disk.
function Complete-FixtureAssignment([hashtable]$Holds, [string]$VmId, [string]$Name, $Result) {
    if ($Holds[$VmId] -cne $Name -or !$Result -or !$Result.PSObject.Properties['name'] -or
        $Result.name -cne $Name -or !$Result.PSObject.Properties['vm'] -or
        $Result.vm -ine $VmId -or !$Result.PSObject.Properties['cleanup_ok'] -or
        $Result.cleanup_ok -isnot [bool] -or !$Result.cleanup_ok) { return }
    $Holds.Remove($VmId)
}

function Assert-MbrBaselineObservation($Window, [string]$Image, [string]$Records, [ValidateSet('initial','before')]$Stage) {
    $record = Join-Path $Records "mbr-baseline-$Stage.json"
    $Window | ConvertTo-Json -Depth 5 | Set-Content -LiteralPath $record -Encoding UTF8 -ErrorAction Stop
    if (!$Window -or $Window.image -ine $Image -or $Window.returns -lt 1 -or $Window.cycles -ne $Window.returns -or
        !$Window.started_utc -or !$Window.finished_utc -or
        [datetimeoffset]$Window.started_utc -gt [datetimeoffset]$Window.finished_utc -or
        $Window.events -isnot [Collections.IList]) {
        throw "Missing baseline remount evidence for $Image. See $record"
    }
    if ($Window.events.Count) {
        $first = $Window.events[0]
        throw "$($first.provider) event $($first.id) at $($first.time_utc) during the NTFS baseline of $Image. See $record"
    }
}

# Process cancellation returns a live NTFS volume. Do not release that
# image on the strength of the converter exit code or a summary alone.
function Assert-CancelledFixtureReturn([Collections.IDictionary]$Verdict) {
    $m = $Verdict['manifest']
    $v = $Verdict['volume_after']
    if ($Verdict.outcome -notin 'preparation-cancelled','restart-refused-then-cancelled' -or
        !$Verdict['converter'] -or $Verdict.converter.exit -ne 0 -or
        !$m -or $m.result -ne 'identical' -or $m.exact -isnot [bool] -or !$m.exact -or $m.differences -ne 0 -or
        !$v -or $v.filesystem -ne 'NTFS' -or $v.health -ne 'Healthy' -or
        $v.mounted -isnot [bool] -or !$v.mounted -or $v.disk_offline -isnot [bool] -or $v.disk_offline -or
        $v.disk_read_only -isnot [bool] -or $v.disk_read_only) {
        throw "Cannot confirm a healthy, exactly compared NTFS volume at V: after cancellation of $($Verdict.name)"
    }
}

# Only a completed cancellation with its exact NTFS comparison can identify
# the private working image that was open during a VM power cut.
function Get-CancelledFixtureShadow([Collections.IDictionary]$Verdict, [string]$Scratch, [guid]$Partition) {
    if ($Verdict.outcome -ne 'preparation-cancelled-after-power-off' -or
        $Verdict.interruption -ne 'vm turned off' -or !$Verdict.after_power_off.reattached -or
        $Verdict.converter.exit -ne 0 -or $Verdict.manifest.result -ne 'identical' -or
        $Verdict.manifest.exact -ne $true -or $Verdict.manifest.differences -ne 0 -or
        $Verdict.volume_after.filesystem -ne 'NTFS' -or $Verdict.volume_after.health -ne 'Healthy' -or
        !$Verdict.volume_after.mounted -or $Verdict.volume_after.disk_offline -or $Verdict.volume_after.disk_read_only -or
        $Partition -eq [guid]::Empty -or $Scratch -notmatch '^S:\\datalab\\runs\\job-[0-9a-f]{32}$' -or
        $Verdict.working_directory -ine $Scratch -or $Verdict.name -notmatch '^[a-z0-9_.-]+$') { return }
    $command = $Verdict.cancel_arguments
    if ($command.Count -notin 5,6 -or ($command.Count -eq 6 -and $command[5] -ne '--yes') -or
        $command[0] -ne '--recover' -or $command[2] -ne '--recovery-sha256' -or
        $command[3] -notmatch '^[0-9a-f]{64}$' -or $command[4] -ne '--rollback' -or
        $command[1] -notmatch ('^' + [regex]::Escape($Scratch) + '\\[0-9a-f]{32}\\conversion$')) { return }
    $run = [IO.Path]::GetDirectoryName($command[1])
    if (!$Verdict.cancellation_said_of_what_is_left.Contains($run)) { return }
    [pscustomobject]@{ shadow = [IO.Path]::Combine($run, 'shadow.vhdx')
        source = "S:\datalab\$($Verdict.name).vhdx"; disk = $Verdict.after_power_off.source_disk; partition = $Partition }
}
