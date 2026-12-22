#Requires -Version 7.2

# The deterministic and seeded rollback holds are all after the apply
# intent, including the ones before the first write. A cancelled preparation
# has no such obligation. Retain just the evidence for the tested partition.
function Get-SoakRollbackProof([Collections.IDictionary]$Receipt) {
    if ($Receipt.kind -cne 'resource-allocation-recovery-v1' -or $Receipt.direction -cne 'rollback' -or
        $Receipt.initial_lifecycle -cne 'apply_intent' -or $Receipt.journal_aborted -isnot [bool] -or
        !$Receipt.journal_aborted -or $Receipt.ntfs_mounted -isnot [bool] -or !$Receipt.ntfs_mounted) {
        throw 'Expected a closed rollback from the apply intent with NTFS mounted'
    }
    @{
        disk_number = $Receipt.source.disk_number
        partition_guid = $Receipt.source.identity.partition_guid
        source_fingerprint_verified = $Receipt.source_fingerprint_verified
        restore_required_selected_bytes_verified = $Receipt.restore_required_selected_bytes_verified
        verified_source_free_bytes = $Receipt.verified_source_free_bytes
        selected_bytes = $Receipt.selected_replay.selected_bytes
        old_restoration_bytes = $Receipt.selected_replay['old_restoration_bytes']
    }
}

function Test-SoakRollbackProof($Proof, $Target) {
    if ($Proof -isnot [Collections.IDictionary] -or $Target -isnot [Collections.IDictionary]) { return $false }
    foreach ($key in 'source_fingerprint_verified','restore_required_selected_bytes_verified') {
        if ($Proof[$key] -isnot [bool] -or !$Proof[$key]) { return $false }
    }
    foreach ($key in 'disk_number','verified_source_free_bytes','selected_bytes') {
        if (($Proof[$key] -isnot [int] -and $Proof[$key] -isnot [long]) -or $Proof[$key] -lt 0) { return $false }
    }
    # The replay reports a smaller restoration length exactly when the
    # journal omits original bytes. Do not accept a spurious zero on that path.
    $restored = $Proof['old_restoration_bytes']
    if ($null -eq $restored) {
        if ($Proof.verified_source_free_bytes -ne 0) { return $false }
    } elseif (($restored -isnot [int] -and $restored -isnot [long]) -or
        $restored -ne $Proof.selected_bytes - $Proof.verified_source_free_bytes) { return $false }
    $partition = [guid]::Empty
    $actual = [guid]::Empty
    $Proof.selected_bytes -gt 0 -and $Proof.verified_source_free_bytes -le $Proof.selected_bytes -and
        $Proof.verified_source_free_bytes % 4096 -eq 0 -and $Proof.disk_number -eq $Target['disk_number'] -and
        [guid]::TryParse([string]$Proof['partition_guid'], [ref]$actual) -and $actual -ne [guid]::Empty -and
        [guid]::TryParse([string]$Target['partition_guid'], [ref]$partition) -and $partition -eq $actual
}

function Get-HostedRoundFailures([Collections.IDictionary]$Row, [switch]$BeforeCleanup) {
    if ($Row.outcome -cnotin 'converted', 'ntfs-as-before') { 'conversion or recovery did not complete' }
    if ($Row.manifest_matches -isnot [bool] -or -not $Row.manifest_matches) { 'manifest comparison did not pass' }
    if ($Row.outcome -ceq 'converted' -and [string]::IsNullOrEmpty($Row.refs_version)) { 'ReFS version was not observed' }
    if ($Row.hold_at -and ($Row.reached_hold -isnot [bool] -or -not $Row.reached_hold)) { 'requested hold was not reached' }

    $observation = $Row.event_observation
    if ($Row['profile'] -ceq 'rollback' -and ($observation -isnot [Collections.IDictionary] -or
        !(Test-SoakRollbackProof $Row['rollback_proof'] $observation['target']))) {
        'missing or inconsistent rollback fingerprint evidence'
    }
    $start = [datetimeoffset]::MinValue
    $end = [datetimeoffset]::MinValue
    $partition = [guid]::Empty
    if ($observation -isnot [Collections.IDictionary] -or $observation.schema -ne 2 -or
        ($observation['reads'] -isnot [int] -and $observation['reads'] -isnot [long]) -or
        $observation.reads -ne 2 -or $observation['error'] -or
        $observation.completed -isnot [bool] -or -not $observation.completed -or $Row.events -isnot [Collections.IList] -or
        $observation.target -isnot [Collections.IDictionary] -or -not $observation.target.image -or
        -not [guid]::TryParse([string]$observation.target.partition_guid, [ref]$partition) -or $partition -eq [guid]::Empty -or
        -not ($observation.target.aliases -match '^\\\\\?\\Volume\{[0-9a-f-]{36}\}[\\]?$') -or
        -not [datetimeoffset]::TryParse($observation.started_utc, [ref]$start) -or
        -not [datetimeoffset]::TryParse($observation.ended_utc, [ref]$end) -or $end -lt $start) {
        'storage event observation is incomplete'
    }
    $aliases = if ($observation -is [Collections.IDictionary] -and $observation.target -is [Collections.IDictionary]) { $observation.target.aliases } else { @() }
    $otherAliases = if ($observation -is [Collections.IDictionary] -and $observation.target -is [Collections.IDictionary]) { $observation.target.other_aliases } else { @() }
    Get-RefsIntegrityFailures $Row.events @($aliases) @($otherAliases)
    if ($observation -is [Collections.IDictionary] -and $observation.target -is [Collections.IDictionary]) {
        $target = $observation.target
        $detach = $observation['detach']
        if ($detach -isnot [Collections.IDictionary] -or !$target['disk_id'] -or !$target['volume_id'] -or
            $target.volume_id -notin $target.aliases -or $target.image -ine $detach['image'] -or
            $detach['volume_id'] -ine $target.volume_id -or $detach['disk_id'] -cne $target.disk_id -or
            ($target['disk_number'] -isnot [int] -and $target['disk_number'] -isnot [long]) -or
            $target.disk_number -ne $detach['disk_number'] -or
            $detach['cache_flushed'] -isnot [bool] -or !$detach.cache_flushed -or
            $detach['volumes_absent'] -isnot [bool] -or !$detach.volumes_absent) {
            'hosted fixture detach is missing or does not match the observed image and volume'
        } else {
            $scope = @{ partition = $target.partition_guid; detach = $detach
                started_utc = $observation.started_utc; ended_utc = $observation.ended_utc }
            Get-IntegrityDetachFailures $scope $Row.events
            Get-WorkingImageDetachFailures $Row
        }
    }
    if (-not $BeforeCleanup -and ($Row.cleanup_ok -isnot [bool] -or -not $Row.cleanup_ok)) { 'cleanup did not pass' }
    if ($Row.retention -eq 'failed') { 'failure evidence retention failed' }
}

# Ended at one of these holds, a run has a guard and a working disk that its
# own cancellation has to detach.
$CancellationHolds = 'preparation-shadow-built', 'preparation-shadow-observed'
# Ended in one of these, it has a working disk and no guard.
$AbandonedScenarios = 'abandoned-shadow', 'abandoned-partition'

# Recovery can remove a recorded shadow. Only a run stopped before its
# guard was written relies on --list to remove the abandoned image.
function Get-WorkingImageDetachFailures([Collections.IDictionary]$Row) {
    $observation = $Row.event_observation
    $images = $Row['attached_before_cleanup']
    $working = $observation['working_detach']
    if ($Row['scenario'] -eq 'handled-preparation' -and ($images -isnot [Collections.IList] -or $images.Count)) {
        'Handled preparation lacks proof that the shadow detached before cleanup'
        return
    }
    $expected = $Row['scenario'] -in $AbandonedScenarios
    $cancelled = $Row['hold_at'] -in $CancellationHolds -or $Row.Contains('attached_before_recovery')
    if ($cancelled) {
        if ($expected -or $images -isnot [Collections.IList] -or $images.Count -or
            $Row['recovery_mode'] -ne 'rollback' -or $Row['outcome'] -ne 'ntfs-as-before' -or
            $Row['attached_before_recovery'] -isnot [Collections.IList] -or $Row.attached_before_recovery.Count -ne 1) {
            'cancellation lacks proof that recovery removed its working image'
            return
        }
        $images = $Row.attached_before_recovery
    }
    if (!$expected -and !$cancelled -and !$working -and
        (!$Row.Contains('attached_before_cleanup') -or ($images -is [Collections.IList] -and !$images.Count))) { return }
    $start = ConvertTo-StorageEventTime $observation['started_utc']
    $end = ConvertTo-StorageEventTime $observation['ended_utc']
    $sourceStart = ConvertTo-StorageEventTime $observation.detach['started_utc']
    if ($working -isnot [Collections.IDictionary] -or $working['schema'] -ne 1 -or
        $images -isnot [Collections.IList] -or $images.Count -ne 1 -or
        $images[0] -isnot [string] -or $images[0] -notmatch '[\\/][0-9a-f]{32}[\\/]shadow\.vhdx$' -or
        $working['image'] -ine $images[0] -or $working['disk_id'] -isnot [string] -or !$working.disk_id -or
        $working.disk_id -eq $observation.target.disk_id -or
        ($working['disk_number'] -isnot [int] -and $working['disk_number'] -isnot [long]) -or
        $working.disk_number -lt 0 -or $working.disk_number -eq $observation.target.disk_number -or
        $working['verified_detached'] -isnot [bool] -or !$working.verified_detached -or
        $working['other_disk_numbers'] -isnot [Collections.IList] -or
        $working.disk_number -in $working.other_disk_numbers -or $observation.target.disk_number -in $working.other_disk_numbers) {
        'working image detach is missing or inconsistent'
        return
    }
    $from = ConvertTo-StorageEventTime $working['started_utc']
    $until = ConvertTo-StorageEventTime $working['finished_utc']
    if (!$start -or !$end -or !$sourceStart -or !$from -or !$until -or
        $from -lt $start -or $until -lt $from -or $until -gt $sourceStart -or $sourceStart -gt $end -or
        ($working.other_disk_numbers | Where-Object {
            ($_ -isnot [int] -and $_ -isnot [long]) -or $_ -lt 0 -or $_ -notin $observation.detach.other_disk_numbers
        } | Measure-Object).Count) {
        'working image detach interval or device evidence is incomplete'
        return
    }
    if ($expected) {
        $probe = $Row['working_image_probe']
        if ($probe -isnot [Collections.IDictionary] -or $probe['image'] -ine $working.image -or
            $probe['disk_number'] -ne $working.disk_number -or $probe['disk_id'] -cne $working.disk_id -or
            ($probe['exit'] -isnot [int] -and $probe['exit'] -isnot [long]) -or $probe.exit -ne 0 -or
            $probe['remained_attached'] -isnot [bool] -or !$probe.remained_attached) {
            'diagnosis did not preserve the abandoned working image'
        }
    }
    # The fixture's own check takes over at its recorded start. Late
    # publication is covered by the two reads of the complete System log.
    Get-RemovalEventFailures $Row.events $start $end $working $from 'working image detach' $sourceStart
}

function Get-RefsIntegrityFailures($Events, [string[]]$Aliases, [string[]]$OtherAliases) {
    foreach ($event in $Events) {
        if ($event -isnot [Collections.IDictionary] -or -not $event.provider -or $null -eq $event.id) {
            'storage event observation contains an invalid event record'
            continue
        }
        # A delayed write failure may name only a relative file path and
        # arrive after recovery has detached the working image.
        if ($event.provider -match 'ReFS' -and $event.id -in 50, 131, 134) {
            $observed = Get-HostedEventAttribution @($event.volume) $Aliases $OtherAliases
            if ($event.attribution -ceq 'other' -and $observed.attribution -ceq 'other' -and $event.phase) { continue }
            if ($event.attribution -ceq 'target' -and $observed.attribution -ceq 'target' -and $event.phase) {
                "ReFS event $($event.id) on $($event.volume) during $($event.phase)"
            } else { "Unattributed ReFS event $($event.id); qualification is inconclusive" }
        }
    }
}

# JSON readers may return either an ISO string or a DateTime. Passing a
# DateTime through its default string representation drops subsecond ticks.
function ConvertTo-StorageEventTime($Value) {
    if ($Value -is [datetime] -or $Value -is [datetimeoffset]) { return [datetimeoffset]$Value }
    $time = [datetimeoffset]::MinValue
    if ($Value -is [string] -and [datetimeoffset]::TryParse($Value, [ref]$time)) { return $time }
}

function Get-IntegrityDetachFailures($Scope, $Events, [switch]$RequireSnapshot) {
    if ($Scope -isnot [Collections.IDictionary]) { 'missing fixture detach observation'; return }
    $detach = $Scope.detach
    if ($detach -isnot [Collections.IDictionary]) { 'missing fixture detach observation'; return }
    $windowStart = ConvertTo-StorageEventTime $Scope['started_utc']
    $windowEnd = ConvertTo-StorageEventTime $Scope['ended_utc']
    $detachStart = ConvertTo-StorageEventTime $detach['started_utc']
    $detachEnd = ConvertTo-StorageEventTime $detach['finished_utc']
    if ($detach.schema -ne 1 -or
        $detach.verified_detached -isnot [bool] -or !$detach.verified_detached -or
        !$detach.partition -or $detach.partition -ne $Scope.partition -or
        ($detach.disk_number -isnot [int] -and $detach.disk_number -isnot [long]) -or $detach.disk_number -lt 0 -or
        $detach.other_disk_numbers -isnot [Collections.IList] -or $detach.disk_number -in $detach.other_disk_numbers -or
        !$windowStart -or !$windowEnd -or !$detachStart -or !$detachEnd -or
        $windowStart -gt $detachStart -or $detachStart -gt $detachEnd -or $detachEnd -gt $windowEnd) {
        'fixture detach observation is incomplete'
        return
    }
    foreach ($number in $detach.other_disk_numbers) {
        if (($number -isnot [int] -and $number -isnot [long]) -or $number -lt 0) {
            'fixture detach observation contains an invalid other disk number'
            return
        }
    }
    Get-RemovalEventFailures $Events $windowStart $windowEnd $detach $detachStart 'fixture detach'
    $source = $Scope['snapshot']
    if (!$RequireSnapshot -and $null -eq $source) { return }
    if ($source -isnot [Collections.IDictionary]) { 'missing source snapshot observation'; return }
    $begin = ConvertTo-StorageEventTime $source['started_utc']
    $removed = ConvertTo-StorageEventTime $source['detached_utc']
    $returned = ConvertTo-StorageEventTime $source['finished_utc']
    if ($source['schema'] -ne 1 -or !$source['disk_id'] -or $source['partition'] -ne $Scope.partition -or
        $source['verified_detached'] -isnot [bool] -or !$source.verified_detached -or
        $source['locked_and_dismounted'] -isnot [bool] -or !$source.locked_and_dismounted -or
        $source['file_id'] -notmatch '^[a-f0-9]{32}$' -or $source.file_id -eq ('0' * 32) -or
        $source['sha256'] -notmatch '^[a-f0-9]{64}$' -or
        ($source['bytes'] -isnot [int] -and $source['bytes'] -isnot [long]) -or $source.bytes -le 0 -or
        ($source['disk_number'] -isnot [int] -and $source['disk_number'] -isnot [long]) -or $source.disk_number -lt 0 -or
        $source['other_disk_numbers'] -isnot [Collections.IList] -or $source.disk_number -in $source.other_disk_numbers -or
        !$begin -or !$removed -or !$returned -or $begin -lt $windowStart -or $removed -lt $begin -or
        $returned -lt $removed -or $returned -gt $detachStart) {
        'source snapshot observation is incomplete'
        return
    }
    foreach ($number in $source.other_disk_numbers) {
        if (($number -isnot [int] -and $number -isnot [long]) -or $number -lt 0) {
            'source snapshot contains an invalid other disk number'
            return
        }
    }
    # Each attachment has its own disk number and observation window.
    # Include records delivered after the file was copied and reattached.
    Get-RemovalEventFailures $Events $windowStart $windowEnd $source $begin 'source snapshot' ($returned.AddTicks(1))
}

function Get-RemovalEventFailures($Events, $windowStart, $windowEnd, $detach, $detachStart, [string]$phase, $nextStart = $null) {
    foreach ($event in $Events) {
        if ($event -isnot [Collections.IDictionary]) { continue }
        if ($event.provider -ieq 'disk' -and $event.id -eq 51) { $label = 'Disk event 51' }
        elseif ($event.provider -match '^(Microsoft-Windows-)?FilterManager$' -and $event.id -eq 3) { $label = 'FilterManager event 3' }
        else { continue }
        $time = ConvertTo-StorageEventTime $event['time_utc']
        if (!$time -or $time -lt $windowStart -or $time -gt $windowEnd) {
            "$label has no valid time in the observation window"
            continue
        }
        if ($time -lt $detachStart -or ($nextStart -and $time -ge $nextStart)) { continue }
        $number = 0L
        if ($event['storage_device'] -isnot [string] -or $event.storage_device -notmatch '^\\Device\\Harddisk(\d+)\\DR\d+$' -or
            -not [long]::TryParse($Matches[1], [ref]$number)) {
            "$label during $phase has no attributable device"
        } elseif ($number -eq $detach.disk_number) {
            "$label on $($event.storage_device) during $phase"
        } elseif ($number -notin $detach.other_disk_numbers) {
            "$label on unverified device $($event.storage_device) during $phase"
        }
    }
}

function Assert-HostedRoundPassed([Collections.IDictionary]$Row, [string]$Label) {
    $problems = @(Get-HostedRoundFailures $Row)
    if ($Row.passed -isnot [bool] -or -not $Row.passed -or $Row.failures -isnot [Collections.IList] -or $Row.failures.Count -or $problems.Count) {
        throw "Invalid hosted qualification verdict for ${Label}: $($problems -join ', ')"
    }
}

# Map a volume GUID path or kernel volume name, never a bare drive letter.
function Get-HostedEventAttribution([string[]]$Fields, [string[]]$Aliases, [string[]]$OtherAliases) {
    $volumes = @($Fields | Where-Object { $_ -match '^(?:\\Device\\HarddiskVolume\d+|\\\\\?\\Volume\{[0-9a-f-]{36}\}[\\]?)$' } |
        ForEach-Object { $_.TrimEnd('\') } | Sort-Object -Unique)
    $target = @($Aliases | Where-Object { $_ } | ForEach-Object { $_.TrimEnd('\') })
    $matchesTarget = @($volumes | Where-Object { $_ -in $target })
    if ($matchesTarget.Count -and $matchesTarget.Count -eq $volumes.Count) {
        return @{ attribution = 'target'; volume = $matchesTarget[0] }
    }
    # Only a positively observed other volume GUID can rule out the test
    # volume. Kernel volume numbers can change during mount transitions.
    if ($volumes.Count -eq 1 -and $volumes[0] -match '^\\\\\?\\Volume\{' -and
        $volumes[0] -in @($OtherAliases | Where-Object { $_ } | ForEach-Object { $_.TrimEnd('\') })) {
        return @{ attribution = 'other'; volume = $volumes[0] }
    }
    @{ attribution = 'unresolved'; volume = $null }
}
