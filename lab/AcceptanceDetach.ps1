# For data fixtures created inside the disposable guest. MBR has no GPT
# partition GUID. Its original signature and partition geometry are mandatory.
function Invoke-AcceptanceDetach($Session, [string]$Name, [guid]$Partition, [int]$DiskNumber,
    [ValidateSet('ReFS','NTFS')][string]$ExpectedFileSystem = 'ReFS', $Siblings = $null,
    [ValidateSet('vhd','vhdx')][string]$Container = 'vhdx', [switch]$AfterUse, [switch]$LeaveOffline,
    [Collections.IDictionary]$NtfsSnapshot, [Collections.IDictionary]$MbrBinding) {
    $locks = if ($AfterUse -or $NtfsSnapshot -or $MbrBinding) { Get-Content -LiteralPath "$PSScriptRoot\guest\UseVolumeLock.ps1" -Raw -ErrorAction Stop }
    if ($MbrBinding -and ($Partition -ne [guid]::Empty -or $MbrBinding.style -ne 'mbr' -or
        $MbrBinding.disk -ne $DiskNumber -or !$MbrBinding.signature -or !$MbrBinding.id -or !$MbrBinding.volume -or
        $Siblings -or $NtfsSnapshot -or $LeaveOffline -or !$locks)) {
        throw "Incomplete or conflicting MBR binding for $Name on disk $DiskNumber"
    }
    if ($NtfsSnapshot -and ($AfterUse -or $Siblings -or $ExpectedFileSystem -ne 'NTFS' -or $Container -ne 'vhdx' -or !$locks)) {
        throw "Expected a single NTFS data fixture for the snapshot of $Name"
    }
    if ($AfterUse -and (!$locks -or $ExpectedFileSystem -ne 'ReFS')) { throw "Cannot lock the used ReFS fixture $Name" }
    if ($LeaveOffline -and (!$AfterUse -or $Container -ne 'vhdx')) { throw 'Only an accepted guest VHDX may wait for restart' }
    Invoke-Command -Session $Session -ArgumentList $Name, $Partition, $DiskNumber, $ExpectedFileSystem, $Siblings, $Container, $locks, ([bool]$LeaveOffline), $NtfsSnapshot, $MbrBinding -ErrorAction Stop -ScriptBlock {
        param($name, $partitionGuid, $diskNumber, $expected, $peers, $container, $locks, $leaveOffline, $snapshot, $mbr)
        # Keep Stop local. Later native commands in this session write warnings to stderr.
        & {
            $ErrorActionPreference = 'Stop'
            $base = Get-Item -LiteralPath 'S:\datalab'
            $file = Get-Item -LiteralPath "S:\datalab\$name.$container"
            if ($file.PSIsContainer -or $file.Directory.FullName -ine $base.FullName -or $file.Name -ine "$name.$container" -or
                (($file.Attributes -bor $base.Attributes) -band [IO.FileAttributes]::ReparsePoint) -or
                (!$mbr -and [guid]$partitionGuid -eq [guid]::Empty) -or $diskNumber -lt 0) {
                throw "Invalid guest fixture or partition for $name"
            }
            function Get-AcceptanceDisk {
                $image = Get-DiskImage -ImagePath $file.FullName
                if (!$image.Attached) { throw "Fixture $name is no longer attached" }
                $disk = @($image | Get-Disk)
                if ($disk.Count -ne 1 -or $disk[0].Number -ne $diskNumber -or $disk[0].IsBoot -or $disk[0].IsSystem -or
                    $disk[0].BusType -ne 'File Backed Virtual' -or
                    (!$mbr -and $disk[0].PartitionStyle -ne 'GPT') -or
                    ($mbr -and ($disk[0].PartitionStyle -ne 'MBR' -or $disk[0].UniqueId -cne $mbr.id -or
                        $disk[0].Signature -ne $mbr.signature -or $disk[0].IsReadOnly))) {
                    throw "Unexpected device for $($file.FullName) on disk $diskNumber"
                }
                $disk[0]
            }
            function Assert-MbrFixturePartition($part, $volume, $pin, $letter) {
                if (!$pin -or !$pin.volume -or $part.DiskNumber -ne $diskNumber -or $part.DriveLetter -ne $letter -or
                    $part.PartitionNumber -ne $pin.partition -or $part.Offset -ne $pin.offset -or $part.Size -ne $pin.bytes -or
                    [int]$part.MbrType -ne 7 -or $part.IsBoot -or $part.IsSystem -or $part.IsReadOnly -or
                    $volume.UniqueId -ine $pin.volume) {
                    throw "MBR identity changed for $($file.FullName) on disk $diskNumber partition $($part.PartitionNumber) at $letter"
                }
            }
            function Wait-AcceptanceOffline($original, [string[]]$letters, [string[]]$volumeIds, [scriptblock]$drives) {
                # Removing a drive letter does not remove the volume. The
                # read-only sibling keeps its letter until the whole disk
                # goes offline. Do not open any departing volume.
                $wait = [Diagnostics.Stopwatch]::StartNew()
                $observations = 0
                while ($true) {
                    $observations++
                    $visible = @(Get-Volume -ErrorAction Stop)
                    if (!$visible.Count) { throw 'Windows reported no volumes while confirming removal' }
                    $paths = @(& $drives)
                    if (!$paths.Count) { throw 'Windows reported no drives while confirming removal' }
                    $pending = @(
                        foreach ($letter in $letters) {
                            if ("$($letter):\" -in $paths -or $letter -in $visible.DriveLetter) { "$($letter):" }
                        }
                        foreach ($id in $volumeIds) {
                            if ($id -in $visible.UniqueId) { $id }
                        }
                    )
                    $held = Get-AcceptanceDisk
                    if (!$held.IsOffline -or $held.UniqueId -cne $original.UniqueId) {
                        throw "Expected disk $($original.Number) to stay offline with identity $($original.UniqueId)"
                    }
                    if (!$pending.Count) { return $observations }
                    if ($wait.Elapsed.TotalSeconds -ge 60) {
                        throw "The offline disk still exposes $($pending -join ', ')"
                    }
                    Start-Sleep -Milliseconds 100
                }
            }
            function Read-AcceptanceEvents([datetime]$from) {
                # Events timestamped during detach can be queued when the
                # provider returns. Keep the first read even if the next fails.
                $seen = [ordered]@{}
                $reads = 0
                $reason = $null
                foreach ($pass in 1, 2) {
                    if ($pass -eq 2) { Start-Sleep -Seconds 2 }
                    $end = Get-Date
                    try {
                        Get-WinEvent -FilterHashtable @{LogName='System'; StartTime=$from; EndTime=$end} -ErrorAction Stop |
                            Where-Object { $_.ProviderName -match 'ReFS|Ntfs|volmgr|volsnap|disk|storport|VHD|FilterManager' -and
                                ($_.Level -le 3 -or $_.Id -in 50, 51, 131, 134, 135) } |
                            ForEach-Object {
                                $seen[[string]$_.RecordId] = @{ provider=$_.ProviderName; id=$_.Id; level=$_.Level; time=$_.TimeCreated
                                    time_utc=$_.TimeCreated.ToUniversalTime().ToString('o'); record=$_.RecordId; xml=$_.ToXml() }
                            }
                    } catch {
                        if ($_.FullyQualifiedErrorId -notlike 'NoMatchingEventsFound*') {
                            $reason = "System event query $pass failed. $($_.Exception.Message)"
                            break
                        }
                    }
                    $reads++
                }
                @{ events=@($seen.Values); reads=$reads; ended=$end; error=$reason }
            }
            $target = Get-AcceptanceDisk
            $part = Get-Partition -DriveLetter V
            $volume = $part | Get-Volume
            if ($part.DiskNumber -ne $diskNumber -or (!$mbr -and [guid]$part.Guid -ne $partitionGuid) -or $target.IsOffline -or
                $volume.FileSystem -ne $expected -or [string]::IsNullOrWhiteSpace($target.UniqueId) -or
                [string]::IsNullOrWhiteSpace($volume.UniqueId)) {
                throw "V: does not match $($file.FullName) partition $partitionGuid with $expected"
            }
            $snapshotId = $null
            if ($snapshot) {
                if ($target.UniqueId -cne $snapshot.id -or $target.Location -ine $file.FullName -or
                    $part.PartitionNumber -ne $snapshot.partition -or $part.Offset -ne $snapshot.offset -or
                    $part.Size -ne $snapshot.bytes -or $part.IsBoot -or $part.IsSystem -or $part.IsReadOnly -or $target.IsReadOnly) {
                    throw "Source identity changed before snapshot of $($file.FullName) on disk $diskNumber"
                }
                $id = (& fsutil.exe file queryfileid $file.FullName 2>&1 | Out-String).Trim()
                if ($LASTEXITCODE -or $id -notmatch '\b0x([a-f0-9]{32})\b' -or $Matches[1] -eq ('0' * 32)) {
                    throw "Cannot identify $($file.FullName) for snapshot ($LASTEXITCODE). $id"
                }
                $snapshotId = $Matches[1]
            }

            # Bind the two lettered siblings to the original test image before
            # flushing anything. Leave the read-only volume and the unlettered
            # partitions untouched. Windows closes them with their parent disk.
            $observed = $null
            $letters = @('V')
            $ids = @($volume.UniqueId)
            if ($mbr) {
                Assert-MbrFixturePartition $part $volume $mbr 'V'
                if ($mbr.beside) {
                    $w = Get-Partition -DriveLetter W
                    $ordinary = $w | Get-Volume
                    Assert-MbrFixturePartition $w $ordinary $mbr.beside 'W'
                    if ($ordinary.FileSystem -ne 'NTFS' -or $ordinary.FileSystemLabel -ne 'BESIDE' -or
                        $w.PartitionNumber -eq $part.PartitionNumber -or $ordinary.UniqueId -eq $volume.UniqueId) {
                        throw "Unexpected NTFS neighbor on W: for $($file.FullName)"
                    }
                    $letters += 'W'
                    $ids += $ordinary.UniqueId
                }
                if (@(Get-Partition -DiskNumber $diskNumber).Count -ne $letters.Count) {
                    throw "Unexpected MBR partition count on disk $diskNumber for $($file.FullName)"
                }
            }
            if ($peers) {
                $w = Get-Partition -DriveLetter W
                $x = Get-Partition -DriveLetter X
                if ($w.DiskNumber -ne $diskNumber -or $x.DiskNumber -ne $diskNumber -or
                    [guid]$w.Guid -ne [guid]$peers.w -or [guid]$x.Guid -ne [guid]$peers.x -or
                    [guid]$w.Guid -eq [guid]::Empty -or [guid]$x.Guid -eq [guid]::Empty -or
                    $w.Guid -eq $x.Guid -or $w.Guid -eq $part.Guid -or $x.Guid -eq $part.Guid) {
                    throw "The sibling identities changed for $($file.FullName)"
                }
                $ordinary = $w | Get-Volume
                $protected = $x | Get-Volume
                if ($ordinary.FileSystemLabel -ne 'SIBLING-A' -or $protected.FileSystemLabel -ne 'SIBLING-B' -or
                    $ordinary.FileSystem -ne 'NTFS' -or $protected.FileSystem -ne 'NTFS' -or !$x.IsReadOnly -or
                    [string]::IsNullOrWhiteSpace($ordinary.UniqueId) -or [string]::IsNullOrWhiteSpace($protected.UniqueId) -or
                    $ordinary.UniqueId -eq $protected.UniqueId -or $volume.UniqueId -in $ordinary.UniqueId, $protected.UniqueId) {
                    throw "The two NTFS siblings or the protection on X: changed for $name"
                }
                $observed = @{ w=$w.Guid; x=$x.Guid; read_only=$true }
                $letters += 'W','X'
                $ids += $ordinary.UniqueId, $protected.UniqueId
            }
            $otherBefore = @{}
            foreach ($disk in Get-Disk -ErrorAction Stop) {
                if ($disk.Number -ne $diskNumber -and $disk.UniqueId) { $otherBefore[[int]$disk.Number] = $disk.UniqueId }
            }
            $otherNumbers = @()
            $start = Get-Date
            $timer = [Diagnostics.Stopwatch]::StartNew()
            $beforeDetach = $null
            $last = @{ locked_and_dismounted = $false; started_utc = $null }
            $offlineObservations = $null
            $failure = $null
            $absent = $false
            $phase = 'flushing writable volumes'
            try {
                Write-VolumeCache -InputObject $volume
                if ($letters -contains 'W') { Write-VolumeCache -InputObject $ordinary }
                $phase = 'unmounting'
                $current = Get-AcceptanceDisk
                if ($current.UniqueId -cne $target.UniqueId) { throw "Disk changed before unmounting $name" }
                Remove-PartitionAccessPath -InputObject $part -AccessPath 'V:\'
                if ($letters -contains 'W') { Remove-PartitionAccessPath -InputObject $w -AccessPath 'W:\' }
                if (Get-Partition -DriveLetter V -ErrorAction SilentlyContinue) { throw "V: remains assigned after unmounting $name" }
                $phase = 'taking the disk offline'
                $remaining = Get-AcceptanceDisk
                if ($remaining.UniqueId -cne $target.UniqueId) { throw "Disk changed before taking $name offline" }
                if ($locks) {
                    . ([scriptblock]::Create($locks))
                    $peerLock = $null
                    try {
                        if ($mbr -and $mbr.beside) {
                            $peerLock = Open-UseVolumeLock $remaining $w $ordinary -MbrNtfs
                            if (!$peerLock -or $peerLock.IsClosed -or $peerLock.IsInvalid) { throw 'Missing MBR neighbor lock' }
                        }
                        Set-LockedFixtureOffline $remaining $part $volume $last -NtfsSnapshot:([bool]$snapshot) -MbrNtfs:($mbr -and $expected -eq 'NTFS')
                    } finally { if ($peerLock) { $peerLock.Dispose() } }
                } else {
                    Set-Disk -InputObject $remaining -IsOffline $true
                }
                $phase = 'waiting for the fixture volumes to disappear'
                $offlineObservations = Wait-AcceptanceOffline $target $letters $ids { [IO.Directory]::GetLogicalDrives() }
                $beforeDetach = $timer.ElapsedMilliseconds
                if (!$leaveOffline) {
                    $phase = 'detaching'
                    Dismount-DiskImage -ImagePath $file.FullName | Out-Null
                    $timer.Stop()
                    $phase = 'verifying detach'
                    if ((Get-DiskImage -ImagePath $file.FullName).Attached -or !(Test-Path -LiteralPath $file.FullName -PathType Leaf)) {
                        throw 'Image still attached or backing file missing'
                    }
                    if (Get-Partition -ErrorAction Stop | Where-Object { $_.DriveLetter -in $letters }) { throw 'A fixture drive letter remains' }
                    $after = @(Get-Disk -ErrorAction Stop)
                    if (!$after.Count) { throw 'Windows reported no disks while verifying detach' }
                    if ($after | Where-Object { $_.Number -eq $diskNumber -or $_.UniqueId -ceq $target.UniqueId }) {
                        throw 'The device is still enumerated'
                    }
                    # A different disk number excludes the fixture only when its
                    # identity remained stable on both sides of removal.
                    $otherNumbers = @(foreach ($disk in $after) {
                        if ($disk.UniqueId -and $otherBefore[[int]$disk.Number] -ceq $disk.UniqueId) { [int]$disk.Number }
                    })
                    $absent = $true
                }
            } catch {
                $failure = "$phase failed for $($file.FullName) on disk $diskNumber. $($_.Exception.Message)"
            } finally {
                $timer.Stop()
            }
            $detachMs = $null
            if (!$leaveOffline -and $null -ne $beforeDetach) { $detachMs = $timer.ElapsedMilliseconds - $beforeDetach }
            $log = Read-AcceptanceEvents $start
            $identity = if ($mbr) { $part.PartitionNumber } else { ([guid]$partitionGuid).ToString() }
            @{image=$file.FullName; disk=$diskNumber; partition=$identity; filesystem=$volume.FileSystem; siblings=$observed
                signature=$target.Signature; partition_offset=$part.Offset; partition_bytes=$part.Size
                schema=1; disk_number=$diskNumber; other_disk_numbers=$otherNumbers
                locked_and_dismounted=$last.locked_and_dismounted; snapshot_file_id=$snapshotId
                offline_observations=$offlineObservations; offline_volumes=$ids
                started_utc=$start.ToUniversalTime().ToString('o'); finished_utc=$log.ended.ToUniversalTime().ToString('o')
                disk_id=$target.UniqueId; awaiting_restart=($leaveOffline -and !$failure -and $null -ne $beforeDetach)
                unmount_ms=$beforeDetach; detach_ms=$detachMs
                device_absent=$absent; failure=$failure; event_error=$log.error; event_reads=$log.reads
                verified_detached=($absent -and !$failure); events=$log.events}
        }
    }
}

# Save the guest XML before judging the result or retiring the image. In
# this isolated test a warning of uncertain origin needs investigation too.
function Assert-AcceptanceOffline($Record, [string]$Name, [guid]$Partition, [int]$DiskNumber,
    [ValidateSet('ReFS','NTFS')][string]$ExpectedFileSystem = 'ReFS', $Siblings = $null,
    [ValidateSet('vhd','vhdx')][string]$Container = 'vhdx', [switch]$AfterUse, [Collections.IDictionary]$MbrBinding) {
    $from = [datetimeoffset]::MinValue
    $to = [datetimeoffset]::MinValue
    if ($Record.failure -or $Record.event_error) {
        throw "Detach observation failed for $Name on disk $DiskNumber. $($Record.failure) $($Record.event_error) See acceptance-detach.json."
    }
    if ($MbrBinding) {
        if ($Siblings -or $Partition -ne [guid]::Empty -or $MbrBinding.style -ne 'mbr' -or
            $MbrBinding.disk -ne $DiskNumber -or !$MbrBinding.signature -or $Record.signature -ne $MbrBinding.signature -or
            !$MbrBinding.id -or $Record.disk_id -cne $MbrBinding.id -or !$MbrBinding.volume -or
            $Record.partition -ne $MbrBinding.partition -or $Record.partition_offset -ne $MbrBinding.offset -or
            $Record.partition_bytes -ne $MbrBinding.bytes -or $Record.locked_and_dismounted -isnot [bool] -or
            !$Record.locked_and_dismounted) { throw "Invalid MBR detach observation for $Name on disk $DiskNumber" }
    } elseif ([guid]$Record.partition -ne $Partition -or $Partition -eq [guid]::Empty) {
        throw "Missing or changed GPT partition before removal of $Name"
    }
    if ($Record.image -ine "S:\datalab\$Name.$Container" -or $Record.disk -ne $DiskNumber -or
        $Record.filesystem -ine $ExpectedFileSystem -or
        ![datetimeoffset]::TryParse($Record.started_utc, [ref]$from) -or
        ![datetimeoffset]::TryParse($Record.finished_utc, [ref]$to) -or $from -gt $to -or
        ($Record.event_reads -isnot [int] -and $Record.event_reads -isnot [long]) -or
        $Record.event_reads -ne 2 -or $Record.events -isnot [Collections.IList] -or
        ($AfterUse -and ($ExpectedFileSystem -ne 'ReFS' -or $Record.locked_and_dismounted -isnot [bool] -or !$Record.locked_and_dismounted))) {
        throw "Incomplete detach observation for $Name"
    }
    if ($Siblings -and (!$Record.siblings -or [guid]$Record.siblings.w -ne [guid]$Siblings.w -or
        [guid]$Record.siblings.x -ne [guid]$Siblings.x -or $Record.siblings.read_only -ne $true)) {
        throw "Incomplete sibling evidence for $Name"
    }
    $expectedCount = if ($Siblings) { 3 } elseif ($MbrBinding -and $MbrBinding.beside) { 2 } else { 1 }
    if (($Record.offline_observations -isnot [int] -and $Record.offline_observations -isnot [long]) -or
        $Record.offline_observations -lt 1 -or $Record.offline_volumes -isnot [Collections.IList] -or
        $Record.offline_volumes.Count -ne $expectedCount) {
        throw "Missing volume departure evidence for $Name on disk $DiskNumber"
    }
    $seen = @()
    foreach ($id in $Record.offline_volumes) {
        if ($id -isnot [string] -or [string]::IsNullOrWhiteSpace($id) -or $id -in $seen) {
            throw "Invalid offline volume identity for $Name on disk $DiskNumber"
        }
        $seen += $id
    }
    if ($MbrBinding -and ($seen[0] -ine $MbrBinding.volume -or
        ($MbrBinding.beside -and $seen[1] -ine $MbrBinding.beside.volume))) {
        throw "Unverified MBR volume departure for $Name"
    }
    foreach ($event in $Record.events) {
        if (!$event.provider -or !$event.id -or !$event.xml -or $event.level -notin 0,1,2,3,4,5) {
            throw "Incomplete storage event during detach of $Name"
        }
        # Include filter errors even when the image disappeared and no Disk
        # 51 followed. Keep the full XML and the independent listing verdict.
        if ($event.level -le 3 -or ($event.provider -ieq 'disk' -and $event.id -eq 51) -or
            ($event.provider -match 'ReFS' -and $event.id -in 50, 131, 134, 135)) {
            throw "$($event.provider) event $($event.id) (level $($event.level)) during detach of $($Record.image) on disk $DiskNumber. See acceptance-detach.json."
        }
    }
}

function Assert-AcceptanceDetach($Record, [string]$Name, [guid]$Partition, [int]$DiskNumber,
    [ValidateSet('ReFS','NTFS')][string]$ExpectedFileSystem = 'ReFS', $Siblings = $null,
    [ValidateSet('vhd','vhdx')][string]$Container = 'vhdx', [switch]$AfterUse, [Collections.IDictionary]$MbrBinding) {
    Assert-AcceptanceOffline @PSBoundParameters
    if ($Record.verified_detached -isnot [bool] -or !$Record.verified_detached -or
        $Record.device_absent -isnot [bool] -or !$Record.device_absent) {
        throw "Missing proof of device removal for $Name on disk $DiskNumber. See acceptance-detach.json."
    }
}
