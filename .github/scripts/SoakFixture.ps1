#Requires -Version 7.2

# Keep the regex collection separate from the runner's [string]$Records.
# The confirmation prompt can share a line with either progress or completion.
function Get-SoakRollbackResultPath([string]$Transcript, [string]$WorkingDirectory) {
    $pattern = '(?im)^(?:Proceed with this resource-profile recovery\? \[y/N\] )?Recovery completed\. Records: ([a-z]:\\ntfs2refs-recovery-[0-9a-f]{32})\s*$'
    $notices = [regex]::Matches($Transcript, $pattern)
    if ($notices.Count -ne 1 -or $WorkingDirectory -notmatch '^[a-z]:\\' -or
        $notices[0].Groups[1].Value.Substring(0,3) -ine $WorkingDirectory.Substring(0,3)) {
        throw 'The rollback did not identify one recovery record directory on the journal volume'
    }
    "$($notices[0].Groups[1].Value)\result.json"
}

# The converter and all recovery attempts share one guard per round.
# Keep the actual Process object until exit is certain. A PID alone can
# be reused by another process between a stop request and cleanup.
function Assert-SoakWorkerStopped([Collections.IDictionary]$Worker) {
    if ($null -ne $Worker.process) {
        throw "Worker exit is unconfirmed for $($Worker.directory). Keep the test image and working storage in place."
    }
}

# Called in finally, including when reading a hold, copying output or
# waiting for the process fails. A request to terminate is asynchronous.
function Complete-SoakWorker([Collections.IDictionary]$Worker) {
    $process = $Worker.process
    if ($null -eq $process) { return }
    try {
        if (!$process.HasExited) {
            try { $process.Kill($true) }
            catch { if (!$process.HasExited) { throw } }
            if (!$process.WaitForExit(30000)) { throw 'The process did not exit after the stop request' }
        }
        if (!$process.HasExited) { throw 'The process still reports that it is running' }
        $exitCode = $process.ExitCode
    } catch {
        throw "Could not confirm exit of worker $($process.Id) for $($Worker.directory). $($_.Exception.Message)"
    }
    $Worker.process = $null
    $exitCode
}

# Read the provider's route before recovery or --list can remove the image. Do not
# trust a disk number inferred from arrival order or a warning message.
function Get-SoakWorkingDisk([string]$Image, [string]$Work, $Target) {
    $file = Get-Item -LiteralPath $Image -ErrorAction Stop
    $root = Get-Item -LiteralPath $Work -ErrorAction Stop
    if ($file.PSIsContainer -or $file.Name -ine 'shadow.vhdx' -or $file.FullName -ine $Image -or
        $file.Directory.Name -notmatch '^[a-f0-9]{32}$' -or $file.Directory.Parent.FullName -ine $root.FullName -or
        (($file.Attributes -bor $file.Directory.Attributes -bor $root.Attributes) -band [IO.FileAttributes]::ReparsePoint)) {
        throw "Unexpected working image $Image under $Work"
    }
    $bound = @(Get-DiskImage -ImagePath $Image -ErrorAction Stop | Get-Disk -ErrorAction Stop)
    if ($bound.Count -ne 1 -or $bound[0].IsBoot -or $bound[0].IsSystem -or
        $bound[0].BusType -ne 'File Backed Virtual' -or !$bound[0].UniqueId -or
        $bound[0].Number -eq $Target.disk_number -or $bound[0].UniqueId -eq $Target.disk_id) {
        throw "Cannot identify a distinct file-backed working disk for $Image"
    }
    $bound[0]
}

function Start-SoakWorkingDetach($Row, [string]$Work, [string]$Image) {
    $scope = $Row.event_observation
    if ($scope['working_detach']) { throw "A working detach has already started for $Image" }
    $disk = Get-SoakWorkingDisk $Image $Work $scope.target
    $others = @{}
    foreach ($item in Get-Disk -ErrorAction Stop) {
        if ($item.UniqueId -and $item.Number -notin $disk.Number, $scope.target.disk_number) {
            $others[[int]$item.Number] = $item.UniqueId
        }
    }
    $scope.working_detach = @{ schema=1; image=$Image; disk_number=[int]$disk.Number; disk_id=$disk.UniqueId
        other_disk_numbers=@(); verified_detached=$false; started_utc=[datetime]::UtcNow.ToString('o'); finished_utc=$null }
    $others
}

function Complete-SoakWorkingDetach($Row, [hashtable]$Others) {
    $receipt = $Row.event_observation.working_detach
    $image = $receipt.image
    try {
        $after = @(Get-Disk -ErrorAction Stop)
        $backing = Get-DiskImage -ImagePath $image -ErrorAction Stop
        if (!$after.Count -or $backing.Attached -isnot [bool] -or $backing.Attached -or
            !(Test-Path -LiteralPath $image -PathType Leaf) -or
            ($after | Where-Object { $_.Number -eq $receipt.disk_number -or $_.UniqueId -ceq $receipt.disk_id })) {
            throw "Working disk $($receipt.disk_number) or its attachment remains, or backing file $image was lost"
        }
        $receipt.other_disk_numbers = @(foreach ($item in $after) {
            if ($item.UniqueId -and $Others[[int]$item.Number] -ceq $item.UniqueId) { [int]$item.Number }
        })
        $receipt.verified_detached = $true
    } finally {
        $receipt.finished_utc = [datetime]::UtcNow.ToString('o')
    }
}

function Close-SoakWorkingDisk($Row, [string]$Work, [string]$Directory, [string]$Converter) {
    if ($Row.attached_before_cleanup.Count -ne 1 -or !$Row.manifest_matches) {
        throw 'Expected one attached working image of a completed listing comparison'
    }
    $image = $Row.attached_before_cleanup[0]
    $others = Start-SoakWorkingDetach $Row $Work $image
    $log = Join-Path $Directory 'list-after-run.txt'
    & $Converter --list 2>&1 | Out-File -LiteralPath $log -Encoding utf8
    if ($LASTEXITCODE -ne 0) { throw "Working volume cleanup probe exited $LASTEXITCODE for $image" }
    if (!(Select-String -LiteralPath $log -SimpleMatch "Detached $image," -Quiet)) {
        throw "No detach confirmation from the listing command for $image"
    }
    Complete-SoakWorkingDetach $Row $others
}

# Only the new VHDX mounted by this round can be taken offline.
function Get-SoakFixtureDisk([Collections.IDictionary]$Target) {
    $file = Get-Item -LiteralPath $Target.image -ErrorAction Stop
    if ($file.PSIsContainer -or $file.FullName -ine $Target.image -or $file.Extension -ine '.vhdx' -or
        (($file.Attributes -bor $file.Directory.Attributes) -band [IO.FileAttributes]::ReparsePoint)) {
        throw "Expected the round's regular VHDX at $($Target.image)"
    }
    $image = Get-DiskImage -ImagePath $file.FullName -ErrorAction Stop
    if (!$image.Attached) { throw "Test disk is no longer attached at $($Target.image)" }
    $disk = @($image | Get-Disk -ErrorAction Stop)
    if ($disk.Count -ne 1 -or $disk[0].Number -ne $Target.disk_number -or $disk[0].BusType -ne 'File Backed Virtual' -or
        $disk[0].IsBoot -or $disk[0].IsSystem -or $disk[0].PartitionStyle -ne 'GPT' -or
        [string]::IsNullOrWhiteSpace($disk[0].UniqueId) -or ($Target.disk_id -and $disk[0].UniqueId -cne $Target.disk_id)) {
        throw "Unexpected disk for $($Target.image), expected disk $($Target.disk_number)"
    }
    $disk[0]
}

function Dismount-SoakFixture([Collections.IDictionary]$Observation, [string]$Letter) {
    $target = $Observation.target
    $disk = Get-SoakFixtureDisk $target
    $part = Get-Partition -DriveLetter $Letter -ErrorAction Stop
    $volume = Get-Volume -Partition $part -ErrorAction Stop
    if (!$target.disk_id -or $disk.IsOffline -or $disk.IsReadOnly -or $part.IsReadOnly -or
        $part.DiskNumber -ne $target.disk_number -or !$part.Guid -or [guid]$part.Guid -eq [guid]::Empty -or
        $part.Guid -ine $target.partition_guid -or $volume.FileSystem -notin 'ReFS', 'NTFS' -or
        !$volume.UniqueId -or $volume.UniqueId -ine $target.volume_id) {
        throw "Cannot flush $($Letter): for $($target.image) on disk $($target.disk_number), partition $($target.partition_guid)"
    }

    $other = @{}
    foreach ($item in Get-Disk -ErrorAction Stop) {
        if ($item.Number -ne $disk.Number -and $item.UniqueId) { $other[[int]$item.Number] = $item.UniqueId }
    }
    $detach = @{
        schema = 1; started_utc = [datetime]::UtcNow.ToString('o'); finished_utc = $null
        image = $target.image; partition = $part.Guid; volume_id = $volume.UniqueId
        disk_number = [int]$disk.Number; disk_id = $disk.UniqueId; other_disk_numbers = @()
        cache_flushed = $false; volumes_absent = $false; verified_detached = $false
    }
    $Observation.detach = $detach
    $phase = 'flushing the test volume'
    try {
        Write-VolumeCache -InputObject $volume -ErrorAction Stop
        $detach.cache_flushed = $true
        $phase = 'removing the test drive letter'
        $null = Get-SoakFixtureDisk $target
        Remove-PartitionAccessPath -InputObject $part -AccessPath "$($Letter):\" -ErrorAction Stop
        $phase = 'taking the test disk offline'
        Set-Disk -InputObject (Get-SoakFixtureDisk $target) -IsOffline $true -ErrorAction Stop
        $phase = 'waiting for the test volume to leave Windows'
        $wait = [Diagnostics.Stopwatch]::StartNew()
        while ($true) {
            $visible = @(Get-Volume -ErrorAction Stop)
            $drives = @([IO.Directory]::GetLogicalDrives())
            if (!$visible.Count -or !$drives.Count -or !(Get-SoakFixtureDisk $target).IsOffline) {
                throw 'Cannot verify the offline disk and its mount points'
            }
            if ($Letter -notin $visible.DriveLetter -and "$($Letter):\" -notin $drives -and $volume.UniqueId -notin $visible.UniqueId) { break }
            if ($wait.Elapsed.TotalSeconds -ge 60) { throw "The offline disk still exposes $($Letter): or $($volume.UniqueId)" }
            Start-Sleep -Milliseconds 100
        }
        $detach.volumes_absent = $true
        $phase = 'detaching the test disk'
        Dismount-DiskImage -ImagePath $target.image -ErrorAction Stop | Out-Null
        $phase = 'verifying removal'
        $after = @(Get-Disk -ErrorAction Stop)
        if (!$after.Count -or ($after | Where-Object { $_.Number -eq $disk.Number -or $_.UniqueId -ceq $disk.UniqueId }) -or
            (Get-DiskImage -ImagePath $target.image -ErrorAction Stop).Attached -or
            !(Test-Path -LiteralPath $target.image -PathType Leaf)) { throw 'Test disk remains attached or its image is missing' }
        $detach.other_disk_numbers = @(foreach ($item in $after) {
            if ($item.UniqueId -and $other[[int]$item.Number] -ceq $item.UniqueId) { [int]$item.Number }
        })
        $detach.verified_detached = $true
    } catch {
        throw "Error $phase for $($target.image) on disk $($disk.Number), partition $($part.Guid). $($_.Exception.Message)"
    } finally {
        $detach.finished_utc = [datetime]::UtcNow.ToString('o')
    }
}

# Warnings generated during dismount can reach the System log after
# Dismount-DiskImage has returned. Retain the union of both reads, even
# when the first query found nothing or the second one failed.
function Save-SoakEvents([datetime]$Started, $Phases, [Collections.IDictionary]$Row, [string]$Directory) {
    $scope = $Row.event_observation
    $events = [ordered]@{}
    foreach ($pass in 1, 2) {
        if ($pass -eq 2) { Start-Sleep -Seconds 2 }
        $end = Get-Date
        $scope.ended_utc = $end.ToUniversalTime().ToString('o')
        try {
            Get-WinEvent -FilterHashtable @{ LogName = 'System'; StartTime = $Started; EndTime = $end } -ErrorAction Stop |
                Where-Object { $_.ProviderName -match 'ReFS|Ntfs|volmgr|disk|storport|FilterManager' -and ($_.Level -le 3 -or $_.Id -in 50, 51, 131, 134) } |
                ForEach-Object { $events[[string]$_.RecordId] = $_ }
        } catch {
            if ($_.FullyQualifiedErrorId -notlike 'NoMatchingEventsFound*') {
                $scope.error = "System event query $pass failed for $($scope.target.image). $($_.Exception.Message)"
                break
            }
        }
        $scope.reads++
    }
    if ($events.Count) {
        $events.Values | ForEach-Object { $_.ToXml() } | Set-Content -LiteralPath (Join-Path $Directory 'storage-events.xml.txt')
    }
    $Row.events = @(foreach ($event in $events.Values) {
        $xml = [xml]$event.ToXml()
        $fields = @($xml.SelectNodes('//*[local-name()="EventData" or local-name()="UserData"]//*[not(*)]') |
            ForEach-Object InnerText)
        $devices = @($fields | Where-Object { $_ -match '^\\Device\\Harddisk\d+\\DR\d+$' } | Sort-Object -Unique)
        $attribution = Get-HostedEventAttribution $fields $scope.target.aliases $scope.target.other_aliases
        $phase = $Phases | Where-Object at -LE $event.TimeCreated | Select-Object -Last 1
        @{ provider = $event.ProviderName; id = $event.Id; record = $event.RecordId; time = $event.TimeCreated
            time_utc = $event.TimeCreated.ToUniversalTime().ToString('o'); level = $event.Level
            storage_device = if ($devices.Count -eq 1) { $devices[0] }
            attribution = $attribution.attribution; volume = $attribution.volume; phase = if ($phase) { $phase.name } }
    })
    $scope.completed = $scope.reads -eq 2 -and !$scope.error
}
