# An optional path for the isolated control OS. Windows releases guest
# VHDX attachments during orderly shutdown. Never retry a failed detach
# through this path, since a restart could hide the original evidence.
function Assert-FixtureRestartGuest($Session, [guid]$VmId) {
    $vm = Get-VM -Id $VmId -ErrorAction Stop
    if ($VmId -eq [guid]::Empty -or $Session.VMId -ne $VmId -or $Session.State -ne 'Opened' -or
        $vm.State -ne 'Running' -or $vm.Generation -ne 2 -or
        (Get-VMNetworkAdapter -VM $vm -ErrorAction Stop) -or
        (Get-VMFirmware -VM $vm -ErrorAction Stop).SecureBoot -ne 'On') {
        throw "Restart requires a direct session to the isolated Secure Boot lab VM $VmId"
    }
}

function Get-FixtureLogAnchor($Session) {
    Invoke-Command -Session $Session -ErrorAction Stop -ScriptBlock {
        $last = Get-WinEvent -LogName System -MaxEvents 1 -ErrorAction Stop
        if (!$last.RecordId -or !$last.TimeCreated) { throw 'Cannot identify the System log before the use test' }
        @{ record=$last.RecordId; time_utc=$last.TimeCreated.ToUniversalTime().ToString('o')
            provider=$last.ProviderName; id=$last.Id }
    }
}

# Prove that the only attachment to be lost at restart is the fixture
# already locked, dismounted and taken offline. Refuse substitutions even
# if Windows assigns the same drive letters or disk number after startup.
function Get-FixtureRestartState($Session, $Record, [switch]$After) {
    $checkImage = if ($After) { Get-Content -Raw -LiteralPath "$PSScriptRoot\guest\Confirm-RestartImage.ps1" -ErrorAction Stop }
    Invoke-Command -Session $Session -ArgumentList $Record, ([bool]$After), $checkImage -ErrorAction Stop -ScriptBlock {
        param($receipt, $after, $checkImage)
        $ErrorActionPreference = 'Stop'
        function Assert-DepartingPartitions($binding, $partitions, $letters, [bool]$afterRestart) {
            if (!$partitions.Count) { throw 'Windows returned no partitions during restart verification' }
            $seen = $false
            foreach ($part in $partitions) {
                if ($part.DriveLetter -in $letters) { throw "The fixture still exposes $($part.DriveLetter):" }
                if (!$part.Guid -or [guid]$part.Guid -ne [guid]$binding.partition) { continue }
                # An offline disk may still expose its GPT. It must be the
                # original disk until shutdown, and absent after startup.
                if ($afterRestart -or $seen -or $part.DiskNumber -ne $binding.disk -or
                    ($part.DriveLetter -and $part.DriveLetter -ne [char]0)) {
                    throw "Unexpected partition $($part.Guid) on disk $($part.DiskNumber) for $($binding.image)"
                }
                $seen = $true
            }
        }
        $path = $receipt.image
        $file = Get-Item -LiteralPath $path
        $system = Get-Volume -DriveLetter C
        $scratch = Get-Volume -DriveLetter S
        $hostDisk = Get-Disk -Number (Get-Partition -DriveLetter S).DiskNumber
        if ($env:SystemDrive -ine 'C:' -or $system.FileSystemLabel -ne 'N2R_BOOTOS' -or !$system.UniqueId -or
            $scratch.FileSystemLabel -ne 'N2R_SCRATCH' -or !$scratch.UniqueId -or
            $hostDisk.IsSystem -or $hostDisk.IsBoot -or $hostDisk.BusType -ne 'SAS' -or
            $file.PSIsContainer -or $file.Directory.FullName -ine 'S:\datalab' -or $file.FullName -ine $path -or
            $file.Extension -ine '.vhdx' -or (($file.Attributes -bor $file.Directory.Attributes) -band [IO.FileAttributes]::ReparsePoint) -or
            (Get-CimInstance Win32_Process -Filter "Name='ntfs2refs.exe' OR Name='lab-volume-manifest.exe'")) {
            throw "Expected the idle lab control OS and its private image $path"
        }
        $text = (& fsutil.exe file queryfileid $path 2>&1 | Out-String).Trim()
        if ($LASTEXITCODE -or $text -notmatch '\b0x([0-9a-f]{32})\b' -or $Matches[1] -eq ('0' * 32)) {
            throw "Querying the file ID of $path failed ($LASTEXITCODE). $text"
        }
        $id = $Matches[1]
        $phase = if ($after) { 'after restart' } else { 'before restart' }
        try {
            $image = if ($after) {
                & ([scriptblock]::Create($checkImage)) $path $id $scratch.UniqueId $receipt.disk $receipt.disk_id
            } else { Get-DiskImage -ImagePath $path -ErrorAction Stop }
        } catch {
            throw "Checking attachment of $path on disk $($receipt.disk) $phase failed. $($_.FullyQualifiedErrorId) $($_.Exception.Message)"
        }
        $disks = @(Get-Disk)
        $virtual = @($disks | Where-Object BusType -eq 'File Backed Virtual')
        $letters = if ($receipt.siblings) { 'V','W','X' } else { 'V' }
        $volumes = @(Get-Volume)
        $paths = [IO.Directory]::GetLogicalDrives()
        Assert-DepartingPartitions $receipt @(Get-Partition) $letters $after
        if (!$disks.Count -or !$volumes.Count -or !$paths.Count -or $image.Attached -isnot [bool] -or
            ($volumes | Where-Object { $_.DriveLetter -in $letters -or $_.UniqueId -in $receipt.offline_volumes }) -or
            ($letters | Where-Object { "$($_):\" -in $paths })) {
            throw "Cannot confirm departure of $($letters -join ', ') for $path on disk $($receipt.disk) during restart verification"
        }
        if ($after) {
            if ($image.Attached -or $virtual.Count -or
                ($disks | Where-Object { $_.Number -eq $receipt.disk -or $_.UniqueId -ceq $receipt.disk_id })) {
                throw "An attachment or disk $($receipt.disk) remains after restart for $path"
            }
        } else {
            $bound = @($image | Get-Disk)
            if (!$image.Attached -or $virtual.Count -ne 1 -or $bound.Count -ne 1 -or
                $bound[0].Number -ne $receipt.disk -or $virtual[0].Number -ne $receipt.disk -or
                $bound[0].UniqueId -cne $receipt.disk_id -or $virtual[0].UniqueId -cne $receipt.disk_id -or
                !$bound[0].IsOffline -or $bound[0].IsBoot -or $bound[0].IsSystem) {
                throw "Expected only offline image $path on disk $($receipt.disk) before restarting"
            }
        }
        $state = @{ boot=(Get-CimInstance Win32_OperatingSystem).LastBootUpTime; system=$system.UniqueId
            scratch=$scratch.UniqueId; file_id=$id; attached=$image.Attached }
        if ($after) { $state.release = $image }
        $state
    }
}

# Use the record sequence across the shutdown, including queued events
# with earlier timestamps. Keep the first read even if the second fails.
function Read-FixtureRestartLog($Session, $Anchor) {
    Invoke-Command -Session $Session -ArgumentList $Anchor -ErrorAction Stop -ScriptBlock {
        param($anchor)
        $ErrorActionPreference = 'Stop'
        $mark = [long]$anchor.record
        if ($mark -le 0) { throw 'Missing pre-use System log record' }
        $seen = [ordered]@{}
        $boots = [ordered]@{}
        $reads = 0
        $failure = $null
        foreach ($pass in 1,2) {
            if ($pass -eq 2) { Start-Sleep -Seconds 2 }
            try {
                $found = $false
                Get-WinEvent -LogName System -FilterXPath "*[System[EventRecordID >= $mark]]" -ErrorAction Stop |
                    ForEach-Object {
                        $when = $_.TimeCreated.ToUniversalTime().ToString('o')
                        if ($_.RecordId -eq $mark) {
                            $found = $_.Id -eq $anchor.id -and $_.ProviderName -ceq $anchor.provider -and
                                [datetimeoffset]$when -eq [datetimeoffset]$anchor.time_utc
                        } elseif (($_.ProviderName -eq 'Microsoft-Windows-Kernel-General' -and $_.Id -in 12,13) -or
                            ($_.ProviderName -eq 'Microsoft-Windows-Kernel-Power' -and $_.Id -eq 41) -or
                            ($_.ProviderName -eq 'EventLog' -and $_.Id -eq 6008)) {
                            $boots[[string]$_.RecordId] = @{ provider=$_.ProviderName; id=$_.Id; record=$_.RecordId
                                time_utc=$when; xml=$_.ToXml() }
                        } elseif ($_.ProviderName -match 'ReFS|Ntfs|volmgr|volsnap|disk|storport|VHD|FilterManager' -and
                            ($_.Level -le 3 -or $_.Id -in 50,51,131,134,135)) {
                            $seen[[string]$_.RecordId] = @{ provider=$_.ProviderName; id=$_.Id; level=$_.Level
                                record=$_.RecordId; time_utc=$when; xml=$_.ToXml() }
                        }
                    }
                if (!$found) { throw "Pre-use System log record $mark was lost or changed" }
                $reads++
            } catch {
                $failure = "System log query $pass after restart failed. $($_.Exception.Message)"
                break
            }
        }
        @{ reads=$reads; failure=$failure; events=@($seen.Values); boots=@($boots.Values)
            finished_utc=[datetime]::UtcNow.ToString('o') }
    }
}

function Confirm-FixtureRestart($Record, $Use) {
    $restart = $Record.restart
    $first = $restart.before
    $last = $restart.after
    $log = $restart.log
    if ($Record.awaiting_restart -isnot [bool] -or !$Record.awaiting_restart -or $Record.device_absent -or
        $Record.verified_detached -or !$Record.disk_id -or !$first.system -or !$first.scratch -or
        $first.system -eq $first.scratch -or $first.file_id -notmatch '^[0-9a-f]{32}$' -or
        $first.file_id -eq ('0' * 32) -or $first.file_id -ine $last.file_id -or
        $first.system -ine $last.system -or $first.scratch -ine $last.scratch -or
        $first.attached -isnot [bool] -or !$first.attached -or $last.attached -isnot [bool] -or $last.attached -or
        $first.boot -isnot [datetime] -or $last.boot -isnot [datetime] -or $last.boot -le $first.boot -or
        $last.boot.ToUniversalTime() -lt ([datetimeoffset]$Record.started_utc).UtcDateTime -or
        $last.boot.ToUniversalTime() -gt ([datetimeoffset]$log.finished_utc).UtcDateTime) {
        throw "Incomplete restart or changed backing file for $($Record.image)"
    }
    $proof = $last.release
    if (!$proof -or $proof.image -ine $Record.image -or $proof.file_id -ine $first.file_id -or
        $proof.scratch -ine $first.scratch -or $proof.attached -isnot [bool] -or $proof.attached -or
        $proof.provider_empty -isnot [bool] -or !$proof.provider_empty -or
        $proof.exclusive_read -isnot [bool] -or !$proof.exclusive_read -or
        ($proof.query_error -and $proof.query_error -cnotlike 'HRESULT 0x80070005,Get-DiskImage *')) {
        throw "Missing held-file or provider proof for $($Record.image) after restart"
    }
    if ($log.failure -or $log.reads -isnot [int] -or $log.reads -ne 2 -or
        $log.events -isnot [Collections.IList] -or $log.boots -isnot [Collections.IList] -or $log.boots.Count -ne 2) {
        throw "Incomplete System log across restart for $($Record.image). $($log.failure)"
    }
    $ordered = @($log.boots | Sort-Object { [long]$_.record })
    if ($ordered[0].id -ne 13 -or $ordered[1].id -ne 12 -or
        $ordered[0].record -le $restart.anchor.record -or $ordered[1].record -le $ordered[0].record -or
        ($ordered | Where-Object { $_.provider -ne 'Microsoft-Windows-Kernel-General' -or !$_.xml })) {
        throw "Missing orderly shutdown and startup events for $($Record.image)"
    }
    # Only the exact ReFS 135 records already explained by the five
    # controlled remounts can be excluded. Keep all XML in the restart log.
    $events = @($Record.events)
    foreach ($event in $log.events) {
        if ($event.provider -match 'ReFS' -and $event.id -eq 135 -and
            [datetimeoffset]$event.time_utc -lt [datetimeoffset]$Record.started_utc -and
            ($Use.storage_events | Where-Object {
                $_.planned_removal -is [bool] -and $_.planned_removal -and $_.record -eq $event.record -and
                $_.id -eq 135 -and $_.provider -ceq $event.provider -and $_.xml -ceq $event.xml
            })) { continue }
        $events += $event
    }
    $Record.events = $events
    $Record.awaiting_restart = $false
    $Record.device_absent = $true
    $Record.verified_detached = $true
    $Record.finished_utc = $log.finished_utc
}
