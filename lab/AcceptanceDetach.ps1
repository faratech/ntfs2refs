# For a single GPT data fixture created inside the disposable guest. The
# release integrity run has its own post-reboot observation and validator.
function Invoke-AcceptanceDetach($Session, [string]$Name, [guid]$Partition, [int]$DiskNumber,
    [ValidateSet('ReFS','NTFS')][string]$ExpectedFileSystem = 'ReFS') {
    Invoke-Command -Session $Session -ArgumentList $Name, $Partition, $DiskNumber, $ExpectedFileSystem -ErrorAction Stop -ScriptBlock {
        param($name, $partitionGuid, $diskNumber, $expected)
        $ErrorActionPreference = 'Stop'
        $base = Get-Item -LiteralPath 'S:\datalab'
        $file = Get-Item -LiteralPath "S:\datalab\$name.vhdx"
        if ($file.PSIsContainer -or $file.Directory.FullName -ine $base.FullName -or $file.Name -ine "$name.vhdx" -or
            (($file.Attributes -bor $base.Attributes) -band [IO.FileAttributes]::ReparsePoint) -or
            [guid]$partitionGuid -eq [guid]::Empty -or $diskNumber -lt 0) {
            throw "Invalid guest fixture or partition for $name"
        }
        function Get-AcceptanceDisk {
            $image = Get-DiskImage -ImagePath $file.FullName
            if (!$image.Attached) { throw "Fixture $name is no longer attached" }
            $disk = @($image | Get-Disk)
            if ($disk.Count -ne 1 -or $disk[0].Number -ne $diskNumber -or $disk[0].IsBoot -or $disk[0].IsSystem -or
                $disk[0].BusType -ne 'File Backed Virtual' -or $disk[0].PartitionStyle -ne 'GPT') {
                throw "Unexpected device for $($file.FullName) on disk $diskNumber"
            }
            $disk[0]
        }
        $target = Get-AcceptanceDisk
        $part = Get-Partition -DriveLetter V
        $volume = $part | Get-Volume
        if ($part.DiskNumber -ne $diskNumber -or [guid]$part.Guid -ne $partitionGuid -or $target.IsOffline -or
            $volume.FileSystem -ne $expected -or [string]::IsNullOrWhiteSpace($target.UniqueId)) {
            throw "V: does not match $($file.FullName) partition $partitionGuid with $expected"
        }

        $start = Get-Date
        $timer = [Diagnostics.Stopwatch]::StartNew()
        Write-VolumeCache -InputObject $volume
        $current = Get-AcceptanceDisk
        if ($current.UniqueId -cne $target.UniqueId) { throw "Disk changed before unmounting $name" }
        Remove-PartitionAccessPath -InputObject $part -AccessPath 'V:\'
        if (Get-Partition -DriveLetter V -ErrorAction SilentlyContinue) { throw "V: remains assigned after unmounting $name" }
        $remaining = Get-AcceptanceDisk
        if ($remaining.UniqueId -cne $target.UniqueId) { throw "Disk changed before taking $name offline" }
        Set-Disk -InputObject $remaining -IsOffline $true
        $held = Get-AcceptanceDisk
        if (!$held.IsOffline -or $held.UniqueId -cne $target.UniqueId) { throw "Fixture $name did not go offline" }
        $beforeDetach = $timer.ElapsedMilliseconds
        Dismount-DiskImage -ImagePath $file.FullName | Out-Null
        $timer.Stop()
        if ((Get-DiskImage -ImagePath $file.FullName).Attached -or (Get-Partition -DriveLetter V -ErrorAction SilentlyContinue) -or
            !(Test-Path -LiteralPath $file.FullName -PathType Leaf)) {
            throw "Detach failed or backing file missing for $($file.FullName)"
        }
        $end = Get-Date
        try {
            $events = @(Get-WinEvent -FilterHashtable @{LogName='System'; StartTime=$start; EndTime=$end} -ErrorAction Stop |
                Where-Object { $_.ProviderName -match 'ReFS|Ntfs|volmgr|volsnap|disk|storport|VHD|FilterManager' -and
                    ($_.Level -le 3 -or $_.Id -in 51, 131, 134) } |
                ForEach-Object { @{provider=$_.ProviderName; id=$_.Id; level=$_.Level; time_utc=$_.TimeCreated.ToUniversalTime().ToString('o')
                    record=$_.RecordId; xml=$_.ToXml()} })
        } catch {
            if ($_.FullyQualifiedErrorId -notlike 'NoMatchingEventsFound*') { throw }
            $events = @()
        }
        @{image=$file.FullName; disk=$diskNumber; partition=([guid]$partitionGuid).ToString(); filesystem=$volume.FileSystem
            started_utc=$start.ToUniversalTime().ToString('o'); finished_utc=$end.ToUniversalTime().ToString('o')
            unmount_ms=$beforeDetach; detach_ms=($timer.ElapsedMilliseconds - $beforeDetach)
            verified_detached=$true; events=$events}
    }
}

# Save the guest XML before judging the result or retiring the image. In
# this isolated test a warning of uncertain origin needs investigation too.
function Assert-AcceptanceDetach($Record, [string]$Name, [guid]$Partition, [int]$DiskNumber,
    [ValidateSet('ReFS','NTFS')][string]$ExpectedFileSystem = 'ReFS') {
    $from = [datetimeoffset]::MinValue
    $to = [datetimeoffset]::MinValue
    if ($Record.verified_detached -isnot [bool] -or !$Record.verified_detached -or $Record.image -ine "S:\datalab\$Name.vhdx" -or
        [guid]$Record.partition -ne $Partition -or $Partition -eq [guid]::Empty -or $Record.disk -ne $DiskNumber -or
        $Record.filesystem -ine $ExpectedFileSystem -or
        ![datetimeoffset]::TryParse($Record.started_utc, [ref]$from) -or
        ![datetimeoffset]::TryParse($Record.finished_utc, [ref]$to) -or $from -gt $to -or
        $Record.events -isnot [Collections.IList]) {
        throw "Incomplete detach observation for $Name"
    }
    foreach ($event in $Record.events) {
        if (!$event.provider -or !$event.id -or !$event.xml) { throw "Incomplete storage event during detach of $Name" }
        if (($event.provider -ieq 'disk' -and $event.id -eq 51) -or ($event.provider -match 'ReFS' -and $event.id -in 131, 134)) {
            throw "$($event.provider) event $($event.id) during detach of $Name on disk $DiskNumber. See acceptance-detach.json."
        }
    }
}
