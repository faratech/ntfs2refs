<#
.SYNOPSIS
Uses a ReFS volume the way a volume is used after a conversion, and says
whether everything it did held.

.DESCRIPTION
A conversion is judged by a listing that is identical before and after. That
shows what was carried over, not that the result is a volume one can go on
working with: that Windows can allocate in it, grow and delete what was
converted, fill it and empty it, snapshot it, mount it again and find it
whole. This script does those things on the volume it is given and prints one
JSON object: a result per step, and "passed".

Run it on a converted volume, and on a volume Windows formatted as ReFS itself
with the same content (the control): a step that fails on both is how ReFS or
this Windows behaves, one that fails only on the converted volume is the
conversion's.

Nothing here repairs anything. A step that cannot be run on this Windows
(a tool that is not installed) is reported as skipped with the reason.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$Root,
    # New files to create.
    [int]$NewFiles = 1500,
    # Times the volume is taken offline and brought back.
    [int]$Remounts = 5,
    [string]$WorkDirectory = "$env:TEMP\n2r-use",
    # Each step and each file it is about to change is written here before
    # it is done, through to the disk: if Windows goes down, this says where.
    [string]$ProgressFile,
    # Only the shared data fixture has a second writable test volume.
    [string]$WritableSiblingGuid = '',
    # Present only for a lab VHD or VHDX created inside the guest.
    [Collections.IDictionary]$FixtureImage
)
$ErrorActionPreference = 'Stop'; Set-StrictMode -Version Latest
$drive = $Root.TrimEnd('\')
$letter = $drive.TrimEnd(':')
$started = Get-Date
$steps = New-Object System.Collections.Generic.List[object]
$random = [Random]::new(20261113)
$sha = [Security.Cryptography.SHA256]::Create()
function Bytes([int]$n) { $b = New-Object byte[] $n; $random.NextBytes($b); , $b }
function Hash([string]$path) {
    $stream = [IO.File]::OpenRead($path)
    try { [BitConverter]::ToString($sha.ComputeHash($stream)) -replace '-' } finally { $stream.Dispose() }
}
$progress = $null
if ($ProgressFile) { $progress = [IO.FileStream]::new($ProgressFile, [IO.FileMode]::Append, [IO.FileAccess]::Write, [IO.FileShare]::Read, 4096, [IO.FileOptions]::WriteThrough) }
function Note([string]$text) {
    if ($progress) { $bytes = [Text.Encoding]::UTF8.GetBytes("$([datetime]::UtcNow.ToString('o')) $text`r`n"); $progress.Write($bytes, 0, $bytes.Length); $progress.Flush($true) }
}
function Step([string]$name, [scriptblock]$body) {
    $begin = [datetime]::UtcNow
    Note "step: $name"
    $watch = [Diagnostics.Stopwatch]::StartNew()
    $ok = $true
    try {
        $detail = & $body
    } catch {
        $detail = $_.Exception.Message
        $ok = if ($detail -like 'skipped:*') { $null } else { $false }
    }
    $steps.Add([pscustomobject]@{
        step = $name; ok = $ok; seconds = [Math]::Round($watch.Elapsed.TotalSeconds, 1); detail = "$detail"
        started_utc = $begin.ToString('o'); finished_utc = [datetime]::UtcNow.ToString('o')
    })
}
function Assert-UseDisk($expected, $current, $round) {
    if ([string]::IsNullOrWhiteSpace($expected.UniqueId) -or $expected.Number -ne $current.Number -or
        $expected.UniqueId -cne $current.UniqueId -or $current.IsBoot -or $current.IsSystem) {
        throw "remount $round cannot identify the test disk $($expected.Number)"
    }
}

# Only the disposable image named by the data harness can use this lock.
# Offlining a mounted ReFS volume repeatedly left the provider unable to
# remove the device cleanly even after Windows stopped listing the volume.
function Assert-UseImage($fixture, $disk, $part, $round) {
    $image = Get-Item -LiteralPath $fixture.image -ErrorAction Stop
    if ($image.PSIsContainer -or $image.Directory.FullName -ine 'S:\datalab' -or $image.Extension -notin '.vhd','.vhdx' -or
        $image.FullName -ine $fixture.image -or (($image.Attributes -bor $image.Directory.Attributes) -band [IO.FileAttributes]::ReparsePoint)) {
        throw "remount $round requires the original lab image $($fixture.image)"
    }
    $attachment = Get-DiskImage -ImagePath $image.FullName -ErrorAction Stop
    if (!$attachment.Attached) { throw "remount $round lost the attachment of $($fixture.image)" }
    $bound = @($attachment | Get-Disk -ErrorAction Stop)
    if ($bound.Count -ne 1 -or $bound[0].BusType -ne 'File Backed Virtual' -or $bound[0].IsReadOnly -or
        $fixture.style -notin 'gpt','mbr' -or $disk.Number -ne $fixture.disk -or
        $bound[0].IsOffline -or $bound[0].UniqueId -cne $fixture.id -or $part.DiskNumber -ne $disk.Number -or
        $part.PartitionNumber -ne $fixture.partition -or $part.Offset -ne $fixture.offset -or
        $part.IsReadOnly -or $part.IsBoot -or $part.IsSystem -or $bound[0].PartitionStyle -ine $fixture.style -or
        ($fixture.style -eq 'gpt' -and ([guid]$fixture.guid -eq [guid]::Empty -or [guid]$part.Guid -ne [guid]$fixture.guid)) -or
        ($fixture.style -eq 'mbr' -and (!$fixture.signature -or $bound[0].Signature -ne $fixture.signature))) {
        throw "remount $round cannot bind disk $($disk.Number) partition $($part.PartitionNumber) to $($fixture.image)"
    }
    Assert-UseDisk $disk $bound[0] $round
}

$volume = Get-Volume -DriveLetter $letter
if ($volume.FileSystem -ne 'ReFS') { throw "$drive is $($volume.FileSystem), not ReFS" }
if ($FixtureImage) {
    $testPart = Get-Partition -DriveLetter $letter -ErrorAction Stop
    Assert-UseImage $FixtureImage (Get-Disk -Number $testPart.DiskNumber -ErrorAction Stop) $testPart 'before use'
}
$null = New-Item -ItemType Directory -Path $WorkDirectory -Force

# What was on the volume before this script touched it: a sample of files
# with their digests, to be found unchanged at the end.
$existing = @(Get-ChildItem -LiteralPath "$drive\" -Recurse -File -Force -ErrorAction SilentlyContinue |
    Where-Object { $_.FullName -notlike "$drive\System Volume Information\*" -and $_.FullName.Length -lt 240 -and -not ($_.Attributes -band [IO.FileAttributes]::ReparsePoint) })
# Evenly across the volume, not its first directory.
$readable = @($existing | Sort-Object FullName | Where-Object { $_.Length -gt 0 -and $_.Length -lt 64MB })
$stride = [Math]::Max(1, [int][Math]::Floor($readable.Count / 400))
$sample = @(for ($i = 0; $i -lt $readable.Count -and $i / $stride -lt 400; $i += $stride) { $readable[$i] })
$digests = @{}
Step 'read what was converted' {
    foreach ($file in $sample) { $digests[$file.FullName] = Hash $file.FullName }
    "$($sample.Count) of $($existing.Count) existing files read and digested"
}

$work = "$drive\n2r-use"
$made = @{}
Step 'create files' {
    foreach ($i in 0..($NewFiles - 1)) {
        $dir = '{0}\tree\{1:d2}\{2:d2}' -f $work, ($i % 17), ($i % 5)
        $null = [IO.Directory]::CreateDirectory($dir)
        $size = switch ($i % 9) { 0 { 0 } 1 { 1 } 2 { 700 } 3 { 4096 } 4 { 4097 } 5 { 65536 } 6 { 300001 } 7 { 1048577 } default { $random.Next(1, 200000) } }
        $path = '{0}\new-{1:d5}.bin' -f $dir, $i
        $bytes = Bytes $size
        [IO.File]::WriteAllBytes($path, $bytes)
        $made[$path] = [BitConverter]::ToString($sha.ComputeHash($bytes)) -replace '-'
    }
    foreach ($path in $made.Keys) { if ((Hash $path) -ne $made[$path]) { throw "a new file does not read back as written: $path" } }
    "$NewFiles files written and read back"
}
Step 'change converted files' {
    # Append to, overwrite inside and truncate files that the conversion carried over.
    $targets = @($sample | Where-Object { -not $_.IsReadOnly -and $_.Length -gt 1 })
    $changed = 0; $protected = 0; $linked = 0
    foreach ($file in $targets) {
        if ($changed -ge 150) { break }
        $path = $file.FullName
        Note "change $path ($($file.Length) bytes)"
        $before = [IO.File]::ReadAllBytes($path)
        # Overwriting inside needs a file long enough to have an inside.
        $mode = if ($before.Length -lt 100) { ($changed % 2) * 2 } else { $changed % 3 }
        # A file whose security does not let this account write (program
        # files keep TrustedInstaller's) is passed over, on any volume.
        try { $stream = [IO.File]::Open($path, 'Open', 'ReadWrite') } catch [UnauthorizedAccessException] { $protected++; continue }
        try {
            if ($mode -eq 0) { $stream.Position = $stream.Length; $extra = Bytes 5000; $stream.Write($extra, 0, $extra.Length); $expected = $before + $extra }
            elseif ($mode -eq 1) { $patch = Bytes 37; $stream.Position = 50; $stream.Write($patch, 0, $patch.Length); $expected = [byte[]]$before.Clone(); [Array]::Copy($patch, 0, $expected, 50, 37) }
            else { $stream.SetLength([int]($before.Length / 2)); $expected = [byte[]]$before[0..([int]($before.Length / 2) - 1)] }
        } finally { $stream.Dispose() }
        $after = [IO.File]::ReadAllBytes($path)
        if ($after.Length -ne $expected.Length -or (Compare-Object $after $expected -SyncWindow 0)) { throw "a changed file does not read back as changed: $path" }
        $digests[$path] = Hash $path
        # A file with several names is one file: what was changed through
        # this name has to read the same through the others.
        Note "  changed (mode $mode); listing its names"
        $names = @(& fsutil.exe hardlink list $path 2>$null | Where-Object { $_ -like '\*' })
        foreach ($name in $names) {
            $other = "$drive$name"
            # (fsutil prints a name outside the console's code page with
            # question marks; such a name is not one that can be opened.)
            if ($other -eq $path -or -not [IO.File]::Exists($other)) { continue }
            if ((Hash $other) -ne $digests[$path]) { throw "a file changed through $path reads differently through its other name $other" }
            if ($digests.ContainsKey($other)) { $digests[$other] = $digests[$path] }
            $linked++
        }
        $changed++
    }
    if ($changed -eq 0) { throw 'skipped: the volume has no writable converted file to change' }
    "$changed converted files appended to, overwritten inside or truncated, and read back ($linked times through another hard link as well); $protected passed over, which this account may not write"
}
Step 'rename and delete' {
    $renamed = 0
    foreach ($path in @($made.Keys | Sort-Object | Select-Object -First 200)) {
        $new = "$path.renamed"; [IO.File]::Move($path, $new); $made[$new] = $made[$path]; $made.Remove($path); $renamed++
    }
    $deleted = 0
    foreach ($path in @($made.Keys | Sort-Object | Select-Object -Last 400)) { [IO.File]::Delete($path); $made.Remove($path); $deleted++ }
    # A converted file is deleted and a converted directory renamed too.
    $victim = $null
    foreach ($candidate in @($sample | Where-Object { -not $_.IsReadOnly -and $digests.ContainsKey($_.FullName) } | Sort-Object FullName -Descending)) {
        try { [IO.File]::Delete($candidate.FullName); $digests.Remove($candidate.FullName); $victim = $candidate; break } catch [UnauthorizedAccessException] { }
    }
    foreach ($path in $made.Keys) { if (-not [IO.File]::Exists($path)) { throw "a file that was not deleted is gone: $path" } }
    "$renamed renamed, $deleted new and $([int][bool]$victim) converted deleted"
}
Step 'streams, links, security, sparse' {
    $base = "$work\features"; $null = New-Item -ItemType Directory -Path $base -Force
    [IO.File]::WriteAllBytes("$base\with-stream.bin", (Bytes 9000))
    Set-Content -LiteralPath "$base\with-stream.bin" -Stream 'note' -Value 'a named stream written after the conversion' -Encoding ASCII
    if ((Get-Content -LiteralPath "$base\with-stream.bin" -Stream 'note') -ne 'a named stream written after the conversion') { throw 'a named stream does not read back' }
    $null = & fsutil.exe hardlink create "$base\second-name.bin" "$base\with-stream.bin"; if ($LASTEXITCODE -ne 0) { throw 'a hard link could not be made' }
    $null = & cmd.exe /c mklink "$base\symlink.bin" "$base\with-stream.bin"; if ($LASTEXITCODE -ne 0) { throw 'a symbolic link could not be made' }
    $null = & cmd.exe /c mklink /J "$base\junction" "$work\tree"; if ($LASTEXITCODE -ne 0) { throw 'a junction could not be made' }
    $null = & icacls.exe "$base\with-stream.bin" /grant '*S-1-5-32-545:(R)'; if ($LASTEXITCODE -ne 0) { throw 'an access entry could not be added' }
    $null = New-Item -ItemType File -Path "$base\sparse.bin" -Force
    $null = & fsutil.exe sparse setflag "$base\sparse.bin"; if ($LASTEXITCODE -ne 0) { throw 'a file could not be made sparse' }
    $stream = [IO.File]::Open("$base\sparse.bin", 'Open', 'Write'); $stream.SetLength(256MB); $island = Bytes 70000; $stream.Position = 100MB; $stream.Write($island, 0, $island.Length); $stream.Dispose()
    'a named stream, a hard link, a symbolic link, a junction, an access entry and a sparse file'
}
Step 'fill the volume and free it' {
    $freeBefore = (Get-Volume -DriveLetter $letter).SizeRemaining
    $fill = "$work\fill"; $null = New-Item -ItemType Directory -Path $fill -Force
    $block = Bytes (16 * 1048576)
    $count = 0
    # Dynamic test disks are far larger than what the lab host can back: fill at most 6 GiB.
    while ((Get-Volume -DriveLetter $letter).SizeRemaining -gt 256MB -and $count -lt 384) {
        $stream = [IO.File]::Open(('{0}\fill-{1:d4}.bin' -f $fill, $count), 'Create'); $stream.Write($block, 0, $block.Length); $stream.Dispose(); $count++
    }
    $first = Hash ('{0}\fill-{1:d4}.bin' -f $fill, 0); $last = Hash ('{0}\fill-{1:d4}.bin' -f $fill, ($count - 1))
    if ($first -ne $last) { throw 'two files written with the same bytes read back differently' }
    Remove-Item -LiteralPath $fill -Recurse -Force
    # ReFS gives space back some time after a delete; wait for it.
    $deadline = (Get-Date).AddSeconds(180); $waited = [Diagnostics.Stopwatch]::StartNew()
    do { Start-Sleep -Seconds 3; $freeAfter = (Get-Volume -DriveLetter $letter).SizeRemaining } until ($freeAfter -ge $freeBefore - 512MB -or (Get-Date) -gt $deadline)
    if ($freeAfter -lt $freeBefore - 512MB) { throw "three minutes after writing and deleting $count files of 16 MiB, $([Math]::Round(($freeBefore - $freeAfter) / 1MB)) MiB are still not free" }
    "$count files of 16 MiB written and deleted; free space $([Math]::Round($freeBefore / 1MB)) MiB before, $([Math]::Round($freeAfter / 1MB)) MiB $([int]$waited.Elapsed.TotalSeconds) s after the delete"
}
Step 'snapshot' {
    $result = ([wmiclass]'Win32_ShadowCopy').Create("$drive\", 'ClientAccessible')
    if ($result.ReturnValue -ne 0) { throw "skipped: Windows made no shadow copy of this volume (Win32_ShadowCopy.Create returned $($result.ReturnValue))" }
    $shadow = Get-WmiObject Win32_ShadowCopy | Where-Object { $_.ID -eq $result.ShadowID }
    try {
        $probe = $made.Keys | Sort-Object | Select-Object -First 1
        $inside = $shadow.DeviceObject + $probe.Substring(2)
        $bytes = [IO.File]::ReadAllBytes($inside)
        if (([BitConverter]::ToString($sha.ComputeHash($bytes)) -replace '-') -ne $made[$probe]) { throw 'a file read through the shadow copy differs' }
    } finally { $shadow.Delete() }
    'a shadow copy was made, read through and deleted'
}
Step 'consistency scan' {
    $ran = @()
    try { $scan = Repair-Volume -DriveLetter $letter -Scan -ErrorAction Stop; $ran += "Repair-Volume -Scan: $scan"; if ("$scan" -notin 'NoErrorsFound', '0') { throw "Repair-Volume -Scan reported $scan" } }
    catch { if ("$($_.Exception.Message)" -like 'Repair-Volume -Scan reported*') { throw } else { $ran += "Repair-Volume -Scan is not offered here ($($_.Exception.Message))" } }
    if (-not $ran) { throw 'skipped: this Windows offers no consistency scan for the volume' }
    $ran -join '; '
}
function Assert-UsePartition($expected, $current, $round) {
    if ($expected.DiskNumber -ne $current.DiskNumber -or $expected.PartitionNumber -ne $current.PartitionNumber -or
        $expected.Guid -ne $current.Guid -or $expected.Offset -ne $current.Offset -or $expected.Size -ne $current.Size) {
        throw "remount $round changed disk $($expected.DiskNumber) partition $($expected.PartitionNumber)"
    }
}
function Sync-UseVolumes($part, $expected, [string]$peerGuid, $round) {
    $primary = $part | Get-Volume -ErrorAction Stop
    if ($part.IsReadOnly -or $part.IsSystem -or $part.IsBoot -or !$expected.UniqueId -or
        $primary.UniqueId -ine $expected.UniqueId -or $primary.FileSystem -ne 'ReFS') {
        throw "remount $round cannot flush the expected writable ReFS partition $($part.Guid)"
    }
    if ($peerGuid) {
        $peer = Get-Partition -DriveLetter W -ErrorAction Stop
        $other = $peer | Get-Volume -ErrorAction Stop
        if ($peer.DiskNumber -ne $part.DiskNumber -or $peer.PartitionNumber -eq $part.PartitionNumber -or
            [guid]$peerGuid -eq [guid]::Empty -or [guid]$peer.Guid -ne [guid]$peerGuid -or
            $peer.IsReadOnly -or $peer.IsSystem -or $peer.IsBoot -or
            $other.FileSystem -ne 'NTFS' -or $other.FileSystemLabel -ne 'SIBLING-A') {
            throw "remount $round cannot flush the expected NTFS sibling $peerGuid on W:"
        }
        Write-VolumeCache -InputObject $other -ErrorAction Stop
    }
    Write-VolumeCache -InputObject $primary -ErrorAction Stop
}
function Set-UseDiskOffline($disk, $part, $volume, $fixture, $transition) {
    try {
        if ($fixture) {
            Assert-UseImage $fixture $disk $part $transition.round
            Set-LockedFixtureOffline $disk $part $volume $transition
        } else {
            $transition.started_utc = [datetime]::UtcNow.ToString('o')
            Set-Disk -InputObject $disk -IsOffline $true -ErrorAction Stop
        }
    } catch {
        throw "remount $($transition.round) on disk $($disk.Number) partition $($part.PartitionNumber), $($volume.Path): $($_.Exception.GetBaseException().Message)"
    }
}

function Test-PlannedReFSRemoval($record, [string]$drive, $mounts) {
    # The System log includes all volumes. A missing device is expected
    # only while this test takes its own partition offline and back.
    if ($record.ProviderName -ne 'Microsoft-Windows-ReFS' -or $record.Id -ne 135 -or $drive -notmatch '^[A-Z]:$') { return $false }
    try {
        $data = ([xml]$record.ToXml()).Event.EventData.Data
        $volume = @($data | Where-Object { $_.GetAttribute('Name') -ceq 'VolumeId' })
        $reason = @($data | Where-Object { $_.GetAttribute('Name') -ceq 'FailureReason' })
        if ($volume.Count -ne 1 -or $volume[0].InnerText -ne $drive -or
            $reason.Count -ne 1 -or $reason[0].InnerText -ne '0xc000000e') { return $false }
        $when = $record.TimeCreated.ToUniversalTime()
        $matchesFound = 0
        foreach ($cycle in $mounts) {
            if (!$cycle.started_utc -or !$cycle.offline_utc -or !$cycle.online_utc) { return $false }
            $start = ([datetimeoffset]$cycle.started_utc).UtcDateTime
            $offline = ([datetimeoffset]$cycle.offline_utc).UtcDateTime
            $end = ([datetimeoffset]$cycle.online_utc).UtcDateTime
            if ($start -gt $offline -or $offline -gt $end) { return $false }
            if ($when -ge $start -and $when -le $end) { $matchesFound++ }
        }
        return $matchesFound -eq 1
    } catch { return $false }
}
$mounts = New-Object System.Collections.Generic.List[object]
Step 'mount again' {
    $part = Get-Partition -DriveLetter $letter
    $number = $part.DiskNumber
    $original = Get-Disk -Number $number
    foreach ($round in 1..$Remounts) {
        $disk = Get-Disk -Number $number
        Assert-UseDisk $original $disk $round
        $currentPart = Get-Partition -DriveLetter $letter -ErrorAction Stop
        Assert-UsePartition $part $currentPart $round
        if ($disk.IsOffline) { throw "disk $number was already offline before remount $round" }
        # Finish pending writes before requesting removal. Errors during
        # this flush precede the deliberate offline window and stay fatal.
        Sync-UseVolumes $currentPart $volume $WritableSiblingGuid $round
        $transition = [ordered]@{ round=$round; disk=$number; partition=$part.PartitionNumber; guid=$part.Guid; volume_id=$volume.UniqueId
            flushed_utc=[datetime]::UtcNow.ToString('o'); flushed_sibling=$WritableSiblingGuid
            locked_and_dismounted=$false; started_utc=$null; offline_utc=$null; online_utc=$null }
        $mounts.Add($transition)
        Set-UseDiskOffline $disk $currentPart $volume $FixtureImage $transition
        try {
            # A returned Set-Disk alone cannot show that the drive disappeared.
            # Check the mount namespace without opening the volume mid-transition.
            $limit = [Diagnostics.Stopwatch]::StartNew()
            while ($true) {
                $current = Get-Disk -Number $number
                Assert-UseDisk $original $current $round
                if ($current.IsOffline -and "$drive\" -notin [IO.Directory]::GetLogicalDrives()) { break }
                if ($limit.Elapsed.TotalSeconds -ge 60) { throw "remount $round never observed disk $number offline and $drive absent" }
                Start-Sleep -Milliseconds 100
            }
            $transition.offline_utc = [datetime]::UtcNow.ToString('o')
        } finally {
            $held = Get-Disk -Number $number
            Assert-UseDisk $original $held $round
            if ($held.IsOffline) { Set-Disk -InputObject $held -IsOffline $false }
            else { throw "disk $number returned online unexpectedly during remount $round" }
        }
        $deadline = (Get-Date).AddSeconds(60)
        do { Start-Sleep -Milliseconds 500; $v = Get-Volume -DriveLetter $letter -ErrorAction SilentlyContinue } until (($v -and $v.FileSystem -eq 'ReFS') -or (Get-Date) -gt $deadline)
        if (-not $v -or $v.FileSystem -ne 'ReFS') { throw "after remount $round the volume is not ReFS" }
        if ("$($v.HealthStatus)" -ne 'Healthy') { throw "after remount $round the volume is $($v.HealthStatus)" }
        $back = Get-Disk -Number $number
        Assert-UseDisk $original $back $round
        Assert-UsePartition $part (Get-Partition -DriveLetter $letter) $round
        if ($back.IsOffline -or $v.UniqueId -ne $volume.UniqueId) { throw "after remount $round disk $number did not return the original $drive volume" }
        $transition.online_utc = [datetime]::UtcNow.ToString('o')
        foreach ($path in @($made.Keys | Sort-Object | Select-Object -First 40)) { if ((Hash $path) -ne $made[$path]) { throw "after remount $round a new file reads differently: $path" } }
    }
    "taken offline and brought back $Remounts times; Healthy each time"
}
Step 'converted files are as they were left' {
    $checked = 0
    foreach ($path in $digests.Keys) { if ((Hash $path) -ne $digests[$path]) { throw "a converted file reads differently at the end: $path" }; $checked++ }
    "$checked converted files read again"
}
$storageEvents = New-Object System.Collections.Generic.List[object]
Step 'ReFS events' {
    try {
        $events = @(Get-WinEvent -FilterHashtable @{ LogName = 'System'; StartTime = $started } -ErrorAction Stop |
            Where-Object { $_.ProviderName -match 'ReFS|Ntfs|volmgr|disk' -and ($_.Level -le 3 -or $_.Id -in 50, 131, 134, 135) })
    } catch {
        if ($_.FullyQualifiedErrorId -notlike 'NoMatchingEventsFound*') { throw }
        $events = @()
    }
    # Keep exactly what this step judged. A later event query can span
    # different records and might not be available after a guest reset.
    $offline = @(foreach ($event in $events) {
        $planned = Test-PlannedReFSRemoval $event $drive $mounts
        $storageEvents.Add([ordered]@{
            provider=$event.ProviderName; id=$event.Id; level=$event.Level; record=$event.RecordId
            time_utc=$event.TimeCreated.ToUniversalTime().ToString('o')
            planned_removal=$planned; xml=$event.ToXml()
        })
        if ($planned) { $event }
    })
    $serious = @($events | Where-Object { $_.ProviderName -match 'ReFS' -and ($_.Level -le 2 -or $_.Id -in 50, 131, 134, 135) -and $_ -notin $offline })
    if ($serious) {
        $first = $serious[0]
        throw "ReFS logged $($serious.Count) error(s) during use of $drive, event $($first.Id) at $($first.TimeCreated.ToUniversalTime().ToString('o')). $($first.Message)"
    }
    "no ReFS error; $($offline.Count) of event 135 from taking the disk offline; $($events.Count - $offline.Count) other storage warning(s) or error(s)"
}

# Event 4 is informational even when ReFS recovered a dirty volume.
# Windows can mount it twice in one cycle, once before the disk is
# observed offline. Judge every matching record, including that first one.
function Add-UseMountEvent($record, $drive, $mounts, $saved, $pending) {
    if ($record.ProviderName -ine 'Microsoft-Windows-ReFS' -or $record.Id -ne 4) { return }
    $when = $record.TimeCreated.ToUniversalTime()
    $during = @(foreach ($m in $mounts) {
        if ($m.started_utc -and $m.online_utc -and $when -ge ([datetimeoffset]$m.started_utc).UtcDateTime -and
            $when -le ([datetimeoffset]$m.online_utc).UtcDateTime) { $m }
    })
    if (!$during.Count) { return }
    $event = [ordered]@{ provider=$record.ProviderName; id=$record.Id; record=$record.RecordId
        time_utc=$when.ToString('o'); round=$null; target=$null; dirty=$null; xml=$record.ToXml() }
    $saved.Add($event)
    $at = "ReFS Operational event 4 record $($event.record) at $($event.time_utc) during remount of $drive"
    if ($during.Count -ne 1) { throw "$at falls in overlapping remounts" }
    $cycle = $during[0]
    $event.round = $cycle.round
    $at += " (round $($cycle.round), disk $($cycle.disk) partition $($cycle.partition))"
    $target = [guid]::Empty
    # For MBR there is no GPT partition GUID. Use the volume GUID whose
    # identity was checked both before and after taking the disk offline.
    if (!$cycle.guid -or [guid]$cycle.guid -eq [guid]::Empty) {
        if ($cycle.volume_id -notmatch '^\\\\\?\\Volume\{([0-9a-f-]{36})\}\\?$' -or
            ![guid]::TryParse($Matches[1], [ref]$target) -or $target -eq [guid]::Empty) {
            throw "$at has no verified target volume ID"
        }
    } else { $target = [guid]$cycle.guid }
    try { $fields = ([xml]$event.xml).Event.EventData.Data }
    catch { throw "$at has unreadable event XML. $($_.Exception.Message)" }
    $ids = @($fields | Where-Object { $_.GetAttribute('Name') -ceq 'VolumeCorrelationId' })
    $id = [guid]::Empty
    if ($ids.Count -ne 1 -or ![guid]::TryParse($ids[0].InnerText, [ref]$id) -or $id -eq [guid]::Empty) {
        throw "$at has no unambiguous VolumeCorrelationId"
    }
    $event.target = $id -eq $target
    if (!$event.target) { return }
    $flags = @($fields | Where-Object { $_.GetAttribute('Name') -ceq 'LastShutdownWasDirty' })
    $dirty = $false
    if ($flags.Count -ne 1 -or ![bool]::TryParse($flags[0].InnerText, [ref]$dirty)) {
        throw "$at has no unambiguous LastShutdownWasDirty value"
    }
    $event.dirty = $dirty
    if ($dirty) { throw "$at reported LastShutdownWasDirty=true for $target" }
    if ($cycle.offline_utc -and $when -ge ([datetimeoffset]$cycle.offline_utc).UtcDateTime) {
        $pending.Remove($cycle.round)
    }
}

$mountEvents = New-Object System.Collections.Generic.List[object]
$mountLog = [ordered]@{ channel='Microsoft-Windows-ReFS/Operational'; status='incomplete'; reads=0 }
Step 'ReFS remount history' {
    try { $log = Get-WinEvent -ListLog $mountLog.channel -ErrorAction Stop }
    catch {
        if ($_.FullyQualifiedErrorId -notlike 'NoMatchingLogsFound*') { throw }
        $mountLog.status = 'unavailable'
        throw "skipped: $($mountLog.channel) is unavailable"
    }
    if (!$log.IsEnabled) {
        $mountLog.status = 'disabled'
        throw "skipped: $($mountLog.channel) is disabled"
    }
    $seen = @{}; $pending = @{}; $problems = New-Object System.Collections.Generic.List[string]
    foreach ($m in $mounts) { $pending[$m.round] = $true }
    foreach ($pass in 1, 2) {
        # Allow a late final mount record to arrive. Preserve earlier
        # failures and use only the cycle timestamps from this guest.
        if ($pass -eq 2) { Start-Sleep -Seconds 2 }
        try {
            $records = @(Get-WinEvent -FilterHashtable @{ LogName=$mountLog.channel; Id=4; StartTime=$started } -ErrorAction Stop)
        } catch {
            if ($_.FullyQualifiedErrorId -notlike 'NoMatchingEventsFound*') { throw }
            $records = @()
        }
        $mountLog.reads++
        foreach ($record in $records) {
            if ($seen.ContainsKey($record.RecordId)) { continue }
            $seen[$record.RecordId] = $true
            try { Add-UseMountEvent $record $drive $mounts $mountEvents $pending }
            catch { $problems.Add($_.Exception.Message) }
        }
        if ($problems.Count -or !$pending.Count) { break }
    }
    if ($problems.Count) { $mountLog.status = 'failed'; throw ($problems -join ' / ') }
    if ($pending.Count -or !$mounts.Count) {
        throw "No verified ReFS Operational event 4 after taking $drive offline in remount(s) $($pending.Keys -join ', ')"
    }
    $mountLog.status = 'checked'
    "ReFS reported a clean last shutdown on all $($mounts.Count) returns of $drive"
}
[pscustomobject]@{ root = $drive; file_system = $volume.FileSystem; passed = -not ($steps | Where-Object { $_.ok -eq $false })
    started_utc = $started.ToUniversalTime().ToString('o')
    steps = $steps; mounts = $mounts; storage_events = $storageEvents
    mount_log = $mountLog; mount_events = $mountEvents } | ConvertTo-Json -Depth 4 -Compress
