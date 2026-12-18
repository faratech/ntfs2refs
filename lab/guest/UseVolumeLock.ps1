# The caller must first bind the partition to the original disposable image.
function Initialize-UseVolumeLock {
    if ('N2RUseVolumeLock' -as [type]) { return }
    Add-Type -TypeDefinition @'
using System;
using System.ComponentModel;
using System.Diagnostics;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;

public static class N2RUseVolumeLock {
    [DllImport("kernel32.dll", SetLastError=true, CharSet=CharSet.Unicode)]
    static extern SafeFileHandle CreateFileW(string name, uint access, uint share, IntPtr sa, uint open, uint attrs, IntPtr template);
    [DllImport("kernel32.dll", SetLastError=true)]
    static extern bool DeviceIoControl(SafeFileHandle file, uint code, IntPtr input, uint inputBytes,
        [Out] byte[] output, uint outputBytes, out uint done, IntPtr overlapped);

    public static bool SameExtent(byte[] data, uint done, uint disk, ulong offset, ulong length) {
        return done == 32 && data.Length >= 32 && BitConverter.ToUInt32(data, 0) == 1 &&
            BitConverter.ToUInt32(data, 8) == disk && BitConverter.ToUInt64(data, 16) == offset &&
            length != 0 && BitConverter.ToUInt64(data, 24) == length;
    }
    static Exception Failure(string step, int code) {
        return new Win32Exception(code, step + " failed with error " + code + ": " + new Win32Exception(code).Message);
    }

    // A volume GUID names the file to open. Check the actual handle's
    // single extent before using it, just as the converter does.
    public static SafeFileHandle Hold(string path, uint disk, ulong offset, ulong length) {
        Guid id;
        if (path.Length != 49 || !path.StartsWith(@"\\?\Volume", StringComparison.OrdinalIgnoreCase) ||
            !path.EndsWith(@"\") || !Guid.TryParseExact(path.Substring(10, 38), "B", out id) || id == Guid.Empty)
            throw new ArgumentException("Expected a volume GUID path");
        var file = CreateFileW(path.TrimEnd('\\'), 0xC0000000, 3, IntPtr.Zero, 3, 0, IntPtr.Zero);
        try {
            if (file.IsInvalid) throw Failure("Open volume", Marshal.GetLastWin32Error());
            var extent = new byte[32];
            uint done;
            if (!DeviceIoControl(file, 0x00560000, IntPtr.Zero, 0, extent, 32, out done, IntPtr.Zero))
                throw Failure("IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS", Marshal.GetLastWin32Error());
            if (!SameExtent(extent, done, disk, offset, length))
                throw new InvalidOperationException("The volume handle does not cover the test partition");
            var wait = Stopwatch.StartNew();
            while (!DeviceIoControl(file, 0x90018, IntPtr.Zero, 0, null, 0, out done, IntPtr.Zero)) {
                int error = Marshal.GetLastWin32Error();
                if ((error != 5 && error != 32 && error != 33) || wait.Elapsed.TotalSeconds >= 10)
                    throw Failure("FSCTL_LOCK_VOLUME", error);
                System.Threading.Thread.Sleep(200);
            }
            if (!DeviceIoControl(file, 0x90020, IntPtr.Zero, 0, null, 0, out done, IntPtr.Zero))
                throw Failure("FSCTL_DISMOUNT_VOLUME", Marshal.GetLastWin32Error());
            return file;
        } catch { file.Dispose(); throw; }
    }
}
'@
}

function Assert-MbrFixturePartition($part, $volume, $pin, $letter, $file, [int]$diskNumber) {
    if (!$pin -or !$pin.volume -or $part.DiskNumber -ne $diskNumber -or $part.DriveLetter -ne $letter -or
        $part.PartitionNumber -ne $pin.partition -or $part.Offset -ne $pin.offset -or $part.Size -ne $pin.bytes -or
        [int]$part.MbrType -ne 7 -or $part.IsBoot -or $part.IsSystem -or $part.IsReadOnly -or
        $volume.UniqueId -ine $pin.volume) {
        throw "MBR identity changed for $($file.FullName) on disk $diskNumber partition $($part.PartitionNumber) at $letter"
    }
}

function Open-UseVolumeLock($disk, $part, $volume, [switch]$NewSibling, [switch]$NtfsSnapshot, [switch]$MbrNtfs) {
    $expected = if ($NewSibling -or $NtfsSnapshot -or $MbrNtfs) { 'NTFS' } else { 'ReFS' }
    if ($disk.BusType -ne 'File Backed Virtual' -or $disk.IsSystem -or $disk.IsBoot -or $disk.IsOffline -or
        $disk.IsReadOnly -or $disk.Number -ne $part.DiskNumber -or $part.IsReadOnly -or
        $part.IsBoot -or $part.IsSystem -or $volume.FileSystem -ne $expected -or
        ($NewSibling -and ($part.DriveLetter -ne 'X' -or $volume.FileSystemLabel -ne 'SIBLING-B')) -or
        ($MbrNtfs -and ($NewSibling -or $NtfsSnapshot -or $disk.PartitionStyle -ne 'MBR' -or
            !$disk.Signature -or [int]$part.MbrType -ne 7 -or [string]$part.DriveLetter -notin 'V','W' -or
            ($part.DriveLetter -eq 'W' -and $volume.FileSystemLabel -ne 'BESIDE'))) -or
        ($NtfsSnapshot -and ($NewSibling -or $part.DriveLetter -ne 'V' -or $disk.PartitionStyle -ne 'GPT'))) {
        throw "Expected the writable $expected test partition of the disposable image"
    }
    Initialize-UseVolumeLock
    [N2RUseVolumeLock]::Hold($volume.Path, $disk.Number, $part.Offset, $part.Size)
}

# A freshly formatted NTFS volume can still have pending transaction log
# writes when the harness cycles the disk to settle the Windows files.
function Get-MbrBaselineVolumes($Binding, [string]$Image) {
    $file = Get-Item -LiteralPath $Image -Force -ErrorAction Stop
    if ($file.PSIsContainer -or $file.FullName -ine $Image -or $file.Directory.FullName -ine 'S:\datalab' -or
        $file.Extension -notin '.vhdx','.vhd' -or (($file.Attributes -bor $file.Directory.Attributes) -band [IO.FileAttributes]::ReparsePoint)) {
        throw "Expected the original MBR fixture at $Image"
    }
    $route = @(Get-DiskImage -ImagePath $Image -ErrorAction Stop | Get-Disk -ErrorAction Stop)
    if ($route.Count -ne 1 -or $route[0].Number -ne $Binding.disk -or !$Binding.id -or $route[0].UniqueId -cne $Binding.id -or
        !$Binding.signature -or $route[0].Signature -ne $Binding.signature -or $route[0].PartitionStyle -ne 'MBR' -or
        $route[0].BusType -ne 'File Backed Virtual' -or $route[0].IsOffline -or $route[0].IsReadOnly -or
        $route[0].IsBoot -or $route[0].IsSystem) { throw "Invalid MBR image $Image on disk $($Binding.disk) before listing" }
    $letters = @('V')
    if ($Binding.beside) { $letters += 'W' }
    if (@(Get-Partition -DiskNumber $Binding.disk -ErrorAction Stop).Count -ne $letters.Count) {
        throw "Unexpected partitions on $Image disk $($Binding.disk)"
    }
    foreach ($letter in $letters) {
        $pin = if ($letter -eq 'W') { $Binding.beside } else { $Binding }
        $part = Get-Partition -DriveLetter $letter -ErrorAction Stop
        $volume = $part | Get-Volume -ErrorAction Stop
        Assert-MbrFixturePartition $part $volume $pin $letter $file $Binding.disk
        if ($volume.FileSystem -ne 'NTFS' -or ($letter -eq 'W' -and
            ($volume.FileSystemLabel -ne 'BESIDE' -or $part.PartitionNumber -eq $Binding.partition -or $volume.UniqueId -eq $Binding.volume))) {
            throw "Unexpected NTFS volume on $Image disk $($Binding.disk) partition $($part.PartitionNumber)"
        }
        @{ disk=$route[0]; partition=$part; volume=$volume }
    }
}

function Set-MbrBaselineOffline($Binding, [string]$Image) {
    $locks = New-Object System.Collections.Generic.List[object]
    try {
        $members = @(Get-MbrBaselineVolumes $Binding $Image)
        foreach ($member in $members) { Write-VolumeCache -InputObject $member.volume -ErrorAction Stop }
        foreach ($member in $members) {
            $held = Open-UseVolumeLock $member.disk $member.partition $member.volume -MbrNtfs
            if (!$held -or $held.IsInvalid -or $held.IsClosed) { throw 'Missing NTFS baseline lock' }
            $locks.Add($held)
        }
        Set-Disk -InputObject $members[0].disk -IsOffline $true -ErrorAction Stop
    } catch {
        throw "Taking $Image on disk $($Binding.disk) offline for the NTFS baseline failed. $($_.FullyQualifiedErrorId) $($_.Exception.GetBaseException().Message)"
    } finally {
        foreach ($held in $locks) { $held.Dispose() }
    }
}

function Set-LockedFixtureOffline($disk, $part, $volume, $transition, [switch]$NtfsSnapshot, [switch]$MbrNtfs) {
    if ($NtfsSnapshot -and $MbrNtfs) { throw 'Conflicting NTFS fixture identities' }
    $held = if ($MbrNtfs) { Open-UseVolumeLock $disk $part $volume -MbrNtfs }
        elseif ($NtfsSnapshot) { Open-UseVolumeLock $disk $part $volume -NtfsSnapshot }
        else { Open-UseVolumeLock $disk $part $volume }
    try {
        if (!$held -or $held.IsInvalid -or $held.IsClosed) { throw 'The fixture volume lock was not acquired' }
        $transition.locked_and_dismounted = $true
        # Do not attribute an earlier error to planned device removal.
        $transition.started_utc = [datetime]::UtcNow.ToString('o')
        Set-Disk -InputObject $disk -IsOffline $true -ErrorAction Stop
    } finally {
        if ($held) { $held.Dispose() }
    }
}

# The harness has just created and populated X:. NTFS can still update
# its transaction log after a cache flush. Remove the access path and
# dismount NTFS. Windows requires the lock handle to be closed for
# the attribute change. Return the letter only after verifying protection.
function Protect-NewFixtureSibling($image, $original, $part) {
    $file = Get-Item -LiteralPath $image -ErrorAction Stop
    if ($file.PSIsContainer -or $file.Directory.FullName -ine 'S:\datalab' -or $file.FullName -ine $image -or
        $file.Extension -notin '.vhd','.vhdx' -or
        (($file.Attributes -bor $file.Directory.Attributes) -band [IO.FileAttributes]::ReparsePoint)) {
        throw "Expected the new sibling image at $image"
    }

    function Get-NewSibling([bool]$readOnly, [switch]$Unlettered) {
        $bound = @(Get-DiskImage -ImagePath $image -ErrorAction Stop | Get-Disk -ErrorAction Stop)
        $current = if ($Unlettered) {
            Get-Partition -DiskNumber $original.Number -PartitionNumber $part.PartitionNumber -ErrorAction Stop
        } else { Get-Partition -DriveLetter X -ErrorAction Stop }
        if ($bound.Count -ne 1 -or $bound[0].Number -ne $original.Number -or !$original.UniqueId -or
            $bound[0].UniqueId -cne $original.UniqueId -or $bound[0].IsSystem -or $bound[0].IsBoot -or
            $bound[0].BusType -ne 'File Backed Virtual' -or $bound[0].PartitionStyle -ne 'GPT' -or
            $bound[0].IsReadOnly -or $bound[0].IsOffline -or $current.IsSystem -or $current.IsBoot -or
            ($Unlettered -and $current.DriveLetter -and $current.DriveLetter -ne [char]0) -or
            $current.IsReadOnly -ne $readOnly -or $current.DiskNumber -ne $original.Number -or
            $current.PartitionNumber -ne $part.PartitionNumber -or [guid]$part.Guid -eq [guid]::Empty -or
            $current.Guid -ne $part.Guid -or $current.Offset -ne $part.Offset -or $current.Size -ne $part.Size) {
            throw "X: no longer identifies the new sibling in $image on disk $($original.Number) partition $($part.PartitionNumber)"
        }
        $current
    }

    $x = Get-NewSibling $false
    $ntfs = Get-Volume -Partition $x -ErrorAction Stop
    if ($ntfs.FileSystem -ne 'NTFS' -or $ntfs.FileSystemLabel -ne 'SIBLING-B' -or !$ntfs.UniqueId) {
        throw "Expected the new NTFS sibling on X: in $image"
    }
    $digests = @{}
    foreach ($leaf in 'a.bin','inner\b.bin','note.txt') {
        $digests[$leaf] = (Get-FileHash -LiteralPath "X:\kept\$leaf" -Algorithm SHA256 -ErrorAction Stop).Hash
    }
    $started = [datetime]::UtcNow
    $phase = 'flushing NTFS'
    try {
        Write-VolumeCache -InputObject $ntfs -ErrorAction Stop
        $phase = 'removing the access path'
        Remove-PartitionAccessPath -InputObject $x -AccessPath 'X:\' -ErrorAction Stop
        $phase = 'locking and dismounting NTFS'
        $held = Open-UseVolumeLock $original $x $ntfs -NewSibling
        try {
            if (!$held -or $held.IsClosed -or $held.IsInvalid) { throw 'No sibling lock was acquired' }
        } finally {
            if ($held) { $held.Dispose() }
        }
        $phase = 'marking the checked GPT partition read-only'
        $unmounted = Get-NewSibling $false -Unlettered
        Set-Partition -InputObject $unmounted -IsReadOnly $true -ErrorAction Stop
        $phase = 'returning the protected access path'
        $marked = Get-NewSibling $true -Unlettered
        Add-PartitionAccessPath -InputObject $marked -AccessPath 'X:\' -ErrorAction Stop
    } catch {
        throw "Protecting X: in $image on disk $($original.Number) partition $($x.PartitionNumber) failed while $phase. $($_.FullyQualifiedErrorId) $($_.Exception.GetBaseException().Message)"
    }
    $protected = Get-NewSibling $true
    $back = Get-Volume -Partition $protected -ErrorAction Stop
    if ($back.UniqueId -ne $ntfs.UniqueId -or $back.FileSystem -ne 'NTFS' -or $back.FileSystemLabel -ne 'SIBLING-B') {
        throw "X: changed identity after protection in $image"
    }
    foreach ($leaf in $digests.Keys) {
        if ((Get-FileHash -LiteralPath "X:\kept\$leaf" -Algorithm SHA256 -ErrorAction Stop).Hash -cne $digests[$leaf]) {
            throw "Protection changed X:\kept\$leaf in $image"
        }
    }
    @{ partition=$x.Guid; locked_and_dismounted=$true; protected=$true; files_verified=$digests.Count; events=@()
        started_utc=$started.ToString('o'); finished_utc=[datetime]::UtcNow.ToString('o') }
}

# Read after the baseline captures so warnings queued during setup have
# reached the System log. A delayed write can lack a volume name. Keep
# its XML without attributing it to X: on the basis of time alone.
function Read-SiblingSetupEvents([datetimeoffset]$Start) {
    $end = Get-Date
    try {
        $events = @(Get-WinEvent -FilterHashtable @{LogName='System'; Id=50,140; StartTime=$Start.LocalDateTime; EndTime=$end} -ErrorAction Stop |
            Where-Object { $_.ProviderName -match '^(Microsoft-Windows-)?Ntfs$' })
    } catch {
        if ($_.FullyQualifiedErrorId -notlike 'NoMatchingEventsFound*') { throw }
        $events = @()
    }
    foreach ($event in $events) {
        $raw = $event.ToXml()
        $ids = @(([xml]$raw).SelectNodes('//*[local-name()="Data" and @Name="VolumeId"]') | ForEach-Object InnerText)
        @{ id=$event.Id; provider=$event.ProviderName; record=$event.RecordId; xml=$raw
            time_utc=$event.TimeCreated.ToUniversalTime().ToString('o'); on_sibling=('X:' -in $ids) }
    }
}
