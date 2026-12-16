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

function Open-UseVolumeLock($disk, $part, $volume) {
    if ($disk.BusType -ne 'File Backed Virtual' -or $disk.IsSystem -or $disk.IsBoot -or $disk.IsOffline -or
        $disk.IsReadOnly -or $disk.Number -ne $part.DiskNumber -or $part.IsReadOnly -or
        $part.IsBoot -or $part.IsSystem -or $volume.FileSystem -ne 'ReFS') {
        throw 'Expected the writable ReFS partition of a disposable image'
    }
    Initialize-UseVolumeLock
    [N2RUseVolumeLock]::Hold($volume.Path, $disk.Number, $part.Offset, $part.Size)
}

function Set-LockedFixtureOffline($disk, $part, $volume, $transition) {
    $held = Open-UseVolumeLock $disk $part $volume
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
