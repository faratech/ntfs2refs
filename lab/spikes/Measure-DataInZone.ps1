# Lab measurement, on a converted C: how much of the files' data lies in the
# zone a fresh ReFS of this size keeps at its start for its metadata (a tenth
# of the volume and 0.6 GiB with 4 KiB clusters; docs/history/refs-zone-soft-reserve.md).
# Every file under C:\ is asked for its extents (FSCTL_GET_RETRIEVAL_POINTERS).
# Run by Invoke-RunningWindowsAttempt.ps1 -AfterScript.
$ErrorActionPreference = 'Stop'
Add-Type -TypeDefinition @'
using System;
using System.IO;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;
public static class Zone {
    [DllImport("kernel32.dll", SetLastError = true)]
    static extern bool DeviceIoControl(SafeFileHandle h, uint code, byte[] input, int inputBytes, byte[] output, int outputBytes, out int returned, IntPtr overlapped);
    [DllImport("kernel32.dll", SetLastError = true)]
    static extern bool GetFileInformationByHandle(SafeFileHandle h, byte[] info);
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    static extern SafeFileHandle CreateFileW(string name, uint access, uint share, IntPtr security, uint disposition, uint flags, IntPtr template);
    public static long Files, Unread, Clusters, Inside, Links;
    // A file with several names (hard links) is counted once, by its ID.
    static readonly System.Collections.Generic.HashSet<ulong> seen = new System.Collections.Generic.HashSet<ulong>();
    static readonly byte[] buffer = new byte[16 + 16 * 4096];
    static void One(string file, long zone) {
        using (var h = CreateFileW(@"\\?\" + file, 0x80, 7, IntPtr.Zero, 3, 0x02200000, IntPtr.Zero)) {
            if (h.IsInvalid) { Unread++; return; }
            var info = new byte[52];
            if (GetFileInformationByHandle(h, info)) {
                ulong id = ((ulong)BitConverter.ToUInt32(info, 44) << 32) | BitConverter.ToUInt32(info, 48);
                if (!seen.Add(id)) { Links++; return; }
            }
            Files++;
            long vcn = 0;
            while (true) {
                int returned;
                bool ok = DeviceIoControl(h, 0x00090073, BitConverter.GetBytes(vcn), 8, buffer, buffer.Length, out returned, IntPtr.Zero);
                int error = Marshal.GetLastWin32Error();
                if (!ok && error != 234) return;
                int count = BitConverter.ToInt32(buffer, 0);
                long start = BitConverter.ToInt64(buffer, 8);
                for (int i = 0; i < count; i++) {
                    long next = BitConverter.ToInt64(buffer, 16 + i * 16), lcn = BitConverter.ToInt64(buffer, 24 + i * 16);
                    if (lcn >= 0) {
                        Clusters += next - start;
                        Inside += Math.Max(0, Math.Min(lcn + (next - start), zone) - Math.Min(lcn, zone));
                    }
                    start = next;
                }
                vcn = start;
                if (ok) return;
            }
        }
    }
    public static void Walk(string directory, long zone) {
        string[] files, directories;
        try { files = Directory.GetFiles(directory); directories = Directory.GetDirectories(directory); } catch { Unread++; return; }
        foreach (var file in files) {
            try { if ((File.GetAttributes(file) & FileAttributes.ReparsePoint) == 0) One(file, zone); } catch { Unread++; }
        }
        foreach (var child in directories) {
            try { if ((File.GetAttributes(child) & FileAttributes.ReparsePoint) == 0) Walk(child, zone); } catch { Unread++; }
        }
    }
}
'@
$volume = Get-Volume -DriveLetter C
$cluster = $volume.AllocationUnitSize
$zoneBytes = [long]($volume.Size / 10 + 0.6GB)
[Zone]::Walk('C:\', [long]($zoneBytes / $cluster))
"C: is {0}, {1:N2} GiB; the zone of a fresh format of this size: {2:N2} GiB" -f $volume.FileSystemType, ($volume.Size / 1GB), ($zoneBytes / 1GB)
"{0} files read, {4} further names of them skipped ({1} not read): {2:N2} GiB of data, {3:N2} GiB of it inside that zone" -f [Zone]::Files, [Zone]::Unread, ([Zone]::Clusters * $cluster / 1GB), ([Zone]::Inside * $cluster / 1GB), [Zone]::Links
