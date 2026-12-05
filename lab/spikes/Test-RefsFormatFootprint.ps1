# Lab measurement: what a fresh ReFS (Dev Drive) format takes of volumes of
# several sizes: what the volume calls used, what its dynamic VHDX holds,
# and what its allocation bitmap (FSCTL_GET_VOLUME_BITMAP) marks: the bytes
# allocated in all and the run allocated from cluster 0, the zone the new
# file system keeps at its start. The conversion's sizing rules were fitted
# on one volume size; this shows how the format's share grows with it.
# Run in the lab VM's own Windows by Invoke-RunningWindowsAttempt.ps1 -GuestScript.
$ErrorActionPreference = 'Stop'
Add-Type -TypeDefinition @'
using System;
using System.IO;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;
public static class Bitmap {
    [DllImport("kernel32.dll", SetLastError = true)]
    static extern bool DeviceIoControl(SafeFileHandle h, uint code, byte[] input, int inputBytes, byte[] output, int outputBytes, out int returned, IntPtr overlapped);
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    static extern SafeFileHandle CreateFileW(string name, uint access, uint share, IntPtr security, uint disposition, uint flags, IntPtr template);
    // Clusters in all, clusters allocated, clusters allocated from cluster 0 on.
    // `metadata`: the view that also marks what the file system keeps for its
    // own metadata (a second input field of 1), as the converter reads it.
    public static long[] Read(string volume, bool metadata) {
        using (var h = CreateFileW(volume, 0x80000000, 3, IntPtr.Zero, 3, 0, IntPtr.Zero)) {
            if (h.IsInvalid) throw new IOException("open " + volume + ": " + Marshal.GetLastWin32Error());
            long start = 0, total = 0, allocated = 0, prefix = 0; bool inPrefix = true;
            var buffer = new byte[16 + (1 << 20)];
            while (true) {
                int returned;
                var input = new byte[metadata ? 16 : 8];
                BitConverter.GetBytes(start).CopyTo(input, 0);
                if (metadata) input[8] = 1;
                bool ok = DeviceIoControl(h, 0x0009006F, input, input.Length, buffer, buffer.Length, out returned, IntPtr.Zero);
                int error = Marshal.GetLastWin32Error();
                if (!ok && error != 234) throw new IOException("bitmap: " + error);
                long first = BitConverter.ToInt64(buffer, 0), remaining = BitConverter.ToInt64(buffer, 8);
                long bits = Math.Min(remaining, (long)(returned - 16) * 8);
                total = first + remaining;
                for (long i = 0; i < bits; i++) {
                    bool set = (buffer[16 + i / 8] >> (int)(i % 8) & 1) == 1;
                    if (set) { allocated++; if (inPrefix) prefix++; } else inPrefix = false;
                }
                if (ok || bits >= remaining) break;
                start = first + bits;
            }
            return new long[] { total, allocated, prefix };
        }
    }
}
'@
function Dp([string]$script) {
    $file = Join-Path $env:TEMP 'fmt-dp.txt'
    Set-Content -LiteralPath $file -Encoding ASCII -Value $script
    (& diskpart.exe /s $file 2>&1 | Out-String)
}
# Sizes with 4 KiB clusters, then the large ones with 64 KiB clusters.
foreach ($case in @(32, 4096), @(44, 4096), @(64, 4096), @(128, 4096), @(256, 4096), @(1024, 4096), @(4096, 4096), @(10240, 4096), @(1024, 65536), @(10240, 65536)) {
    $gb, $unit = $case
    $vhd = "C:\fmt-$gb.vhdx"
    $null = Dp "create vdisk file=$vhd maximum=$($gb * 1024) type=expandable`r`nselect vdisk file=$vhd`r`nattach vdisk`r`nconvert gpt`r`ncreate partition primary`r`nassign letter=V`r`nexit"
    try {
        $null = Format-Volume -DriveLetter V -DevDrive -AllocationUnitSize $unit -Confirm:$false
        Write-VolumeCache -DriveLetter V
        $v = Get-Volume -DriveLetter V
        $map = [Bitmap]::Read('\\.\V:', $false)
        $meta = [Bitmap]::Read('\\.\V:', $true)
        $cluster = $v.AllocationUnitSize
        "{0} GB disk, {13} KiB clusters: volume {1:N2} GiB, used {2:N2} GiB ({3:P1}), image {4:N2} GiB; bitmap: {5:N2} GiB allocated ({6:P1}), {7:N2} GiB from its start ({8:P1}); with its metadata's share: {9:N2} GiB allocated ({10:P1}), {11:N2} GiB from its start ({12:P1})" -f $gb, ($v.Size / 1GB), (($v.Size - $v.SizeRemaining) / 1GB), (($v.Size - $v.SizeRemaining) / $v.Size), ((Get-Item -LiteralPath $vhd).Length / 1GB), ($map[1] * $cluster / 1GB), ($map[1] / $map[0]), ($map[2] * $cluster / 1GB), ($map[2] / $map[0]), ($meta[1] * $cluster / 1GB), ($meta[1] / $meta[0]), ($meta[2] * $cluster / 1GB), ($meta[2] / $meta[0]), ($unit / 1KB)
    } catch { "$gb GB disk: $($_.Exception.Message)" } finally {
        $null = Dp "select vdisk file=$vhd`r`ndetach vdisk`r`nexit"
        Remove-Item -LiteralPath $vhd -Force -ErrorAction SilentlyContinue
    }
}
