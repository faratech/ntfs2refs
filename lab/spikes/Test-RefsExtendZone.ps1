# Lab measurement: does the zone a fresh ReFS (Dev Drive) keeps at its start
# for its metadata (a tenth of the volume from 44 GB up, none at 32 GB:
# Test-RefsFormatFootprint.ps1) follow the volume when it is extended?
#
# A volume is formatted at one size on a larger dynamic VHDX and then
# extended over the rest of the disk (diskpart `extend`). Its allocation
# bitmap is read before and after, in the ordinary view and in the one that
# also marks what the file system keeps for its own metadata: bytes
# allocated, the run allocated from cluster 0, and the longest allocated run
# with where it starts. Then 2,000 small files are written, to see where the
# extended file system puts new metadata.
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
    // Clusters: in all, allocated, allocated from cluster 0 on, in the longest
    // allocated run, and that run's first cluster. `metadata`: the view that
    // also marks what the file system keeps for its own metadata.
    public static long[] Read(string volume, bool metadata) {
        using (var h = CreateFileW(volume, 0x80000000, 3, IntPtr.Zero, 3, 0, IntPtr.Zero)) {
            if (h.IsInvalid) throw new IOException("open " + volume + ": " + Marshal.GetLastWin32Error());
            long start = 0, total = 0, allocated = 0, prefix = 0, run = 0, runStart = 0, longest = 0, longestStart = 0;
            bool inPrefix = true;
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
                    if (set) {
                        allocated++;
                        if (inPrefix) prefix++;
                        if (run == 0) runStart = first + i;
                        run++;
                        if (run > longest) { longest = run; longestStart = runStart; }
                    } else { inPrefix = false; run = 0; }
                }
                if (ok || bits >= remaining) break;
                start = first + bits;
            }
            return new long[] { total, allocated, prefix, longest, longestStart };
        }
    }
}
'@
function Dp([string]$script) {
    $file = Join-Path $env:TEMP 'ext-dp.txt'
    Set-Content -LiteralPath $file -Encoding ASCII -Value $script
    (& diskpart.exe /s $file 2>&1 | Out-String)
}
function Views([string]$at) {
    Write-VolumeCache -DriveLetter V
    $v = Get-Volume -DriveLetter V
    $cluster = $v.AllocationUnitSize
    $gib = { param($clusters) '{0:N2}' -f ($clusters * $cluster / 1GB) }
    $plain = [Bitmap]::Read('\\.\V:', $false)
    $meta = [Bitmap]::Read('\\.\V:', $true)
    "  {0}: volume {1:N2} GiB, used {2:N2} GiB | ordinary view: {3} GiB allocated | metadata view: {4} GiB allocated, {5} GiB from the start, longest run {6} GiB at {7} GiB" -f $at, ($v.Size / 1GB), (($v.Size - $v.SizeRemaining) / 1GB), (& $gib $plain[1]), (& $gib $meta[1]), (& $gib $meta[2]), (& $gib $meta[3]), (& $gib $meta[4])
}
foreach ($case in @(32, 1024), @(32, 10240), @(44, 1024), @(64, 10240), @(1024, 10240)) {
    $formatGB, $diskGB = $case
    "format at $formatGB GB, extend to $diskGB GB"
    $vhd = "C:\ext-$formatGB-$diskGB.vhdx"
    $null = Dp "create vdisk file=$vhd maximum=$($diskGB * 1024) type=expandable`r`nselect vdisk file=$vhd`r`nattach vdisk`r`nconvert gpt`r`ncreate partition primary size=$($formatGB * 1024)`r`nassign letter=V`r`nexit"
    try {
        $null = Format-Volume -DriveLetter V -DevDrive -Confirm:$false
        Views 'formatted'
        $said = Dp "select volume V`r`nextend`r`nexit"
        if ($said -notmatch 'successfully extended') { "  extend said: $(($said -replace '\s+', ' ').Trim())" }
        Views 'extended'
        $bytes = [byte[]]::new(2048)
        foreach ($n in 0..1999) {
            if ($n % 500 -eq 0) { $null = [IO.Directory]::CreateDirectory("V:\d$([int]($n / 500))") }
            [IO.File]::WriteAllBytes("V:\d$([int][Math]::Floor($n / 500))\a file with a long name $n.data", $bytes)
        }
        Views '2,000 files written'
        "  image: {0:N2} GiB" -f ((Get-Item -LiteralPath $vhd).Length / 1GB)
    } catch { "  stopped: $($_.Exception.Message)" } finally {
        $null = Dp "select vdisk file=$vhd`r`ndetach vdisk`r`nexit"
        Remove-Item -LiteralPath $vhd -Force -ErrorAction SilentlyContinue
    }
}
