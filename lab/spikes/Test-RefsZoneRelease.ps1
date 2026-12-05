# Lab measurement: is the zone a fresh ReFS (Dev Drive) keeps at its start
# for its metadata (a tenth of the volume) closed to file data, or only kept
# back while there is room elsewhere?
#
# On a 64 GB volume in a dynamic VHDX:
#  1. A 256 MiB file is made (allocated and called valid, never written) and
#     its clusters are moved (FSCTL_MOVE_FILE) to clusters inside the zone
#     that the ordinary bitmap calls free.
#  2. A file over all the volume's free space but 1 GiB is made the same
#     way: where its clusters lie, and what the zone is afterwards.
#  3. That file is deleted: what the zone is then, and whether the first
#     file's move into it works now.
# Both bitmap views are printed at each step: the ordinary one and the one
# that also marks what the file system keeps for its own metadata.
# Run in the lab VM's own Windows by Invoke-RunningWindowsAttempt.ps1 -GuestScript.
$ErrorActionPreference = 'Stop'
Add-Type -TypeDefinition @'
using System;
using System.IO;
using System.Collections.Generic;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;
public static class Refs {
    [DllImport("kernel32.dll", SetLastError = true)]
    static extern bool DeviceIoControl(SafeFileHandle h, uint code, byte[] input, int inputBytes, byte[] output, int outputBytes, out int returned, IntPtr overlapped);
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    static extern SafeFileHandle CreateFileW(string name, uint access, uint share, IntPtr security, uint disposition, uint flags, IntPtr template);
    static SafeFileHandle Open(string name, uint access) {
        var h = CreateFileW(name, access, 7, IntPtr.Zero, 3, 0x02000000, IntPtr.Zero);
        if (h.IsInvalid) throw new IOException("open " + name + ": error " + Marshal.GetLastWin32Error());
        return h;
    }
    // The whole bitmap, one bit a cluster, and the cluster count.
    public static byte[] Bits(string volume, bool metadata, out long clusters) {
        using (var h = Open(volume, 0x80000000)) {
            var all = new List<byte>(); long start = 0; clusters = 0;
            var buffer = new byte[16 + (1 << 20)];
            while (true) {
                int returned;
                var input = new byte[metadata ? 16 : 8];
                BitConverter.GetBytes(start).CopyTo(input, 0);
                if (metadata) input[8] = 1;
                bool ok = DeviceIoControl(h, 0x0009006F, input, input.Length, buffer, buffer.Length, out returned, IntPtr.Zero);
                int error = Marshal.GetLastWin32Error();
                if (!ok && error != 234) throw new IOException("bitmap: error " + error);
                long first = BitConverter.ToInt64(buffer, 0), remaining = BitConverter.ToInt64(buffer, 8);
                long bits = Math.Min(remaining, (long)(returned - 16) * 8);
                clusters = first + remaining;
                for (long i = 0; i < (bits + 7) / 8; i++) all.Add(buffer[16 + i]);
                if (ok || bits >= remaining) break;
                start = first + bits;
            }
            return all.ToArray();
        }
    }
    static bool Set(byte[] bits, long i) { return (bits[i / 8] >> (int)(i % 8) & 1) == 1; }
    // Clusters allocated, and allocated from cluster 0 on.
    public static long[] Count(byte[] bits, long clusters) {
        long allocated = 0, prefix = 0; bool inPrefix = true;
        for (long i = 0; i < clusters; i++) {
            if (Set(bits, i)) { allocated++; if (inPrefix) prefix++; } else inPrefix = false;
        }
        return new long[] { allocated, prefix };
    }
    // The first run of `count` clusters free in `bits` at or after `from`, below `below`; -1 if none.
    public static long FindFree(byte[] bits, long from, long below, long count) {
        long run = 0;
        for (long i = from; i < below; i++) {
            if (Set(bits, i)) run = 0; else if (++run == count) return i - count + 1;
        }
        return -1;
    }
    // The file's extents as (vcn, lcn, clusters).
    public static List<long[]> Extents(string file) {
        using (var h = Open(file, 0x80)) {
            var found = new List<long[]>(); long vcn = 0;
            var buffer = new byte[16 + 16 * 4096];
            while (true) {
                int returned;
                bool ok = DeviceIoControl(h, 0x00090073, BitConverter.GetBytes(vcn), 8, buffer, buffer.Length, out returned, IntPtr.Zero);
                int error = Marshal.GetLastWin32Error();
                if (!ok && error != 234) { if (error == 38) break; throw new IOException("extents: error " + error); }
                int count = BitConverter.ToInt32(buffer, 0);
                long start = BitConverter.ToInt64(buffer, 8);
                for (int i = 0; i < count; i++) {
                    long next = BitConverter.ToInt64(buffer, 16 + i * 16), lcn = BitConverter.ToInt64(buffer, 24 + i * 16);
                    if (lcn >= 0) found.Add(new long[] { start, lcn, next - start });
                    start = next;
                }
                vcn = start;
                if (ok) break;
            }
            return found;
        }
    }
    // Moves `count` clusters of `file` from `vcn` to `lcn`; 0 or the error.
    public static int Move(string volume, string file, long vcn, long lcn, uint count) {
        using (var v = Open(volume, 0x80000000))
        using (var f = Open(file, 0xC0000000)) {
            var input = new byte[32];
            BitConverter.GetBytes(f.DangerousGetHandle().ToInt64()).CopyTo(input, 0);
            BitConverter.GetBytes(vcn).CopyTo(input, 8);
            BitConverter.GetBytes(lcn).CopyTo(input, 16);
            BitConverter.GetBytes(count).CopyTo(input, 24);
            int returned;
            return DeviceIoControl(v, 0x00090074, input, 32, null, 0, out returned, IntPtr.Zero) ? 0 : Marshal.GetLastWin32Error();
        }
    }
}
'@
function Dp([string]$script) {
    $file = Join-Path $env:TEMP 'zone-dp.txt'
    Set-Content -LiteralPath $file -Encoding ASCII -Value $script
    (& diskpart.exe /s $file 2>&1 | Out-String)
}
$cluster = 4096
function Gib($clusters) { '{0:N2}' -f ($clusters * $cluster / 1GB) }
function Views([string]$at) {
    Write-VolumeCache -DriveLetter V
    $v = Get-Volume -DriveLetter V
    $n = 0L
    $plain = [Refs]::Count([Refs]::Bits('\\.\V:', $false, [ref]$n), $n)
    $meta = [Refs]::Count([Refs]::Bits('\\.\V:', $true, [ref]$n), $n)
    "{0}: volume calls {1:N2} GiB free | ordinary view: {2} GiB allocated | metadata view: {3} GiB allocated, {4} GiB from the start" -f $at, ($v.SizeRemaining / 1GB), (Gib $plain[0]), (Gib $meta[0]), (Gib $meta[1])
    $meta[1]
}
function Unwritten([string]$path, [long]$bytes) {
    $null = & fsutil file createnew $path $bytes
    $said = (& fsutil file setvaliddata $path $bytes 2>&1 | Out-String).Trim()
    if ($LASTEXITCODE -ne 0) { "  setvaliddata: $said" }
}
function Where-File([string]$path, [long]$zone) {
    $extents = [Refs]::Extents($path)
    $inside = 0L; $all = 0L
    foreach ($e in $extents) { $all += $e[2]; $inside += [Math]::Max(0, [Math]::Min($e[1] + $e[2], $zone) - [Math]::Min($e[1], $zone)) }
    "  {0}: {1} GiB in {2} extent(s), {3} GiB of it inside the zone as formatted; first extents at {4}" -f (Split-Path -Leaf $path), (Gib $all), $extents.Count, (Gib $inside), ((($extents | Select-Object -First 4) | ForEach-Object { "$(Gib $_[1]) GiB" }) -join ', ')
}
function Move-IntoZone([string]$path, [long]$zone) {
    $n = 0L
    $plain = [Refs]::Bits('\\.\V:', $false, [ref]$n)
    $count = 256MB / $cluster
    $target = [Refs]::FindFree($plain, [long](1GB / $cluster), $zone, $count)
    if ($target -lt 0) { "  no run of 256 MiB free in the ordinary view inside the zone"; return }
    $moved = 0; $error87 = $null
    # In pieces of 16 MiB, as a defragmenter moves.
    foreach ($piece in 0..15) {
        $code = [Refs]::Move('\\.\V:', $path, $piece * 4096, $target + $piece * 4096, 4096)
        if ($code -eq 0) { $moved++ } elseif (-not $error87) { $error87 = $code }
    }
    "  moving 256 MiB of it to {0} GiB, inside the zone: {1} of 16 pieces moved{2}" -f (Gib $target), $moved, $(if ($error87) { "; first error $error87 ($([ComponentModel.Win32Exception]::new([int]$error87).Message))" })
}
$vhd = 'C:\zone-release.vhdx'
$null = Dp "create vdisk file=$vhd maximum=65536 type=expandable`r`nselect vdisk file=$vhd`r`nattach vdisk`r`nconvert gpt`r`ncreate partition primary`r`nassign letter=V`r`nexit"
try {
    $null = Format-Volume -DriveLetter V -DevDrive -Confirm:$false
    $out = Views 'formatted'; $out[0]; $zone = [long]$out[1]
    '1. a file moved into the zone'
    Unwritten 'V:\small.bin' 256MB
    Where-File 'V:\small.bin' $zone
    Move-IntoZone 'V:\small.bin' $zone
    Where-File 'V:\small.bin' $zone
    (Views 'after the move')[0]
    '2. a file over all free space but 1 GiB'
    $free = (Get-Volume -DriveLetter V).SizeRemaining
    $big = [long]($free - 1GB); $big -= $big % 64MB
    Unwritten 'V:\big.bin' $big
    Where-File 'V:\big.bin' $zone
    (Views 'with the large file')[0]
    '3. the large file deleted'
    Remove-Item -LiteralPath 'V:\big.bin' -Force
    (Views 'large file deleted')[0]
    Unwritten 'V:\small2.bin' 256MB
    Where-File 'V:\small2.bin' $zone
    Move-IntoZone 'V:\small2.bin' $zone
    Where-File 'V:\small2.bin' $zone
    (Views 'at the end')[0]
    "scan: $((Repair-Volume -DriveLetter V -Scan | Out-String).Trim())"
    "image: {0:N2} GiB" -f ((Get-Item -LiteralPath $vhd).Length / 1GB)
} catch { "stopped: $($_.Exception.Message) at line $($_.InvocationInfo.ScriptLineNumber)" } finally {
    $null = Dp "select vdisk file=$vhd`r`ndetach vdisk`r`nexit"
    Remove-Item -LiteralPath $vhd -Force -ErrorAction SilentlyContinue
}
