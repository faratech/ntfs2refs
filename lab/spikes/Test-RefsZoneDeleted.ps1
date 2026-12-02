# Lab measurement: does a ReFS (Dev Drive) volume stay sound when file data
# that was in the zone it keeps for its metadata is deleted, so that the
# zone's free clusters hold old data instead of zeros? (Test-RefsZoneData.ps1
# fills the zone first, the same way.)
#
# The zone probe of 2026-10-30 (docs/history, evidence/refs-zone-probe-20261030.json)
# overwrote every zero granule of the zone behind the file system's back,
# and the volume mounted RAW. Here the file system itself is asked: files
# of random bytes are written and moved (FSCTL_MOVE_FILE) into the zone
# until it has no cluster left that the ordinary bitmap calls free, the
# volume is detached and attached again, the files are hashed, 20,000 small files are made and half of them deleted (metadata
# written and rewritten beside the moved data), the volume is filled and
# emptied, attached again, and the files are hashed again.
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
    public static long[] Count(byte[] bits, long clusters) {
        long allocated = 0, prefix = 0; bool inPrefix = true;
        for (long i = 0; i < clusters; i++) {
            if (Set(bits, i)) { allocated++; if (inPrefix) prefix++; } else inPrefix = false;
        }
        return new long[] { allocated, prefix };
    }
    public static long FindFree(byte[] bits, long from, long below, long count) {
        long run = 0;
        for (long i = from; i < below; i++) {
            if (Set(bits, i)) run = 0; else if (++run == count) return i - count + 1;
        }
        return -1;
    }
    // Clusters of the file in all, and those below `zone`.
    public static long[] Inside(string file, long zone) {
        using (var h = Open(file, 0x80)) {
            long all = 0, inside = 0, vcn = 0;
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
                    if (lcn >= 0) {
                        all += next - start;
                        inside += Math.Max(0, Math.Min(lcn + (next - start), zone) - Math.Min(lcn, zone));
                    }
                    start = next;
                }
                vcn = start;
                if (ok) break;
            }
            return new long[] { all, inside };
        }
    }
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
    $file = Join-Path $env:TEMP 'zd-dp.txt'
    Set-Content -LiteralPath $file -Encoding ASCII -Value $script
    (& diskpart.exe /s $file 2>&1 | Out-String)
}
$cluster = 4096
$vhd = 'C:\zone-data.vhdx'
function Gib($clusters) { '{0:N2}' -f ($clusters * $cluster / 1GB) }
function Views([string]$at) {
    Write-VolumeCache -DriveLetter V
    $v = Get-Volume -DriveLetter V
    $n = 0L
    $plain = [Refs]::Count([Refs]::Bits('\\.\V:', $false, [ref]$n), $n)
    $meta = [Refs]::Count([Refs]::Bits('\\.\V:', $true, [ref]$n), $n)
    "{0}: {1}, {2:N2} GiB free | ordinary view: {3} GiB allocated | metadata view: {4} GiB allocated, {5} GiB from the start" -f $at, $v.FileSystemType, ($v.SizeRemaining / 1GB), (Gib $plain[0]), (Gib $meta[0]), (Gib $meta[1])
}
function Remount {
    $null = Dp "select vdisk file=$vhd`r`ndetach vdisk`r`nexit"
    $null = Dp "select vdisk file=$vhd`r`nattach vdisk`r`nexit"
    Start-Sleep -Seconds 3
    $volume = Get-Volume -FileSystemLabel 'ZONEDATA' -ErrorAction SilentlyContinue
    if (-not $volume) { return 'attached again: no volume labelled ZONEDATA (RAW?): ' + ((Get-Volume | Where-Object { $_.DriveType -eq 'Fixed' } | ForEach-Object { "[$($_.DriveLetter)] $($_.FileSystemType) $($_.FileSystemLabel)" }) -join '; ') }
    if ("$($volume.DriveLetter)" -ne 'V') { $volume | Get-Partition | Set-Partition -NewDriveLetter V }
    "attached again: the volume is $((Get-Volume -DriveLetter V).FileSystemType), health $((Get-Volume -DriveLetter V).HealthStatus)"
}
function Hashes {
    $sha = [Security.Cryptography.SHA256]::Create()
    $all = [IO.MemoryStream]::new()
    foreach ($file in [IO.Directory]::GetFiles('V:\data') | Sort-Object) {
        $digest = $sha.ComputeHash([IO.File]::ReadAllBytes($file)); $all.Write($digest, 0, $digest.Length)
    }
    [BitConverter]::ToString($sha.ComputeHash($all.ToArray())).Replace('-', '').Substring(0, 16)
}
$null = Dp "create vdisk file=$vhd maximum=65536 type=expandable`r`nselect vdisk file=$vhd`r`nattach vdisk`r`nconvert gpt`r`ncreate partition primary`r`nassign letter=V`r`nexit"
try {
    $null = Format-Volume -DriveLetter V -DevDrive -NewFileSystemLabel 'ZONEDATA' -Confirm:$false
    Views 'formatted'
    $n = 0L
    $zone = ([Refs]::Count([Refs]::Bits('\\.\V:', $true, [ref]$n), $n))[1]
    $null = [IO.Directory]::CreateDirectory('V:\data')
    # Written files, of random bytes, until the zone has no cluster left that
    # the ordinary view calls free: each is made, flushed and moved to the
    # next free run of its size inside the zone, largest sizes first.
    $random = [Random]::new(7)
    $made = 0; $moved = 0; $failed = @{}
    foreach ($size in 16MB, 1MB, 64KB, 4KB) {
        $count = [long]($size / $cluster)
        $from = 0L
        while ($made -lt 6000) {
            $plain = [Refs]::Bits('\\.\V:', $false, [ref]$n)
            $target = [Refs]::FindFree($plain, $from, $zone, $count)
            if ($target -lt 0) { break }
            $path = 'V:\data\f{0:D5}.bin' -f $made
            $bytes = [byte[]]::new($size); $random.NextBytes($bytes)
            $stream = [IO.FileStream]::new($path, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write, [IO.FileShare]::None, 4096, [IO.FileOptions]::WriteThrough)
            try { $stream.Write($bytes, 0, $bytes.Length); $stream.Flush($true) } finally { $stream.Dispose() }
            $made++
            # Its own clusters may have come from the zone already.
            $plain = [Refs]::Bits('\\.\V:', $false, [ref]$n)
            $target = [Refs]::FindFree($plain, $from, $zone, $count)
            if ($target -lt 0) { break }
            $code = [Refs]::Move('\\.\V:', $path, 0, $target, [uint32]$count)
            if ($code -eq 0) { $moved++ } else { $failed["$code"] = 1 + [int]$failed["$code"]; $from = $target + $count }
        }
    }
    Write-VolumeCache -DriveLetter V
    $before = Hashes
    $inside = 0L; $all = 0L
    foreach ($file in [IO.Directory]::GetFiles('V:\data')) { $where = [Refs]::Inside($file, $zone); $all += $where[0]; $inside += $where[1] }
    $plain = [Refs]::Bits('\\.\V:', $false, [ref]$n)
    $left = 0L; $at = 0L
    while ($true) { $at = [Refs]::FindFree($plain, $at, $zone, 1); if ($at -lt 0) { break }; $left++; $at++ }
    "$made written files made, $moved moved into the zone$(if ($failed.Count) { '; errors ' + (($failed.GetEnumerator() | ForEach-Object { "$($_.Key) x$($_.Value)" }) -join ', ') }); $(Gib $inside) of $(Gib $all) GiB of their data is inside the zone ($(Gib $zone) GiB); $left of its clusters are still free in the ordinary view; hash $before"
    Views 'after the moves'
    # The question: once file data has been in the zone and is deleted, the
    # zone's free clusters hold that data, not zeros. Does the volume stay
    # sound? (The probe of 2026-10-30 wrote random bytes there behind the
    # file system's back and the volume mounted RAW.)
    Remove-Item -LiteralPath 'V:\data' -Recurse -Force
    Write-VolumeCache -DriveLetter V
    Views 'the files deleted'
    Remount
    $null = [IO.Directory]::CreateDirectory('V:\after')
    foreach ($i in 0..19999) {
        $folder = "V:\after\$([int][Math]::Floor($i / 500))"
        if ($i % 500 -eq 0) { $null = [IO.Directory]::CreateDirectory($folder) }
        [IO.File]::WriteAllBytes("$folder\file $i.data", [byte[]]::new(1500))
    }
    foreach ($i in 0..19999) { if ($i % 2) { [IO.File]::Delete("V:\after\$([int][Math]::Floor($i / 500))\file $i.data") } }
    Views '20,000 small files made, half deleted'
    $free = (Get-Volume -DriveLetter V).SizeRemaining
    $big = [long]($free - 1GB); $big -= $big % 64MB
    $null = & fsutil file createnew 'V:\big.bin' $big
    $null = & fsutil file setvaliddata 'V:\big.bin' $big
    Views 'filled but 1 GiB'
    Remove-Item -LiteralPath 'V:\big.bin' -Force
    Remount
    Views 'at the end'
    "scan: $((Repair-Volume -DriveLetter V -Scan -ErrorAction Continue 2>&1 | Out-String).Trim())"
    $left = (Get-ChildItem -LiteralPath 'V:\after' -Recurse -File | Measure-Object).Count
    "$left of the 10,000 small files kept are there"
} catch { "stopped: $($_.Exception.Message) at line $($_.InvocationInfo.ScriptLineNumber)" } finally {
    $null = Dp "select vdisk file=$vhd`r`ndetach vdisk`r`nexit"
    Remove-Item -LiteralPath $vhd -Force -ErrorAction SilentlyContinue
}
