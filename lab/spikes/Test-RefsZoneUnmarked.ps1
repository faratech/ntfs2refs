# Lab measurement: does ReFS write anything to clusters that its ordinary
# allocation bitmap calls free?
#
# Since 2026-12-02 a conversion compares with the source, and zeros, only
# what the ordinary view (FSCTL_GET_VOLUME_BITMAP, 8-byte input) marks, not
# the whole zone the metadata view (16-byte input, byte 8 = 1) marks. That
# is safe only if ReFS keeps nothing it needs at clusters the ordinary view
# calls free. Here a volume on a new virtual disk (every byte zero) is
# formatted as Dev Drive, filled with 100,000 small files in 1,000
# directories, large files, renames and deletions, attached again, then
# locked; both views are taken through the lock and every cluster is read.
#
# Printed: non-zero clusters (a) the ordinary view marks, (b) only the
# metadata view marks (the zone the conversion now leaves), (c) neither
# marks. (b) must be 0 for the change to be safe; (c) shows what ReFS leaves
# behind in free space (old copies of its metadata), for comparison.
# Run in the lab VM's own Windows by Invoke-RunningWindowsAttempt.ps1 -GuestScript.
$ErrorActionPreference = 'Stop'
Add-Type -TypeDefinition @'
using System;
using System.IO;
using System.Collections.Generic;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;
public static class Unmarked {
    [DllImport("kernel32.dll", SetLastError = true)]
    static extern bool DeviceIoControl(SafeFileHandle h, uint code, byte[] input, int inputBytes, byte[] output, int outputBytes, out int returned, IntPtr overlapped);
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    static extern SafeFileHandle CreateFileW(string name, uint access, uint share, IntPtr security, uint disposition, uint flags, IntPtr template);
    static byte[] Bits(SafeFileHandle h, bool metadata, out long clusters) {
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
    static bool Set(byte[] bits, long i) { return (bits[i / 8] >> (int)(i % 8) & 1) == 1; }
    // Locks the volume, takes both views through the lock, reads every
    // cluster and counts the non-zero ones by what marks them. Returns
    // lines of text.
    public static string[] Measure(string volume, int cluster) {
        var lines = new List<string>();
        // The views cannot be taken through a lock (error 21): they are taken
        // just before it and again after it, and a cluster counts as marked
        // where either marks it.
        long n1, n2, n3, n4;
        byte[] plain, meta, plainAfter, metaAfter;
        using (var r = CreateFileW(volume, 0x80000000, 3, IntPtr.Zero, 3, 0, IntPtr.Zero)) {
            plain = Bits(r, false, out n1);
            meta = Bits(r, true, out n2);
        }
        if (n1 != n2) throw new IOException("the views differ in length");
        using (var h = CreateFileW(volume, 0xC0000000, 3, IntPtr.Zero, 3, 0, IntPtr.Zero)) {
            if (h.IsInvalid) throw new IOException("open: error " + Marshal.GetLastWin32Error());
            int returned;
            if (!DeviceIoControl(h, 0x00090018, null, 0, null, 0, out returned, IntPtr.Zero))
                throw new IOException("lock: error " + Marshal.GetLastWin32Error());
            FileStream stream = null;
            try {
                long[] marked = new long[3], nonzero = new long[3];
                var examples = new List<string>();
                { stream = new FileStream(h, FileAccess.Read, 4096, false); // not disposed: it would close the handle before the unlock
                    var chunk = new byte[cluster * 256];
                    for (long at = 0; at < n1; at += 256) {
                        int count = (int)Math.Min(256, n1 - at);
                        stream.Position = at * cluster;
                        int want = count * cluster, got = 0;
                        while (got < want) { int r = stream.Read(chunk, got, want - got); if (r <= 0) throw new IOException("short read at cluster " + at); got += r; }
                        for (int c = 0; c < count; c++) {
                            long lcn = at + c;
                            int kind = Set(plain, lcn) ? 0 : Set(meta, lcn) ? 1 : 2;
                            marked[kind]++;
                            bool zero = true;
                            for (int b = c * cluster; b < (c + 1) * cluster; b += 8) {
                                if (BitConverter.ToInt64(chunk, b) != 0) { zero = false; break; }
                            }
                            if (!zero) {
                                nonzero[kind]++;
                                if (kind == 1 && examples.Count < 20) examples.Add(lcn.ToString());
                            }
                        }
                    }
                }
                string[] names = { "(a) marked by the ordinary view", "(b) marked only by the metadata view", "(c) marked by neither" };
                for (int k = 0; k < 3; k++)
                    lines.Add(string.Format("{0}: {1:N0} clusters, {2:N0} of them not zero", names[k], marked[k], nonzero[k]));
                if (examples.Count > 0) lines.Add("first clusters of (b) not zero: " + string.Join(", ", examples));
            } finally {
                DeviceIoControl(h, 0x0009001C, null, 0, null, 0, out returned, IntPtr.Zero);
                // Its finalizer would close the handle before the unlock.
                GC.KeepAlive(stream);
            }
        }
        using (var r = CreateFileW(volume, 0x80000000, 3, IntPtr.Zero, 3, 0, IntPtr.Zero)) {
            plainAfter = Bits(r, false, out n3);
            metaAfter = Bits(r, true, out n4);
        }
        long changed = 0;
        for (long i = 0; i < n1; i++) if (Set(plain, i) != Set(plainAfter, i)) changed++;
        lines.Add(string.Format("ordinary view before the lock and after it: {0:N0} clusters differ", changed));
        return lines.ToArray();
    }
    // What a conversion now leaves there: every cluster only the metadata
    // view marks (and the ordinary view marks in neither of two takes,
    // around a lock and unlock that flush the volume) is overwritten with
    // random bytes under a lock, and the volume dismounted so that nothing
    // is written after. Returns the clusters overwritten.
    public static long Overwrite(string volume, int cluster) {
        long n;
        byte[] plain1, plain2, meta;
        using (var r = CreateFileW(volume, 0x80000000, 3, IntPtr.Zero, 3, 0, IntPtr.Zero)) {
            plain1 = Bits(r, false, out n);
        }
        int returned;
        using (var h = CreateFileW(volume, 0xC0000000, 3, IntPtr.Zero, 3, 0, IntPtr.Zero)) {
            if (!DeviceIoControl(h, 0x00090018, null, 0, null, 0, out returned, IntPtr.Zero))
                throw new IOException("lock: error " + Marshal.GetLastWin32Error());
            DeviceIoControl(h, 0x0009001C, null, 0, null, 0, out returned, IntPtr.Zero);
        }
        using (var r = CreateFileW(volume, 0x80000000, 3, IntPtr.Zero, 3, 0, IntPtr.Zero)) {
            plain2 = Bits(r, false, out n);
            meta = Bits(r, true, out n);
        }
        long written = 0;
        var random = new Random(23);
        var bytes = new byte[cluster];
        using (var h = CreateFileW(volume, 0xC0000000, 3, IntPtr.Zero, 3, 0, IntPtr.Zero)) {
            if (!DeviceIoControl(h, 0x00090018, null, 0, null, 0, out returned, IntPtr.Zero))
                throw new IOException("lock: error " + Marshal.GetLastWin32Error());
            var stream = new FileStream(h, FileAccess.ReadWrite, 4096, false);
            for (long lcn = 0; lcn < n; lcn++) {
                if (Set(plain1, lcn) || Set(plain2, lcn) || !Set(meta, lcn)) continue;
                random.NextBytes(bytes);
                stream.Position = lcn * cluster;
                stream.Write(bytes, 0, cluster);
                written++;
            }
            stream.Flush();
            if (!DeviceIoControl(h, 0x00090020, null, 0, null, 0, out returned, IntPtr.Zero))
                throw new IOException("dismount: error " + Marshal.GetLastWin32Error());
            DeviceIoControl(h, 0x0009001C, null, 0, null, 0, out returned, IntPtr.Zero);
            GC.KeepAlive(stream);
        }
        return written;
    }
}
'@
function Dp([string]$script) {
    $file = Join-Path $env:TEMP 'zu-dp.txt'
    Set-Content -LiteralPath $file -Encoding ASCII -Value $script
    (& diskpart.exe /s $file 2>&1 | Out-String)
}
$SizeGB = 48
$place = Get-Volume | Where-Object { $_.DriveType -eq 'Fixed' -and $_.DriveLetter -and $_.DriveLetter -ne 'C' -and $_.FileSystemType -in 'NTFS', 'ReFS' } |
    Sort-Object SizeRemaining -Descending | Select-Object -First 1
$vhd = if ($place) { "$($place.DriveLetter):\zone-unmarked.vhdx" } else { 'C:\zone-unmarked.vhdx' }
if (Test-Path -LiteralPath $vhd) {
    $null = Dp "select vdisk file=$vhd`r`ndetach vdisk`r`nexit"
    Remove-Item -LiteralPath $vhd -Force
}
function Remount {
    $null = Dp "select vdisk file=$vhd`r`ndetach vdisk`r`nexit"
    $null = Dp "select vdisk file=$vhd`r`nattach vdisk`r`nexit"
    Start-Sleep -Seconds 3
    $volume = Get-Volume -FileSystemLabel 'UNMARKED'
    if ("$($volume.DriveLetter)" -ne 'V') { $volume | Get-Partition | Set-Partition -NewDriveLetter V }
}
$null = Dp "create vdisk file=$vhd maximum=$($SizeGB * 1024) type=expandable`r`nselect vdisk file=$vhd`r`nattach vdisk`r`nconvert gpt`r`ncreate partition primary`r`nassign letter=V`r`nexit"
try {
    $null = Format-Volume -DriveLetter V -DevDrive -NewFileSystemLabel 'UNMARKED' -Confirm:$false
    "formatted: a $SizeGB GB Dev Drive on a new virtual disk"
    $random = [Random]::new(5)
    $small = [byte[]]::new(6000)
    foreach ($d in 0..999) {
        $dir = "V:\tree\$d"
        $null = [IO.Directory]::CreateDirectory($dir)
        foreach ($f in 0..99) {
            $random.NextBytes($small)
            [IO.File]::WriteAllBytes("$dir\a file with a fairly long name number $f.dat", $small)
        }
    }
    $null = [IO.Directory]::CreateDirectory('V:\large')
    $block = [byte[]]::new(64MB)
    foreach ($n in 0..39) {
        $random.NextBytes($block)
        [IO.File]::WriteAllBytes("V:\large\$n.bin", $block)
    }
    # Churn: renames and deletions rewrite the directories.
    foreach ($d in 0..999) {
        foreach ($f in 0..99) {
            $path = "V:\tree\$d\a file with a fairly long name number $f.dat"
            if ($f % 3 -eq 0) { [IO.File]::Delete($path) } elseif ($f % 3 -eq 1) { [IO.File]::Move($path, "$path.renamed") }
        }
    }
    foreach ($n in 0..39) { if ($n % 2) { [IO.File]::Delete("V:\large\$n.bin") } }
    Write-VolumeCache -DriveLetter V
    "written: 100,000 files of 6,000 bytes in 1,000 directories and 40 of 64 MiB; a third deleted, a third renamed, half the large ones deleted"
    Remount
    "attached again: $((Get-Volume -DriveLetter V).FileSystemType), health $((Get-Volume -DriveLetter V).HealthStatus)"
    [Unmarked]::Measure('\\.\V:', 4096)
    $hashes = {
        $sha = [Security.Cryptography.SHA256]::Create()
        $all = [IO.MemoryStream]::new()
        $files = foreach ($folder in 'V:\tree', 'V:\large', 'V:\again') { if ([IO.Directory]::Exists($folder)) { [IO.Directory]::GetFiles($folder, '*', 'AllDirectories') } }
        $files = $files | Sort-Object
        foreach ($file in $files) {
            $stream = [IO.File]::OpenRead($file)
            try { $digest = $sha.ComputeHash($stream) } finally { $stream.Dispose() }
            $all.Write($digest, 0, $digest.Length)
        }
        "{0} files, {1}" -f @($files).Count, [BitConverter]::ToString($sha.ComputeHash($all.ToArray())).Replace('-', '').Substring(0, 16)
    }
    $before = & $hashes
    "files before: $before"
    $since = Get-Date
    $written = [Unmarked]::Overwrite('\\.\V:', 4096)
    "overwritten with random bytes under a lock, then dismounted: $written clusters only the metadata view marks"
    Remount
    "attached again: $((Get-Volume -DriveLetter V).FileSystemType), health $((Get-Volume -DriveLetter V).HealthStatus)"
    $after = & $hashes
    "files after: $after ($(if ($after -eq $before) { 'the same' } else { 'DIFFERENT' }))"
    # Churn again, through the zone.
    foreach ($d in 0..299) { $dir = "V:\again\$d"; $null = [IO.Directory]::CreateDirectory($dir); foreach ($f in 0..99) { [IO.File]::WriteAllBytes("$dir\f$f", $small) } }
    Write-VolumeCache -DriveLetter V
    Remount
    $last = & $hashes
    "30,000 files more, attached again: $((Get-Volume -DriveLetter V).FileSystemType), health $((Get-Volume -DriveLetter V).HealthStatus); $last"
    $events = Get-WinEvent -LogName 'Microsoft-Windows-ReFS/Operational' -ErrorAction SilentlyContinue | Where-Object { $_.TimeCreated -gt $since -and $_.LevelDisplayName -in 'Error', 'Critical', 'Warning' }
    "ReFS errors, warnings and critical events since the overwrite: $(@($events).Count)"
    $events | Select-Object -First 8 | ForEach-Object { "  $($_.Id) $($_.LevelDisplayName): $($_.Message -replace '\s+', ' ')" }
} catch { "stopped: $($_.Exception.Message) at line $($_.InvocationInfo.ScriptLineNumber)" } finally {
    $null = Dp "select vdisk file=$vhd`r`ndetach vdisk`r`nexit"
    Remove-Item -LiteralPath $vhd -Force -ErrorAction SilentlyContinue
}
