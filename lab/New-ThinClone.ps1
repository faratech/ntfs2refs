<#
.SYNOPSIS
  Makes a thin structural clone of the disk an NTFS volume is on: a dynamic
  VHDX with the same partitions at the same places, whose copy of the volume
  holds every allocated cluster except the data of the large plain files
  under the directories named.

.DESCRIPTION
  For rehearsing a conversion of a volume too large to copy (the 10 TB
  Windows 11 volume of 2026-12: 9.7 TB of it filler) without restarting: the
  clone has the same MFT, indexes, security, object IDs, transaction markers,
  extended attributes, reparse points, logs and geometry, so the converter
  meets on it what it meets on the volume, and is run on it as on any second
  disk.

  The volume is read from a shadow copy of it, which is deleted again. What
  is copied is "allocated, less the data left out": the volume's own bitmap,
  with the clusters of the left-out files' unnamed data streams taken off, as
  Windows maps them. Nothing of NTFS is parsed here, so metadata of a kind
  nobody knows is copied like any other. A file is left out only where it is
  plain: under one of -SkipDataUnder, at least -SkipDataOver bytes, and not
  compressed, sparse, encrypted, a reparse point, offline, temporary or a
  system file. Its clusters read as zeros on the clone.

  The disk's other partitions are copied whole where they are no larger than
  2 GiB (an EFI system partition, a recovery partition) and left empty
  otherwise. The clone's disk and partitions get identifiers of their own.

  Run elevated. Prints one JSON line. -PlanOnly creates nothing.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)][ValidatePattern('^[A-Za-z]$')][string]$SourceLetter,
    [Parameter(Mandatory)][string]$Vhdx,
    # Directories of the volume, from its root (\n2r-junk).
    [string[]]$SkipDataUnder = @(),
    [long]$SkipDataOver = 64MB,
    # Where progress is written while the copy runs (one line, rewritten).
    [string]$Status = "$Vhdx.status.txt",
    [switch]$PlanOnly
)
$ErrorActionPreference = 'Stop'
if (-not ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'run elevated: the volume and the disks are read and written raw'
}

Add-Type -TypeDefinition @'
using System; using System.Collections.Generic; using System.ComponentModel; using System.IO; using System.Runtime.InteropServices; using System.Text; using Microsoft.Win32.SafeHandles;
public static class N2RThinClone {
    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    static extern SafeFileHandle CreateFileW(string name, uint access, uint share, IntPtr security, uint disposition, uint flags, IntPtr template);
    [DllImport("kernel32.dll", SetLastError = true)]
    static extern bool DeviceIoControl(SafeFileHandle handle, uint code, byte[] input, uint inputSize, byte[] output, uint outputSize, out uint returned, IntPtr overlapped);
    [DllImport("kernel32.dll")]
    static extern bool CloseHandle(IntPtr handle);
    [DllImport("virtdisk.dll", CharSet = CharSet.Unicode)]
    static extern int CreateVirtualDisk(byte[] storageType, string path, uint accessMask, IntPtr securityDescriptor, uint flags, uint providerFlags, byte[] parameters, IntPtr overlapped, out IntPtr handle);
    [DllImport("virtdisk.dll")]
    static extern int AttachVirtualDisk(IntPtr handle, IntPtr securityDescriptor, uint flags, uint providerFlags, byte[] parameters, IntPtr overlapped);
    [DllImport("virtdisk.dll", CharSet = CharSet.Unicode)]
    static extern int GetVirtualDiskPhysicalPath(IntPtr handle, ref uint size, StringBuilder path);

    const uint Read = 0x80000000, Write = 0x40000000;

    static SafeFileHandle Open(string name, uint access, uint flags) {
        SafeFileHandle handle = CreateFileW(name, access, 7, IntPtr.Zero, 3, flags, IntPtr.Zero);
        if (handle.IsInvalid) throw new Win32Exception(Marshal.GetLastWin32Error(), "opening " + name);
        return handle;
    }
    // A device read and written in whole sectors, without a buffer of its own.
    public static FileStream Device(string name, bool write) {
        return new FileStream(Open(name, write ? Read | Write : Read, 0), write ? FileAccess.ReadWrite : FileAccess.Read, 1, false);
    }

    // FSCTL_GET_NTFS_VOLUME_DATA: sectors, clusters, bytes per sector, bytes per cluster, free clusters.
    public static long[] VolumeData(string volume) {
        using (SafeFileHandle handle = Open(volume, Read, 0)) {
            byte[] output = new byte[128]; uint returned;
            if (!DeviceIoControl(handle, 0x00090064, null, 0, output, 128, out returned, IntPtr.Zero))
                throw new Win32Exception(Marshal.GetLastWin32Error(), "the NTFS volume data of " + volume);
            return new long[] { BitConverter.ToInt64(output, 8), BitConverter.ToInt64(output, 16), BitConverter.ToInt32(output, 40), BitConverter.ToInt32(output, 44), BitConverter.ToInt64(output, 24) };
        }
    }

    // FSCTL_GET_VOLUME_BITMAP, whole: a bit for each cluster, set where it is allocated.
    public static byte[] Bitmap(string volume, long clusters) {
        byte[] bits = new byte[(clusters + 7) / 8];
        using (SafeFileHandle handle = Open(volume, Read, 0)) {
            byte[] output = new byte[16 + (1 << 20)];
            long lcn = 0;
            while (lcn < clusters) {
                uint returned;
                bool ok = DeviceIoControl(handle, 0x0009006F, BitConverter.GetBytes(lcn), 8, output, (uint)output.Length, out returned, IntPtr.Zero);
                int error = Marshal.GetLastWin32Error();
                if (!ok && error != 234) throw new Win32Exception(error, "the bitmap of " + volume);
                long start = BitConverter.ToInt64(output, 0), left = BitConverter.ToInt64(output, 8);
                if (start != lcn || returned <= 16) throw new InvalidDataException("the bitmap of " + volume + " was answered from cluster " + start + ", asked from " + lcn);
                long bytes = Math.Min(Math.Min((long)returned - 16, (left + 7) / 8), bits.Length - lcn / 8);
                Buffer.BlockCopy(output, 16, bits, (int)(lcn / 8), (int)bytes);
                lcn += bytes * 8;
            }
        }
        // Bits past the last cluster are not clusters.
        for (long c = clusters; c < (long)bits.Length * 8; c++) bits[c >> 3] &= (byte)~(1 << (int)(c & 7));
        return bits;
    }

    public static long Count(byte[] bits) {
        long count = 0;
        for (int i = 0; i < bits.Length; i++) { int b = bits[i]; while (b != 0) { count++; b &= b - 1; } }
        return count;
    }

    static void ClearRange(byte[] bits, long first, long count) {
        long end = first + count;
        while (first < end && (first & 7) != 0) { bits[first >> 3] &= (byte)~(1 << (int)(first & 7)); first++; }
        long whole = (end - first) >> 3;
        if (whole > 0) { Array.Clear(bits, (int)(first >> 3), (int)whole); first += whole << 3; }
        while (first < end) { bits[first >> 3] &= (byte)~(1 << (int)(first & 7)); first++; }
    }

    // Takes the clusters of the file's unnamed data stream off the bitmap
    // (FSCTL_GET_RETRIEVAL_POINTERS); says how many there were.
    public static long LeaveOutData(byte[] bits, string file) {
        long clusters = 0, limit = (long)bits.Length * 8;
        using (SafeFileHandle handle = Open(file, 0x80, 0x02000000)) {
            byte[] output = new byte[16 + 16 * 8192];
            long vcn = 0;
            while (true) {
                uint returned;
                bool ok = DeviceIoControl(handle, 0x00090073, BitConverter.GetBytes(vcn), 8, output, (uint)output.Length, out returned, IntPtr.Zero);
                int error = Marshal.GetLastWin32Error();
                if (!ok && error == 38) break;
                if (!ok && error != 234) throw new Win32Exception(error, "the extents of " + file);
                int count = BitConverter.ToInt32(output, 0);
                long start = BitConverter.ToInt64(output, 8);
                for (int i = 0; i < count; i++) {
                    long next = BitConverter.ToInt64(output, 16 + 16 * i), lcn = BitConverter.ToInt64(output, 24 + 16 * i);
                    if (lcn >= 0) {
                        if (next <= start || lcn + (next - start) > limit) throw new InvalidDataException("an extent of " + file + " lies outside the volume");
                        ClearRange(bits, lcn, next - start);
                        clusters += next - start;
                    }
                    start = next;
                }
                vcn = start;
                if (ok) break;
            }
        }
        return clusters;
    }

    // A new dynamic VHDX of this size and these sector sizes, attached with
    // no drive letter; the attachment outlives the handle. Returns \\.\PhysicalDriveN.
    public static string CreateAndAttach(string path, long bytes, int logicalSector, int physicalSector) {
        byte[] type = new byte[20];
        BitConverter.GetBytes(3).CopyTo(type, 0);
        new Guid("EC984AEC-A0F9-47e9-901F-71415A66345B").ToByteArray().CopyTo(type, 4);
        // CREATE_VIRTUAL_DISK_PARAMETERS, version 2: MaximumSize at 24, then
        // BlockSizeInBytes (1 MiB, so that little is allocated around what
        // is copied), SectorSizeInBytes, PhysicalSectorSizeInBytes.
        byte[] create = new byte[128];
        BitConverter.GetBytes(2).CopyTo(create, 0);
        BitConverter.GetBytes(bytes).CopyTo(create, 24);
        BitConverter.GetBytes(1 << 20).CopyTo(create, 32);
        BitConverter.GetBytes(logicalSector).CopyTo(create, 36);
        BitConverter.GetBytes(physicalSector).CopyTo(create, 40);
        IntPtr handle;
        int error = CreateVirtualDisk(type, path, 0, IntPtr.Zero, 0, 0, create, IntPtr.Zero, out handle);
        if (error != 0) throw new Win32Exception(error, "creating " + path);
        try {
            byte[] attach = new byte[24];
            BitConverter.GetBytes(1).CopyTo(attach, 0);
            // ATTACH_VIRTUAL_DISK_FLAG_PERMANENT_LIFETIME | NO_DRIVE_LETTER.
            error = AttachVirtualDisk(handle, IntPtr.Zero, 4 | 2, 0, attach, IntPtr.Zero);
            if (error != 0) throw new Win32Exception(error, "attaching " + path);
            uint size = 520; StringBuilder device = new StringBuilder(260);
            error = GetVirtualDiskPhysicalPath(handle, ref size, device);
            if (error != 0) throw new Win32Exception(error, "the disk of " + path);
            return device.ToString();
        } finally { CloseHandle(handle); }
    }

    static bool Zero(byte[] buffer, int length) {
        for (int i = 0; i < length; i++) if (buffer[i] != 0) return false;
        return true;
    }

    // Copies whole sectors; a chunk that is all zeros is not written (the
    // clone reads zeros there anyway). Returns the bytes written.
    public static long Copy(FileStream source, long sourceOffset, FileStream target, long targetOffset, long length, byte[] buffer) {
        long written = 0;
        while (length > 0) {
            int want = (int)Math.Min(buffer.Length, length), got = 0;
            source.Position = sourceOffset;
            while (got < want) {
                int n = source.Read(buffer, got, want - got);
                if (n <= 0) throw new EndOfStreamException("the source ended at " + (sourceOffset + got));
                got += n;
            }
            if (!Zero(buffer, got)) { target.Position = targetOffset; target.Write(buffer, 0, got); written += got; }
            sourceOffset += got; targetOffset += got; length -= got;
        }
        return written;
    }

    // Copies every cluster whose bit is set from the volume to the disk at
    // partitionOffset. Returns the bytes read and the bytes written.
    public static long[] CopyClusters(string volume, byte[] bits, long clusters, int clusterBytes, string disk, long partitionOffset, long total, string status) {
        long read = 0, written = 0;
        DateTime started = DateTime.UtcNow, said = DateTime.MinValue;
        byte[] buffer = new byte[4 << 20];
        using (FileStream source = Device(volume, false))
        using (FileStream target = Device(disk, true)) {
            long c = 0;
            while (c < clusters) {
                if (bits[c >> 3] == 0) { c = ((c >> 3) + 1) << 3; continue; }
                if ((bits[c >> 3] & (1 << (int)(c & 7))) == 0) { c++; continue; }
                long first = c;
                while (c < clusters && (bits[c >> 3] & (1 << (int)(c & 7))) != 0 && (c - first) * clusterBytes < buffer.Length) c++;
                long length = (c - first) * clusterBytes;
                written += Copy(source, first * clusterBytes, target, partitionOffset + first * clusterBytes, length, buffer);
                read += length;
                if ((DateTime.UtcNow - said).TotalSeconds >= 5) {
                    said = DateTime.UtcNow;
                    double seconds = Math.Max(1, (said - started).TotalSeconds), rate = read / seconds;
                    File.WriteAllText(status, string.Format("copying: {0:N1} of {1:N1} GB ({2:N0}%), {3:N0} MB/s, about {4:N0} min left, {5:N1} GB written",
                        read / 1e9, total / 1e9, 100.0 * read / Math.Max(1, total), rate / 1e6, (total - read) / Math.Max(1, rate) / 60, written / 1e9));
                }
            }
            target.Flush(true);
        }
        return new long[] { read, written };
    }

    [DllImport("advapi32.dll", SetLastError = true)]
    static extern bool OpenProcessToken(IntPtr process, uint access, out IntPtr token);
    [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    static extern bool LookupPrivilegeValueW(string system, string name, out long luid);
    [DllImport("advapi32.dll", SetLastError = true)]
    static extern bool AdjustTokenPrivileges(IntPtr token, bool disableAll, byte[] state, uint length, IntPtr previous, IntPtr returned);
    [DllImport("kernel32.dll")]
    static extern IntPtr GetCurrentProcess();
    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    struct WIN32_FIND_DATAW {
        public uint attributes, creationLow, creationHigh, accessLow, accessHigh, writeLow, writeHigh, sizeHigh, sizeLow, reserved0, reserved1;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 260)] public string name;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 14)] public string alternate;
    }
    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    static extern IntPtr FindFirstFileW(string name, out WIN32_FIND_DATAW data);
    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    static extern bool FindNextFileW(IntPtr find, out WIN32_FIND_DATAW data);
    [DllImport("kernel32.dll")]
    static extern bool FindClose(IntPtr find);

    static void Enable(string privilege) {
        IntPtr token;
        if (!OpenProcessToken(GetCurrentProcess(), 0x28, out token)) throw new Win32Exception(Marshal.GetLastWin32Error(), "opening the process token");
        try {
            long luid;
            if (!LookupPrivilegeValueW(null, privilege, out luid)) throw new Win32Exception(Marshal.GetLastWin32Error(), privilege);
            // TOKEN_PRIVILEGES of one: count, LUID, SE_PRIVILEGE_ENABLED.
            byte[] state = new byte[16];
            BitConverter.GetBytes(1).CopyTo(state, 0); BitConverter.GetBytes(luid).CopyTo(state, 4); BitConverter.GetBytes(2).CopyTo(state, 12);
            bool ok = AdjustTokenPrivileges(token, false, state, 16, IntPtr.Zero, IntPtr.Zero);
            int error = Marshal.GetLastWin32Error();
            if (!ok || error != 0) throw new Win32Exception(error, "enabling " + privilege);
        } finally { CloseHandle(token); }
    }

    // A shadow copy holds the file its own storage was in when it was made;
    // the volume has none once the shadow copy is deleted, and a conversion
    // refuses a volume that has one. Deletes those of the clone (root is
    // \\?\Volume{...}\); says how many.
    public static int RemoveShadowStorage(string root) {
        Enable("SeBackupPrivilege"); Enable("SeRestorePrivilege");
        string directory = root.TrimEnd('\\') + "\\System Volume Information\\";
        List<string> names = new List<string>();
        WIN32_FIND_DATAW data;
        IntPtr find = FindFirstFileW(directory + "*", out data);
        if (find == new IntPtr(-1)) {
            int error = Marshal.GetLastWin32Error();
            if (error == 2 || error == 3) return 0;
            throw new Win32Exception(error, "listing " + directory);
        }
        try {
            do { if (data.name.EndsWith("{3808876b-c176-4e48-b7ae-04046e6cc752}", StringComparison.OrdinalIgnoreCase)) names.Add(data.name); }
            while (FindNextFileW(find, out data));
        } finally { FindClose(find); }
        // DELETE, with FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_DELETE_ON_CLOSE.
        foreach (string name in names) Open(directory + name, 0x00010000, 0x02000000 | 0x04000000).Dispose();
        return names.Count;
    }

    static uint[] table;
    static uint Crc32(byte[] bytes, int offset, int length) {
        if (table == null) {
            table = new uint[256];
            for (uint i = 0; i < 256; i++) { uint c = i; for (int k = 0; k < 8; k++) c = (c & 1) != 0 ? 0xEDB88320u ^ (c >> 1) : c >> 1; table[i] = c; }
        }
        uint crc = 0xFFFFFFFFu;
        for (int i = 0; i < length; i++) crc = table[(crc ^ bytes[offset + i]) & 0xFF] ^ (crc >> 8);
        return ~crc;
    }

    // The source disk's GPT entries in use: type, first byte, bytes, attributes, name.
    public static List<object[]> Partitions(string disk, int sector) {
        List<object[]> list = new List<object[]>();
        using (FileStream source = Device(disk, false)) {
            byte[] header = new byte[sector];
            source.Position = sector; source.Read(header, 0, sector);
            if (Encoding.ASCII.GetString(header, 0, 8) != "EFI PART") throw new InvalidDataException(disk + " has no GPT");
            long at = BitConverter.ToInt64(header, 72); int count = BitConverter.ToInt32(header, 80), size = BitConverter.ToInt32(header, 84);
            byte[] entries = new byte[((count * size + sector - 1) / sector) * sector];
            source.Position = at * sector; source.Read(entries, 0, entries.Length);
            for (int i = 0; i < count; i++) {
                byte[] type = new byte[16]; Buffer.BlockCopy(entries, i * size, type, 0, 16);
                if (new Guid(type) == Guid.Empty) continue;
                long first = BitConverter.ToInt64(entries, i * size + 32), last = BitConverter.ToInt64(entries, i * size + 40);
                byte[] name = new byte[72]; Buffer.BlockCopy(entries, i * size + 56, name, 0, 72);
                list.Add(new object[] { new Guid(type), first * sector, (last - first + 1) * sector, BitConverter.ToInt64(entries, i * size + 48), name });
            }
        }
        return list;
    }

    // Writes a GPT of these partitions (as Partitions gives them), with a
    // new disk identifier and a new identifier for each partition, and has
    // Windows read it.
    public static void WriteGpt(string disk, long diskBytes, int sector, List<object[]> partitions) {
        long sectors = diskBytes / sector, last = sectors - 1;
        byte[] entries = new byte[128 * 128];
        for (int i = 0; i < partitions.Count; i++) {
            object[] p = partitions[i];
            ((Guid)p[0]).ToByteArray().CopyTo(entries, i * 128);
            Guid.NewGuid().ToByteArray().CopyTo(entries, i * 128 + 16);
            BitConverter.GetBytes((long)p[1] / sector).CopyTo(entries, i * 128 + 32);
            BitConverter.GetBytes(((long)p[1] + (long)p[2]) / sector - 1).CopyTo(entries, i * 128 + 40);
            BitConverter.GetBytes((long)p[3]).CopyTo(entries, i * 128 + 48);
            ((byte[])p[4]).CopyTo(entries, i * 128 + 56);
        }
        int entrySectors = entries.Length / sector;
        Guid id = Guid.NewGuid();
        byte[] mbr = new byte[sector];
        mbr[447] = 0; mbr[448] = 2; mbr[449] = 0; mbr[450] = 0xEE; mbr[451] = 0xFF; mbr[452] = 0xFF; mbr[453] = 0xFF;
        BitConverter.GetBytes(1u).CopyTo(mbr, 454);
        BitConverter.GetBytes((uint)Math.Min(0xFFFFFFFFL, last)).CopyTo(mbr, 458);
        mbr[510] = 0x55; mbr[511] = 0xAA;
        using (FileStream target = Device(disk, true)) {
            target.Position = 0; target.Write(mbr, 0, sector);
            for (int copy = 0; copy < 2; copy++) {
                long mine = copy == 0 ? 1 : last, other = copy == 0 ? last : 1, table = copy == 0 ? 2 : last - entrySectors;
                byte[] header = new byte[sector];
                Encoding.ASCII.GetBytes("EFI PART").CopyTo(header, 0);
                BitConverter.GetBytes(0x00010000).CopyTo(header, 8);
                BitConverter.GetBytes(92).CopyTo(header, 12);
                BitConverter.GetBytes(mine).CopyTo(header, 24);
                BitConverter.GetBytes(other).CopyTo(header, 32);
                BitConverter.GetBytes(2L + entrySectors).CopyTo(header, 40);
                BitConverter.GetBytes(last - entrySectors - 1).CopyTo(header, 48);
                id.ToByteArray().CopyTo(header, 56);
                BitConverter.GetBytes(table).CopyTo(header, 72);
                BitConverter.GetBytes(128).CopyTo(header, 80);
                BitConverter.GetBytes(128).CopyTo(header, 84);
                BitConverter.GetBytes(Crc32(entries, 0, entries.Length)).CopyTo(header, 88);
                BitConverter.GetBytes(Crc32(header, 0, 92)).CopyTo(header, 16);
                target.Position = table * sector; target.Write(entries, 0, entries.Length);
                target.Position = mine * sector; target.Write(header, 0, sector);
            }
            target.Flush(true);
            uint returned;
            // IOCTL_DISK_UPDATE_PROPERTIES.
            if (!DeviceIoControl(target.SafeFileHandle, 0x00070140, null, 0, null, 0, out returned, IntPtr.Zero))
                throw new Win32Exception(Marshal.GetLastWin32Error(), "having Windows read the new partition table of " + disk);
        }
    }
}
'@

$letter = $SourceLetter.ToUpperInvariant()
$partition = Get-Partition -DriveLetter $letter
$disk = Get-Disk -Number $partition.DiskNumber
if ($disk.PartitionStyle -ne 'GPT') { throw "disk $($disk.Number) is not a GPT disk" }
$sourceDisk = "\\.\PhysicalDrive$($disk.Number)"
$sector = [int]$disk.LogicalSectorSize
$report = [ordered]@{ source = "${letter}:"; disk_bytes = [long]$disk.Size; logical_sector = $sector; physical_sector = [int]$disk.PhysicalSectorSize
    partition_offset = [long]$partition.Offset; partition_bytes = [long]$partition.Size }

$shadow = Get-CimClass Win32_ShadowCopy | Invoke-CimMethod -MethodName Create -Arguments @{ Volume = "${letter}:\"; Context = 'ClientAccessible' }
if ($shadow.ReturnValue -ne 0) { throw "the shadow copy of ${letter}: was not made (Win32_ShadowCopy.Create returned $($shadow.ReturnValue))" }
$device = (Get-CimInstance Win32_ShadowCopy | Where-Object ID -eq $shadow.ShadowID).DeviceObject
$link = Join-Path (Split-Path $Vhdx) ("thin-clone-source-" + [IO.Path]::GetFileNameWithoutExtension($Vhdx))
try {
    if (Test-Path -LiteralPath $link) { cmd /c rmdir "$link" | Out-Null }
    cmd /c mklink /d "$link" "$device\" | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "the shadow copy could not be linked at $link" }

    $volume = [N2RThinClone]::VolumeData($device)
    $clusters = $volume[1]; $clusterBytes = [int]$volume[3]
    $bits = [N2RThinClone]::Bitmap($device, $clusters)
    $allocated = [N2RThinClone]::Count($bits)
    $report.clusters = $clusters; $report.cluster_bytes = $clusterBytes; $report.allocated_bytes = $allocated * $clusterBytes

    # What is left out: the data of the large plain files under the named directories.
    $not = [IO.FileAttributes]'Compressed, SparseFile, Encrypted, ReparsePoint, Offline, Temporary, System'
    $skippedList = "$Vhdx.left-out.txt"
    $leftOut = 0L; $files = 0
    $lines = New-Object Collections.Generic.List[string]
    foreach ($under in $SkipDataUnder) {
        $root = Join-Path $link $under.TrimStart('\')
        if (-not (Test-Path -LiteralPath $root)) { throw "$under is not on ${letter}:" }
        foreach ($file in Get-ChildItem -LiteralPath $root -Recurse -File -Force) {
            if ($file.Length -lt $SkipDataOver -or ($file.Attributes -band $not)) { continue }
            $taken = [N2RThinClone]::LeaveOutData($bits, $file.FullName)
            if ($taken -gt 0) { $leftOut += $taken; $files++; $lines.Add(('{0}\{1}' -f "${letter}:", $file.FullName.Substring($link.Length + 1)) + "`t$($file.Length)") }
        }
    }
    $kept = [N2RThinClone]::Count($bits)
    if ($allocated - $kept -ne $leftOut) { throw "the files left out share clusters or name free ones: $($allocated - $kept) clusters came off the bitmap for $leftOut named" }
    $report.left_out_files = $files; $report.left_out_bytes = $leftOut * $clusterBytes; $report.kept_bytes = $kept * $clusterBytes

    # The disk's other partitions: copied whole where small.
    $partitions = [N2RThinClone]::Partitions($sourceDisk, $sector)
    $others = @($partitions | Where-Object { [long]$_[1] -ne [long]$partition.Offset })
    $report.other_partitions_copied_bytes = [long](($others | Where-Object { [long]$_[2] -le 2GB } | ForEach-Object { [long]$_[2] } | Measure-Object -Sum).Sum)
    $report.free_bytes_for_the_clone = [long](Get-Volume -DriveLetter (Split-Path -Qualifier $Vhdx).TrimEnd(':')).SizeRemaining

    if ($PlanOnly) { $report.plan_only = $true; return }
    [IO.File]::WriteAllLines($skippedList, $lines)

    $target = [N2RThinClone]::CreateAndAttach($Vhdx, [long]$disk.Size, $sector, [int]$disk.PhysicalSectorSize)
    $report.vhdx = $Vhdx; $report.clone_disk = $target
    if ($target -eq $sourceDisk -or $target -notmatch '^\\\\\.\\PhysicalDrive\d+$') { throw "the new disk is $target" }

    $buffer = New-Object byte[] (4MB)
    $source = [N2RThinClone]::Device($sourceDisk, $false); $out = [N2RThinClone]::Device($target, $true)
    try {
        foreach ($other in $others) {
            if ([long]$other[2] -le 2GB) { $null = [N2RThinClone]::Copy($source, [long]$other[1], $out, [long]$other[1], [long]$other[2], $buffer) }
        }
    } finally { $source.Dispose(); $out.Dispose() }

    $copied = [N2RThinClone]::CopyClusters($device, $bits, $clusters, $clusterBytes, $target, [long]$partition.Offset, $kept * $clusterBytes, $Status)
    $report.read_bytes = $copied[0]; $report.written_bytes = $copied[1]

    # What lies past the last cluster: the backup boot sector, at the
    # partition's last sector. From the shadow copy where it shows it, else
    # the boot sector, which it is a copy of.
    $tailAt = $clusters * $clusterBytes; $tail = [long]$partition.Size - $tailAt
    $snapshot = [N2RThinClone]::Device($device, $false); $out = [N2RThinClone]::Device($target, $true)
    try {
        try { $null = [N2RThinClone]::Copy($snapshot, $tailAt, $out, [long]$partition.Offset + $tailAt, $tail, $buffer); $report.backup_boot_sector = 'as the shadow copy shows it' }
        catch { $null = [N2RThinClone]::Copy($snapshot, 0, $out, [long]$partition.Offset + [long]$partition.Size - $sector, $sector, $buffer); $report.backup_boot_sector = 'a copy of the boot sector' }
    } finally { $snapshot.Dispose(); $out.Dispose() }

    # The clone's Windows partition has no attributes, as a conversion asks.
    foreach ($entry in $partitions) { if ([long]$entry[1] -eq [long]$partition.Offset) { $entry[3] = 0L } }
    [N2RThinClone]::WriteGpt($target, [long]$disk.Size, $sector, $partitions)
    $report.left_out_list = $skippedList

    # The clone's volume, once Windows has it; no drive letter is given here.
    $number = [int]($target -replace '\D')
    $cloneVolume = $null
    foreach ($try in 1..60) {
        $clonePartition = Get-Partition -DiskNumber $number -ErrorAction SilentlyContinue | Where-Object Offset -eq $partition.Offset
        if ($clonePartition) { $cloneVolume = Get-Volume -Partition $clonePartition -ErrorAction SilentlyContinue }
        if ($cloneVolume.Path -and $cloneVolume.FileSystem -eq 'NTFS') { break }
        Start-Sleep -Milliseconds 500
    }
    if (-not $cloneVolume.Path -or $cloneVolume.FileSystem -ne 'NTFS') { throw "the clone's volume did not come up as NTFS on disk $number" }
    $report.clone_disk_number = $number; $report.clone_volume = $cloneVolume.Path
    $report.shadow_storage_files_removed = [N2RThinClone]::RemoveShadowStorage($cloneVolume.Path)
}
finally {
    if (Test-Path -LiteralPath $link) { cmd /c rmdir "$link" | Out-Null }
    Get-CimInstance Win32_ShadowCopy | Where-Object ID -eq $shadow.ShadowID | Remove-CimInstance
    Remove-Item -LiteralPath $Status -ErrorAction SilentlyContinue
    [pscustomobject]$report | ConvertTo-Json -Compress
}
