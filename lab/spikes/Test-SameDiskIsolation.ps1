# Spike for the no-second-disk plan: run in the lab VM's own Windows (disk 0)
# by Invoke-RunningWindowsAttempt.ps1 -GuestScript. On the Windows disk it
#   1. shrinks C: and carves a source partition S and a working partition W,
#   2. takes S offline at volume level (lock, dismount, IOCTL_VOLUME_OFFLINE)
#      while W stays online, and checks that nothing else reaches S,
#   3. uses W meanwhile (files, a VHDX attached from it, formatted),
#   4. writes S's sectors through the disk's own handle and reads them back,
#   5. brings S back and checks its file,
#   6. grows a ReFS (Dev Drive) S over W's space, and grows C: back over all.
# Everything it does is undone by the checkpoint the harness restores.
$ErrorActionPreference = 'Stop'
function Step([string]$text) { "{0:HH:mm:ss} {1}" -f (Get-Date), $text }
function Try-Step([string]$what, [scriptblock]$do) {
    try { $r = & $do; Step "${what}: ok $(if ($null -ne $r) { "($r)" })" } catch { Step "${what}: FAILED: $($_.Exception.Message)" }
}

Add-Type -TypeDefinition @'
using System;
using System.ComponentModel;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;
public static class N2RSpike {
    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    static extern SafeFileHandle CreateFileW(string name, uint access, uint share, IntPtr sa, uint disposition, uint flags, IntPtr template);
    [DllImport("kernel32.dll", SetLastError = true)]
    static extern bool DeviceIoControl(SafeFileHandle h, uint code, byte[] inBuf, int inLen, byte[] outBuf, int outLen, out int returned, IntPtr overlapped);
    [DllImport("kernel32.dll", SetLastError = true)]
    static extern bool SetFilePointerEx(SafeFileHandle h, long distance, out long newPos, uint method);
    [DllImport("kernel32.dll", SetLastError = true)]
    static extern bool ReadFile(SafeFileHandle h, byte[] buf, int len, out int read, IntPtr overlapped);
    [DllImport("kernel32.dll", SetLastError = true)]
    static extern bool WriteFile(SafeFileHandle h, byte[] buf, int len, out int written, IntPtr overlapped);
    const uint READ = 0x80000000, WRITE = 0x40000000;
    public static SafeFileHandle Open(string path) {
        var h = CreateFileW(path, READ | WRITE, 3, IntPtr.Zero, 3, 0x20000000 /* no buffering */, IntPtr.Zero);
        if (h.IsInvalid) throw new Win32Exception(Marshal.GetLastWin32Error(), "open " + path);
        return h;
    }
    public static string TryOpen(string path) {
        var h = CreateFileW(path, READ, 3, IntPtr.Zero, 3, 0, IntPtr.Zero);
        if (h.IsInvalid) return "refused: " + new Win32Exception(Marshal.GetLastWin32Error()).Message;
        h.Dispose(); return "OPENED";
    }
    public static void Control(SafeFileHandle h, uint code, string what) {
        int n;
        if (!DeviceIoControl(h, code, null, 0, null, 0, out n, IntPtr.Zero))
            { int e = Marshal.GetLastWin32Error(); throw new Win32Exception(e, what + ": " + e + " " + new Win32Exception(e).Message); };
    }
    public static byte[] Read(SafeFileHandle h, long offset, int length) {
        long p; var b = new byte[length]; int n;
        if (!SetFilePointerEx(h, offset, out p, 0)) { int e = Marshal.GetLastWin32Error(); throw new Win32Exception(e, "seek: " + e + " " + new Win32Exception(e).Message); };
        if (!ReadFile(h, b, length, out n, IntPtr.Zero) || n != length) { int e = Marshal.GetLastWin32Error(); throw new Win32Exception(e, "read: " + e + " " + new Win32Exception(e).Message); };
        return b;
    }
    public static void Write(SafeFileHandle h, long offset, byte[] b) {
        long p; int n;
        if (!SetFilePointerEx(h, offset, out p, 0)) { int e = Marshal.GetLastWin32Error(); throw new Win32Exception(e, "seek: " + e + " " + new Win32Exception(e).Message); };
        if (!WriteFile(h, b, b.Length, out n, IntPtr.Zero) || n != b.Length) { int e = Marshal.GetLastWin32Error(); throw new Win32Exception(e, "write: " + e + " " + new Win32Exception(e).Message); };
    }
}
'@
$FSCTL_LOCK_VOLUME = 0x90018; $FSCTL_DISMOUNT_VOLUME = 0x90020
$IOCTL_VOLUME_OFFLINE = 0x56C00C; $IOCTL_VOLUME_ONLINE = 0x56C008

# 1. Layout.
$c = Get-Partition -DriveLetter C
$disk = $c.DiskNumber
$supported = Get-PartitionSupportedSize -DriveLetter C
Step ("disk {0}: C: is partition {1}, {2:N1} GB, can shrink to {3:N1} GB; {4:N1} GB free on C:" -f $disk, $c.PartitionNumber, ($c.Size / 1GB), ($supported.SizeMin / 1GB), ((Get-Volume -DriveLetter C).SizeRemaining / 1GB))
Get-Partition -DiskNumber $disk | ForEach-Object { Step ("  partition {0} {1} at {2:N0} MB, {3:N0} MB, letter '{4}'" -f $_.PartitionNumber, $_.Type, ($_.Offset / 1MB), ($_.Size / 1MB), $_.DriveLetter) }
$originalSize = $c.Size
$took = Measure-Command { Resize-Partition -DriveLetter C -Size ($c.Size - 12GB) }
Step ("shrank C: by 12 GB in {0:N1} s" -f $took.TotalSeconds)
$s = New-Partition -DiskNumber $disk -Size 3GB -DriveLetter S
$null = Format-Volume -Partition $s -FileSystem NTFS -NewFileSystemLabel SPK_SRC -Confirm:$false
Set-Content -LiteralPath S:\s.txt -Value 'the source file'
$w = New-Partition -DiskNumber $disk -UseMaximumSize -DriveLetter W
$null = Format-Volume -Partition $w -FileSystem NTFS -NewFileSystemLabel SPK_WORK -Confirm:$false
$s = Get-Partition -DiskNumber $disk -PartitionNumber $s.PartitionNumber
Step ("S: partition {0} at {1:N0} MB; W: partition {2}, {3:N1} GB" -f $s.PartitionNumber, ($s.Offset / 1MB), $w.PartitionNumber, ($w.Size / 1GB))

# 2. S offline at volume level, W online.
$volume = [N2RSpike]::Open('\\.\S:')
Try-Step 'lock S:' { [N2RSpike]::Control($volume, $FSCTL_LOCK_VOLUME, 'lock') }
Try-Step 'dismount S:' { [N2RSpike]::Control($volume, $FSCTL_DISMOUNT_VOLUME, 'dismount') }
Try-Step 'IOCTL_VOLUME_OFFLINE S:' { [N2RSpike]::Control($volume, $IOCTL_VOLUME_OFFLINE, 'offline') }
Try-Step 'disk stays online' { $d = Get-Disk -Number $disk; "offline $($d.IsOffline), read-only $($d.IsReadOnly)" }
Try-Step 'another open of \\.\S:' { [N2RSpike]::TryOpen('\\.\S:') }
Try-Step 'S:\s.txt from another process' { (cmd /c 'type S:\s.txt 2>&1' | Out-String).Trim() }
Try-Step 'Get-Volume S' { $v = Get-Volume -DriveLetter S -ErrorAction SilentlyContinue; if ($v) { "$($v.FileSystem) $($v.OperationalStatus) $($v.HealthStatus)" } else { 'not shown' } }

# 3. W in use meanwhile.
Try-Step 'write a file on W:' { Set-Content -LiteralPath W:\w.txt -Value 'work'; (Get-Content W:\w.txt) }
Try-Step 'VHDX on W:, attached, formatted' {
    $null = New-VHD -Path W:\t.vhdx -SizeBytes 2GB -Dynamic
    $vd = Mount-VHD -Path W:\t.vhdx -Passthru | Get-Disk
    $null = Initialize-Disk -Number $vd.Number -PartitionStyle GPT
    $p = New-Partition -DiskNumber $vd.Number -UseMaximumSize -AssignDriveLetter
    $f = Format-Volume -Partition $p -FileSystem NTFS -Confirm:$false
    Set-Content -LiteralPath "$($p.DriveLetter):\v.txt" -Value 'in the vhdx'
    Dismount-VHD -Path W:\t.vhdx
    "$($f.FileSystem) $([Math]::Round($f.Size / 1GB, 1)) GB, detached again"
}

# 4. S's sectors through the disk's own handle, then the partition's.
$probe = $s.Offset + 64MB
$physical = [N2RSpike]::Open("\\.\PhysicalDrive$disk")
Try-Step 'disk handle: read, write, read back, restore a sector of S' {
    $old = [N2RSpike]::Read($physical, $probe, 4096)
    $new = [byte[]]::new(4096); for ($i = 0; $i -lt 4096; $i++) { $new[$i] = 0xA5 }
    [N2RSpike]::Write($physical, $probe, $new)
    $back = [N2RSpike]::Read($physical, $probe, 4096)
    [N2RSpike]::Write($physical, $probe, $old)
    $restored = [N2RSpike]::Read($physical, $probe, 4096)
    "written read back $([Linq.Enumerable]::SequenceEqual($back, $new)); restored $([Linq.Enumerable]::SequenceEqual($restored, $old))"
}
Try-Step 'disk handle: write a sector of W (mounted) is refused' {
    $at = $w.Offset + 64MB
    $old = [N2RSpike]::Read($physical, $at, 4096)
    try { [N2RSpike]::Write($physical, $at, $old); 'WRITE ALLOWED' } catch { "refused: $($_.Exception.Message)" }
}
$physical.Dispose()
Try-Step 'volume handle: read a sector of S' { $b = [N2RSpike]::Read($volume, 64MB, 4096); "$($b.Length) bytes" }

# 5. S back.
Try-Step 'IOCTL_VOLUME_ONLINE S:' { [N2RSpike]::Control($volume, $IOCTL_VOLUME_ONLINE, 'online') }
$volume.Dispose()
Start-Sleep -Seconds 3
Try-Step 'S:\s.txt after' { (Get-Content -LiteralPath S:\s.txt) }

# 6. Growing: ReFS (Dev Drive) over W's space, then C: over everything.
Try-Step 'format S: as a Dev Drive (ReFS)' { $f = Format-Volume -DriveLetter S -DevDrive -NewFileSystemLabel SPK_REFS -Confirm:$false; "$($f.FileSystem) $([Math]::Round($f.Size / 1GB, 2)) GB" }
Try-Step 'remove W' { Remove-Partition -DiskNumber $disk -PartitionNumber $w.PartitionNumber -Confirm:$false }
Try-Step 'grow ReFS S: over W' {
    $max = (Get-PartitionSupportedSize -DriveLetter S).SizeMax
    $t = Measure-Command { Resize-Partition -DriveLetter S -Size $max }
    $v = Get-Volume -DriveLetter S
    "{0} {1:N2} GB in {2:N1} s, {3}" -f $v.FileSystem, ($v.Size / 1GB), $t.TotalSeconds, $v.HealthStatus
}
Try-Step 'remove S, grow NTFS C: back' {
    Remove-Partition -DriveLetter S -Confirm:$false
    $max = (Get-PartitionSupportedSize -DriveLetter C).SizeMax
    $t = Measure-Command { Resize-Partition -DriveLetter C -Size $max }
    $now = (Get-Partition -DriveLetter C).Size
    "{0:N2} GB (was {1:N2}) in {2:N1} s; {3}" -f ($now / 1GB), ($originalSize / 1GB), $t.TotalSeconds, (Get-Volume -DriveLetter C).HealthStatus
}
Step 'done'
