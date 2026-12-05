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
    public static void ControlIn(SafeFileHandle h, uint code, byte[] input, string what) {
        int n;
        if (!DeviceIoControl(h, code, input, input.Length, null, 0, out n, IntPtr.Zero))
            { int e = Marshal.GetLastWin32Error(); throw new Win32Exception(e, what + ": " + e + " " + new Win32Exception(e).Message); }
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


# Layout: C: shrunk by 12 GB, S (3 GB NTFS, the source) and W (the rest).
$c = Get-Partition -DriveLetter C
$disk = $c.DiskNumber
$null = Resize-Partition -DriveLetter C -Size ($c.Size - 12GB)
$s = New-Partition -DiskNumber $disk -Size 3GB -DriveLetter S
$null = Format-Volume -Partition $s -FileSystem NTFS -NewFileSystemLabel SPK_SRC -Confirm:$false
Set-Content -LiteralPath S:\s.txt -Value 'the source file'
$w = New-Partition -DiskNumber $disk -UseMaximumSize -DriveLetter W
$null = Format-Volume -Partition $w -FileSystem NTFS -NewFileSystemLabel SPK_WORK -Confirm:$false
$s = Get-Partition -DiskNumber $disk -PartitionNumber $s.PartitionNumber
$sn = $s.PartitionNumber
# The volume by its GUID: hidden and without a letter it has no S: any more.
$script:volumePath = ((Get-Partition -DiskNumber $disk -PartitionNumber $sn).AccessPaths | Where-Object { $_ -like '\\?\Volume*' } | Select-Object -First 1).TrimEnd('\')
Step "S: is $script:volumePath"
Step ("S: partition {0} at {1:N0} MB; W: partition {2}" -f $sn, ($s.Offset / 1MB), $w.PartitionNumber)

# Writes a sector, reads it back, puts the old one back.
function Probe([string]$label, $handle, [long]$offset) {
    Try-Step $label {
        $old = [N2RSpike]::Read($handle, $offset, 4096)
        $new = [byte[]]::new(4096); for ($i = 0; $i -lt 4096; $i++) { $new[$i] = 0xA5 }
        [N2RSpike]::Write($handle, $offset, $new)
        $back = [N2RSpike]::Read($handle, $offset, 4096)
        [N2RSpike]::Write($handle, $offset, $old)
        $restored = [N2RSpike]::Read($handle, $offset, 4096)
        "written and read back $([Linq.Enumerable]::SequenceEqual($back, $new)); restored $([Linq.Enumerable]::SequenceEqual($restored, $old))"
    }
}
$at = 64MB
function Isolate([switch]$Offline) {
    $v = [N2RSpike]::Open($script:volumePath)
    # Something may still hold S: open just after its format: a few tries,
    # then a forced dismount first (which ends other handles), then the lock.
    $locked = $false
    foreach ($try in 1..10) { try { [N2RSpike]::Control($v, $FSCTL_LOCK_VOLUME, 'lock'); $locked = $true; break } catch { Start-Sleep -Seconds 1 } }
    [N2RSpike]::Control($v, $FSCTL_DISMOUNT_VOLUME, 'dismount')
    if (-not $locked) { Step 'lock refused 10 times: dismounted first'; [N2RSpike]::Control($v, $FSCTL_LOCK_VOLUME, 'lock after dismount') }
    if ($Offline) { [N2RSpike]::Control($v, $IOCTL_VOLUME_OFFLINE, 'offline') }
    return $v
}
function Release($v, [switch]$Offline) {
    if ($Offline) { Try-Step 'online again' { [N2RSpike]::Control($v, $IOCTL_VOLUME_ONLINE, 'online') } }
    $v.Dispose(); Start-Sleep -Seconds 2
}

Step 'I: S read-only by its GPT attribute (persistent), dismounted, then read through Windows'
Try-Step 'I set read-only' { Set-Partition -DiskNumber $disk -PartitionNumber $sn -IsReadOnly $true; (Get-Partition -DiskNumber $disk -PartitionNumber $sn).IsReadOnly }
$h = [N2RSpike]::Open($script:volumePath)
Try-Step 'I dismount' { [N2RSpike]::Control($h, $FSCTL_DISMOUNT_VOLUME, 'dismount'); 'dismounted' }
$h.Dispose()
Start-Sleep -Seconds 1
Try-Step 'I open the volume for reading' { [N2RSpike]::TryOpen($script:volumePath) }
Try-Step 'I read the file by its volume path' { [IO.File]::ReadAllText("$($script:volumePath)\s.txt").Trim() }
Try-Step 'I read the file by letter' { (cmd /c 'type S:\s.txt 2>&1' | Out-String).Trim() }
Try-Step 'I write is refused' { try { [IO.File]::WriteAllText("$($script:volumePath)\i.txt", 'i'); 'WRITE ALLOWED' } catch { "refused: $($_.Exception.InnerException.Message) $($_.Exception.Message)" } }
Try-Step 'I file system says' { (fsutil fsinfo volumeinfo S: 2>&1 | Out-String) -replace '\s+', ' ' }
Try-Step 'I clear read-only' { Set-Partition -DiskNumber $disk -PartitionNumber $sn -IsReadOnly $false; (Get-Partition -DiskNumber $disk -PartitionNumber $sn).IsReadOnly }
$h = [N2RSpike]::Open($script:volumePath)
Try-Step 'I dismount again' { [N2RSpike]::Control($h, $FSCTL_DISMOUNT_VOLUME, 'dismount'); 'dismounted' }
$h.Dispose()
Try-Step 'I write after' { [IO.File]::WriteAllText("$($script:volumePath)\i.txt", 'i'); 'written' }

Start-Sleep -Seconds 2
Try-Step 'S:\s.txt after' { Get-Content -LiteralPath S:\s.txt }
Try-Step 'chkdsk S: (read-only scan)' { (cmd /c 'chkdsk S: 2>&1' | Select-String 'found no problems|errors' | Select-Object -First 1).ToString().Trim() }
Remove-Partition -DriveLetter S -Confirm:$false
Remove-Partition -DriveLetter W -Confirm:$false
$null = Resize-Partition -DriveLetter C -Size (Get-PartitionSupportedSize -DriveLetter C).SizeMax
Step 'done'
