# Read-only, in the isolated control guest only. Windows can deny
# Get-DiskImage on a VHDX it released at shutdown. An error never
# establishes absence. Check the provider list and the held file as well.
param([string]$Path, [string]$FileId, [string]$ScratchId, [int]$DiskNumber, [string]$DiskId)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

function Initialize-RestartImageCheck {
    if ('N2RRestartImage' -as [type]) { return }
    Add-Type -TypeDefinition @'
using System;
using System.ComponentModel;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;

public static class N2RRestartImage {
    [DllImport("virtdisk.dll", ExactSpelling=true)]
    static extern uint GetAllAttachedVirtualDiskPhysicalPaths(ref uint size, [Out] byte[] paths);
    [DllImport("kernel32.dll", ExactSpelling=true, SetLastError=true)]
    static extern bool GetFileInformationByHandleEx(SafeFileHandle handle, uint kind, [Out] byte[] data, uint size);

    public static string FileId(SafeFileHandle handle) {
        // FILE_ID_INFO has an eight-byte serial number, then FILE_ID_128.
        byte[] info = new byte[24];
        if (!GetFileInformationByHandleEx(handle, 18, info, (uint)info.Length))
            throw new Win32Exception(Marshal.GetLastWin32Error());
        Array.Reverse(info, 8, 16);
        return BitConverter.ToString(info, 8, 16).Replace("-", "");
    }

    public static bool NoAttachments() {
        // A successful empty list begins with a UTF-16 NUL. Do not accept
        // an untouched buffer, an incomplete reply or any attached path.
        byte[] paths = new byte[4];
        for (;;) {
            uint bytes = (uint)paths.Length;
            paths[0] = 1;
            uint rc = GetAllAttachedVirtualDiskPhysicalPaths(ref bytes, paths);
            if (rc != 0 && rc != 122 && rc != 234) throw new Win32Exception((int)rc);
            if (bytes < 2 || (bytes & 1) != 0) throw new InvalidOperationException("Invalid attachment list length");
            if (bytes > paths.Length) { paths = new byte[checked((int)bytes)]; continue; }
            if (rc != 0) throw new Win32Exception((int)rc);
            return paths[0] == 0 && paths[1] == 0;
        }
    }
}
'@
}

if ($FileId -notmatch '^[0-9a-f]{32}$' -or $FileId -eq ('0' * 32) -or !$ScratchId -or !$DiskId -or $DiskNumber -lt 0) {
    throw "Missing restart identity for $Path on disk $DiskNumber"
}
$file = Get-Item -LiteralPath $Path -Force
if ($file.PSIsContainer -or $file.FullName -ine $Path -or $file.Extension -ine '.vhdx' -or
    $file.Directory.FullName -ine 'S:\datalab' -or (($file.Attributes -bor $file.Directory.Attributes) -band [IO.FileAttributes]::ReparsePoint) -or
    (Get-Volume -DriveLetter S).UniqueId -ine $ScratchId) {
    throw "Unexpected backing file or working volume for $Path on disk $DiskNumber"
}
$queryError = $null
try {
    $image = Get-DiskImage -ImagePath $Path -ErrorAction Stop
    if ($image.Attached -isnot [bool] -or $image.Attached) { throw 'The provider did not confirm removal' }
} catch {
    if ($_.FullyQualifiedErrorId -cne 'HRESULT 0x80070005,Get-DiskImage') { throw }
    $queryError = "$($_.FullyQualifiedErrorId) $($_.Exception.Message)"
}
try {
    Initialize-RestartImageCheck
    $stream = [IO.File]::Open($Path, 'Open', 'Read', 'None')
    try {
        $observed = [N2RRestartImage]::FileId($stream.SafeFileHandle)
        if ($observed -ine $FileId -or !$stream.Length) { throw 'The held backing file changed' }
        $disks = @(Get-Disk -ErrorAction Stop)
        if (!$disks.Count -or ($disks | Where-Object {
            $_.BusType -eq 'File Backed Virtual' -or $_.Number -eq $DiskNumber -or $_.UniqueId -ceq $DiskId
        })) { throw 'The original disk or a virtual image is still present' }
        if (![N2RRestartImage]::NoAttachments()) { throw 'The virtual disk provider still lists an attachment' }
        @{ attached=$false; provider_empty=$true; exclusive_read=$true; file_id=$observed
            scratch=$ScratchId; image=$Path; query_error=$queryError }
    } finally { $stream.Dispose() }
} catch {
    throw "Verifying the released image $Path on disk $DiskNumber after restart failed. $queryError $($_.Exception.GetBaseException().Message)"
}
