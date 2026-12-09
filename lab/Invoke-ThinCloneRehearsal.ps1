<#
.SYNOPSIS
  Rehearses the conversion of a Windows volume on a thin clone of its disk,
  without a restart: thin-clone rehearsal, not a qualification.

.DESCRIPTION
  The running Windows is converted in its recovery environment, after a
  restart, and what refuses it there is found one restart at a time. This
  makes a thin structural clone of the Windows disk (New-ThinClone.ps1: the
  same file records, indexes, security, markers and geometry, without the data
  of the large plain files named) and runs the converter on the clone as on
  an installed Windows on a second disk, with what the recovery environment
  would be told (--plain-wof-files, --drop-origin-claims, the running Windows'
  build). The same checks run, on the same structures, as often as it takes.

  -Stage build     makes the clone under -Directory, removes TEMPORARY marks
                   as the run does before its restart, shrinks its Windows
                   partition to -PartitionBytes (default: whole 64 MiB units)
                   and gives it -Letter.
  -Stage diagnose  runs `--windows-boot-volume --diagnose` on the clone; its
                   output and records are in a new attempt directory. An
                   earlier attempt that was stopped is cleared up first.
                   -ConverterArguments adds to the run's arguments, e.g.
                   '--memory-limit=2560' (MiB) on a machine short of memory
                   (one string for each: under `powershell -File` a list
                   arrives joined by commas).
  -Stage convert   converts a differencing child of the clone (the clone itself
                   is not written): lists the child with lab-volume-manifest,
                   runs the conversion with the diagnosis' arguments without
                   --diagnose, lists it again and compares the two with the
                   run's ledger of what it made plain. The child is left
                   attached for a look and given up by the next stage run;
                   -Manifest names lab-volume-manifest.exe (default: beside
                   the lab directory). A listing reads every file's data;
                   -ContentNotReadUnder '\n2r-junk' leaves the contents of
                   the files the build left out unread (they are zeros).
  -Stage remove    detaches and deletes the clone.

  What a clone does not show: the exclusion of a volume on its own disk, the
  recovery environment's drivers and memory, the restart itself, and
  anything that depends on the data left out (it reads as zeros).

  Run elevated. Each stage prints one JSON line.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)][ValidateSet('build', 'diagnose', 'convert', 'remove')][string]$Stage,
    [ValidatePattern('^[A-Za-z]$')][string]$SourceLetter = 'C',
    [string]$Directory = 'C:\n2r-rehearsal',
    [string[]]$SkipDataUnder = @(),
    [long]$SkipDataOver = 64MB,
    [ValidatePattern('^[A-Za-z]$')][string]$Letter = 'X',
    [long]$PartitionBytes = 0,
    # Default: ntfs2refs.exe beside the lab directory.
    [string]$Converter = '',
    [string[]]$ConverterArguments = @(),
    # Default: lab-volume-manifest.exe beside the lab directory.
    [string]$Manifest = '',
    # Folders of the volume whose files' contents `convert`'s listings do not
    # read: the build's -SkipDataUnder, whose large files read as zeros
    # (`\n2r-junk`). Hashing 9.7 TB of them ran at 80 MB/s.
    [string[]]$ContentNotReadUnder = @(),
    # `convert`: an earlier attempt's listing before (its
    # manifest-before.jsonl), taken of a child of the same clone with the same
    # -ContentNotReadUnder, in place of a new one. The clone is never written.
    [string]$ListingBefore = ''
)
$ErrorActionPreference = 'Stop'
if (-not $Converter) { $Converter = Join-Path (Split-Path $PSScriptRoot) 'ntfs2refs.exe' }
if (-not $Manifest) { $Manifest = Join-Path (Split-Path $PSScriptRoot) 'lab-volume-manifest.exe' }
$vhdx = Join-Path $Directory 'clone.vhdx'
$child = Join-Path $Directory 'child.vhdx'
$state = Join-Path $Directory 'clone.json'
$null = New-Item -ItemType Directory -Force $Directory

function Invoke-DiskPart([string[]]$lines) {
    $script = Join-Path $Directory 'diskpart.txt'
    $lines | Set-Content $script -Encoding ascii
    $text = diskpart /s $script | Out-String
    if ($LASTEXITCODE -ne 0) { throw "diskpart: $text" }
}

# The disk of an attached image, or nothing.
function Get-ImageDisk([string]$image) { Get-Disk | Where-Object Location -eq $image }

# Gives up what an earlier stage left behind: the volume a stopped run built,
# and the differencing child a conversion left attached (deleted: the next
# conversion makes a fresh one). Then `$image` is attached, online and
# writable, its partition has the clone's letter and is NTFS, and its disk is
# returned. A run that put the volume back leaves it without its letter.
function Use-Image($built, [string]$image) {
    foreach ($left in Get-ChildItem $Directory -Recurse -Filter 'shadow.vhdx' -ErrorAction SilentlyContinue) {
        if (Get-ImageDisk $left.FullName) { Invoke-DiskPart @("select vdisk file=`"$($left.FullName)`"", 'detach vdisk') }
    }
    if ($image -ne $child -and (Test-Path $child)) {
        if (Get-ImageDisk $child) { Invoke-DiskPart @("select vdisk file=`"$child`"", 'detach vdisk') }
        Remove-Item $child -Force
    }
    if (-not (Get-ImageDisk $image)) { Invoke-DiskPart @("select vdisk file=`"$image`"", 'attach vdisk') }
    $disk = Get-ImageDisk $image
    if (-not $disk) { throw "$image is not attached" }
    if ($disk.IsOffline) { $disk | Set-Disk -IsOffline $false }
    if ($disk.IsReadOnly) { $disk | Set-Disk -IsReadOnly $false }
    $partition = Get-Partition -DiskNumber $disk.Number | Where-Object Offset -eq $built.partition_offset
    if (-not $partition) { throw "$image has no partition at offset $($built.partition_offset)" }
    if ($partition.DriveLetter -ne [char]$built.letter) { $partition | Set-Partition -NewDriveLetter $built.letter }
    if ((Get-Volume -DriveLetter $built.letter).FileSystem -ne 'NTFS') { throw "$($built.letter): is not the clone's NTFS volume" }
    $disk
}

# What the recovery environment would tell the converter about the volume
# at `$attempt`: the clone's letter and serial, the running Windows' build.
function Get-RunArguments($built, [string]$attempt) {
    $root = "$($built.letter):"
    $serial = ((cmd /c vol $root) -match 'Serial' -split ' ')[-1]
    $version = [Environment]::OSVersion.Version
    $hash = { param($path) (Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash.ToLowerInvariant() }
    $build = '{0}.{1}.{2}:{3}:{4}' -f $version.Major, $version.Minor, $version.Build, (& $hash "$root\Windows\System32\winload.efi"), (& $hash "$root\Windows\System32\drivers\refs.sys")
    # The recovery environment has no Defender; here it scans every file
    # the run opens, and the step that asks Windows of each object ran
    # at a twentieth of its pace (2026-12-06). The run excludes its own
    # process for as long as it runs, and removes the exclusion.
    @('--drive', $built.letter, '--windows-boot-volume', '--yes', '--volume-serial', $serial,
        '--scratch-directory', (Join-Path $attempt 'work'), '--running-windows-build', $build, '--plain-wof-files', '--drop-origin-claims',
        '--defender-exclusion', 'add', '--progress', 'text', '--status-directory', $attempt)
}

# Runs the converter with `$arguments`, its output and errors in `$attempt`;
# detaches what a stopped run left attached there. Says how it ended.
function Invoke-Converter([string]$attempt, [string[]]$arguments) {
    $null = New-Item -ItemType Directory (Join-Path $attempt 'work')
    "$Converter $($arguments -join ' ')" | Set-Content (Join-Path $attempt 'command.txt')
    $started = Get-Date
    $process = Start-Process -FilePath $Converter -ArgumentList $arguments -NoNewWindow -PassThru -Wait `
        -RedirectStandardOutput (Join-Path $attempt 'output.txt') -RedirectStandardError (Join-Path $attempt 'errors.txt')
    # A run that stopped leaves the volume it built attached; the next
    # attempt has a working directory of its own.
    $detached = 0
    foreach ($image in Get-ChildItem (Join-Path $attempt 'work') -Recurse -Filter '*.vhdx' -ErrorAction SilentlyContinue) {
        if (Get-ImageDisk $image.FullName) {
            try { Invoke-DiskPart @("select vdisk file=`"$($image.FullName)`"", 'detach vdisk'); $detached++ } catch { }
        }
    }
    # As text: a line from Get-Content carries its file's properties, which ConvertTo-Json would print.
    $reason = [string](Get-Content (Join-Path $attempt 'errors.txt') -ErrorAction SilentlyContinue | Where-Object { $_ -like 'error:*' } | Select-Object -Last 1)
    [pscustomobject]@{ attempt = $attempt; exit_code = $process.ExitCode; minutes = [int]((Get-Date) - $started).TotalMinutes
        clean = ($process.ExitCode -eq 0); images_detached = $detached; error = $reason }
}

switch ($Stage) {
    'build' {
        if (Test-Path $vhdx) { throw "$vhdx exists: -Stage remove first" }
        # Two mounted volumes with one volume object ID: link tracking is
        # kept from settling it on either while the clone is attached.
        $tracking = Get-Service TrkWks -ErrorAction SilentlyContinue
        $trackingRan = [bool]($tracking -and $tracking.Status -eq 'Running')
        if ($trackingRan) { Stop-Service TrkWks -Force }
        $built = & (Join-Path $PSScriptRoot 'New-ThinClone.ps1') -SourceLetter $SourceLetter -Vhdx $vhdx -SkipDataUnder $SkipDataUnder -SkipDataOver $SkipDataOver | ConvertFrom-Json
        if (-not $built.clone_volume) { throw "the clone was not made: $($built | ConvertTo-Json -Compress)" }
        $partition = Get-Partition -DiskNumber $built.clone_disk_number | Where-Object Offset -eq $built.partition_offset
        $partition | Set-Partition -NewDriveLetter $Letter
        # The clone carries the volume's shadow-copy storage association
        # (empty: the shadow copy it was read from is gone). The recovery
        # environment does not see one; a run in Windows refuses it.
        $associations = @(Get-CimInstance Win32_ShadowStorage | Where-Object { $_.Volume.DeviceID -eq $built.clone_volume })
        $associations | Remove-CimInstance

        # What the run does to the volume before its restart, where the user
        # agrees: the TEMPORARY mark, a caching hint ReFS does not keep, is
        # taken off (wof_preparation::offer_temporary).
        Add-Type -TypeDefinition @'
using System; using System.ComponentModel; using System.Runtime.InteropServices; using Microsoft.Win32.SafeHandles;
public static class N2RRehearsal {
    [DllImport("advapi32.dll", SetLastError = true)] static extern bool OpenProcessToken(IntPtr process, uint access, out IntPtr token);
    [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)] static extern bool LookupPrivilegeValueW(string system, string name, out long luid);
    [DllImport("advapi32.dll", SetLastError = true)] static extern bool AdjustTokenPrivileges(IntPtr token, bool disableAll, byte[] state, uint length, IntPtr previous, IntPtr returned);
    [DllImport("kernel32.dll")] static extern IntPtr GetCurrentProcess();
    [DllImport("kernel32.dll")] static extern bool CloseHandle(IntPtr handle);
    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    static extern SafeFileHandle CreateFileW(string name, uint access, uint share, IntPtr security, uint disposition, uint flags, IntPtr template);
    [DllImport("kernel32.dll", SetLastError = true)]
    static extern bool SetFileInformationByHandle(SafeFileHandle handle, int kind, byte[] information, uint size);
    // The privileges a backup has: every directory is listed, every file's attributes set.
    public static void EnableBackup() {
        foreach (string privilege in new string[] { "SeBackupPrivilege", "SeRestorePrivilege" }) {
            IntPtr token;
            if (!OpenProcessToken(GetCurrentProcess(), 0x28, out token)) throw new Win32Exception(Marshal.GetLastWin32Error());
            try {
                long luid;
                if (!LookupPrivilegeValueW(null, privilege, out luid)) throw new Win32Exception(Marshal.GetLastWin32Error(), privilege);
                byte[] state = new byte[16];
                BitConverter.GetBytes(1).CopyTo(state, 0); BitConverter.GetBytes(luid).CopyTo(state, 4); BitConverter.GetBytes(2).CopyTo(state, 12);
                bool ok = AdjustTokenPrivileges(token, false, state, 16, IntPtr.Zero, IntPtr.Zero);
                int error = Marshal.GetLastWin32Error();
                if (!ok || error != 0) throw new Win32Exception(error, "enabling " + privilege);
            } finally { CloseHandle(token); }
        }
    }
    // FILE_BASIC_INFO with the times left as they are (zero) and these attributes.
    public static void SetAttributes(string path, uint attributes) {
        using (SafeFileHandle handle = CreateFileW(path, 0x100, 7, IntPtr.Zero, 3, 0x02200000, IntPtr.Zero)) {
            if (handle.IsInvalid) throw new Win32Exception(Marshal.GetLastWin32Error(), "opening " + path);
            byte[] basic = new byte[40];
            BitConverter.GetBytes(attributes == 0 ? 0x80u : attributes).CopyTo(basic, 32);
            if (!SetFileInformationByHandle(handle, 0, basic, 40)) throw new Win32Exception(Marshal.GetLastWin32Error(), "setting the attributes of " + path);
        }
    }
}
'@
        [N2RRehearsal]::EnableBackup()
        $temporary = 0
        $pending = New-Object Collections.Generic.Stack[string]
        $pending.Push("${Letter}:\")
        while ($pending.Count) {
            $directory = $pending.Pop()
            # Each entry's attributes come with the listing.
            try { $entries = @((New-Object IO.DirectoryInfo $directory).EnumerateFileSystemInfos()) } catch { continue }
            foreach ($entry in $entries) {
                $attributes = [int]$entry.Attributes
                if ($attributes -band 0x100) { [N2RRehearsal]::SetAttributes($entry.FullName, [uint32]($attributes -band (-bnot 0x100))); $temporary++ }
                if (($attributes -band 0x10) -and -not ($attributes -band 0x400)) { $pending.Push($entry.FullName) }
            }
        }

        # A conversion takes a partition of whole 64 MiB units; the run's
        # carve before its restart shrinks the volume so (and further).
        $size = [long]$partition.Size
        $wanted = if ($PartitionBytes) { $PartitionBytes } else { $size - $size % 64MB }
        if ($wanted -gt $size -or $wanted % 64MB) { throw "-PartitionBytes $wanted is not whole 64 MiB units within $size" }
        if ($wanted -lt $size) { Resize-Partition -DiskNumber $built.clone_disk_number -PartitionNumber $partition.PartitionNumber -Size $wanted }
        $after = Get-Partition -DiskNumber $built.clone_disk_number -PartitionNumber $partition.PartitionNumber
        $built | Add-Member -NotePropertyMembers @{ letter = $Letter; temporary_marks_removed = $temporary; clone_partition_bytes = [long]$after.Size
            shadow_storage_associations_removed = $associations.Count
            link_tracking_was_running = $trackingRan; vhdx_bytes = (Get-Item $vhdx).Length }
        $built | ConvertTo-Json -Compress | Set-Content $state -Encoding utf8
        $built | ConvertTo-Json -Compress
    }
    'diagnose' {
        $built = Get-Content $state -Raw | ConvertFrom-Json
        # A run that was stopped (a run that ends puts the volume back
        # itself) leaves the volume it built attached, and the clone offline
        # and read-only, as it held it (2026-12-07: stopped for low memory).
        $null = Use-Image $built $vhdx
        $attempt = Join-Path $Directory ('attempt-' + (Get-Date -Format 'yyyyMMdd-HHmmss'))
        $null = New-Item -ItemType Directory $attempt
        $arguments = (Get-RunArguments $built $attempt) + @('--diagnose') + $ConverterArguments
        Invoke-Converter $attempt $arguments | ConvertTo-Json -Compress
    }
    'convert' {
        if (-not (Test-Path -LiteralPath $Manifest)) { throw "Not found: $Manifest (cargo build --locked --release --bin lab-volume-manifest)" }
        $built = Get-Content $state -Raw | ConvertFrom-Json
        # A fresh child each time; the clone is only read through it, and is
        # detached first: an image a child is attached on cannot be too.
        $null = Use-Image $built $vhdx
        if (Test-Path $child) {
            if (Get-ImageDisk $child) { Invoke-DiskPart @("select vdisk file=`"$child`"", 'detach vdisk') }
            Remove-Item $child -Force
        }
        Invoke-DiskPart @("select vdisk file=`"$vhdx`"", 'detach vdisk')
        Invoke-DiskPart @("create vdisk file=`"$child`" parent=`"$vhdx`"")
        $disk = Use-Image $built $child
        $attempt = Join-Path $Directory ('convert-' + (Get-Date -Format 'yyyyMMdd-HHmmss'))
        $null = New-Item -ItemType Directory $attempt
        $unread = @($ContentNotReadUnder | ForEach-Object { '--content-not-read-under'; $_ })
        $listing = { param($name)
            $started = Get-Date
            $text = & $Manifest capture --root "$($built.letter):\" --output (Join-Path $attempt "manifest-$name.jsonl") @unread 2>&1 | Out-String
            [pscustomobject]@{ exit = $LASTEXITCODE; minutes = [Math]::Round(((Get-Date) - $started).TotalMinutes, 1); summary = $text.Trim() }
        }
        if ($ListingBefore) {
            Copy-Item -LiteralPath $ListingBefore -Destination (Join-Path $attempt 'manifest-before.jsonl')
            $before = [pscustomobject]@{ exit = 0; minutes = 0; summary = "taken from $ListingBefore" }
        } else {
            $before = & $listing 'before'
        }
        if ($before.exit -ne 0) { throw "listing the child before the conversion failed: $($before.summary)" }
        $run = Invoke-Converter $attempt ((Get-RunArguments $built $attempt) + $ConverterArguments)
        $after = $null; $compared = $null
        if ($run.clean) {
            $after = & $listing 'after'
            if ($after.exit -eq 0) {
                # The run's record of what it made plain, held apart by the comparison.
                $ledger = Get-ChildItem (Join-Path $attempt 'work') -Recurse -Filter 'plain-conversions.json' -ErrorAction SilentlyContinue | Select-Object -First 1
                # The run leaves App Control's origin claims behind, as it was
                # asked to (--drop-origin-claims, Get-RunArguments).
                $arguments = @('compare', '--before', (Join-Path $attempt 'manifest-before.jsonl'), '--after', (Join-Path $attempt 'manifest-after.jsonl'),
                    '--report', (Join-Path $attempt 'manifest-report.json'), '--origin-claims-dropped')
                if ($ledger) { $arguments += @('--plain-ledger', $ledger.FullName) }
                $text = & $Manifest $arguments 2>&1 | Out-String
                $compared = [pscustomobject]@{ exit = $LASTEXITCODE; identical = ($LASTEXITCODE -eq 0); ledger = [string]$ledger.FullName; summary = $text.Trim() }
            }
        }
        $peak = Get-Content (Join-Path $attempt 'errors.txt') -ErrorAction SilentlyContinue | Where-Object { $_ -like 'working-storage:*' } |
            ForEach-Object { if ($_ -match 'shadow ([\d.]+) GB \| run files ([\d.]+) GB') { [double]$Matches[1] + [double]$Matches[2] } } |
            Measure-Object -Maximum
        [pscustomobject]@{ run = $run; child = $child; child_disk = $disk.Number; listed_before = $before; listed_after = $after; compared = $compared
            working_storage_peak_gb = $peak.Maximum } | ConvertTo-Json -Compress -Depth 4
    }
    'remove' {
        if (Test-Path $child) {
            try { Invoke-DiskPart @("select vdisk file=`"$child`"", 'detach vdisk') } catch { }
            Remove-Item $child -Force
        }
        if (Test-Path $vhdx) {
            try { Invoke-DiskPart @("select vdisk file=`"$vhdx`"", 'detach vdisk') } catch { }
            Remove-Item $vhdx -Force
        }
        $restart = (Test-Path $state) -and (Get-Content $state -Raw | ConvertFrom-Json).link_tracking_was_running
        Remove-Item $state, "$vhdx.left-out.txt" -ErrorAction SilentlyContinue
        if ($restart) { Start-Service TrkWks }
        [pscustomobject]@{ removed = $vhdx; link_tracking_restarted = [bool]$restart } | ConvertTo-Json -Compress
    }
}
