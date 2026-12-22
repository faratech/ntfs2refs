#Requires -Version 7.2
#Requires -RunAsAdministrator
<#
.SYNOPSIS
Converts NTFS volumes on virtual disks of this machine, one round after
another, for as long as it is given: the soak the hosted runners run every
night (.github/workflows/soak.yml).

.DESCRIPTION
Each round makes a virtual disk (VHDX) on this machine, formats it NTFS with
a cluster size it draws, fills it with content made from the round's seed,
lists it with lab-volume-manifest, and converts it in one of these ways:

  convert   straight through
  many      straight through, with tens of thousands of small files
  resume    held at a laboratory hold point, the process ended there, then
            the recovery command the run printed
  rollback  held at a hold point before the handoff, ended there, then the
            recovery command with --rollback
  cancel    ended at a moment drawn at random, without a hold, then whatever
            the run had printed: the recovery command, or the command that
            gives the volume back as NTFS, or nothing if it printed neither

One round of four uses --verify thorough. The others use --verify fast.
Both modes verify the converted volume before handoff, and a rollback round
draws its hold from the points before handoff.

It lists the volume again and compares the two listings: with a conversion's
allowances when the volume is ReFS, exactly when it is NTFS again. A failure
stops the soak and keeps its records. If the worker's exit or the disk's
detachment is uncertain, cleanup leaves the image and working files in place.

Every draw comes from the round's seed, which the round prints first, so a
failed round is made again with:

  Invoke-Soak.ps1 -Binaries <dir> -Profile <its profile> -Seed <its seed> -Rounds 1

It needs an elevated PowerShell 7 and a drive letter nothing else uses.
#>
[CmdletBinding()]
param(
    # A directory with ntfs2refs.exe and lab-volume-manifest.exe.
    [Parameter(Mandatory)][string]$Binaries,
    [ValidateSet('convert', 'many', 'resume', 'rollback', 'cancel')][string[]]$Profile = @('convert', 'many', 'resume', 'rollback', 'cancel'),
    # How long to go on starting rounds; a round that has started finishes.
    [int]$Minutes = 60,
    # At most this many rounds (0: as many as fit in -Minutes).
    [int]$Rounds = 0,
    # The first round's seed (0: one drawn now). Round n uses Seed + n - 1.
    [int]$Seed = 0,
    # Where the virtual disks are made.
    [string]$Disks,
    # The working storage the converter is given: not on the virtual disk.
    [string]$Scratch,
    # Where each round's records go.
    [string]$Records = (Join-Path ([IO.Path]::GetTempPath()) 'n2r-soak-records'),
    [ValidateSet('seeded', 'handled-preparation', 'cancel-preparation', 'cancel-observation', 'abandoned-shadow', 'abandoned-partition', 'tail-boundaries', 'stored-forms')][string]$Scenario = 'seeded',
    [ValidateSet(4096, 65536)][int]$TargetClusterBytes,
    [int]$MemoryLimitMiB,
    [switch]$WriteTailsSingly,
    # Deterministic qualification of the seeded cancel workload at the live preparation guard.
    [switch]$CancelAtPreparation,
    [string]$FailureStorage
)
$ErrorActionPreference = 'Stop'; Set-StrictMode -Version Latest
if ($CancelAtPreparation -and ($Scenario -ne 'seeded' -or @($Profile | Where-Object { $_ -ne 'cancel' }).Count)) {
    throw '-CancelAtPreparation requires the seeded cancel profile'
}

$converter = Join-Path $Binaries 'ntfs2refs.exe'
$manifest = Join-Path $Binaries 'lab-volume-manifest.exe'
foreach ($file in $converter, $manifest) { if (-not (Test-Path -LiteralPath $file)) { throw "Not found: $file" } }
$converterHash = (Get-FileHash -LiteralPath $converter).Hash.ToLowerInvariant()
$manifestHash = (Get-FileHash -LiteralPath $manifest).Hash.ToLowerInvariant()
$os = Get-CimInstance Win32_OperatingSystem
$osBuild = $os.BuildNumber
$clientWindows = $os.ProductType -eq 1
$fixed = @(Get-Volume | Where-Object { $_.DriveLetter -and $_.DriveType -eq 'Fixed' -and $_.FileSystem -eq 'NTFS' } | Sort-Object SizeRemaining -Descending)
if (-not $Disks) { $Disks = Join-Path "$($fixed[0].DriveLetter):\" 'n2r-soak\disks' }
if (-not $Scratch) {
    # Another volume than the disks' where there is one.
    $other = @($fixed | Where-Object { "$($_.DriveLetter):" -ne (Split-Path -Qualifier $Disks) }) + $fixed | Select-Object -First 1
    $Scratch = Join-Path "$($other.DriveLetter):\" 'n2r-soak\runs'
}
$null = New-Item -ItemType Directory -Force -Path $Disks, $Scratch, $Records
$Disks = (Resolve-Path -LiteralPath $Disks).Path
$Scratch = (Resolve-Path -LiteralPath $Scratch).Path
$Records = (Resolve-Path -LiteralPath $Records).Path
if (Test-Path -LiteralPath (Join-Path $Records 'rounds.jsonl')) { throw "Soak records already exist at $Records" }
if ($FailureStorage) {
    $FailureStorage = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($FailureStorage)
    foreach ($source in $Disks, $Scratch, $Records) {
        if ($FailureStorage.TrimEnd('\') -eq $source.TrimEnd('\') -or
            $FailureStorage.StartsWith(($source.TrimEnd('\') + '\'), [StringComparison]::OrdinalIgnoreCase)) {
            throw "Failure storage must be outside the round storage at $source"
        }
    }
}
$used = @(Get-Volume | Where-Object DriveLetter | ForEach-Object { [string]$_.DriveLetter }) + @(Get-PSDrive -PSProvider FileSystem | ForEach-Object Name)
$letter = @('V', 'W', 'T', 'U', 'R', 'Q') | Where-Object { $_ -notin $used } | Select-Object -First 1
if (-not $letter) { throw 'no free drive letter among V, W, T, U, R, Q' }
if ($Seed -eq 0) { $Seed = Get-Random -Minimum 1 -Maximum 1000000000 }
# Windows mounts new volumes by itself unless told not to (mountvol /N), and
# the hosted runners are: a disk taken offline and back then comes back
# without its letter. The soak runs with Windows' default.
$automountWasOff = [bool]((& mountvol.exe) -match 'automatic mounting of new volumes disabled')
if ($automountWasOff) { $null = & mountvol.exe /E; "automatic mounting of new volumes was off on this machine; turned on for the soak (mountvol /E)" }

. "$PSScriptRoot/SeededSoakPlan.ps1"
. "$PSScriptRoot/HostedRoundResult.ps1"
. "$PSScriptRoot/SoakFixture.ps1"
$recoverLine = '^To recover: ntfs2refs --recover "(.+)" --recovery-sha256 ([0-9a-f]{64})'
$cancelLine = 'To get it back as NTFS: ntfs2refs --recover "(.+)" --recovery-sha256 ([0-9a-f]{64}) --rollback'

function Say([string]$text) { "$(Get-Date -Format HH:mm:ss) $text" }

function Read-Shared([string]$path) {
    if (-not (Test-Path -LiteralPath $path)) { return '' }
    $stream = [IO.File]::Open($path, 'Open', 'Read', 'ReadWrite')
    try { [IO.StreamReader]::new($stream).ReadToEnd() } finally { $stream.Dispose() }
}

# Runs the converter with its output in files of $dir. It answers the one
# confirmation prompt. With $holdAt it ends the process once the run reports
# that hold; with $endAfterSeconds it ends it then, wherever it is.
function Invoke-Converter([Collections.IDictionary]$Worker, [string[]]$arguments, [string]$dir,
    [string]$holdAt = '', [double]$endAfterSeconds = 0, [int]$timeoutMinutes = 90) {
    Assert-SoakWorkerStopped $Worker
    $Worker.directory = $dir
    $null = New-Item -ItemType Directory -Force -Path $dir
    $info = [Diagnostics.ProcessStartInfo]::new($converter)
    foreach ($argument in $arguments) { $info.ArgumentList.Add($argument) }
    $info.UseShellExecute = $false; $info.CreateNoWindow = $true
    $info.RedirectStandardInput = $true; $info.RedirectStandardOutput = $true; $info.RedirectStandardError = $true
    $out = [IO.FileStream]::new((Join-Path $dir 'stdout.log'), 'Create', 'Write', 'Read', 1)
    $err = [IO.FileStream]::new((Join-Path $dir 'stderr.log'), 'Create', 'Write', 'Read', 1)
    $watch = [Diagnostics.Stopwatch]::StartNew()
    $process = $outTask = $errTask = $null
    $ended = $false; $held = $false
    try {
        $Worker.process = [Diagnostics.Process]::Start($info)
        $process = $Worker.process
        $outTask = $process.StandardOutput.BaseStream.CopyToAsync($out)
        $errTask = $process.StandardError.BaseStream.CopyToAsync($err)
        try { $process.StandardInput.WriteLine('y'); $process.StandardInput.Close() } catch [IO.IOException] { }
        while (-not $process.WaitForExit(250)) {
            if ($holdAt) {
                $holdLine = Read-Shared (Join-Path $dir 'stdout.log') | Select-String -Pattern '"kind":"lab-hold-v1"' -Raw
                if ($holdLine -match ('"point"\s*:\s*"' + [regex]::Escape($holdAt) + '"')) { $held = $true; $ended = $true; break }
            }
            if ($endAfterSeconds -gt 0 -and $watch.Elapsed.TotalSeconds -ge $endAfterSeconds) { $ended = $true; break }
            if ($watch.Elapsed.TotalMinutes -ge $timeoutMinutes) { throw "ntfs2refs $($arguments -join ' ') did not end within $timeoutMinutes minutes" }
        }
    } finally {
        try {
            $exitCode = Complete-SoakWorker $Worker
            if ($outTask) { $null = $outTask.GetAwaiter().GetResult() }
            if ($errTask) { $null = $errTask.GetAwaiter().GetResult() }
        } finally {
            if ($process -and !$Worker.process) { $process.Dispose() }
            $out.Dispose(); $err.Dispose()
        }
    }
    $watch.Stop()
    $stdout = Read-Shared (Join-Path $dir 'stdout.log')
    $stderr = Read-Shared (Join-Path $dir 'stderr.log')
    [pscustomobject]@{ exit = $exitCode; ended = $ended; held = $held; seconds = [Math]::Round($watch.Elapsed.TotalSeconds, 1)
        stdout = $stdout; stderr = $stderr; said = "$stdout`n$stderr" }
}

function New-SoakDisk([string]$path, [int]$gib, [int]$cluster) {
    $script = Join-Path (Split-Path $path) 'create.txt'
    Set-Content -LiteralPath $script -Value "create vdisk file=`"$path`" maximum=$($gib * 1024) type=expandable" -Encoding ascii
    $said = & diskpart.exe /s $script 2>&1 | Out-String
    if ($LASTEXITCODE -ne 0 -or -not (Test-Path -LiteralPath $path)) { throw "diskpart could not make $path`: $said" }
    $disk = Mount-DiskImage -ImagePath $path -NoDriveLetter -PassThru | Get-Disk
    Initialize-Disk -Number $disk.Number -PartitionStyle GPT
    $partition = New-Partition -DiskNumber $disk.Number -UseMaximumSize -DriveLetter $letter
    $null = Format-Volume -Partition $partition -FileSystem NTFS -AllocationUnitSize $cluster -NewFileSystemLabel 'soak' -Confirm:$false -Force
    # No 8.3 names: a volume with them is refused unless --short-names drop.
    $null = & fsutil.exe 8dot3name set "${letter}:" 1
    $disk.Number
}

function Save-SoakTargetIdentity([string]$Path, [string]$Letter, [Collections.IDictionary]$Target) {
    if ($Path -ine $Target.image) { throw "Unexpected test image $Path" }
    $disk = Get-SoakFixtureDisk $Target
    $partition = Get-Partition -DriveLetter $Letter -ErrorAction Stop
    $volume = Get-Volume -Partition $partition -ErrorAction Stop
    if ($partition.DiskNumber -ne $disk.Number -or -not $partition.Guid -or -not $volume.Path -or -not $volume.UniqueId) {
        throw "Could not bind ${Letter}: to its test image $Path"
    }
    $first = -not $Target.partition_guid
    if (-not $first -and $Target.partition_guid -ne $partition.Guid) { throw "Test partition changed on $Path" }
    $Target.disk_id = $disk.UniqueId
    $Target.volume_id = $volume.UniqueId
    $Target.partition_guid = $partition.Guid
    $Target.aliases += @($volume.Path, $volume.UniqueId | Where-Object { $_ })
    # Some ReFS events report only the kernel name of the mounted volume.
    $filterVolumes = & fltmc.exe volumes 2>$null
    if ($LASTEXITCODE -eq 0) {
        foreach ($line in $filterVolumes) {
            if ($line -match ('^\s*' + [regex]::Escape("${Letter}:") + '\s+(\\Device\\HarddiskVolume\d+)\s')) {
                $Target.aliases += $Matches[1]
            }
        }
    }
    $Target.aliases = @($Target.aliases | Sort-Object -Unique)
    $other = @(Get-Volume -ErrorAction Stop | Where-Object { $_.Path -and $_.Path -notin $Target.aliases } | ForEach-Object Path)
    $Target.other_aliases = if ($first) { @($other) } else { @($other | Where-Object { $_ -in $Target.other_aliases }) }
}

function Copy-SoakFailureMaterial([string]$Target, [string]$Image, [string]$Work, [string]$Directory) {
    if (Test-Path -LiteralPath $Target) { throw "Retention slot already exists at $Target" }
    $null = New-Item -ItemType Directory -Path $Target
    $volume = Get-Volume -FilePath $Target
    $files = @(foreach ($source in $Image, $Work, $Directory) {
        if (Test-Path -LiteralPath $source -PathType Container) { Get-ChildItem -LiteralPath $source -File -Force -Recurse }
        elseif (Test-Path -LiteralPath $source -PathType Leaf) { Get-Item -LiteralPath $source }
    })
    if ($files | Where-Object { $_.Attributes -band [IO.FileAttributes]::ReparsePoint }) {
        throw 'Unexpected reparse point in round evidence'
    }
    if ($volume.SizeRemaining -lt ($files | Measure-Object Length -Sum).Sum) { throw 'Insufficient storage for round evidence' }
    foreach ($file in $files) {
        $relative = if ($file.FullName.StartsWith("$Work\", [StringComparison]::OrdinalIgnoreCase)) {
            Join-Path 'work' ([IO.Path]::GetRelativePath($Work, $file.FullName))
        } elseif ($file.FullName.StartsWith("$Directory\", [StringComparison]::OrdinalIgnoreCase)) {
            Join-Path 'records' ([IO.Path]::GetRelativePath($Directory, $file.FullName))
        } else { $file.Name }
        $copy = Join-Path $Target $relative
        $null = New-Item -ItemType Directory -Force -Path (Split-Path -Parent $copy)
        Copy-Item -LiteralPath $file.FullName -Destination $copy
        if ((Get-FileHash -LiteralPath $file.FullName).Hash -cne (Get-FileHash -LiteralPath $copy).Hash) {
            throw "Retained copy differs for $($file.FullName)"
        }
    }
}

function Remove-SoakDirectory([string]$Path, [string]$Parent) {
    if (-not (Test-Path -LiteralPath $Path)) { return }
    $resolved = (Resolve-Path -LiteralPath $Path).Path
    $parentPath = (Resolve-Path -LiteralPath $Parent).Path
    if ((Split-Path -Parent $resolved) -ne $parentPath -or
        ((Get-Item -LiteralPath $resolved -Force).Attributes -band [IO.FileAttributes]::ReparsePoint)) {
        throw "Refusing to clean unexpected round directory $resolved"
    }
    if (Get-ChildItem -LiteralPath $resolved -Force -Recurse -Attributes ReparsePoint) {
        throw "Refusing to clean reparse points under $resolved"
    }
    Remove-Item -LiteralPath $resolved -Recurse -Force -ErrorAction Stop
}

# The volume's content, all of it drawn from $seed.
function New-SoakContent([string]$root, [int]$seed, [int]$cluster, [bool]$many, [long]$budget) {
    $random = [Random]::new($seed)
    $bytes = { param([int]$n) $b = [byte[]]::new($n); $random.NextBytes($b); , $b }
    $made = [Collections.Generic.List[string]]::new()
    $written = 0L
    $null = New-Item -ItemType Directory -Path "$root\sizes"
    $sizes = @(0, 1, 511, 512, 513, 600, 1500, 4095, 4096, 4097, 65535, 65536, 65537, 200001, 1048577, ($cluster - 1), $cluster, ($cluster + 1), (3 * $cluster + 17)) | Where-Object { $_ -ge 0 } | Sort-Object -Unique
    foreach ($size in $sizes) { [IO.File]::WriteAllBytes("$root\sizes\f$size.bin", (& $bytes $size)); $written += $size }
    $made.Add("$($sizes.Count) files of boundary sizes")
    if ($many) {
        $count = $random.Next(20000, 100001)
        $per = $random.Next(200, 2001)
        for ($i = 0; $i -lt $count; $i++) {
            $dir = "$root\many\d{0:d4}" -f [int][Math]::Floor($i / $per)
            if ($i % $per -eq 0) { $null = New-Item -ItemType Directory -Path $dir }
            $n = $random.Next(0, 2500)
            [IO.File]::WriteAllBytes("$dir\f$i.dat", (& $bytes $n)); $written += $n
        }
        $made.Add("$count small files in directories of $per")
    } else {
        $directories = [Collections.Generic.List[string]]::new(); $directories.Add("$root\tree")
        $null = New-Item -ItemType Directory -Path "$root\tree"
        foreach ($d in 1..$random.Next(10, 80)) {
            $parent = $directories[$random.Next(0, $directories.Count)]
            $child = "$parent\d$d"; $null = New-Item -ItemType Directory -Path $child; $directories.Add($child)
        }
        $files = 0
        while ($written -lt $budget -and $files -lt 5000) {
            $roll = $random.NextDouble()
            $n = if ($roll -lt 0.6) { $random.Next(0, 4096) } elseif ($roll -lt 0.9) { $random.Next(4096, 262144) } elseif ($roll -lt 0.99) { $random.Next(262144, 4194304) } else { $random.Next(4194304, 33554432) }
            $dir = $directories[$random.Next(0, $directories.Count)]
            [IO.File]::WriteAllBytes("$dir\file$files.bin", (& $bytes $n)); $written += $n; $files++
        }
        $made.Add("$files files in $($directories.Count) directories, $([Math]::Round($written / 1MB)) MiB")
    }
    # Names: outside ASCII, long, with spaces and dots; none differ only by case.
    $null = New-Item -ItemType Directory -Path "$root\names"
    foreach ($name in @(([string][char]0x00DC + 'n' + [char]0x00EF + 'c' + [char]0x00F6 + 'd' + [char]0x00E9), ([string][char]0x65E5 + [char]0x672C + [char]0x8A9E), ([string][char]0x0444 + [char]0x0430 + [char]0x0439 + [char]0x043B),
            ([string][char]0x05E7 + [char]0x05D5 + [char]0x05D1 + [char]0x05E5), ([string][char]0xD83D + [char]0xDE00 + ' emoji'), 'with spaces and . dots .x', ('long-' * 40), '#percent%and&amp')) {
        [IO.File]::WriteAllBytes("$root\names\$name.txt", (& $bytes $random.Next(0, 3000)))
    }
    $made.Add('names outside ASCII, long and odd')
    # Named streams on files (a directory's named stream is refused).
    [IO.File]::WriteAllBytes("$root\streams.bin", (& $bytes 70000))
    foreach ($s in 0..$random.Next(1, 30)) { Set-Content -LiteralPath "$root\streams.bin" -Stream "s$s" -Value (& $bytes $random.Next(1, 100000)) -AsByteStream }
    $null = New-Item -ItemType File -Path "$root\only-a-stream.dat"
    Set-Content -LiteralPath "$root\only-a-stream.dat" -Stream 'only' -Value 'data only in a named stream' -Encoding ascii
    $made.Add('named streams')
    # Hard links, in one directory and across two.
    [IO.File]::WriteAllBytes("$root\linked.bin", (& $bytes 150000))
    $null = New-Item -ItemType HardLink -Path "$root\linked-second.bin" -Target "$root\linked.bin"
    $null = New-Item -ItemType HardLink -Path "$root\sizes\linked-elsewhere.bin" -Target "$root\linked.bin"
    $made.Add('hard links')
    # Sparse files with islands.
    $null = New-Item -ItemType File -Path "$root\sparse.bin"
    $null = & fsutil.exe sparse setflag "$root\sparse.bin"
    $stream = [IO.File]::Open("$root\sparse.bin", 'Open', 'Write'); $stream.SetLength(256MB)
    foreach ($island in 1..$random.Next(1, 200)) { $stream.Position = [long]$random.Next(0, 255) * 1MB + $random.Next(0, 1000); $chunk = & $bytes $random.Next(1, 300000); $stream.Write($chunk, 0, $chunk.Length) }
    $stream.Dispose()
    $made.Add('a sparse file')
    # NTFS compresses only on clusters of 4 KiB and smaller; the flag is not carried over.
    if ($cluster -le 4096) {
        [IO.File]::WriteAllBytes("$root\compressed.txt", [Text.Encoding]::ASCII.GetBytes(('compressible text ' * $random.Next(1000, 60000))))
        $null = & compact.exe /c "$root\compressed.txt"
        $made.Add('a compressed file')
    }
    # Two files grown in turns, so that each lies in many runs.
    $a = [IO.File]::Open("$root\fragmented-a.bin", 'Create'); $b = [IO.File]::Open("$root\fragmented-b.bin", 'Create')
    foreach ($turn in 0..$random.Next(10, 80)) { $chunk = & $bytes (2 * [Math]::Max($cluster, 4096) + 1); $a.Write($chunk, 0, $chunk.Length); $a.Flush($true); $b.Write($chunk, 0, $chunk.Length); $b.Flush($true) }
    $a.Dispose(); $b.Dispose()
    $made.Add('fragmented files')
    # Links: symbolic (absolute and relative) and a junction.
    $null = New-Item -ItemType Directory -Path "$root\links"
    $null = New-Item -ItemType SymbolicLink -Path "$root\links\absolute" -Target "$root\sizes\f4096.bin"
    Push-Location "$root\links"; try { $null = New-Item -ItemType SymbolicLink -Path 'relative' -Target '..\linked.bin' } finally { Pop-Location }
    $null = New-Item -ItemType Junction -Path "$root\links\junction" -Target "$root\sizes"
    $made.Add('symbolic links and a junction')
    # Attributes (not TEMPORARY or OFFLINE, which are refused), times, security, object IDs.
    # "V:" alone is the current directory of V:, not its root.
    # (System Volume Information is not the content's, and not readable.)
    $all = @(Get-ChildItem -LiteralPath "$($root.TrimEnd('\'))\" -Directory -Force | Where-Object { $_.Name -ne 'System Volume Information' -and -not $_.LinkType } |
        Get-ChildItem -Recurse -File -Force | Where-Object { -not $_.LinkType } | Select-Object -First 4000)
    if ($all.Count -lt 50) { throw "the content listing found $($all.Count) files under $root" }
    $epoch = [DateTime]::SpecifyKind([DateTime]::new(1990, 1, 1), [DateTimeKind]::Utc)
    foreach ($file in $all | Get-Random -Count ([Math]::Min(300, $all.Count)) -SetSeed ($seed + 1)) {
        $when = $epoch.AddSeconds($random.NextDouble() * 1.2e9).AddTicks($random.Next(0, 10000000))
        [IO.File]::SetCreationTimeUtc($file.FullName, $when); [IO.File]::SetLastWriteTimeUtc($file.FullName, $when.AddDays($random.Next(0, 3000)))
    }
    $null = New-Item -ItemType Directory -Path "$root\secured"
    [IO.File]::WriteAllBytes("$root\secured\private.bin", (& $bytes 5000))
    $null = & icacls.exe "$root\secured" /inheritance:r /grant:r '*S-1-5-32-544:(OI)(CI)F' '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-545:(OI)(CI)RX'
    $null = & icacls.exe "$root\sizes\f1.bin" /grant '*S-1-1-0:(R)'
    foreach ($file in $all | Get-Random -Count ([Math]::Min(20, $all.Count)) -SetSeed ($seed + 2)) { $null = & fsutil.exe objectid create $file.FullName 2>&1 }
    # The root directory's own object ID, which a shortcut to the drive
    # leaves, on every other seed (fsutil cannot open a root).
    if ($seed % 2) {
        if (-not ('N2RSoakObjectId' -as [type])) {
            Add-Type -TypeDefinition @'
using System; using System.ComponentModel; using System.Runtime.InteropServices; using Microsoft.Win32.SafeHandles;
public static class N2RSoakObjectId {
    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    static extern SafeFileHandle CreateFileW(string name, uint access, uint share, IntPtr security, uint disposition, uint flags, IntPtr template);
    [DllImport("kernel32.dll", SetLastError = true)]
    static extern bool DeviceIoControl(SafeFileHandle handle, uint code, IntPtr input, uint inputSize, byte[] output, uint outputSize, out uint returned, IntPtr overlapped);
    public static void Create(string path) {
        // GENERIC_WRITE, share all, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS; FSCTL_CREATE_OR_GET_OBJECT_ID.
        using (SafeFileHandle handle = CreateFileW(path, 0x40000000, 7, IntPtr.Zero, 3, 0x02000000, IntPtr.Zero)) {
            if (handle.IsInvalid) throw new Win32Exception(Marshal.GetLastWin32Error(), "opening " + path);
            byte[] output = new byte[64]; uint returned;
            if (!DeviceIoControl(handle, 0x000900C0, IntPtr.Zero, 0, output, 64, out returned, IntPtr.Zero))
                throw new Win32Exception(Marshal.GetLastWin32Error(), "giving " + path + " an object ID");
        }
    }
}
'@
        }
        [N2RSoakObjectId]::Create(([IO.Path]::GetPathRoot($root)))
        $made.Add('an object ID on the root directory')
    }
    # Attributes last: a read-only file refuses new times.
    $flags = @([IO.FileAttributes]::ReadOnly, [IO.FileAttributes]::Hidden, [IO.FileAttributes]::System, [IO.FileAttributes]::Archive, [IO.FileAttributes]::NotContentIndexed)
    foreach ($file in $all | Get-Random -Count ([Math]::Min(200, $all.Count)) -SetSeed ($seed + 3)) {
        [IO.File]::SetAttributes($file.FullName, [IO.File]::GetAttributes($file.FullName) -bor $flags[$random.Next(0, $flags.Count)])
    }
    $made.Add('attributes, times, security descriptors, object IDs')
    $null = New-Item -ItemType Directory -Path "$root\empty directory"
    $null = New-Item -ItemType File -Path "$root\empty.dat"
    $made -join '; '
}

function Capture([string]$path) {
    $said = & $manifest capture --root "${letter}:\" --output $path 2>&1 | Out-String
    if ($LASTEXITCODE -ne 0) { throw "lab-volume-manifest capture failed ($LASTEXITCODE): $said" }
}

# The forms NTFS stores files in that the seeded content does not have: names
# and streams, compressed and sparse data, WSL's files and WOF's. They are the
# lab's own (lab/guest/Add-VolumeFeatures.ps1), which reads the MFT back to
# know that Windows wrote each. All of them have to be there. WOF's are made
# on a client Windows only: the hosted Windows Server image refuses
# compact /exe on the test volume ("The file system does not support
# compression"), and there the lab's wof-plain case has them.
function Add-SoakStoredForms([string]$root, [string]$records, [bool]$wof) {
    $features = @('names', 'streamnames', 'compressed-sparse', 'compressed-folder-list', 'wsl') + @(if ($wof) { 'wof' })
    $said = & "$PSScriptRoot/../../lab/guest/Add-VolumeFeatures.ps1" -Root $root -Features $features | Out-String
    Set-Content -LiteralPath (Join-Path $records 'stored-forms.json') -Value $said -Encoding utf8
    $made = $said | ConvertFrom-Json -AsHashtable
    $missing = @($features | Where-Object { !$made.Contains($_) })
    if ($missing -or $said -cmatch 'NOT made|NOT taken') { throw "Windows did not take every form of the fixture: $said" }
    "the lab's $($features -join ', ')$(if (!$wof) { '; no WOF files on this Windows Server' })"
}

# A seed fixes the writes to sparse.bin. Windows chooses their physical clusters.
function Save-SparseSourceLayout([string]$root, [string]$records) {
    $path = Join-Path $root 'sparse.bin'
    $query = & {
        $ErrorActionPreference = 'Continue'
        $lines = @(& fsutil.exe file queryextents $path csv 2>&1 | ForEach-Object { "$_" })
        [pscustomobject]@{ exit = $LASTEXITCODE; lines = $lines }
    }
    $leaf = if ($query.exit -eq 0) { 'sparse-extents.csv' } else { 'sparse-extents-error.txt' }
    $artifact = Join-Path $records $leaf
    Set-Content -LiteralPath $artifact -Value $query.lines -Encoding utf8
    [ordered]@{ file = 'sparse.bin'; query_exit = $query.exit; artifact = $leaf
        artifact_sha256 = (Get-FileHash -LiteralPath $artifact).Hash.ToLowerInvariant(); preflight_estimate = $null }
}

# Windows writes its own files into System Volume Information when a volume
# arrives (the storage service's WPSettings.dat; the mount manager's database
# on a volume with junctions; the indexer's IndexerVolumeGuid where the search
# service runs). A volume made a moment ago gets them when it next mounts,
# which would be after it was converted, and the directory's times would show
# as a difference. So, as lab\Invoke-DataVolumeAttempt.ps1 does, the volume is
# mounted afresh and listed once those files are there and two listings in a
# row agree. Taking the disk offline also closes what had the new files open.
function Capture-Settled([string]$path, [int]$diskNumber, [bool]$hasJunction, [Collections.IDictionary]$target) {
    $evidence = Join-Path (Split-Path -Parent $path) 'baseline-state.jsonl'
    $boundDisk = {
        $disk = @(Get-DiskImage -ImagePath $target.image -ErrorAction Stop | Get-Disk -ErrorAction Stop)
        if ($disk.Count -ne 1 -or $disk[0].Number -ne $diskNumber -or $disk[0].IsBoot -or $disk[0].IsSystem) {
            throw "Test image $($target.image) lost its binding to disk $diskNumber before capture"
        }
        $disk[0]
    }
    $checkLetter = {
        $part = Get-Partition -DriveLetter $letter -ErrorAction Stop
        if (!$target.partition_guid -or $part.DiskNumber -ne $diskNumber -or $part.Guid -ne $target.partition_guid) {
            throw "Unexpected partition at ${letter}: while capturing $path on disk $diskNumber"
        }
    }
    $afresh = {
        & $checkLetter
        $disk = & $boundDisk
        Set-Disk -InputObject $disk -IsOffline $true
        $offline = & $boundDisk
        if (!$offline.IsOffline) { throw "Disk $diskNumber never went offline before capture of $path" }
        Set-Disk -InputObject $offline -IsOffline $false
        # The harness's own remount: if the letter did not come back, it is given back.
        Start-Sleep -Seconds 2
        if (-not (Get-Partition -DriveLetter $letter -ErrorAction SilentlyContinue)) {
            $parts = @(Get-Partition -DiskNumber $diskNumber | Where-Object Guid -eq $target.partition_guid)
            if ($parts.Count -ne 1) { throw "No unique test partition on disk $diskNumber before capture of $path" }
            $parts[0] | Set-Partition -NewDriveLetter $letter
            Say "  (the remount before the listing left the volume without ${letter}:; given back)"
        }
        $null = Wait-Volume 'NTFS'
        & $checkLetter
    }
    $inventory = { Select-String -LiteralPath $path -Pattern 'System Volume Information' -SimpleMatch | ForEach-Object Line }
    & $afresh
    $clock = [Diagnostics.Stopwatch]::StartNew()
    $mountedAt = 0; $mounts = 1; $seen = $false; $previous = $null; $finalCapture = $false
    do {
        Start-Sleep -Seconds 2
        Capture $path
        $own = @(& $inventory)
        $elapsed = $clock.Elapsed.TotalSeconds
        $service = Get-Service -Name StorSvc -ErrorAction SilentlyContinue
        $status = if ($service) { "$($service.Status)" } else { 'unknown' }
        $state = Get-SoakBaselineState $own $hasJunction $elapsed ($elapsed - $mountedAt) $mounts $seen $previous $finalCapture ($status -eq 'Running')
        $seen = $state.seen
        $previous = if ($state.initialized) { $state.current }
        @{ mount=$mounts; elapsed_seconds=$elapsed; settings_seen=$seen; settings_bytes=$state.bytes
           junction_ready=$state.junction_ready; storage_service=$status; entries=$own.Count; action=$state.action
           partition_guid=$target.partition_guid } | ConvertTo-Json -Compress | Add-Content -LiteralPath $evidence -Encoding utf8
        if ($state.action -eq 'timeout') {
            throw "System Volume Information did not settle on ${letter}: disk $diskNumber after $mounts mounts. WPSettings.dat seen=$seen bytes=$($state.bytes), junction ready=$($state.junction_ready), StorSvc=$status. See $evidence"
        }
        $finalCapture = $state.action -eq 'confirm'
        if ($state.action -eq 'remount') {
            & $afresh
            $mountedAt = $clock.Elapsed.TotalSeconds
            $mounts++
            $previous = $null
        }
    } until ($state.action -eq 'ready')
    & $checkLetter

    # The manifest records the root first. Windows can update it during a
    # long capture even if the System Volume Information records agree.
    $root = "${letter}:\"
    $captureLimit = 3
    for ($capture = 1; $capture -le $captureLimit; $capture++) {
        try {
            $entry = Get-Content -LiteralPath $path -TotalCount 1 | ConvertFrom-Json -AsHashtable -NoEnumerate
        } catch { throw "Cannot read the first record of before-listing '$path': $($_.Exception.Message)" }
        if ($entry -isnot [System.Collections.IDictionary] -or $entry['path'] -cne '\' -or
            $entry['directory'] -ne $true -or $entry['written'] -isnot [long]) {
            throw "Before-listing '$path' must start with a root directory record and its last-write FILETIME"
        }
        try {
            $observed = (Get-Item -LiteralPath $root -Force).LastWriteTimeUtc.ToFileTimeUtc()
        } catch { throw "Cannot read the last-write time of '$root' after capturing '$path': $($_.Exception.Message)" }
        if ($entry['written'] -eq $observed) { return }
        $difference = "the root of '$root' has last-write FILETIME $observed, and '$path' recorded $($entry['written'])"
        if ($capture -eq $captureLimit) { throw "Before-listing remained unstable after $captureLimit capture checks because $difference" }
        Say "  (recapturing before-listing without a remount because $difference)"
        Capture $path
        if (((& $inventory | Sort-Object -CaseSensitive) -join "`n") -cne $previous) {
            throw "System Volume Information changed while recapturing the root on ${letter}:"
        }
    }
}

function Wait-Volume([string]$fileSystem) {
    for ($i = 0; $i -lt 120; $i++) {
        $volume = Get-Volume -DriveLetter $letter -ErrorAction SilentlyContinue
        if ($volume -and $volume.FileSystem -eq $fileSystem) { return $volume }
        Start-Sleep -Milliseconds 500
    }
    $volume = Get-Volume -DriveLetter $letter -ErrorAction SilentlyContinue
    # What there is instead: the virtual disk, its partitions and their volumes.
    $state = @(Get-Disk | Where-Object { $_.BusType -eq 'File Backed Virtual' } | ForEach-Object {
        $disk = $_
        $parts = @(Get-Partition -DiskNumber $disk.Number -ErrorAction SilentlyContinue | ForEach-Object {
            $v = $_ | Get-Volume -ErrorAction SilentlyContinue
            "partition $($_.PartitionNumber) $($_.Type) letter '$($_.DriveLetter)' paths $(@($_.AccessPaths) -join ',') volume $(if ($v) { "$($v.FileSystem) $($v.HealthStatus)" } else { 'none' })" })
        "disk $($disk.Number) offline=$($disk.IsOffline) read-only=$($disk.IsReadOnly) ($($disk.OfflineReason)): $($parts -join '; ')" })
    throw "${letter}: is $(if ($volume) { "$($volume.FileSystem) $($volume.HealthStatus)" } else { 'not mounted' }), not $fileSystem. $($state -join ' | ')"
}

$results = [Collections.Generic.List[object]]::new()
$failed = $null
$campaignClock = [Diagnostics.Stopwatch]::StartNew()
$stopReason = 'round limit'
"soak of $converter ($((& $converter --version 2>$null) -join ' ')) for $Minutes minutes$(if ($Rounds) { " or $Rounds rounds" }); profiles $($Profile -join ', '); first seed $Seed"
"disks in $Disks, working storage in $Scratch, records in $Records, volume ${letter}:"
for ($round = 1; ; $round++) {
    if ($Rounds -and $round -gt $Rounds) { break }
    if ($campaignClock.Elapsed.TotalMinutes -ge $Minutes) { $stopReason = 'duration'; break }
    $roundSeed = $Seed + $round - 1
    $kind = $Profile[($round - 1) % $Profile.Count]
    $plan = Get-SeededSoakPlan $roundSeed $kind $TargetClusterBytes
    $ntfsCluster = $plan.ntfs_cluster
    $refsCluster = $plan.refs_cluster
    $gib = $plan.disk_gib
    $verify = $plan.verify
    $hold = $plan.hold_at
    $endAfter = $plan.end_after_seconds
    if ($Scenario -ne 'seeded') { $verify = 'fast'; $endAfter = 0; $hold = '' }
    # NTFS compresses on clusters of 4 KiB and smaller only.
    if ($Scenario -eq 'stored-forms') { $ntfsCluster = 4096 }
    switch ($Scenario) {
        'cancel-preparation' { $hold = 'preparation-shadow-built' }
        'cancel-observation' { $hold = 'preparation-shadow-observed' }
        'abandoned-shadow' { $hold = 'preparation-shadow-formatted' }
        'abandoned-partition' { $hold = 'preparation-shadow-partitioned' }
    }
    if ($CancelAtPreparation) { $hold = 'preparation-shadow-built'; $endAfter = 0 }
    $name = 'r{0:d3}-{1}-{2}' -f $round, $kind, $roundSeed
    $dir = Join-Path $Records $name
    $null = New-Item -ItemType Directory -Path $dir
    $vhd = Join-Path $Disks "$name.vhdx"
    $work = Join-Path $Scratch $name
    if ((Test-Path -LiteralPath $vhd) -or (Test-Path -LiteralPath $work)) { throw "Round storage already exists for $name" }
    $roundStarted = Get-Date
    $phases = [Collections.Generic.List[object]]::new()
    $worker = @{ process = $null; directory = $dir }
    $phases.Add(@{ name = 'preparation'; at = $roundStarted })
    $result = [ordered]@{ round = $round; profile = $kind; scenario = $Scenario; seed = $roundSeed; verify = $verify; ntfs_cluster = $ntfsCluster; refs_cluster = $refsCluster; disk_gib = $gib
        hold_at = $hold; reached_hold = $false; terminated = $false; end_after_seconds = $endAfter; content = ''; convert_seconds = $null
        recovery = ''; recovery_mode = 'none'; outcome = ''; detail = ''; findings = @(); manifest_matches = $false; attached_before_cleanup = @(); cleanup_ok = $false
        converter_sha256 = $converterHash; listing_tool_sha256 = $manifestHash; windows_build = $osBuild; refs_version = ''; events = @(); retention = 'not requested'
        passed = $false; failures = @(); event_observation = @{ schema = 2; completed = $false; started_utc = $roundStarted.ToUniversalTime().ToString('o')
            ended_utc = $null; reads = 0; error = $null; detach = $null
            target = @{ image = $vhd; disk_number = $null; disk_id = $null; partition_guid = $null; volume_id = $null; aliases = @(); other_aliases = @() } } }
    Say "round ${round}: $kind, seed $roundSeed, --verify $verify, NTFS clusters of $ntfsCluster, ReFS clusters of $refsCluster, a $gib GiB disk$(if ($hold) { ", held at $hold" })$(if ($endAfter) { ", ended after $endAfter s" })"
    try {
        $diskNumber = New-SoakDisk $vhd $gib $ntfsCluster
        $result.event_observation.target.disk_number = [int]$diskNumber
        Save-SoakTargetIdentity $vhd $letter $result.event_observation.target
        if ($Scenario -eq 'seeded') {
            $result.content = New-SoakContent "${letter}:" $roundSeed $ntfsCluster ($kind -eq 'many') ([Math]::Min(1.5GB, [long]$gib * 1GB / 4))
        } elseif ($Scenario -eq 'stored-forms') {
            $result.content = Add-SoakStoredForms "${letter}:" $dir $clientWindows
        } else {
            $random = [Random]::new($roundSeed)
            foreach ($index in 0..63) {
                $path = "${letter}:\tail-$index.bin"
                $bytes = [byte[]]::new($refsCluster + 19); $random.NextBytes($bytes)
                [IO.File]::WriteAllBytes($path, $bytes)
                foreach ($delta in -1, 0, 1) {
                    $bytes = [byte[]]::new($refsCluster + $delta); $random.NextBytes($bytes)
                    Set-Content -LiteralPath $path -Stream "edge-$delta" -Value $bytes -AsByteStream
                }
            }
            $result.content = 'ordinary files with named streams around the target allocation unit'
        }
        Say "  content: $($result.content)"
        Capture-Settled (Join-Path $dir 'before.jsonl') $diskNumber ($Scenario -eq 'seeded') $result.event_observation.target
        $sparseLayout = $null
        if ($Scenario -eq 'seeded' -and $kind -eq 'many' -and $ntfsCluster -lt $refsCluster) {
            $sparseLayout = Save-SparseSourceLayout "${letter}:\" $dir
            $result.sparse_source_layout = $sparseLayout
        }
        $null = New-Item -ItemType Directory -Force -Path $work
        $arguments = @('--drive', $letter, '--scratch-directory', $work, '--target-cluster-bytes', "$refsCluster", '--verify', $verify)
        if ($hold) { $arguments += @('--lab-hold-at', $hold, '--acknowledge-lab-hold-never-completes') }
        if ($MemoryLimitMiB) { $arguments += @('--memory-limit', "$MemoryLimitMiB") }
        if ($WriteTailsSingly) { $arguments += '--lab-write-tails-singly' }
        if ($Scenario -eq 'handled-preparation') { $arguments += '--lab-fail-preparation-after-shadow' }
        if ($Scenario -eq 'stored-forms') {
            # The check refuses nothing. With WOF files it lists what is made
            # plain (exit 7), and the conversion is given the agreement to
            # exactly that list.
            $phases.Add(@{ name = 'check'; at = Get-Date })
            $check = Invoke-Converter $worker @('--drive', $letter, '--scratch-directory', $work, '--check') (Join-Path $dir 'check')
            $plainList = [regex]::Match($check.said, '--accept-plain ([0-9a-f]{64})')
            $wanted = if ($clientWindows) { 7 } else { 0 }
            if ($check.exit -ne $wanted -or $plainList.Success -ne $clientWindows) {
                throw "the check ended with exit $($check.exit), expected ${wanted}: $(($check.said -split '\r?\n' | Where-Object { $_ -match '^error|refuse|^\s+\d+\.\s' } | Select-Object -First 8) -join ' / ')"
            }
            $serial = '{0:X8}' -f [uint32](Get-CimInstance Win32_Volume -Filter "DriveLetter='${letter}:'").SerialNumber
            $arguments += @('--yes', '--volume-serial', $serial.Insert(4, '-'))
            if ($clientWindows) { $arguments += @('--accept-plain', $plainList.Groups[1].Value) }
        }
        $phases.Add(@{ name = 'conversion'; at = Get-Date })
        $run = Invoke-Converter $worker $arguments (Join-Path $dir 'convert') $hold $endAfter
        $result.convert_seconds = $run.seconds
        if ($null -ne $sparseLayout) {
            $estimate = ($run.stdout -split '\r?\n') | Where-Object { $_ -match '^\s*To \d+ KiB ReFS clusters:' } | Select-Object -First 1
            if ($estimate) { $sparseLayout.preflight_estimate = $estimate.Trim() }
        }
        $result.reached_hold = $run.held
        $result.terminated = $run.ended
        if ($hold -and -not $run.held) { throw "the run ended with exit $($run.exit) without reporting its hold at $hold" }
        Say "  ntfs2refs $($arguments -join ' '): $(if ($run.held) { "held at $hold after $($run.seconds) s" } elseif ($run.ended) { "ended after $($run.seconds) s" } else { "exit $($run.exit) after $($run.seconds) s" })"
        $expect = 'ReFS'
        if ($Scenario -eq 'handled-preparation') {
            if ($run.exit -eq 0 -or $run.stderr -notmatch 'laboratory failure after shadow construction, before publication' -or $run.stderr -notmatch 'unchanged original NTFS restored') { throw 'the handled preparation failure did not restore NTFS' }
            $expect = 'NTFS'
        } elseif ($Scenario -in $AbandonedScenarios) {
            if (!$run.ended -or !$run.held -or $run.said -match $cancelLine -or $run.said -match $recoverLine) {
                throw 'Expected interruption before the first recovery record'
            }
            $expect = 'NTFS'
            $images = @(Get-ChildItem -LiteralPath $work -Recurse -File -Force -Filter 'shadow.vhdx')
            if ($images.Count -ne 1) { throw 'Expected a single abandoned working VHDX' }
            $image = $images[0].FullName
            $prior = Get-SoakWorkingDisk $image $work $result.event_observation.target
            if ($prior.IsOffline -or $prior.IsReadOnly) { throw 'Expected the new online working image' }
            $phases.Add(@{ name = 'diagnosis before cleanup'; at = Get-Date })
            $probe = Invoke-Converter $worker @('--drive', $letter, '--diagnose', '--scratch-directory', $work,
                '--target-cluster-bytes', "$refsCluster") (Join-Path $dir 'diagnose')
            $same = Get-SoakWorkingDisk $image $work $result.event_observation.target
            if ($probe.exit -ne 0 -or $same.IsOffline -or $same.IsReadOnly -or $same.Number -ne $prior.Number -or
                $same.UniqueId -cne $prior.UniqueId -or !$probe.said.Contains($image)) {
                throw "Diagnosis failed to report and preserve $image on disk $($prior.Number)"
            }
            $result.working_image_probe = @{ image=$image; disk_number=[int]$prior.Number
                disk_id=$prior.UniqueId; exit=$probe.exit; remained_attached=$true }
        } elseif ($run.ended) {
            $recover = [regex]::Match($run.said, $recoverLine, 'Multiline')
            $cancel = [regex]::Match($run.said, $cancelLine)
            if ($hold -in $CancellationHolds) {
                $intent = if ($cancel.Success) { Join-Path $cancel.Groups[1].Value 'preparation-intent.json' }
                if ($recover.Success -or -not $intent -or -not (Test-Path -LiteralPath $intent)) {
                    throw 'The interrupted preparation must preserve its unpublished guard'
                }
            }
            $recovery = $null
            if ($kind -eq 'rollback' -and $recover.Success) { $recovery = @('--recover', $recover.Groups[1].Value, '--recovery-sha256', $recover.Groups[2].Value, '--rollback'); $expect = 'NTFS' }
            elseif ($recover.Success) { $recovery = @('--recover', $recover.Groups[1].Value, '--recovery-sha256', $recover.Groups[2].Value) }
            elseif ($cancel.Success) { $recovery = @('--recover', $cancel.Groups[1].Value, '--recovery-sha256', $cancel.Groups[2].Value, '--rollback'); $expect = 'NTFS' }
            elseif ($hold) { throw "the run was held at $hold but had printed no `"To recover:`" line" }
            else { $expect = 'NTFS' }
            if ($recovery) {
                # A successful cancellation can detach the mounted shadow
                # long before the normal cleanup walk sees the workspace.
                $others = $null
                if ($cancel.Success -and !$recover.Success) {
                    $image = Join-Path (Split-Path -Parent $cancel.Groups[1].Value) 'shadow.vhdx'
                    if ((Test-Path -LiteralPath $image -PathType Leaf) -and
                        (Get-DiskImage -ImagePath $image -ErrorAction Stop).Attached) {
                        $result.attached_before_recovery = @($image)
                        $others = Start-SoakWorkingDetach $result $work $image
                    } elseif ($hold -in $CancellationHolds) {
                        throw "Expected an attached working disk at $image before cancellation"
                    }
                }
                $phases.Add(@{ name = 'recovery'; at = Get-Date })
                $result.recovery_mode = if ($recovery -contains '--rollback') { 'rollback' } else { 'resume' }
                $result.recovery = $recovery -join ' '
                $again = Invoke-Converter $worker $recovery (Join-Path $dir 'recover')
                Say "  ntfs2refs $($result.recovery): exit $($again.exit) after $($again.seconds) s"
                # A run ended between publishing its recovery records and
                # printing its "To recover:" line has only the cancellation
                # command of its start, which then says which command puts
                # NTFS back now. That is followed, as a person would.
                if ($again.exit -ne 0 -and $cancel.Success -and -not $recover.Success) {
                    $published = [regex]::Match("$($again.stderr)", 'To put NTFS back: ntfs2refs --recover "(.+?)" --recovery-sha256 ([0-9a-f]{64}) --rollback')
                    if ($published.Success) {
                        Say '  the run had published its recovery records: following the command its cancellation gave'
                        $recovery = @('--recover', $published.Groups[1].Value, '--recovery-sha256', $published.Groups[2].Value, '--rollback')
                        $result.recovery = $recovery -join ' '
                        $result.recovery_mode = 'rollback'
                        $again = Invoke-Converter $worker $recovery (Join-Path $dir 'recover-published')
                        Say "  ntfs2refs $($result.recovery): exit $($again.exit) after $($again.seconds) s"
                    }
                }
                if ($again.exit -ne 0) { throw "the recovery ended with exit $($again.exit): $(($again.stderr -split "`n" | Where-Object { $_ -match '^error' } | Select-Object -Last 1))" }
                if ($null -ne $others) {
                    if (!$again.said.Contains("Detached the volume the run built: $image")) {
                        throw "Recovery did not confirm removal of the working disk at $image"
                    }
                    Complete-SoakWorkingDetach $result $others
                }
                if ($kind -eq 'rollback') {
                    $receipt = Get-SoakRollbackResultPath $again.said $work
                    $result.rollback_proof = Get-SoakRollbackProof (Get-Content -LiteralPath $receipt -Raw -ErrorAction Stop | ConvertFrom-Json -AsHashtable)
                }
                # A run cut off before it wrote anything has nothing to resume:
                # the recovery gives NTFS back, and says so (#177).
                if ($again.said -match 'there is nothing\s+to resume, so the NTFS volume is given back') { $expect = 'NTFS'; Say '  (nothing had been written: the recovery gave NTFS back)' }
            } else {
                $result.recovery = 'none printed: the volume has to be as it was'
                Say "  the run had printed no recovery command; ${letter}: has to be NTFS as it was"
            }
        } elseif ($run.exit -ne 0) {
            throw "the conversion ended with exit $($run.exit): $(($run.stderr -split "`n" | Where-Object { $_ -match '^error' } | Select-Object -Last 1))"
        }
        # A source given back as NTFS without its letter: a finding, recorded;
        # the letter is given back so that the listing can be compared.
        if ($expect -eq 'NTFS' -and -not (Get-Partition -DriveLetter $letter -ErrorAction SilentlyContinue)) {
            Start-Sleep -Seconds 5
            if (-not (Get-Partition -DriveLetter $letter -ErrorAction SilentlyContinue)) {
                $source = Get-DiskImage -ImagePath $vhd | Get-Disk | Get-Partition | Where-Object Type -eq 'Basic' | Select-Object -First 1
                if ($source -and -not $source.DriveLetter) {
                    $source | Set-Partition -NewDriveLetter $letter
                    $result.findings += "the volume came back as NTFS without ${letter}: (given back by the soak)"
                    Say "  FINDING: the volume came back as NTFS without ${letter}:; given back to compare it"
                }
            }
        }
        $phases.Add(@{ name = 'manifest comparison'; at = Get-Date })
        $volume = Wait-Volume $expect
        Save-SoakTargetIdentity $vhd $letter $result.event_observation.target
        if ($expect -eq 'ReFS') {
            $info = & fsutil.exe fsinfo refsinfo "${letter}:" 2>&1 | Out-String
            if ($LASTEXITCODE -ne 0 -or $info -notmatch 'ReFS Volume Version\s*:\s*([\d.]+)') { throw "Could not record the ReFS version: $info" }
            $result.refs_version = $Matches[1]
        }
        Capture (Join-Path $dir 'after.jsonl')
        $compare = @('compare', '--before', (Join-Path $dir 'before.jsonl'), '--after', (Join-Path $dir 'after.jsonl'), '--report', (Join-Path $dir 'report.json'))
        if ($expect -eq 'NTFS') { $compare += '--exact' }
        elseif ($Scenario -eq 'stored-forms' -and $clientWindows) {
            $ledgers = @(Get-ChildItem -LiteralPath $work -Recurse -File -Filter 'plain-conversions.json')
            if ($ledgers.Count -ne 1) { throw "Expected one record of the files made plain under $work, found $($ledgers.Count)" }
            Copy-Item -LiteralPath $ledgers[0].FullName -Destination $dir
            $compare += @('--plain-ledger', (Join-Path $dir 'plain-conversions.json'))
        }
        $summary = & $manifest @compare 2>&1 | Out-String
        if ($LASTEXITCODE -ne 0) {
            $first = try {
                $report = Get-Content -Raw -LiteralPath (Join-Path $dir 'report.json') | ConvertFrom-Json
                # With a record of files made plain the listing's verdict is one of two.
                if ($report.PSObject.Properties['listing']) { $report = $report.listing }
                $report.differences | Select-Object -First 12 | ForEach-Object { "$($_.path): $($_.kind): $($_.what)" }
            } catch { @("(no report: $_)") }
            foreach ($line in $first) { Say "    differs: $line" }
            throw "the listings differ ($(if ($expect -eq 'NTFS') { 'exact' } else { 'with the allowances of a conversion' })): $($summary.Trim()); first: $($first -join ' | ')"
        }
        $result.outcome = if ($expect -eq 'ReFS') { 'converted' } else { 'ntfs-as-before' }
        $result.manifest_matches = $true
        Say "  ${letter}: is $($volume.FileSystem) $($volume.HealthStatus); listings $(if ($expect -eq 'NTFS') { 'identical' } else { 'match' })"
    } catch {
        $result.outcome = 'FAILED'; $result.detail = "$_"
        Say "  FAILED: $_"
    } finally {
        # A run that is killed before it records anything to recover from
        # leaves its working volume attached: no code runs at the kill. The
        # next run, or --list, detaches it (#201), and only for a run that
        # has ended and recorded nothing; a run with something to recover
        # from is left to its own --recover. So --list is run here, as the
        # next thing a person would run, and what it detached is recorded.
        $phases.Add(@{ name = 'cleanup and detach'; at = Get-Date })
        $attached = {
            if (Test-Path -LiteralPath $work) {
                Get-ChildItem -LiteralPath $work -Recurse -Force -File -Filter *.vhdx | ForEach-Object {
                    Get-DiskImage -ImagePath $_.FullName -ErrorAction Stop
                } | Where-Object Attached
            }
        }
        $canClean = $true
        try {
            Assert-SoakWorkerStopped $worker
            $before = @(& $attached)
            $result.attached_before_cleanup = @($before | ForEach-Object ImagePath)
            if ($Scenario -eq 'handled-preparation' -and ($before -or $result.findings)) {
                throw 'handled preparation required harness assistance'
            }
            if ($before.Count) {
                Close-SoakWorkingDisk $result $work $dir $converter
                if (@(& $attached).Count) { throw 'A working image remains attached after the listing command' }
            }
            Dismount-SoakFixture $result.event_observation $letter
            if (@(& $attached).Count) { throw "Working image still attached under $work" }
        } catch {
            $canClean = $false
            $result.failures += "Detach: $($_.Exception.Message)"
        }
        try { Save-SoakEvents $roundStarted $phases $result $dir } catch {
            $result.event_observation.error = $_.Exception.Message
        }
        $result.failures += @(Get-HostedRoundFailures $result -BeforeCleanup)
        $privateCopy = $null
        if ($FailureStorage) {
            if (-not $canClean) { $result.retention = 'in place' }
            else {
                $privateCopy = Join-Path $FailureStorage $name
                try {
                    Copy-SoakFailureMaterial $privateCopy $vhd $work $dir
                    $result.retention = 'kept'
                } catch {
                    $canClean = $false
                    $result.retention = 'failed'
                    $result.failures += "Retention: $($_.Exception.Message)"
                }
            }
        } elseif (!$canClean) { $result.retention = 'in place' }
        elseif ($result.failures) { $result.retention = 'compact' }
        if ($canClean) {
            try {
                if (Test-Path -LiteralPath $vhd) { Remove-Item -LiteralPath $vhd -Force -ErrorAction Stop }
                Remove-SoakDirectory $work $Scratch
                $result.cleanup_ok = -not (Test-Path -LiteralPath $work) -and -not (Test-Path -LiteralPath $vhd)
                if ($result.cleanup_ok -and -not $result.failures -and $privateCopy) {
                    Remove-SoakDirectory $privateCopy $FailureStorage
                    $result.retention = 'not needed'
                }
            } catch {
                $result.cleanup_ok = $false
                $result.failures += "Cleanup: $($_.Exception.Message)"
            }
        }
        $result.failures = @(@($result.failures) + @(Get-HostedRoundFailures $result) | Select-Object -Unique)
        $result.passed = $result.failures.Count -eq 0
        if ($result.passed) {
            foreach ($leaf in 'before.jsonl', 'after.jsonl') { Remove-Item -LiteralPath (Join-Path $dir $leaf) -Force -ErrorAction SilentlyContinue }
        } else {
            $failed = $result
            if ($result.retention -eq 'not requested') { $result.retention = 'compact' }
            $result.surviving_paths = @($dir, $privateCopy, $vhd, $work | Where-Object { $_ -and (Test-Path -LiteralPath $_) })
            Say "  FAILED observations or cleanup: $($result.failures -join ', '); evidence: $($result.surviving_paths -join ', ')"
        }
        $results.Add([pscustomobject]$result)
        ([pscustomobject]$result | ConvertTo-Json -Depth 8 -Compress) | Add-Content -LiteralPath (Join-Path $Records 'rounds.jsonl') -Encoding utf8
    }
    if ($failed) { $stopReason = 'failed round'; break }
}

$campaignClock.Stop()
$rowsPath = Join-Path $Records 'rounds.jsonl'
@{ schema = 1; workflow_run = $env:GITHUB_RUN_ID; workflow_attempt = $env:GITHUB_RUN_ATTEMPT; profiles = $Profile
    minutes = $Minutes; round_limit = $Rounds; first_seed = $Seed; rounds = $results.Count; stop_reason = $stopReason
    elapsed_seconds = $campaignClock.Elapsed.TotalSeconds; rows_sha256 = if (Test-Path -LiteralPath $rowsPath) { (Get-FileHash -LiteralPath $rowsPath).Hash.ToLowerInvariant() }
} | ConvertTo-Json -Depth 4 | Set-Content -LiteralPath (Join-Path $Records 'campaign.json') -Encoding utf8

$lines = @('| Round | Profile | Seed | Verify | NTFS / ReFS clusters | Hold or end | Seconds | Outcome |', '|---|---|---|---|---|---|---|---|')
foreach ($r in $results) { $lines += "| $($r.round) | $($r.profile) | $($r.seed) | $($r.verify) | $($r.ntfs_cluster) / $($r.refs_cluster) | $(if ($r.hold_at) { $r.hold_at } elseif ($r.end_after_seconds) { "$($r.end_after_seconds) s" } else { '' }) | $($r.convert_seconds) | $(if ($r.passed) { $r.outcome } else { 'FAILED: ' + (($r.failures -join ', ') -replace '\|', '/') })$(if ($r.detail) { ': ' + ($r.detail -replace '\|', '/') })$(if ($r.findings) { '; findings: ' + (($r.findings -join '; ') -replace '\|', '/') }) |" }
$findings = @($results | Where-Object { $_.findings })
$headline = "soak: $($results.Count) rounds in $([Math]::Round($campaignClock.Elapsed.TotalMinutes)) minutes, $(@($results | Where-Object passed).Count) passed$(if ($findings) { ", $($findings.Count) with findings" })$(if ($failed) { "; round $($failed.round) failed (reproduce: -Profile $($failed.profile) -Seed $($failed.seed) -Rounds 1)" })"
$headline
$lines
if ($env:GITHUB_STEP_SUMMARY) { (@("### $headline", '') + $lines) | Add-Content -LiteralPath $env:GITHUB_STEP_SUMMARY -Encoding utf8 }
if ($failed -or $results.Count -eq 0) { exit 1 }
