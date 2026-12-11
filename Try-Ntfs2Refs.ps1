<#
.SYNOPSIS
Tries ntfs2refs on a virtual disk made for the purpose. Nothing of yours is converted.

.DESCRIPTION
Makes a virtual disk file, formats it NTFS, fills it with a few hundred files,
waits until Windows has written its own files to the new volume, converts it
to ReFS with the ntfs2refs.exe beside this script, and then checks every file
against what it was before. The only disk the conversion touches is the one
this script made.

It needs an elevated PowerShell, Windows 11 24H2 or Windows Server 2025 (build
26100 or later) and 12 GB free where the folder is, on an internal drive:
Windows makes no Dev Drive of a virtual disk kept on a removable one.

    powershell -ExecutionPolicy Bypass -File .\Try-Ntfs2Refs.ps1
    powershell -ExecutionPolicy Bypass -File .\Try-Ntfs2Refs.ps1 -Remove

The run stops at the converter's own question: answer y to convert.

The virtual disk is 50 GB at most, because that is the smallest volume Windows
formats as a Dev Drive, which is what a conversion on Windows 11 makes. Its
file takes only what is written to it.

Exit codes: 0, converted and every file as it was; 1, the conversion or the
comparison failed, and nothing was removed; 2, the trial could not start.

.PARAMETER Folder
Where the virtual disk and the working storage go. Default: a folder "trial"
beside this script.

.PARAMETER Converter
ntfs2refs.exe. Default: beside this script, where the release has it.

.PARAMETER Unattended
Answers the converter's questions as a script does: --yes with the volume's
serial number, and no Microsoft Defender exclusion.

.PARAMETER Remove
Detaches the virtual disk of an earlier trial and deletes it with its working
storage.
#>
[CmdletBinding()]
param(
    [string]$Folder,
    [string]$Converter,
    [switch]$Unattended,
    [switch]$Remove
)

$ErrorActionPreference = 'Stop'; Set-StrictMode -Version Latest

# Where a result is reported.
$reportAddress = 'https://github.com/faratech/ntfs2refs/issues/new?template=report.yml'
# The lab's data volume: a 50 GiB partition (the least Windows makes a Dev
# Drive of, and a whole number of the 64 MiB units ReFS covers a volume in) on
# a disk 2 GiB larger.
$partitionMB = 51200
$diskMB = $partitionMB + 2048
$needFreeBytes = 12GB

function Stop-Trial([string]$Message) {
    Write-Host ''
    Write-Host $Message -ForegroundColor Yellow
    exit 2
}
function Say([string]$Message) { Write-Host $Message }
function Step([string]$Message) { Write-Host ''; Write-Host $Message -ForegroundColor Cyan }

# Runs diskpart with the given lines and returns what it printed.
function Invoke-Diskpart([string[]]$Lines) {
    $file = Join-Path $Folder 'diskpart-trial.txt'
    Set-Content -LiteralPath $file -Value ($Lines -join "`r`n") -Encoding ASCII
    try {
        $text = & "$env:SystemRoot\System32\diskpart.exe" /s $file | Out-String
        [pscustomobject]@{ exit = $LASTEXITCODE; text = $text }
    } finally {
        Remove-Item -LiteralPath $file -Force -ErrorAction SilentlyContinue
    }
}

# Every file, folder and link of the volume with what a conversion has to
# keep: name, size, times, attributes, contents (SHA-256), named streams, link
# targets and the number of names a file has.
function Get-Inventory([string]$Root, [string[]]$CountNamesOf) {
    $kept = [IO.FileAttributes]'ReadOnly, Hidden, System, Directory, Archive, SparseFile, ReparsePoint'
    $sha = [Security.Cryptography.SHA256]::Create()
    $rows = New-Object 'System.Collections.Generic.SortedDictionary[string,string]' ([StringComparer]::Ordinal)
    $pending = New-Object System.Collections.Stack
    $pending.Push($Root)
    while ($pending.Count) {
        $directory = [string]$pending.Pop()
        foreach ($entry in [IO.Directory]::GetFileSystemEntries($directory)) {
            $name = [IO.Path]::GetFileName($entry)
            # What Windows keeps for itself in the root of a volume.
            if ($directory -eq $Root -and ($name -eq 'System Volume Information' -or $name -eq '$RECYCLE.BIN')) { continue }
            $item = Get-Item -LiteralPath $entry -Force
            $relative = $entry.Substring($Root.Length)
            $attributes = [int]($item.Attributes -band $kept)
            $times = "$($item.CreationTimeUtc.Ticks)/$($item.LastWriteTimeUtc.Ticks)"
            if ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) {
                $rows[$relative] = "link|$attributes|$times|$($item.LinkType)|$(@($item.Target) -join ';')"
            } elseif ($item.PSIsContainer) {
                $rows[$relative] = "folder|$attributes|$times"
                $pending.Push($entry)
            } else {
                $hash = (Get-FileHash -LiteralPath $entry -Algorithm SHA256).Hash
                $streams = foreach ($stream in @(Get-Item -LiteralPath $entry -Stream * -Force | Where-Object { $_.Stream -ne ':$DATA' } | Sort-Object Stream)) {
                    # With -ReadCount 0 the stream comes as one array of bytes, and an empty one as nothing.
                    $content = Get-Content -LiteralPath $entry -Stream $stream.Stream -Encoding Byte -ReadCount 0
                    if ($null -eq $content) { $content = New-Object byte[] 0 }
                    "$($stream.Stream)=$($stream.Length):$([BitConverter]::ToString($sha.ComputeHash([byte[]]$content)) -replace '-')"
                }
                $names = ''
                if ($CountNamesOf -contains $relative) {
                    $names = "names=$(@(& "$env:SystemRoot\System32\fsutil.exe" hardlink list $entry).Count)"
                }
                $rows[$relative] = "file|$attributes|$times|$($item.Length)|$hash|$(@($streams) -join ',')|$names"
            }
        }
    }
    $rows
}

# ---------------------------------------------------------------------------
# What has to be true before anything is made.

$principal = New-Object Security.Principal.WindowsPrincipal ([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    Stop-Trial 'This needs an elevated PowerShell: right-click PowerShell or Terminal, "Run as administrator", and start it again.'
}
if (-not $Folder) { $Folder = Join-Path $PSScriptRoot 'trial' }
$Folder = [IO.Path]::GetFullPath($Folder)
$disk = Join-Path $Folder 'ntfs2refs-trial.vhdx'
$working = Join-Path $Folder 'runs'

if ($Remove) {
    if (-not (Test-Path -LiteralPath $Folder)) { Say "There is no trial at $Folder."; exit 0 }
    # The trial's disk, and the virtual disk a run that did not finish may
    # have left attached in its working folder.
    $images = @($disk) + @(Get-ChildItem -LiteralPath $working -Recurse -File -ErrorAction SilentlyContinue | Where-Object { $_.Extension -in '.vhdx', '.vhd' } | ForEach-Object FullName)
    foreach ($image in $images) {
        if (Test-Path -LiteralPath $image) { $null = Invoke-Diskpart @("select vdisk file=`"$image`"", 'detach vdisk') }
    }
    foreach ($made in $disk, $working) {
        if (Test-Path -LiteralPath $made) { Remove-Item -LiteralPath $made -Recurse -Force }
    }
    if (-not @(Get-ChildItem -LiteralPath $Folder -Force).Count) { Remove-Item -LiteralPath $Folder -Force }
    Say "The trial at $Folder is removed."
    exit 0
}

$build = [Environment]::OSVersion.Version.Build
if ($build -lt 26100) { Stop-Trial "ntfs2refs needs Windows 11 24H2 or Windows Server 2025 (build 26100 or later). This is build $build." }
if (-not $Converter) { $Converter = Join-Path $PSScriptRoot 'ntfs2refs.exe' }
if (-not (Test-Path -LiteralPath $Converter -PathType Leaf)) {
    Stop-Trial "ntfs2refs.exe is not at $Converter. Unpack the release and run this script from its folder, or name the executable with -Converter."
}
$Converter = (Resolve-Path -LiteralPath $Converter).Path
if (Test-Path -LiteralPath $disk) {
    Stop-Trial "There is already a trial at $Folder. Remove it first: powershell -ExecutionPolicy Bypass -File `"$PSCommandPath`" -Remove"
}
$null = New-Item -ItemType Directory -Path $Folder, $working -Force
$free = (New-Object IO.DriveInfo ([IO.Path]::GetPathRoot($Folder))).AvailableFreeSpace
if ($free -lt $needFreeBytes) {
    Stop-Trial ("{0} has {1:N1} GB free and the trial wants {2:N0} GB. Name another folder with -Folder." -f [IO.Path]::GetPathRoot($Folder), ($free / 1GB), ($needFreeBytes / 1GB))
}
$used = @([IO.DriveInfo]::GetDrives() | ForEach-Object { $_.Name.Substring(0, 1) })
$letter = @('V', 'T', 'U', 'W', 'X', 'Y', 'Z', 'R', 'Q', 'P', 'O', 'N') | Where-Object { $used -notcontains $_ } | Select-Object -First 1
if (-not $letter) { Stop-Trial 'No drive letter from N to Z is free for the trial volume.' }
$root = "${letter}:\"
$version = (& $Converter --version | Out-String).Trim()

Say "$version, on Windows build $build."
Say "This converts one volume: a virtual disk made for it, $disk, as drive ${letter}:."
Say 'Nothing else on this computer is converted.'

# ---------------------------------------------------------------------------
Step "1 of 6  Making the virtual disk and an NTFS volume on it"
$made = Invoke-Diskpart @(
    "create vdisk file=`"$disk`" maximum=$diskMB type=expandable",
    'attach vdisk',
    'convert gpt',
    "create partition primary size=$partitionMB",
    'format fs=ntfs quick label=N2RTRIAL',
    "assign letter=$letter"
)
$partition = Get-Partition -DriveLetter $letter -ErrorAction SilentlyContinue
if ($made.exit -ne 0 -or -not $partition) {
    Say $made.text
    Stop-Trial "diskpart did not make drive ${letter}:. What it said is above. If $disk exists, run this script with -Remove."
}
# The volume this goes on with is the one on the file just made, or nothing.
$on = Get-Disk -Number $partition.DiskNumber
if (-not [string]::Equals([string]$on.Location, $disk, [StringComparison]::OrdinalIgnoreCase)) {
    Stop-Trial "Drive ${letter}: is on '$($on.Location)', not on the trial's virtual disk. Nothing was converted."
}
Say "Drive ${letter}: is NTFS, on disk $($on.Number) ($($on.BusType))."

# ---------------------------------------------------------------------------
Step "2 of 6  Filling it with files"
$random = New-Object Random 20261210
function New-TrialFile([string]$Path, [int]$Bytes) {
    $content = New-Object byte[] $Bytes
    $random.NextBytes($content)
    [IO.File]::WriteAllBytes($Path, $content)
}
$accents = "$([char]0x00DC)bersicht $([char]0x00F1) $([char]0x6587)$([char]0x4EF6)"
$documents = Join-Path $root 'documents'
$null = New-Item -ItemType Directory -Path $documents, (Join-Path $root 'empty folder')
# Sizes around the edges a file system has: nothing, a byte, one cluster, one
# more, and many of no particular size.
$sizes = @(0, 1, 511, 512, 4095, 4096, 4097, 65536) + @(1..142 | ForEach-Object { $random.Next(1, 60000) })
for ($index = 0; $index -lt $sizes.Count; $index++) {
    New-TrialFile (Join-Path $documents ('note {0:d3}.txt' -f $index)) $sizes[$index]
}
New-TrialFile (Join-Path $documents "$accents.txt") 2000
$deep = $root
foreach ($level in 1..12) { $deep = Join-Path $deep "level $level" }
$null = New-Item -ItemType Directory -Path $deep
New-TrialFile (Join-Path $deep 'at the bottom.bin') 30000
foreach ($month in 1..6) {
    $photos = Join-Path $root ('photos\2026\{0:d2}' -f $month)
    $null = New-Item -ItemType Directory -Path $photos
    foreach ($index in 1..10) { New-TrialFile (Join-Path $photos ('picture {0:d2}.raw' -f $index)) $random.Next(300000, 3000000) }
}
$null = New-Item -ItemType Directory -Path (Join-Path $root 'large'), (Join-Path $root 'features')
New-TrialFile (Join-Path $root 'large\one large file.bin') 64MB
$features = Join-Path $root 'features'
# A named stream beside a file's own contents.
New-TrialFile (Join-Path $features 'with a named stream.bin') 9000
Set-Content -LiteralPath (Join-Path $features 'with a named stream.bin') -Stream 'trial.note' -Value ('a named stream of the trial. ' * 40)
# One file under two names.
New-TrialFile (Join-Path $features 'first name.bin') 70000
$null = New-Item -ItemType HardLink -Path (Join-Path $features 'second name.bin') -Target (Join-Path $features 'first name.bin')
# A sparse file: data at both ends of 32 MB and nothing between.
$sparse = Join-Path $features 'sparse.bin'
New-TrialFile $sparse 4096
$null = & "$env:SystemRoot\System32\fsutil.exe" sparse setflag $sparse
$stream = [IO.File]::Open($sparse, 'Open', 'Write')
try {
    $null = $stream.Seek(32MB - 4096, 'Begin')
    $tail = New-Object byte[] 4096; $random.NextBytes($tail); $stream.Write($tail, 0, $tail.Length)
} finally { $stream.Dispose() }
# Links to a file and to a folder, and a junction.
$null = New-Item -ItemType SymbolicLink -Path (Join-Path $features 'link to a file') -Target (Join-Path $documents 'note 010.txt')
$null = New-Item -ItemType SymbolicLink -Path (Join-Path $features 'link to a folder') -Target $documents
$null = New-Item -ItemType Junction -Path (Join-Path $features 'junction') -Target (Join-Path $root 'large')
# Attributes and times.
New-TrialFile (Join-Path $features 'read-only.bin') 5000
New-TrialFile (Join-Path $features 'hidden.bin') 5000
New-TrialFile (Join-Path $features 'written in 1999.bin') 5000
(Get-Item -LiteralPath (Join-Path $features 'read-only.bin')).IsReadOnly = $true
(Get-Item -LiteralPath (Join-Path $features 'hidden.bin')).Attributes = 'Hidden, Archive'
(Get-Item -LiteralPath (Join-Path $features 'written in 1999.bin')).LastWriteTimeUtc = [datetime]::new(1999, 12, 31, 23, 59, 58, [DateTimeKind]::Utc)

Say 'Written.'

# ---------------------------------------------------------------------------
Step "3 of 6  Letting Windows finish with the new volume"
# Windows writes files of its own into "System Volume Information" when a
# volume arrives: the storage service's WPSettings.dat, the search indexer's
# IndexerVolumeGuid and, because this volume has a junction, the mount
# manager's database. A volume in use has them already. One made a moment ago
# gets the last of them when it next mounts, which would be after it was
# converted, and the converter's comparison would then report that folder's
# times as changed. So, as the project's lab does before every conversion of
# a volume it has just made, the volume is mounted afresh and waited for
# until those files are there and two looks in a row find as many entries.
# lab-volume-manifest.exe, from the release, is what can read that folder.
$manifest = Join-Path (Split-Path -Parent $Converter) 'lab-volume-manifest.exe'
$settled = $false
if (Test-Path -LiteralPath $manifest -PathType Leaf) {
    $indexer = [bool](Get-Service -Name WSearch -ErrorAction SilentlyContinue | Where-Object { "$($_.StartType)" -ne 'Disabled' })
    $look = Join-Path $Folder 'settle.jsonl'
    $mountAfresh = { Set-Disk -Number $on.Number -IsOffline $true; Set-Disk -Number $on.Number -IsOffline $false }
    & $mountAfresh
    $arrived = Get-Date; $remount = $arrived.AddSeconds(20); $deadline = $arrived.AddSeconds(150); $previous = -1
    do {
        Start-Sleep -Seconds 2
        & $manifest capture --root $root --output $look | Out-Null
        if ($LASTEXITCODE -ne 0) { break }
        $own = @(Select-String -LiteralPath $look -Pattern 'System Volume Information' -SimpleMatch | ForEach-Object Line)
        $has = { param($leaf) [bool]($own | Where-Object { $_ -like "*$leaf*" }) }
        # Not every Windows writes WPSettings.dat (Windows 11 on ARM64 did not):
        # still absent 45 s after the volume arrived, it is not waited for.
        $settings = (& $has 'WPSettings.dat') -or ((Get-Date) - $arrived).TotalSeconds -ge 45
        $settled = $settings -and (-not $indexer -or (& $has 'IndexerVolumeGuid')) -and (& $has 'MountPointManagerRemoteDatabase') -and $own.Count -eq $previous
        $previous = $own.Count
        if (-not $settled -and (Get-Date) -ge $remount) { & $mountAfresh; $remount = (Get-Date).AddSeconds(20); $previous = -1 }
    } until ($settled -or (Get-Date) -gt $deadline)
    Remove-Item -LiteralPath $look -Force -ErrorAction SilentlyContinue
}
if ($settled) {
    Say "Windows has written its own files to the volume ($($own.Count - 1) of them)."
} else {
    Say 'Windows did not finish writing its own files to the volume in the time allowed.'
    Say 'The conversion goes ahead; the converter may report the times of "System Volume Information" as changed.'
}

$twoNames = @('features\first name.bin', 'features\second name.bin')
$before = Get-Inventory $root $twoNames
$files = @($before.Values | Where-Object { $_.StartsWith('file|') }).Count
$bytes = [long]0
foreach ($row in $before.Values) { if ($row.StartsWith('file|')) { $bytes += [long]$row.Split('|')[3] } }
Say ("{0} files in {1} entries, {2:N0} MB, with their SHA-256 recorded." -f $files, $before.Count, ($bytes / 1MB))

# ---------------------------------------------------------------------------
Step "4 of 6  What the converter sees, and its read-only check"
& $Converter --list
Say ''
& $Converter --drive $letter --scratch-directory $working --check
$check = $LASTEXITCODE
if ($check -ne 0) {
    Say ''
    Say "The check ended with exit code $check, so the trial stops here. Nothing was converted."
    Say "Drive ${letter}: and $Folder are left as they are. Remove them with -Remove."
    Say "Tell us what it printed: $reportAddress"
    exit 1
}

# ---------------------------------------------------------------------------
Step "5 of 6  The conversion"
$arguments = @('--drive', $letter, '--scratch-directory', $working, '--compare-listing')
if ($Unattended) {
    $serial = [regex]::Match((& "$env:SystemRoot\System32\cmd.exe" /c "vol ${letter}:" | Out-String), '[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}').Value
    if (-not $serial) { Stop-Trial "The serial number of drive ${letter}: could not be read." }
    $arguments += @('--yes', '--volume-serial', $serial, '--defender-exclusion', 'skip')
} else {
    Say 'The converter now says what it is about to do and asks. Answer y to convert.'
}
$clock = [Diagnostics.Stopwatch]::StartNew()
& $Converter @arguments
$exit = $LASTEXITCODE
$clock.Stop()
$took = '{0} min {1} s' -f [int][Math]::Floor($clock.Elapsed.TotalMinutes), $clock.Elapsed.Seconds

# ---------------------------------------------------------------------------
Step "6 of 6  Comparing every file with what it was"
$system = ''
$deadline = (Get-Date).AddSeconds(60)
do {
    try { $system = (New-Object IO.DriveInfo $root).DriveFormat } catch { Start-Sleep -Seconds 2 }
} until ($system -or (Get-Date) -gt $deadline)
$differences = New-Object System.Collections.Generic.List[string]
if ($system) {
    $after = Get-Inventory $root $twoNames
    foreach ($name in $before.Keys) {
        if (-not $after.ContainsKey($name)) { $differences.Add("missing: $name") }
        elseif ($after[$name] -cne $before[$name]) { $differences.Add("changed: $name`n    was $($before[$name])`n    is  $($after[$name])") }
    }
    foreach ($name in $after.Keys) { if (-not $before.ContainsKey($name)) { $differences.Add("new: $name") } }
} else {
    $differences.Add("drive ${letter}: could not be read after the run")
}

Say ''
$passed = $exit -eq 0 -and $system -eq 'ReFS' -and $differences.Count -eq 0
# The converter ends with 6 when the conversion completed and its own listing
# of the volume differs from the one it took before.
$listingDiffers = $exit -eq 6 -and $system -eq 'ReFS'
if ($passed) {
    Write-Host "RESULT: converted, and every file is as it was." -ForegroundColor Green
    Say "  $version on Windows build $build"
    Say ("  Drive {0}: was NTFS and is now ReFS. {1} files, {2:N0} MB, {3} entries:" -f $letter, $files, ($bytes / 1MB), $before.Count)
    Say '  names, sizes, times, attributes, contents (SHA-256), streams and links are equal.'
    Say "  The conversion took $took. The virtual disk's file is $([Math]::Round((Get-Item -LiteralPath $disk).Length / 1GB, 1)) GB."
    Say ''
    Say "Look at it:  explorer ${letter}:\    and    fsutil fsinfo refsinfo ${letter}:"
    Say "Remove it:   powershell -ExecutionPolicy Bypass -File `"$PSCommandPath`" -Remove"
    Say ''
    Say "Tell us it worked, in a line: $reportAddress"
    exit 0
}
if ($system -eq 'NTFS' -and $differences.Count -eq 0) {
    Write-Host "RESULT: not converted. Drive ${letter}: is still NTFS and every file is as it was." -ForegroundColor Yellow
    Say "  $version on Windows build $build; the converter ended with exit code $exit."
    Say ''
    Say "To try again: powershell -ExecutionPolicy Bypass -File `"$PSCommandPath`" -Remove, then run the trial again."
    Say "If the converter refused the volume, tell us what it printed: $reportAddress"
    exit 1
}
if ($listingDiffers -and $differences.Count -eq 0) {
    Write-Host "RESULT: converted, but the converter's own comparison reports a difference." -ForegroundColor Yellow
    Say "  $version on Windows build $build"
    Say "  Drive ${letter}: was NTFS and is now ReFS, after $took. This script found every one of the $files files as it was:"
    Say '  names, sizes, times, attributes, contents (SHA-256), streams and links are equal.'
    Say '  The converter compares more than this script does, and ended with exit code 6: what it found is above,'
    Say "  and in listing-report.json under $working."
    Say ''
    Say "Nothing was removed. Please tell us what it printed: $reportAddress"
    exit 1
}
Write-Host "RESULT: the trial did not pass." -ForegroundColor Red
Say "  $version on Windows build $build"
Say "  The converter ended with exit code $exit after $took. Drive ${letter}: is $(if ($system) { $system } else { 'not readable' })."
foreach ($difference in $differences | Select-Object -First 20) { Say "  $difference" }
if ($differences.Count -gt 20) { Say "  and $($differences.Count - 20) more differences" }
Say ''
Say "Nothing was removed: the virtual disk is $disk and the working storage $working."
Say 'If the converter printed a recovery command, that command finishes or undoes the run.'
Say "Please tell us what it printed: $reportAddress"
exit 1
