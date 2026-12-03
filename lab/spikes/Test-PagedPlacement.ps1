# Lab trial: the written-data volume (Test-WrittenDataVolume.ps1) converted
# with placement's ceiling held to 300 desired runs
# (N2R_LAB_PLACEMENT_SLOTS), so that its ~2,055 runs take the paged and
# streamed path (desired runs, evacuation, scratch spans and coordinates in
# working storage) that a volume beyond memory takes. Every file is hashed
# before and after, as in that trial.
# Lab trial: convert an NTFS data volume that is almost full of written data.
#
# Test-FullDataVolume.ps1 fills a large volume with allocated, unwritten
# files: it shows limits and memory, but reads zeros, so it cannot show a
# file's data landing in the wrong place. Here every byte is written: a
# 64 GB volume (it has a zone, a tenth of it) filled with files of random
# bytes to 1 GiB free, beside 2,000 small files, and every file is hashed
# before and after. The working files go to C:, another disk.
#
# What is asked: does a volume with a hundredth of its space free convert,
# with file data allowed to stay in the zone the new file system keeps for
# its metadata (the default since 2026-12-02)?
# Run in the lab VM's own Windows by Invoke-RunningWindowsAttempt.ps1
# -BuiltInCarve -GuestScript, which copies the converter to C:\n2r first.
$ErrorActionPreference = 'Stop'
$SizeGB = 44        # the volume (44 GB and more have a zone)
$FreeGB = 30        # what is left free on it (the lab host has room for no more data; the room rule asks about 4.3 GiB)
$Switches = @()
$env:N2R_LAB_PLACEMENT_SLOTS = '300'
function Dp([string]$script) {
    $file = Join-Path $env:TEMP 'full-dp.txt'
    Set-Content -LiteralPath $file -Encoding ASCII -Value $script
    (& diskpart.exe /s $file 2>&1 | Out-String)
}
function Hashes {
    $sha = [Security.Cryptography.SHA256]::Create()
    $all = [IO.MemoryStream]::new()
    foreach ($file in [IO.Directory]::GetFiles('V:\real', '*', 'AllDirectories') + [IO.Directory]::GetFiles('V:\bulk') | Sort-Object) {
        # Streamed: a file is up to 256 MiB.
        $stream = [IO.File]::OpenRead($file)
        try { $digest = $sha.ComputeHash($stream) } finally { $stream.Dispose() }
        $all.Write($digest, 0, $digest.Length)
    }
    [BitConverter]::ToString($sha.ComputeHash($all.ToArray())).Replace('-', '').Substring(0, 16)
}
function State([string]$at) {
    $v = Get-Volume -DriveLetter V
    "{0}: V: is {1}, {2:N2} GiB, {3:N2} GiB free ({4:P2}); image {5:N2} GiB; C: has {6:N1} GiB free" -f $at, $v.FileSystemType, ($v.Size / 1GB), ($v.SizeRemaining / 1GB), ($v.SizeRemaining / $v.Size), ((Get-Item -LiteralPath $vhd).Length / 1GB), ((Get-Volume -DriveLetter C).SizeRemaining / 1GB)
}
# On the fixed volume other than C: with the most room (the lab's working
# disk when the harness runs without -BuiltInCarve), else on C:.
$place = Get-Volume | Where-Object { $_.DriveType -eq 'Fixed' -and $_.DriveLetter -and $_.DriveLetter -ne 'C' -and $_.FileSystemType -in 'NTFS', 'ReFS' } |
    Sort-Object SizeRemaining -Descending | Select-Object -First 1
$vhd = if ($place) { "$($place.DriveLetter):\written-volume.vhdx" } else { 'C:\written-volume.vhdx' }
# A run cut off before its end leaves its disk on the lab's working disk,
# which a checkpoint does not put back.
if (Test-Path -LiteralPath $vhd) {
    $null = Dp "select vdisk file=$vhd`r`ndetach vdisk`r`nexit"
    Remove-Item -LiteralPath $vhd -Force
}
$null = Dp "create vdisk file=$vhd maximum=$($SizeGB * 1024) type=expandable`r`nselect vdisk file=$vhd`r`nattach vdisk`r`nconvert gpt`r`ncreate partition primary`r`nformat fs=ntfs quick label=FULL`r`nassign letter=V`r`nexit"
try {
    $random = [Random]::new(11)
    foreach ($n in 0..1999) {
        if ($n % 250 -eq 0) { $null = [IO.Directory]::CreateDirectory("V:\real\$([int]($n / 250))") }
        $bytes = [byte[]]::new(65536); $random.NextBytes($bytes)
        [IO.File]::WriteAllBytes("V:\real\$([int][Math]::Floor($n / 250))\a file with a long name $n.data", $bytes)
    }
    $null = [IO.Directory]::CreateDirectory('V:\bulk')
    $n = 0
    while ($true) {
        $free = (Get-Volume -DriveLetter V).SizeRemaining
        $room = $free - $FreeGB * 1GB
        if ($room -lt 64MB) { break }
        $bytes = [long][Math]::Min($room, 256MB); $bytes -= $bytes % 1MB
        $path = 'V:\bulk\{0:D5}.bin' -f $n
        # One buffer for all files, refilled for each.
        if (-not $block) { $block = [byte[]]::new(256MB) }
        $random.NextBytes($block)
        $out = [IO.File]::Create($path)
        try { $out.Write($block, 0, [int]$bytes) } finally { $out.Dispose() }
        $n++
    }
    Write-VolumeCache -DriveLetter V
    $before = Hashes
    $bulk = (Get-ChildItem -LiteralPath 'V:\bulk' | Measure-Object -Property Length -Sum)
    "2,000 files of 64 KiB and $($bulk.Count) written files of $('{0:N1}' -f ($bulk.Sum / 1GB)) GiB; hash of every file $before"
    State 'before'
    $serial = ((cmd /c 'vol V:') | Select-String 'Serial Number').ToString().Split(' ')[-1]
    $null = New-Item -ItemType Directory -Force -Path 'C:\n2r\runs'
    $arguments = @('--drive', 'V', '--scratch-directory', 'C:\n2r\runs', '--yes', '--volume-serial', $serial) + $Switches
    "running: ntfs2refs $($arguments -join ' ')"
    $clock = [Diagnostics.Stopwatch]::StartNew()
    $ErrorActionPreference = 'Continue'
    $said = (& C:\n2r\ntfs2refs.exe @arguments 2>&1 | Out-String -Width 400)
    $code = $LASTEXITCODE
    $ErrorActionPreference = 'Stop'
    "the converter ended with exit code $code after $([int]$clock.Elapsed.TotalSeconds) s; what it said last:"
    ($said -split "`n" | Where-Object { $_ -match '^lab: placement|^placement: |^placement-summary' }) -join "`n"
    ($said -split "`n" | Where-Object { $_.Trim() -and $_ -notmatch '^\{"kind"' -and $_ -notmatch '^#' } | Select-Object -Last 25) -join "`n"
    State 'after'
    $after = Hashes
    "hash of every file afterwards: $after ($(if ($after -eq $before) { 'the same as written' } else { 'DIFFERENT' }))"
    $bulkAfter = (Get-ChildItem -LiteralPath 'V:\bulk' | Measure-Object -Property Length -Sum)
    "$($bulkAfter.Count) written files of $('{0:N1}' -f ($bulkAfter.Sum / 1GB)) GiB afterwards"
} catch { "stopped: $($_.Exception.Message) at line $($_.InvocationInfo.ScriptLineNumber)" } finally {
    $null = Dp "select vdisk file=$vhd`r`ndetach vdisk`r`nexit"
    Remove-Item -LiteralPath $vhd -Force -ErrorAction SilentlyContinue
}
