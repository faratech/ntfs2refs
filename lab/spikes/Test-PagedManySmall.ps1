# Lab trial: a data volume of very many small files converted with
# placement's ceiling held to 300 (N2R_LAB_PLACEMENT_SLOTS), so that every
# structure placement holds per file (desired runs, the shadow's tracked
# mappings, deferred holes and steps, the evacuation's moves, the kept
# coordinates) goes past it and takes the paged and streamed path a volume
# of millions of files takes on a machine of little memory.
#
# A 44 GB NTFS volume on the largest volume other than C: (C: when there
# is none) gets 30,000 files of 8 KiB to 40 KiB of random bytes in 300
# directories and 5 GiB of larger files, most of the volume left free.
# Every file is hashed before and after; the converter's placement lines
# say which structures were kept in working storage.
#
# Run in the lab VM's own Windows by Invoke-RunningWindowsAttempt.ps1
# -GuestScript (lab\Invoke-NoScratchRound.ps1 case data-paged-small),
# which copies the converter to C:\n2r first.
$ErrorActionPreference = 'Stop'
$SizeGB = 44        # the volume
$SmallFiles = 30000 # files of 8 KiB to 40 KiB
$Directories = 300  # they are spread over
$LargeGB = 5        # larger files, 64 MiB to 256 MiB each
$Switches = @()
$env:N2R_LAB_PLACEMENT_SLOTS = '300'
function Dp([string]$script) {
    $file = Join-Path $env:TEMP 'many-small-dp.txt'
    Set-Content -LiteralPath $file -Encoding ASCII -Value $script
    (& diskpart.exe /s $file 2>&1 | Out-String)
}
function Hashes {
    $sha = [Security.Cryptography.SHA256]::Create()
    $all = [IO.MemoryStream]::new()
    foreach ($file in [IO.Directory]::GetFiles('V:\small', '*', 'AllDirectories') + [IO.Directory]::GetFiles('V:\large') | Sort-Object) {
        # Streamed: a large file is up to 256 MiB.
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
$place = Get-Volume | Where-Object { $_.DriveType -eq 'Fixed' -and $_.DriveLetter -and $_.DriveLetter -ne 'C' -and $_.FileSystemType -in 'NTFS', 'ReFS' } |
    Sort-Object SizeRemaining -Descending | Select-Object -First 1
$vhd = if ($place) { "$($place.DriveLetter):\many-small-volume.vhdx" } else { 'C:\many-small-volume.vhdx' }
# A run cut off before its end leaves its disk on the lab's working disk,
# which a checkpoint does not put back.
if (Test-Path -LiteralPath $vhd) {
    $null = Dp "select vdisk file=$vhd`r`ndetach vdisk`r`nexit"
    Remove-Item -LiteralPath $vhd -Force
}
$null = Dp "create vdisk file=$vhd maximum=$($SizeGB * 1024) type=expandable`r`nselect vdisk file=$vhd`r`nattach vdisk`r`nconvert gpt`r`ncreate partition primary`r`nformat fs=ntfs quick label=SMALL`r`nassign letter=V`r`nexit"
try {
    $random = [Random]::new(29)
    $clock = [Diagnostics.Stopwatch]::StartNew()
    foreach ($d in 0..($Directories - 1)) { $null = [IO.Directory]::CreateDirectory("V:\small\$d") }
    $buffer = [byte[]]::new(40KB)
    $smallBytes = 0L
    foreach ($n in 0..($SmallFiles - 1)) {
        # 8 KiB to 40 KiB, in whole KiB, so most are a few clusters.
        $length = 8KB + $random.Next(0, 33) * 1KB
        $random.NextBytes($buffer)
        $out = [IO.File]::Create("V:\small\$($n % $Directories)\file $n.data")
        try { $out.Write($buffer, 0, $length) } finally { $out.Dispose() }
        $smallBytes += $length
    }
    "$SmallFiles small files of $('{0:N2}' -f ($smallBytes / 1GB)) GiB in $Directories directories after $([int]$clock.Elapsed.TotalSeconds) s"
    $null = [IO.Directory]::CreateDirectory('V:\large')
    $block = [byte[]]::new(256MB)
    $written = 0L
    $n = 0
    while ($written -lt $LargeGB * 1GB) {
        $bytes = [long](64MB * (1 + $random.Next(0, 4)))
        $bytes = [Math]::Min($bytes, $LargeGB * 1GB - $written)
        $random.NextBytes($block)
        $out = [IO.File]::Create(('V:\large\{0:D4}.bin' -f $n))
        try { $out.Write($block, 0, [int]$bytes) } finally { $out.Dispose() }
        $written += $bytes
        $n++
    }
    "$n larger files of $('{0:N2}' -f ($written / 1GB)) GiB; $('{0:N2}' -f (($smallBytes + $written) / 1GB)) GiB written in all"
    Write-VolumeCache -DriveLetter V
    $before = Hashes
    "hash of every file $before"
    State 'before'
    $serial = ((cmd /c 'vol V:') | Select-String 'Serial Number').ToString().Split(' ')[-1]
    $null = New-Item -ItemType Directory -Force -Path 'C:\n2r\runs'
    $arguments = @('--drive', 'V', '--scratch-directory', 'C:\n2r\runs', '--yes', '--volume-serial', $serial) + $Switches
    "running: ntfs2refs $($arguments -join ' ') with N2R_LAB_PLACEMENT_SLOTS=$env:N2R_LAB_PLACEMENT_SLOTS"
    $clock = [Diagnostics.Stopwatch]::StartNew()
    $ErrorActionPreference = 'Continue'
    $said = (& C:\n2r\ntfs2refs.exe @arguments 2>&1 | Out-String -Width 400)
    $code = $LASTEXITCODE
    $ErrorActionPreference = 'Stop'
    "the converter ended with exit code $code after $([int]$clock.Elapsed.TotalSeconds) s"
    'what placement said:'
    ($said -split "`n" | Where-Object { $_ -match '^lab: placement|^placement|placement-summary' }) -join "`n"
    'what it said last:'
    ($said -split "`n" | Where-Object { $_.Trim() -and $_ -notmatch '^\{"kind"' -and $_ -notmatch '^#' } | Select-Object -Last 25) -join "`n"
    State 'after'
    $after = Hashes
    "hash of every file afterwards: $after ($(if ($after -eq $before) { 'the same as written' } else { 'DIFFERENT' }))"
    $count = ([IO.Directory]::GetFiles('V:\small', '*', 'AllDirectories')).Count + ([IO.Directory]::GetFiles('V:\large')).Count
    "$count files afterwards"
} catch { "stopped: $($_.Exception.Message) at line $($_.InvocationInfo.ScriptLineNumber)" } finally {
    $null = Dp "select vdisk file=$vhd`r`ndetach vdisk`r`nexit"
    Remove-Item -LiteralPath $vhd -Force -ErrorAction SilentlyContinue
}
