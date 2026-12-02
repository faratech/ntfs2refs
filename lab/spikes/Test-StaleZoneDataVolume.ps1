# Lab trial: convert an NTFS data volume whose zone region holds old bytes.
#
# Since 2026-12-02 a conversion zeros only what the new file system has
# allocated, not the whole zone ReFS keeps for its metadata. A volume whose
# first gigabytes held files that were deleted keeps their bytes in clusters
# NTFS calls free; after the conversion they are clusters of ReFS's zone
# that nothing owns and that were not zeroed. Here: a 44 GB volume (the
# smallest with a zone), 6 GiB of random files written first (they land at
# the start), 2,000 small files and 10 GiB of random files after them, the
# first 6 GiB deleted; hashes; the conversion; hashes; then ReFS's metadata
# is grown through the zone with 100,000 small files in 1,000 directories,
# the volume is attached again, and everything is read and hashed again.
# Run in the lab VM's own Windows by Invoke-RunningWindowsAttempt.ps1 -GuestScript.
$ErrorActionPreference = 'Stop'
$SizeGB = 44
$StaleGB = 6
$KeptGB = 10
function Dp([string]$script) {
    $file = Join-Path $env:TEMP 'stale-dp.txt'
    Set-Content -LiteralPath $file -Encoding ASCII -Value $script
    (& diskpart.exe /s $file 2>&1 | Out-String)
}
function Hashes([string[]]$folders) {
    $sha = [Security.Cryptography.SHA256]::Create()
    $all = [IO.MemoryStream]::new()
    $files = foreach ($folder in $folders) { [IO.Directory]::GetFiles($folder, '*', 'AllDirectories') }
    foreach ($file in $files | Sort-Object) {
        $stream = [IO.File]::OpenRead($file)
        try { $digest = $sha.ComputeHash($stream) } finally { $stream.Dispose() }
        $all.Write($digest, 0, $digest.Length)
    }
    "{0} files, {1}" -f @($files).Count, [BitConverter]::ToString($sha.ComputeHash($all.ToArray())).Replace('-', '').Substring(0, 16)
}
function State([string]$at) {
    $v = Get-Volume -DriveLetter V
    "{0}: V: is {1}, {2:N2} GiB, {3:N2} GiB free; health {4}" -f $at, $v.FileSystemType, ($v.Size / 1GB), ($v.SizeRemaining / 1GB), $v.HealthStatus
}
$place = Get-Volume | Where-Object { $_.DriveType -eq 'Fixed' -and $_.DriveLetter -and $_.DriveLetter -ne 'C' -and $_.FileSystemType -in 'NTFS', 'ReFS' } |
    Sort-Object SizeRemaining -Descending | Select-Object -First 1
$vhd = if ($place) { "$($place.DriveLetter):\stale-volume.vhdx" } else { 'C:\stale-volume.vhdx' }
if (Test-Path -LiteralPath $vhd) {
    $null = Dp "select vdisk file=$vhd`r`ndetach vdisk`r`nexit"
    Remove-Item -LiteralPath $vhd -Force
}
$null = Dp "create vdisk file=$vhd maximum=$($SizeGB * 1024) type=expandable`r`nselect vdisk file=$vhd`r`nattach vdisk`r`nconvert gpt`r`ncreate partition primary`r`nformat fs=ntfs quick label=STALE`r`nassign letter=V`r`nexit"
try {
    $random = [Random]::new(17)
    $block = [byte[]]::new(256MB)
    function Fill([string]$folder, [int]$gib) {
        $null = [IO.Directory]::CreateDirectory($folder)
        foreach ($n in 0..($gib * 4 - 1)) {
            $random.NextBytes($block)
            $out = [IO.File]::Create(('{0}\{1:D4}.bin' -f $folder, $n))
            try { $out.Write($block, 0, $block.Length) } finally { $out.Dispose() }
        }
    }
    Fill 'V:\early' $StaleGB
    $small = [byte[]]::new(65536)
    foreach ($n in 0..1999) {
        if ($n % 250 -eq 0) { $null = [IO.Directory]::CreateDirectory("V:\real\$([int]($n / 250))") }
        $random.NextBytes($small)
        [IO.File]::WriteAllBytes("V:\real\$([int][Math]::Floor($n / 250))\a file with a long name $n.data", $small)
    }
    Fill 'V:\bulk' $KeptGB
    [IO.Directory]::Delete('V:\early', $true)
    Write-VolumeCache -DriveLetter V
    $before = Hashes 'V:\real', 'V:\bulk'
    "written: $StaleGB GiB of random files first (deleted), 2,000 small files and $KeptGB GiB kept; $before"
    State 'before'
    $serial = ((cmd /c 'vol V:') | Select-String 'Serial Number').ToString().Split(' ')[-1]
    $null = New-Item -ItemType Directory -Force -Path 'C:\n2r\runs'
    $arguments = @('--drive', 'V', '--scratch-directory', 'C:\n2r\runs', '--yes', '--volume-serial', $serial)
    "running: ntfs2refs $($arguments -join ' ')"
    $clock = [Diagnostics.Stopwatch]::StartNew()
    $ErrorActionPreference = 'Continue'
    $said = (& C:\n2r\ntfs2refs.exe @arguments 2>&1 | Out-String -Width 400)
    $code = $LASTEXITCODE
    $ErrorActionPreference = 'Stop'
    "the converter ended with exit code $code after $([int]$clock.Elapsed.TotalSeconds) s; what it said last:"
    ($said -split "`n" | Where-Object { $_.Trim() -and $_ -notmatch '^\{"kind"' -and $_ -notmatch '^#' } | Select-Object -Last 15) -join "`n"
    State 'after'
    $after = Hashes 'V:\real', 'V:\bulk'
    "hash of the files afterwards: $after ($(if ($after -eq $before) { 'the same as written' } else { 'DIFFERENT' }))"
    # ReFS's metadata grown through the zone.
    $tiny = [byte[]]::new(3000)
    foreach ($d in 0..999) {
        $dir = "V:\grow\$d"
        $null = [IO.Directory]::CreateDirectory($dir)
        foreach ($f in 0..99) { $random.NextBytes($tiny); [IO.File]::WriteAllBytes("$dir\grown file number $f.dat", $tiny) }
    }
    Write-VolumeCache -DriveLetter V
    $grown = Hashes 'V:\grow'
    "grown: 100,000 files of 3,000 bytes in 1,000 directories; $grown"
    $null = Dp "select vdisk file=$vhd`r`ndetach vdisk`r`nexit"
    $null = Dp "select vdisk file=$vhd`r`nattach vdisk`r`nexit"
    Start-Sleep -Seconds 3
    $volume = Get-Volume -FileSystemLabel 'STALE' -ErrorAction SilentlyContinue
    if (-not $volume) { throw 'attached again: no volume labelled STALE (RAW?)' }
    if ("$($volume.DriveLetter)" -ne 'V') { $volume | Get-Partition | Set-Partition -NewDriveLetter V }
    State 'attached again'
    $again = Hashes 'V:\real', 'V:\bulk'
    $grownAgain = Hashes 'V:\grow'
    "after attaching again: files $(if ($again -eq $before) { 'the same as written' } else { "DIFFERENT ($again)" }); grown files $(if ($grownAgain -eq $grown) { 'the same' } else { "DIFFERENT ($grownAgain)" })"
    $events = Get-WinEvent -LogName 'Microsoft-Windows-ReFS/Operational' -ErrorAction SilentlyContinue |
        Where-Object { $_.LevelDisplayName -in 'Error', 'Critical' -and $_.TimeCreated -gt (Get-Date).AddHours(-2) }
    "ReFS errors and critical events in its log: $(@($events).Count)"
    $events | Select-Object -First 5 | ForEach-Object { "  $($_.Id): $($_.Message -replace '\s+', ' ')" }
} catch { "stopped: $($_.Exception.Message) at line $($_.InvocationInfo.ScriptLineNumber)" } finally {
    $null = Dp "select vdisk file=$vhd`r`ndetach vdisk`r`nexit"
    Remove-Item -LiteralPath $vhd -Force -ErrorAction SilentlyContinue
}
