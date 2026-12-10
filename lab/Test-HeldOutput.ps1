# Converts a small NTFS volume with the converter's output held: its stdout
# and stderr are pipes that nobody reads until the conversion is over, as a
# console window with text selected in it takes nothing. Says whether the
# volume became ReFS while the output was held, and what the converter said
# once it was read.
param(
    [Parameter(Mandatory)][string]$Converter,
    [string]$Directory = 'C:\n2r-held',
    [ValidatePattern('^[A-Za-z]$')][string]$Letter = 'T',
    [ValidatePattern('^[A-Za-z]$')][string]$ScratchLetter = 'S',
    [int]$Files = 3000,
    [int]$WaitSeconds = 900
)
$ErrorActionPreference = 'Stop'
$null = New-Item -ItemType Directory -Force $Directory
function New-TestDisk([string]$path, [int]$megabytes, [string]$letter, [string]$label) {
    $script = Join-Path $Directory 'diskpart.txt'
    "create vdisk file=`"$path`" maximum=$megabytes type=expandable" | Set-Content $script -Encoding ascii
    $said = diskpart /s $script | Out-String
    if ($LASTEXITCODE -ne 0) { throw "diskpart: $said" }
    $disk = Mount-DiskImage -ImagePath $path -NoDriveLetter -PassThru | Get-Disk
    Initialize-Disk -Number $disk.Number -PartitionStyle GPT
    $partition = New-Partition -DiskNumber $disk.Number -UseMaximumSize -DriveLetter $letter
    $null = Format-Volume -Partition $partition -FileSystem NTFS -NewFileSystemLabel $label -Confirm:$false -Force
    $null = fsutil 8dot3name set "${letter}:" 1
}
$source = Join-Path $Directory 'source.vhdx'
$scratch = Join-Path $Directory 'scratch.vhdx'
$result = [ordered]@{ converter = $Converter }
try {
    New-TestDisk $source 4096 $Letter 'held'
    New-TestDisk $scratch 32768 $ScratchLetter 'scratch'
    # Small files in a few directories, and one larger.
    $bytes = New-Object byte[] 6000
    (New-Object Random 7).NextBytes($bytes)
    foreach ($at in 0..($Files - 1)) {
        $folder = "${Letter}:\d$($at % 40)"
        if ($at -lt 40) { $null = New-Item -ItemType Directory -Force $folder }
        [IO.File]::WriteAllBytes("$folder\file-$at.bin", $bytes)
    }
    $large = New-Object byte[] (64MB)
    (New-Object Random 8).NextBytes($large)
    [IO.File]::WriteAllBytes("${Letter}:\large.bin", $large)
    $serial = ((cmd /c vol "${Letter}:") -match 'Serial' -split ' ')[-1]
    $status = Join-Path $Directory 'status'
    $null = New-Item -ItemType Directory -Force $status

    $start = New-Object Diagnostics.ProcessStartInfo
    $start.FileName = $Converter
    $start.Arguments = "--drive $Letter --scratch-directory ${ScratchLetter}:\runs --yes --volume-serial $serial --progress text --status-directory `"$status`""
    $start.UseShellExecute = $false
    $start.RedirectStandardOutput = $true
    $start.RedirectStandardError = $true
    $start.CreateNoWindow = $true
    $null = New-Item -ItemType Directory -Force "${ScratchLetter}:\runs"
    $began = Get-Date
    $process = [Diagnostics.Process]::Start($start)
    # Nobody reads either pipe until the volume is ReFS or the wait is over.
    $converted = $false; $last = $null
    while (((Get-Date) - $began).TotalSeconds -lt $WaitSeconds) {
        Start-Sleep -Milliseconds 2000
        $now = Get-Content (Join-Path $status 'status.json') -Raw -ErrorAction SilentlyContinue
        if ($now) { $last = $now }
        if ($last -and ($last | ConvertFrom-Json).ended) { $converted = $true; break }
        if ($process.HasExited) { break }
    }
    $result.seconds_until_the_run_ended = [int]((Get-Date) - $began).TotalSeconds
    $result.run_ended_while_output_was_held = $converted
    $result.process_exited_before_its_output_was_read = $process.HasExited
    $result.last_status = if ($last) { $last | ConvertFrom-Json } else { $null }
    if (-not $converted -and -not $process.HasExited) {
        # It never got there: what it was doing, then an end to it.
        $process.Kill()
        $null = $process.WaitForExit(15000)
    }
    # Now the output is read.
    $out = $process.StandardOutput.ReadToEndAsync()
    $err = $process.StandardError.ReadToEndAsync()
    $exited = $process.WaitForExit(60000)
    $result.exited_once_read = $exited
    $result.exit_code = if ($exited) { $process.ExitCode } else { $null }
    $outText = if ($out.Wait(30000)) { $out.Result } else { '' }
    $errText = if ($err.Wait(30000)) { $err.Result } else { '' }
    [IO.File]::WriteAllText((Join-Path $Directory 'stdout.txt'), $outText)
    [IO.File]::WriteAllText((Join-Path $Directory 'stderr.txt'), $errText)
    $result.stdout_bytes = $outText.Length
    $result.stderr_bytes = $errText.Length
    $result.held_note = [string](($outText + "`n" + $errText) -split "`n" | Where-Object { $_ -like '*this output was held for*' } | Select-Object -First 1)
    $result.last_stdout_line = [string]($outText.TrimEnd() -split "`n" | Select-Object -Last 1)
    $result.error_line = [string]($errText -split "`n" | Where-Object { $_ -like 'error:*' } | Select-Object -First 1)
    Start-Sleep -Seconds 3
    $result.file_system = [string](Get-Volume -DriveLetter $Letter -ErrorAction SilentlyContinue).FileSystem
    $result.files_after = @(Get-ChildItem "${Letter}:\" -Recurse -File -ErrorAction SilentlyContinue).Count
} finally {
    Get-Process | Where-Object { $_.Path -eq $Converter } | Stop-Process -Force -ErrorAction SilentlyContinue
    foreach ($image in $scratch, $source) {
        # A run that was cut off leaves the volume it built attached.
        Get-ChildItem "${ScratchLetter}:\runs" -Recurse -Filter '*.vhdx' -ErrorAction SilentlyContinue | ForEach-Object { try { Dismount-DiskImage -ImagePath $_.FullName -ErrorAction Stop | Out-Null } catch { } }
        try { Dismount-DiskImage -ImagePath $image -ErrorAction Stop | Out-Null } catch { }
    }
}
$result | ConvertTo-Json -Depth 4
