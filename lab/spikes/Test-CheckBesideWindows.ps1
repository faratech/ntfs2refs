# Lab check for #598 and #599: what a data partition beside the running
# Windows is told before any restart, by --check and by the run itself.
# Nothing here restarts the VM: every run ends at a refusal or at the answer
# "n". Run in the lab VM's own Windows by Invoke-RunningWindowsAttempt.ps1
# -DataPartitionGB 10 -DataLongNames 200 -GuestScript, which makes the
# partition (N2R_DATA) and copies the converter to C:\n2r first.
# A case that does not end as expected is printed as DIFFERENT.
$ErrorActionPreference = 'Continue'
$exe = 'C:\n2r\ntfs2refs.exe'
$volume = Get-Volume | Where-Object FileSystemLabel -EQ 'N2R_DATA' | Select-Object -First 1
$letter = "$($volume.DriveLetter)"
$serial = ((cmd /c "vol ${letter}:") | Select-String 'Serial Number').ToString().Split(' ')[-1]
$windowsBytes = (Get-Partition -DriveLetter C).Size
$script:wrong = 0

function Files { (Get-ChildItem -LiteralPath "${letter}:\data" -Recurse -File | Measure-Object -Property Length -Sum | ForEach-Object { "$($_.Count) files, $($_.Sum) bytes" }) }
$filesBefore = Files

# One run of the converter: its exit code, and texts it has to print or must
# not print.
function Test-Case([string]$Name, [string[]]$Arguments, [int]$Exit, [string[]]$Says = @(), [string[]]$Never = @(), [string[]]$Answers = @()) {
    $clock = [Diagnostics.Stopwatch]::StartNew()
    $printed = if ($Answers) { $Answers | & $exe @Arguments 2>&1 | Out-String -Width 4000 } else { & $exe @Arguments 2>&1 | Out-String -Width 4000 }
    $code = $LASTEXITCODE
    $flat = $printed -replace '\s+', ' '
    $faults = @()
    if ($code -ne $Exit) { $faults += "ended with $code instead of $Exit" }
    foreach ($text in $Says) { if (-not $flat.Contains($text)) { $faults += "did not say: $text" } }
    foreach ($text in $Never) { if ($flat.Contains($text)) { $faults += "said: $text" } }
    if ($flat.Contains('Restarting in')) { $faults += 'started a restart' }
    if ($faults) { $script:wrong++ }
    '=== {0}: {1} (ended with {2}, {3:N1} s): ntfs2refs {4}' -f $Name, $(if ($faults) { "DIFFERENT: $($faults -join '; ')" } else { 'ok' }), $code, $clock.Elapsed.TotalSeconds, ($Arguments -join ' ')
    # The banner is the same every time.
    ($printed -split "`r?`n" | Where-Object { $_ -and $_ -notmatch '^#' }) -join "`n"
}

$run = @('--drive', $letter, '--volume-serial', $serial)
$note = '8.3 short name'
$restart = 'A conversion restarts the PC into Windows'' recovery environment'

"${letter}: $filesBefore; short names on it: $((cmd /c "dir ${letter}:\data\names /x /a-d" | Select-String '~').Count)"
Test-Case 'check' @('--drive', $letter, '--check') 0 @($restart, $note) @('A conversion would refuse this volume', 'could be converted as a Windows', 'Working files:')
Test-Case 'check, a working directory with other slashes' @('--drive', $letter, '--check', '--scratch-directory', 'C:/n2r/check/new') 0 @($restart, $note, 'C:\n2r\check\new')
Test-Case 'check, short names refused' @('--drive', $letter, '--check', '--short-names', 'refuse') 3 @($restart, $note)
Test-Case 'check of the running Windows' @('--drive', 'C', '--check') 5 @('This is the Windows you are using', '--diagnose') @('A conversion would refuse this volume')
Test-Case 'run, short names refused' ($run + '--yes', '--short-names', 'refuse') 1 @("${letter}: is refused, and the PC does not restart", $note)
Test-Case 'run, declined at the shrink' $run 0 @($note, 'Nothing was changed') @() @('n')
Test-Case 'run, declined at the restart' $run 0 @($note, "Restart now to convert ${letter}:? [y/N]") @() @('y', 'n')
Test-Case 'diagnosis, short names refused' ($run + '--yes', '--diagnose', '--short-names', 'refuse') 3 @('The diagnosis stops here', $note)
Test-Case 'Windows, short names' @('--drive', 'C', '--yes', '--volume-serial', '0000-0000', '--short-names', 'drop') 1

# A file ReFS has no form for: named before the restart.
$packed = "${letter}:\data\packed file.txt"
[IO.File]::WriteAllText($packed, ('n2r ' * 65536))
$null = & compact.exe /c /exe:xpress4k $packed
Test-Case 'check, a file WOF keeps compressed' @('--drive', $letter, '--check') 3 @('packed file.txt')
Test-Case 'run, a file WOF keeps compressed' ($run + '--yes') 1 @("${letter}: is refused, and the PC does not restart", 'packed file.txt')
Remove-Item -LiteralPath $packed -Force

# A file marked TEMPORARY, which ReFS has no form for: it goes with the
# program that deletes it on closing, and otherwise refuses the partition.
$temporary = "${letter}:\data\program's own.tmp"
# (Named by its type: Windows PowerShell takes a string for another overload.)
$held = [IO.FileStream]::new($temporary, [IO.FileMode]::CreateNew, [IO.FileAccess]::ReadWrite, [IO.FileShare]'ReadWrite, Delete', 4096, [IO.FileOptions]::DeleteOnClose)
$held.Write([byte[]]::new(65536), 0, 65536); $held.Flush($true)
[IO.File]::SetAttributes($temporary, 'Temporary')
Test-Case 'check, a temporary file a program holds' @('--drive', $letter, '--check') 0 @($restart, "1 temporary file(s) are held open by a running program", "program's own.tmp")
$held.Dispose()
if (Test-Path -LiteralPath $temporary) { $script:wrong++; '=== the program''s temporary file: DIFFERENT: it is still there' }
[IO.File]::WriteAllBytes($temporary, [byte[]]::new(65536))
[IO.File]::SetAttributes($temporary, 'Temporary')
Test-Case 'check, a temporary file that stays' @('--drive', $letter, '--check') 3 @("program's own.tmp", 'TEMPORARY')
Remove-Item -LiteralPath $temporary -Force

# A restore point's shadow copy on the Windows volume, which the recovery
# environment refuses the partition beside it for.
$made = Invoke-CimMethod -ClassName Win32_ShadowCopy -MethodName Create -Arguments @{ Volume = 'C:\'; Context = 'ClientAccessible' }
"shadow copy of C: made: result $($made.ReturnValue), $($made.ShadowID)"
Test-Case 'check, a shadow copy on C:' @('--drive', $letter, '--check') 3 @('the volume C:\, which shares disk', 'vssadmin delete shadows /for=C:')
Test-Case 'run, a shadow copy on C:' ($run + '--yes') 1 @("${letter}: is refused, and the PC does not restart", 'vssadmin delete shadows /for=C:')
Get-CimInstance Win32_ShadowCopy | Where-Object ID -EQ $made.ShadowID | Remove-CimInstance
Test-Case 'check, the shadow copy deleted' @('--drive', $letter, '--check') 0 @($restart)

# A volume that is written to all the time: whatever the check concludes, it
# is not a refusal that comes only from the writing.
$writer = Start-Job -ArgumentList "${letter}:\data\busy" -ScriptBlock {
    param($folder)
    $null = [IO.Directory]::CreateDirectory($folder)
    for ($n = 0; ; $n++) { [IO.File]::WriteAllText("$folder\written $($n % 2000).txt", "$n"); if ($n % 3 -eq 0) { [IO.File]::Delete("$folder\written $(($n * 7) % 2000).txt") } }
}
Start-Sleep -Seconds 3
$printed = & $exe --drive $letter --check 2>&1 | Out-String -Width 4000
$code = $LASTEXITCODE
if ($code -notin 0, 5) { $script:wrong++ }
"=== check while the volume is written to: $(if ($code -in 0, 5) { 'ok' } else { 'DIFFERENT' }) (ended with $code)"
($printed -split "`r?`n" | Where-Object { $_ -and $_ -notmatch '^#' }) -join "`n"
Stop-Job $writer; Remove-Job $writer -Force
Remove-Item -LiteralPath "${letter}:\data\busy" -Recurse -Force

$filesAfter = Files
$left = @(Get-Volume | Where-Object FileSystemLabel -In 'N2R_WORK', 'N2R_BOOT').Count
if ($filesAfter -ne $filesBefore -or $left -or (Get-Partition -DriveLetter C).Size -ne $windowsBytes) { $script:wrong++; "=== afterwards: DIFFERENT: $filesAfter; $left working partition(s) left; C: $((Get-Partition -DriveLetter C).Size) bytes, before $windowsBytes" }
else { "=== afterwards: ok: $filesAfter; no working partition left; C: has its size" }
"cases that did not end as expected: $($script:wrong)"
