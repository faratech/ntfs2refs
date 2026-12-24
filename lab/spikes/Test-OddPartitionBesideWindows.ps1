# Lab look at a data partition beside the running Windows whose length is no
# whole number of 4 KiB units: the run shrinks it, after a question, and only
# then can read it. Every run ends at a refusal or at the answer "n"; what
# each says of the shrink is to be read in guest-script.txt. Run by
# Invoke-RunningWindowsAttempt.ps1 -DataPartitionGB 10 -DataLongNames 200
# -GuestScript.
$ErrorActionPreference = 'Continue'
$exe = 'C:\n2r\ntfs2refs.exe'
$letter = "$((Get-Volume | Where-Object FileSystemLabel -EQ 'N2R_DATA' | Select-Object -First 1).DriveLetter)"
$serial = ((cmd /c "vol ${letter}:") | Select-String 'Serial Number').ToString().Split(' ')[-1]
function Size { (Get-Partition -DriveLetter $letter).Size }
"made: $(Size)"
Resize-Partition -DriveLetter $letter -Size ((Size) - 2097152 - 1536)
"odd: $(Size), over 4096: $((Size) % 4096)"
function Run([string]$name, [string[]]$answers, [string[]]$more) {
    "=== $name; before $(Size)"
    $printed = $answers | & $exe --drive $letter --volume-serial $serial @more 2>&1 | Out-String -Width 4000
    "ended with $LASTEXITCODE; after $(Size)"
    ($printed -split "`r?`n" | Where-Object { $_ -and $_ -notmatch '^#|timing|CategoryInfo|FullyQual|~~~|^At line|^\+|"kind"' }) -join "`n"
}
Run 'check' @() @('--check')
Run 'declined at the alignment' @('n') @()
Run 'short names refused after the alignment' @('y') @('--short-names', 'refuse')
Run 'aligned now, declined at the shrink of C:' @('n') @()
Resize-Partition -DriveLetter $letter -Size ((Size) - 2097152 - 1536)
"odd again: $(Size)"
Run 'aligned, declined at the shrink of C:' @('y', 'n') @()
Resize-Partition -DriveLetter $letter -Size ((Size) - 2097152 - 1536)
"odd again: $(Size)"
Run 'aligned, declined at the restart' @('y', 'y', 'n') @()
"files: $((Get-ChildItem "${letter}:\data" -Recurse -File).Count); health $((Get-Volume -DriveLetter $letter).HealthStatus)"
