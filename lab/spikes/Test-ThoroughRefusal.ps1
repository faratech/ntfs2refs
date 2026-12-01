# Lab check for #357: a thorough run with no second disk, on a volume that
# cannot hold its working storage, is refused before anything is changed.
# Answers "n" to any question it is asked all the same, and lists the disk.
# Run in the lab VM's own Windows by Invoke-RunningWindowsAttempt.ps1
# -BuiltInCarve -GuestScript, which copies the converter to C:\n2r first.
$ErrorActionPreference = 'Continue'
function Layout([string]$at) {
    "--- $at"
    Get-Partition -DiskNumber (Get-Partition -DriveLetter C).DiskNumber | ForEach-Object {
        "partition {0}: {1:N2} GB, letter [{2}]" -f $_.PartitionNumber, ($_.Size / 1GB), $_.DriveLetter
    }
}
$serial = ((cmd /c 'vol C:') | Select-String 'Serial Number').ToString().Split(' ')[-1]
Layout 'before'
$printed = 'n', 'n' | & C:\n2r\ntfs2refs.exe --drive C --volume-serial $serial --verify thorough 2>&1 | Out-String -Width 400
"--- the converter (exit code $LASTEXITCODE)"
$printed
Layout 'after'
