# Lab check for #354: a run that ends between the shrink and the restart
# gives its partitions back at once. Answers "y" to the shrink and "n" to the
# restart, then lists the disk.
# Run in the lab VM's own Windows by Invoke-RunningWindowsAttempt.ps1
# -BuiltInCarve -GuestScript, which copies the converter to C:\n2r first.
$ErrorActionPreference = 'Continue'
function Layout([string]$at) {
    "--- $at"
    Get-Partition -DiskNumber (Get-Partition -DriveLetter C).DiskNumber | ForEach-Object {
        $volume = $_ | Get-Volume -ErrorAction SilentlyContinue
        "partition {0}: {1:N2} GB, letter [{2}], label [{3}] {4}" -f $_.PartitionNumber, ($_.Size / 1GB), $_.DriveLetter, $volume.FileSystemLabel, $volume.FileSystem
    }
    "carve record present: $(Test-Path -LiteralPath 'C:\ProgramData\ntfs2refs\same-disk\carve.json')"
}
$serial = ((cmd /c 'vol C:') | Select-String 'Serial Number').ToString().Split(' ')[-1]
Layout 'before'
$printed = 'y', 'n' | & C:\n2r\ntfs2refs.exe --drive C --volume-serial $serial 2>&1 | Out-String -Width 400
"--- the converter (exit code $LASTEXITCODE)"
$printed
Layout 'after'
Get-ChildItem -LiteralPath 'C:\ProgramData\ntfs2refs' -Recurse -ErrorAction SilentlyContinue | ForEach-Object { $_.FullName }
