<#
.SYNOPSIS
Record the copy-based reference job on the image made by Test-VhdxConversion.ps1.
.DESCRIPTION
Use only in the disposable control guest. This is a separate, opt-in trial.
The timer includes copying the file, attaching it, converting, verification,
detachment and publication. Both sides need separate identical manifest reports.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$FixtureRecords,
    [Parameter(Mandatory)][string]$ReferenceTools,
    [Parameter(Mandatory)][string]$Records
)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
if ((Get-Volume -DriveLetter C).FileSystemLabel -ne 'N2R_BOOTOS') { throw 'Requires the disposable lab control OS' }
$spec = Get-Content -LiteralPath "$FixtureRecords\image.json" -Raw | ConvertFrom-Json
$candidate = Get-Content -LiteralPath "$FixtureRecords\verdict.json" -Raw | ConvertFrom-Json
if ($candidate.verify -ne 'fast' -or $candidate.outcome -ne 'converted' -or $candidate.manifest.result -ne 'identical') { throw 'Expected a completed fast candidate job' }
if (!$candidate.PSObject.Properties['recheck_everything'] -or $candidate.recheck_everything -isnot [bool]) {
    throw 'The candidate must record whether it repeated all verification checks'
}
if (!$candidate.input_unchanged -or !$candidate.output_detached -or $spec.sha256 -ne $candidate.input_sha256 -or
    (Get-DiskImage -ImagePath $spec.input).Attached -or
    (Get-DiskImage -ImagePath $spec.output).Attached -or (Get-FileHash -LiteralPath $spec.input).Hash -ne $spec.sha256) { throw 'The input or its attachment state differs' }
if ($Records -notmatch '^[A-Za-z]:\\[a-zA-Z0-9_\\ -]+$' -or (Test-Path -LiteralPath $Records)) { throw 'Expected a new local trial folder' }
$converter = Join-Path $ReferenceTools 'ntfs2refs.exe'
$manifest = Join-Path $ReferenceTools 'lab-volume-manifest.exe'
$sha = (Get-FileHash -LiteralPath $converter).Hash
$manifestSha = (Get-FileHash -LiteralPath $manifest).Hash
$null = New-Item -ItemType Directory -Path $Records
$work = (Get-Volume -FilePath $Records -ErrorAction Stop).UniqueId
$candidateWork = (Get-Volume -FilePath $FixtureRecords -ErrorAction Stop).UniqueId
$hostVolume = Get-Volume -FilePath $spec.output -ErrorAction Stop
if (!$work -or $work -ne $candidateWork -or !$hostVolume.UniqueId -or $hostVolume.FileSystem -ne $candidate.host_filesystem -or
    ($candidate.PSObject.Properties['work_volume'] -and $candidate.work_volume -ne $work)) {
    throw 'The reference must use the same working volume and output filesystem as the candidate'
}
$outputDirectory = Split-Path -Parent $spec.output
$trial = [guid]::NewGuid().ToString('N')
$partial = Join-Path $outputDirectory "reference-$trial.partial.vhdx"
$final = Join-Path $outputDirectory "reference-$trial.vhdx"
function Get-ReferenceVolume([string]$Image, [string]$Filesystem) {
    $disk = @(Get-DiskImage -ImagePath $Image | Get-Disk)
    if ($disk.Count -ne 1 -or $disk[0].IsBoot -or $disk[0].IsSystem -or $disk[0].BusType -ne 'File Backed Virtual' -or
        $disk[0].Size -ne $spec.capacity -or $disk[0].PartitionStyle -ne $spec.style -or
        $disk[0].LogicalSectorSize -ne $spec.sectors -or $disk[0].PhysicalSectorSize -ne $spec.physical) { throw 'Unexpected attached reference disk' }
    $part = Get-Partition -DiskNumber $disk[0].Number -PartitionNumber $spec.partition
    $volume = $part | Get-Volume
    if (!$volume.DriveLetter -or $volume.FileSystemLabel -ne 'N2R_IMAGE' -or $volume.FileSystemType -ne $Filesystem) { throw 'Unexpected reference volume' }
    if ($Filesystem -eq 'ReFS' -and $volume.AllocationUnitSize -ne $candidate.target_cluster_bytes) { throw 'Wrong converted cluster geometry' }
    $volume
}
$options = @('--yes','--volume-serial',$spec.serial,'--scratch-directory',$Records,'--verify','fast','--target-cluster-bytes',"$($candidate.target_cluster_bytes)",'--progress','text')
$compare = [bool](Select-String -LiteralPath "$FixtureRecords\convert.out" -SimpleMatch 'Listing the converted volume and comparing' -Quiet)
if ($candidate.PSObject.Properties['compare_listing'] -and
    ($candidate.compare_listing -isnot [bool] -or $candidate.compare_listing -ne $compare)) {
    throw 'The candidate listing option and its output disagree'
}
if ($compare) { $options += '--compare-listing' }
if ($candidate.recheck_everything) { $options += '--recheck-everything' }
$timer = [Diagnostics.Stopwatch]::StartNew()
[IO.File]::Copy($spec.input, $partial, $false)
$null = Mount-DiskImage -ImagePath $partial -Access ReadWrite
try {
    $vol = Get-ReferenceVolume $partial 'NTFS'
    $arguments = @('--drive',"$($vol.DriveLetter)",'--partition',"$($spec.partition)") + $options
    $quoted = ($arguments | ForEach-Object { '"' + $_ + '"' }) -join ' '
    $process = Start-Process -FilePath $converter -ArgumentList $quoted -WindowStyle Hidden -PassThru -Wait -RedirectStandardOutput "$Records\stdout.log" -RedirectStandardError "$Records\stderr.log"
    if ($process.ExitCode -ne 0) { throw "Reference conversion exited $($process.ExitCode)" }
    $null = Get-ReferenceVolume $partial 'ReFS'
} finally { Dismount-DiskImage -ImagePath $partial | Out-Null }
$null = Mount-DiskImage -ImagePath $partial -Access ReadOnly
try { $null = Get-ReferenceVolume $partial 'ReFS' }
finally { Dismount-DiskImage -ImagePath $partial | Out-Null }
if ((Get-DiskImage -ImagePath $partial).Attached) { throw 'Reference image remains attached' }
[IO.File]::Move($partial,$final)
$timer.Stop()
# The independent acceptance listing is outside the job clock on both sides.
$null = Mount-DiskImage -ImagePath $final -Access ReadOnly
try {
    $result = Get-ReferenceVolume $final 'ReFS'
    & $manifest capture --root "$($result.DriveLetter):\" --output "$Records\after.jsonl"
    if ($LASTEXITCODE) { throw 'Cannot capture reference listing' }
} finally { Dismount-DiskImage -ImagePath $final | Out-Null }
& $manifest compare --before "$FixtureRecords\before.jsonl" --after "$Records\after.jsonl" --report "$Records\report.json" --short-names-dropped
if ($LASTEXITCODE -or (Get-FileHash -LiteralPath $spec.input).Hash -ne $spec.sha256 -or (Get-DiskImage -ImagePath $final).Attached) { throw 'Independent reference verification failed' }
$published = Get-Volume -FilePath $final -ErrorAction Stop
if ($published.UniqueId -ne $hostVolume.UniqueId -or (Get-Volume -FilePath $Records -ErrorAction Stop).UniqueId -ne $work) {
    throw 'Reference output or working volume changed'
}
[ordered]@{
    converter_sha256 = $sha
    listing_tool_sha256 = $manifestSha
    verify = 'fast'
    outcome = 'converted'
    manifest = @{result='identical'}
    host_filesystem = $published.FileSystem
    work_volume = $work
    compare_listing = $compare
    recheck_everything = $candidate.recheck_everything
    target_cluster_bytes = $candidate.target_cluster_bytes
    input_sha256 = $spec.sha256
    input_unchanged = $true
    output_detached = $true
    reference_method = 'copy-attach-convert-verify-detach-publish'
    output = $final
    active_seconds = $timer.Elapsed.TotalSeconds
} | ConvertTo-Json -Depth 4 | Set-Content -LiteralPath "$Records\verdict.json" -Encoding UTF8
