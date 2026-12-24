# The laboratory round of the plan "convert any volume, fast, with no scratch":
# every case on the Windows 11 data VMs given (by default the first, one case
# at a time), one case per VM, each started only when the host disk has room.
#
#   .\Invoke-NoScratchRound.ps1 -Binary D:\code\ntfs2refs\.lab\builds\<build>\ntfs2refs.exe
#
# Each case is an Invoke-RunningWindowsAttempt.ps1 run named <Prefix>-<case>;
# its records are in .lab\hyperv\attempts\<name>. At the end a table of
# outcomes, with each case's least free working storage, the placement
# summary and the measurement of data in the zone, is printed and written to
# .lab\hyperv\<Prefix>-round.txt.
param(
    [Parameter(Mandatory)][string]$Binary,
    [string]$Prefix = 'ns',
    # Run only the cases whose names match.
    [string]$Only = '.',
    # One VM at a time by default: the host disk holds one one-disk case.
    [string[]]$VmIds = @('6b0a455e-9fa2-4536-bd7c-71dc7db31871'),
    # The host's free space each running VM needs; a case starts only when
    # the host disk has this much for it and for every case already running.
    [int]$HostFreeGBPerVm = 30
)
$ErrorActionPreference = 'Stop'
$lab = Split-Path -Parent $PSCommandPath
$attempts = Join-Path (Split-Path -Parent $lab) '.lab\hyperv\attempts'
$scratchOf = @{
    '6b0a455e-9fa2-4536-bd7c-71dc7db31871' = 'D:\code\ntfs2refs\.lab\hyperv\attempts\rwfix-c-work-2\scratch.vhdx'
    '7c687062-37b5-4309-b28a-486a44305202' = 'D:\code\ntfs2refs\.lab\hyperv\attempts\rwfix-c-work-1\scratch.vhdx'
}
$measure = Join-Path $lab 'spikes\Measure-DataInZone.ps1'
# name, arguments beyond the common ones, the outcome expected (a pattern)
$cases = @(@(
    # The running Windows, no second disk, with file data in the zone.
    @('c-plain', @('-BuiltInCarve', '-Listing', '-DataInZone', '-AfterScript', $measure), '^PASSED$'),
    @('c-fill10', @('-BuiltInCarve', '-Listing', '-DataInZone', '-FillGB', 10, '-AfterScript', $measure), '^PASSED$'),
    @('c-fill14', @('-BuiltInCarve', '-Listing', '-DataInZone', '-FillGB', 14, '-AfterScript', $measure), '^(PASSED|REFUSED-IN-WINDOWS)$'),
    @('c-fill17', @('-BuiltInCarve', '-Listing', '-DataInZone', '-FillGB', 17), '^REFUSED-IN-WINDOWS$'),
    @('c-fill20', @('-BuiltInCarve', '-Listing', '-DataInZone', '-FillGB', 20), '^REFUSED-IN-WINDOWS$'),
    @('c-files100k', @('-BuiltInCarve', '-Listing', '-DataInZone', '-FillFiles', 100000), '^PASSED$'),
    # The same with the zone kept clear (--keep-zone-clear).
    @('c-plain-norule', @('-BuiltInCarve', '-Listing', '-KeepZoneClear'), '^PASSED$'),
    # Power cuts with data in the zone.
    @('c-cut-prep', @('-BuiltInCarve', '-Listing', '-DataInZone', '-HoldAt', 'preparation-shadow-built', '-HoldAfterMinutes', 5, '-CutAfterMinutes', 15), '^CUT-BACK-TO-NTFS$'),
    @('c-cut-midranges', @('-BuiltInCarve', '-Listing', '-DataInZone', '-HoldAt', 'apply-mid-ranges', '-HoldAfterMinutes', 9, '-CutAfterMinutes', 19), '^CUT-RECOVERED-TO-REFS$'),
    # The running Windows with a second disk.
    @('c-two-disk', @('-Listing', '-DataInZone'), '^PASSED$'),
    # A data partition on the Windows disk, converted in the recovery
    # environment: with plenty of free space, and power cuts. With 5% or 1%
    # of 10 GB free it is short of the room the new file system needs (about
    # 4 GiB below 100 GB), and refused in Windows before anything changes.
    @('d-part-plenty', @('-DataPartitionGB', 10, '-DataFill', 'plenty'), '^PASSED$'),
    @('d-part-pct5', @('-DataPartitionGB', 10, '-DataFill', 'pct5'), '^REFUSED-IN-WINDOWS$'),
    # Below the room the new file system needs: refused before the restart.
    @('d-part-pct1', @('-DataPartitionGB', 10, '-DataFill', 'pct1'), '^REFUSED-IN-WINDOWS$'),
    # What it is told before the restart, by --check and by the run (#598,
    # #599), and short names dropped by a conversion that was told so.
    @('d-part-check', @('-DataPartitionGB', 10, '-DataFiles', 2000, '-DataLongNames', 200, '-GuestScript', (Join-Path $lab 'spikes\Test-CheckBesideWindows.ps1')), '^guest-script$'),
    @('d-part-names', @('-DataPartitionGB', 10, '-DataFiles', 2000, '-DataLongNames', 200, '-Listing'), '^PASSED$'),
    @('d-part-cut-midranges', @('-DataPartitionGB', 10, '-DataFill', 'plenty', '-HoldAt', 'apply-mid-ranges', '-HoldAfterMinutes', 9, '-CutAfterMinutes', 19), '^CUT-RECOVERED-TO-REFS$'),
    @('d-part-cut-prep', @('-DataPartitionGB', 10, '-HoldAt', 'preparation-shadow-built', '-HoldAfterMinutes', 5, '-CutAfterMinutes', 15), '^CUT-BACK-TO-NTFS$'),
    # Data volumes (no restart): written data to 1 GiB free; 1 TB to 12 GiB free.
    @('data-written', @('-GuestScript', (Join-Path $lab 'spikes\Test-WrittenDataVolume.ps1')), '^guest-script$'),
    # Placement past its in-memory ceiling (held to 300 runs): paged and streamed.
    @('data-paged', @('-GuestScript', (Join-Path $lab 'spikes\Test-PagedPlacement.ps1')), '^guest-script$'),
    # The same with 30,000 small files: every per-file structure past it.
    @('data-paged-small', @('-GuestScript', (Join-Path $lab 'spikes\Test-PagedManySmall.ps1')), '^guest-script$'),
    @('data-10tb', @('-GuestScript', (Join-Path $lab 'spikes\Test-TenTerabyteVolume.ps1')), '^guest-script$'),
    @('data-1tb', @('-GuestScript', (Join-Path $lab 'spikes\Test-FullDataVolume.ps1')), '^guest-script$'),
    # For the owner's decision on zeroing the zone (no conversion).
    @('zone-deleted', @('-GuestScript', (Join-Path $lab 'spikes\Test-RefsZoneDeleted.ps1')), '^guest-script$'),
    # Zeros only where ReFS has allocated (2026-12-02): nothing ReFS wrote
    # lies outside its ordinary view; a converted zone with old bytes stays sound.
    @('zone-unmarked', @('-GuestScript', (Join-Path $lab 'spikes\Test-RefsZoneUnmarked.ps1')), '^guest-script$'),
    @('data-stale', @('-GuestScript', (Join-Path $lab 'spikes\Test-StaleZoneDataVolume.ps1')), '^guest-script$')
) | Where-Object { $_[0] -match $Only })

$queue = [System.Collections.Queue]::new()
foreach ($case in $cases) { $queue.Enqueue($case) }
$running = @{}
$started = Get-Date
$hostCheckAt = $started
while ($queue.Count -or $running.Count) {
    foreach ($vm in $VmIds) {
        if ($running.ContainsKey($vm) -or -not $queue.Count) { continue }
        # The host disk (D:) holds the VMs' differencing disks: a case waits
        # for room for itself and every case already running, looked at
        # again every minute (cases that end meanwhile are still collected).
        if ((Get-Date) -lt $hostCheckAt) { continue }
        $needGB = $HostFreeGBPerVm * ($running.Count + 1)
        $freeGB = [Math]::Floor((Get-PSDrive -Name D -PSProvider FileSystem).Free / 1GB)
        if ($freeGB -lt $needGB) {
            "{0:HH:mm:ss} host D: has {1} GB free, {2} GB needed to start the next case: waiting" -f (Get-Date), $freeGB, $needGB
            $hostCheckAt = (Get-Date).AddSeconds(60)
            continue
        }
        $case = $queue.Dequeue()
        $name = "$Prefix-$($case[0])"
        $arguments = @('-Name', $name, '-VmId', $vm, '-Binary', $Binary, '-ScratchVhdx', $scratchOf[$vm],
            '-Restore', '-Reattach', '-AwayMinutes', 45) + $case[1]
        $log = Join-Path (Split-Path -Parent $attempts) "$name.log"
        "{0:HH:mm:ss} {1} on {2}" -f (Get-Date), $name, $vm.Substring(0, 8)
        $running[$vm] = Start-Job -Name $name -ArgumentList (Join-Path $lab 'Invoke-RunningWindowsAttempt.ps1'), $arguments, $log -ScriptBlock {
            param($script, $arguments, $log)
            # As a process of its own: an array splatted into a script passes
            # "-Name" as a value, not as the parameter.
            & pwsh.exe -NoProfile -ExecutionPolicy Bypass -File $script @arguments *> $log
        }
    }
    Start-Sleep -Seconds 20
    foreach ($vm in @($running.Keys)) {
        $job = $running[$vm]
        if ($job.State -in 'Completed', 'Failed', 'Stopped') {
            "{0:HH:mm:ss} {1} ended ({2})" -f (Get-Date), $job.Name, $job.State
            Remove-Job $job -Force
            $running.Remove($vm)
        }
    }
}

$rows = foreach ($case in $cases) {
    $name = "$Prefix-$($case[0])"
    $folder = Join-Path $attempts $name
    $progress = Get-Content -LiteralPath (Join-Path $folder 'progress.log') -ErrorAction SilentlyContinue
    $errors = Get-Content -LiteralPath (Join-Path $folder 'converter-errors.txt') -ErrorAction SilentlyContinue
    $least = $errors | Where-Object { $_ -match '^working-storage: .*\| free ([0-9.]+) GB' } |
        ForEach-Object { [double]($_ -replace '.*\| free ([0-9.]+) GB.*', '$1') } | Measure-Object -Minimum
    $outcome = (($progress | Where-Object { $_ -match 'outcome:' } | Select-Object -Last 1) -replace '.*outcome: ', '')
    $guestText = (Get-Content -LiteralPath (Join-Path $folder 'guest-script.txt') -ErrorAction SilentlyContinue) -join "`n"
    $hashes = $(try { (Get-Content -LiteralPath (Join-Path $folder 'verdict.json') -Raw | ConvertFrom-Json).hashes_match } catch { $null })
    # As expected: the outcome, and for a guest script no different hash,
    # no stop, and a converter that ended with 0 where one ran; for a data
    # partition hashes that match where they were taken.
    $asExpected = $outcome -match $case[2] -and $hashes -ne $false -and
        $guestText -notmatch 'DIFFERENT|stopped:|exit code [1-9]|RAW'
    [pscustomobject]@{
        case = $case[0]
        verdict = $(if (-not $outcome) { 'NOT-RUN' } elseif ($asExpected) { 'as expected' } else { "UNEXPECTED (expected $($case[2]))" })
        outcome = $outcome
        least_free_gb = $least.Minimum
        hashes_match = $hashes
        error = (($errors | Where-Object { $_ -match '^error' } | Select-Object -First 1) -replace '\s+', ' ')
        placement = (($errors | Where-Object { $_ -match '^placement-summary' } | Select-Object -Last 1) -replace '^placement-summary: ', '')
        in_zone = ((Get-Content -LiteralPath (Join-Path $folder 'after-script.txt') -ErrorAction SilentlyContinue | Select-Object -Last 1) -replace '\s+', ' ')
        guest = ((Get-Content -LiteralPath (Join-Path $folder 'guest-script.txt') -ErrorAction SilentlyContinue |
            Where-Object { $_ -match 'exit code|hash of every|hash of the|stopped:' }) -join ' | ')
    }
}
$table = ($rows | Format-List | Out-String -Width 400) + ("{0} of {1} case(s) as expected`n" -f @($rows | Where-Object verdict -eq 'as expected').Count, @($rows).Count)
$table
$total = (Get-Date) - $started
"round took {0:N0} minutes" -f $total.TotalMinutes
Set-Content -LiteralPath (Join-Path (Split-Path -Parent $attempts) "$Prefix-round.txt") -Value ($table + "round took {0:N0} minutes" -f $total.TotalMinutes)
