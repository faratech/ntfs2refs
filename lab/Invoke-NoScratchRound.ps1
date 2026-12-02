# The laboratory round of the plan "convert any volume, fast, with no scratch":
# every case on the two Windows 11 data VMs, two at a time, one case per VM.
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
    [string[]]$VmIds = @('6b0a455e-9fa2-4536-bd7c-71dc7db31871', '7c687062-37b5-4309-b28a-486a44305202')
)
$ErrorActionPreference = 'Stop'
$lab = Split-Path -Parent $PSCommandPath
$attempts = Join-Path (Split-Path -Parent $lab) '.lab\hyperv\attempts'
$scratchOf = @{
    '6b0a455e-9fa2-4536-bd7c-71dc7db31871' = 'D:\code\ntfs2refs\.lab\hyperv\attempts\rwfix-c-work-2\scratch.vhdx'
    '7c687062-37b5-4309-b28a-486a44305202' = 'D:\code\ntfs2refs\.lab\hyperv\attempts\rwfix-c-work-1\scratch.vhdx'
}
$measure = Join-Path $lab 'spikes\Measure-DataInZone.ps1'
# name, arguments beyond the common ones
$cases = @(@(
    # The running Windows, no second disk, with file data in the zone.
    @('c-plain', @('-BuiltInCarve', '-Listing', '-DataInZone', '-AfterScript', $measure)),
    @('c-fill10', @('-BuiltInCarve', '-Listing', '-DataInZone', '-FillGB', 10, '-AfterScript', $measure)),
    @('c-fill14', @('-BuiltInCarve', '-Listing', '-DataInZone', '-FillGB', 14, '-AfterScript', $measure)),
    @('c-fill17', @('-BuiltInCarve', '-Listing', '-DataInZone', '-FillGB', 17)),
    @('c-fill20', @('-BuiltInCarve', '-Listing', '-DataInZone', '-FillGB', 20)),
    @('c-files100k', @('-BuiltInCarve', '-Listing', '-DataInZone', '-FillFiles', 100000)),
    # The same with the zone kept clear (--keep-zone-clear).
    @('c-plain-norule', @('-BuiltInCarve', '-Listing', '-KeepZoneClear')),
    # Power cuts with data in the zone.
    @('c-cut-prep', @('-BuiltInCarve', '-Listing', '-DataInZone', '-HoldAt', 'preparation-shadow-built', '-HoldAfterMinutes', 5, '-CutAfterMinutes', 15)),
    @('c-cut-midranges', @('-BuiltInCarve', '-Listing', '-DataInZone', '-HoldAt', 'apply-mid-ranges', '-HoldAfterMinutes', 9, '-CutAfterMinutes', 19)),
    # The running Windows with a second disk.
    @('c-two-disk', @('-Listing', '-DataInZone')),
    # Data volumes (no restart): written data to 1 GiB free; 1 TB to 12 GiB free.
    @('data-written', @('-GuestScript', (Join-Path $lab 'spikes\Test-WrittenDataVolume.ps1'))),
    @('data-1tb', @('-GuestScript', (Join-Path $lab 'spikes\Test-FullDataVolume.ps1'))),
    # For the owner's decision on zeroing the zone (no conversion).
    @('zone-deleted', @('-GuestScript', (Join-Path $lab 'spikes\Test-RefsZoneDeleted.ps1'))),
    # Zeros only where ReFS has allocated (2026-12-02): nothing ReFS wrote
    # lies outside its ordinary view; a converted zone with old bytes stays sound.
    @('zone-unmarked', @('-GuestScript', (Join-Path $lab 'spikes\Test-RefsZoneUnmarked.ps1'))),
    @('data-stale', @('-GuestScript', (Join-Path $lab 'spikes\Test-StaleZoneDataVolume.ps1')))
) | Where-Object { $_[0] -match $Only })

$queue = [System.Collections.Queue]::new()
foreach ($case in $cases) { $queue.Enqueue($case) }
$running = @{}
$started = Get-Date
while ($queue.Count -or $running.Count) {
    foreach ($vm in $VmIds) {
        if ($running.ContainsKey($vm) -or -not $queue.Count) { continue }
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
    [pscustomobject]@{
        case = $case[0]
        outcome = (($progress | Where-Object { $_ -match 'outcome:' } | Select-Object -Last 1) -replace '.*outcome: ', '')
        least_free_gb = $least.Minimum
        error = (($errors | Where-Object { $_ -match '^error' } | Select-Object -First 1) -replace '\s+', ' ')
        placement = (($errors | Where-Object { $_ -match '^placement-summary' } | Select-Object -Last 1) -replace '^placement-summary: ', '')
        in_zone = ((Get-Content -LiteralPath (Join-Path $folder 'after-script.txt') -ErrorAction SilentlyContinue | Select-Object -Last 1) -replace '\s+', ' ')
        guest = ((Get-Content -LiteralPath (Join-Path $folder 'guest-script.txt') -ErrorAction SilentlyContinue |
            Where-Object { $_ -match 'exit code|hash of every|hash of the|stopped:' }) -join ' | ')
    }
}
$table = $rows | Format-List | Out-String -Width 400
$table
$total = (Get-Date) - $started
"round took {0:N0} minutes" -f $total.TotalMinutes
Set-Content -LiteralPath (Join-Path (Split-Path -Parent $attempts) "$Prefix-round.txt") -Value ($table + "round took {0:N0} minutes" -f $total.TotalMinutes)
