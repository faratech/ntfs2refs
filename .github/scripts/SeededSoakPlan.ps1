# A seed defines the same profile plan in the runner and the release gate.
function Get-SeededSoakPlan([int]$Seed, [string]$Profile, [int]$TargetClusterBytes) {
    # Both verification modes check the converted volume before handoff.
    $rollbackHolds = @('apply-activated', 'apply-mid-ranges', 'apply-ranges-written', 'apply-before-boot-granule', 'apply-boot-granule-written',
        'apply-before-handoff', 'apply-sealed', 'apply-seal-recorded', 'verify-authenticated', 'verify-source-readonly', 'verify-passed')
    $resumeHolds = $rollbackHolds + @('handoff-sealed', 'finalize-before-online', 'finalize-online')

    $draw = [Random]::new($Seed)
    # A VHDX made by diskpart has 4 KiB physical sectors.
    $ntfsCluster = @(4096, 4096, 4096, 8192, 16384, 32768, 65536)[$draw.Next(0, 7)]
    $refsCluster = @(4096, 65536)[$draw.Next(0, 2)]
    if ($TargetClusterBytes) { $refsCluster = $TargetClusterBytes }
    $gib = if ($Profile -eq 'many') { 8 } else { $draw.Next(2, 7) }
    # This mode uses the seed directly so the existing draws stay in order.
    $verify = if ($Seed % 4 -eq 0) { 'thorough' } else { 'fast' }
    $hold = switch ($Profile) {
        'resume' { $resumeHolds[$draw.Next(0, $resumeHolds.Count)] }
        'rollback' { $rollbackHolds[$draw.Next(0, $rollbackHolds.Count)] }
        default { '' }
    }
    $endAfter = if ($Profile -eq 'cancel') { [Math]::Round(0.5 + $draw.NextDouble() * 40, 1) } else { 0 }

    @{
        ntfs_cluster = $ntfsCluster; refs_cluster = $refsCluster; disk_gib = $gib
        verify = $verify; hold_at = $hold; end_after_seconds = $endAfter
    }
}

# Decide whether the fixture can be listed before starting the converter.
# Once Windows has created WPSettings.dat, only a populated file qualifies.
# An empty file is distinct from a Windows image that never creates one.
function Get-SoakBaselineState {
    param([string[]]$Rows, [bool]$HasJunction, [double]$Elapsed, [double]$Mounted,
        [int]$Mounts, [bool]$SeenSettings, $Previous, [bool]$FinalCapture, [bool]$ServiceRunning)
    $records = @($Rows | ForEach-Object { ConvertFrom-Json -InputObject $_ -AsHashtable })
    $settings = @($records | Where-Object { $_['path'] -eq '\System Volume Information\WPSettings.dat' })
    if ($settings.Count -gt 1) { throw 'Duplicate WPSettings.dat entries in the baseline' }
    $seen = $SeenSettings -or $settings.Count -eq 1
    $bytes = if ($settings.Count -eq 1) { $settings[0]['bytes'] }
    $populated = $bytes -is [long] -and $bytes -gt 0 -and $settings[0]['directory'] -eq $false
    $junctionReady = !$HasJunction -or [bool]($records | Where-Object {
        $_['path'] -eq '\System Volume Information\MountPointManagerRemoteDatabase'
    })
    # The storage service writes the file. Where it is stopped (the hosted
    # ARM64 images) none comes. Where it runs one comes, usually within ten
    # seconds, and once after a minute, into a run that had started (#576).
    $unavailable = !$seen -and $Mounts -ge 2 -and $Elapsed -ge $(if ($ServiceRunning) { 150 } else { 45 })
    $initialized = ($populated -or $unavailable) -and $junctionReady
    $current = ($Rows | Sort-Object -CaseSensitive) -join "`n"
    # A remount interrupts pending service work. Leave a longer uninterrupted
    # interval for a file that Windows has begun writing. Never populate it
    # here. A slow first good capture still needs an independent second one.
    # So does a service that is running and has not begun after a second mount.
    $retryAfter = if (($seen -and !$populated) -or (!$seen -and $ServiceRunning -and $Mounts -ge 2)) { 60 } else { 20 }
    $action = if ($initialized -and $null -ne $Previous -and $current -ceq $Previous) { 'ready' }
        elseif ($FinalCapture) { 'timeout' }
        # A single large listing can exhaust the wait budget (#534). A
        # missing settings file still requires observation on a second mount.
        elseif (!$seen -and $Mounts -eq 1 -and $Mounted -ge $retryAfter) { 'remount' }
        elseif ($Elapsed -ge 150) { if ($initialized) { 'confirm' } else { 'timeout' } }
        elseif (!$initialized -and $Mounted -ge $retryAfter) { 'remount' }
        else { 'wait' }
    @{ action=$action; seen=$seen; bytes=$bytes; initialized=$initialized
        junction_ready=$junctionReady; current=$current }
}
