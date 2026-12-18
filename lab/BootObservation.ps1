# Read the control guest's own clock and log together. The next checkpoint
# restore discards the event data, including the device and request details.
function Read-ControlDiskEvents($Session) {
    Invoke-Command -Session $Session -ErrorAction Stop -ScriptBlock {
        $log = 'Microsoft-Windows-Storage-Storport/Operational'
        $rows = New-Object System.Collections.Generic.List[object]
        $summary = [ordered]@{ disk_io_over_30_seconds=$null; first=$null; last=$null
            maintenance_started=$null; disk_io_error=$null; maintenance_error=$null }
        $boot = (Get-CimInstance -ClassName Win32_OperatingSystem -ErrorAction Stop).LastBootUpTime
        $end = Get-Date
        if ($boot -isnot [datetime] -or $boot -gt $end) { throw 'Invalid boot time for the control OS storage log' }
        try {
            $channel = Get-WinEvent -ListLog $log -ErrorAction Stop
            if ($channel.IsEnabled -isnot [bool] -or !$channel.IsEnabled) { throw 'The channel is disabled' }
            try {
                Get-WinEvent -FilterHashtable @{LogName=$log; Id=557; StartTime=$boot; EndTime=$end} -ErrorAction Stop |
                    ForEach-Object {
                        $rows.Add([ordered]@{ provider=$_.ProviderName; id=$_.Id; record=$_.RecordId
                            time_utc=$_.TimeCreated.ToUniversalTime().ToString('o'); xml=$_.ToXml() })
                        # Get-WinEvent returns newest first.
                        if ($rows.Count -eq 1) { $summary.last = $_.TimeCreated.ToString('HH:mm:ss') }
                        $summary.first = $_.TimeCreated.ToString('HH:mm:ss')
                    }
            } catch {
                if ($rows.Count -or $_.FullyQualifiedErrorId -notlike 'NoMatchingEventsFound*') { throw }
            }
            $summary.disk_io_over_30_seconds = $rows.Count
        } catch {
            $summary.first = $null
            $summary.last = $null
            $summary.disk_io_error = "Reading event 557 in $log failed. $($_.Exception.Message)"
        }
        try {
            $task = Get-ScheduledTask -TaskPath '\Microsoft\Windows\Defrag\' -TaskName 'ScheduledDefrag' -ErrorAction Stop |
                Get-ScheduledTaskInfo -ErrorAction Stop
            if ($task.LastRunTime -isnot [datetime]) { throw 'Missing task history' }
            if ($task.LastRunTime -ge $boot) { $summary.maintenance_started = $task.LastRunTime.ToString('HH:mm:ss') }
        } catch {
            $summary.maintenance_error = "Reading ScheduledDefrag history failed. $($_.Exception.Message)"
        }
        [ordered]@{ log=$log; boot_utc=$boot.ToUniversalTime().ToString('o'); end_utc=$end.ToUniversalTime().ToString('o')
            summary=$summary; events=$rows } | ConvertTo-Json -Depth 5 -Compress
    }
}

# Decide from the booted OS's observations, independently of whether the
# guest transport connected or the console reached the lab account's desktop.
function Get-Disk0BootFailures($Observed, $Source, [ValidateSet('ReFS','NTFS')][string]$Expected) {
    Set-StrictMode -Version Latest
    try {
        $disks = @($Observed.disks)
        if ($disks.Count -ne 1 -or [string]$disks[0].Number -cne '0' -or [string]$Observed.disk -cne '0' -or
            $Observed.system_drive -isnot [string] -or $Observed.system_drive -ine 'C:' -or
            $Observed.windows_directory -isnot [string] -or $Observed.windows_directory -notmatch '^C:\\') {
            'Windows must be on C: on disk0 with only disk0 attached'
        }
        $expectedId = [guid]$Source.source_guid
        if ($expectedId -eq [guid]::Empty -or [guid]$Observed.partition_guid -ne $expectedId -or
            $Source.source_partition -le 0 -or $Observed.partition -ne $Source.source_partition) {
            "C: does not identify the original partition $($Source.source_partition) $expectedId"
        }
        if ($Observed.secure_boot -isnot [bool] -or !$Observed.secure_boot) { 'Secure Boot was not confirmed' }
        if ($Observed.newer_than_control_boot -isnot [bool] -or !$Observed.newer_than_control_boot) {
            'Windows did not report a new boot after the control OS'
        }
        if ($Observed.filesystem -ne $Expected -or $Observed.health -ne 'Healthy') {
            "Expected healthy $Expected on C:"
        }
        if ($Expected -eq 'ReFS') {
            if ($Observed.refs_version -ne '3.14' -or $Observed.cluster_bytes -ne 4096) {
                'Expected ReFS 3.14 with 4096-byte clusters on C:'
            }
            $signatures = @($Observed.signatures)
            if ($signatures.Count -ne 2) { 'Expected exactly two boot file signatures' }
            foreach ($file in 'System32\winload.efi','System32\drivers\refs.sys') {
                $entries = @($signatures | Where-Object file -eq $file)
                if ($entries.Count -ne 1 -or $entries[0].file -isnot [string] -or
                    $entries[0].status -isnot [string] -or $entries[0].status -ne 'Valid' -or
                    $entries[0].sha256 -isnot [string] -or $entries[0].sha256 -notmatch '^[0-9a-f]{64}$' -or
                    $entries[0].signer -isnot [string] -or
                    $entries[0].signer -notmatch '(^|,\s*)O=Microsoft Corporation(,|$)') {
                    "Expected one valid Microsoft signature and SHA-256 for $($Observed.windows_directory)\$file"
                }
            }
        }
    } catch {
        "Incomplete $Expected disk0 boot evidence. $($_.Exception.Message)"
    }
}

function Confirm-Disk0Boot([Collections.IDictionary]$Verdict, $Started, $Source,
        [ValidateSet('control','rollback','conversion','resume')][string]$Route) {
    $prefix = switch ($Route) { 'control' { 'control-' } 'rollback' { 'rolled-back-' } default { '' } }
    if (!$Started -or !$Started.PSObject.Properties['observed']) {
        if (!$Verdict.boot -or $Verdict.boot.stopped_at -ne 'guest-session') {
            throw "No disk0 boot observation for $Route"
        }
        # Absence of a PowerShell Direct session leaves boot unknown.
        $Verdict.outcome = "$Route-guest-session-timeout"
        Say "PowerShell Direct timed out on disk0 after $Route. Windows and the desktop are unverified. $($Verdict.boot.guest_connection_error)"
        return $false
    }
    $expected = if ($Route -in 'control','rollback') { 'NTFS' } else { 'ReFS' }
    $failures = @(Get-Disk0BootFailures $Started.observed $Source $expected)
    $desktop = [pscustomobject]$Started.desktop
    $Verdict.boot = [ordered]@{ reached_windows=$true; observed=$Started.observed; desktop=$desktop
        desktop_checked=($null -ne $desktop); check_failures=$failures }
    if ($failures.Count) {
        $Verdict.outcome = "$($prefix)booted-but-checks-failed"
        Say "Disk0 boot verification failed after $Route. $($failures -join '. ')"
        return $false
    }
    if (!$desktop -or !$desktop.PSObject.Properties['shell'] -or $desktop.shell -isnot [bool] -or !$desktop.shell -or
        !$desktop.PSObject.Properties['user'] -or $desktop.user -isnot [string] -or $desktop.user -ine 'LabAdmin') {
        $Verdict.boot.stopped_at = 'desktop'
        $Verdict.outcome = "$($prefix)booted-without-desktop"
        Say "Windows answered after $Route but the LabAdmin desktop was not confirmed. See boot-desktop.png."
        return $false
    }
    $true
}

# The operator can skip comparison. In that case the boot and use records
# still describe the guest, but there is no independent conversion verdict.
function Get-WindowsConversionOutcome([string]$Listing, [bool]$Resumed, [switch]$Booted) {
    $prefix = if ($Booted) { 'booted' } else { 'converted' }
    if ($Listing -in 'not-run','not-compared') { return "$prefix-not-compared" }
    if ($Listing -eq 'differs') { return "$prefix-but-listing-differs" }
    if ($Listing -ne 'identical') { return "$prefix-listing-tool-failed" }
    if ($Booted) {
        if ($Resumed) { return 'RESUMED-BOOTED-ON-REFS' }
        return 'BOOTED-ON-REFS'
    }
    if ($Resumed) { return 'RESUMED-NOT-BOOTED' }
    'converted-not-booted'
}

# Private qualification exports the observations needed to check the boot,
# without publishing the account, Windows directory or partition GUID.
function Get-Disk0QualificationRecord([Collections.IDictionary]$Verdict) {
    $boot = $Verdict.boot
    $os = $boot.observed
    if (!$os) { return }
    $row = [ordered]@{}
    foreach ($field in 'filesystem','health','cluster_bytes','sector_bytes','disk','disks','partition',
        'system_drive','secure_boot','newer_than_control_boot','signatures','build','windows_edition',
        'windows_revision','refs_version') {
        $row[$field] = $os[$field]
    }
    $expected = [guid]::Empty
    $observed = [guid]::Empty
    $row.original_partition = [guid]::TryParse([string]$Verdict.guest.source_guid, [ref]$expected) -and
        $expected -ne [guid]::Empty -and [guid]::TryParse([string]$os.partition_guid, [ref]$observed) -and
        $expected -eq $observed -and $os.partition -eq $Verdict.guest.source_partition
    $row.desktop_verified = $boot.reached_windows -is [bool] -and $boot.reached_windows -and
        $boot.desktop_checked -is [bool] -and $boot.desktop_checked -and
        $boot.desktop.shell -is [bool] -and $boot.desktop.shell -and
        $boot.desktop.user -is [string] -and $boot.desktop.user -ieq 'LabAdmin'
    $row
}
