#Requires -Version 7.2
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
. "$PSScriptRoot/SoakFixture.ps1"

# The runner's output directory is a typed, case-insensitive parameter.
& {
    param([string]$Records)
    $where = 'C:\ntfs2refs-recovery-' + ('a' * 32)
    $line = "Recovery completed. Records: $where"
    $prompt = 'Proceed with this resource-profile recovery? [y/N] '
    $work = 'c:\n2r-soak\runs\example'
    foreach ($text in $line, ($prompt + $line), ($prompt + 'progress' + [Environment]::NewLine + $line)) {
        $proof = Get-SoakRollbackResultPath $text $work
        if ($proof -cne "$where\result.json" -or $Records -cne 'D:\native-records') {
            throw 'Rollback changed the campaign directory or lost the recovery result path'
        }
    }
    foreach ($invalid in '', ($line + [Environment]::NewLine + $line), $line.Replace('C:\','D:\'), ($line + '\..')) {
        $refused = $false
        try { $null = Get-SoakRollbackResultPath $invalid $work }
        catch { $refused = $_.Exception.Message -like '*one recovery record directory*' }
        if (!$refused) { throw 'Accepted an absent, ambiguous or foreign rollback directory' }
    }
} 'D:\native-records'

# No real worker is launched or stopped in these tests.
foreach ($state in 'exited', 'hold', 'timeout', 'read-error', 'exit-race', 'denied', 'still-running') {
    $process = [pscustomobject]@{
        Id = 42; HasExited = ($state -eq 'exited'); ExitCode = 7
        state = $state; stopped = $false; waited = $false
    }
    $process | Add-Member ScriptMethod Kill {
        param($tree)
        if (!$tree) { throw 'Expected to stop the entire test process tree' }
        $this.stopped = $true
        if ($this.state -eq 'denied') { throw 'Cannot stop the process' }
        if ($this.state -eq 'exit-race') { $this.HasExited = $true; throw 'Already exited' }
    }
    $process | Add-Member ScriptMethod WaitForExit {
        param($milliseconds)
        if ($milliseconds -le 0) { throw 'A bounded wait is required' }
        $this.waited = $true
        $this.HasExited = $this.state -ne 'still-running'
        $this.HasExited
    }
    $worker = @{ directory = 'test-records'; process = $process }
    $message = $null
    $code = $null
    try {
        try {
            if ($state -in 'timeout', 'read-error') { throw $state }
        } finally { $code = Complete-SoakWorker $worker }
    } catch { $message = $_.Exception.Message }
    $blocked = $false
    try { Assert-SoakWorkerStopped $worker } catch { $blocked = $_.Exception.Message -match 'exit is unconfirmed' }
    if ($state -in 'denied', 'still-running') {
        if (!$blocked -or $worker.process -ne $process -or $message -notmatch 'worker 42 for test-records') {
            throw "Lost the process or permitted cleanup without exit after $state"
        }
    } elseif ($blocked -or $worker.process -or $code -ne 7 -or $process.stopped -ne ($state -ne 'exited') -or
        $process.waited -ne $process.stopped -or ($state -in 'timeout', 'read-error' -and $message -ne $state) -or
        ($state -notin 'timeout', 'read-error' -and $message)) {
        throw "Unexpected completion of $state worker. $message"
    }
}

# Simulate a delayed Disk warning. The first query sees a filter error,
# the second sees both events. Only one copy of each XML record survives.
& {
    . "$PSScriptRoot/HostedRoundResult.ps1"
    . "$PSScriptRoot/SoakFixture.ps1"
    $observed = @{ calls = 0; waited = $false; fail = $false; xml = @() }
    $start = (Get-Date).AddMinutes(-1)
    $phases = @(@{ name = 'cleanup and detach'; at = $start })
    $target = @{ image = 'fixture.vhdx'; aliases = @(); other_aliases = @() }
    function Start-Sleep($Seconds) { $observed.waited = $Seconds -gt 0 }
    function Get-WinEvent {
        [CmdletBinding()]param($FilterHashtable)
        if ($FilterHashtable.StartTime -ne $start -or $FilterHashtable.LogName -ne 'System') { throw 'Incorrect event scope' }
        $observed.calls++
        if ($observed.calls -eq 2 -and $observed.fail) { throw 'Late query failed' }
        foreach ($id in 3, 51) {
            if ($id -eq 51 -and !$observed.waited) { continue }
            $event = [pscustomobject]@{ Id = $id; RecordId = 900 + $id; Level = 3; TimeCreated = $start.AddSeconds(1)
                ProviderName = if ($id -eq 3) { 'Microsoft-Windows-FilterManager' } else { 'disk' } }
            $event | Add-Member ScriptMethod ToXml {
                "<Event><EventData><Data>\Device\Harddisk5\DR25</Data><Data>$($this.RecordId)</Data></EventData></Event>"
            }
            $event
        }
    }
    function Set-Content {
        [CmdletBinding()]param($LiteralPath, [Parameter(ValueFromPipeline)]$Value)
        process { $observed.xml += $Value }
    }
    foreach ($fail in $false, $true) {
        $observed = @{ calls = 0; waited = $false; fail = $fail; xml = @() }
        $row = @{ event_observation = @{ target = $target; reads = 0; error = $null; completed = $false } }
        Save-SoakEvents $start $phases $row $PSScriptRoot
        $expected = if ($fail) { 1 } else { 2 }
        if ($observed.calls -ne 2 -or !$observed.waited -or $observed.xml.Count -ne $expected -or
            $row.events.Count -ne $expected -or $row.event_observation.completed -eq $fail -or
            [bool]$row.event_observation.error -ne $fail -or $row.event_observation.reads -ne $expected -or
            $row.events[0].storage_device -cne '\Device\Harddisk5\DR25' -or
            (!$fail -and ($row.events[1].id -ne 51 -or !$row.events[1].time_utc))) {
            throw 'The delayed log read must preserve distinct events and fail closed on a query error'
        }
    }
}

# The interrupted job's working image leaves before the source. A
# cancellation can restore NTFS perfectly and still fail this check.
& {
    . "$PSScriptRoot/HostedRoundResult.ps1"
    $image = 'S:\runs\0123456789abcdef0123456789abcdef\shadow.vhdx'
    $expected = @{ schema=1; image=$image; disk_number=3; disk_id='working'; verified_detached=$true
        other_disk_numbers=@(0,1); started_utc='2026-12-17T10:09:03Z'; finished_utc='2026-12-17T10:09:04Z' }
    $scope = @{ started_utc='2026-12-17T10:08:00Z'; ended_utc='2026-12-17T10:09:09Z'
        target=@{disk_number=2;disk_id='ntfs'}
        detach=@{started_utc='2026-12-17T10:09:04.7035459Z'; other_disk_numbers=@(0,1)} }
    $row = @{ attached_before_cleanup=@($image); event_observation=$scope; scenario='seeded'; events=@() }
    $scope.working_detach = $expected
    if (Get-WorkingImageDetachFailures $row) { throw 'Rejected a complete removal observation' }
    foreach ($change in @(
        @{image='different'}, @{disk_number=2}, @{disk_id='ntfs'}, @{verified_detached='true'},
        @{other_disk_numbers=@(0,2)}, @{other_disk_numbers=@(1,4)}, @{started_utc=$null},
        @{finished_utc='2026-12-17T10:09:05Z'}
    )) {
        $scope.working_detach=$expected.Clone()
        foreach ($key in $change.Keys) { $scope.working_detach[$key]=$change[$key] }
        if (!(Get-WorkingImageDetachFailures $row)) { throw "Accepted invalid working disk evidence. $($change.Keys)" }
    }
    $scope.working_detach = $expected
    $event = @{provider='disk';id=51;storage_device='\Device\Harddisk3\DR3'; time_utc='2026-12-17T10:09:03.9034483Z'}
    $row.events = @($event)
    foreach ($device in '\Device\Harddisk3\DR3','\Device\Harddisk8\DR6',$null) {
        $event.storage_device=$device
        if ((Get-WorkingImageDetachFailures $row) -notmatch 'Disk event 51') { throw "Missed warning for $device" }
    }
    $event.storage_device='\Device\Harddisk1\DR2'
    if (Get-WorkingImageDetachFailures $row) { throw 'Attributed a warning on a stable unrelated disk to the working image' }
    $event.storage_device='\Device\Harddisk3\DR3'
    $event.provider='Microsoft-Windows-FilterManager'; $event.id=3
    $event.time_utc='2026-12-17T10:09:04.200Z'
    if ((Get-WorkingImageDetachFailures $row) -notmatch 'FilterManager event 3') { throw 'Missed a delayed filter error' }
    $event.time_utc=$scope.detach.started_utc
    if (Get-WorkingImageDetachFailures $row) { throw 'Included the source removal interval twice' }

    $row.hold_at = 'preparation-shadow-built'
    $row.recovery_mode = 'rollback'
    $row.outcome = 'ntfs-as-before'
    $row.attached_before_cleanup = @()
    $row.events = @()
    $null = $scope.Remove('working_detach')
    if (!(Get-WorkingImageDetachFailures $row)) { throw 'Accepted a cancellation without a working disk observation' }
    $row.attached_before_recovery = @('')
    if (!(Get-WorkingImageDetachFailures $row)) { throw 'An empty attachment name bypassed the cancellation check' }
    $row.attached_before_recovery = @($image)
    $scope.working_detach = $expected
    if (Get-WorkingImageDetachFailures $row) { throw 'Rejected a verified cancellation' }
    $row.hold_at = 'preparation-shadow-observed'
    if (Get-WorkingImageDetachFailures $row) { throw 'Rejected a verified cancellation from the shadow observation' }
    $event.provider = 'disk'; $event.id = 51
    $event.time_utc = '2026-12-17T10:09:03.100Z'
    $row.events = @($event)
    if ((Get-WorkingImageDetachFailures $row) -notmatch 'Disk event 51') { throw 'Missed a cancellation write warning' }
    $row.hold_at = ''
    if ((Get-WorkingImageDetachFailures $row) -notmatch 'Disk event 51') { throw 'Missed a seeded cancellation warning' }
    $row.events = @()
    $row.attached_before_cleanup = @($image)
    if (!(Get-WorkingImageDetachFailures $row)) { throw 'Accepted a shadow left for the listing command' }
}

# Independently check that the pre-recovery disk went away. The converter
# reporting success cannot replace this observation.
& {
    function Get-SoakWorkingDisk { @{ Number=3; UniqueId='working' } }
    function Get-Disk {
        [CmdletBinding()]param()
        @{ Number=0; UniqueId='host' }
        @{ Number=1; UniqueId=$state.peer }
        @{ Number=2; UniqueId='source' }
        if ($state.visible) { @{ Number=$state.number; UniqueId=$state.id } }
    }
    function Get-DiskImage { [CmdletBinding()]param($ImagePath) @{Attached=$state.attached} }
    function Test-Path { [CmdletBinding()]param($LiteralPath,$PathType) $state.present }
    foreach ($fault in 'ok','attachment','backing','same-number','same-id') {
        $scope = @{target=@{ disk_number=2;disk_id='source' }}
        $row = @{event_observation=$scope}
        $state = @{peer='other'; number=3; id='working'; visible=$true; attached=$true; present=$true}
        $others = Start-SoakWorkingDetach $row 'S:\runs' 'S:\runs\work\shadow.vhdx'
        $state.peer = 'replaced'
        $state.visible = $fault -in 'same-number','same-id'
        if ($fault -eq 'same-number') { $state.id = 'new-id' }
        if ($fault -eq 'same-id') { $state.number = 4 }
        $state.attached = $fault -eq 'attachment'
        $state.present = $fault -ne 'backing'
        $failed = $false
        try { Complete-SoakWorkingDetach $row $others } catch { $failed = $true }
        $proof = $scope.working_detach
        if ($failed -ne ($fault -ne 'ok') -or !$proof.finished_utc -or $failed -eq $proof.verified_detached -or
            (!$failed -and ($proof.other_disk_numbers.Count -ne 1 -or $proof.other_disk_numbers[0] -ne 0))) {
            throw "Incorrect removal evidence for $fault"
        }
        $failed = $false
        try { $null = Start-SoakWorkingDetach $row 'S:\runs' 'S:\runs\work\shadow.vhdx' } catch { $failed = $true }
        if (!$failed) { throw 'A later cleanup could overwrite the cancellation receipt' }
    }
}

# Fixture-only stand-ins. A changed volume or disk must prevent writes,
# and the image must stay attached until the original volume disappears.
& {
    . "$PSScriptRoot/SoakFixture.ps1"
    function Get-Item {
        [CmdletBinding()]param($LiteralPath)
        [pscustomobject]@{ PSIsContainer = $false; FullName = $LiteralPath; Extension = '.vhdx'; Attributes = 0; Directory = @{ Attributes = 0 } }
    }
    function Get-DiskImage {
        [CmdletBinding()]param($ImagePath)
        [pscustomobject]@{ Attached = !$state.removed }
    }
    function Get-Disk {
        [CmdletBinding()]param([Parameter(ValueFromPipeline)]$InputObject)
        process {
            if (!$InputObject) { [pscustomobject]@{ Number = 0; UniqueId = 'host' } }
            if (!$state.removed -or $state.problem -eq 'still-present') { $disk }
        }
    }
    function Get-Partition {
        [CmdletBinding()]param($DriveLetter)
        [pscustomobject]@{ Guid = $target.partition_guid; DiskNumber = 5; IsReadOnly = $false }
    }
    function Get-Volume {
        [CmdletBinding()]param($Partition)
        if (!$Partition) { [pscustomobject]@{ DriveLetter = 'C'; UniqueId = 'os' } }
        if ($Partition -or !$disk.IsOffline -or !$state.waited) {
            $id = if ($state.problem -eq 'volume') { 'different' } else { 'volume' }
            [pscustomobject]@{ DriveLetter = 'fixture'; FileSystem = 'ReFS'; UniqueId = $id }
        }
    }
    function Write-VolumeCache {
        [CmdletBinding()]param($InputObject)
        $state.order += 'flush'
        if ($state.problem -eq 'replaced') { $disk.UniqueId = 'replaced' }
    }
    function Remove-PartitionAccessPath {
        [CmdletBinding()]param($InputObject, $AccessPath)
        $state.order += 'unmount'
    }
    function Set-Disk {
        [CmdletBinding()]param($InputObject, $IsOffline)
        $state.order += 'offline'
        $disk.IsOffline = $IsOffline
    }
    function Start-Sleep($Milliseconds) { $state.waited = $true }
    function Dismount-DiskImage {
        [CmdletBinding()]param($ImagePath)
        if (!$state.waited -or !$disk.IsOffline) { throw 'Detached early' }
        $state.order += 'detach'
        $state.removed = $true
    }
    function Test-Path($LiteralPath, $PathType) { $true }
    foreach ($name in 'Get-DiskImage','Get-Disk','Get-Partition','Get-Volume','Write-VolumeCache','Set-Disk','Remove-PartitionAccessPath','Dismount-DiskImage') {
        if ((Get-Command $name).CommandType -ne 'Function') { throw "Missing storage stand-in for $name" }
    }
    foreach ($problem in '', 'volume', 'replaced', 'still-present', 'physical') {
        $state = @{ order = @(); removed = $false; problem = $problem; waited = $false }
        $disk = [pscustomobject]@{ Number = 5; UniqueId = 'disk'; IsOffline = $false; IsReadOnly = $false
            IsBoot = $false; IsSystem = $false; PartitionStyle = 'GPT'; BusType = 'File Backed Virtual' }
        if ($problem -eq 'physical') { $disk.BusType = 'SAS' }
        $target = @{ image = 'fixture.vhdx'; disk_id = 'disk'; disk_number = 5; partition_guid = [guid]::NewGuid().ToString(); volume_id = 'volume' }
        $obs = @{ target = $target; detach = $null }
        $failure = $null
        try { Dismount-SoakFixture $obs 'fixture' } catch { $failure = $_.Exception.Message }
        if ([bool]$failure -ne [bool]$problem -or ($failure -and $obs.detach -and $obs.detach.verified_detached) -or
            ($problem -in 'physical', 'volume' -and $state.order.Count) -or
            ($problem -eq 'replaced' -and ($state.order -join ',') -ne 'flush') -or
            ($problem -in '', 'still-present' -and ($state.order -join ',') -ne 'flush,unmount,offline,detach') -or
            (!$problem -and (!$obs.detach.verified_detached -or !$obs.detach.volumes_absent -or !$obs.detach.cache_flushed -or
                $obs.detach.other_disk_numbers.Count -ne 1 -or $obs.detach.other_disk_numbers[0] -ne 0))) {
            throw "Unexpected cleanup result with '$problem'. $failure"
        }
    }
}
