# Synthetic receipts only. No guest or disk is opened.
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
. "$PSScriptRoot\AcceptanceDetach.ps1"
& {
    $checks = @((Get-Command Invoke-AcceptanceDetach).ScriptBlock.Ast.FindAll({
        param($node) $node -is [Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -eq 'Read-AcceptanceEvents'
    }, $true))
    if ($checks.Count -ne 1) { throw 'Expected one guest event reader' }
    . ([scriptblock]::Create($checks[0].Extent.Text))
    function Start-Sleep($Seconds) { $test.waited = $Seconds -gt 0 }
    function Get-WinEvent {
        [CmdletBinding()]param($FilterHashtable)
        $test.calls++
        if ($test.waited -and $test.fail) { throw 'Delayed event query unavailable' }
        foreach ($record in 11, 12) {
            if ($record -eq 12 -and !$test.waited) { continue }
            $event = [pscustomobject]@{ ProviderName='disk'; Id=51; Level=3; TimeCreated=$FilterHashtable.StartTime; RecordId=$record }
            $event | Add-Member ScriptMethod ToXml { "<Event>$($this.RecordId)</Event>" }
            $event
        }
    }
    foreach ($failure in $true, $false) {
        $test = @{ fail=$failure; waited=$false; calls=0 }
        $seen = Read-AcceptanceEvents (Get-Date)
        $expected = if ($failure) { 1 } else { 2 }
        if ($seen.reads -ne $expected -or $seen.events.Count -ne $expected -or $test.calls -ne 2 -or
            [bool]$seen.error -ne $failure -or !$test.waited -or $seen.events[0].xml -ne '<Event>11</Event>' -or
            (!$failure -and $seen.events[1].xml -ne '<Event>12</Event>')) {
            throw 'Duplicate, missed or silently failed late observation'
        }
    }
}
# Run the guest departure check against simulated Windows mount views.
& {
    $checks = @((Get-Command Invoke-AcceptanceDetach).ScriptBlock.Ast.FindAll({
        param($node) $node -is [Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -eq 'Wait-AcceptanceOffline'
    }, $true))
    if ($checks.Count -ne 1) { throw 'Expected one guest departure check' }
    . ([scriptblock]::Create($checks[0].Extent.Text))
    $original = @{Number=5; UniqueId='test-disk'}
    $state = @{count=0; disk='test-disk'; offline=$true; visible=$true}
    function Get-AcceptanceDisk { @{UniqueId=$state.disk; IsOffline=$state.offline} }
    function Get-Volume {
        [CmdletBinding()]param()
        $state.count++
        if (!$state.visible) { return }
        [pscustomobject]@{DriveLetter='C'; UniqueId='control'}
        if ($state.count -eq 2) { [pscustomobject]@{DriveLetter='W'; UniqueId='different'} }
        if ($state.count -eq 3) { [pscustomobject]@{DriveLetter=$null; UniqueId='original'} }
    }
    $probes = Wait-AcceptanceOffline $original @('V','W','X') @('original','other','protected') {
        'C:\'
        if ($state.count -eq 1) { 'X:\' }
    }
    if ($probes -ne 4) { throw "Did not wait for all mount views to clear ($probes observations)" }
    foreach ($change in 'empty','changed','online','no-drives') {
        $state.disk = if ($change -eq 'changed') { 'different' } else { 'test-disk' }
        $state.offline = $change -ne 'online'
        $state.visible = $change -ne 'empty'
        $rejected = $false
        try { Wait-AcceptanceOffline $original @('V') @('original') { if ($change -ne 'no-drives') { 'C:\' } } }
        catch { $rejected = $true }
        if (!$rejected) { throw "Accepted $change before detach" }
    }
}
# The host can be PowerShell 7 while the guest parses remote script
# blocks with Windows PowerShell. Exercise this file with both shells.
$tokens = $null
$parseErrors = $null
$null = [Management.Automation.Language.Parser]::ParseFile(
    (Join-Path $PSScriptRoot 'Invoke-DataVolumeAttempt.ps1'), [ref]$tokens, [ref]$parseErrors)
if ($parseErrors.Count) { throw "Invalid data fixture script on PowerShell $($PSVersionTable.PSVersion): $($parseErrors[0])" }
# Run the same identity checks the guest uses without issuing any disk commands.
$ast = [Management.Automation.Language.Parser]::ParseFile(
    (Join-Path $PSScriptRoot 'guest/Test-ConvertedVolumeUse.ps1'), [ref]$null, [ref]$parseErrors)
if ($parseErrors.Count) { throw "Invalid remount script on PowerShell $($PSVersionTable.PSVersion): $($parseErrors[0])" }
foreach ($name in 'Assert-UseDisk','Assert-UsePartition','Sync-UseVolumes','Test-PlannedReFSRemoval',
                  'Assert-UseImage','Set-UseDiskOffline','Add-UseMountEvent') {
    $checks = @($ast.FindAll({param($node) $node -is [Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -eq $name}, $true))
    if ($checks.Count -ne 1) { throw "Expected one guest check for $name" }
    . ([scriptblock]::Create($checks[0].Extent.Text))
}
# Compile the guest code on both supported shells. The only native helper
# exercised here decodes a synthetic IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS reply.
. "$PSScriptRoot\guest\UseVolumeLock.ps1"
Initialize-UseVolumeLock
$extent = New-Object byte[] 32
[BitConverter]::GetBytes([int]1).CopyTo($extent,0)
[BitConverter]::GetBytes([int]7).CopyTo($extent,8)
[BitConverter]::GetBytes([long]1MB).CopyTo($extent,16)
[BitConverter]::GetBytes([long]6GB).CopyTo($extent,24)
if (![N2RUseVolumeLock]::SameExtent($extent,32,7,1MB,6GB) -or
    [N2RUseVolumeLock]::SameExtent($extent,31,7,1MB,6GB) -or
    [N2RUseVolumeLock]::SameExtent($extent,32,8,1MB,6GB) -or
    [N2RUseVolumeLock]::SameExtent($extent,32,7,2MB,6GB) -or
    [N2RUseVolumeLock]::SameExtent($extent,32,7,1MB,2GB)) { throw 'The lock must cover exactly the test volume' }
$extent[0] = 2
if ([N2RUseVolumeLock]::SameExtent($extent,32,7,1MB,6GB)) { throw 'Multi-extent volume accepted' }
& {
    function Get-Item {
        [CmdletBinding()]param($LiteralPath)
        [pscustomobject]@{ FullName=$LiteralPath; PSIsContainer=$false; Attributes=0; Extension='.vhdx'
            Directory=@{FullName='S:\datalab'; Attributes=0} }
    }
    function Get-DiskImage {
        [CmdletBinding()]param($ImagePath)
        [pscustomobject]@{Attached=$true}
    }
    function Get-Disk {
        [CmdletBinding()]param([Parameter(ValueFromPipeline)]$InputObject)
        process { $mock.bound }
    }
    function Open-UseVolumeLock($disk,$part,$volume) {
        $mock.order += 'lock'
        if ($mock.problem -eq 'busy') { throw 'Sharing violation' }
        $fake = [pscustomobject]@{IsClosed=$false; IsInvalid=$false}
        $fake | Add-Member ScriptMethod Dispose { $mock.order += 'release'; $this.IsClosed = $true }
        $fake
    }
    function Set-Disk {
        [CmdletBinding()]param($InputObject,$IsOffline)
        $mock.order += 'offline'
        if (!$IsOffline -or $mock.problem -eq 'offline') { throw 'Offline request failed' }
    }
    if ((Get-Command Set-Disk).CommandType -ne 'Function' -or (Get-Command Get-DiskImage).CommandType -ne 'Function') {
        throw 'Storage stand-ins unavailable'
    }
    $disk = @{ UniqueId='id'; Number=7; IsSystem=$false; IsBoot=$false; IsReadOnly=$false
        IsOffline=$false; BusType='File Backed Virtual'; PartitionStyle='GPT' }
    $part = @{ IsSystem=$false; IsBoot=$false; IsReadOnly=$false; Guid=[guid]::NewGuid()
        DiskNumber=7; PartitionNumber=2; Offset=1MB; Size=6GB }
    $volume = @{Path='test-volume'}
    foreach ($problem in 'none','busy','offline','other-disk','physical','partition','offset','read-only','unbound') {
        $mock = @{ problem=$problem; bound=$disk.Clone(); order=@() }
        $fixture = @{image='S:\datalab\test.vhdx'; disk=7; id='id'; style='gpt'; partition=2; guid=$part.Guid; offset=1MB}
        $transition = @{round=3; locked_and_dismounted=$false; started_utc=$null}
        switch ($problem) {
            'other-disk' { $mock.bound.UniqueId = 'another' }
            'physical' { $mock.bound.BusType = 'SAS' }
            'partition' { $fixture.guid = [guid]::NewGuid() }
            'offset' { $fixture.offset = 4MB }
            'read-only' { $mock.bound.IsReadOnly = $true }
            'unbound' { $fixture = $null }
        }
        $errorText = $null
        try { Set-UseDiskOffline $disk $part $volume $fixture $transition }
        catch { $errorText = $_.Exception.Message }
        $order = switch ($problem) {
            'none' { 'lock,offline,release' }
            'offline' { 'lock,offline,release' }
            'busy' { 'lock' }
            'unbound' { 'offline' }
            default { '' }
        }
        if (($mock.order -join ',') -ne $order -or [bool]$errorText -ne ($problem -notin 'none','unbound') -or
            ($errorText -and $errorText -notmatch 'remount 3 on disk 7 partition 2, test-volume') -or
            $transition.locked_and_dismounted -ne ($problem -in 'none','offline') -or
            [bool]$transition.started_utc -ne ($problem -in 'none','offline','unbound')) {
            throw "Wrong handling of $problem during remount. $($mock.order) $errorText"
        }
    }
}
# The protection change is restricted to the newly populated X: partition.
# Simulate a changed attachment, a failed lock and damage on readback.
& {
    function Get-Item {
        [CmdletBinding()]param($LiteralPath)
        [pscustomobject]@{FullName=$LiteralPath; Directory=@{FullName='S:\datalab'; Attributes=0}
            Attributes=0; PSIsContainer=$false; Extension='.vhdx'}
    }
    function Get-DiskImage {
        [CmdletBinding()]param($ImagePath)
        [pscustomobject]@{Attached=$true}
    }
    function Get-Disk {
        [CmdletBinding()]param([Parameter(ValueFromPipeline)]$InputObject)
        process { $state.disk }
    }
    function Get-Partition {
        [CmdletBinding()]param($DriveLetter,$DiskNumber,$PartitionNumber)
        if ($DriveLetter -ne 'X' -and ($DiskNumber -ne 7 -or $PartitionNumber -ne 5)) { throw 'Unexpected partition' }
        $state.current.Clone()
    }
    function Get-Volume {
        [CmdletBinding()]param($Partition)
        @{FileSystem='NTFS'; FileSystemLabel='SIBLING-B'; UniqueId='sibling'}
    }
    function Get-FileHash {
        [CmdletBinding()]param($LiteralPath,$Algorithm)
        if (!$LiteralPath.StartsWith('X:\kept\')) { throw "Unexpected test file $LiteralPath" }
        @{Hash=if($state.error -eq 'damage' -and $state.current.IsReadOnly){'different'}else{$LiteralPath}}
    }
    function Write-VolumeCache {
        [CmdletBinding()]param($InputObject)
        if ($InputObject.UniqueId -ne 'sibling') { throw 'Wrong volume' }
        $state.calls += 'flush'
    }
    function Open-UseVolumeLock($disk,$part,$volume,[switch]$NewSibling) {
        $state.calls += 'lock'
        if (!$NewSibling -or $state.error -eq 'busy') { throw 'Could not lock the newly created sibling' }
        $state.held = $true
        $handle = [pscustomobject]@{ IsInvalid=$false; IsClosed=$false }
        $handle|Add-Member ScriptMethod Dispose { $state.calls += 'release'; $state.held = $false }
        $handle
    }
    function Remove-PartitionAccessPath {
        [CmdletBinding()]param($InputObject,$AccessPath)
        if ($InputObject.Guid -ne $peer.Guid -or $AccessPath -ne 'X:\') { throw 'Unexpected access path' }
        $state.calls += 'unmount'
        $state.current.DriveLetter = [char]0
    }
    function Set-Partition {
        [CmdletBinding()]param($InputObject,$IsReadOnly)
        if ($state.held -or $InputObject.Guid -ne $peer.Guid -or !$IsReadOnly -or $InputObject.DriveLetter -ne [char]0) { throw 'Unexpected protection request' }
        $state.calls += 'protect'
        if ($state.error -eq 'refused') { throw 'Protection refused' }
        if ($state.error -ne 'unchanged') { $state.current.IsReadOnly=$true }
    }
    function Add-PartitionAccessPath {
        [CmdletBinding()]param($InputObject,$AccessPath)
        if (!$InputObject.IsReadOnly -or $InputObject.Guid -ne $peer.Guid -or $AccessPath -ne 'X:\') { throw 'Unexpected letter restoration' }
        $state.calls += 'mount'
        $state.current.DriveLetter = 'X'
    }
    foreach ($name in 'Get-Partition','Get-Disk','Get-DiskImage','Get-FileHash','Get-Volume','Write-VolumeCache','Set-Partition',
                      'Remove-PartitionAccessPath','Add-PartitionAccessPath','Open-UseVolumeLock') {
        if ((Get-Command $name).CommandType -ne 'Function') { throw "Missing mock $name" }
    }
    $disk = @{Number=7; UniqueId='disk'; IsSystem=$false; IsBoot=$false; IsOffline=$false
        IsReadOnly=$false; PartitionStyle='GPT'; BusType='File Backed Virtual'}
    $peer = @{Guid=[guid]::NewGuid(); Offset=2GB; Size=1GB; PartitionNumber=5; DiskNumber=7; DriveLetter='X'
        IsReadOnly=$false; IsBoot=$false; IsSystem=$false}
    foreach ($fault in 'none','other','physical','protected','identity','busy','refused','unchanged','damage') {
        $state = @{disk=$disk.Clone(); current=$peer.Clone(); held=$false; error=$fault; calls=@()}
        switch ($fault) {
            'physical' { $state.disk.BusType = 'SAS' }
            'other' { $state.disk.UniqueId = 'other' }
            'protected' { $state.current.IsReadOnly = $true }
            'identity' { $state.current.Guid = [guid]::NewGuid() }
        }
        $failed = $false
        try { $answer = Protect-NewFixtureSibling 'S:\datalab\new.vhdx' $disk $peer } catch { $failed = $true }
        $order = if ($fault -in 'other','physical','protected','identity') { '' }
            elseif ($fault -eq 'busy') { 'flush,unmount,lock' }
            elseif ($fault -in 'refused','unchanged') { 'flush,unmount,lock,release,protect' }
            else { 'flush,unmount,lock,release,protect,mount' }
        if ($failed -ne ($fault -ne 'none') -or ($state.calls -join ',') -ne $order -or $state.held -or
            (!$failed -and (!$answer.protected -or !$answer.locked_and_dismounted -or $answer.files_verified -ne 3))) {
            throw "Unexpected sibling protection result for $fault. $($state.calls)"
        }
    }
}
& {
    function Get-WinEvent {
        [CmdletBinding()]param($FilterHashtable)
        if ($FilterHashtable.LogName -ne 'System' -or 140 -notin $FilterHashtable.Id -or 50 -notin $FilterHashtable.Id) {
            throw 'Unexpected setup event query'
        }
        foreach ($letter in 'X:', 'C:', '') {
            $event = [pscustomobject]@{ Id=if($letter){140}else{50}; RecordId=7; TimeCreated=Get-Date
                ProviderName='Microsoft-Windows-Ntfs'; Letter=$letter }
            $event | Add-Member ScriptMethod ToXml {
                '<Event><EventData><Data Name="VolumeId">' + $this.Letter + '</Data></EventData></Event>'
            }
            $event
        }
    }
    $events = @(Read-SiblingSetupEvents ([datetimeoffset]::Now.AddMinutes(-1)))
    if ($events.Count -ne 3 -or !$events[0].on_sibling -or $events[1].on_sibling -or
        $events[2].on_sibling -or !$events[2].xml) { throw 'Incorrect sibling event attribution' }
}
$identity = @{UniqueId='disk-id'; Number=7; IsSystem=$false; IsBoot=$false}
Assert-UseDisk $identity $identity 1
foreach ($change in @(@{Number=3}, @{UniqueId='other'}, @{IsBoot=$true}, @{IsSystem=$true})) {
    $other = $identity.Clone()
    foreach ($key in $change.Keys) { $other[$key] = $change[$key] }
    $failed = $false
    try { Assert-UseDisk $identity $other 2 } catch { $failed = $true }
    if (!$failed) { throw "Accepted changed disk identity during remount: $($change.Keys)" }
}
$identity = @{DiskNumber=7; PartitionNumber=2; Guid=[guid]::NewGuid(); Offset=1MB; Size=64GB}
Assert-UsePartition $identity $identity 1
foreach ($change in @(@{DiskNumber=1}, @{PartitionNumber=4}, @{Guid=[guid]::NewGuid()}, @{Offset=4MB}, @{Size=1GB})) {
    $other = $identity.Clone()
    foreach ($key in $change.Keys) { $other[$key] = $change[$key] }
    $failed = $false
    try { Assert-UsePartition $identity $other 2 } catch { $failed = $true }
    if (!$failed) { throw "Accepted changed partition identity during remount: $($change.Keys)" }
}
# Use the event's XML, including its status, even if the rendered text
# would previously have excused a different disk's failure.
$stamp = [datetime]::UtcNow
$cycle = @{ started_utc=$stamp.AddSeconds(-1).ToString('o'); offline_utc=$stamp.ToString('o')
    online_utc=$stamp.AddSeconds(1).ToString('o') }
$xml = '<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event"><EventData>' +
    '<Data Name="VolumeId">V:</Data><Data Name="FailureReason">0xc000000e</Data></EventData></Event>'
$row = [pscustomobject]@{ ProviderName='Microsoft-Windows-ReFS'; Id=135; TimeCreated=$stamp.ToLocalTime()
    Message='A device which does not exist was specified.'; Data=$xml }
$row | Add-Member -MemberType ScriptMethod -Name ToXml -Value { $this.Data }
if (!(Test-PlannedReFSRemoval $row 'V:' @($cycle))) { throw 'Expected device removal rejected' }
foreach ($change in @(
    @{Id=131}, @{Id=134}, @{ProviderName='disk'}, @{TimeCreated=$stamp.AddSeconds(-2)},
    @{TimeCreated=$stamp.AddSeconds(2)}, @{Data=$xml.Replace('V:', 'X:')},
    @{Data=$xml.Replace('0xc000000e', '0xc0000032')}, @{Data=$xml.Replace('FailureReason', 'Unknown')},
    @{Data=$xml.Replace('</EventData>', '<Data Name="VolumeId">V:</Data></EventData>')},
    @{Data=$xml.Replace('</EventData>', '<Data Name="FailureReason">0xc0000032</Data></EventData>')},
    @{Data='<Event/>'}, @{Data='invalid'}
)) {
    $trial = $row.PSObject.Copy()
    foreach ($key in $change.Keys) { $trial.$key = $change[$key] }
    if (Test-PlannedReFSRemoval $trial 'V:' @($cycle)) { throw "Excused an unrelated or corrupt ReFS event with changed $($change.Keys)" }
}
$unfinished = $cycle.Clone()
$unfinished.online_utc = $null
$reversed = $cycle.Clone()
$reversed.offline_utc = $stamp.AddSeconds(3).ToString('o')
if ((Test-PlannedReFSRemoval $row 'V:' @()) -or (Test-PlannedReFSRemoval $row 'V:' @($cycle, $cycle)) -or
    (Test-PlannedReFSRemoval $row 'V:' @($unfinished)) -or (Test-PlannedReFSRemoval $row 'V:' @($reversed))) {
    throw 'Excused an event without a unique completed remount'
}
# Exercise the guest event step with a synthetic System log, including
# the evidence retained when a single-volume use test passed.
& {
    $step = @($ast.FindAll({ param($n)
        $n -is [Management.Automation.Language.CommandAst] -and $n.GetCommandName() -eq 'Step' -and
            $n.CommandElements[1].Value -eq 'ReFS events'
    }, $true))
    if ($step.Count -ne 1) { throw 'Expected one guest event step' }
    $body = $step[0].CommandElements[2].ScriptBlock.GetScriptBlock()
    $drive = 'V:'; $started = $stamp.AddSeconds(-2); $mounts = @($cycle)
    $accepted = $row.PSObject.Copy()
    $accepted | Add-Member -NotePropertyName Level -NotePropertyValue 2
    $accepted | Add-Member -NotePropertyName RecordId -NotePropertyValue 120
    $other = $accepted.PSObject.Copy()
    $other.Id = 51; $other.Level = 3; $other.ProviderName = 'disk'; $other.RecordId = 121
    $other.Data = '<Event><System><EventID>51</EventID></System></Event>'
    function Get-WinEvent { [CmdletBinding()]param($FilterHashtable) $accepted; $other }
    $storageEvents = New-Object System.Collections.Generic.List[object]
    $null = & $body
    $receipt = [pscustomobject]@{ storage_events=$storageEvents } | ConvertTo-Json -Depth 4 -Compress | ConvertFrom-Json
    $saved = $receipt.storage_events
    if ($saved.Count -ne 2 -or $saved[0].record -ne 120 -or !$saved[0].planned_removal -or
        $saved[0].xml -cne $xml -or $saved[1].id -ne 51 -or $saved[1].planned_removal -or
        $saved[1].xml -cne $other.Data) { throw "Missing or misclassified System evidence: $($saved | ConvertTo-Json -Compress)" }
    $accepted.Data = $xml.Replace('0xc000000e','0xc0000032')
    $storageEvents.Clear()
    $failed = $false
    try { $null = & $body } catch { $failed = $_.Exception.Message -like 'ReFS logged*' }
    if (!$failed -or $storageEvents.Count -ne 2 -or $storageEvents[0].planned_removal -or
        $storageEvents[0].xml -cne $accepted.Data) { throw 'Missing a fatal remount error' }
    $accepted.Id = 50; $accepted.Level = 3; $accepted.ProviderName = 'ReFS'
    $failed = $false
    try { $null = & $body } catch { $failed = $_.Exception.Message -like 'ReFS logged*event 50*' }
    if (!$failed) { throw 'Missed a delayed write failure at warning level' }
}

# Replay the actual guest step. The System log can be empty and the drive
# healthy even though the mount event reports a dirty last shutdown.
& {
    $step = @($ast.FindAll({ param($n)
        $n -is [Management.Automation.Language.CommandAst] -and $n.GetCommandName() -eq 'Step' -and
            $n.CommandElements[1].Value -eq 'ReFS remount history'
    }, $true))
    if ($step.Count -ne 1) { throw 'Expected one guest remount observation' }
    $body = $step[0].CommandElements[2].ScriptBlock.GetScriptBlock()
    $drive = 'V:'; $started = $stamp.AddSeconds(-2).ToLocalTime()
    $guid = [guid]::NewGuid()
    $target = $cycle + @{round=1; disk=5; partition=4; guid=$guid.ToString('B'); volume_id="\\?\Volume{$guid}\"}
    $template = '<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event"><EventData>' +
        '<Data Name="VolumeName">V:</Data><Data Name="VolumeCorrelationId">' + $guid.ToString().ToUpperInvariant() +
        '</Data><Data Name="LastShutdownWasDirty">false</Data></EventData></Event>'
    $good = [pscustomobject]@{ ProviderName='Microsoft-Windows-ReFS'; Id=4; RecordId=685L
        TimeCreated=$stamp.AddMilliseconds(100).ToLocalTime(); Data=$template }
    $good | Add-Member -MemberType ScriptMethod -Name ToXml -Value { $this.Data }
    function Start-Sleep([int]$Seconds) { if ($Seconds -ne 2) { throw 'Unexpected retry' } }
    function Get-WinEvent {
        [CmdletBinding()]param($FilterHashtable,$ListLog)
        if ($ListLog) {
            if ($ListLog -ne 'Microsoft-Windows-ReFS/Operational') { throw 'Unexpected channel' }
            if ($case -eq 'absent') { Write-Error 'No log' -ErrorId NoMatchingLogsFound -ErrorAction Stop }
            return [pscustomobject]@{IsEnabled=$case -ne 'disabled'}
        }
        if ($FilterHashtable.Id -ne 4 -or $FilterHashtable.LogName -ne $mountLog.channel -or
            $FilterHashtable.StartTime -ne $started) { throw 'Incomplete remount filter' }
        if ($case -eq 'denied') { throw 'Log read denied' }
        if ($case -ne 'transient-only' -and ($case -ne 'late' -or $mountLog.reads)) { $good }
        if ($extra) { $extra }
    }
    foreach ($case in 'clean','transient','unrelated','outside','other-provider','late','mbr','disabled','absent',
            'dirty','dirty-first','transient-only','duplicate-id','duplicate-flag','bad-flag','no-flag','no-id','overlap','denied') {
        $mountLog = [ordered]@{channel='Microsoft-Windows-ReFS/Operational'; status='incomplete'; reads=0}
        $mountEvents = New-Object System.Collections.Generic.List[object]
        $mounts = @($target.Clone())
        $extra = $good.PSObject.Copy()
        $extra.RecordId = 684L
        $extra.Data = $template.Replace('false','true')
        switch ($case) {
            'clean' { $extra = $null }
            'transient' { $extra.Data = $template; $extra.TimeCreated = $stamp.AddMilliseconds(-100) }
            'unrelated' { $extra.Data = $extra.Data.Replace($guid.ToString().ToUpperInvariant(), [guid]::NewGuid().ToString()) }
            'outside' { $extra.TimeCreated = $stamp.AddSeconds(2) }
            'other-provider' { $extra.ProviderName = 'other' }
            'late' { $extra = $null }
            'mbr' { $mounts[0].guid = $null; $extra = $null }
            'dirty-first' { $extra.TimeCreated = $stamp.AddMilliseconds(-100) }
            'transient-only' { $extra.Data = $template; $extra.TimeCreated = $stamp.AddMilliseconds(-100) }
            'duplicate-id' { $extra.Data = $template.Replace('</EventData>', '<Data Name="VolumeCorrelationId">x</Data></EventData>') }
            'duplicate-flag' { $extra.Data = $template.Replace('</EventData>', '<Data Name="LastShutdownWasDirty">true</Data></EventData>') }
            'bad-flag' { $extra.Data = $template.Replace('false','no') }
            'no-flag' { $extra.Data = $template.Replace('LastShutdownWasDirty','unknown') }
            'no-id' { $extra.Data = $template.Replace('VolumeCorrelationId','unknown') }
            'overlap' { $mounts += $target.Clone() }
        }
        $reason = $null
        try { $null = & $body } catch { $reason = $_.Exception.Message }
        if ($case -in 'disabled','absent') {
            if ($reason -notlike 'skipped:*' -or $mountLog.reads -or $mountLog.status -notin 'disabled','unavailable') {
                throw "Misreported inactive channel for $case"
            }
        } elseif ($case -in 'clean','transient','unrelated','outside','other-provider','late','mbr') {
            if ($reason -or $mountLog.status -ne 'checked' -or ($case -eq 'late' -and $mountLog.reads -ne 2) -or
                ($case -eq 'unrelated' -and ($mountEvents.Count -ne 2 -or $mountEvents[1].target))) {
                throw "Rejected or misclassified $case. $reason"
            }
        } elseif (!$reason -or $mountLog.status -notin 'failed','incomplete') {
            throw "Missed remount problem for $case"
        } elseif ($case -like 'dirty*') {
            $saved = (@{mount_events=$mountEvents} | ConvertTo-Json -Depth 4 -Compress | ConvertFrom-Json).mount_events
            if ($reason -notlike '*record 684*disk 5 partition 4*LastShutdownWasDirty=true*' -or $saved.Count -ne 2 -or
                !$saved[1].dirty -or !$saved[1].target -or $saved[1].round -ne 1 -or $saved[1].xml -cne $extra.Data) {
                throw "Lost dirty remount evidence. $reason"
            }
        }
    }
}
# Intercept all volume calls. A flush must reach only the validated
# writable volumes, with no attempts on the protected sibling or boot disk.
& {
    $testPart = @{DiskNumber=7; PartitionNumber=4; Guid=[guid]::NewGuid()
        IsBoot=$false; IsSystem=$false; IsReadOnly=$false}
    $testPeer = @{DiskNumber=7; PartitionNumber=3; Guid=[guid]::NewGuid()
        IsBoot=$false; IsSystem=$false; IsReadOnly=$false}
    $testVolume = @{FileSystem='ReFS'; UniqueId='primary'}
    $other = @{FileSystem='NTFS'; FileSystemLabel='SIBLING-A'; UniqueId='sibling'}
    $mock = @{calls=@(); fail=$false}
    function Get-Partition {
        [CmdletBinding()]param($DriveLetter)
        if ($DriveLetter -ne 'W') { throw 'Unexpected drive letter' }
        $testPeer
    }
    function Get-Volume {
        [CmdletBinding()]param([Parameter(ValueFromPipeline)]$InputObject)
        process { if ($InputObject.Guid -eq $testPart.Guid) { $testVolume } else { $other } }
    }
    function Write-VolumeCache {
        [CmdletBinding()]param($InputObject)
        if ($mock.fail) { throw 'synthetic flush failure' }
        $mock.calls += $InputObject.UniqueId
    }
    Sync-UseVolumes $testPart $testVolume '' 1
    Sync-UseVolumes $testPart $testVolume $testPeer.Guid 2
    if (($mock.calls -join ',') -ne 'primary,sibling,primary') { throw 'Wrong volumes flushed' }
    foreach ($wrong in 'guid','readonly','otherdisk','failure') {
        $mock.calls=@(); $testPeer.IsReadOnly=$false; $testPeer.DiskNumber=7
        $guid=$testPeer.Guid
        switch ($wrong) {
            'guid' { $guid=[guid]::NewGuid() }
            'readonly' { $testPeer.IsReadOnly=$true }
            'otherdisk' { $testPeer.DiskNumber=8 }
            'failure' { $mock.fail=$true }
        }
        $refused=$false
        try { Sync-UseVolumes $testPart $testVolume $guid 3 } catch { $refused=$true }
        if (!$refused -or $mock.calls.Count) { throw "Unsafe flush with test case $wrong" }
    }
}
# Exercise the transcript expression without running the VM harness.
$patterns = @($tokens | Where-Object { $_.Kind -eq 'StringLiteral' -and $_.Value.Contains('Recovery completed\. Records:') })
if ($patterns.Count -ne 1) { throw 'Expected one recovery output expression' }
$linePattern = $patterns[0].Value
$folder = 'S:\ntfs2refs-recovery-' + [guid]::NewGuid().ToString('N')
$line = "Recovery completed. Records: $folder"
foreach ($transcript in $line, "Proceed with this resource-profile recovery? [y/N] $line") {
    if ($transcript -notmatch $linePattern -or $Matches[1] -cne $folder) { throw "Missed recovery folder in $transcript" }
}
foreach ($bad in "unrelated $line", "$line\extra", 'Recovery completed. Records: S:\other', $line.Substring(0,$line.Length-1)) {
    if ($bad -match $linePattern) { throw "Accepted unexpected output folder in $bad" }
}
$partition = [guid]::NewGuid()
$now = [datetime]::UtcNow
$ok = @{ image='S:\datalab\example.vhdx'; partition=$partition.ToString(); disk=5; verified_detached=$true; filesystem='ReFS'
    offline_observations=1; offline_volumes=@('target')
    device_absent=$true; failure=$null; event_error=$null; event_reads=2
    started_utc=$now.ToString('o'); finished_utc=$now.AddSeconds(1).ToString('o'); events=@() }
Assert-AcceptanceDetach $ok example $partition 5
$postUse = $ok.Clone()
foreach ($invalidLock in $false, 'true', $null) {
    $postUse.locked_and_dismounted = $invalidLock
    $accepted = $true
    try { Assert-AcceptanceDetach $postUse example $partition 5 -AfterUse } catch { $accepted = $false }
    if ($accepted) { throw 'Missing final dismount accepted after a use test' }
}
$postUse.locked_and_dismounted = $true
Assert-AcceptanceDetach $postUse example $partition 5 -AfterUse

# A disk number and an empty partition GUID cannot establish MBR ownership.
# Exercise both guest checks with synthetic devices, then check the receipt.
& {
    $definition = @((Get-Command Invoke-AcceptanceDetach).ScriptBlock.Ast.FindAll({
        param($n) $n -is [Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq 'Get-AcceptanceDisk'
    }, $true))
    if ($definition.Count -ne 1) { throw 'Missing guest disk identity check' }
    . ([scriptblock]::Create($definition[0].Extent.Text))
    $file = @{FullName=$postUse.image}
    $diskNumber = 5
    $mbr = @{style='mbr'; id='original'; disk=5; signature=1234; volume='target'; partition=1
        offset=1MB; bytes=2GB; beside=$null}
    $expected = @{Number=5; UniqueId='original'; Signature=1234; PartitionStyle='MBR'; IsSystem=$false
        IsBoot=$false; IsReadOnly=$false; BusType='File Backed Virtual'}
    function Get-DiskImage($ImagePath) { @{Attached=$true} }
    function Get-Disk { $current }
    $current = $expected
    $null = Get-AcceptanceDisk
    foreach ($change in @(@{UniqueId='changed'},@{Number=4},@{Signature=4321},@{PartitionStyle='GPT'},
            @{IsBoot=$true},@{IsSystem=$true},@{IsReadOnly=$true},@{BusType='SAS'})) {
        $current=$expected.Clone()
        foreach ($key in $change.Keys) { $current[$key]=$change[$key] }
        $rejected=$false
        try { $null=Get-AcceptanceDisk } catch { $rejected=$true }
        if (!$rejected) { throw "Accepted MBR disk change $($change.Keys)" }
    }
    $target = @{DiskNumber=5; PartitionNumber=1; Offset=1MB; Size=2GB; MbrType=7; DriveLetter='V'
        IsSystem=$false; IsBoot=$false; IsReadOnly=$false}
    $v = @{UniqueId='target'}
    Assert-MbrFixturePartition $target $v $mbr 'V' $file $diskNumber
    foreach ($change in @(@{DiskNumber=6},@{PartitionNumber=2},@{Offset=2MB},@{Size=3GB},@{MbrType=6},
            @{IsSystem=$true},@{IsBoot=$true},@{IsReadOnly=$true},@{DriveLetter='W'})) {
        $wrong=$target.Clone()
        foreach ($key in $change.Keys) { $wrong[$key]=$change[$key] }
        $rejected=$false
        try { Assert-MbrFixturePartition $wrong $v $mbr 'V' $file $diskNumber } catch { $rejected=$true }
        if (!$rejected) { throw "Accepted MBR partition change $($change.Keys)" }
    }
    # After a run the partition has the length Windows shrank it to, and is
    # otherwise the one that was bound.
    if ((Get-MbrBindingAfterRun $mbr).bytes -ne 2GB) { throw 'Expected a whole number of 64 MiB units to stay' }
    $odd = $mbr.Clone(); $odd.bytes = 2GB + 37MB
    $converted = Get-MbrBindingAfterRun $odd
    if ($odd.bytes -ne 2GB + 37MB) { throw 'The binding made before the run was changed' }
    Assert-MbrFixturePartition $target $v $converted 'V' $file $diskNumber
    foreach ($change in @(@{Size=2GB + 37MB},@{Offset=2MB},@{PartitionNumber=2})) {
        $wrong=$target.Clone()
        foreach ($key in $change.Keys) { $wrong[$key]=$change[$key] }
        $rejected=$false
        try { Assert-MbrFixturePartition $wrong $v $converted 'V' $file $diskNumber } catch { $rejected=$true }
        if (!$rejected) { throw "Accepted $($change.Keys) of an MBR partition that was not shrunk as expected" }
    }
    $record = $postUse.Clone()
    $record.partition=1; $record.disk_id='original'; $record.signature=1234
    $record.partition_offset=1MB; $record.partition_bytes=2GB
    Assert-AcceptanceDetach $record example ([guid]::Empty) 5 -AfterUse -MbrBinding $mbr
    foreach ($change in @(@{partition=2},@{signature=4321},@{disk_id='changed'},@{partition_bytes=3GB},
            @{partition_offset=2MB},@{locked_and_dismounted=$false},@{offline_volumes=@('foreign')})) {
        $bad=$record.Clone()
        foreach ($key in $change.Keys) { $bad[$key]=$change[$key] }
        $rejected=$false
        try { Assert-AcceptanceDetach $bad example ([guid]::Empty) 5 -MbrBinding $mbr } catch { $rejected=$true }
        if (!$rejected) { throw "Accepted MBR receipt change $($change.Keys)" }
    }
    $mbr.beside=@{volume='second'}
    $record.filesystem='NTFS'
    $record.offline_volumes=@('target','second')
    Assert-AcceptanceDetach $record example ([guid]::Empty) 5 NTFS -MbrBinding $mbr
    $record.offline_volumes=@('target','wrong')
    $rejected=$false
    try { Assert-AcceptanceDetach $record example ([guid]::Empty) 5 NTFS -MbrBinding $mbr } catch { $rejected=$true }
    if (!$rejected) { throw 'Accepted a changed MBR neighbor' }
}

# Both writable baseline volumes must be locked when the offline request
# is sent. A failure to lock W: must release V: without offlining the disk.
& {
    $state = @{ calls=@(); fail=$false }
    function Get-MbrBaselineVolumes($binding, $image) {
        foreach ($letter in 'V','W') { @{disk=$binding; partition=$letter; volume=$letter} }
    }
    function Write-VolumeCache { [CmdletBinding()]param($InputObject) $state.calls += "flush $InputObject" }
    function Open-UseVolumeLock($disk,$part,$volume,[switch]$MbrNtfs) {
        if (!$MbrNtfs -or $part -ne $volume) { throw 'Unexpected lock request' }
        if ($state.fail -and $part -eq 'W') { throw 'busy NTFS neighbor' }
        $state.calls += "lock $part"
        $handle = [pscustomobject]@{ IsInvalid=$false; IsClosed=$false; letter=$part }
        $handle | Add-Member ScriptMethod Dispose { $state.calls += "close $($this.letter)" }
        $handle
    }
    function Set-Disk {
        [CmdletBinding()]param($InputObject,$IsOffline)
        if (!$IsOffline -or $InputObject.disk -ne 5) { throw 'Unexpected offline request' }
        $state.calls += 'offline'
    }
    Set-MbrBaselineOffline @{disk=5} 'test'
    if (($state.calls -join ',') -ne 'flush V,flush W,lock V,lock W,offline,close V,close W') {
        throw "Lost an NTFS baseline lock. $($state.calls)"
    }
    $state.fail=$true; $state.calls=@(); $stopped=$false
    try { Set-MbrBaselineOffline @{disk=5} 'test' } catch { $stopped=$_.Exception.Message -like '*busy NTFS neighbor*' }
    if (!$stopped -or ($state.calls -join ',') -ne 'flush V,flush W,lock V,close V') {
        throw "Proceeded with an unlocked NTFS neighbor. $($state.calls)"
    }
}
$small = $ok.Clone()
$small.image = 'S:\datalab\example.vhd'
Assert-AcceptanceDetach $small example $partition 5 -Container vhd
$wrong = $false
try { Assert-AcceptanceDetach $small example $partition 5 } catch { $wrong = $true }
if (!$wrong) { throw 'A VHD detach was accepted for a VHDX fixture' }
$rollback = $ok.Clone()
$rollback.filesystem = 'NTFS'
Assert-AcceptanceDetach $rollback example $partition 5 NTFS
$cancelWarning = $rollback.Clone()
$cancelWarning.events = @(@{provider='disk'; id=51; level=3; xml='<Event/>'})
$rejected = $false
try { Assert-AcceptanceDetach $cancelWarning example $partition 5 NTFS }
catch { $rejected = $_.Exception.Message -like '*disk event 51*' }
if (!$rejected) { throw 'Accepted a Disk 51 warning while removing a returned NTFS volume' }
$peers = @{ w=[guid]::NewGuid(); x=[guid]::NewGuid() }
$shared = $ok.Clone()
$shared.siblings = $peers.Clone()
$shared.siblings.read_only = $true
$shared.offline_volumes = @('target','first','second')
Assert-AcceptanceDetach $shared example $partition 5 ReFS $peers
foreach ($volumes in @(@('target','first'), @('target','first','FIRST'), @('target','','second'))) {
    $fault = $shared.Clone()
    $fault.offline_volumes = $volumes
    $failed = $false
    try { Assert-AcceptanceDetach $fault example $partition 5 ReFS $peers } catch { $failed = $true }
    if (!$failed) { throw 'Incomplete sibling departure accepted' }
}
foreach ($bad in @(@{x=[guid]::NewGuid()}, @{w=[guid]::NewGuid()}, @{read_only=$false})) {
    $fault = $shared.Clone()
    $fault.siblings = $shared.siblings.Clone()
    foreach ($key in $bad.Keys) { $fault.siblings[$key] = $bad[$key] }
    $failed = $false
    try { Assert-AcceptanceDetach $fault example $partition 5 ReFS $peers } catch { $failed = $true }
    if (!$failed) { throw "Accepted changed sibling evidence $($bad.Keys)" }
}
$wrong = $false
try { Assert-AcceptanceDetach $ok example $partition 5 NTFS } catch { $wrong = $true }
if (!$wrong) { throw 'A ReFS receipt was accepted for a rollback to NTFS' }
$withEvents = $ok.Clone()
$withEvents.events = @(@{provider='disk'; id=157; level=4; xml='<Event/>'})
Assert-AcceptanceDetach $withEvents example $partition 5
foreach ($change in @(
    @{verified_detached=$false}, @{verified_detached='true'}, @{image='S:\other.vhdx'}, @{disk=4},
    @{partition=[guid]::NewGuid()}, @{filesystem='NTFS'}, @{events=$null}, @{started_utc=$now.AddMinutes(1).ToString('o')},
    @{device_absent=$false}, @{device_absent='false'}, @{failure='Still attached'}, @{event_error='Access denied'},
    @{event_reads=0}, @{event_reads=1}, @{event_reads='2'},
    @{offline_observations=0}, @{offline_observations='1'}, @{offline_volumes=$null}, @{offline_volumes='target'},
    @{events=@(@{provider='disk'; id=51; level=4; xml='<Event/>'})},
    @{events=@(@{provider='Microsoft-Windows-ReFS'; id=131; level=4; xml='<Event/>'})},
    @{events=@(@{provider='Microsoft-Windows-ReFS'; id=134; level=4; xml='<Event/>'})},
    @{events=@(@{provider='Microsoft-Windows-ReFS'; id=135; level=4; xml='<Event/>'})},
    @{events=@(@{provider='Microsoft-Windows-FilterManager'; id=3; level=2; xml='<Event/>'})},
    @{events=@(@{provider='Microsoft-Windows-Ntfs'; id=137; level=3; xml='<Event/>'})},
    @{events=@(@{provider='disk'; id=157; level=3; xml='<Event/>'})},
    @{events=@(@{provider='disk'; id=50; level=4; xml=''})},
    @{events=@(@{provider='disk'; id=50; xml='<Event/>'})}
)) {
    $trial = $ok.Clone()
    foreach ($key in $change.Keys) { $trial[$key] = $change[$key] }
    $failed = $false
    try { Assert-AcceptanceDetach $trial example $partition 5 } catch { $failed = $true }
    if (!$failed) { throw "Unverified detach accepted with changed $($change.Keys)" }
}
& {
    . "$PSScriptRoot\RestartFixtureDetach.ps1"
    $mockVm = [pscustomobject]@{ Id=[guid]::NewGuid(); State='Running'; Generation=2; isolated=$true; secure='On' }
    $direct = [pscustomobject]@{ VMId=$mockVm.Id; State='Opened' }
    function Get-VM { [CmdletBinding()]param($Id) $mockVm }
    function Get-VMNetworkAdapter { [CmdletBinding()]param($VM) if (!$VM.isolated) { 'adapter' } }
    function Get-VMFirmware { [CmdletBinding()]param($VM) @{ SecureBoot=$VM.secure } }
    Assert-FixtureRestartGuest $direct $mockVm.Id
    foreach ($fault in 'adapter','insecure','unrelated') {
        $mockVm.isolated=$fault -ne 'adapter'
        $mockVm.secure=if ($fault -eq 'insecure') { 'Off' } else { 'On' }
        $direct.VMId=if ($fault -eq 'unrelated') { [guid]::NewGuid() } else { $mockVm.Id }
        $rejected=$false
        try { Assert-FixtureRestartGuest $direct $mockVm.Id } catch { $rejected=$true }
        if (!$rejected) { throw "Unexpected restart permitted for $fault" }
    }
    $partitionGuard = (Get-Command Get-FixtureRestartState).ScriptBlock.Ast.Find({
        param($node) $node -is [Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -eq 'Assert-DepartingPartitions'
    }, $true)
    . ([scriptblock]::Create($partitionGuard.Extent.Text))
    $offlineGpt = @{ DiskNumber=5; Guid=$partition.ToString('B'); DriveLetter=$null }
    $os = @{ DiskNumber=1; Guid=[guid]::NewGuid(); DriveLetter='C' }
    Assert-DepartingPartitions $ok @($os,$offlineGpt) 'V' $false
    Assert-DepartingPartitions $ok @($os) 'V' $false
    Assert-DepartingPartitions $ok @($os) 'V' $true
    foreach ($scenario in 'after','other','duplicate','letter','remapped','empty') {
        $test = $offlineGpt.Clone()
        $parts = @($os,$test)
        switch ($scenario) {
            'other' { $test.DiskNumber=7 }
            'duplicate' { $parts+=$test }
            'letter' { $test.DriveLetter='V' }
            'remapped' { $test.DriveLetter='Y' }
            'empty' { $parts=@() }
        }
        $rejected = $false
        try { Assert-DepartingPartitions $ok $parts 'V' ($scenario -eq 'after') } catch { $rejected=$true }
        if (!$rejected) { throw "Accepted unsafe partition inventory for $scenario" }
    }
    $anchor = @{ record=140; provider='example'; id=9; time_utc=$now.AddMinutes(-1).ToString('o') }
    $state = @{ pass=0; test='' }
    function Start-Sleep($Seconds) { if ($Seconds -ne 2) { throw 'Missing delayed read' } }
    function Invoke-Command {
        [CmdletBinding()]param($Session, $ArgumentList, $ScriptBlock)
        if ($Session -ne 'synthetic') { throw 'Unexpected guest' }
        & $ScriptBlock $ArgumentList
    }
    function New-EventSample($provider, $id, $record, $created) {
        $entry = [pscustomobject]@{ ProviderName=$provider; Id=$id; RecordId=$record; Level=3; TimeCreated=$created }
        $entry | Add-Member ScriptMethod ToXml { "<Event>$($this.RecordId)</Event>" }
        $entry
    }
    function Get-WinEvent {
        [CmdletBinding()]param($LogName, $FilterXPath)
        $state.pass++
        if ($LogName -ne 'System' -or $FilterXPath -ne '*[System[EventRecordID >= 140]]') { throw 'Lost pre-use record' }
        if ($state.pass -eq 2 -and $state.test -eq 'denied') { throw 'Event log unavailable' }
        if ($state.pass -eq 1 -and $state.test -in 'early','denied') { New-EventSample disk 51 146 $now }
        if ($state.pass -eq 2 -and $state.test -eq 'late') { New-EventSample disk 51 147 $now }
        if ($state.test -eq 'crash') { New-EventSample Microsoft-Windows-Kernel-Power 41 145 $now }
        if ($state.test -ne 'missing-start') { New-EventSample Microsoft-Windows-Kernel-General 12 144 $now }
        New-EventSample Microsoft-Windows-Kernel-General 13 143 $now
        New-EventSample Microsoft-Windows-ReFS 135 142 ($now.AddSeconds(-1))
        if ($state.test -ne 'rolled') {
            $provider = if ($state.test -eq 'cleared') { 'different' } else { 'example' }
            New-EventSample $provider 9 140 ($now.AddMinutes(-1))
        }
    }
    foreach ($fault in 'clean','early','late','denied','crash','missing-start','rolled','cleared','file','scratch','system',
            'still-attached','same-boot','wrong-xml','unplanned','lost-lock','before-restart','query-denied',
            'wrong-error','no-proof','other-file','other-path','other-volume','busy','provider','remounted') {
        $state.pass=0; $state.test=$fault
        $log = Read-FixtureRestartLog synthetic $anchor
        if ($fault -eq 'denied' -and ($log.reads -ne 1 -or $log.events.Count -ne 2 -or !$log.failure)) {
            throw 'Lost immediate events on second query failure'
        }
        $before = @{ system='os'; scratch='storage'; file_id=('a' * 32); boot=$now.AddMinutes(-5); attached=$true }
        $after = $before.Clone()
        $after.boot=$now; $after.attached=$false
        $after.release = @{ attached=$false; file_id=$before.file_id; scratch=$before.scratch; image=$postUse.image
            provider_empty=$true; exclusive_read=$true; query_error=$null }
        $cycle = @{ record=142; id=135; provider='Microsoft-Windows-ReFS'; planned_removal=$true; xml='<Event>142</Event>' }
        $receipt = $postUse.Clone()
        $receipt.verified_detached=$false; $receipt.device_absent=$false; $receipt.awaiting_restart=$true; $receipt.disk_id='device'
        $receipt.restart = @{ anchor=$anchor; before=$before; after=$after; log=$log }
        switch ($fault) {
            'file' { $after.file_id='b' * 32 }
            'scratch' { $after.scratch='different' }
            'system' { $after.system='other' }
            'still-attached' { $after.attached=$true }
            'same-boot' { $after.boot=$before.boot }
            'wrong-xml' { $cycle.xml='<Event>141</Event>' }
            'unplanned' { $cycle.planned_removal=$false }
            'lost-lock' { $receipt.locked_and_dismounted=$false }
            'query-denied' { $after.release.query_error='HRESULT 0x80070005,Get-DiskImage Access is denied.' }
            'wrong-error' { $after.release.query_error='HRESULT 0x80070002,Get-DiskImage File missing' }
            'no-proof' { $after.release=$null }
            'other-file' { $after.release.file_id='c' * 32 }
            'other-path' { $after.release.image='S:\datalab\other.vhdx' }
            'other-volume' { $after.release.scratch='other' }
            'busy' { $after.release.exclusive_read=$false }
            'provider' { $after.release.provider_empty='true' }
            'remounted' { $after.release.attached=$true }
        }
        $reason = $null
        try {
            Assert-AcceptanceOffline $receipt example $partition 5 -AfterUse
            if ($fault -ne 'before-restart') { Confirm-FixtureRestart $receipt @{storage_events=@($cycle)} }
            Assert-AcceptanceDetach $receipt example $partition 5 -AfterUse
        } catch { $reason=$_.Exception.Message }
        if ($fault -in 'clean','query-denied') {
            if ($reason -or $state.pass -ne 2 -or $receipt.events.Count -or $log.events.Count -ne 1) {
                throw "Clean restart was rejected or lost evidence. $reason"
            }
        } elseif (!$reason) { throw "Accepted an incomplete restart with $fault" }
        if ($fault -in 'early','late' -and $reason -notmatch 'disk event 51') { throw "Lost $fault disk warning. $reason" }
    }
}
"Acceptance detach receipt checks passed."
