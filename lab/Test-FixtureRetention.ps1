# Host-only replays. No Hyper-V operations, guest sessions or test disks.
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
. "$PSScriptRoot/FixtureObservation.ps1"

function Read-FixtureScript([string]$Leaf) {
    $errors = $null
    $tree = [Management.Automation.Language.Parser]::ParseFile(
        (Join-Path $PSScriptRoot $Leaf), [ref]$null, [ref]$errors)
    if ($errors.Count) { throw $errors[0] }
    $tree
}

# Run the actual decision before removal and the final event check. Omit
# the intervening dismount and all cleanup operations.
& {
    $ast = Read-FixtureScript 'Invoke-DataVolumeAttempt.ps1'
    $guards = @($ast.FindAll({ param($n)
        $n -is [Management.Automation.Language.IfStatementAst] -and
            $n.Clauses[0].Item1.Extent.Text.StartsWith('$ordinaryUse -and')
    }, $true))
    $retain = @($ast.FindAll({ param($n)
        $n -is [Management.Automation.Language.IfStatementAst] -and $n.Clauses[0].Item1.Extent.Text -eq '$KeepVolume' -and
            $n.Extent.Text.Contains('$verdict.retained_fixture')
    }, $true))
    $cleanup = @($ast.FindAll({ param($n)
        $n -is [Management.Automation.Language.IfStatementAst] -and $n.Clauses[0].Item1.Extent.Text -eq '-not $KeepVolume' -and
            $n.Extent.Text.Contains('Remove-DataFixtureFile')
    }, $true))
    if ($guards.Count -ne 2 -or $retain.Count -ne 1 -or $cleanup.Count -ne 1 -or
        $guards[1].Extent.EndOffset -gt $retain[0].Extent.StartOffset -or
        $retain[0].Extent.EndOffset -gt $cleanup[0].Extent.StartOffset) { throw 'Unprotected fixture cleanup' }
    $check = [scriptblock]::Create(($guards[0].Extent.Text, $guards[1].Extent.Text, $retain[0].Extent.Text -join [Environment]::NewLine))
    $start = [datetime]::UtcNow.AddMinutes(-1)
    $state = @{ reads=0; event=0; mode='empty'; started=$start }
    function Say($Text) {}
    function Invoke-Command {
        [CmdletBinding()]param($Session, $ArgumentList, [scriptblock]$ScriptBlock)
        if ($Session -ne 'test') { throw 'Unexpected session' }
        if ($state.mode -eq 'lost') { throw 'Guest unavailable' }
        if ($state.mode -eq 'malformed') { return '{}' }
        & $ScriptBlock $ArgumentList
    }
    function Get-WinEvent {
        [CmdletBinding()]param($FilterHashtable)
        $state.reads++
        if ($FilterHashtable.LogName -ne 'System' -or $FilterHashtable.StartTime.ToUniversalTime() -ne $state.started -or
            $FilterHashtable.EndTime -lt $FilterHashtable.StartTime -or 131 -notin $FilterHashtable.Id -or
            134 -notin $FilterHashtable.Id) { throw 'Incomplete guest observation interval' }
        if ($state.mode -eq 'empty') { Write-Error 'No matching events' -ErrorId NoMatchingEventsFound -ErrorAction Stop }
        if ($state.mode -eq 'denied') { throw 'System log access denied' }
        $event = [pscustomobject]@{ ProviderName='Microsoft-Windows-ReFS'; Id=$state.event; RecordId=83
            TimeCreated=$start.AddSeconds(10) }
        $event | Add-Member -MemberType ScriptMethod -Name ToXml -Value { '<Event>retained</Event>' }
        $event
    }
    $Name = 'example'; $VmId = [guid]::NewGuid(); $session = 'test'
    $hostDisk = $null; $container = 'vhdx'; $privateScratch = 'work'; $attemptGuestRoot = 'records'
    $ordinaryUse = $true
    foreach ($mode in 'empty','lost','denied','malformed','late131','late134','failure','missing',
            'original131','original134','missing-step','invalid-pass','bad-events','control-failed','resume-failed','detach-failed') {
        $state.mode=$mode; $state.reads=0
        $state.event=if ($mode -like '*134') { 134 } else { 131 }
        $KeepVolume = $false
        $step = [pscustomobject]@{step='ReFS events'; ok=$true; started_utc=$start.AddSeconds(20).ToString('o')}
        $use = [pscustomobject]@{ passed=$true; started_utc=$start.ToString('o'); storage_events=@(); steps=@($step) }
        $verdict = [ordered]@{ outcome='converted'; acceptance=$use }
        switch ($mode) {
            'failure' { $verdict.outcome='converted-but-use-failed'; $use.passed=$false }
            'control-failed' { $verdict.outcome='control-use-failed'; $use.passed=$false }
            'resume-failed' { $verdict.outcome='resumed-but-use-failed'; $use.passed=$false }
            'detach-failed' { $verdict.outcome='acceptance-detach-failed' }
            'missing' { $verdict.Remove('acceptance') }
            'missing-step' { $step.step='unrelated' }
            'invalid-pass' { $use.passed='false' }
            'bad-events' { $use.storage_events=$null }
            { $_ -like 'original*' } { $use.storage_events=@([pscustomobject]@{provider='Microsoft-Windows-ReFS';id=$state.event}) }
        }
        . $check
        if ($mode -eq 'empty') {
            if ($KeepVolume -or $state.reads -ne 1 -or $verdict.outcome -ne 'converted' -or
                $verdict.use_integrity_window.events.Count) { throw "A clean observation did not release the image. $($verdict['use_integrity_error']) Outcome $($verdict.outcome), reads $($state.reads)." }
        } elseif (!$KeepVolume -or $verdict.outcome -eq 'converted' -or
            $verdict.retained_fixture.image -ne 'S:\datalab\example.vhdx' -or
            $verdict.retained_fixture.working_files -ne $privateScratch) { throw "Discarded $mode fixture" }
        if ($mode -like 'late*' -and ($verdict.outcome -ne 'use-integrity-event' -or
            $verdict.use_integrity_window.events[0].id -ne $state.event -or
            $verdict.use_integrity_window.events[0].xml -ne '<Event>retained</Event>')) { throw "Lost $mode evidence" }
        if ($mode -eq 'detach-failed' -and ($verdict.outcome -ne 'acceptance-detach-failed' -or
            $verdict.use_integrity_window.events[0].id -ne 131)) { throw 'Lost a late integrity event or the detach failure' }
    }
}

# Exercise actual scheduling with fake jobs. A held VM must stay unavailable,
# while an independently cleaned VM can continue draining the remaining queue.
& {
    $first = [guid]::NewGuid()
    $second = [guid]::NewGuid()
    $calls = [Collections.Generic.List[string]]::new()
    $dispatch = @{ state='Completed' }
    function Get-VM($Id) {
        if ($Id -notin $first,$second) { throw 'Unexpected VM' }
        [pscustomobject]@{ State='Running'; Name=[string]$Id; Id=[guid]$Id }
    }
    function Start-Job($ScriptBlock, $ArgumentList) {
        $calls.Add($ArgumentList[3])
        if ($dispatch.state -eq 'throw') { throw 'Lost the dispatch response' }
        [pscustomobject]@{ vm=$ArgumentList[3]; case=($ArgumentList[4] | ConvertFrom-Json).Name; State=$dispatch.state }
    }
    function Receive-Job {
        [CmdletBinding()]param($Job)
        [pscustomobject]@{ vm=$Job.vm; name=$Job.case; outcome='converted'; seconds=0; detail=''
            cleanup_ok=($Job.vm -eq $second) }
    }
    function Remove-Job($Job,[switch]$Force) {}
    function Start-Sleep($Milliseconds) {}
    $fixtureHolds = @{}
    $argsForMatrix = @{ Prefix='receipt-test'; Cases=@('a|-Check','b|-Check','c|-Check','d|-Check')
        RecordsDirectory=$PSScriptRoot; LogDirectory=$PSScriptRoot; FixtureHolds=$fixtureHolds }
    $null = & "$PSScriptRoot/Invoke-DataVolumeMatrix.ps1" @argsForMatrix -VmId $first,$second
    if (($calls -join ',') -ne "$first,$second,$second,$second" -or $fixtureHolds.Count -ne 1 -or
        $fixtureHolds[$first.Guid] -ne 'receipt-test-a') { throw 'Reused a VM with a retained disk' }
    foreach ($fake in @(
        [pscustomobject]@{vm=$first;name='unrelated';cleanup_ok=$true},
        [pscustomobject]@{vm=$second;name='receipt-test-a';cleanup_ok=$true},
        [pscustomobject]@{vm=$first;name='receipt-test-a';cleanup_ok='true'},
        [pscustomobject]@{vm=$first;name='receipt-test-a'}
    )) {
        Complete-FixtureAssignment $fixtureHolds $first.Guid 'receipt-test-a' $fake
        if (!$fixtureHolds.Count) { throw 'Unrelated or ambiguous cleanup released the disk' }
    }
    $blocked = $false
    try { $null = & "$PSScriptRoot/Invoke-DataVolumeMatrix.ps1" @argsForMatrix -VmId $first }
    catch { $blocked = $_.Exception.Message -like 'No VM is safe to reuse*' }
    if (!$blocked -or $calls.Count -ne 4) { throw 'Matrix did not stop with all VMs held' }
    foreach ($end in 'Failed','throw') {
        $dispatch.state = $end
        $fixtureHolds.Remove($second.Guid)
        $rejected = $false
        try { $null = & "$PSScriptRoot/Invoke-DataVolumeMatrix.ps1" @argsForMatrix -VmId $second }
        catch { $rejected = $_.Exception.Message -match 'No VM is safe|Lost the dispatch' }
        if (!$rejected -or !$fixtureHolds.ContainsKey($second.Guid)) { throw "Lost the VM on dispatch state $end" }
    }
    $gate = Read-FixtureScript 'Invoke-GateRound.ps1'
    $stop = $gate.Find({param($n)
        $n -is [Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq 'Stop-RoundVm'
    }, $true)
    . ([scriptblock]::Create($stop.Extent.Text))
    $vms = @{ held=[pscustomobject]@{Id=$first} }
    function Say($Text) {}
    function Stop-VM { throw 'Touched a held VM' }
    function Get-VMHardDiskDrive { throw 'Touched a held disk' }
    Stop-RoundVm held
}
'Fixture evidence retention checks passed.'
