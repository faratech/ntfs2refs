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

# Run only the provider setup decision. Never invoke DISM on the host.
& {
    $ast = Read-FixtureScript 'Invoke-DataVolumeAttempt.ps1'
    $setup = @($ast.FindAll({param($node)
        $node -is [Management.Automation.Language.IfStatementAst] -and
            $node.Clauses[0].Item1.Extent.Text -eq '$projfsFeatures' -and $node.Extent.Text.Contains('/Enable-Feature')
    }, $true))
    if ($setup.Count -ne 1) { throw 'Expected one projected file system setup' }
    $runSetup = [scriptblock]::Create($setup[0].Extent.Text)
    $session = 'test'; $projfsFeatures = @('projfs')
    function Say($text) {}
    function Restart-ControlOs($reason) { $probe.restarts++ }
    function Invoke-Command {
        [CmdletBinding()]param($Session, [scriptblock]$ScriptBlock)
        if ($Session -ne 'test') { throw 'Unexpected guest session' }
        if ($ScriptBlock -match '/Enable-Feature') {
            $probe.requests++
            return @{exit=$probe.exit; text='DISM feature result'}
        }
        if ($ScriptBlock -match 'Get-Disk') { return 5 }
        if ($ScriptBlock -notmatch '/Get-FeatureInfo') { throw 'Unexpected provider action' }
        $probe.queries++
        if ($mode -eq 'lost' -and $probe.queries -gt 1) { throw 'Lost state query' }
        $observed = if ($probe.queries -eq 1) { $probe.before }
            elseif ($mode -eq 'pending' -and !$probe.restarts) { 'Enable Pending' } else { $probe.after }
        @{state=$observed;filter_loaded=($observed -eq 'Enabled')}
    }
    foreach ($mode in 'refused','lost','unchanged','success','pending','preexisting','already-pending','unknown') {
        $probe = @{queries=0;requests=0;restarts=0;before='Disabled';after='Enabled';exit=0}
        switch ($mode) {
            { $_ -in 'refused','lost' } { $probe.exit=775; $probe.after='Disabled' }
            'unchanged' { $probe.after='Disabled' }
            'pending' { $probe.exit=3010 }
            'preexisting' { $probe.before='Enabled' }
            'already-pending' { $probe.before='Enable Pending' }
            'unknown' { $probe.before='unknown (dism exit 1)' }
        }
        $verdict = @{outcome='harness-error'}
        $failure = $null
        try { . $runSetup } catch { $failure=$_.Exception.Message }
        $p = $verdict.projfs
        $attempt = $probe.before -eq 'Disabled'
        $reject = $mode -in 'refused','lost','unchanged','unknown'
        if ([bool]$failure -ne $reject -or ($reject -and $verdict.outcome -ne 'projfs-not-available') -or
            $p.enable_attempted -ne $attempt -or $probe.requests -ne [int]$attempt -or
            ($attempt -and $p.enable_exit -ne $probe.exit) -or (!$attempt -and $null -ne $p.enable_exit) -or
            $p.enabled_now -ne ($mode -in 'success','pending') -or
            $probe.restarts -ne [int]($mode -in 'pending','already-pending') -or
            ($mode -in 'refused','lost' -and $failure -notlike '*dism exit 775*DISM feature result*') -or
            ($mode -eq 'refused' -and ($p.state -ne 'Disabled' -or $p.filter_loaded)) -or
            ($mode -eq 'lost' -and $p.state_check_error -notlike '*Lost state query*')) {
            throw "Incorrect ProjFS evidence for $mode. $failure"
        }
    }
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
        if ($FilterHashtable.LogName -ne 'System' -or 50 -notin $FilterHashtable.Id -or $FilterHashtable.StartTime.ToUniversalTime() -ne $state.started -or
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
    foreach ($mode in 'empty','lost','denied','malformed','late50','late131','late134','failure','missing',
            'dirty','lost-mount','unjudged','premature','missing-xml','original50',
            'original131','original134','missing-step','invalid-pass','bad-events','control-failed','resume-failed','detach-failed') {
        $state.mode=$mode; $state.reads=0
        $state.event=if ($mode -like '*134') { 134 } elseif ($mode -like '*50') { 50 } else { 131 }
        $KeepVolume = $false
        $step = [pscustomobject]@{step='ReFS events'; ok=$true; started_utc=$start.AddSeconds(20).ToString('o')}
        $history = [pscustomobject]@{step='ReFS remount history'; ok=$true}
        $mount = [pscustomobject]@{round=1; started_utc=$start; offline_utc=$start.AddSeconds(1); online_utc=$start.AddSeconds(3)}
        $mountRecord = [pscustomobject]@{round=1; provider='Microsoft-Windows-ReFS'; id=4; record=32; time_utc=$start.AddSeconds(2)
            dirty=$false; target=$true; xml='<Event/>'}
        $use = [pscustomobject]@{ passed=$true; started_utc=$start.ToString('o'); storage_events=@(); steps=@($step,$history)
            mount_log=[pscustomobject]@{channel='Microsoft-Windows-ReFS/Operational';reads=1;status='checked'}
            mounts=@($mount); mount_events=@($mountRecord) }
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
            'dirty' { $mountRecord.dirty=$true }
            'lost-mount' { $use.mount_events=@() }
            'unjudged' { $mountRecord.target=$null }
            'premature' { $mountRecord.time_utc=$start }
            'missing-xml' { $mountRecord.xml=$null }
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

# Replay a partial capture on the host. The first VHDX stays held. A
# damaged copy, unsafe path or duplicate must not cost the later records.
& {
    . "$PSScriptRoot/IntegrityWorkEvidence.ps1"
    $ast = Read-FixtureScript 'Invoke-DataVolumeAttempt.ps1'
    $capture = @($ast.FindAll({param($n)
        $n -is [Management.Automation.Language.IfStatementAst] -and $n.Clauses[0].Item1.Extent.Text -eq '$IntegrityRecords' -and
            $n.Extent.Text.Contains('$verdict.outcome_before_integrity')
    }, $true))
    if ($capture.Count -ne 1) { throw 'Missing the integrity capture decision' }
    $decision = [scriptblock]::Create($capture[0].Extent.Text)
    $work = 'S:\datalab\runs\job-' + ('a' * 32)
    $bytes = [byte[]](1,2,3)
    $hash = [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($bytes))
    $active = @{ mode='partial'; calls=0 }
    function New-EvidenceRow($path) {
        @{ relative=$path; bytes=3; sha256=$hash; file_id=$null; attachment=$null; error=$null; copied=$false }
    }
    function Invoke-Command {
        [CmdletBinding()]param($Session,$ArgumentList,$ScriptBlock)
        if ($ArgumentList -ne $work) { throw 'Unexpected evidence source' }
        $image = New-EvidenceRow 'run\shadow.vhdx'
        $image.file_id = 'b' * 32
        $files = @($image)
        if ($active.mode -eq 'partial') {
            $image.attachment = @{ number=6; disk_id='held' }
            $image.error = 'Image still held'
            $image.sha256 = $null
            $files += New-EvidenceRow 'run\bad'
            $files += New-EvidenceRow '..\escaped'
        }
        $files += New-EvidenceRow 'run\resource-intent.json'
        if ($active.mode -eq 'partial') { $files += New-EvidenceRow 'run\RESOURCE-INTENT.json' }
        $files += New-EvidenceRow 'last'
        @{directory=$work; volume='scratch'; boot_utc='2026-12-17T00:00:00Z'; files=$files} | ConvertTo-Json -Depth 5
    }
    function Copy-Item {
        [CmdletBinding()]param($FromSession,$LiteralPath,$Destination,[switch]$Force)
        $active.calls++
        if (!$LiteralPath.StartsWith($work+'\')) { throw 'Unexpected working file' }
        if ($LiteralPath.EndsWith('\bad')) { [IO.File]::WriteAllBytes($Destination,[byte[]](1,2,4)) }
        else { [IO.File]::WriteAllBytes($Destination,$bytes) }
    }
    function Save-IntegrityHostCrashes {}
    function Get-IntegrityMountedVolume {}
    function Save-IntegrityEvents { @{ serious_count=0; event_scope=@{completed=$true} } }
    function Save-IntegrityFailure { Save-IntegrityWorkEvidence $session $work $integrityStorage }
    $Name = 'synthetic'; $VmId = [guid]::NewGuid(); $integrityStarted = [datetime]::UtcNow
    $session = @{ State='Opened' }; $IntegrityRecords = $true
    $sourceSnapshot = $captureBinding = $null; $NativeRefsControl = $false
    $guestRoot = $attemptGuestRoot = 'records'; $privateScratch = $work; $integrityBeforeVolumes = $null
    $parent = [IO.Path]::GetFullPath([IO.Path]::GetTempPath()).TrimEnd('\')
    $path = Join-Path $parent ('n2r-evidence-' + [guid]::NewGuid().ToString('N'))
    $root = New-Item -ItemType Directory -Path $path
    try {
        foreach ($mode in 'partial','complete') {
            $active.mode=$mode; $active.calls=0; $KeepVolume=$false
            $integrityStorage = (New-Item -ItemType Directory -Path (Join-Path $path $mode)).FullName
            $verdict = [ordered]@{outcome='refused-source-unchanged'}
            . $decision
            $inventory = Get-Content -LiteralPath "$integrityStorage\working-evidence.json" -Raw | ConvertFrom-Json
            $saved = @($inventory.files | Where-Object copied)
            if ($active.calls -ne 3 -or $verdict.outcome_before_integrity -ne 'refused-source-unchanged' -or
                $saved[-1].relative -ne 'last' -or (Test-Path -LiteralPath "$integrityStorage\escaped")) { throw "Invalid $mode capture" }
            if ($mode -eq 'partial') {
                if (!$KeepVolume -or $verdict.outcome -ne 'integrity-capture-failed' -or
                    $verdict.outcome_before_capture_failure -ne 'refused-source-unchanged' -or
                    $verdict.integrity_error -notlike '*4 of 6*Image still held*' -or
                    $inventory.files[0].attachment.disk_id -ne 'held' -or $inventory.files[1].error -notlike '*SHA-256*' -or
                    $saved.Count -ne 2 -or $saved[0].relative -ne 'run\resource-intent.json') { throw 'Lost partial capture' }
            } elseif ($KeepVolume -or $verdict.outcome -ne 'refused-source-unchanged' -or
                $saved.Count -ne 3 -or $saved[0].sha256 -ne $hash) { throw 'Lost complete capture' }
        }
    } finally {
        $actual = Get-Item -LiteralPath $root.FullName -Force
        if ($actual.FullName -cne $path -or $actual.Parent.FullName -ine $parent -or $actual.LinkType -or
            $actual.Name -notmatch '^n2r-evidence-[a-f0-9]{32}$') { throw 'Unexpected temporary evidence directory' }
        Remove-Item -LiteralPath $actual.FullName -Recurse -Force
    }
}

# A failed detach or copy must never be followed by an attempted remount.
# Use the real receipt checks with a synthetic disk and no guest access.
& {
    . "$PSScriptRoot/IntegritySourceSnapshot.ps1"
    $binding = @{ disk=5; guid=[guid]::NewGuid(); id='original' }
    $state = @{ mode=''; steps=@() }
    function Invoke-AcceptanceDetach($Session, $Name, $Partition, $DiskNumber, $ExpectedFileSystem, $NtfsSnapshot) {
        if ($NtfsSnapshot -ne $binding -or $ExpectedFileSystem -ne 'NTFS') { throw 'Missing snapshot binding' }
        $state.steps += 'detach'
        @{ disk=$DiskNumber; partition=$Partition; image="S:\datalab\$Name.vhdx"; disk_id=$binding.id
            filesystem='NTFS'; failure=$null; event_error=$null; event_reads=2; events=@()
            offline_observations=1; offline_volumes=@('volume'); started_utc='2026-12-17T01:00:00Z'
            finished_utc='2026-12-17T01:00:02Z'; verified_detached=$true; device_absent=($state.mode -ne 'present')
            snapshot_file_id=('a'*32); locked_and_dismounted=($state.mode -ne 'unlocked')
            disk_number=5; other_disk_numbers=@(0,1) }
    }
    function Set-Content { [CmdletBinding()]param($LiteralPath, $Encoding, [Parameter(ValueFromPipeline)]$Value)
        if (!(Split-Path -Leaf $LiteralPath).Equals('source-detach.json')) { throw 'Unexpected evidence file' }
        $state.steps += 'receipt'
    }
    function Copy-IntegrityImage($Session,$Image,$Destination,$ExpectedFileId) {
        $state.steps += 'copy'
        if ($state.mode -eq 'corrupt' -or $ExpectedFileId -ne ('a'*32)) { throw 'Snapshot differs' }
        @{ file_id=$ExpectedFileId; sha256=('c'*64); bytes=2MB }
    }
    function Invoke-Command {
        [CmdletBinding()]param($Session,$ArgumentList,$ScriptBlock)
        $state.steps += 'reattach'
        if ($ArgumentList[2].file_id -ne $ArgumentList[0].snapshot_file_id) { throw 'Lost the image identity' }
        $mounts = @($ScriptBlock.Ast.FindAll({param($n)
            $n -is [Management.Automation.Language.CommandAst] -and $n.GetCommandName() -eq 'Mount-DiskImage'
        }, $true))
        if ($mounts.Count -ne 1 -or ($mounts[0].CommandElements | Where-Object {
            $_ -is [Management.Automation.Language.CommandParameterAst] -and $_.ParameterName -eq 'NoDriveLetter'
        })) { throw 'The source attachment must support a second mount with its drive letter' }
        '2026-12-17T01:00:04Z'
    }
    foreach ($mode in 'present','unlocked','corrupt','success') {
        $state.mode=$mode; $state.steps=@()
        $rejected=$false
        try { $proof = Save-IntegritySource 'test' 'fixture' $PSScriptRoot $binding }
        catch { $rejected=$true; if ($mode -eq 'success') { throw } }
        $sequence = if ($mode -eq 'success') { 'detach,receipt,copy,reattach' }
            elseif ($mode -eq 'corrupt') { 'detach,receipt,copy' } else { 'detach,receipt' }
        if (($state.steps -join ',') -ne $sequence -or $rejected -ne ($mode -ne 'success')) {
            throw "Unexpected snapshot outcome for $mode. Steps $($state.steps -join ',')"
        }
        if (!$rejected -and ($proof.sha256 -ne ('c'*64) -or $proof.disk_id -ne $binding.id)) { throw 'Incomplete snapshot proof' }
    }
}

# A missing V: must cross remoting as an absence. Empty pipeline objects
# have no Path or Guid, and used to prevent the event log from being saved.
& {
    . "$PSScriptRoot/IntegrityEvidence.ps1"
    function Get-Volume {
        [CmdletBinding()]param($DriveLetter)
        if (!$DriveLetter) { [pscustomobject]@{DriveLetter='S'; Path='scratch'} }
    }
    function Get-Partition { [CmdletBinding()]param($DriveLetter) }
    function Invoke-Command($Session,$ArgumentList,$ScriptBlock) {
        if ($ArgumentList) {
            return [pscustomobject]@{windows='26300'; ended_utc=[datetime]::UtcNow.ToString('o'); events=@()}
        }
        $observed = & $ScriptBlock
        [Management.Automation.PSSerializer]::Deserialize([Management.Automation.PSSerializer]::Serialize($observed, 5))
    }
    function Set-Content { [CmdletBinding()]param($LiteralPath,$Encoding,[Parameter(ValueFromPipeline)]$Value)
        if ((Split-Path -Leaf $LiteralPath) -ne 'storage-events.json') { throw 'Unexpected event log path' }
        $saved.raw = $Value
    }
    $saved = @{}
    $mounted = Get-IntegrityMountedVolume 'test'
    $before = @{target='fixture';partition=[guid]::NewGuid();other=@('scratch')}
    $event = Save-IntegrityEvents 'test' ([datetime]::UtcNow.AddMinutes(-1)) 'records' $PSScriptRoot $null $before $mounted $null
    if ($null -ne $mounted.volume -or $null -ne $mounted.partition -or $null -ne $mounted.refs -or
        !$saved.raw -or $event.event_scope.completed -or $event.event_scope.partition -or
        $event.event_scope.aliases[0] -ne 'fixture') { throw 'Missing volume broke capture or yielded a passing observation' }
}

# PowerShell Direct runs later commands in the same scope. Simulate a
# failure at the first query and verify that Stop is local to that step.
& {
    . "$PSScriptRoot/IntegrityEvidence.ps1"
    function Stop-TestQuery {
        if ($ErrorActionPreference -ne 'Stop') { throw 'Storage errors are not terminating' }
        throw 'Mock storage failure'
    }
    function Get-Item { Stop-TestQuery }
    function fsutil.exe { Stop-TestQuery }
    foreach ($step in 'Invoke-AcceptanceDetach','Copy-IntegrityImage','Save-IntegritySource','Save-IntegrityWorkEvidence') {
        $commands = @((Get-Command $step).ScriptBlock.Ast.FindAll({param($n)
            $n -is [Management.Automation.Language.CommandAst] -and $n.GetCommandName() -eq 'Invoke-Command'
        }, $true))
        if ($commands.Count -ne 1) { throw "Missing guest operation in $step" }
        $operation = $commands[0].CommandElements[-1].ScriptBlock.GetScriptBlock()
        $first = if ($step -eq 'Save-IntegritySource') { @{image='test'} } else { 'S:\datalab\runs\job-' + ('b'*32) }
        $caught = $null
        $ErrorActionPreference = 'Continue'
        try { . $operation $first }
        catch { $caught = $_.Exception.Message }
        if ($caught -ne 'Mock storage failure' -or $ErrorActionPreference -ne 'Continue') {
            throw "$step leaked the guest error preference or ignored a storage error. $caught"
        }
    }
}

# Exercise the real connection and boot checks with mock sessions. A
# connection to the previous boot is not evidence of a restart.
& {
    . "$PSScriptRoot/IntegrityEvidence.ps1"
    $id = [guid]::NewGuid()
    $before = [datetime]::UtcNow.AddMinutes(-5)
    function New-PSSession {
        [CmdletBinding()]param($VMId, $Credential)
        if ($mode -eq 'transport') { throw 'Guest connection failed' }
        if ($mode -eq 'absent') { return }
        @{VMId=$(if ($mode -eq 'wrong') {[guid]::NewGuid()} else {$VMId}); State='Opened'}
    }
    function Invoke-Command {
        [CmdletBinding()]param($Session, $ScriptBlock)
        if ($mode -eq 'query') { throw 'Guest CIM query failed' }
        if ($mode -eq 'stale') { return $before }
        if ($mode -eq 'missing') { return }
        $before.AddMinutes(1)
    }
    function Remove-PSSession {
        [CmdletBinding()]param($Session)
        if (!$Session) { throw 'Closed a null session' }
        $calls.closed++
    }
    foreach ($mode in 'absent','transport','wrong','query','missing','stale','fresh') {
        $calls = @{closed=0}; $observed = [ordered]@{}; $caught = $null
        try { $session = Wait-IntegrityGuestSession $id $null 0 $before $observed }
        catch { $caught = $_.Exception.Message }
        if ($mode -eq 'fresh') {
            if ($caught -or !$session -or !$observed.verified -or $calls.closed) { throw "Lost a usable boot. $caught" }
            continue
        }
        $phase = if ($mode -in 'absent','transport','wrong') { 'opening PowerShell Direct' }
            elseif ($mode -eq 'stale') { 'confirming a new boot' } else { 'querying the guest boot time' }
        if (!$caught -or $observed.verified -or $observed.attempts -ne 1 -or !$observed.finished_utc -or
            !$observed.last_error_id -or !$observed.last_error -or !$caught.Contains($observed.last_error) -or
            $observed.last_phase -ne $phase -or $calls.closed -ne [int]($mode -notin 'absent','transport')) {
            throw "Lost $mode failure evidence. $caught"
        }
    }
}

# Replay both failed connections through the capture, retention and save
# decisions. Closing a missing session must not suppress the first failure.
& {
    $ast = Read-FixtureScript 'Invoke-DataVolumeAttempt.ps1'
    $capture = @($ast.FindAll({ param($n)
        $n -is [Management.Automation.Language.IfStatementAst] -and $n.Clauses[0].Item1.Extent.Text -eq '$IntegrityRecords' -and
            $n.Extent.Text.Contains('$verdict.outcome_before_integrity')
    }, $true))
    $keep = @($ast.FindAll({ param($n)
        $n -is [Management.Automation.Language.IfStatementAst] -and $n.Clauses[0].Item1.Extent.Text -eq '$KeepVolume' -and
            $n.Extent.Text.Contains('$verdict.retained_fixture')
    }, $true))
    $save = @($ast.FindAll({ param($n)
        $n -is [Management.Automation.Language.TryStatementAst] -and $n.Finally -and
            $n.Body.Extent.Text.Trim() -eq '{ Save-Verdict }' -and $n.Finally.Extent.Text.Contains('Remove-PSSession')
    }, $true))
    if ($capture.Count -ne 1 -or $keep.Count -ne 1 -or $save.Count -ne 1) { throw 'Missing held verdict handling' }
    function Say($Message) {}
    function Save-IntegrityHostCrashes {}
    function Wait-IntegrityGuestSession { throw 'Failed capture connection' }
    function Save-Verdict { $calls.saved++ }
    function Remove-PSSession { $calls.closed++; throw 'Unexpected session close' }
    $calls = @{saved=0;closed=0}
    $Name='held'; $VmId=[guid]::NewGuid(); $session=$null; $credential=$null
    $IntegrityRecords=$true; $integrityStarted=[datetime]::UtcNow; $integrityStorage='private'
    $hostDisk=$null; $container='vhdx'; $privateScratch='work'; $attemptGuestRoot='guest'
    $KeepVolume=$false
    $verdict = [ordered]@{outcome='integrity-reboot-incomplete'; error='Original reboot failure'; reboot_use=$false}
    foreach ($statement in $capture[0],$keep[0],$save[0]) { . ([scriptblock]::Create($statement.Extent.Text)) }
    if (!$KeepVolume -or $calls.closed -or $calls.saved -ne 1 -or $verdict.error -ne 'Original reboot failure' -or
        $verdict.outcome -ne 'integrity-capture-failed' -or $verdict.outcome_before_capture_failure -ne 'integrity-reboot-incomplete' -or
        $verdict.integrity_error -ne 'Failed capture connection' -or $verdict.retained_fixture.image -ne 'S:\datalab\held.vhdx') {
        throw 'Lost original error, cleanup failure or retained paths after a guest timeout'
    }
    $release = Read-FixtureScript 'Invoke-ReleaseQualification.ps1'
    $shutdown = @($release.FindAll({param($n)
        $n -is [Management.Automation.Language.IfStatementAst] -and $n.Clauses[0].Item1.Extent.Text -eq '$integrityHeld'
    }, $true))
    if ($shutdown.Count -ne 1) { throw 'Missing integrity guest hold' }
    function Get-VM { throw 'Touched a retained VM' }
    function Stop-VM { throw 'Stopped a retained VM' }
    $integrityHeld=$true
    . ([scriptblock]::Create($shutdown[0].Extent.Text)) 3>$null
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
