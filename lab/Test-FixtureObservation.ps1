# No disk image or guest is used. Hold a real log with the same read-only
# sharing that can overlap the harness's two-second sampling loop.
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
. "$PSScriptRoot\FixtureObservation.ps1"
$log = [IO.Path]::GetTempFileName()
try {
    Add-FixtureLogLine $log 'first'
    if (!('FixtureLogReader' -as [type])) {
        Add-Type -TypeDefinition @'
using System.IO;
using System.Threading.Tasks;
public static class FixtureLogReader {
    public static async Task Hold(string path) {
        using (var reader = File.OpenRead(path)) {
            await Task.Delay(350).ConfigureAwait(false);
        }
    }
}
'@
    }
    $held = [FixtureLogReader]::Hold($log)
    Add-FixtureLogLine $log "second$([Environment]::NewLine)third"
    $held.GetAwaiter().GetResult() | Out-Null
    $reader = [IO.File]::OpenRead($log)
    try {
        $failure = $null
        try { Add-FixtureLogLine $log 'must not appear' 0 } catch { $failure = $_.Exception.Message }
        if (!$failure -or !$failure.Contains($log) -or $failure -notmatch 'Windows error (32|33)') { throw 'Expected a named sharing failure' }
    } finally { $reader.Dispose() }
    $reader = [IO.File]::Open($log, 'Open', 'Read', 'ReadWrite')
    try { Add-FixtureLogLine $log 'fourth' 0 } finally { $reader.Dispose() }
    if (([IO.File]::ReadAllLines($log) -join ',') -cne 'first,second,third,fourth') { throw 'A sample was duplicated or lost' }
    $failure = $null
    try { Add-FixtureLogLine ($log + '\nonexistent') 'must not appear' } catch { $failure = $_.Exception.Message }
    if (!$failure -or $failure -match 'Windows error (32|33)') { throw 'Expected a permanent path error' }
} finally {
    [IO.File]::Delete($log)
}
$state = @{ pending = 'attempt' }
foreach ($bad in @($null, @{stopped=$false; receipt=$true}, @{stopped=$true; receipt=$false},
                   @{stopped='false'; receipt=$true}, @{stopped=$true; receipt='true'})) {
    $refused = $false
    try { Confirm-FixtureWorkerExit $state 'attempt' $bad } catch { $refused = $true }
    if (!$refused -or $state.pending -ne 'attempt') { throw 'Missing or ambiguous exit permitted cleanup' }
}
$ended = @{ stopped=$true; receipt=$true }
$refused = $false
try { Confirm-FixtureWorkerExit $state 'someone-else' $ended } catch { $refused = $true }
if (!$refused -or $state.pending -ne 'attempt') { throw 'Another worker released the active fixture' }
Confirm-FixtureWorkerExit $state 'attempt' $ended
if ($state.pending) { throw 'Confirmed completion did not release the fixture' }

# Exercise the actual exit guard with a failing resource writer, without
# opening a session, touching a volume or running the rest of the harness.
$errors = $null
$ast = [Management.Automation.Language.Parser]::ParseFile(
    (Join-Path $PSScriptRoot 'Invoke-DataVolumeAttempt.ps1'), [ref]$null, [ref]$errors)
if ($errors.Count) { throw $errors[0] }
$guard = @($ast.FindAll({ param($node)
    $node -is [Management.Automation.Language.TryStatementAst] -and $node.Finally -and
        $node.Finally.Extent.Text.Contains('cleanup_deferred_for_worker')
}, $true))
if ($guard.Count -ne 1 -or $guard[0].Finally.Statements[0] -isnot [Management.Automation.Language.IfStatementAst]) {
    throw 'The cleanup guard must precede every cleanup step'
}
$workerState = @{ pending='active-worker' }
$session = $null
$verdict = @{ error='recording sample failed' }
function Save-Verdict { $verdict.saved = $true }
$failure = $null
try { & ([scriptblock]::Create($guard[0].Finally.Statements[0].Extent.Text)) } catch { $failure = $_.Exception.Message }
if (!$failure -or !$failure.Contains($verdict.error) -or !$verdict.saved -or $verdict.cleanup_ok -ne $false -or
    $verdict.cleanup_deferred_for_worker -ne $workerState.pending) { throw 'A lost observation allowed fixture cleanup' }
$partition = [guid]::NewGuid()
$scratch = 'S:\datalab\runs\job-' + [guid]::NewGuid().ToString('N')
$run = [IO.Path]::Combine($scratch, [guid]::NewGuid().ToString('N'))
$cancelled = @{
    name = 'cancel'; outcome = 'preparation-cancelled-after-power-off'; interruption = 'vm turned off'
    after_power_off = @{ reattached=$true; source_disk=5 }; converter=@{ exit=0 }
    volume_after = @{ filesystem='NTFS'; health='Healthy'; mounted=$true; disk_offline=$false; disk_read_only=$false }
    manifest = @{ result='identical'; exact=$true; differences=0 }; working_directory=$scratch
    cancel_arguments = @('--recover', "$run\conversion", '--recovery-sha256', ('a'*64), '--rollback')
    cancellation_said_of_what_is_left = "Working files at $run (10 files)"
}
$expected = Get-CancelledFixtureShadow $cancelled $scratch $partition
if ($expected.shadow -ine "$run\shadow.vhdx" -or $expected.source -ine 'S:\datalab\cancel.vhdx' -or $expected.disk -ne 5) {
    throw 'The cancelled shadow was not bound to the original command'
}
foreach ($argsChange in @(@{outcome='converted'}, @{converter=@{exit=1}},
    @{manifest=@{result='identical'; exact=$false; differences=0}}, @{cancellation_said_of_what_is_left='other'},
    @{working_directory='D:\other'}, @{cancel_arguments=@('--recover', "$run\..\conversion", '--recovery-sha256', ('a'*64), '--rollback')},
    @{cancel_arguments=$cancelled.cancel_arguments+@('--resume')})) {
    $wrong = $cancelled.Clone()
    foreach ($key in $argsChange.Keys) { $wrong[$key]=$argsChange[$key] }
    if (Get-CancelledFixtureShadow $wrong $scratch $partition) { throw "Accepted different cancellation data: $($argsChange.Keys)" }
}
if (Get-CancelledFixtureShadow $cancelled $scratch ([guid]::Empty)) { throw 'Accepted an unidentified source partition' }
$cancelled.cancel_arguments += '--yes'
if (!(Get-CancelledFixtureShadow $cancelled $scratch $partition)) { throw 'Missing unattended cancellation' }

# Only a process cancellation can close the returned NTFS fixture here.
# The power-cut path still needs that mounted source for its shadow proof.
foreach ($outcome in 'preparation-cancelled','restart-refused-then-cancelled') {
    $returned = $cancelled.Clone()
    $returned.outcome = $outcome
    Assert-CancelledFixtureReturn $returned
    foreach ($change in @(
        @{outcome='preparation-cancelled-after-power-off'}, @{converter=@{exit=1}},
        @{manifest=@{result='identical';exact='true';differences=0}},
        @{manifest=@{result='identical';exact=$true;differences=1}},
        @{manifest=@{result='changed';exact=$true;differences=0}},
        @{volume_after=$null}
    )) {
        $fault = $returned.Clone()
        foreach ($key in $change.Keys) { $fault[$key] = $change[$key] }
        $rejected = $false
        try { Assert-CancelledFixtureReturn $fault } catch { $rejected = $true }
        if (!$rejected) { throw "Released a cancelled image after changing $($change.Keys)" }
    }
    foreach ($field in 'filesystem','health','mounted','disk_offline','disk_read_only') {
        $fault = $returned.Clone()
        $fault.volume_after = $returned.volume_after.Clone()
        $fault.volume_after[$field] = $null
        $rejected = $false
        try { Assert-CancelledFixtureReturn $fault } catch { $rejected = $true }
        if (!$rejected) { throw "Released a cancelled image without $field" }
    }
}
# Preserve the diagnostic even when the pre-listing storage window is
# incomplete or includes an NTFS transaction-log or write failure.
& {
    function Set-Content {
        [CmdletBinding()]param($LiteralPath,$Encoding,[Parameter(ValueFromPipeline)]$Value)
        process { $capture.json=$Value }
    }
    $image='S:\datalab\test.vhdx'
    $stamp=[datetime]::UtcNow
    foreach ($problem in 'clean','ntfs','missing','partial','wrong-disk','reversed') {
        $window=@{image=$image;cycles=1;returns=1;events=@()
            started_utc=$stamp.ToString('o');finished_utc=$stamp.AddSeconds(3).ToString('o')}
        switch ($problem) {
            'ntfs' { $window.events=@(@{provider='Ntfs';id=137;time_utc=$stamp.ToString('o');xml='<Event/>'}) }
            'missing' { $window.returns=0 }
            'partial' { $window.cycles=2 }
            'wrong-disk' { $window.image='S:\datalab\other.vhdx' }
            'reversed' { $window.finished_utc=$stamp.AddSeconds(-1).ToString('o') }
        }
        $capture=@{json=$null}; $reason=$null
        try { Assert-MbrBaselineObservation $window $image $PSScriptRoot 'before' }
        catch { $reason=$_.Exception.Message }
        if (!$capture.json -or [bool]$reason -ne ($problem -ne 'clean') -or
            ($problem -eq 'ntfs' -and ($reason -notlike '*event 137*' -or
                ($capture.json | ConvertFrom-Json).events[0].xml -cne '<Event/>'))) {
            throw "Incorrect MBR baseline evidence for $problem. $reason"
        }
    }
}
# Read just the boot harness's receipt assignment. No guest or journal is opened.
$parseErrors = $null
$boot = [Management.Automation.Language.Parser]::ParseFile(
    (Join-Path $PSScriptRoot 'Invoke-BootConversionAttempt.ps1'), [ref]$null, [ref]$parseErrors)
if ($parseErrors.Count) { throw "Invalid boot fixture script on PowerShell $($PSVersionTable.PSVersion): $($parseErrors[0])" }
$record = @($boot.FindAll({ param($node)
    $node -is [Management.Automation.Language.AssignmentStatementAst] -and $node.Left.Extent.Text -ceq '$verdict.torn_marker'
}, $true))
if ($record.Count -ne 1) { throw 'Expected a single torn handoff receipt' }
$assignment = [scriptblock]::Create($record[0].Extent.Text)
$torn = @{ marker='handoff'; journal='test'; offset=0; whole_sha256=('a'*64); torn_sha256=('b'*64) }
foreach ($mode in 'fast','thorough') {
    $verdict = @{ verify=$mode }
    $InterruptAt = 'verify-passed'
    & $assignment
    if ($verdict.torn_marker.whole_marker -cnotlike "*apply intent*--verify $mode)" -or
        $verdict.torn_marker.settled_by_recovery -ne $false) { throw "Incorrect simulated $mode handoff receipt" }
}
$InterruptAt = 'apply-handoff-durable'
& $assignment
if ($verdict.torn_marker.whole_marker -cne 'written by the run') { throw 'Wrong origin for a durable handoff marker' }

# Simulate the restored DVD arriving late. Override all Hyper-V calls in
# this scope only. The first empty view must not authorize startup.
& {
    $helper = @($boot.FindAll({param($node)
        $node -is [Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -eq 'Clear-LabInstallationMedia'
    }, $true))
    if ($helper.Count -ne 1) { throw 'Expected DVD verification in the boot harness' }
    . ([scriptblock]::Create($helper[0].Extent.Text))
    $checkpoint = @{Id=[guid]::NewGuid(); VMId=[guid]::NewGuid(); Name='baseline'; VMName='test'}
    $guest = @{Id=$checkpoint.VMId; ParentSnapshotId=$checkpoint.Id; State='Off'}
    $slot = [pscustomobject]@{VMId=$guest.Id; ControllerType='SCSI'; ControllerNumber=0; ControllerLocation=3; Path='install.iso'}
    $test = @{reads=0; clears=0; stuck=$false}
    function Get-LabVm { $guest }
    function Say([string]$Text) {}
    function Start-Sleep([int]$Milliseconds) {}
    function Get-VMDvdDrive {
        [CmdletBinding()]param($VMSnapshot, $VM)
        if ($VMSnapshot) { return $slot }
        if ($VM.Id -ne $guest.Id) { throw 'Wrong guest' }
        $test.reads++
        if ($test.reads -eq 1) { return }
        $state = $slot.PSObject.Copy()
        if (!$test.stuck -and ($test.reads -eq 2 -or $test.clears -ge 2)) { $state.Path = $null }
        $state
    }
    function Set-VMDvdDrive {
        [CmdletBinding()]param($VMDvdDrive, $Path)
        if ($VMDvdDrive.VMId -ne $guest.Id -or $null -ne $Path) { throw 'Unexpected media change' }
        $test.clears++
    }
    $actual = Clear-LabInstallationMedia $checkpoint
    if ($actual.Id -ne $guest.Id -or $test.reads -ne 4 -or $test.clears -ne 2 -or $slot.Path -ne 'install.iso') {
        throw 'A stale drive view skipped the clear or its readback'
    }
    $test.stuck = $true
    $refused = $false
    try { Clear-LabInstallationMedia $checkpoint } catch { $refused = $_.Exception.Message -like '*Could not confirm*' }
    if (!$refused) { throw 'Allowed startup with media still attached' }
    $guest.State = 'Running'
    $count = $test.clears
    $refused = $false
    try { Clear-LabInstallationMedia $checkpoint } catch { $refused = $true }
    if (!$refused -or $count -ne $test.clears) { throw 'Changed the DVD of a running guest' }
}

# The same number of rows can hide a still-empty file, a replaced indexer
# record or the wrong path. Capture both observations before trusting W:.
$decide = [scriptblock]::Create((Get-Content -Raw -LiteralPath "$PSScriptRoot\guest\Get-FixtureListingState.ps1"))
$expected = @('WPSettings.dat','IndexerVolumeGuid')
$wp = '{"path":"\\System Volume Information\\WPSettings.dat","bytes":12,"directory":false}'
$id = '{"path":"\\System Volume Information\\IndexerVolumeGuid","bytes":76,"directory":false}'
$first = & $decide @($wp,$id) $expected '' $false -RequireFileData
$same = & $decide @($id,$wp) $expected $first.current $true -RequireFileData
$changed = & $decide @($wp,$id.Replace('76','77')) $expected $first.current $false -RequireFileData
$missing = & $decide @($id,$wp.Replace('WPSettings.dat','WPSettings.dat.old')) $expected $first.current $true -RequireFileData
if ($first.settled -or !$same.settled -or $changed.settled -or $missing.settled -or
    $missing.missing.Count -ne 1 -or $missing.missing[0] -ne 'WPSettings.dat') {
    throw 'Sibling readiness must require two identical captures of the expected files'
}
foreach ($invalid in $wp.Replace('12','0'), $wp.Replace('12','"12"'), $wp.Replace('false','true')) {
    $one = & $decide @($invalid,$id) $expected '' $false -RequireFileData
    $two = & $decide @($invalid,$id) $expected $one.current $true -RequireFileData
    if ($two.settled -or $two.unpopulated.Count -ne 1 -or $two.unpopulated[0] -ne 'WPSettings.dat') {
        throw 'An incomplete Windows settings file was accepted on W:'
    }
}
# A late search service is stopped once, and only for its own file (#588).
foreach ($case in @(
    @{ rows=@($wp); expired=$true; can=$true; action='stop-indexer' }
    @{ rows=@($wp); expired=$true; can=$false; action='finish' }
    @{ rows=@($wp); expired=$false; can=$true; action='repeat' }
    @{ rows=@($id); expired=$true; can=$true; action='finish' }
    @{ rows=@(); expired=$true; can=$true; action='finish' }
    @{ rows=@($wp,$id); expired=$true; can=$true; action='finish' }
)) {
    $late = & $decide $case.rows $expected '' $case.expired $false $case.can
    if ($late.action -ne $case.action -or $late.settled) {
        throw "A late search service: expected $($case.action) for $($case.rows.Count) file(s), got $($late.action)"
    }
}
$settledLate = & $decide @($wp) @('WPSettings.dat') $wp $true $false $true
if (!$settledLate.settled -or $settledLate.action -ne 'finish') { throw 'The listing after the service was stopped has to settle' }
$duplicates = & $decide @($wp,$id,$wp) $expected '' $false -RequireFileData
if ($duplicates.unpopulated[0] -ne 'WPSettings.dat') { throw 'Ambiguous settings file' }
$identityCheck = @($ast.FindAll({param($node)
    $node -is [Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -eq 'Assert-SiblingIdentity'
}, $true))
if ($identityCheck.Count -ne 1) { throw 'Missing sibling identity check' }
. ([scriptblock]::Create($identityCheck[0].Extent.Text))
$binding = @{unique_id='fixture'; disk=7; w=[guid]::NewGuid(); x=[guid]::NewGuid(); image='fixture.vhdx'}
$disk = @{UniqueId='fixture'; Number=7; IsBoot=$false; IsSystem=$false; IsOffline=$false; BusType='File Backed Virtual'; PartitionStyle='GPT'}
$w = @{DiskNumber=7; Guid=$binding.w; IsSystem=$false; IsBoot=$false; IsReadOnly=$false}
$x = @{DiskNumber=7; Guid=$binding.x; IsSystem=$false; IsBoot=$false; IsReadOnly=$true}
Assert-SiblingIdentity $binding $disk $w $x
foreach ($key in 'UniqueId','IsBoot','BusType','Guid','DiskNumber','IsReadOnly') {
    $d = $disk.Clone(); $p = $w.Clone(); $q = $x.Clone()
    switch ($key) {
        'UniqueId' { $d.UniqueId='changed' }
        'IsBoot' { $d.IsBoot=$true }
        'BusType' { $d.BusType='SAS' }
        'Guid' { $p.Guid=[guid]::NewGuid() }
        'DiskNumber' { $q.DiskNumber=0 }
        'IsReadOnly' { $q.IsReadOnly=$false }
    }
    $rejected = $false
    try { Assert-SiblingIdentity $binding $d $p $q } catch { $rejected=$true }
    if (!$rejected) { throw "Incorrect sibling binding accepted for $key" }
}
$digests = [pscustomobject]@{efi='a' * 64; x='b' * 64; other='c' * 64}
$before = @{ raw_sha256=$digests }
$after = @{ a=$true; b=$true; a_listed=$true; a_filesystem='NTFS'; b_filesystem='NTFS'
    a_note='sibling W'; b_note='sibling X'; b_write_protected=$true; raw_errors=@(); raw_sha256=$digests }
$ok = Get-FixtureSiblingComparison $before $after $true 0
if ($ok.result -ne 'kept' -or !$ok.raw_identical -or $ok.listing -ne 'identical') { throw 'Lost complete sibling evidence' }
$offline = $after.Clone()
$offline.a = $false; $offline.b = $false; $offline.a_listed = $false
$offline.raw_sha256 = [pscustomobject]@{}
$offline.raw_errors = @('disk offline')
$unknown = Get-FixtureSiblingComparison $before $offline $false $null
if ($unknown.result -ne 'unverified' -or $unknown.raw_identical -or $unknown.different.Count -or
    $unknown.missing.Count -ne 3 -or $unknown.listing -ne 'unverified') {
    throw 'An offline disk was treated as proof that siblings changed or stayed identical'
}
$incomplete = $after.Clone()
$incomplete.raw_sha256 = [pscustomobject]@{efi=$digests.efi; x=$digests.x}
if ((Get-FixtureSiblingComparison $before $incomplete $true 0).result -ne 'unverified' -or
    (Get-FixtureSiblingComparison $before $after $false 1).result -ne 'unverified' -or
    (Get-FixtureSiblingComparison $before $after $false 2).result -ne 'changed') {
    throw 'An incomplete observation must fail separately from a listing difference'
}
$incomplete.raw_sha256.x = 'd' * 64
$mixed = Get-FixtureSiblingComparison $before $incomplete $true 0
if ($mixed.result -ne 'changed' -or $mixed.raw_identical -or ($mixed.different -join ',') -ne 'x' -or
    ($mixed.missing -join ',') -ne 'other') { throw 'A proven difference was lost alongside an absent digest' }
# Exercise the real host-side comparison twice with synthetic guest results.
& {
    $checks = @($ast.FindAll({param($node)
        $node -is [Management.Automation.Language.AssignmentStatementAst] -and $node.Left.Extent.Text -ceq '$holdSiblings'
    }, $true))
    if ($checks.Count -ne 1) { throw 'Missing sibling comparison' }
    . ([scriptblock]::Create($checks[0].Extent.Text))
    $session = 'mock'; $siblingRoot = 'test'; $fixturePeers = @{}; $listingState = 'test'; $sourceDisk = 5
    $observeSiblings = {}; $records = 'test'; $SiblingState = ''
    $guestResult = @{ snapshot=$after; comparison=0; fail_copy=$false; saved=@() }
    function Invoke-Command {
        [CmdletBinding()]param($Session, $ArgumentList, $ScriptBlock)
        if ($ArgumentList.Count -eq 4) { return $guestResult.snapshot }
        [pscustomobject]@{exit=$guestResult.comparison; summary='fixture comparison'}
    }
    function Copy-Item {
        [CmdletBinding()]param($FromSession, $LiteralPath, $Destination)
        if ($guestResult.fail_copy) { throw 'synthetic evidence copy failure' }
        $guestResult.saved += $LiteralPath
    }
    function Say([string]$Text) {}
    foreach ($scenario in 'ok','listing','missing','copy') {
        $verdict = @{outcome='converted'; siblings=[ordered]@{before=$before}}
        $guestResult.snapshot=$after; $guestResult.comparison=0; $guestResult.fail_copy=$false; $guestResult.saved=@()
        & $holdSiblings 'source note'
        if (!$verdict.siblings.kept -or $verdict.outcome -ne 'converted') { throw 'Missing immediate comparison' }
        switch ($scenario) {
            'listing' { $guestResult.comparison=2 }
            'missing' { $guestResult.snapshot=$offline }
            'copy' { $guestResult.fail_copy=$true }
        }
        try { & $holdSiblings $null -AfterUse }
        catch { if ($scenario -ne 'copy' -or $_.Exception.Message -notlike '*synthetic evidence copy failure*') { throw } }
        $expectedOutcome = switch ($scenario) {
            'ok' { 'converted' }
            'listing' { 'converted-but-siblings-changed' }
            default { 'converted-but-siblings-unverified' }
        }
        if ($verdict.outcome -ne $expectedOutcome -or $verdict.siblings.kept -ne ($scenario -eq 'ok') -or
            $verdict.siblings.said -ne 'source note' -or $verdict.siblings.result -ne 'kept') {
            throw "Post-use $scenario lost earlier evidence or incorrectly passed"
        }
        if ($scenario -eq 'ok' -and ($verdict.siblings.after_use.result -ne 'kept' -or
            @($guestResult.saved | Sort-Object -Unique).Count -ne 4)) { throw 'Post-use receipts overwrite the first comparison' }
    }
}
# A successful online request can precede the partition's return or the
# file system becoming readable. No host disk command runs in this scope.
& {
    foreach ($functionName in 'Get-BaselineDisk','Assert-BaselinePartition','Wait-BaselineRoot','Wait-BaselineDeparture') {
        $methods = @($ast.FindAll({ param($node)
            $node -is [Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -eq $functionName
        }, $true))
        if ($methods.Count -ne 1) { throw "Expected one $functionName" }
        . ([scriptblock]::Create($methods[0].Extent.Text))
    }
    $binding = @{disk=5; id='fixture'; partition=4; offset=1MB; bytes=50GB; guid=[guid]::NewGuid(); style='gpt'}
    $preparedDisk = @{Number=5; UniqueId='fixture'; IsBoot=$false; IsSystem=$false; IsOffline=$false; PartitionStyle='GPT'}
    $preparedPart = @{DiskNumber=5; PartitionNumber=4; Offset=1MB; Size=50GB; Guid=$binding.guid; IsBoot=$false; IsSystem=$false}
    $state = @{lookups=0; unlocks=0; reads=0; waits=0}
    function Get-Partition {
        [CmdletBinding()]param($DriveLetter)
        $state.lookups++
        if ($state.lookups -gt 1) { $preparedPart }
    }
    function Get-Disk { [CmdletBinding()]param($Number) $preparedDisk }
    function Start-Sleep([int]$Milliseconds) { $state.waits++; if ($state.waits -gt 5) { throw 'unexpected retry' } }
    $unlock = { $state.unlocks++ }
    Wait-BaselineRoot {
        $state.reads++
        if ($state.reads -eq 1) { throw [IO.DirectoryNotFoundException]::new('volume not ready') }
    }
    if ($state.lookups -ne 3 -or $state.waits -ne 2 -or $state.unlocks -ne 2) { throw 'A late V: was not revalidated' }
    $gpt = $preparedPart.Guid
    $binding.style = 'mbr'; $preparedDisk.PartitionStyle = 'MBR'
    $binding.signature = 3489123456; $preparedDisk.Signature = 3489123456
    # PowerShell Direct turned an empty conditional result into this
    # non-null object. An MBR partition still has no GPT GUID.
    $binding.guid = [pscustomobject]@{}; $preparedPart.Guid = $null
    Wait-BaselineRoot { $state.reads++ }
    $binding.guid = $null
    Wait-BaselineRoot { $state.reads++ }
    foreach ($mismatch in 'guid','absent','invalid','signature','zero','style','offset','disk','boot','access') {
        $binding.guid=$gpt; $preparedPart.Guid=$gpt; $binding.offset=1MB; $binding.id='fixture'; $preparedDisk.IsBoot=$false
        $binding.style='gpt'; $preparedDisk.PartitionStyle='GPT'
        if ($mismatch -in 'signature','zero','offset') {
            $binding.style='mbr'; $preparedDisk.PartitionStyle='MBR'
            $binding.guid=$null; $preparedPart.Guid=$null; $binding.signature=$preparedDisk.Signature
        }
        switch ($mismatch) {
            'guid' { $binding.guid=[guid]::NewGuid() }
            'absent' { $preparedPart.Guid=$null }
            'invalid' { $binding.guid=[pscustomobject]@{} }
            'signature' { $binding.signature=1234 }
            'zero' { $binding.signature=0 }
            'style' { $preparedDisk.PartitionStyle='MBR' }
            'offset' { $binding.offset=2MB }
            'disk' { $binding.id='other' }
            'boot' { $preparedDisk.IsBoot=$true }
        }
        $message = ''
        try { Wait-BaselineRoot { if ($mismatch -eq 'access') { throw [UnauthorizedAccessException]::new('denied') }; $state.reads++ } }
        catch { $message=$_.Exception.Message }
        if (!$message -or $state.reads -ne 4 -or $state.waits -ne 2 -or
            ($mismatch -in 'guid','absent','invalid' -and $message -notmatch 'GPT identity') -or
            ($mismatch -in 'signature','zero' -and $message -notmatch 'MBR signature') -or
            ($mismatch -eq 'access' -and $message -notmatch 'Windows error 5')) { throw "Accepted or retried $mismatch" }
    }
    $binding.sibling = 'test-peer'
    $state.polls = 0
    Wait-BaselineDeparture {
        $state.polls++
        switch ($state.polls) { 1 { 'V:\' } 2 { 'W:\' } 3 { 'X:\' } default { 'C:\' } }
    }
    if ($state.waits -ne 5 -or $state.polls -ne 4) { throw 'Returned online before all fixture letters were absent' }
}
'Fixture observation checks passed.'
