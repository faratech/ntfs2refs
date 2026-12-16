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

'Fixture observation checks passed.'
