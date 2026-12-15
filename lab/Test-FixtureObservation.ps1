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
'Fixture observation checks passed.'
