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
'Fixture observation checks passed.'
