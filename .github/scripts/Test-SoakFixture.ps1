#Requires -Version 7.2
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
. "$PSScriptRoot/SoakFixture.ps1"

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
