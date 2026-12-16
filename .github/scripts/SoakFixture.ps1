#Requires -Version 7.2

# The converter and all recovery attempts share one guard per round.
# Keep the actual Process object until exit is certain. A PID alone can
# be reused by another process between a stop request and cleanup.
function Assert-SoakWorkerStopped([Collections.IDictionary]$Worker) {
    if ($null -ne $Worker.process) {
        throw "Worker exit is unconfirmed for $($Worker.directory). Keep the test image and working storage in place."
    }
}

# Called in finally, including when reading a hold, copying output or
# waiting for the process fails. A request to terminate is asynchronous.
function Complete-SoakWorker([Collections.IDictionary]$Worker) {
    $process = $Worker.process
    if ($null -eq $process) { return }
    try {
        if (!$process.HasExited) {
            try { $process.Kill($true) }
            catch { if (!$process.HasExited) { throw } }
            if (!$process.WaitForExit(30000)) { throw 'The process did not exit after the stop request' }
        }
        if (!$process.HasExited) { throw 'The process still reports that it is running' }
        $exitCode = $process.ExitCode
    } catch {
        throw "Could not confirm exit of worker $($process.Id) for $($Worker.directory). $($_.Exception.Message)"
    }
    $Worker.process = $null
    $exitCode
}
