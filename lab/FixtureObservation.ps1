# Shared by the data fixture and the synthetic harness tests.
function Add-FixtureLogLine([string]$Path, [string]$Text, [int]$OpenTimeoutMs = 30000) {
    $bytes = [Text.UTF8Encoding]::new($false).GetBytes($Text + [Environment]::NewLine)
    $deadline = [Diagnostics.Stopwatch]::StartNew()
    while ($true) {
        try {
            $stream = [IO.File]::Open($Path, [IO.FileMode]::Append, [IO.FileAccess]::Write, [IO.FileShare]::Read)
            break
        } catch {
            # A tail reader may briefly deny write sharing. Only an open
            # failure guarantees that none of this observation was written.
            $errorDetail = $_.Exception.GetBaseException()
            $code = $errorDetail.HResult -band 0xffff
            if ($errorDetail -isnot [IO.IOException] -or $code -notin 32,33 -or $deadline.ElapsedMilliseconds -ge $OpenTimeoutMs) {
                throw "Opening fixture log $Path for append failed (Windows error $code). $($errorDetail.Message)"
            }
            Start-Sleep -Milliseconds 100
        }
    }
    try { $stream.Write($bytes, 0, $bytes.Length) } finally { $stream.Dispose() }
}

# A dispatch can succeed even if its caller loses the response. A timeout,
# sampling error or worker-error.txt alone never proves the process stopped.
function Confirm-FixtureWorkerExit([hashtable]$State, [string]$Root, $Observation) {
    if (!$State.pending -or $State.pending -ine $Root -or !$Observation -or
        $Observation.stopped -isnot [bool] -or !$Observation.stopped -or
        $Observation.receipt -isnot [bool] -or !$Observation.receipt) {
        throw "Cannot confirm converter exit for $Root. Retain the fixture and its working files."
    }
    $State.pending = $null
}
