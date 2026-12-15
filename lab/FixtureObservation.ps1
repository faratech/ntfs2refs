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

# Only a completed cancellation with its exact NTFS comparison can identify
# the private working image that was open during a VM power cut.
function Get-CancelledFixtureShadow([Collections.IDictionary]$Verdict, [string]$Scratch, [guid]$Partition) {
    if ($Verdict.outcome -ne 'preparation-cancelled-after-power-off' -or
        $Verdict.interruption -ne 'vm turned off' -or !$Verdict.after_power_off.reattached -or
        $Verdict.converter.exit -ne 0 -or $Verdict.manifest.result -ne 'identical' -or
        $Verdict.manifest.exact -ne $true -or $Verdict.manifest.differences -ne 0 -or
        $Verdict.volume_after.filesystem -ne 'NTFS' -or $Verdict.volume_after.health -ne 'Healthy' -or
        !$Verdict.volume_after.mounted -or $Verdict.volume_after.disk_offline -or $Verdict.volume_after.disk_read_only -or
        $Partition -eq [guid]::Empty -or $Scratch -notmatch '^S:\\datalab\\runs\\job-[0-9a-f]{32}$' -or
        $Verdict.working_directory -ine $Scratch -or $Verdict.name -notmatch '^[a-z0-9_.-]+$') { return }
    $command = $Verdict.cancel_arguments
    if ($command.Count -notin 5,6 -or ($command.Count -eq 6 -and $command[5] -ne '--yes') -or
        $command[0] -ne '--recover' -or $command[2] -ne '--recovery-sha256' -or
        $command[3] -notmatch '^[0-9a-f]{64}$' -or $command[4] -ne '--rollback' -or
        $command[1] -notmatch ('^' + [regex]::Escape($Scratch) + '\\[0-9a-f]{32}\\conversion$')) { return }
    $run = [IO.Path]::GetDirectoryName($command[1])
    if (!$Verdict.cancellation_said_of_what_is_left.Contains($run)) { return }
    [pscustomobject]@{ shadow = [IO.Path]::Combine($run, 'shadow.vhdx')
        source = "S:\datalab\$($Verdict.name).vhdx"; disk = $Verdict.after_power_off.source_disk; partition = $Partition }
}
