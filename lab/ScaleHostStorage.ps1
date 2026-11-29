# Sample the file allocation reported by the host filesystem. Shared parent
# disks are outside the sample. ReFS may share blocks between backing files,
# so use the volume's free space to measure overall host consumption.
if (-not ('N2RLabHostStorage' -as [type])) {
    Add-Type -TypeDefinition @'
using System.ComponentModel;
using System.Runtime.InteropServices;

public static class N2RLabHostStorage
{
    [DllImport("kernel32.dll", ExactSpelling = true, CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern uint GetCompressedFileSizeW(string path, out uint high);

    public static ulong AllocatedBytes(string path)
    {
        uint low = GetCompressedFileSizeW(path, out uint high);
        int error = Marshal.GetLastWin32Error();
        if (low == uint.MaxValue && error != 0)
            throw new Win32Exception(error, "Cannot query host file allocation for " + path);
        return ((ulong)high << 32) | low;
    }
}
'@
}

function Get-ScaleHostStorageInputs([guid]$VmId, [string]$Records) {
    $backings = @(Get-VMHardDiskDrive -VM (Get-VM -Id $VmId) | ForEach-Object Path | Where-Object { $_ })
    $volumes = @(@($Records) + $backings | ForEach-Object { (Get-Volume -FilePath $_ -ErrorAction Stop).Path } | Sort-Object -Unique)
    @{ backing_files = $backings; volumes = $volumes }
}

function Get-ScaleHostStorageSample([string]$WorkerDirectory, [string[]]$BackingPaths, [string[]]$VolumePaths) {
    [ordered]@{
        sampled_utc = [datetime]::UtcNow.ToString('o')
        worker_directory = $WorkerDirectory
        volumes = @(foreach ($path in $VolumePaths) {
            try {
                $volume = Get-Volume -Path $path -ErrorAction Stop
                @{ path = $path; free_bytes = $volume.SizeRemaining; capacity_bytes = $volume.Size }
            } catch { @{ path = $path; error = $_.Exception.GetBaseException().Message } }
        })
        backing_files = @(foreach ($path in $BackingPaths) {
            try {
                $file = Get-Item -LiteralPath $path -ErrorAction Stop
                @{ path = $path; file_length_bytes = $file.Length; allocated_bytes = [N2RLabHostStorage]::AllocatedBytes($path) }
            } catch { @{ path = $path; error = $_.Exception.GetBaseException().Message } }
        })
    }
}

function Test-ScaleStorageByteCount($Value) {
    return ($Value -is [long] -or $Value -is [int] -or $Value -is [uint64]) -and $Value -ge 0
}

function Test-ScaleWorkerTrace([string]$Path, [string]$ExpectedSha256) {
    if ($ExpectedSha256 -cnotmatch '^[0-9a-f]{64}$') { return $false }
    try {
        $trace = Get-Item -LiteralPath $Path -ErrorAction Stop
        return $trace -is [IO.FileInfo] -and $trace.Length -gt 0 -and
            (Get-FileHash -LiteralPath $trace.FullName -Algorithm SHA256 -ErrorAction Stop).Hash -ieq $ExpectedSha256
    } catch { return $false }
}

function Read-ScaleWorkerSamples([string]$Trace, [string]$Conversion, [string]$Recovery, [switch]$RequireExpectedWorkers) {
    $workers = @{}
    if (!(Test-Path -LiteralPath $Trace -PathType Leaf)) { return $workers }
    foreach ($line in [IO.File]::ReadLines($Trace)) {
        $sample = ConvertFrom-Json -InputObject $line -ErrorAction Stop
        $phase = if ($sample.executable -ieq $Conversion) { 'conversion' }
            elseif ($Recovery -and $sample.executable -ieq $Recovery) { 'recovery' }
            else {
                if ($RequireExpectedWorkers) { throw "Resource trace contains an unexpected worker: $($sample.executable)" }
                continue
            }
        $started = [datetimeoffset]::MinValue
        if ($sample.started_utc -is [datetime]) { $started = [datetimeoffset]$sample.started_utc }
        elseif ($sample.started_utc -is [datetimeoffset]) { $started = $sample.started_utc }
        else { $null = [datetimeoffset]::TryParse([string]$sample.started_utc, [ref]$started) }
        if ($sample.process_id -le 0 -or $started -eq [datetimeoffset]::MinValue) {
            throw "Resource trace for $($sample.executable) has an invalid process identity"
        }
        $key = "$($sample.process_id)/$($started.ToString('o'))"
        if (!$workers.ContainsKey($phase)) { $workers[$phase] = @{} }
        $phaseWorkers = $workers[$phase]
        if (!$phaseWorkers.ContainsKey($key)) {
            $phaseWorkers[$key] = [ordered]@{ executable = $sample.executable; process_id = $sample.process_id
                started_utc = $started; samples = 0; peak_handles = $null; peak_working_set_bytes = $null; peak_private_bytes = $null
                peak_page_faults = $null; peak_read_operations = $null; peak_write_operations = $null; peak_other_operations = $null }
        }
        $worker = $phaseWorkers[$key]
        $worker.samples++
        # The operation and fault counts are running totals: their peak is the
        # last count sampled. A trace written before they were sampled has none.
        foreach ($counter in 'handles', 'working_set_bytes', 'private_bytes', 'page_faults', 'read_operations', 'write_operations', 'other_operations') {
            $peak = "peak_$counter"
            if (!$sample.PSObject.Properties[$counter]) { continue }
            if ($null -ne $sample.$counter -and ($null -eq $worker[$peak] -or $sample.$counter -gt $worker[$peak])) {
                $worker[$peak] = $sample.$counter
            }
        }
    }
    $observed = @{}
    foreach ($phase in $workers.Keys) { $observed[$phase] = @($workers[$phase].Values | Sort-Object started_utc, process_id) }
    $observed
}

function Read-ScaleWorkerEvidence([string]$Trace, $Summary, [string]$GuestDirectory, [bool]$Interrupted) {
    $proof = [ordered]@{ complete = $false; directories = @(); error = $null }
    try {
        if ($Summary -isnot [Collections.IDictionary] -or $GuestDirectory -notmatch '^[A-Za-z]:\\' -or
            !(Test-ScaleWorkerTrace $Trace $Summary.trace_sha256)) {
            throw 'Missing guest records path or worker trace digest mismatch'
        }
        $root = $GuestDirectory.TrimEnd('\')
        $recovery = if ($Interrupted) { "$root\recover\ntfs2refs.exe" }
        $proof.directories = @($root)
        if ($Interrupted) { $proof.directories += "$root\recover" }
        $observed = Read-ScaleWorkerSamples $Trace "$root\ntfs2refs.exe" $recovery -RequireExpectedWorkers
        foreach ($phase in 'conversion', 'recovery') {
            $expectedCount = if ($phase -eq 'conversion' -or $Interrupted) { 1 } else { 0 }
            $declared = $Summary[$phase]
            $actual = @($observed[$phase] | Where-Object { $_ })
            if ($declared -isnot [Collections.IList] -or $declared.Count -ne $expectedCount -or $actual.Count -ne $expectedCount) {
                throw "Worker trace or summary does not identify exactly $expectedCount ${phase} process(es)"
            }
            if (!$expectedCount) { continue }
            if ($declared[0].executable -ine $actual[0].executable -or
                [datetimeoffset]$declared[0].started_utc -ne $actual[0].started_utc) {
                throw "Worker identity differs from the ${phase} trace"
            }
            foreach ($field in 'process_id', 'samples', 'peak_handles', 'peak_working_set_bytes', 'peak_private_bytes') {
                $value = $declared[0][$field]
                if (!(Test-ScaleStorageByteCount $value) -or $value -le 0 -or $value -ne $actual[0][$field]) {
                    throw "Recorded $phase $field differs from the worker trace"
                }
            }
        }
        if ($Interrupted -and ($Summary.separate_recovery_observed -ne $true -or
            $observed.recovery[0].started_utc -le $observed.conversion[0].started_utc)) {
            throw 'The trace does not show a later, separate recovery process'
        }
        if (!(Test-ScaleWorkerTrace $Trace $Summary.trace_sha256)) { throw 'Worker trace changed during verification' }
        $proof.complete = $true
    } catch {
        $proof.error = $_.Exception.Message
    }
    $proof
}

function Read-ScaleHostStorageEvidence([string]$Trace, $Fixture, [string[]]$WorkerDirectories) {
    $receipt = [ordered]@{ complete = $false; samples_by_worker = @{}; volumes = @{}; backing_files = @{}; error = $null }
    try {
        if (!$Fixture -or !$Fixture['before'] -or !$Fixture['after'] -or !$WorkerDirectories.Count -or
            !(Test-Path -LiteralPath $Trace -PathType Leaf)) {
            throw 'Missing fixture snapshots, worker identities or host trace'
        }
        if ($Fixture.before.worker_directory -ine $WorkerDirectories[0] -or $Fixture.after.worker_directory -ine $WorkerDirectories[0]) {
            throw 'Fixture storage snapshots belong to a different attempt directory'
        }
        $requiredVolumes = @($Fixture.before.volumes | ForEach-Object path | Sort-Object -Unique)
        $requiredBackings = @($Fixture.before.backing_files | ForEach-Object path | Sort-Object -Unique)
        if (!$requiredVolumes.Count -or !$requiredBackings.Count) { throw 'The fixture host storage inventory is empty' }
        $observe = {
            param($sample)
            $sampleTime = [datetimeoffset]::MinValue
            if (!$sample.worker_directory -or ![datetimeoffset]::TryParse([string]$sample.sampled_utc, [ref]$sampleTime)) {
                throw 'A storage sample has no worker directory or timestamp'
            }
            $seenVolumes = @{}
            foreach ($volume in $sample.volumes) {
                if (!$volume['path'] -or $volume['error'] -or $seenVolumes.ContainsKey($volume.path) -or
                    !(Test-ScaleStorageByteCount $volume.free_bytes) -or !(Test-ScaleStorageByteCount $volume.capacity_bytes) -or
                    !$volume.capacity_bytes -or $volume.free_bytes -gt $volume.capacity_bytes) {
                    throw "Invalid host volume sample for $($volume.path) in $($sample.worker_directory)"
                }
                $seenVolumes[$volume.path] = $true
                if (!$receipt.volumes.ContainsKey($volume.path)) {
                    $receipt.volumes[$volume.path] = @{ capacity_bytes = $volume.capacity_bytes; minimum_free_bytes = $volume.free_bytes }
                }
                $minimum = $receipt.volumes[$volume.path]
                if ($minimum.capacity_bytes -ne $volume.capacity_bytes) { throw "Host volume capacity changed for $($volume.path)" }
                if ($volume.free_bytes -lt $minimum.minimum_free_bytes) { $minimum.minimum_free_bytes = $volume.free_bytes }
            }
            $seenBackings = @{}
            foreach ($backing in $sample.backing_files) {
                if (!$backing['path'] -or $backing['error'] -or $seenBackings.ContainsKey($backing.path) -or
                    !(Test-ScaleStorageByteCount $backing.file_length_bytes) -or !(Test-ScaleStorageByteCount $backing.allocated_bytes)) {
                    throw "Invalid host backing file sample for $($backing.path) in $($sample.worker_directory)"
                }
                $seenBackings[$backing.path] = $true
                if (!$receipt.backing_files.ContainsKey($backing.path)) {
                    $receipt.backing_files[$backing.path] = @{
                        initial_allocated_bytes = $backing.allocated_bytes
                        peak_allocated_bytes = $backing.allocated_bytes
                        peak_file_length_bytes = $backing.file_length_bytes
                    }
                }
                $usage = $receipt.backing_files[$backing.path]
                if ($backing.allocated_bytes -gt $usage.peak_allocated_bytes) {
                    $usage.peak_allocated_bytes = $backing.allocated_bytes
                }
                if ($backing.file_length_bytes -gt $usage.peak_file_length_bytes) {
                    $usage.peak_file_length_bytes = $backing.file_length_bytes
                }
            }
            foreach ($path in $requiredVolumes) {
                if (!$seenVolumes.ContainsKey($path)) { throw "Host sample omitted volume $path" }
            }
            foreach ($path in $requiredBackings) {
                if (!$seenBackings.ContainsKey($path)) { throw "Host sample omitted backing file $path" }
            }
        }
        & $observe $Fixture.before
        & $observe $Fixture.after
        foreach ($line in [IO.File]::ReadLines($Trace)) {
            $sample = ConvertFrom-Json -InputObject $line -AsHashtable -ErrorAction Stop
            if ($sample.worker_directory -notin $WorkerDirectories) { throw 'A host sample belongs to an unexpected worker directory' }
            & $observe $sample
            $receipt.samples_by_worker[$sample.worker_directory]++
        }
        foreach ($directory in $WorkerDirectories) {
            if (!$receipt.samples_by_worker.ContainsKey($directory)) { throw "Missing host storage samples for $directory" }
        }
        $receipt.complete = $true
    } catch {
        $receipt.error = $_.Exception.Message
    }
    $receipt
}
