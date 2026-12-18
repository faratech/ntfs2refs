. "$PSScriptRoot/../.github/scripts/HostedRoundResult.ps1"
. "$PSScriptRoot/IntegrityWorkEvidence.ps1"
. "$PSScriptRoot/IntegritySourceSnapshot.ps1"

function Wait-IntegrityGuestSession([guid]$VmId, [pscredential]$Credential, [int]$Minutes,
    [datetime]$PreviousBoot = [datetime]::MinValue, [Collections.IDictionary]$Observation = @{}) {
    $deadline = (Get-Date).AddMinutes($Minutes)
    $Observation.started_utc = [datetime]::UtcNow.ToString('o')
    $Observation.attempts = 0
    $Observation.verified = $false
    if ($PreviousBoot -ne [datetime]::MinValue) { $Observation.previous_boot_utc = $PreviousBoot.ToUniversalTime().ToString('o') }
    do {
        $Observation.attempts++
        $next = $null
        $phase = 'opening PowerShell Direct'
        try {
            $next = New-PSSession -VMId $VmId -Credential $Credential -ErrorAction Stop
            if (!$next -or $next.State -ne 'Opened' -or $next.VMId -ne $VmId) { throw 'No open session for the expected VM' }
            $phase = 'querying the guest boot time'
            $boot = Invoke-Command -Session $next -ScriptBlock {
                (Get-CimInstance Win32_OperatingSystem -ErrorAction Stop).LastBootUpTime
            } -ErrorAction Stop
            if ($boot -isnot [datetime]) { throw 'Windows returned no usable boot time' }
            $Observation.observed_boot_utc = $boot.ToUniversalTime().ToString('o')
            if ($PreviousBoot -ne [datetime]::MinValue -and $boot.ToUniversalTime() -le $PreviousBoot.ToUniversalTime()) {
                $phase = 'confirming a new boot'
                throw "Observed $($Observation.observed_boot_utc), expected a boot after $($Observation.previous_boot_utc)"
            }
            $Observation.verified = $true
            $Observation.finished_utc = [datetime]::UtcNow.ToString('o')
            return $next
        } catch {
            $Observation.last_phase = $phase
            $Observation.last_error = $_.Exception.Message
            $Observation.last_error_id = $_.FullyQualifiedErrorId
            if ($next) { Remove-PSSession -Session $next -ErrorAction SilentlyContinue }
        }
        if ((Get-Date) -lt $deadline) { Start-Sleep -Seconds 2 }
    } while ((Get-Date) -lt $deadline)
    $Observation.finished_utc = [datetime]::UtcNow.ToString('o')
    throw "PowerShell Direct timed out for VM $VmId after $($Observation.attempts) attempts. Last failure while $($Observation.last_phase) ($($Observation.last_error_id)). $($Observation.last_error)"
}

function Restart-IntegrityGuest($Session, [guid]$VmId, [pscredential]$Credential, [datetime]$PreviousBoot,
    [Collections.IDictionary]$Observation = @{}) {
    Invoke-Command -Session $Session -ScriptBlock {
        shutdown.exe /r /t 2 | Out-Null
        if ($LASTEXITCODE -ne 0) { throw 'Could not restart the acceptance VM' }
    }
    # Release the old PowerShell Direct connection before opening a new one.
    Remove-PSSession $Session
    Start-Sleep -Seconds 5
    Wait-IntegrityGuestSession $VmId $Credential 5 $PreviousBoot -Observation $Observation
}

function Initialize-IntegrityCrashCapture([guid]$VmId, [pscredential]$Credential, [string]$Output) {
    $session = New-PSSession -VMId $VmId -Credential $Credential -ErrorAction Stop
    try {
        $was = Invoke-Command -Session $session -ScriptBlock {
            $key = 'HKLM:\SYSTEM\CurrentControlSet\Control\CrashControl'
            Set-ItemProperty -LiteralPath $key -Name CrashDumpEnabled -Value 3 -Type DWord
            Set-ItemProperty -LiteralPath $key -Name AutoReboot -Value 1 -Type DWord
            Set-ItemProperty -LiteralPath $key -Name LogEvent -Value 1 -Type DWord
            Set-ItemProperty -LiteralPath $key -Name MinidumpDir -Value '%SystemRoot%\Minidump' -Type ExpandString
            (Get-CimInstance Win32_OperatingSystem).LastBootUpTime
        }
        $session = Restart-IntegrityGuest $session $VmId $Credential $was
        $configuration = Invoke-Command -Session $session -ScriptBlock {
            $crash = Get-ItemProperty -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Control\CrashControl'
            $page = @(Get-CimInstance Win32_PageFileUsage | Where-Object {
                $_.Name.StartsWith("$env:SystemDrive\", [StringComparison]::OrdinalIgnoreCase) -and $_.AllocatedBaseSize -ge 2
            })
            if ($crash.CrashDumpEnabled -ne 3 -or $crash.AutoReboot -ne 1 -or $crash.LogEvent -ne 1 -or !$page.Count) {
                throw 'The disposable guest lacks the small-dump policy or its system-volume paging file'
            }
            @{ kind = 'small-memory-dump'; directory = [Environment]::ExpandEnvironmentVariables($crash.MinidumpDir)
                page_file_mib = $page[0].AllocatedBaseSize; boot_utc = (Get-CimInstance Win32_OperatingSystem).LastBootUpTime.ToUniversalTime().ToString('o') }
        }
        $configuration | ConvertTo-Json -Depth 3 | Set-Content -LiteralPath (Join-Path $Output 'crash-capture.json') -Encoding utf8
    } finally { if ($session) { Remove-PSSession $session } }
}

function Invoke-IntegrityReboot($Session, [guid]$VmId, [pscredential]$Credential, [string]$Name,
    [Collections.IDictionary]$Observation = @{}) {
    $saved = Invoke-Command -Session $Session -ScriptBlock {
        $path = 'V:\qualification-across-reboot.txt'
        [IO.File]::WriteAllText($path, 'ntfs2refs acceptance across reboot')
        [pscustomobject]@{ boot = (Get-CimInstance Win32_OperatingSystem).LastBootUpTime; hash = (Get-FileHash -LiteralPath $path).Hash }
    }
    $next = Restart-IntegrityGuest $Session $VmId $Credential $saved.boot -Observation $Observation
    try {
        Invoke-Command -Session $next -ArgumentList $Name, $saved.hash -ScriptBlock {
            param($name, $hash)
            $path = "S:\datalab\$name.vhdx"
            $image = Get-DiskImage -ImagePath $path
            if (-not $image.Attached) { $image = Mount-DiskImage -ImagePath $path -PassThru }
            $disk = $image | Get-Disk
            if (-not (Get-Partition -DriveLetter V -ErrorAction SilentlyContinue)) {
                Get-Partition -DiskNumber $disk.Number | Where-Object Type -eq 'Basic' | Set-Partition -NewDriveLetter V
            }
            if ((Get-Partition -DriveLetter V).DiskNumber -ne $disk.Number -or (Get-Volume -DriveLetter V).FileSystem -ne 'ReFS') { throw 'The acceptance ReFS volume did not return' }
            $marker = 'V:\qualification-across-reboot.txt'
            if ((Get-FileHash -LiteralPath $marker).Hash -ne $hash) { throw 'Acceptance data differs after reboot' }
            $path = 'V:\qualification-post-reboot.bin'
            $bytes = [byte[]]::new(4MB)
            [Random]::new(253).NextBytes($bytes)
            [IO.File]::WriteAllBytes($path, $bytes)
            $sha = [Security.Cryptography.SHA256]::Create()
            try { $expected = [BitConverter]::ToString($sha.ComputeHash($bytes)).Replace('-', '') } finally { $sha.Dispose() }
            if ((Get-FileHash -LiteralPath $path).Hash -ne $expected) { throw 'Post-reboot allocation read-back differs' }
            Remove-Item -LiteralPath $path -Force
            if ((Get-FileHash -LiteralPath $marker).Hash -ne $hash) { throw 'Prior data differs after post-reboot mutation' }
            Remove-Item -LiteralPath $marker -Force
        }
    } catch {
        $script:session = $next
        throw
    }
    $next
}

function Get-IntegrityVolumePaths($Session) {
    Invoke-Command -Session $Session -ScriptBlock {
        @{
            target = (Get-Volume -DriveLetter V -ErrorAction Stop).Path
            partition = (Get-Partition -DriveLetter V -ErrorAction Stop).Guid
            other = @(Get-Volume -ErrorAction Stop | Where-Object { $_.DriveLetter -ne 'V' -and $_.Path } | ForEach-Object Path)
        }
    }
}

function Get-IntegrityMountedVolume($Session) {
    Invoke-Command -Session $Session -ScriptBlock {
        $volume = Get-Volume -DriveLetter V -ErrorAction SilentlyContinue
        $partition = Get-Partition -DriveLetter V -ErrorAction SilentlyContinue
        # Empty pipelines can cross PowerShell Direct as truthy objects
        # without properties. Preserve explicit nulls on a failed mount.
        $observation = @{
            volume = $null; partition = $null; refs = $null
            other_volumes = @(Get-Volume -ErrorAction Stop | Where-Object { $_.DriveLetter -ne 'V' -and $_.Path } | ForEach-Object Path)
        }
        if ($volume) {
            $observation.volume = $volume | Select-Object Path, UniqueId, FileSystem, AllocationUnitSize, HealthStatus
            if ($volume.FileSystem -eq 'ReFS') {
                $observation.refs = (& fsutil.exe fsinfo refsinfo V: 2>&1 | Out-String).Trim()
            }
        }
        if ($partition) { $observation.partition = $partition | Select-Object Guid, DiskNumber, PartitionNumber }
        $observation
    }
}

function Save-IntegrityEvents($Session, [datetime]$Started, [string]$GuestRoot, [string]$Output, $Acceptance, $BeforeVolumes, $Mounted, $Detach, $Snapshot = $null) {
    $data = Invoke-Command -Session $Session -ArgumentList $Started, $GuestRoot -ScriptBlock {
        param($start, $root)
        # Get-WinEvent interprets StartTime as local wall-clock time.
        $ended = Get-Date
        try {
            $events = @(Get-WinEvent -FilterHashtable @{ LogName = 'System'; StartTime = $start.ToLocalTime(); EndTime = $ended } -ErrorAction Stop |
                Where-Object { $_.ProviderName -match 'ReFS|Ntfs|volmgr|disk|storport|FilterManager' -and ($_.Level -le 3 -or $_.Id -in 50, 51, 131, 134) })
        } catch {
            if ($_.FullyQualifiedErrorId -notlike 'NoMatchingEventsFound*') { throw }
            $events = @()
        }
        [pscustomobject]@{
            windows = (Get-CimInstance Win32_OperatingSystem).BuildNumber
            ended_utc = $ended.ToUniversalTime().ToString('o')
            events = @($events | ForEach-Object {
                $created = $_.TimeCreated
                $utc = if ($created) { $created.ToUniversalTime().ToString('o') }
                @{ provider = $_.ProviderName; id = $_.Id; time = $created; time_utc = $utc; record = $_.RecordId; xml = $_.ToXml() }
            })
            progress = Get-Content -LiteralPath (Join-Path $root 'use-progress.log') -Tail 20 -ErrorAction SilentlyContinue
        }
    }
    $steps = @()
    if ($Acceptance) { $steps = @($Acceptance.steps) }
    $initialTarget = if ($BeforeVolumes) { $BeforeVolumes.target }
    $initialPartition = if ($BeforeVolumes -and $BeforeVolumes.partition) { ([guid]$BeforeVolumes.partition).ToString() }
    $initialOthers = if ($BeforeVolumes) { $BeforeVolumes.other }
    $finalTarget = if ($Mounted.volume) { $Mounted.volume.Path }
    $finalPartition = if ($Mounted.partition -and $Mounted.partition.Guid) { ([guid]$Mounted.partition.Guid).ToString() }
    $aliases = @($initialTarget, $finalTarget | Where-Object { $_ } | Sort-Object -Unique)
    $otherAliases = @($Mounted.other_volumes | Where-Object { $_ -in $initialOthers -and $_ -notin $aliases })
    $scope = @{ completed = [bool]($initialTarget -and $finalTarget -and $initialPartition -and $finalPartition -eq $initialPartition)
        started_utc = $Started.ToUniversalTime().ToString('o'); ended_utc = $data.ended_utc
        aliases = $aliases; other_aliases = $otherAliases; partition = $finalPartition; snapshot = $Snapshot
        detach = if ($Detach) { @{ schema = $Detach.schema; verified_detached = $Detach.verified_detached; partition = $Detach.partition
                disk_number = $Detach.disk_number; other_disk_numbers = $Detach.other_disk_numbers
                started_utc = $Detach.started_utc; finished_utc = $Detach.finished_utc } } }
    # Retain the guest's immediate and delayed detach observations even
    # if the longer post-reboot query no longer returns the same record.
    $records = [ordered]@{}
    foreach ($event in $data.events) { $records[[string]$event.record] = $event }
    if ($Detach -and $Detach.events) {
        foreach ($event in $Detach.events) { $records[[string]$event.record] = $event }
    }
    $events = @(foreach ($event in $records.Values) {
        $xml = [xml]$event.xml
        $fields = @($xml.SelectNodes('//*[local-name()="EventData" or local-name()="UserData"]//*[not(*)]') | ForEach-Object InnerText)
        $attribution = Get-HostedEventAttribution $fields $aliases $otherAliases
        $devices = @($fields | Where-Object { $_ -match '^\\Device\\Harddisk\d+\\DR\d+$' } | Sort-Object -Unique)
        $phase = 'test-window'
        if ($event.time_utc) {
            $time = [datetimeoffset]$event.time_utc
            $step = $steps | Where-Object { $_.started_utc -and $_.finished_utc -and
                $time -ge [datetimeoffset]$_.started_utc -and $time -le [datetimeoffset]$_.finished_utc } | Select-Object -First 1
            if ($step) { $phase = $step.step }
            if ($Snapshot -and $time -ge [datetimeoffset]$Snapshot.started_utc -and
                $time -le [datetimeoffset]$Snapshot.finished_utc) { $phase = 'source-snapshot' }
            if ($Detach -and $time -ge [datetimeoffset]$Detach.started_utc) { $phase = 'fixture-detach' }
        }
        @{ provider = $event.provider; id = $event.id; time = $event.time; time_utc = $event.time_utc; record = $event.record
            storage_device = $(if ($devices.Count -eq 1) { $devices[0] })
            attribution = $attribution.attribution; volume = $attribution.volume; phase = $phase }
    })
    $data | Add-Member -NotePropertyName mounted -NotePropertyValue $Mounted
    $data | Add-Member -NotePropertyName detach -NotePropertyValue $Detach
    $data | Add-Member -NotePropertyName acceptance_steps -NotePropertyValue $steps
    $data | Add-Member -NotePropertyName event_scope -NotePropertyValue $scope
    $data | Add-Member -NotePropertyName attributed_events -NotePropertyValue $events
    $data | ConvertTo-Json -Depth 8 | Set-Content -LiteralPath (Join-Path $Output 'storage-events.json') -Encoding utf8
    $serious = @(Get-RefsIntegrityFailures $events $aliases $otherAliases)
    @{ windows = $data.windows; refs = $Mounted.refs; volume = $Mounted.volume; partition = $Mounted.partition
        event_scope = $scope; serious_count = $serious.Count; events = $events }
}

# A guest bugcheck can break PowerShell Direct before the guest log can be copied.
function Save-IntegrityHostCrashes([guid]$VmId, [datetime]$Started, [string]$Output) {
    try {
        $events = @(Get-WinEvent -FilterHashtable @{
            LogName = 'Microsoft-Windows-Hyper-V-Worker-Admin'
            Id = 18590
            StartTime = $Started.ToLocalTime()
        } -ErrorAction Stop)
    } catch {
        if ($_.FullyQualifiedErrorId -notlike 'NoMatchingEventsFound*') { throw }
        $events = @()
    }
    $crashes = @(foreach ($event in $events) {
        $xml = $event.ToXml()
        $guest = ([xml]$xml).Event.UserData.VmlEventLog
        if ($guest.VmId -eq $VmId.ToString()) {
            [pscustomobject]@{
                time_utc = $event.TimeCreated.ToUniversalTime().ToString('o')
                record = $event.RecordId
                bugcheck = $guest.VmErrorCode0
                xml = $xml
            }
        }
    })
    ConvertTo-Json -InputObject $crashes -Depth 3 |
        Set-Content -LiteralPath (Join-Path $Output 'host-guest-crashes.json') -Encoding utf8
    $crashes
}

function Save-IntegrityGuestDumps($Session, [datetime]$Started, [string]$Output) {
    $dumps = @(Invoke-Command -Session $Session -ArgumentList $Started.ToUniversalTime() -ScriptBlock {
        param($start)
        $directory = Get-ItemPropertyValue -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Control\CrashControl' -Name MinidumpDir
        $directory = [Environment]::ExpandEnvironmentVariables($directory)
        if (Test-Path -LiteralPath $directory) {
            Get-ChildItem -LiteralPath $directory -Filter '*.dmp' -File |
                Where-Object LastWriteTimeUtc -ge $start | Select-Object FullName, Name, Length, LastWriteTimeUtc
        }
    })
    $receipts = @(foreach ($dump in $dumps) {
        $destination = Join-Path $Output $dump.Name
        Copy-Item -FromSession $Session -LiteralPath $dump.FullName -Destination $destination
        if ((Get-Item -LiteralPath $destination).Length -ne $dump.Length) { throw "Guest dump copy length differs for $($dump.Name)" }
        @{ name = $dump.Name; bytes = $dump.Length; sha256 = (Get-FileHash -LiteralPath $destination).Hash
            last_write_utc = $dump.LastWriteTimeUtc }
    })
    @{
        status = if ($receipts.Count) { 'saved' } else { 'no-dump-written' }
        files = $receipts
    } | ConvertTo-Json -Depth 4 | Set-Content -LiteralPath (Join-Path $Output 'guest-dumps.json') -Encoding utf8
    $receipts.Count
}

function Save-IntegrityFailure($Session, [string]$Name, [string]$GuestRoot, [string]$Output, [string]$WorkingDirectory,
    $Binding, $Mounted, [switch]$SkipDetach) {
    $image = "S:\datalab\$Name.vhdx"
    if (!$WorkingDirectory) { throw "No owned working directory for $Name" }
    $bytes = Invoke-Command -Session $Session -ArgumentList $image, $GuestRoot, $WorkingDirectory -ScriptBlock {
        param($path, $root, $work)
        $files = @(Get-Item -LiteralPath $path) + @(Get-ChildItem -LiteralPath $root -Recurse -File -Force) +
            @(Get-ChildItem -LiteralPath $work -Recurse -File -Force -ErrorAction Stop)
        ($files | Measure-Object Length -Sum).Sum
    }
    if ((Get-Volume -FilePath $Output).SizeRemaining -lt $bytes) { throw 'Insufficient private storage for the failed image and recovery records' }
    $failures = @()
    try {
        $active = Invoke-Command -Session $Session -ArgumentList $image -ErrorAction Stop -ScriptBlock {
            param($path)
            if (Get-CimInstance Win32_Process -Filter "Name='ntfs2refs.exe' OR Name='ntfs2refs-recovery.exe' OR Name='lab-volume-manifest.exe'" -ErrorAction Stop) {
                throw "A worker is still running for $path"
            }
            (Get-DiskImage -ImagePath $path -ErrorAction Stop).Attached
        }
        if ($active -isnot [bool]) { throw "Unknown attachment state for $image" }
        $fileId = $null
        if ($active) {
            if ($SkipDetach -or !$Binding -or !$Mounted.partition -or !$Mounted.volume -or
                [guid]$Mounted.partition.Guid -ne [guid]$Binding.guid) {
                throw "Preserving the attached fixture $image after an incomplete observation"
            }
            $params = @{Name=$Name; Partition=$Binding.guid; DiskNumber=$Mounted.partition.DiskNumber
                ExpectedFileSystem=$Mounted.volume.FileSystem}
            if ($params.ExpectedFileSystem -eq 'NTFS') {
                $record = Invoke-AcceptanceDetach -Session $Session @params -NtfsSnapshot $Binding
                $fileId = $record.snapshot_file_id
            } else {
                $params.AfterUse = $true
                $record = Invoke-AcceptanceDetach -Session $Session @params
            }
            $record | ConvertTo-Json -Depth 6 | Set-Content -LiteralPath (Join-Path $Output 'failure-detach.json') -Encoding utf8
            Assert-AcceptanceDetach $record @params
            if (!$record.locked_and_dismounted) { throw "Could not verify the lock for $image" }
        }
        $copy = Copy-IntegrityImage $Session $image (Join-Path $Output 'after.vhdx') $fileId
        $copy | ConvertTo-Json | Set-Content -LiteralPath (Join-Path $Output 'after-image.json') -Encoding utf8
    } catch { $failures += "Saving the failed fixture $image. $_" }
    try {
        Copy-Item -FromSession $Session -LiteralPath $GuestRoot -Destination (Join-Path $Output 'guest') -Recurse -ErrorAction Stop
    } catch { $failures += "Saving guest records from $GuestRoot. $_" }
    try {
        Save-IntegrityWorkEvidence $Session $WorkingDirectory $Output
    } catch { $failures += "$_" }
    if ($failures.Count) {
        throw ($failures -join [Environment]::NewLine)
    }
}
