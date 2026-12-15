. "$PSScriptRoot/../.github/scripts/HostedRoundResult.ps1"

function Save-IntegritySource($Session, [string]$Name, [string]$Output) {
    $image = "S:\datalab\$Name.vhdx"
    $bytes = Invoke-Command -Session $Session -ArgumentList $image -ScriptBlock { param($path) (Get-Item -LiteralPath $path).Length }
    if ((Get-Volume -FilePath $Output).SizeRemaining -lt $bytes) { throw 'Insufficient private storage for the source snapshot' }
    Invoke-Command -Session $Session -ArgumentList $image -ScriptBlock {
        param($path)
        Dismount-DiskImage -ImagePath $path | Out-Null
    }
    try {
        Copy-Item -FromSession $Session -LiteralPath $image -Destination (Join-Path $Output 'before.vhdx')
    } finally {
        Invoke-Command -Session $Session -ArgumentList $image -ScriptBlock {
            param($path)
            $disk = Mount-DiskImage -ImagePath $path -PassThru | Get-Disk
            if (-not (Get-Partition -DriveLetter V -ErrorAction SilentlyContinue)) {
                Get-Partition -DiskNumber $disk.Number | Where-Object Type -eq 'Basic' | Set-Partition -NewDriveLetter V
            }
            if ((Get-Partition -DriveLetter V).DiskNumber -ne $disk.Number) { throw 'V: is not the integrity source' }
        }
    }
}

function Wait-IntegrityGuestSession([guid]$VmId, [pscredential]$Credential, [int]$Minutes, [datetime]$PreviousBoot = [datetime]::MinValue) {
    $deadline = (Get-Date).AddMinutes($Minutes)
    do {
        $next = New-PSSession -VMId $VmId -Credential $Credential -ErrorAction SilentlyContinue
        if ($next) {
            if ($PreviousBoot -eq [datetime]::MinValue) { return $next }
            try {
                $boot = Invoke-Command -Session $next -ScriptBlock { (Get-CimInstance Win32_OperatingSystem).LastBootUpTime } -ErrorAction Stop
                if ($boot -gt $PreviousBoot) { return $next }
            } catch {
                # The guest can disconnect while the previous boot is ending.
            }
            Remove-PSSession $next -ErrorAction SilentlyContinue
        }
        Start-Sleep -Seconds 2
    } while ((Get-Date) -lt $deadline)
}

function Restart-IntegrityGuest($Session, [guid]$VmId, [pscredential]$Credential, [datetime]$PreviousBoot) {
    Invoke-Command -Session $Session -ScriptBlock {
        shutdown.exe /r /t 2 | Out-Null
        if ($LASTEXITCODE -ne 0) { throw 'Could not restart the acceptance VM' }
    }
    # Release the old PowerShell Direct connection before opening a new one.
    Remove-PSSession $Session
    Start-Sleep -Seconds 5
    $next = Wait-IntegrityGuestSession $VmId $Credential 5 $PreviousBoot
    if (!$next) { throw 'PowerShell Direct could not verify a new boot of the acceptance guest' }
    $next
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

function Invoke-IntegrityReboot($Session, [guid]$VmId, [pscredential]$Credential, [string]$Name) {
    $saved = Invoke-Command -Session $Session -ScriptBlock {
        $path = 'V:\qualification-across-reboot.txt'
        [IO.File]::WriteAllText($path, 'ntfs2refs acceptance across reboot')
        [pscustomobject]@{ boot = (Get-CimInstance Win32_OperatingSystem).LastBootUpTime; hash = (Get-FileHash -LiteralPath $path).Hash }
    }
    $next = Restart-IntegrityGuest $Session $VmId $Credential $saved.boot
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
        $refs = if ($volume -and $volume.FileSystem -eq 'ReFS') { (& fsutil.exe fsinfo refsinfo V: 2>&1 | Out-String).Trim() }
        @{
            volume = $volume | Select-Object Path, UniqueId, FileSystem, AllocationUnitSize, HealthStatus
            partition = $partition | Select-Object Guid, DiskNumber, PartitionNumber
            other_volumes = @(Get-Volume -ErrorAction Stop | Where-Object { $_.DriveLetter -ne 'V' -and $_.Path } | ForEach-Object Path)
            refs = $refs
        }
    }
}

# Keep the image in place until its detach and event evidence have been read.
function Invoke-IntegrityFixtureDetach($Session, [string]$Name, [string]$GuestRoot, [guid]$Partition, [int]$DiskNumber) {
    Invoke-Command -Session $Session -ArgumentList $Name, $GuestRoot, $Partition, $DiskNumber -ErrorAction Stop -ScriptBlock {
        param($name, $root, $partitionGuid, $diskNumber)
        $base = Get-Item -LiteralPath 'S:\datalab' -ErrorAction Stop
        $file = Get-Item -LiteralPath "S:\datalab\$name.vhdx" -ErrorAction Stop
        if ($file.PSIsContainer -or $file.Directory.FullName -ine $base.FullName -or $file.Name -ine "$name.vhdx" -or
            (($file.Attributes -bor $base.Attributes) -band [IO.FileAttributes]::ReparsePoint)) {
            throw "Fixture detach requires the attempt's regular guest VHDX: $($file.FullName)"
        }
        $image = Get-DiskImage -ImagePath $file.FullName -ErrorAction Stop
        $disk = if ($image.Attached) { $image | Get-Disk -ErrorAction Stop }
        $current = Get-Partition -DriveLetter V -ErrorAction Stop
        if (!$disk -or $disk.Number -ne $diskNumber -or $current.DiskNumber -ne $diskNumber -or [guid]$current.Guid -ne $partitionGuid) {
            throw "Fixture detach identity differs for $($file.FullName) on V:"
        }
        $otherBefore = @{}
        foreach ($other in (Get-Disk -ErrorAction Stop)) {
            if ($other.Number -ne $diskNumber -and $other.UniqueId) { $otherBefore[[int]$other.Number] = $other.UniqueId }
        }
        $command = Join-Path $root 'detach.txt'
        Set-Content -LiteralPath $command -Value ("select vdisk file=`"$($file.FullName)`"`r`ndetach vdisk") -Encoding ASCII -ErrorAction Stop
        $started = [datetime]::UtcNow
        $output = (& diskpart.exe /s $command 2>&1 | Out-String).Trim()
        $exit = $LASTEXITCODE
        $after = Get-DiskImage -ImagePath $file.FullName -ErrorAction Stop
        if ($exit -ne 0 -or $after.Attached -or (Get-Partition -DriveLetter V -ErrorAction SilentlyContinue) -or
            !(Test-Path -LiteralPath $file.FullName -PathType Leaf)) {
            throw "Fixture detach did not close $($file.FullName) (diskpart exit ${exit}): $output"
        }
        $otherNumbers = @(foreach ($other in (Get-Disk -ErrorAction Stop)) {
            if ($other.Number -ne $diskNumber -and $other.UniqueId -and
                $otherBefore[[int]$other.Number] -ceq $other.UniqueId) { [int]$other.Number }
        })
        @{
            schema = 1; verified_detached = $true; partition = $partitionGuid.ToString()
            disk_number = $diskNumber; other_disk_numbers = $otherNumbers
            started_utc = $started.ToString('o'); finished_utc = [datetime]::UtcNow.ToString('o')
            image = $file.FullName; diskpart_output = $output
        }
    }
}

function Save-IntegrityEvents($Session, [datetime]$Started, [string]$GuestRoot, [string]$Output, $Acceptance, $BeforeVolumes, $Mounted, $Detach) {
    $data = Invoke-Command -Session $Session -ArgumentList $Started, $GuestRoot -ScriptBlock {
        param($start, $root)
        # Get-WinEvent interprets StartTime as local wall-clock time.
        $ended = Get-Date
        try {
            $events = @(Get-WinEvent -FilterHashtable @{ LogName = 'System'; StartTime = $start.ToLocalTime(); EndTime = $ended } -ErrorAction Stop |
                Where-Object { $_.ProviderName -match 'ReFS|Ntfs|volmgr|disk|storport' -and ($_.Level -le 3 -or $_.Id -in 51, 131, 134) })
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
        aliases = $aliases; other_aliases = $otherAliases; partition = $finalPartition
        detach = if ($Detach) { @{ schema = $Detach.schema; verified_detached = $Detach.verified_detached; partition = $Detach.partition
                disk_number = $Detach.disk_number; other_disk_numbers = $Detach.other_disk_numbers
                started_utc = $Detach.started_utc; finished_utc = $Detach.finished_utc } } }
    $events = @(foreach ($event in $data.events) {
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
            if ($Detach -and $time -ge [datetimeoffset]$Detach.started_utc) { $phase = 'fixture-detach' }
        }
        @{ provider = $event.provider; id = $event.id; time = $event.time; time_utc = $event.time_utc; record = $event.record
            storage_device = if ($devices.Count -eq 1) { $devices[0] }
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

function Save-IntegrityFailure($Session, [string]$Name, [string]$GuestRoot, [string]$Output, [string]$WorkingDirectory) {
    $image = "S:\datalab\$Name.vhdx"
    if (!$WorkingDirectory) { throw "No owned working directory for $Name" }
    $bytes = Invoke-Command -Session $Session -ArgumentList $image, $GuestRoot, $WorkingDirectory -ScriptBlock {
        param($path, $root, $work)
        $files = @(Get-Item -LiteralPath $path) + @(Get-ChildItem -LiteralPath $root -Recurse -File -Force) +
            @(Get-ChildItem -LiteralPath $work -Recurse -File -Force -ErrorAction Stop)
        ($files | Measure-Object Length -Sum).Sum
    }
    if ((Get-Volume -FilePath $Output).SizeRemaining -lt $bytes) { throw 'Insufficient private storage for the failed image and recovery records' }
    Invoke-Command -Session $Session -ArgumentList $image -ScriptBlock {
        param($path)
        $info = Get-DiskImage -ImagePath $path
        if ($info.Attached) { Dismount-DiskImage -ImagePath $path | Out-Null }
    }
    Copy-Item -FromSession $Session -LiteralPath $image -Destination (Join-Path $Output 'after.vhdx')
    Copy-Item -FromSession $Session -LiteralPath $GuestRoot -Destination (Join-Path $Output 'guest') -Recurse
    $runs = Invoke-Command -Session $Session -ArgumentList $WorkingDirectory -ScriptBlock {
        param($work)
        Get-ChildItem -LiteralPath $work -Directory -ErrorAction Stop | Select-Object -ExpandProperty FullName
    }
    $destination = Join-Path $Output 'runs'
    $null = New-Item -ItemType Directory -Path $destination
    foreach ($run in $runs) { Copy-Item -FromSession $Session -LiteralPath $run -Destination $destination -Recurse }
}
