<#
.SYNOPSIS
Converts a data partition on the disk of the running Windows of a lab VM
through the restart route, and compares the volume's listing before and after.

.DESCRIPTION
A partition that shares its disk with the running Windows cannot be converted
while Windows runs: a conversion takes the disk offline. The restart route
prepares everything in Windows, restarts the machine into a minimal Windows
(WinPE) built from installation media, converts there and returns to Windows.

This script makes such a partition in the control OS of a lab VM (it shrinks
C: and makes P: beside it), fills it, lists it, starts the converter with
`--drive P --restart-media <the DVD>`, waits for the machine to go away and
come back, lists the volume again and compares.

The control OS must already be up from its checkpoint, with the scratch volume
S: and Windows installation media in its DVD drive:
`Invoke-BootConversionAttempt.ps1 -Name <n> -NoConvert -KeepScratch [-VmId ...]`.
The attempt changes the control OS's disk; the next boot attempt restores the
checkpoint.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)][ValidatePattern('^[A-Za-z0-9][A-Za-z0-9-]{0,39}$')][string]$Name,
    [Parameter(Mandatory)][guid]$VmId,
    [string]$Binary,
    # The executable that runs in WinPE. It is copied beside the converter
    # as ntfs2refs-recovery.exe, the name the converter looks for.
    [string]$RecoveryBinary,
    [string]$ManifestBinary,
    [string]$CredentialPath,
    # Size of the partition made beside C:. ReFS covers whole 64 MiB units,
    # and this route does not shrink a partition to one.
    [ValidateScript({ $_ % 64 -eq 0 -and $_ -ge 2048 })][int]$PartitionMB = 6144,
    [int]$Files = 400,
    # Working storage on a disk of its own, made by the host for the attempt
    # and attached to the VM: this many GB, GPT, formatted with the file
    # system named, at J:. 0 uses the VM's scratch volume S:.
    # A laboratory failure point of the route (--lab-fail-at): the run is
    # made to stop there, and what has to follow is checked. With
    # restart-after-protect and restart-after-image the run gives the volume
    # back by itself; with restart-after-arm and restart-skip-reboot it is
    # left prepared, is asked what state it is in (--recover) and is then
    # cancelled (--recover --rollback); with winpe-before-apply the machine
    # restarts, cannot start the conversion there and has to come back to
    # Windows by itself. Each ends "cancelled-volume-as-before" when the
    # volume is writable NTFS listing exactly as before and Windows' boot
    # selection is its own again.
    [ValidateSet('', 'restart-after-protect', 'restart-after-image', 'restart-after-arm', 'restart-skip-reboot', 'winpe-before-apply')][string]$LabFailAt = '',
    [ValidateSet('', 'resume', 'rollback', 'resume-after-handoff', 'resume-torn-handoff', 'rollback-on-verification-error')][string]$VerifiedRecovery = '',
    [ValidateSet('', 'fast', 'thorough')][string]$Verify = '',
    # Turn the VM off at the durable WinPE post-flush pause and answer its
    # recovery prompt after restart. A timed or missed cut fails the case.
    [ValidateSet('', 'resume', 'rollback')][string]$PostFlushRecovery = '',
    # Exercise a delay at the real WinPE recovery prompt when requested.
    [int]$RecoveryChoiceDelaySeconds,
    [switch]$ExpectScratchRefusal,
    # On a disposable Windows fixture, protect C: and prove the
    # data-partition restart route refuses before changing its source or BCD.
    [switch]$ExpectWindowsBitLockerRefusal,
    [int]$WorkingDiskGB = 0,
    [string]$WorkingDiskPath,
    [ValidateSet('NTFS', 'ReFS')][string]$WorkingFileSystem = 'NTFS',
    # How long the machine may be away (restart, WinPE, conversion, return).
    [int]$AwayMinutes = 45,
    [string[]]$ConverterArgs = @()
)
$ErrorActionPreference = 'Stop'; Set-StrictMode -Version Latest
$workspace = Split-Path -Parent $PSScriptRoot
if (-not $Binary) { $Binary = Join-Path $workspace 'target\release\ntfs2refs.exe' }
if (-not $RecoveryBinary) { $RecoveryBinary = Join-Path (Split-Path $Binary) 'ntfs2refs-recovery.exe' }
. "$PSScriptRoot/QualificationInterruption.ps1"
if (-not $ManifestBinary) { $ManifestBinary = Join-Path (Split-Path $Binary) 'lab-volume-manifest.exe' }
foreach ($file in $Binary, $RecoveryBinary, $ManifestBinary) { if (-not (Test-Path -LiteralPath $file)) { throw "Not found: $file" } }

$records = Join-Path $workspace ".lab\hyperv\attempts\$Name"
if (Test-Path -LiteralPath $records) { throw "Attempt '$Name' already has records at $records; choose another -Name" }
$null = New-Item -ItemType Directory -Path $records
$progress = Join-Path $records 'progress.log'
function Say([string]$Text) { $line = '{0} {1}' -f (Get-Date -Format 'HH:mm:ss'), $Text; Add-Content -LiteralPath $progress -Value $line -Encoding UTF8; Write-Host $line }
if ($VerifiedRecovery -and ($PostFlushRecovery -or $LabFailAt -or $ExpectScratchRefusal -or $ExpectWindowsBitLockerRefusal)) {
    throw 'Choose only one restart refusal or recovery milestone'
}
$afterHandoff = $VerifiedRecovery -ceq 'resume-after-handoff'
$tornHandoff = $VerifiedRecovery -ceq 'resume-torn-handoff'
$failedVerification = $VerifiedRecovery -ceq 'rollback-on-verification-error'
$effectiveLabFailAt = $LabFailAt
if ($VerifiedRecovery) {
    $effectiveLabFailAt = if ($afterHandoff) { 'winpe-after-verified-handoff' }
        elseif ($tornHandoff) { 'winpe-torn-verified-handoff' }
        elseif ($failedVerification) { 'winpe-fail-final-verification' }
        else { 'winpe-before-verified-handoff' }
}
$verdict = [ordered]@{
    name = $Name; outcome = 'harness-error'; vm_id = $VmId; partition_mb = $PartitionMB; files = $Files; lab_fail_at = $effectiveLabFailAt
    verify = if ($Verify) { $Verify } else { 'fast' }
    converter_sha256 = (Get-FileHash -LiteralPath $Binary -Algorithm SHA256).Hash.ToLowerInvariant()
    recovery_sha256 = (Get-FileHash -LiteralPath $RecoveryBinary -Algorithm SHA256).Hash.ToLowerInvariant()
    listing_tool_sha256 = (Get-FileHash -LiteralPath $ManifestBinary -Algorithm SHA256).Hash.ToLowerInvariant()
}
function Save-Verdict { [IO.File]::WriteAllText((Join-Path $records 'verdict.json'), ($verdict | ConvertTo-Json -Depth 8), [Text.UTF8Encoding]::new($false)) }

$archiveSmallRecords = {
    param($root, $work)
    if (!(Test-Path -LiteralPath $work -PathType Container)) { return }
    $prefix = (Get-Item -LiteralPath $work -ErrorAction Stop).FullName.TrimEnd('\') + '\'
    $files = @(Get-ChildItem -LiteralPath $work -Recurse -File -ErrorAction Stop |
        Where-Object { $_.Length -lt 4MB -and $_.Extension -in '.json', '.log', '.txt' })
    if (!$files.Count) { return }
    Add-Type -AssemblyName System.IO.Compression, System.IO.Compression.FileSystem
    $path = Join-Path $root ('records-' + [guid]::NewGuid().ToString('N') + '.zip')
    $archive = [IO.Compression.ZipFile]::Open($path, [IO.Compression.ZipArchiveMode]::Create)
    try {
        foreach ($file in $files) {
            if (!$file.FullName.StartsWith($prefix, [StringComparison]::OrdinalIgnoreCase)) {
                throw 'A restart record is outside the fixture working directory'
            }
            $entry = $file.FullName.Substring($prefix.Length).Replace('\', '/')
            $null = [IO.Compression.ZipFileExtensions]::CreateEntryFromFile($archive, $file.FullName, $entry)
        }
    } finally { $archive.Dispose() }
    [pscustomobject]@{ path = $path; count = $files.Count; sha256 = (Get-FileHash -LiteralPath $path).Hash.ToLowerInvariant() }
}
function Save-RestartRecords {
    $archive = Invoke-Command -Session $session -ArgumentList $guestRoot, $work -ScriptBlock $archiveSmallRecords -ErrorAction Stop
    if (!$archive) { return }
    $destination = Join-Path $records 'records.zip'
    Copy-Item -FromSession $session -LiteralPath $archive.path -Destination $destination -Force -ErrorAction Stop
    if ((Get-FileHash -LiteralPath $destination).Hash.ToLowerInvariant() -cne $archive.sha256) {
        throw 'The copied restart records differ from the guest archive'
    }
    $verdict.restart_records = @{ count = $archive.count; sha256 = $archive.sha256; file = 'records.zip' }
}

$vm = Get-VM -Id $VmId
if ($vm.State -ne 'Running') { throw "VM $($vm.Name) is $($vm.State). Start its control OS first: Invoke-BootConversionAttempt.ps1 -Name <n> -NoConvert -KeepScratch -VmId $VmId" }
if (-not $CredentialPath) { $CredentialPath = Join-Path $workspace '.lab\hyperv\win11\secrets\guest-credential.xml' }
$saved = Import-Clixml -LiteralPath $CredentialPath
$credential = [pscredential]::new('LabAdmin', $saved.Password)
$guestRoot = "C:\n2r\restart\$Name"
$session = $null
function Connect([int]$Seconds) {
    $deadline = (Get-Date).AddSeconds($Seconds)
    while ($true) {
        try { return New-PSSession -VMId $VmId -Credential $credential -ErrorAction Stop }
        catch { if ((Get-Date) -gt $deadline) { throw }; Start-Sleep -Seconds 5 }
    }
}
function Screenshot([string]$Leaf, [switch]$ReturnPath) {
    # What the console shows while no session can be had (WinPE).
    try {
        $service = Get-CimInstance -Namespace root\virtualization\v2 -ClassName Msvm_VirtualSystemManagementService
        $system = Get-CimInstance -Namespace root\virtualization\v2 -ClassName Msvm_ComputerSystem -Filter "Name='$($VmId.ToString().ToUpper())'"
        $setting = Get-CimAssociatedInstance -InputObject $system -ResultClassName Msvm_VirtualSystemSettingData | Where-Object VirtualSystemType -eq 'Microsoft:Hyper-V:System:Realized'
        $image = Invoke-CimMethod -InputObject $service -MethodName GetVirtualSystemThumbnailImage -Arguments @{ TargetSystem = $setting; WidthPixels = [uint16]1024; HeightPixels = [uint16]768 }
        if ($image.ReturnValue -eq 0) {
            $path = Join-Path $records "$Leaf.rgb565"
            [IO.File]::WriteAllBytes($path, [byte[]]$image.ImageData)
            if ($ReturnPath) { $path }
        }
    } catch { }
}
function Assert-RecoveryConsoleActive([string]$Frame, [string]$Phase, [string[]]$Screen) {
    if (($Screen -join ' ') -match 'Conversion stopped\.\s*Preserve recovery artifacts') {
        Copy-Item -LiteralPath $Frame -Destination (Join-Path $records 'winpe-refusal.rgb565')
        $Screen | Set-Content -LiteralPath (Join-Path $records 'winpe-refusal.txt')
        $verdict.outcome = 'winpe-refused'
        $detail = ($Screen | Where-Object { $_ -match '^\s*Error:' } | Select-Object -Last 1)
        throw "WinPE stopped before $Phase for $Name. $detail"
    }
}

function Read-RecoveryConsole([string]$Frame) {
    $screen = & powershell.exe -NoProfile -NonInteractive -File (Join-Path $PSScriptRoot 'Read-RestartConsole.ps1') -Frame $Frame -Width 1024 -Height 768
    if ($LASTEXITCODE -ne 0) { throw "Could not read WinPE console for $Name" }
    $screen
}

function Wait-ConsoleMarker([string]$Marker, [string]$Evidence, [datetime]$Deadline, [switch]$AtTail, [switch]$ExpectedStopOnScreen) {
    while ((Get-Date) -lt $Deadline) {
        $frame = Screenshot 'current-console' -ReturnPath
        if ($frame) {
            $screen = Read-RecoveryConsole $frame
            $text = $screen -join ' '
            $observed = if ($AtTail) { $screen | Where-Object { $_.Trim() } | Select-Object -Last 1 } else { $text }
            if ($observed -match $Marker) {
                Copy-Item -LiteralPath $frame -Destination (Join-Path $records "$Evidence.rgb565")
                return
            }
            if (!$ExpectedStopOnScreen) { Assert-RecoveryConsoleActive $frame $Evidence $screen }
        }
        Start-Sleep -Seconds 3
    }
    throw "WinPE did not display $Marker for $Name before the deadline"
}

$hostDisk = $null
$work = if ($WorkingDiskGB -gt 0) { 'J:\restart' } else { 'S:\restart' }
if ($WorkingDiskPath -and $WorkingDiskGB -le 0) { throw '-WorkingDiskPath requires a positive -WorkingDiskGB' }
if ($ExpectScratchRefusal -and $effectiveLabFailAt) { throw 'Test either the working storage refusal or a restart fault' }
if ($ExpectWindowsBitLockerRefusal -and ($ExpectScratchRefusal -or $effectiveLabFailAt -or $PostFlushRecovery)) { throw 'Choose only one expected restart refusal or interruption' }
if ($PostFlushRecovery -and ($ExpectScratchRefusal -or $effectiveLabFailAt)) { throw 'Choose one restart interruption or refusal case' }
if ($RecoveryChoiceDelaySeconds -and -not $PostFlushRecovery) { throw '-RecoveryChoiceDelaySeconds requires -PostFlushRecovery' }
if ($RecoveryChoiceDelaySeconds -lt 0) { throw '-RecoveryChoiceDelaySeconds must be nonnegative' }
$pauseNonce = if ($PostFlushRecovery) { [Convert]::ToHexString([Security.Cryptography.RandomNumberGenerator]::GetBytes(32)).ToLowerInvariant() }
$selectWorkingDisk = {
    param($Before, $After, [long]$Bytes)
    foreach ($disk in $Before) {
        $matching = @($After | Where-Object { $_.Number -eq $disk.Number -and $_.ObjectId -ceq $disk.ObjectId })
        if (!$disk.ObjectId -or $matching.Count -ne 1) { throw "Guest working-disk attachment changed existing disk $($disk.Number)" }
    }
    $new = @($After | Where-Object { $_.Number -notin $Before.Number })
    if (!$new.Count) { return }
    if ($new.Count -ne 1 -or !$new[0].ObjectId -or $new[0].ObjectId -cin $Before.ObjectId -or
        $new[0].PartitionStyle -ne 'RAW' -or $new[0].Size -ne $Bytes -or $new[0].IsBoot -or $new[0].IsSystem) {
        throw "Expected one newly attached blank working disk of $Bytes bytes, found $($new.Count) new guest disks"
    }
    $new[0]
}
try {
    $session = Connect 60
    if ($WorkingDiskGB -gt 0) {
        $before = Invoke-Command -Session $session -ScriptBlock {
            if (Get-Partition -DriveLetter J -ErrorAction SilentlyContinue) { throw 'The guest already has a partition J:' }
            [pscustomobject]@{ disks = @(Get-Disk | Select-Object Number, ObjectId) }
        }
        if (!$before.disks.Count) { throw 'The guest working-disk inventory is empty' }
        $hostDisk = if ($WorkingDiskPath) { [IO.Path]::GetFullPath($WorkingDiskPath) } else { Join-Path $records 'working.vhdx' }
        if ([IO.Path]::GetExtension($hostDisk) -ine '.vhdx' -or (Test-Path -LiteralPath $hostDisk) -or
            !(Test-Path -LiteralPath (Split-Path -Parent $hostDisk) -PathType Container)) {
            throw "The restart working disk must be a new .vhdx in an existing host directory: $hostDisk"
        }
        $verdict.working_disk_host_path = $hostDisk
        $null = New-VHD -Path $hostDisk -SizeBytes ([long]$WorkingDiskGB * 1GB) -Dynamic
        Add-VMHardDiskDrive -VM $vm -ControllerType SCSI -Path $hostDisk
        $made = Invoke-Command -Session $session -ArgumentList ([long]$WorkingDiskGB * 1GB), $WorkingFileSystem, $before, $selectWorkingDisk.ToString() -ScriptBlock {
            param($bytes, $fileSystem, $before, $selectionScript)
            $select = [scriptblock]::Create($selectionScript)
            $deadline = (Get-Date).AddSeconds(60)
            do {
                $candidate = & $select $before.disks @(Get-Disk) $bytes
                if (!$candidate) { Start-Sleep -Milliseconds 500 }
            } until ($candidate -or (Get-Date) -gt $deadline)
            if (!$candidate) { throw "The guest did not discover the newly attached $bytes-byte working disk" }
            if ($candidate.IsOffline) { Set-Disk -InputObject $candidate -IsOffline $false }
            if ($candidate.IsReadOnly) { Set-Disk -InputObject $candidate -IsReadOnly $false }
            $confirmed = & $select $before.disks @(Get-Disk) $bytes
            if (!$confirmed -or $confirmed.Number -ne $candidate.Number -or $confirmed.ObjectId -cne $candidate.ObjectId -or
                (Get-Partition -DriveLetter J -ErrorAction SilentlyContinue)) { throw 'The new guest working disk or drive-letter assignment changed before initialization' }
            $initialized = Initialize-Disk -InputObject $confirmed -PartitionStyle GPT -PassThru
            $partition = New-Partition -InputObject $initialized -UseMaximumSize -DriveLetter J
            $null = Format-Volume -Partition $partition -FileSystem $fileSystem -NewFileSystemLabel 'N2RWORK' -Confirm:$false
            [pscustomobject]@{ disk = $confirmed.Number; object_id = $confirmed.ObjectId; bytes = $confirmed.Size; filesystem = $fileSystem }
        }
        $verdict.working_disk = $made
        Say "working storage: J: on guest disk $($made.disk), $($made.filesystem)"
    }
    Say "attempt ${Name}: a $PartitionMB MiB partition beside C: on $($vm.Name), converted through a restart"
    $made = Invoke-Command -Session $session -ArgumentList $guestRoot, $PartitionMB, $Files, $work -ScriptBlock {
        param($root, $partitionMB, $files, $work)
        $ErrorActionPreference = 'Stop'
        if (-not (Test-Path -LiteralPath (Split-Path -Qualifier $work))) { throw "The control OS has no volume $(Split-Path -Qualifier $work) for working storage." }
        $media = Get-Volume | Where-Object { $_.DriveType -eq 'CD-ROM' -and $_.DriveLetter -and (Test-Path -LiteralPath "$($_.DriveLetter):\sources\boot.wim") } | Select-Object -First 1
        if (-not $media) { throw 'No DVD drive with Windows installation media (sources\boot.wim) in the control OS.' }
        $null = New-Item -ItemType Directory -Path $root, $work -Force
        $c = Get-Partition -DriveLetter C
        if (Get-Partition -DriveLetter P -ErrorAction SilentlyContinue) { throw 'The control OS already has a volume P:.' }
        # C: gives up what Windows says it can: files that cannot be moved
        # (the page file, the end of the file table) bound it. The partition
        # is the size asked for, or the largest multiple of 64 MiB that
        # fits.
        $supported = Get-PartitionSupportedSize -DriveLetter C
        $room = $c.Size - $supported.SizeMin - 128MB
        $bytes = [Math]::Min([long]$partitionMB * 1MB, [long]([Math]::Floor($room / 64MB)) * 64MB)
        if ($bytes -lt 1024MB) { throw "C: can give up $([Math]::Round($room / 1MB)) MiB (it is $([Math]::Round($c.Size / 1GB, 1)) GiB and cannot be smaller than $([Math]::Round($supported.SizeMin / 1GB, 1)) GiB): too little for a partition beside it" }
        try { Resize-Partition -DriveLetter C -Size ($c.Size - $bytes - 64MB) } catch { throw "shrinking C: by $([Math]::Round(($bytes + 64MB) / 1MB)) MiB: $($_.Exception.Message)" }
        try { $partition = New-Partition -DiskNumber $c.DiskNumber -Size $bytes -DriveLetter P } catch { throw "making the partition beside C:: $($_.Exception.Message)" }
        $null = Format-Volume -Partition $partition -FileSystem NTFS -NewFileSystemLabel 'RESTART' -Confirm:$false
        # No 8.3 short names: a data volume that has them is refused.
        $null = & fsutil.exe 8dot3name set P: 1
        $random = New-Object Random 11
        foreach ($i in 1..$files) {
            $directory = 'P:\data\{0:d2}\{1:d2}' -f ($i % 7), ($i % 13)
            $null = New-Item -ItemType Directory -Path $directory -Force
            $content = New-Object byte[] ($random.Next(1, 400000)); $random.NextBytes($content)
            [IO.File]::WriteAllBytes("$directory\file-$i.bin", $content)
        }
        Set-Content -LiteralPath 'P:\data\note.txt' -Value 'a partition beside the running Windows' -Encoding UTF8
        Set-Content -LiteralPath 'P:\data\note.txt' -Stream 'second' -Value 'a second stream'
        $null = & fsutil.exe hardlink create 'P:\data\note-link.txt' 'P:\data\note.txt'
        $null = New-Item -ItemType Directory -Path 'P:\empty' -Force
        Write-VolumeCache -DriveLetter P
        $disk = Get-Disk -Number $c.DiskNumber
        $os = Get-CimInstance Win32_OperatingSystem
        [pscustomobject]@{
            media = "$($media.DriveLetter):\"; disk = $c.DiskNumber; style = "$($disk.PartitionStyle)"; partition = $partition.PartitionNumber
            offset = $partition.Offset; size = $partition.Size; c_size_after = (Get-Partition -DriveLetter C).Size
            source = @{ disk_guid = [string]$disk.Guid; partition_guid = [string]$partition.Guid
                partition_offset = $partition.Offset; partition_bytes = $partition.Size }
            working_filesystem = (Get-Volume -DriveLetter (Split-Path -Qualifier $work).TrimEnd(':')).FileSystem
            windows_build = [Environment]::OSVersion.Version.ToString(); free_memory_bytes = $os.FreePhysicalMemory * 1KB
            control_boot_utc = $os.LastBootUpTime.ToUniversalTime().ToString('o')
        }
    }
    $verdict.made = $made
    if ($ExpectScratchRefusal -and $made.working_filesystem -ne 'ReFS') { throw 'The restart refusal case needs ReFS working storage' }
    $matchIdentity = ${function:Test-RestartSourceIdentity}.ToString()
    $observeSource = {
        param($expected, [string]$matchIdentity)
        $partition = Get-Partition -DriveLetter P -ErrorAction Stop
        $disk = Get-Disk -Number $partition.DiskNumber -ErrorAction Stop
        $observed = [pscustomobject]@{
            disk_guid = [string]$disk.Guid; partition_guid = [string]$partition.Guid
            partition_offset = $partition.Offset; partition_bytes = $partition.Size
            disk_number = $partition.DiskNumber; partition_number = $partition.PartitionNumber
            read_only = [bool]$partition.IsReadOnly
        }
        if ($disk.PartitionStyle -ne 'GPT' -or !(& ([scriptblock]::Create($matchIdentity)) $expected $observed)) {
            throw "P: does not identify the fixture's GPT partition: $($observed | ConvertTo-Json -Compress)"
        }
        $observed
    }
    # Windows numbers a disk's partitions anew when it starts, by where they
    # lie: a partition made a moment ago in a gap before another one has a
    # number it will not keep (5 here, 4 after a start), and a run binds its
    # volume by number as well as by GUID. The machine is started once more,
    # as it would have been between someone making a partition and
    # converting it. (The first run of this route to reach WinPE stopped
    # there for the number: "source is not the exact nonrequired basic data
    # partition".)
    Invoke-Command -Session $session -ScriptBlock { Restart-Computer -Force }
    Remove-PSSession $session -ErrorAction SilentlyContinue; $session = $null
    Start-Sleep -Seconds 30
    $session = Connect 600
    $numbered = Invoke-Command -Session $session -ArgumentList $made.source, $matchIdentity -ScriptBlock $observeSource
    Say "after restarting Windows, P: is partition $($numbered.partition_number) of disk $($numbered.disk_number) (it was partition $($made.partition)); media at $($made.media)"

    if ($ExpectWindowsBitLockerRefusal) {
        $verdict.windows_bitlocker_before = Invoke-Command -Session $session -ArgumentList $AwayMinutes -ScriptBlock {
            param($minutes)
            $initial = Get-BitLockerVolume -MountPoint 'C:'
            if ($initial.VolumeStatus -ne 'FullyDecrypted') { throw 'BitLocker refusal test requires the disposable decrypted Windows baseline' }
            # The cloned lab TPM is not a valid OS protector on this fixture.
            # Its branch is discarded after the test and is never restarted encrypted.
            $policy = 'HKLM:\SOFTWARE\Policies\Microsoft\FVE'
            $null = New-Item -Path $policy -Force
            foreach ($setting in 'UseAdvancedStartup', 'EnableBDEWithNoTPM', 'OSPassphrase') {
                $null = New-ItemProperty -LiteralPath $policy -Name $setting -PropertyType DWord -Value 1 -Force
            }
            $password = ConvertTo-SecureString ([guid]::NewGuid().ToString('N')) -AsPlainText -Force
            $null = Enable-BitLocker -MountPoint 'C:' -PasswordProtector -Password $password -UsedSpaceOnly -SkipHardwareTest -ErrorAction Stop
            $deadline = (Get-Date).AddMinutes($minutes)
            do {
                $state = Get-BitLockerVolume -MountPoint 'C:'
                if ($state.ProtectionStatus -eq 'On' -and $state.VolumeStatus -ne 'FullyDecrypted') { break }
                if ($state.VolumeStatus -eq 'FullyEncrypted') {
                    $null = Resume-BitLocker -MountPoint 'C:' -ErrorAction Stop
                    $state = Get-BitLockerVolume -MountPoint 'C:'
                    break
                }
                Start-Sleep -Seconds 5
            } until ((Get-Date) -ge $deadline)
            if ($state.ProtectionStatus -ne 'On' -or $state.VolumeStatus -eq 'FullyDecrypted') { throw 'The disposable Windows volume did not start BitLocker protection' }
            [pscustomobject]@{ volume = [string]$state.VolumeStatus; protection = [string]$state.ProtectionStatus }
        }
        Say "Windows BitLocker is $($verdict.windows_bitlocker_before.protection) on C:"
    }

    Copy-Item -ToSession $session -LiteralPath $Binary -Destination "$guestRoot\ntfs2refs.exe" -Force
    Copy-Item -ToSession $session -LiteralPath $RecoveryBinary -Destination "$guestRoot\ntfs2refs-recovery.exe" -Force
    Copy-Item -ToSession $session -LiteralPath $ManifestBinary -Destination "$guestRoot\lab-volume-manifest.exe" -Force

    $before = Invoke-Command -Session $session -ArgumentList $guestRoot -ScriptBlock {
        param($root)
        $text = & "$root\lab-volume-manifest.exe" capture --root 'P:\' --output "$root\manifest-before.jsonl" 2>&1 | Out-String
        if ($LASTEXITCODE -ne 0) { throw "Restart source manifest capture failed (exit $LASTEXITCODE): $text" }
        $list = @(& "$root\ntfs2refs.exe" --list 2>&1 | ForEach-Object { "$_" })
        if ($LASTEXITCODE -ne 0) { throw "Restart source listing failed (exit $LASTEXITCODE): $list" }
        $row = [string]($list | Where-Object { $_ -match '\sP:\\\s' } | Select-Object -First 1)
        [pscustomobject]@{ exit = $LASTEXITCODE; listing = $text.Trim(); row = $row.Trim(); list = $list
            serial = if ($row -match 'serial ([0-9A-F]{4}-[0-9A-F]{4})') { $Matches[1] } else { $null } }
    }
    [IO.File]::WriteAllLines((Join-Path $records 'list.txt'), [string[]]$before.list)
    $verdict.list_row = $before.row
    Say "--list: $($before.row)"
    Say "listed before: $($before.listing)"
    if (-not $before.serial) { $verdict.outcome = 'list-did-not-show-serial'; throw "--list shows no serial number for P:: $($before.row)" }

    $arguments = @('--drive', 'P', '--restart-media', $made.media, '--scratch-directory', $work, '--yes', '--volume-serial', $before.serial) + $ConverterArgs
    if ($Verify) { $arguments += @('--verify', $Verify) }
    if ($effectiveLabFailAt) { $arguments += @('--lab-fail-at', $effectiveLabFailAt, '--acknowledge-lab-fail-stops-the-run') }
    if ($pauseNonce) { $arguments += @('--controlled-post-flush-pause-nonce', $pauseNonce, '--acknowledge-controlled-post-flush-pause') }
    $staysInWindows = $ExpectScratchRefusal -or $ExpectWindowsBitLockerRefusal -or $effectiveLabFailAt -in 'restart-after-protect', 'restart-after-image', 'restart-after-arm', 'restart-skip-reboot'
    $verdict.arguments = $arguments
    $verdict.verify = if (($arguments -join ' ') -match '--verify(?:=|\s+)thorough(?:\s|$)|--verify-full-content(?:\s|$)') { 'thorough' } else { 'fast' }
    Say "converter: ntfs2refs.exe $($arguments -join ' ')"
    # Started as SYSTEM by a task, with its output in files on C:, which is
    # there again after the restart: the session does not outlive it.
    Invoke-Command -Session $session -ArgumentList $guestRoot, (,$arguments) -ScriptBlock {
        param($root, $arguments)
        $line = "`"$root\ntfs2refs.exe`" " + (($arguments | ForEach-Object { if ($_ -match '\s') { "`"$_`"" } else { $_ } }) -join ' ')
        Set-Content -LiteralPath "$root\run.cmd" -Encoding ASCII -Value "@echo off`r`n$line > `"$root\stdout.log`" 2> `"$root\stderr.log`"`r`necho %ERRORLEVEL% > `"$root\exit.txt`""
        $action = New-ScheduledTaskAction -Execute "$env:SystemRoot\System32\cmd.exe" -Argument "/c `"$root\run.cmd`""
        $principal = New-ScheduledTaskPrincipal -UserId 'SYSTEM' -RunLevel Highest
        $settings = New-ScheduledTaskSettingsSet -ExecutionTimeLimit (New-TimeSpan -Hours 6) -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries
        $null = Register-ScheduledTask -TaskName 'n2r-restart-route' -Action $action -Principal $principal -Settings $settings -Force
        Start-ScheduledTask -TaskName 'n2r-restart-route'
    }
    $started = Get-Date
    # The run prepares in Windows, then restarts the machine. Until then the
    # session answers; a converter that ends without a restart has refused
    # or failed.
    $restarted = $false; $last = ''; $endedInWindows = $false
    while (-not $restarted -and -not $endedInWindows) {
        Start-Sleep -Seconds 10
        try {
            $state = Invoke-Command -Session $session -ArgumentList $guestRoot -ErrorAction Stop -ScriptBlock {
                param($root)
                $exit = if (Test-Path -LiteralPath "$root\exit.txt") { (Get-Content -LiteralPath "$root\exit.txt" -Raw).Trim() } else { $null }
                $tail = if (Test-Path -LiteralPath "$root\stdout.log") { [string](Get-Content -LiteralPath "$root\stdout.log" -Tail 1) } else { '' }
                [pscustomobject]@{ exit = $exit; tail = $tail }
            }
            if ($state.tail -and $state.tail -ne $last) { $last = $state.tail; Say ("[{0:N0} s] {1}" -f ((Get-Date) - $started).TotalSeconds, $last.Substring(0, [Math]::Min(180, $last.Length))) }
            if ($null -ne $state.exit -and $staysInWindows) {
                # The laboratory point ends the run in Windows.
                $verdict.exit = $state.exit; $endedInWindows = $true
                Say "the converter ended in Windows with exit $($state.exit)"
            } elseif ($null -ne $state.exit -and $state.exit -ne '0') {
                $verdict.outcome = 'refused-or-failed-in-windows'; $verdict.exit = $state.exit
                throw "the converter ended in Windows with exit $($state.exit) and did not restart"
            }
        } catch [System.Management.Automation.Remoting.PSRemotingTransportException] { $restarted = $true }
        catch { if ($_.Exception.Message -match 'session|pipeline|connection|broken|closed') { $restarted = $true } else { throw } }
        if (((Get-Date) - $started).TotalMinutes -gt $AwayMinutes) { $verdict.outcome = 'no-restart'; throw "no restart after $AwayMinutes minutes" }
    }
    $verdict.prepared_seconds = [Math]::Round(((Get-Date) - $started).TotalSeconds)
    if ($endedInWindows) {
        $said = Invoke-Command -Session $session -ArgumentList $guestRoot -ScriptBlock {
            param($root)
            $partition = Get-Partition -DriveLetter P -ErrorAction SilentlyContinue
            [pscustomobject]@{
                error = [string](Get-Content -LiteralPath "$root\stderr.log" -Tail 3 -ErrorAction SilentlyContinue | Out-String).Trim()
                output = [string](Get-Content -LiteralPath "$root\stdout.log" -Tail 30 -ErrorAction SilentlyContinue | Out-String)
                read_only = if ($partition) { [bool]$partition.IsReadOnly } else { $null }
                boot = [string](& bcdedit.exe /enum '{bootmgr}' 2>&1 | Where-Object { $_ -match '^(default|timeout)' } | Out-String).Trim() -replace '\s+', ' '
            }
        }
        Say "the run said: $($said.error -replace '\s+', ' ')"
        Say "P: read-only: $($said.read_only); boot manager: $($said.boot)"
        $verdict.after_the_point = $said
        if ($ExpectScratchRefusal) {
            $verdict.scratch_refusal = $verdict.exit -ne '0' -and $said.error.Contains('restart preparation needs an NTFS --scratch-directory')
            if (-not $verdict.scratch_refusal) { throw "Expected an NTFS working-storage refusal. $($said.error)" }
        } elseif ($ExpectWindowsBitLockerRefusal) {
            $verdict.windows_bitlocker_refusal = $verdict.exit -ne '0' -and $said.error.Contains('the running Windows volume is encrypted with BitLocker')
            if (-not $verdict.windows_bitlocker_refusal) { throw "Expected a BitLocker refusal for the running Windows volume. $($said.error)" }
        } else {
            $marker = '"kind":"lab-fail-v1","point":"' + $effectiveLabFailAt + '"'
            $verdict.reached_lab_fail_at = $said.output.Contains($marker)
        }
        if ($effectiveLabFailAt -and -not $verdict.reached_lab_fail_at) {
            $verdict.outcome = 'failure-point-not-reached'
            throw "The converter stopped before $effectiveLabFailAt. $($said.error)"
        }
        if ($effectiveLabFailAt -in 'restart-after-arm', 'restart-skip-reboot') {
            # Left prepared: asked what it is, then cancelled.
            $recovered = Invoke-Command -Session $session -ArgumentList $guestRoot, $work -ScriptBlock {
                param($root, $work)
                $run = @(Get-ChildItem -LiteralPath $work -Directory -Filter 'partition-offline-conversion-*')[0].FullName
                $status = @(& "$root\ntfs2refs.exe" --recover $run 2>&1 | ForEach-Object { "$_" }); $statusExit = $LASTEXITCODE
                $cancel = @(& "$root\ntfs2refs.exe" --recover $run --rollback --yes 2>&1 | ForEach-Object { "$_" }); $cancelExit = $LASTEXITCODE
                $again = @(& "$root\ntfs2refs.exe" --recover $run 2>&1 | ForEach-Object { "$_" }); $againExit = $LASTEXITCODE
                [pscustomobject]@{ run = $run; status = $status; status_exit = $statusExit; cancel = $cancel; cancel_exit = $cancelExit; again = $again; again_exit = $againExit }
            }
            [IO.File]::WriteAllLines((Join-Path $records 'recover-status.txt'), [string[]]$recovered.status)
            [IO.File]::WriteAllLines((Join-Path $records 'recover-rollback.txt'), [string[]]$recovered.cancel)
            [IO.File]::WriteAllLines((Join-Path $records 'recover-status-after.txt'), [string[]]$recovered.again)
            if ($recovered.status_exit -ne 0 -or $recovered.cancel_exit -ne 0 -or $recovered.again_exit -ne 0) {
                throw 'Restart cancellation or its status check failed. See the recovery logs.'
            }
            $plain = { param($lines) @($lines | Where-Object { $_ -match '^[A-Z].* ' -and $_ -notmatch '^[a-z0-9-]+$' }) -join ' | ' }
            Say "--recover (exit $($recovered.status_exit)): $(& $plain $recovered.status)"
            Say "--recover --rollback (exit $($recovered.cancel_exit)): $(& $plain $recovered.cancel)"
            Say "--recover afterwards (exit $($recovered.again_exit)): $(& $plain $recovered.again)"
            $verdict.recover = [ordered]@{ status_exit = $recovered.status_exit; cancel_exit = $recovered.cancel_exit; again_exit = $recovered.again_exit }
        }
    } else {
    Say "the machine went away after $($verdict.prepared_seconds) s in Windows"
    Remove-PSSession $session -ErrorAction SilentlyContinue; $session = $null

    # Away: WinPE, the conversion, the return. No session can be had in
    # WinPE; the console is pictured once a minute.
    $away = Get-Date; $shot = 0
    if ($PostFlushRecovery -or $VerifiedRecovery) {
        $deadline = $away.AddMinutes($AwayMinutes)
        if ($VerifiedRecovery) {
            $verdict.interrupt = [ordered]@{ point = $effectiveLabFailAt; kind = 'vm-turned-off'; held = $false }
            Wait-ConsoleMarker ('laboratory\s+failure\s+at\s+' + [regex]::Escape($effectiveLabFailAt)) 'verified-handoff-at-cut' $deadline
            if ($afterHandoff) {
                Wait-ConsoleMarker '^[A-Za-z]:\\.*>\s*$' 'durable-handoff-command-prompt' $deadline -AtTail -ExpectedStopOnScreen
                # Reuse the exact WinPE launcher command with explicit rollback.
                # Use cmd built-ins so this also works in a minimal WinPE image.
                # The fresh runner still authenticates the original boot pins.
                $rollbackProbe = 'for /f "usebackq skip=2 tokens=1,*" %L in ("%SystemRoot%\System32\n2r-start.cmd") do @if /i "%~nxL"=="n2r-runner.exe" call %L %M --rollback'
                & (Join-Path $PSScriptRoot 'Send-VmKeys.ps1') -VmId $VmId.ToString() -Text $rollbackProbe
                Wait-ConsoleMarker 'LAB[- ]ROLLBACK[- ]REFUSED[- ]DURABLE[- ]HANDOFF' 'durable-handoff-rollback-refused' $deadline -ExpectedStopOnScreen
                Wait-ConsoleMarker '^[A-Za-z]:\\.*>\s*$' 'durable-handoff-rollback-ended' $deadline -AtTail -ExpectedStopOnScreen
                & (Join-Path $PSScriptRoot 'Send-VmKeys.ps1') -VmId $VmId.ToString() -Text 'echo LAB-ROLLBACK-EXIT-%errorlevel%'
                Wait-ConsoleMarker 'LAB[- ]ROLLBACK[- ]EXIT[- ]1\b' 'durable-handoff-rollback-exit' $deadline -ExpectedStopOnScreen
                $verdict.interrupt.rollback_probe_exit = 1
            }
        } else {
            $verdict.interrupt = [ordered]@{ point = 'winpe-postflush-before-discovery'; kind = 'vm-turned-off'; held = $false }
            Wait-ConsoleMarker 'POSTFLUSH\s+PAUSED.*BEFORE-VBR(?!.*POSTFLUSH\s+RELEASED)' 'postflush-at-cut' $deadline
        }
        Stop-VM -VM (Get-VM -Id $VmId) -TurnOff -Force
        $cutState = Get-VM -Id $VmId
        if ($cutState.State -ne 'Off') { throw "VM $VmId did not turn off at $($verdict.interrupt.point): state is $($cutState.State)" }
        $verdict.interrupt.cut_utc = [datetime]::UtcNow.ToString('o')
        $verdict.interrupt.observed_vm_off = ([string]$cutState.State -ceq 'Off')
        Say "Turned off the VM at $($verdict.interrupt.point)"
        Start-VM -VM (Get-VM -Id $VmId)
        if (!$afterHandoff) {
            Wait-ConsoleMarker 'interrupted conversion is protected.*Enter R to resume conversion or B to restore' 'recovery-at-prompt' $deadline -AtTail
            $promptWait = [Diagnostics.Stopwatch]::StartNew()
            if ($RecoveryChoiceDelaySeconds) {
                if ((Get-Date).AddSeconds($RecoveryChoiceDelaySeconds) -ge $deadline) { throw 'The requested recovery choice delay exceeds the remaining test time' }
                Start-Sleep -Seconds $RecoveryChoiceDelaySeconds
                Wait-ConsoleMarker 'interrupted conversion is protected.*Enter R to resume conversion or B to restore' 'recovery-after-delay' $deadline -AtTail
            }
            $verdict.interrupt.choice_delay_seconds = $RecoveryChoiceDelaySeconds
            $key = if ($PostFlushRecovery -eq 'resume' -or $VerifiedRecovery -in 'resume', 'resume-torn-handoff') { 'R' } else { 'B' }
            & (Join-Path $PSScriptRoot 'Send-VmKeys.ps1') -VmId $VmId.ToString() -Text $key
            $verdict.interrupt.prompt_wait_seconds = $promptWait.Elapsed.TotalSeconds
            Say "Answered the protected WinPE recovery prompt with $key"
        }
    }
    while ($true) {
        Start-Sleep -Seconds 20
        if (((Get-Date) - $away).TotalSeconds -ge 60 * ($shot + 1)) {
            $shot++
            $frame = Screenshot ('console-{0:d2}' -f $shot) -ReturnPath
            if ($frame) { Assert-RecoveryConsoleActive $frame 'Windows returned' (Read-RecoveryConsole $frame) }
        }
        try {
            $session = New-PSSession -VMId $VmId -Credential $credential -ErrorAction Stop
            $null = Invoke-Command -Session $session -ErrorAction Stop -ScriptBlock { $env:COMPUTERNAME }
            break
        } catch { $session = $null }
        if (((Get-Date) - $away).TotalMinutes -gt $AwayMinutes) { $verdict.outcome = 'did-not-return'; Screenshot 'console-last'; throw "Windows did not come back within $AwayMinutes minutes" }
    }
    $verdict.away_seconds = [Math]::Round(((Get-Date) - $away).TotalSeconds)
    Say "Windows is back after $($verdict.away_seconds) s away"
    }

    $exact = $PostFlushRecovery -ceq 'rollback' -or $VerifiedRecovery -cin 'rollback', 'rollback-on-verification-error'
    $after = Invoke-Command -Session $session -ArgumentList $guestRoot, $work, $pauseNonce, ([bool]$VerifiedRecovery), $exact, $made.source, ($observeSource.ToString()), $matchIdentity -ScriptBlock {
        param($root, $work, $nonce, $verifiedRecovery, $exact, $expectedSource, [string]$sourceProbe, [string]$matchIdentity)
        $probe = [scriptblock]::Create($sourceProbe)
        $null = & $probe $expectedSource $matchIdentity
        $volume = Get-Volume -DriveLetter P -ErrorAction SilentlyContinue
        $listed = ''; $summary = ''; $compare = $null
        if ($volume) {
            $listed = & "$root\lab-volume-manifest.exe" capture --root 'P:\' --output "$root\manifest-after.jsonl" 2>&1 | Out-String
            if ($LASTEXITCODE -ne 0) { throw "Restart result manifest capture failed (exit $LASTEXITCODE): $listed" }
            # Rollback must restore the exact listing. Conversion and resume
            # allow the ordinary Windows volume information updates.
            $arguments = @('compare')
            if ($exact) { $arguments += '--exact' }
            $arguments += @('--before', "$root\manifest-before.jsonl", '--after', "$root\manifest-after.jsonl", '--report', "$root\manifest-report.json")
            $summary = & "$root\lab-volume-manifest.exe" @arguments 2>&1 | Out-String
            $compare = $LASTEXITCODE
            if ($compare -notin 0, 2) { throw "Restart manifest comparison failed (exit ${compare}): $summary" }
            $report = Get-Content -LiteralPath "$root\manifest-report.json" -Raw -ErrorAction Stop | ConvertFrom-Json -ErrorAction Stop
            if ($null -eq $report.allowed -or $null -eq $report.differences -or $null -eq $report.difference_count -or
                ($report.difference_count -eq 0) -ne ($compare -eq 0)) { throw 'Restart manifest report disagrees with the comparison result' }
            if ($compare -eq 2 -and -not $exact) {
                # The directory System Volume Information itself has new
                # times once Windows has written into it: that alone is no
                # difference of the volume's.
                $differences = @($report.differences)
                $other = @($differences | Where-Object { $_.path -ne '\System Volume Information' -or $_.kind -notin 'creation time changed', 'last write time changed', 'change time changed' })
                if ($differences.Count -eq $report.difference_count -and -not $other) { $compare = 0; $summary = "only the times of System Volume Information differ. $summary" }
            }
            if ($compare -eq 0) {
                $let = @($report.allowed.PSObject.Properties.Name | Where-Object { $exact -or $_ -ne 'System Volume Information content' })
                if ($let) { $compare = 2; $summary = "unexpected comparison allowances: $($let -join ', '). $summary" }
            }
        }
        $source = & $probe $expectedSource $matchIdentity
        # A volume given back has to take a write and give it up again.
        # (After the listing: a write changes the root directory's times.)
        $writable = $null
        try { [IO.File]::WriteAllText('P:\written-after.txt', 'x'); Remove-Item -LiteralPath 'P:\written-after.txt' -Force; $writable = $true } catch { $writable = $false }
        $pauses = @(if ($nonce) {
            Get-ChildItem -LiteralPath $work -Recurse -Directory -Filter 'postflush-pause' | ForEach-Object {
                $ready = Join-Path $_.FullName 'ready.json'
                if (Test-Path -LiteralPath $ready -PathType Leaf) {
                    $receipt = Get-Content -LiteralPath $ready -Raw | ConvertFrom-Json
                    if ($receipt.nonce -ceq $nonce) {
                        [pscustomobject]@{ receipt = $receipt; released = (Test-Path -LiteralPath (Join-Path $_.FullName 'released.json')) }
                    }
                }
            }
        })
        $os = Get-CimInstance Win32_OperatingSystem
        $windowsRevision = Get-ItemPropertyValue -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion' -Name UBR
        $targetProfile = if ($volume -and $volume.FileSystem -eq 'ReFS') {
            $refs = (& fsutil.exe fsinfo refsinfo P: 2>&1 | Out-String)
            $refsExit = $LASTEXITCODE
            $policy = (& fsutil.exe devdrv query P: 2>&1 | Out-String)
            $policyExit = $LASTEXITCODE
            $version = $null
            if ($refsExit -eq 0 -and $refs -match 'REFS Volume Version\s*:\s*(\d+\.\d+)') { $version = $Matches[1] }
            $sector = if ($refsExit -eq 0 -and $refs -match '(?m)^\s*Bytes Per Sector\s*:\s*(\d+)\b') { [uint32]$Matches[1] }
            $format = $null
            if ($policyExit -eq 0) {
                if ($policy -match '(?m)^The volume is formatted as a developer volume\b') { $format = 'dev-drive' }
                elseif ($policy -match '(?m)^This is not a developer volume\.\s*$') { $format = 'standard' }
            }
            @{
                windows_build = [int]$os.BuildNumber; windows_edition = [int]$os.OperatingSystemSKU; windows_revision = $windowsRevision
                refs_version = $version; cluster_bytes = $volume.AllocationUnitSize; sector_bytes = $sector; target_format = $format
            }
        }
        [pscustomobject]@{
            filesystem = if ($volume) { "$($volume.FileSystem)" } else { $null }; health = if ($volume) { "$($volume.HealthStatus)" } else { $null }
            read_only = $source.read_only
            source = $source
            writable = $writable
            cancelled = @(Get-ChildItem -LiteralPath $work -Recurse -Filter 'cancelled.json' -ErrorAction SilentlyContinue | ForEach-Object { (Get-Content -LiteralPath $_.FullName -Raw) -replace '\s+', ' ' })
            listed = $listed.Trim(); summary = $summary.Trim(); compare_exit = $compare
            boot_default = [string](& bcdedit.exe /enum '{bootmgr}' 2>&1 | Where-Object { $_ -match '^(default|displayorder|timeout)' } | Out-String).Trim()
            runs = @(Get-ChildItem -LiteralPath $work -Directory -ErrorAction SilentlyContinue | ForEach-Object Name)
            postflush_pauses = $pauses
            verified_handoff_stops = @(if ($verifiedRecovery) {
                Get-ChildItem -LiteralPath $work -Recurse -File -Filter '*handoff-*.json' |
                    Where-Object Name -in 'verified-handoff-stop.json', 'durable-handoff-stop.json', 'torn-handoff-injected.json', 'failed-verification-handoff-stop.json' |
                    ForEach-Object { Get-Content -LiteralPath $_.FullName -Raw | ConvertFrom-Json }
            })
            torn_handoff_settlements = @(if ($verifiedRecovery) {
                Get-ChildItem -LiteralPath $work -Recurse -File -Filter 'torn-handoff-settled.json' |
                    ForEach-Object { Get-Content -LiteralPath $_.FullName -Raw | ConvertFrom-Json }
            })
            durable_handoff_rollback_refusals = @(if ($verifiedRecovery) {
                Get-ChildItem -LiteralPath $work -Recurse -File -Filter 'durable-handoff-rollback-refused.json' |
                    ForEach-Object { Get-Content -LiteralPath $_.FullName -Raw | ConvertFrom-Json }
            })
            terminal_results = @(Get-ChildItem -LiteralPath $work -Recurse -File -Filter 'conversion-terminal-result.json' |
                ForEach-Object {
                    $receipt = Get-Content -LiteralPath $_.FullName -Raw | ConvertFrom-Json
                    $selectedSha = if ($receipt.selected.selected_sha256.Count -eq 32) {
                        [BitConverter]::ToString([byte[]]$receipt.selected.selected_sha256).Replace('-', '').ToLowerInvariant()
                    }
                    @{
                        kind = $receipt.kind
                        source = $receipt.source
                        replay_closed = $receipt.selected.replay_closed
                        native_bytes_written = $receipt.native_bytes_written
                        selected_sha256 = $selectedSha
                        readonly_native_metadata_objects = $receipt.readonly_native_metadata_objects
                        retained_map_bindings = $receipt.retained_map_bindings
                        verification_policy = $receipt.verification_policy
                        readonly_streams_hashed = $receipt.readonly_streams_hashed
                        readonly_streams_without_content_baseline = $receipt.readonly_streams_without_content_baseline
                        actual_native_and_maps_before_writable = $receipt.actual_native_and_maps_before_writable
                        partition_attributes_restored = $receipt.restoration.original_attributes_name_type_restored
                        original_boot_selection_verified = $receipt.restoration.boot.native_original_selection_readback_verified
                        unrelated_boot_entries_preserved = $receipt.restoration.boot.unrelated_bcd_objects_and_fields_preserved
                    }
                })
            target_profile = $targetProfile
            control_boot = if ($nonce -or $verifiedRecovery) {
                $c = Get-Volume -DriveLetter C
                @{ filesystem = [string]$c.FileSystem; boot_utc = $os.LastBootUpTime.ToUniversalTime().ToString('o')
                    windows_build = [int]$os.BuildNumber; windows_edition = [int]$os.OperatingSystemSKU; windows_revision = $windowsRevision }
            }
        }
    }
    $verdict.after = $after
    if (($PostFlushRecovery -or $VerifiedRecovery) -and
        !(Test-RestartPowerCut $verdict.interrupt.cut_utc $verdict.interrupt.observed_vm_off $made.control_boot_utc $after.control_boot.boot_utc)) {
        throw "The recorded VM power cut or new Windows boot could not be verified at $($verdict.interrupt.point)"
    }
    Say "P: is $($after.filesystem), $($after.health), read-only: $($after.read_only), takes a write: $($after.writable)"
    Say "boot manager: $($after.boot_default -replace '\s+', ' ')"
    foreach ($record in $after.cancelled) { Say "cancelled.json: $($record.Substring(0, [Math]::Min(600, $record.Length)))" }
    Say "compare: $($after.summary)"
    foreach ($leaf in 'stdout.log', 'stderr.log', 'exit.txt', 'manifest-report.json') {
        try { Copy-Item -FromSession $session -LiteralPath "$guestRoot\$leaf" -Destination $records -Force -ErrorAction Stop } catch { }
    }
    if ($VerifiedRecovery -or $PostFlushRecovery) {
        foreach ($leaf in 'manifest-before.jsonl', 'manifest-after.jsonl') {
            Copy-Item -FromSession $session -LiteralPath "$guestRoot\$leaf" -Destination $records -ErrorAction Stop
        }
    }
    # The run's small records, and what WinPE wrote beside them.
    try { Save-RestartRecords } catch {
        $verdict.restart_record_error = $_.Exception.Message
        if ($VerifiedRecovery -or $PostFlushRecovery) { throw }
        Say "Could not collect restart records: $($verdict.restart_record_error)"
    }
    if (($VerifiedRecovery -or $PostFlushRecovery) -and !$verdict['restart_records']) { throw 'The interrupted restart produced no archived recovery records' }
    if ($ExpectWindowsBitLockerRefusal) {
        $verdict.windows_bitlocker_after = Invoke-Command -Session $session -ScriptBlock {
            $state = Get-BitLockerVolume -MountPoint 'C:'
            [pscustomobject]@{ volume = [string]$state.VolumeStatus; protection = [string]$state.ProtectionStatus }
        }
    }
    if ($PostFlushRecovery) {
        $pauses = @($after.postflush_pauses)
        if ($pauses.Count -ne 1) { throw "Expected exactly one nonce-bound WinPE pause receipt, found $($pauses.Count)" }
        $pause = $pauses[0]; $receipt = $pause.receipt; $actual = $receipt.actual_postflush
        $source = $actual.source.storage.identity
        if ($pause.released -or $receipt.kind -cne 'offline-prepared-controlled-postflush-ready-v1' -or
            $actual.kind -cne 'offline-prepared-actual-nondiscovery-postflush-v1' -or
            $actual.native_bytes_written -le 0 -or $actual.delayed_discovery_bytes -ne 4096 -or
            $actual.flush_and_pending_readback_succeeded -ne $true -or $actual.native_writer_revalidation_succeeded -ne $true -or
            $actual.discovery_write_not_requested -ne $true -or $source.partition_offset -ne $made.offset -or $source.partition_bytes -ne $made.size) {
            throw 'WinPE pause receipt does not prove a cut after verified data writes and before the discovery write'
        }
        $verdict.interrupt.held = $true
        $verdict.interrupt.postflush = [ordered]@{
            native_bytes_written = $actual.native_bytes_written
            delayed_discovery_bytes = $actual.delayed_discovery_bytes
            flush_and_pending_readback_succeeded = $actual.flush_and_pending_readback_succeeded
            native_writer_revalidation_succeeded = $actual.native_writer_revalidation_succeeded
            discovery_write_not_requested = $actual.discovery_write_not_requested
            released = $pause.released
        }
    }
    if ($VerifiedRecovery) {
        $receipts = @($after.verified_handoff_stops)
        if ($receipts.Count -ne 1) { throw "Expected one WinPE handoff receipt, found $($receipts.Count)" }
        $receipt = $receipts[0]
        if ($afterHandoff) {
            if (!(Test-RestartSourceIdentity $made.source $receipt.source) -or
                !(Test-DurableRestartRollbackRefusal $receipt $after.durable_handoff_rollback_refusals) -or
                !(Test-DurableRestartTerminal $receipt $after.terminal_results $verdict.verify)) {
                throw 'WinPE records do not prove recovery after a durable handoff without replay'
            }
        } elseif ($tornHandoff) {
            $settlements = @($after.torn_handoff_settlements)
            if ($settlements.Count -ne 1 -or !(Test-RestartSourceIdentity $made.source $settlements[0].source) -or
                !(Test-TornRestartTerminal $receipt $settlements[0] $after.terminal_results $verdict.verify)) {
                throw 'WinPE records do not prove recovery from the expected torn handoff marker'
            }
            $verdict.interrupt.torn_handoff_settlement = $settlements[0]
        } elseif ($failedVerification) {
            if (!(Test-RestartSourceIdentity $made.source $receipt.source) -or
                !(Test-FailedVerificationRollback $receipt $after.terminal_results $verdict.verify)) {
                throw 'WinPE records do not prove rollback after an interrupted final verification'
            }
        } else {
            if ($receipt.kind -cne 'offline-prepared-readonly-verification-stop-v1' -or
                $receipt.partition_offset -ne $made.offset -or $receipt.partition_bytes -ne $made.size -or
                !(Test-RestartSourceIdentity $made.source $receipt.source) -or
                $receipt.selected_sha256 -cnotmatch '^[0-9a-f]{64}$' -or
                $receipt.expected_restored_selected_sha256 -cnotmatch '^[0-9a-f]{64}$' -or $receipt.native_objects_verified -le 0 -or
                $receipt.read_only_verification_completed -ne $true -or $receipt.handoff_write_started -ne $false) {
                throw 'WinPE receipt does not prove an interruption after read-only verification and before handoff'
            }
            if (!(Test-VerifiedRestartTerminal $receipt $after.terminal_results $VerifiedRecovery $verdict.verify)) {
                throw 'WinPE terminal receipt does not prove the requested recovery from the verified interruption'
            }
        }
        $verdict.interrupt.held = $true
        $verdict.interrupt.verified_handoff = $receipt
    }
    $verdict.outcome = if ($ExpectScratchRefusal) {
            if ($verdict.scratch_refusal -and $after.filesystem -eq 'NTFS' -and $after.compare_exit -eq 0 -and $after.writable -and $after.boot_default -match 'default\s+\{current\}' -and -not $after.runs) { 'refused-source-unchanged' }
            else { 'scratch-refusal-incomplete' }
        }
        elseif ($ExpectWindowsBitLockerRefusal) {
            if ($verdict.windows_bitlocker_refusal -and $after.filesystem -eq 'NTFS' -and $after.compare_exit -eq 0 -and
                $after.writable -and $after.read_only -eq $false -and $after.boot_default -match 'default\s+\{current\}' -and
                -not $after.runs -and $verdict.windows_bitlocker_after.protection -eq 'On') {
                'refused-windows-bitlocker-source-unchanged'
            } else { 'windows-bitlocker-refusal-incomplete' }
        }
        elseif ($effectiveLabFailAt -and -not $VerifiedRecovery) {
            if ($after.filesystem -eq 'NTFS' -and $after.compare_exit -eq 0 -and $after.read_only -eq $false -and $after.writable -and $after.boot_default -match 'default\s+\{current\}') { 'cancelled-volume-as-before' }
            else { 'cancel-incomplete' }
        }
        elseif ($PostFlushRecovery -or $VerifiedRecovery) {
            $direction = if ($afterHandoff -or $tornHandoff) { 'resume' }
                elseif ($failedVerification) { 'rollback' }
                elseif ($VerifiedRecovery) { $VerifiedRecovery }
                else { $PostFlushRecovery }
            $expectedFs = if ($direction -eq 'resume') { 'ReFS' } else { 'NTFS' }
            if ($after.filesystem -eq $expectedFs -and $after.health -eq 'Healthy' -and $after.compare_exit -eq 0 -and
                $after.writable -and $after.boot_default -match 'default\s+\{current\}') {
                $verdict.recover_mode = $direction
                if ($direction -eq 'resume') { 'resumed' } else { 'rolled-back' }
            } elseif ($VerifiedRecovery) { 'verification-recovery-incomplete' }
            else { 'postflush-recovery-incomplete' }
        }
        elseif ($after.filesystem -ne 'ReFS') { "returned-with-$($after.filesystem)" }
        elseif ($after.compare_exit -ne 0) { 'converted-but-listing-differs' }
        else { 'converted' }
    $verdict.manifest = @{ result = if ($after.compare_exit -eq 0) { 'identical' } else { 'differs' }; exact = $exact }
}
catch {
    $verdict.error = "$($_.Exception.Message)"
    Say "ERROR: $($verdict.error)"
    if ($session) {
        foreach ($leaf in 'stdout.log', 'stderr.log', 'exit.txt') { try { Copy-Item -FromSession $session -LiteralPath "$guestRoot\$leaf" -Destination $records -Force -ErrorAction Stop } catch { } }
        try {
            Invoke-Command -Session $session -ErrorAction Stop -ScriptBlock {
                $partition = Get-Partition -DriveLetter P -ErrorAction SilentlyContinue
                "P: after the failure: " + $(if ($partition) { "read-only $($partition.IsReadOnly), offline $($partition.IsOffline), GPT attributes 0x$('{0:x}' -f $partition.GptAttributes)" } else { 'no partition at P:' })
            } | ForEach-Object { Say "$_" }
        } catch { }
        if (!$verdict['restart_records']) {
            try { Save-RestartRecords } catch {
                $verdict.restart_record_error = $_.Exception.Message
                Say "Could not collect restart records: $($verdict.restart_record_error)"
            }
        }
        try {
            $ledger = Invoke-Command -Session $session -ArgumentList $guestRoot, $work -ErrorAction Stop -ScriptBlock {
                param($root, $work)
                $prefix = (Get-Item -LiteralPath $work -ErrorAction Stop).FullName.TrimEnd('\') + '\'
                $ledgers = @(Get-ChildItem -LiteralPath $work -Recurse -File -Filter 'native-events.jsonl' -ErrorAction Stop)
                if (!$ledgers.Count) { return }
                Add-Type -AssemblyName System.IO.Compression, System.IO.Compression.FileSystem
                $path = Join-Path $root 'native-failure-ledgers.zip'
                $archive = [IO.Compression.ZipFile]::Open($path, [IO.Compression.ZipArchiveMode]::Create)
                try {
                    foreach ($file in $ledgers) {
                        if (!$file.FullName.StartsWith($prefix, [StringComparison]::OrdinalIgnoreCase)) {
                            throw 'A diagnostic ledger is outside the fixture working directory'
                        }
                        $entry = $file.FullName.Substring($prefix.Length).Replace('\', '/')
                        $null = [IO.Compression.ZipFileExtensions]::CreateEntryFromFile($archive, $file.FullName, $entry)
                    }
                } finally { $archive.Dispose() }
                [pscustomobject]@{ path = $path; count = $ledgers.Count; bytes = (Get-Item -LiteralPath $path).Length
                    sha256 = (Get-FileHash -LiteralPath $path).Hash.ToLowerInvariant() }
            }
            if ($ledger) {
                if ((Get-Volume -FilePath $records).SizeRemaining -lt $ledger.bytes) {
                    throw 'Insufficient host storage for the compressed diagnostic ledgers'
                }
                $destination = Join-Path $records 'native-failure-ledgers.zip'
                Copy-Item -FromSession $session -LiteralPath $ledger.path -Destination $destination -ErrorAction Stop
                if ((Get-FileHash -LiteralPath $destination).Hash.ToLowerInvariant() -cne $ledger.sha256) {
                    throw 'The copied diagnostic ledgers differ from the guest archive'
                }
                $verdict.native_failure_ledgers = @{ count = $ledger.count; sha256 = $ledger.sha256; bytes = $ledger.bytes; file = 'native-failure-ledgers.zip' }
            }
        } catch {
            $verdict.native_failure_ledger_error = $_.Exception.Message
            Say "Could not collect native diagnostic ledgers: $($verdict.native_failure_ledger_error)"
        }
    }
}
finally {
    if ($session) { Remove-PSSession $session -ErrorAction SilentlyContinue }
    # The working disk stays attached: the caller turns the VM off and
    # restores its checkpoint, and removes the file then.
    $verdict.cleanup_outcome = 'working storage retained by harness'
    Save-Verdict
    Say "outcome: $($verdict.outcome). Records: $records"
}
