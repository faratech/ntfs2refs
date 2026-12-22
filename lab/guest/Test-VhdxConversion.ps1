# Run elevated in the disposable control OS. No physical device is accepted.
# Each invocation creates its own host directory and image, and preserves logs.
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$Tools,
    [Parameter(Mandatory)][string]$Records,
    [Parameter(Mandatory)][string]$ImageDirectory,
    [string]$OutputDirectory = $ImageDirectory,
    [ValidateSet('expandable','fixed')][string]$Allocation = 'expandable',
    [ValidateSet('GPT','MBR')][string]$Style = 'GPT',
    [string]$BlankTemplate,
    [ValidateSet(512,4096)][int]$SectorBytes = 512,
    [int]$SourceCluster = 4096,
    [ValidateSet(4096,65536)][int]$TargetCluster = 4096,
    [int64]$PartitionMiB = 2048,
    [int]$PayloadMiB = 48,
    [int]$FileCount = 0,
    [ValidateSet('fast','thorough')][string]$Verify = 'fast',
    [switch]$Siblings,
    [switch]$LogicalDrives,
    [switch]$SparseHostFile,
    [switch]$Check,
    [switch]$Diagnose,
    [switch]$CompareListing,
    [switch]$RecheckEverything,
    [switch]$Refusals,
    [switch]$ListingMismatch,
    [switch]$HoldTemporary,
    # Convert the partition where a user's disk has it: on an attached copy of
    # the image, with --drive instead of the vhdx command.
    [switch]$Attached,
    [switch]$PrepareOnly
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
$converter = Join-Path $Tools 'ntfs2refs.exe'
$manifest = Join-Path $Tools 'lab-volume-manifest.exe'
if ($PartitionMiB -lt 1024 -or $PayloadMiB -lt 1 -or $FileCount -lt 0 -or $SourceCluster -lt $SectorBytes) { throw 'Inconsistent test geometry or content size' }
if ($LogicalDrives -and $Style -ne 'MBR') { throw '-LogicalDrives needs -Style MBR' }
if ($HoldTemporary -and ($Verify -ne 'fast' -or $RecheckEverything -or $PartitionMiB % 64)) {
    throw '-HoldTemporary needs the direct export, which takes fast verification and a partition of whole 64 MiB units'
}
if ($Attached -and ($Refusals -or $Check -or $Diagnose -or $ListingMismatch -or $HoldTemporary -or $RecheckEverything)) { throw '-Attached converts with --drive and has none of the checks of a vhdx job' }
if ($SectorBytes -eq 4096 -and !$BlankTemplate) { throw 'Use a new, detached 4Kn VHDX as -BlankTemplate' }
if (!(Test-Path -LiteralPath $converter) -or !(Test-Path -LiteralPath $manifest)) { throw 'Missing converter or manifest tool' }
foreach ($dir in @($Records, $ImageDirectory, $OutputDirectory) | Select-Object -Unique) {
    if ($dir -notmatch '^[A-Za-z]:\\[A-Za-z0-9_\\ -]+$' -or (Test-Path -LiteralPath $dir)) { throw "Expected a new local test directory at $dir" }
    $null = New-Item -ItemType Directory -Path $dir -ErrorAction Stop
}
$source = Join-Path $ImageDirectory 'original.vhdx'
$output = Join-Path $OutputDirectory 'converted.vhdx'
$before = Join-Path $Records 'before.jsonl'
$after = Join-Path $Records 'after.jsonl'
# The volumes this test makes beside the source, each with a marker file.
$others = @()
# The job's working child while this process has it open, and its path.
$hold = @{file=$null; path=$null}

# -During is called with the process and its output file while it runs. What
# goes wrong there is reported once the process has ended by itself.
function Invoke-TestProgram([string]$Executable, [string[]]$Arguments, [string]$Name, [string]$Refusal, [int]$ExitCode, [scriptblock]$During) {
    $stdout = Join-Path $Records "$Name.out"
    $stderr = Join-Path $Records "$Name.err"
    $quoted = foreach ($arg in $Arguments) {
        if ($arg.Contains('"')) { throw "Invalid test argument" }
        '"' + ($arg -replace '(\\+)$','$1$1') + '"'
    }
    $process = Start-Process -WindowStyle Hidden -FilePath $Executable -ArgumentList ($quoted -join ' ') -RedirectStandardOutput $stdout -RedirectStandardError $stderr -PassThru -Wait:(!$During)
    $failure = $null
    if ($During) {
        # Windows PowerShell has the exit code only if it kept the handle.
        $null = $process.Handle
        try { & $During $process $stdout } catch { $failure = $_ }
        $process.WaitForExit()
    }
    if (($process.ExitCode -eq 0) -eq [bool]$Refusal -or
        ($Refusal -and !(Select-String -LiteralPath $stderr -Pattern $Refusal -Quiet))) {
        Get-Content -LiteralPath $stdout -Tail 8
        Get-Content -LiteralPath $stderr -Tail 8
        throw "$Name exited $($process.ExitCode), expected $(if ($Refusal) { $Refusal } else { 'success' })"
    }
    if ($PSBoundParameters.ContainsKey('ExitCode') -and $process.ExitCode -ne $ExitCode) { throw "$Name exited $($process.ExitCode), expected $ExitCode" }
    if ($failure) { throw $failure }
    "$Name exited $($process.ExitCode)"
}
function Get-ImageDisk([string]$Path) {
    $disk = @(Get-DiskImage -ImagePath $Path | Get-Disk)
    if ($disk.Count -ne 1 -or $disk[0].IsBoot -or $disk[0].IsSystem -or $disk[0].BusType -ne 'File Backed Virtual') {
        throw "Expected only the private file-backed disk at $Path"
    }
    $disk[0]
}
function Get-ImageRoot($Disk, $Number) {
    $limit = (Get-Date).AddSeconds(30)
    do {
        $volume = $Disk | Get-Partition -PartitionNumber $Number | Get-Volume -ErrorAction SilentlyContinue
        if ($volume -and $volume.Path -and $volume.FileSystemType -in 'NTFS','ReFS') { return $volume }
        Start-Sleep -Milliseconds 200
    } while ((Get-Date) -lt $limit)
    throw "Volume $Number not ready"
}
function Add-Marker($Volume, [int]$Number, [string]$Text) {
    [IO.File]::WriteAllText("$($Volume.Path)marker.txt", $Text)
    $Volume | Write-VolumeCache
    @{number=$Number; label=$Volume.FileSystemLabel; text=$Text}
}
# Every partition but the source as Windows lists it, and the marker of each
# volume this test made. An extended partition can be listed too. It has no
# volume. Returns the list as text, to compare two images by.
function Read-OtherPartitions($Disk, [int]$Except, [string]$Name) {
    $listed = @($Disk | Get-Partition | Where-Object { $_.PartitionNumber -ne $Except } | Sort-Object Offset, PartitionNumber | ForEach-Object {
        [ordered]@{number=[int]$_.PartitionNumber; offset=[long]$_.Offset; bytes=[long]$_.Size
            type=$(if ($Disk.PartitionStyle -eq 'MBR') { [int]$_.MbrType } else { [string]$_.GptType })}
    })
    $text = ConvertTo-Json -InputObject $listed -Compress
    $text | Set-Content -LiteralPath (Join-Path $Records "$Name.json") -Encoding UTF8
    if ($listed.Count -lt $others.Count) { throw "$Name lists fewer partitions than were made. $text" }
    foreach ($made in $others) {
        $volume = Get-ImageRoot $Disk $made.number
        if ($volume.FileSystemType -ne 'NTFS' -or $volume.FileSystemLabel -cne $made.label) {
            throw "$Name has $($volume.FileSystemType) '$($volume.FileSystemLabel)' on partition $($made.number), expected NTFS '$($made.label)'"
        }
        $read = [IO.File]::ReadAllText("$($volume.Path)marker.txt")
        if ($read -cne $made.text) { throw "$Name partition $($made.number) has '$read' in marker.txt, expected '$($made.text)'" }
    }
    $text
}
# Make the job's own comparison find a difference: change one digest in the
# listing it took of the original. The job reads that file again at the end
# and does not hold it open. Neither volume is touched.
function Set-WrongDigest($Job, [string]$Log) {
    while (!$Job.HasExited) {
        # The listing is complete before the job makes its private image.
        if (Select-String -LiteralPath $Log -SimpleMatch 'Temporary VHDX ' -Quiet) {
            $listing = @(Get-ChildItem -Path "$Records\vhdx-listing-*\listing-before.jsonl")
            if ($listing.Count -ne 1) { throw "Expected one listing of the original in $Records, found $($listing.Count)" }
            $changed = 0
            $lines = @(foreach ($line in [IO.File]::ReadAllLines($listing[0].FullName)) {
                if ($line.Contains('aligned.bin')) {
                    $record = $line | ConvertFrom-Json
                    if ($record.path -ceq '\aligned.bin') { $line = $line.Replace($record.sha256, '0' * 64); $changed++ }
                }
                $line
            })
            if ($changed -ne 1) { throw "Expected aligned.bin once in $($listing[0].FullName), found it $changed times" }
            [IO.File]::WriteAllText($listing[0].FullName, ($lines -join "`n") + "`n")
            return
        }
        Start-Sleep -Milliseconds 50
    }
    throw 'The job ended before its first listing could be changed'
}
# Read the working child as a scanner does, sharing no deletion. While it is
# attached Windows may refuse that, and the job deletes it as soon as it is
# detached. The read-only mark needs no sharing. It keeps the job from opening
# the file until this process has, and the job tries again for a minute.
function Open-WorkingChild($Job) {
    while (!$Job.HasExited) {
        if (!$hold.path) {
            $child = @(Get-ChildItem -LiteralPath $Records -Filter '*-working.partial.vhdx')
            if ($child.Count -eq 1 -and @(Get-Disk -ErrorAction SilentlyContinue | Where-Object { $_.Location -ieq $child[0].FullName }).Count -eq 1) {
                [IO.File]::SetAttributes($child[0].FullName, [IO.FileAttributes]::ReadOnly)
                $hold.path = $child[0].FullName
            }
        } else {
            try { $hold.file = [IO.File]::Open($hold.path, 'Open', 'Read', 'ReadWrite') } catch [IO.IOException] { }
            if ($hold.file) {
                [IO.File]::SetAttributes($hold.path, [IO.FileAttributes]::Normal)
                return
            }
        }
        Start-Sleep -Milliseconds 50
    }
    throw "The job ended before its working child in $Records could be held. Only a direct export has one."
}

$max = $PartitionMiB + 512
if ($BlankTemplate) {
    if ((Get-DiskImage -ImagePath $BlankTemplate).Attached) { throw 'The blank template must be detached' }
    [IO.File]::Copy($BlankTemplate, $source, $false)
} else {
    $scriptPath = Join-Path $Records 'new-disk.txt'
    "create vdisk file=""$source"" maximum=$max type=$Allocation" | Set-Content -LiteralPath $scriptPath -Encoding Ascii
    & diskpart.exe /s $scriptPath | Out-File -LiteralPath (Join-Path $Records 'diskpart.out')
    if ($LASTEXITCODE -or !(Test-Path -LiteralPath $source)) { throw 'No new test image' }
}
$null = Mount-DiskImage -ImagePath $source -NoDriveLetter -Access ReadWrite
try {
    $disk = Get-ImageDisk $source
    if ($disk.PartitionStyle -ne 'RAW' -or $disk.Size -ne ($max * 1MB) -or $disk.LogicalSectorSize -ne $SectorBytes) { throw 'Expected a new empty VHDX with the requested geometry' }
    $disk | Initialize-Disk -PartitionStyle $Style
    $disk = Get-ImageDisk $source
    $partition = $disk | New-Partition -Size ($PartitionMiB * 1MB) -AssignDriveLetter
    $number = $partition.PartitionNumber
    if ($SourceCluster -lt $disk.PhysicalSectorSize) {
        # As in Invoke-DataVolumeAttempt, use the NTFS formatter for small
        # allocation units on a disk with emulated 512-byte sectors.
        $letter = $partition.DriveLetter
        $bound = Get-Partition -DriveLetter $letter
        if ($bound.DiskNumber -ne $disk.Number -or $bound.PartitionNumber -ne $number -or
            (Get-ImageDisk $source).Number -ne $bound.DiskNumber) { throw 'Lost the private test partition before formatting' }
        $format = & "$env:SystemRoot\System32\format.com" "${letter}:" '/FS:NTFS' "/A:$SourceCluster" '/Q' '/Y' '/V:N2R_IMAGE' 2>&1 | Out-String
        $exit = $LASTEXITCODE
        $format | Set-Content -LiteralPath "$Records\format.out" -Encoding UTF8
        $volume = Get-Volume -DriveLetter $letter
        if ($volume.FileSystem -ne 'NTFS' -or $volume.FileSystemLabel -ne 'N2R_IMAGE') {
            throw "Formatting $source partition $number with $SourceCluster-byte clusters failed (format.com exit $exit). Check format.out or use a native 512-byte blank template."
        }
    } else {
        $volume = $partition | Format-Volume -FileSystem NTFS -AllocationUnitSize $SourceCluster -NewFileSystemLabel 'N2R_IMAGE' -Force -Confirm:$false
    }
    if ($volume.AllocationUnitSize -ne $SourceCluster) { throw 'NTFS cluster size differs' }
    $root = "$($volume.DriveLetter):\"
    if ($root -notmatch '^[A-Z]:\\$' -or (Get-Partition -DriveLetter $volume.DriveLetter).DiskNumber -ne $disk.Number) { throw 'Private NTFS mount missing' }
    $sample = Join-Path $root 'sample.bin'
    $data = New-Object byte[] (1MB + 3)
    (New-Object System.Random 3417).NextBytes($data)
    [IO.File]::WriteAllBytes($sample, $data)
    $null = New-Item -ItemType HardLink -Path (Join-Path $root 'second.bin') -Target $sample
    Set-Content -LiteralPath $sample -Stream 'example' -Value 'alternate stream'
    [IO.File]::WriteAllBytes((Join-Path $root 'empty.bin'), [byte[]]@())
    $large = [IO.File]::Create((Join-Path $root 'aligned.bin'))
    try {
        for ($i = 0; $i -lt $PayloadMiB; $i++) { $large.Write($data, 0, 1MB) }
        $large.Flush($true)
    } finally { $large.Dispose() }
    if ($FileCount) {
        # A script block staged by PowerShell Direct has no script directory.
        $features = Join-Path $(if ($PSScriptRoot) { $PSScriptRoot } else { $Tools }) 'Add-VolumeFeatures.ps1'
        & ([scriptblock]::Create([IO.File]::ReadAllText($features))) -Root $root -Features @('manyfiles') -FileCount $FileCount | Out-File (Join-Path $Records 'features.out')
    }
    if ($Siblings) {
        $sibling = $disk | New-Partition -Size 128MB -AssignDriveLetter | Format-Volume -FileSystem NTFS -NewFileSystemLabel 'N2R_SIBLING' -Force -Confirm:$false
        $others += Add-Marker $sibling (Get-Partition -DriveLetter $sibling.DriveLetter).PartitionNumber 'untouched'
    }
    if ($LogicalDrives) {
        # Two logical drives leave part of the extended partition unused.
        $disk = Get-ImageDisk $source
        $steps = @("select disk $($disk.Number)", 'create partition extended size=320')
        foreach ($drive in @{label='N2R_LOGICAL1'; size=96}, @{label='N2R_LOGICAL2'; size=80}) {
            $steps += "create partition logical size=$($drive.size)", "format fs=ntfs quick label=$($drive.label)"
        }
        $steps | Set-Content -LiteralPath "$Records\new-logical.txt" -Encoding Ascii
        & diskpart.exe /s "$Records\new-logical.txt" | Out-File -LiteralPath "$Records\logical.out"
        if ($LASTEXITCODE) { throw "diskpart exit $LASTEXITCODE while making logical drives on $source. See logical.out" }
        Update-HostStorageCache
        foreach ($label in 'N2R_LOGICAL1', 'N2R_LOGICAL2') {
            $limit = (Get-Date).AddSeconds(30)
            do {
                $made = @(Get-ImageDisk $source | Get-Partition | ForEach-Object {
                    $found = $_ | Get-Volume -ErrorAction SilentlyContinue
                    if ($found -and $found.FileSystemLabel -ceq $label) { @{number=$_.PartitionNumber; volume=$found} }
                })
                if ($made.Count -eq 1) { break }
                Start-Sleep -Milliseconds 200
            } while ((Get-Date) -lt $limit)
            if ($made.Count -ne 1) { throw "Expected one $label on $source, found $($made.Count)" }
            $others += Add-Marker $made[0].volume $made[0].number "logical drive $label"
        }
    }
    $serial = (Get-CimInstance Win32_LogicalDisk -Filter "DeviceID='$($volume.DriveLetter):'").VolumeSerialNumber -replace '^(.{4})(.{4})$', '$1-$2'
    if ($serial -notmatch '^[A-Fa-f0-9]{4}-[A-Fa-f0-9]{4}$') { throw 'No volume serial' }
    $base = @('vhdx','--input',$source,'--partition',"$number",'--output',$output,'--scratch-directory',$Records,'--target-cluster-bytes',"$TargetCluster",'--progress','text')
    if ($Refusals) { Invoke-TestProgram $converter ($base + '--check') 'attached' -Refusal 'VHDX is already attached|holding detached VHDX read-only.*os error 32' }
} finally { Dismount-DiskImage -ImagePath $source | Out-Null }
if ($SparseHostFile) {
    if ((Get-DiskImage -ImagePath $source).Attached) { throw "Still attached before setting the sparse attribute on $source" }
    $hash = (Get-FileHash -LiteralPath $source).Hash
    $said = & fsutil.exe sparse setflag $source 2>&1 | Out-String
    if ($LASTEXITCODE -or !((Get-Item -LiteralPath $source).Attributes -band [IO.FileAttributes]::SparseFile) -or
        (Get-FileHash -LiteralPath $source).Hash -ne $hash) {
        throw "Cannot mark test input $source sparse with its bytes unchanged (fsutil exit $LASTEXITCODE). $said"
    }
}
$original = (Get-FileHash -LiteralPath $source).Hash
# Windows can finish creating IndexerVolumeGuid as setup closes. The
# baseline must describe exactly the detached file passed to the converter.
$null = Mount-DiskImage -ImagePath $source -Access ReadOnly -NoDriveLetter
try {
    $observed = Get-ImageDisk $source
    $baseline = Get-ImageRoot $observed $number
    if ($baseline.FileSystemType -ne 'NTFS' -or $baseline.AllocationUnitSize -ne $SourceCluster -or $baseline.FileSystemLabel -ne 'N2R_IMAGE') {
        throw 'Unexpected filesystem on the detached input'
    }
    Invoke-TestProgram $manifest @('capture','--root',$baseline.Path,'--output',$before) 'before'
    $beside = Read-OtherPartitions $observed $number 'others-before'
} finally { Dismount-DiskImage -ImagePath $source | Out-Null }
if ((Get-FileHash -LiteralPath $source).Hash -ne $original) { throw 'The baseline read changed the original' }
$fixture = [ordered]@{arguments=$base; partition=$number; serial=$serial; input=$source; output=$output; sha256=$original; type=$Allocation; style=$Style; sectors=$disk.LogicalSectorSize; physical=$disk.PhysicalSectorSize; capacity=$disk.Size}
$fixture | ConvertTo-Json | Set-Content -LiteralPath (Join-Path $Records 'image.json') -Encoding UTF8
if ($PrepareOnly) { $fixture | ConvertTo-Json -Compress; return }
function Confirm-Input([switch]$Published) {
    if ((Get-DiskImage -ImagePath $source).Attached -or (Get-FileHash -LiteralPath $source).Hash -ne $original) { throw 'Input changed or remains attached' }
    if ((Test-Path -LiteralPath $output) -ne [bool]$Published) { throw 'Incorrect output publication' }
    # Only a child this test held open may be left, and then it must be.
    $left = @(foreach ($dir in @($Records,$OutputDirectory,$ImageDirectory) | Select-Object -Unique) {
        Get-ChildItem -LiteralPath $dir -Filter '*.partial.vhdx' | ForEach-Object FullName
    }) -join ', '
    if ($left -ine [string]$hold.path) { throw "Expected private temporary files [$($hold.path)], found [$left]" }
}
if ($Refusals) {
    Invoke-TestProgram $converter @('vhdx','--input',$source,'--partition',"$number",'--output',$source,'--check') 'same-path' -Refusal 'VHDX output already exists'
    $otherSerial = if ($serial -eq '0000-0000') { '0000-0001' } else { '0000-0000' }
    Invoke-TestProgram $converter ($base + @('--check','--volume-serial',$otherSerial)) 'wrong-serial' -Refusal 'different from --volume-serial'
    $child = Join-Path $ImageDirectory 'unsupported-child.vhdx'
    $childScript = Join-Path $Records 'new-child.txt'
    "create vdisk file=""$child"" parent=""$source""" | Set-Content -LiteralPath $childScript -Encoding Ascii
    & diskpart.exe /s $childScript | Out-File -LiteralPath (Join-Path $Records 'child.out')
    if ($LASTEXITCODE -or !(Test-Path -LiteralPath $child)) { throw 'Could not create the differencing test image' }
    Invoke-TestProgram $converter @('vhdx','--input',$child,'--partition',"$number",'--output',$output,'--check') 'differencing' -Refusal 'differencing images are unsupported'
    Invoke-TestProgram $converter @('vhdx','--input',$source,'--partition','8000','--output',$output,'--check') 'missing-partition' -Refusal 'selected partition is absent or ambiguous'
    foreach ($logical in @($others | Where-Object { $_.label -like 'N2R_LOGICAL*' })) {
        # A conversion and not a check, which works on a private child anyway.
        $job = $base + @('--yes','--volume-serial',$serial)
        $job[[array]::IndexOf($job, '--partition') + 1] = "$($logical.number)"
        $name = "logical-$($logical.number)"
        Invoke-TestProgram $converter $job $name -Refusal "partition $($logical.number): a logical drive inside an extended partition"
        $staged = @(Select-String -LiteralPath "$Records\$name.out","$Records\$name.err" -SimpleMatch 'VHDX staging','Temporary VHDX')
        if ($staged.Count) { throw "$name made a private image before the refusal. $($staged[0].Line)" }
    }
    Confirm-Input
}
$policy = $base + @('--verify',$Verify)
if ($RecheckEverything) { $policy += '--recheck-everything' }
if ($Check) {
    Invoke-TestProgram $converter ($policy + '--check') 'check'
    Confirm-Input
    # Shrinking rules out the fresh writer. On a non-clone destination
    # the check must include the entire input file once, even in fast mode.
    if ($PartitionMiB % 64) {
        $inputHost = Get-Volume -DriveLetter $ImageDirectory[0]
        $outputHost = Get-Volume -DriveLetter $OutputDirectory[0]
        if ($outputHost.FileSystem -ne 'ReFS' -or $inputHost.UniqueId -ne $outputHost.UniqueId) {
            $size = (Get-Item -LiteralPath $source).Length
            $workHost = Get-Volume -DriveLetter $Records[0]
            $expected = if ($workHost.UniqueId -eq $outputHost.UniqueId) {
                "including $size for the pending image"
            } else {
                "needs $size bytes in addition to the working volume"
            }
            $proof = @(Select-String -LiteralPath "$Records\check.out" -SimpleMatch $expected)
            if ($proof.Count -ne 1) {
                throw "Expected one $size-byte copy allowance for $source partition $number on $OutputDirectory"
            }
        }
    }
}
$confirmed = $policy + @('--yes','--volume-serial',$serial)
if ($Diagnose) {
    Invoke-TestProgram $converter ($confirmed + '--diagnose') 'diagnose'
    Confirm-Input
}
if ($ListingMismatch) {
    Invoke-TestProgram $converter ($confirmed + '--compare-listing') 'mismatch' -Refusal 'The VHDX job did not publish .* because comparing the converted partition' -ExitCode 6 -During ${function:Set-WrongDigest}
    Confirm-Input
    $reports = @(Get-ChildItem -Path "$Records\vhdx-listing-*\listing-report.json")
    $said = @(Select-String -LiteralPath "$Records\mismatch.err" -SimpleMatch 'The VHDX job did not publish')
    if ($reports.Count -ne 1 -or $said.Count -ne 1 -or !$said[0].Line.Contains($reports[0].DirectoryName) -or
        !$said[0].Line.Contains($output) -or !$said[0].Line.Contains($source)) {
        throw 'The withheld job does not name its output, input and listing folder'
    }
    $report = Get-Content -Raw -LiteralPath $reports[0].FullName | ConvertFrom-Json
    # A run that left anything out or made it plain keeps two verdicts there.
    if ($report.PSObject.Properties['listing']) { $report = $report.listing }
    $found = $report.difference_count
    if ($found -ne 1) { throw "Expected the one changed digest as a difference, found $found" }
}
$convert = $confirmed
if ($CompareListing) { $convert += '--compare-listing' }
if ($Attached) {
    [IO.File]::Copy($source, $output, $false)
    $null = Mount-DiskImage -ImagePath $output -NoDriveLetter -Access ReadWrite
    try {
        $own = Get-ImageDisk $output
        $null = Get-ImageRoot $own $number
        if (!($own | Get-Partition -PartitionNumber $number).DriveLetter) { $own | Get-Partition -PartitionNumber $number | Add-PartitionAccessPath -AssignDriveLetter }
        $letter = ($own | Get-Partition -PartitionNumber $number).DriveLetter
        if ([string]$letter -notmatch '^[A-Z]$' -or (Get-Partition -DriveLetter $letter).DiskNumber -ne $own.Number) { throw "No drive letter for partition $number of $output" }
        $convert = @('--drive',"$letter",'--scratch-directory',$Records,'--target-cluster-bytes',"$TargetCluster",'--progress','text',
            '--verify',$Verify,'--short-names','drop','--yes','--volume-serial',$serial)
        if ($CompareListing) { $convert += '--compare-listing' }
        Invoke-TestProgram $converter $convert 'convert'
    } finally { Dismount-DiskImage -ImagePath $output | Out-Null }
} elseif ($HoldTemporary) {
    try { Invoke-TestProgram $converter $convert 'convert' -During ${function:Open-WorkingChild} } finally { if ($hold.file) { $hold.file.Dispose() } }
    $said = @(Select-String -LiteralPath "$Records\convert.err" -SimpleMatch "Warning: the temporary VHDX $($hold.path) could not be deleted and is still there")
    if ($said.Count -ne 1 -or $said[0].Line -notmatch 'os error 32') { throw "Expected one warning that names $($hold.path) and error 32. $($said | ForEach-Object Line)" }
} else {
    Invoke-TestProgram $converter $convert 'convert'
}
Confirm-Input -Published
if ((Get-DiskImage -ImagePath $output).Attached) { throw 'Output remains attached' }
$null = Mount-DiskImage -ImagePath $output -Access ReadOnly -NoDriveLetter
try {
    $converted = Get-ImageDisk $output
    if ($converted.Size -ne $fixture.capacity -or $converted.LogicalSectorSize -ne $fixture.sectors -or $converted.PhysicalSectorSize -ne $fixture.physical -or $converted.PartitionStyle -ne $Style) { throw 'Changed virtual geometry' }
    $result = Get-ImageRoot $converted $number
    if ($result.FileSystemType -ne 'ReFS' -or $result.AllocationUnitSize -ne $TargetCluster) { throw 'Incorrect ReFS target' }
    $targetBytes = ($converted | Get-Partition -PartitionNumber $number).Size
    Invoke-TestProgram $manifest @('capture','--root',$result.Path,'--output',$after) 'after'
    $kept = Read-OtherPartitions $converted $number 'others-after'
    if ($kept -cne $beside) { throw "The partitions beside the source differ. Before $beside, after $kept" }
} finally { Dismount-DiskImage -ImagePath $output | Out-Null }
Invoke-TestProgram $manifest @('compare','--before',$before,'--after',$after,'--report',(Join-Path $Records 'report.json'),'--short-names-dropped') 'comparison'
if ($Refusals) {
    $saved = (Get-FileHash -LiteralPath $output).Hash
    Invoke-TestProgram $converter $convert 'existing' -Refusal 'VHDX output already exists'
    if ((Get-FileHash -LiteralPath $output).Hash -ne $saved) { throw 'Existing output changed' }
}
Confirm-Input -Published
if ($Attached) {
    # The listing's digests and the partitions beside it are what decides.
    # The rest below reads the record a vhdx job keeps of itself.
    if ((Get-Content -Raw -LiteralPath "$Records\report.json" | ConvertFrom-Json).difference_count -ne 0) { throw 'External manifest comparison differs' }
    [ordered]@{outcome='converted'; route='drive'; style=$Style; markers_read_back=$others.Count; converter_sha256=(Get-FileHash -LiteralPath $converter).Hash} |
        ConvertTo-Json | Set-Content -LiteralPath "$Records\verdict.json" -Encoding UTF8
    "Attached copy converted with --drive, listing identical, partitions beside it as before"
    return
}
"Checking the converter's whole-job timing record"
$clock = @(Get-Content -LiteralPath "$Records\convert.err" | Where-Object { $_ -like 'timing-job: *' } | ForEach-Object { $_.Substring(12) | ConvertFrom-Json })
if ($clock.Count -ne 1 -or $clock[0].exit -ne 0 -or $clock[0].route -ne 'vhdx' -or $clock[0].active_seconds -le 0) { throw 'Missing complete VHDX job timing' }
if ($SparseHostFile -and ($clock[0].image_clone_bytes -ne 0 -or
    !((Get-Item -LiteralPath $source).Attributes -band [IO.FileAttributes]::SparseFile))) {
    throw "The sparse test input $source was cloned or lost its sparse attribute"
}
$comparisons = Get-Content -Raw -LiteralPath "$Records\report.json" | ConvertFrom-Json
if ($comparisons.difference_count -ne 0) { throw 'External manifest comparison differs' }
$coverage = @(Select-String -LiteralPath "$Records\convert.err" -Pattern '^capture-selection: ' | ForEach-Object Line)
if ($coverage.Count -ne 1) { throw "Expected one frozen capture selection for $output" }
$selection = @{}
foreach ($field in [regex]::Matches($coverage[0], '([a-z_]+)=(\d+)')) {
    $selection.Add($field.Groups[1].Value, [long]$field.Groups[2].Value)
}
# The anchor and inspection ranges can overlap the allocation bitmap.
# Only the two disjoint parts of the required union must add up exactly.
if ($selection.partition_bytes -ne $targetBytes -or $selection.required_bytes -gt $targetBytes -or
    $selection.allocated_bytes -le 0 -or $selection.required_bytes -lt $selection.allocated_bytes -or
    $selection.required_bytes -lt $selection.anchor_bytes -or $selection.required_bytes -lt $selection.raw_read_coverage_bytes -or
    $selection.required_bytes -gt $selection.allocated_bytes + $selection.anchor_bytes + $selection.raw_read_coverage_bytes -or
    $selection.required_bytes -ne $selection.in_place_bytes + $selection.compare_bytes) {
    throw "Inconsistent capture coverage for $output partition $number ($targetBytes bytes). $($coverage[0])"
}
[ordered]@{
    outcome = 'converted'
    converter_sha256 = (Get-FileHash -LiteralPath $converter).Hash
    listing_tool_sha256 = (Get-FileHash -LiteralPath $manifest).Hash
    verify = $Verify
    host_filesystem = (Get-Volume -FilePath $output).FileSystem
    work_volume = (Get-Volume -FilePath $Records).UniqueId
    compare_listing = [bool]$CompareListing
    recheck_everything = [bool]$RecheckEverything
    input_sha256 = $original
    sparse_host_file = [bool]$SparseHostFile
    markers_read_back = $others.Count
    listing_mismatch_withheld = [bool]$ListingMismatch
    temporary_left_behind = $hold.path
    capture_selection = $selection
    source_cluster_bytes = $SourceCluster
    target_cluster_bytes = $TargetCluster
    sector_bytes = $SectorBytes
    source_bytes = $fixture.capacity
    output_bytes = (Get-Item -LiteralPath $output).Length
    payload_mib = $PayloadMiB
    file_count = $FileCount
    manifest = [ordered]@{result = 'identical'; differences = $comparisons.difference_count; before = $comparisons.before_objects; after = $comparisons.after_objects}
    input_unchanged = $true
    output_detached = $true
    timing = $clock[0]
} | ConvertTo-Json -Depth 4 | Set-Content -LiteralPath "$Records\verdict.json" -Encoding UTF8
"Independent output listing identical, original $original unchanged"
