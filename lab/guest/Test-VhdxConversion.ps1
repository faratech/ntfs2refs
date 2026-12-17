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
    [switch]$SparseHostFile,
    [switch]$Check,
    [switch]$Diagnose,
    [switch]$CompareListing,
    [switch]$RecheckEverything,
    [switch]$Refusals,
    [switch]$PrepareOnly
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
$converter = Join-Path $Tools 'ntfs2refs.exe'
$manifest = Join-Path $Tools 'lab-volume-manifest.exe'
if ($PartitionMiB -lt 1024 -or $PayloadMiB -lt 1 -or $FileCount -lt 0 -or $SourceCluster -lt $SectorBytes) { throw 'Inconsistent test geometry or content size' }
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

function Invoke-TestProgram([string]$Executable, [string[]]$Arguments, [string]$Name, [string]$Refusal) {
    $stdout = Join-Path $Records "$Name.out"
    $stderr = Join-Path $Records "$Name.err"
    $quoted = foreach ($arg in $Arguments) {
        if ($arg.Contains('"')) { throw "Invalid test argument" }
        '"' + ($arg -replace '(\\+)$','$1$1') + '"'
    }
    $process = Start-Process -WindowStyle Hidden -FilePath $Executable -ArgumentList ($quoted -join ' ') -RedirectStandardOutput $stdout -RedirectStandardError $stderr -PassThru -Wait
    if (($process.ExitCode -eq 0) -eq [bool]$Refusal -or
        ($Refusal -and !(Select-String -LiteralPath $stderr -Pattern $Refusal -Quiet))) {
        Get-Content -LiteralPath $stdout -Tail 8
        Get-Content -LiteralPath $stderr -Tail 8
        throw "$Name exited $($process.ExitCode), expected $(if ($Refusal) { $Refusal } else { 'success' })"
    }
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
        [IO.File]::WriteAllText("$($sibling.DriveLetter):\marker.txt", 'untouched')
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
} finally { Dismount-DiskImage -ImagePath $source | Out-Null }
if ((Get-FileHash -LiteralPath $source).Hash -ne $original) { throw 'The baseline read changed the original' }
$fixture = [ordered]@{arguments=$base; partition=$number; serial=$serial; input=$source; output=$output; sha256=$original; type=$Allocation; style=$Style; sectors=$disk.LogicalSectorSize; physical=$disk.PhysicalSectorSize; capacity=$disk.Size}
$fixture | ConvertTo-Json | Set-Content -LiteralPath (Join-Path $Records 'image.json') -Encoding UTF8
if ($PrepareOnly) { $fixture | ConvertTo-Json -Compress; return }
function Confirm-Input([switch]$Published) {
    if ((Get-DiskImage -ImagePath $source).Attached -or (Get-FileHash -LiteralPath $source).Hash -ne $original) { throw 'Input changed or remains attached' }
    if ((Test-Path -LiteralPath $output) -ne [bool]$Published) { throw 'Incorrect output publication' }
    foreach ($dir in @($Records,$OutputDirectory,$ImageDirectory) | Select-Object -Unique) {
        if (Get-ChildItem -LiteralPath $dir -Filter '*.partial.vhdx') { throw "Private temporary file left in $dir" }
    }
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
$convert = $confirmed
if ($CompareListing) { $convert += '--compare-listing' }
Invoke-TestProgram $converter $convert 'convert'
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
} finally { Dismount-DiskImage -ImagePath $output | Out-Null }
Invoke-TestProgram $manifest @('compare','--before',$before,'--after',$after,'--report',(Join-Path $Records 'report.json'),'--short-names-dropped') 'comparison'
if ($Refusals) {
    $saved = (Get-FileHash -LiteralPath $output).Hash
    Invoke-TestProgram $converter $convert 'existing' -Refusal 'VHDX output already exists'
    if ((Get-FileHash -LiteralPath $output).Hash -ne $saved) { throw 'Existing output changed' }
}
Confirm-Input -Published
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
