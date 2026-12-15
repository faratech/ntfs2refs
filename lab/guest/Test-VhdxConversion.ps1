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
    [ValidateSet(4096,65536)][int]$TargetCluster = 4096,
    [ValidateRange(1024,1048576)][int]$PartitionMiB = 2048,
    [ValidateSet('fast','thorough')][string]$Verify = 'fast',
    [switch]$Siblings,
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
if (!(Test-Path -LiteralPath $converter) -or !(Test-Path -LiteralPath $manifest)) { throw 'Missing converter or manifest tool' }
foreach ($dir in @($Records, $ImageDirectory, $OutputDirectory) | Select-Object -Unique) {
    if ($dir -notmatch '^[A-Za-z]:\\[A-Za-z0-9_\\ -]+$' -or (Test-Path -LiteralPath $dir)) { throw "Expected a new local test directory at $dir" }
    $null = New-Item -ItemType Directory -Path $dir -ErrorAction Stop
}
$source = Join-Path $ImageDirectory 'original.vhdx'
$output = Join-Path $OutputDirectory 'converted.vhdx'
$before = Join-Path $Records 'before.jsonl'
$after = Join-Path $Records 'after.jsonl'

function Invoke-TestProgram([string]$Executable, [string[]]$Arguments, [string]$Name, [switch]$Refuse) {
    $stdout = Join-Path $Records "$Name.out"
    $stderr = Join-Path $Records "$Name.err"
    $quoted = foreach ($arg in $Arguments) {
        if ($arg.Contains('"')) { throw "Invalid test argument" }
        '"' + ($arg -replace '(\\+)$','$1$1') + '"'
    }
    $process = Start-Process -WindowStyle Hidden -FilePath $Executable -ArgumentList ($quoted -join ' ') -RedirectStandardOutput $stdout -RedirectStandardError $stderr -PassThru -Wait
    if (($process.ExitCode -eq 0) -eq [bool]$Refuse) {
        Get-Content -LiteralPath $stdout -Tail 8
        Get-Content -LiteralPath $stderr -Tail 8
        throw "$Name exited $($process.ExitCode), refusal expected $Refuse"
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
$scriptPath = Join-Path $Records 'new-disk.txt'
"create vdisk file=""$source"" maximum=$max type=$Allocation" | Set-Content -LiteralPath $scriptPath -Encoding Ascii
& diskpart.exe /s $scriptPath | Out-File -LiteralPath (Join-Path $Records 'diskpart.out')
if ($LASTEXITCODE -or !(Test-Path -LiteralPath $source)) { throw 'No new test image' }
$null = Mount-DiskImage -ImagePath $source -NoDriveLetter -Access ReadWrite
try {
    $disk = Get-ImageDisk $source
    if ($disk.PartitionStyle -ne 'RAW' -or $disk.Size -ne ($max * 1MB)) { throw 'Expected a new empty VHDX' }
    $disk | Initialize-Disk -PartitionStyle $Style
    $disk = Get-ImageDisk $source
    $partition = $disk | New-Partition -Size ($PartitionMiB * 1MB) -AssignDriveLetter
    $number = $partition.PartitionNumber
    $volume = $partition | Format-Volume -FileSystem NTFS -NewFileSystemLabel 'N2R_IMAGE' -Force -Confirm:$false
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
        for ($i = 0; $i -lt 48; $i++) { $large.Write($data, 0, 1MB) }
        $large.Flush($true)
    } finally { $large.Dispose() }
    if ($Siblings) {
        $sibling = $disk | New-Partition -Size 128MB -AssignDriveLetter | Format-Volume -FileSystem NTFS -NewFileSystemLabel 'N2R_SIBLING' -Force -Confirm:$false
        [IO.File]::WriteAllText("$($sibling.DriveLetter):\marker.txt", 'untouched')
    }
    $serial = (Get-CimInstance Win32_LogicalDisk -Filter "DeviceID='$($volume.DriveLetter):'").VolumeSerialNumber -replace '^(.{4})(.{4})$', '$1-$2'
    if ($serial -notmatch '^[A-Fa-f0-9]{4}-[A-Fa-f0-9]{4}$') { throw 'No volume serial' }
    Invoke-TestProgram $manifest @('capture','--root',$root,'--output',$before) 'before'
    $base = @('vhdx','--input',$source,'--partition',"$number",'--output',$output,'--scratch-directory',$Records,'--target-cluster-bytes',"$TargetCluster",'--progress','text')
    if ($Refusals) { Invoke-TestProgram $converter ($base + '--check') 'attached' -Refuse }
} finally { Dismount-DiskImage -ImagePath $source | Out-Null }
$original = (Get-FileHash -LiteralPath $source).Hash
$fixture = [ordered]@{arguments=$base; partition=$number; serial=$serial; input=$source; output=$output; sha256=$original; type=$Allocation; style=$Style; sectors=$disk.LogicalSectorSize; physical=$disk.PhysicalSectorSize; capacity=$disk.Size}
$fixture | ConvertTo-Json | Set-Content -LiteralPath (Join-Path $Records 'image.json') -Encoding UTF8
if ($PrepareOnly) { $fixture | ConvertTo-Json -Compress; return }
function Confirm-Input([switch]$Published) {
    if ((Get-DiskImage -ImagePath $source).Attached -or (Get-FileHash -LiteralPath $source).Hash -ne $original) { throw 'Input changed or remains attached' }
    if ((Test-Path -LiteralPath $output) -ne [bool]$Published) { throw 'Incorrect output publication' }
    foreach ($dir in @($Records,$OutputDirectory)) {
        if (Get-ChildItem -LiteralPath $dir -Filter '*.partial.vhdx') { throw "Private temporary file left in $dir" }
    }
}
if ($Refusals) {
    Invoke-TestProgram $converter @('vhdx','--input',$source,'--partition',"$number",'--output',$source,'--check') 'same-path' -Refuse
    Invoke-TestProgram $converter ($base + @('--check','--volume-serial','0000-0000')) 'wrong-serial' -Refuse
    Confirm-Input
}
if ($Check) {
    Invoke-TestProgram $converter ($base + '--check') 'check'
    Confirm-Input
}
$confirmed = $base + @('--yes','--volume-serial',$serial)
if ($Diagnose) {
    Invoke-TestProgram $converter ($confirmed + '--diagnose') 'diagnose'
    Confirm-Input
}
$convert = $confirmed + @('--verify',$Verify)
if ($CompareListing) { $convert += '--compare-listing' }
if ($RecheckEverything) { $convert += '--recheck-everything' }
Invoke-TestProgram $converter $convert 'convert'
Confirm-Input -Published
if ((Get-DiskImage -ImagePath $output).Attached) { throw 'Output remains attached' }
$null = Mount-DiskImage -ImagePath $output -Access ReadOnly -NoDriveLetter
try {
    $converted = Get-ImageDisk $output
    if ($converted.Size -ne $fixture.capacity -or $converted.LogicalSectorSize -ne $fixture.sectors -or $converted.PhysicalSectorSize -ne $fixture.physical -or $converted.PartitionStyle -ne $Style) { throw 'Changed virtual geometry' }
    $result = Get-ImageRoot $converted $number
    if ($result.FileSystemType -ne 'ReFS' -or $result.AllocationUnitSize -ne $TargetCluster) { throw 'Incorrect ReFS target' }
    Invoke-TestProgram $manifest @('capture','--root',$result.Path,'--output',$after) 'after'
} finally { Dismount-DiskImage -ImagePath $output | Out-Null }
Invoke-TestProgram $manifest @('compare','--before',$before,'--after',$after,'--report',(Join-Path $Records 'report.json'),'--short-names-dropped') 'comparison'
if ($Refusals) {
    $saved = (Get-FileHash -LiteralPath $output).Hash
    Invoke-TestProgram $converter $convert 'existing' -Refuse
    if ((Get-FileHash -LiteralPath $output).Hash -ne $saved) { throw 'Existing output changed' }
}
Confirm-Input -Published
"Independent output listing identical, original $original unchanged"
