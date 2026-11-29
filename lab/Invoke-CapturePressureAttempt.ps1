#Requires -Version 7.2
<#
.SYNOPSIS
Temporarily occupies the disposable working volume during target capture.
The source is a separate host-attached 4Kn VHDX. A pass requires an actual
capacity wait, released scratch, an identical listing and successful cleanup.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)][ValidatePattern('^[a-zA-Z0-9.-]+$')][string]$Name,
    [Parameter(Mandatory)][guid]$VmId,
    [Parameter(Mandatory)][string]$CredentialPath,
    [Parameter(Mandatory)][string]$Binary,
    [Parameter(Mandatory)][string]$ManifestBinary,
    [Parameter(Mandatory)][string]$RecordsDirectory,
    [int]$FileCount = 20000,
    [int]$MemoryLimitMiB = 320
)
$ErrorActionPreference = 'Stop'
function Test-ScratchSpaceReturned([string]$samplePath, [long]$before, [long]$low) {
    $taken = $before - $low
    if ($taken -lt 16MB) { return $false }
    $sawPressure = $false
    foreach ($line in [IO.File]::ReadLines($samplePath)) {
        $free = ($line | ConvertFrom-Json).guest_work_volume_free_bytes
        if ($null -eq $free) { continue }
        if ($free -le $low + $taken / 16) { $sawPressure = $true }
        if ($sawPressure -and $free -ge $low + $taken / 2) { return $true }
    }
    return $false
}
$vm = Get-VM -Id $VmId
$cred = Import-Clixml -LiteralPath $CredentialPath
$session = New-PSSession -VMId $vm.Id -Credential $cred
$monitor = $null
try {
    if (Test-Path -LiteralPath (Join-Path $RecordsDirectory $Name)) { throw 'Existing pressure records directory' }
    $scratch = Invoke-Command -Session $session -ArgumentList $Name -ScriptBlock {
        param($name)
        if (Test-Path -LiteralPath (Join-Path 'C:\n2r\datalab' $name)) { throw 'Existing guest pressure records directory' }
        $p = Get-Partition -DriveLetter S
        $v = Get-Volume -Partition $p
        $d = Get-Disk -Number $p.DiskNumber
        if ($v.FileSystemLabel -cne 'N2R_SCRATCH' -or $d.IsBoot -or $d.IsSystem -or $d.Location -notmatch 'LUN (\d+)$') {
            throw 'The working volume must be the disposable lab scratch VHDX'
        }
        @{lun=[int]$Matches[1]; guid=[string]$p.Guid; size=$d.Size}
    }
    $drive = @($vm | Get-VMHardDiskDrive | Where-Object { $_.ControllerType -eq 'SCSI' -and $_.ControllerNumber -eq 0 -and $_.ControllerLocation -eq $scratch.lun })
    if ($drive.Count -ne 1) { throw 'The scratch VHDX attachment cannot be identified' }
    $image = Get-VHD -Path $drive[0].Path
    if ($image.ParentPath -or $image.Size -ne $scratch.size) { throw 'Expected a dedicated standalone scratch image' }
    $sourceBacking = Get-Volume -FilePath (Resolve-Path -LiteralPath $RecordsDirectory).Path
    $workBacking = Get-Volume -FilePath $drive[0].Path
    $additional = [Math]::Max(0L,[long]$image.Size - [long]$image.FileSize)
    # The data attempt creates an 8 GiB partition with 2 GiB of container headroom.
    if ($sourceBacking.SizeRemaining -lt 11GB -or $workBacking.SizeRemaining -lt
        ($additional + 1GB + $(if ($workBacking.UniqueId -eq $sourceBacking.UniqueId) {10GB} else {0}))) {
        throw 'Insufficient independent host backing for the two disposable disks'
    }
    $monitor = Invoke-Command -Session $session -AsJob -ArgumentList $Name,$scratch.guid -ScriptBlock {
        param($name,$guid)
        $ErrorActionPreference = 'Stop'
        $root = Join-Path 'C:\n2r\datalab' $name
        $log = Join-Path $root 'stdout.log'
        $err = Join-Path $root 'stderr.log'
        $deadline = [datetime]::UtcNow.AddMinutes(25)
        do {
            if ((Test-Path -LiteralPath $log) -and (Select-String -LiteralPath $log -SimpleMatch '"phase":"target_capture"' -Quiet)) { break }
            if ([datetime]::UtcNow -ge $deadline -or (Test-Path -LiteralPath (Join-Path $root 'native-terminal.json'))) {
                throw 'The converter did not reach target capture'
            }
            Start-Sleep -Milliseconds 200
        } while ($true)
        if ([guid](Get-Partition -DriveLetter S).Guid -ne [guid]$guid) { throw 'Scratch partition changed' }
        $space = [IO.DriveInfo]::new('S:\')
        $before = $space.AvailableFreeSpace
        $waitPattern = 'Waiting for working storage before accepting '
        $priorWaits = if (Test-Path -LiteralPath $err) {
            @(Select-String -LiteralPath $err -SimpleMatch $waitPattern).Count
        } else { 0 }
        $floor = [long][Math]::Max(384MB,[Math]::Min(768MB,$space.TotalSize / 10))
        if ($before -le $floor + 16MB) { throw 'Insufficient room to vary scratch use safely' }
        $path = Join-Path 'S:\datalab' ("pressure-" + [guid]::NewGuid().ToString('N') + '.tmp')
        $file = [IO.FileStream]::new($path,[IO.FileMode]::CreateNew,[IO.FileAccess]::ReadWrite,[IO.FileShare]::None,65536,[IO.FileOptions]::DeleteOnClose)
        try {
            $take = [long]($before - $floor)
            $file.SetLength($take)
            $file.Flush($true)
            $buffer = [byte[]]::new(4MB)
            [Random]::new(13).NextBytes($buffer)
            $until = [datetime]::UtcNow.AddSeconds(30)
            while ($space.AvailableFreeSpace -gt $floor + $buffer.Length -and $file.Position + $buffer.Length -le $take -and [datetime]::UtcNow -lt $until) {
                if (Test-Path -LiteralPath (Join-Path $root 'native-terminal.json')) { throw 'Worker ended during scratch allocation' }
                $file.Write($buffer,0,$buffer.Length)
            }
            $file.Flush($true)
            $low = $space.AvailableFreeSpace
            $waiting = $false
            $waitLine = ''
            $until = [datetime]::UtcNow.AddSeconds(30)
            do {
                if (Test-Path -LiteralPath $err) {
                    $line = Select-String -LiteralPath $err -SimpleMatch $waitPattern | Select-Object -Skip $priorWaits -First 1
                    if ($line) { $waitLine = $line.Line; $waiting = $true; break }
                }
                if (Test-Path -LiteralPath (Join-Path $root 'native-terminal.json')) { break }
                Start-Sleep -Milliseconds 200
            } while ([datetime]::UtcNow -lt $until)
        } finally { $file.Dispose() }
        # Delete-on-close deallocation on ReFS may finish after Close returns.
        $until = [datetime]::UtcNow.AddSeconds(15)
        do {
            $after = $space.AvailableFreeSpace
            if ($after -gt $low) { break }
            Start-Sleep -Milliseconds 200
        } while ([datetime]::UtcNow -lt $until)
        [pscustomobject]@{partition=$guid;before_bytes=$before;low_bytes=$low;after_bytes=$after;observed_wait=$waiting;wait_line=$waitLine}
    }
    $options = @{Name=$Name;VmId=$VmId;CredentialPath=$CredentialPath;Binary=$Binary;ManifestBinary=$ManifestBinary
        RecordsDirectory=$RecordsDirectory;Content='minimal';Features=@('manyfiles');FileCount=$FileCount;SectorBytes=4096
        PartitionMB=8192;TargetFormat='dev-drive';Check=$true;ConverterArgs=@("--memory-limit=$MemoryLimitMiB")}
    & "$PSScriptRoot/Invoke-DataVolumeAttempt.ps1" @options
    if (!(Wait-Job $monitor -Timeout 45)) { throw 'The scratch pressure helper did not finish' }
    $receipt = Receive-Job $monitor -ErrorAction Stop
    $case = Join-Path $RecordsDirectory $Name
    $receipt | Add-Member -NotePropertyName worker_observed_space_return -NotePropertyValue (
        Test-ScratchSpaceReturned (Join-Path $case 'worker-resources.jsonl') $receipt.before_bytes $receipt.low_bytes
    )
    $receipt | ConvertTo-Json | Set-Content -LiteralPath (Join-Path $case 'scratch-pressure.json')
    $verdict = Get-Content -LiteralPath (Join-Path $case 'verdict.json') -Raw | ConvertFrom-Json
    if ($verdict.converter_sha256 -ine (Get-FileHash -LiteralPath $Binary).Hash -or
        $verdict.listing_tool_sha256 -ine (Get-FileHash -LiteralPath $ManifestBinary).Hash -or
        $verdict.outcome -ne 'converted' -or $verdict.converter.exit -ne 0 -or $verdict.check.exit -ne 0 -or
        $verdict.manifest.exit -ne 0 -or $verdict.manifest.differences -ne 0 -or $verdict.cleanup_ok -ne $true -or
        !$receipt.observed_wait -or !$receipt.worker_observed_space_return -or $receipt.after_bytes -le $receipt.low_bytes) {
        throw 'Scratch pressure, resumption, listing or cleanup evidence did not pass'
    }
} finally {
    if ($monitor) { $monitor | Stop-Job -ErrorAction SilentlyContinue; $monitor | Remove-Job -Force }
    Remove-PSSession $session
}
