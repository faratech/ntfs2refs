# Private copies of the guest data fixture. A storage warning or incomplete
# detach leaves the guest held. Never detach a second time to obtain a copy.
. "$PSScriptRoot/AcceptanceDetach.ps1"

function Copy-IntegrityImage($Session, [string]$Image, [string]$Destination, [string]$ExpectedFileId) {
    $proof = Invoke-Command -Session $Session -ArgumentList $Image, $ExpectedFileId -ErrorAction Stop -ScriptBlock {
        param($path, $expected)
        # Keep Stop local. Later native commands in this session write warnings to stderr.
        & {
            $ErrorActionPreference = 'Stop'
            $file = Get-Item -LiteralPath $path -Force
            $disk = Get-DiskImage -ImagePath $path
            if ($file.PSIsContainer -or $file.Directory.FullName -ine 'S:\datalab' -or $file.Extension -ine '.vhdx' -or
                $file.FullName -ine $path -or (($file.Attributes -bor $file.Directory.Attributes) -band [IO.FileAttributes]::ReparsePoint) -or
                $disk.Attached -isnot [bool] -or $disk.Attached) { throw "Expected the detached guest fixture $path" }
            $id = (& fsutil.exe file queryfileid $path 2>&1 | Out-String).Trim()
            if ($LASTEXITCODE -or $id -notmatch '\b0x([a-f0-9]{32})\b' -or $Matches[1] -eq ('0' * 32) -or
                ($expected -and $Matches[1] -ine $expected)) { throw "Cannot verify the file ID of $path ($LASTEXITCODE). $id" }
            @{ file_id=$Matches[1]; bytes=$file.Length; sha256=(Get-FileHash -LiteralPath $path).Hash }
        }
    }
    $root = Get-Item -LiteralPath (Split-Path -Parent $Destination) -ErrorAction Stop
    if (!$proof.bytes -or $proof.sha256 -notmatch '^[0-9a-f]{64}$' -or $root.LinkType -or
        (Test-Path -LiteralPath $Destination) -or (Get-Volume -FilePath $root.FullName).SizeRemaining -lt $proof.bytes) {
        throw "Cannot save the detached fixture $Image to $Destination"
    }
    Copy-Item -FromSession $Session -LiteralPath $Image -Destination $Destination -ErrorAction Stop
    if ((Get-Item -LiteralPath $Destination).Length -ne $proof.bytes -or
        (Get-FileHash -LiteralPath $Destination).Hash -cne $proof.sha256) { throw "Snapshot length or SHA-256 differs for $Image" }
    $proof
}

function Save-IntegritySource($Session, [string]$Name, [string]$Output, $Binding) {
    $params = @{ Name=$Name; Partition=$Binding.guid; DiskNumber=$Binding.disk; ExpectedFileSystem='NTFS' }
    $record = Invoke-AcceptanceDetach -Session $Session @params -NtfsSnapshot $Binding
    $record | ConvertTo-Json -Depth 6 | Set-Content -LiteralPath (Join-Path $Output 'source-detach.json') -Encoding utf8
    Assert-AcceptanceDetach $record @params
    if ($record.locked_and_dismounted -isnot [bool] -or !$record.locked_and_dismounted -or
        !$record.snapshot_file_id -or !$record.disk_id -or $record.disk_id -cne $Binding.id) {
        throw "Missing lock or identity for the snapshot of $Name on disk $($Binding.disk)"
    }
    $copy = Copy-IntegrityImage $Session $record.image (Join-Path $Output 'before.vhdx') $record.snapshot_file_id
    $returned = Invoke-Command -Session $Session -ArgumentList $record, $Binding, $copy -ErrorAction Stop -ScriptBlock {
        param($receipt, $source, $copy)
        # Keep Stop local. Later native commands in this session write warnings to stderr.
        & {
            $ErrorActionPreference = 'Stop'
            $path = $receipt.image
            $id = (& fsutil.exe file queryfileid $path 2>&1 | Out-String).Trim()
            if ($LASTEXITCODE -or $id -notmatch '\b0x([a-f0-9]{32})\b' -or $Matches[1] -ine $copy.file_id -or
                (Get-DiskImage -ImagePath $path).Attached -or (Get-FileHash -LiteralPath $path).Hash -cne $copy.sha256 -or
                (Get-Partition -DriveLetter V -ErrorAction SilentlyContinue)) {
                throw "Cannot verify the detached snapshot of $path before reattachment. $id"
            }
            # The fixture is taken offline and online again for the baseline.
            # Suppressing automatic letters on the attachment also suppresses
            # V: on that later remount, even after an explicit Set-Partition.
            $attached = @(Mount-DiskImage -ImagePath $path -Access ReadWrite -PassThru | Get-Disk)
            if ($attached.Count -ne 1 -or $attached[0].BusType -ne 'File Backed Virtual' -or
                $attached[0].Location -ine $path -or $attached[0].Number -ne $source.disk -or
                $attached[0].UniqueId -cne $source.id -or $attached[0].IsBoot -or $attached[0].IsSystem -or $attached[0].IsReadOnly) {
                throw "Wrong device after reattaching $path on disk $($source.disk)"
            }
            if ($attached[0].IsOffline) { Set-Disk -InputObject $attached[0] -IsOffline $false }
            $part = Get-Partition -DiskNumber $source.disk -PartitionNumber $source.partition
            if ([guid]$part.Guid -ne [guid]$source.guid -or $part.Size -ne $source.bytes -or $part.Offset -ne $source.offset -or
                $part.IsBoot -or $part.IsSystem -or $part.IsReadOnly -or ($part | Get-Volume).FileSystem -ne 'NTFS') {
                throw "Wrong NTFS partition $($source.guid) after reattaching $path"
            }
            if ($part.DriveLetter -ne 'V') { Set-Partition -InputObject $part -NewDriveLetter V }
            $mounted = Get-Partition -DriveLetter V
            $volume = $mounted | Get-Volume
            if ($mounted.DiskNumber -ne $source.disk -or [guid]$mounted.Guid -ne [guid]$source.guid -or
                $volume.UniqueId -ine $receipt.offline_volumes[0] -or $volume.FileSystem -ne 'NTFS') {
                throw "V: did not return as the original NTFS partition of $path"
            }
            [datetime]::UtcNow.ToString('o')
        }
    }
    @{ schema=1; partition=$record.partition; disk_number=$record.disk_number; other_disk_numbers=$record.other_disk_numbers
        locked_and_dismounted=$record.locked_and_dismounted; verified_detached=$record.verified_detached
        started_utc=$record.started_utc; detached_utc=$record.finished_utc; finished_utc=$returned
        sha256=$copy.sha256; file_id=$copy.file_id; bytes=$copy.bytes; disk_id=$record.disk_id }
}
