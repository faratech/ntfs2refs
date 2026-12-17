# Private lab evidence only. The current attachment can outlive its writer.
# Do not unmount a recovery image to make an evidence copy.
function Save-IntegrityWorkEvidence($Session, [string]$WorkingDirectory, [string]$Output) {
    $root = Get-Item -LiteralPath $Output -ErrorAction Stop
    $manifest = Join-Path $root.FullName 'working-evidence.json'
    $runs = Join-Path $root.FullName 'runs'
    if (!$root.PSIsContainer -or ($root.Attributes -band [IO.FileAttributes]::ReparsePoint) -or
        (Test-Path -LiteralPath $manifest) -or (Test-Path -LiteralPath $runs)) {
        throw "Expected a new private working evidence destination under $Output"
    }
    $json = Invoke-Command -Session $Session -ArgumentList $WorkingDirectory -ErrorAction Stop -ScriptBlock {
        param($work)
        # Keep Stop local. Later native commands in this session write warnings to stderr.
        & {
            $ErrorActionPreference = 'Stop'
            if ($work -notmatch '^S:\\datalab\\runs\\(job|efs-acl)-[0-9a-f]{32}$') {
                throw "Unexpected private working directory $work"
            }
            $dir = Get-Item -LiteralPath $work -Force
            if (!$dir.PSIsContainer -or
                $dir.FullName -ine $work -or (($dir.Attributes -bor $dir.Parent.Attributes -bor $dir.Parent.Parent.Attributes) -band [IO.FileAttributes]::ReparsePoint) -or
                (Get-CimInstance Win32_Process -Filter "Name='ntfs2refs.exe' OR Name='ntfs2refs-recovery.exe' OR Name='lab-volume-manifest.exe'") -or
                (Get-ChildItem -LiteralPath $work -Recurse -Force -Attributes ReparsePoint)) {
                throw "Cannot confirm a stopped worker and an ordinary private run directory at $work"
            }
            $files = @(foreach ($item in Get-ChildItem -LiteralPath $work -Recurse -File -Force) {
                $entry = [ordered]@{ relative=$item.FullName.Substring($work.Length+1); bytes=$item.Length
                    sha256=$null; file_id=$null; attachment=$null; error=$null; copied=$false }
                try {
                    if ($item.Extension -ieq '.vhdx') {
                        $id = (& fsutil.exe file queryfileid $item.FullName 2>&1 | Out-String).Trim()
                        if ($LASTEXITCODE -or $id -notmatch '\b0x([0-9a-f]{32})\b' -or $Matches[1] -eq ('0' * 32)) {
                            throw "File ID query failed ($LASTEXITCODE). $id"
                        }
                        $entry.file_id = $Matches[1]
                        $image = Get-DiskImage -ImagePath $item.FullName
                        if ($image.Attached -isnot [bool]) { throw 'The attachment state is unknown' }
                        if ($image.Attached) {
                            $disk = @($image | Get-Disk)
                            if ($disk.Count -ne 1 -or !$disk[0].UniqueId -or $disk[0].BusType -ne 'File Backed Virtual' -or
                                $disk[0].IsBoot -or $disk[0].IsSystem -or $disk[0].Location -ine $item.FullName) {
                                throw 'Cannot bind this attachment to one file-backed working disk'
                            }
                            $entry.attachment = @{ number=$disk[0].Number; disk_id=$disk[0].UniqueId
                                offline=$disk[0].IsOffline; read_only=$disk[0].IsReadOnly }
                            throw "Still attached to working disk $($disk[0].Number). Keep the original in place."
                        }
                    }
                    $entry.sha256 = (Get-FileHash -LiteralPath $item.FullName -Algorithm SHA256).Hash
                } catch {
                    $entry.error = "Inspecting $($item.FullName) for evidence failed. $($_.Exception.GetBaseException().Message)"
                }
                $entry
            })
            @{ directory=$work; volume=(Get-Volume -DriveLetter S).UniqueId
                boot_utc=(Get-CimInstance Win32_OperatingSystem).LastBootUpTime.ToUniversalTime().ToString('o')
                files=$files } | ConvertTo-Json -Depth 6 -Compress
        }
    }
    $report = $json | ConvertFrom-Json -ErrorAction Stop
    if (!$report -or $report.directory -ine $WorkingDirectory -or !$report.volume -or !$report.boot_utc -or
        $report.files -isnot [Collections.IList]) { throw "Missing working file inventory for $WorkingDirectory" }
    $base = [IO.Directory]::CreateDirectory($runs).FullName
    $seen = [Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    $report | ConvertTo-Json -Depth 6 | Set-Content -LiteralPath $manifest -Encoding utf8 -ErrorAction Stop
    foreach ($item in $report.files) {
        if ($item.error) { continue }
        try {
            $leaf = $item.relative
            if ($leaf -isnot [string] -or !$leaf -or [IO.Path]::IsPathRooted($leaf) -or
                $leaf -match '[:/]|[ .](\\|$)|\\\\|(^|\\)(con|prn|aux|nul|com[1-9]|lpt[1-9])(\.|\\|$)' -or
                $item.attachment -or $item.sha256 -notmatch '^[a-f0-9]{64}$' -or
                ($leaf -like '*.vhdx' -and ($item.file_id -notmatch '^[a-f0-9]{32}$' -or $item.file_id -eq ('0' * 32)))) {
                throw 'Unexpected relative path, attachment or missing digest'
            }
            $path = [IO.Path]::GetFullPath([IO.Path]::Combine($base,$leaf))
            if (!$path.StartsWith($base+'\',[StringComparison]::OrdinalIgnoreCase) -or !$seen.Add($path)) {
                throw 'The destination escapes the evidence directory or is duplicated'
            }
            $null = [IO.Directory]::CreateDirectory([IO.Path]::GetDirectoryName($path))
            if (Test-Path -LiteralPath $path) { throw 'An evidence file already exists here' }
            Copy-Item -FromSession $Session -LiteralPath ([IO.Path]::Combine($WorkingDirectory,$leaf)) -Destination $path -Force -ErrorAction Stop
            if ((Get-Item -LiteralPath $path -Force -ErrorAction Stop).Length -ne $item.bytes -or
                (Get-FileHash -LiteralPath $path -Algorithm SHA256 -ErrorAction Stop).Hash -ine $item.sha256) {
                throw 'Copied length or SHA-256 differs from the original'
            }
            $item.copied = $true
        } catch {
            $item.error = "Copying $WorkingDirectory\$($item.relative) failed. $($_.Exception.GetBaseException().Message)"
        }
    }
    $report | ConvertTo-Json -Depth 6 | Set-Content -LiteralPath $manifest -Encoding utf8 -ErrorAction Stop
    $lost = @($report.files | Where-Object { !$_.copied -or $_.error })
    if ($lost.Count) {
        throw "Incomplete working evidence for $WorkingDirectory. $($lost.Count) of $($report.files.Count) files remain unverified. $($lost[0].error) See $manifest"
    }
}
