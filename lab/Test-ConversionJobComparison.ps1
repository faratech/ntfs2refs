# Only small synthetic JSON and log files. No converter, VHDX or VM is used.
[CmdletBinding()]
param()
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
$root = Join-Path ([IO.Path]::GetTempPath()) ("n2r-comparison-" + [guid]::NewGuid().ToString('N'))
$null = New-Item -Path $root -ItemType Directory
function Write-Fixture($Value, [string]$Name) {
    $Value | ConvertTo-Json -Depth 10 | Set-Content -LiteralPath (Join-Path $root $Name) -Encoding UTF8
}
function Read-TestResults {
    Write-Fixture $spec 'samples.json'
    (& "$PSScriptRoot\Compare-ConversionJobs.ps1" -Samples "$root\samples.json") | ConvertFrom-Json
}
function Set-Sample($Trial, $Elapsed) {
    $clock = @{schema_version=1;route='vhdx';exit=0;active_seconds=$Elapsed;elapsed_seconds=($Elapsed+30);user_wait_seconds=30}
    ('timing-job: ' + ($clock | ConvertTo-Json -Compress)) | Set-Content -LiteralPath "$root\$Trial\convert.err" -Encoding UTF8
}
try {
    $old = 'a' * 64
    $new = 'b' * 64
    Write-Fixture @{converter=$old;listing=('d' * 64);toolchain='test';profile='release';tree='2be3eba4000a24749748f6dfd4e51d16de9af16b'} 'base.json'
    Write-Fixture @{converter=$new;listing=('e' * 64);toolchain='test';profile='release';tree=('c' * 40)} 'new.json'
    $scenarios = @(foreach ($family in 'many-files','large-volume') {
        $pairs = @(foreach ($n in 1..3) {
            $prior = "$family-old$n"
            $current = "$family-new$n"
            foreach ($dir in $prior,$current) {
                $null = New-Item -ItemType Directory -Path "$root\$dir"
                $sha = if ($dir -eq $prior) { $old } else { $new }
                Write-Fixture @{converter_sha256=$sha; listing_tool_sha256=$(if ($dir -eq $prior) { 'd' * 64 } else { 'e' * 64 })
                    verify='fast'; outcome='converted'; manifest=@{result='identical'}
                    host_filesystem='NTFS'; input_unchanged=$true; output_detached=$true; input_sha256=('f' * 64)
                    compare_listing=$true; work_volume='one'; recheck_everything=$false
                    target_cluster_bytes=4096; reference_method='copy-attach-convert-verify-detach-publish'; active_seconds=100
                } "$dir\verdict.json"
                Write-Fixture @{before_objects=10;after_objects=10;difference_count=0;differences=@()} "$dir\report.json"
            }
            Set-Sample $current 65
            @{reference=$prior; candidate=$current; matched=$true; quiet=$true; unattended=$true}
        })
        @{name=$family;route='vhdx-ntfs';family=$family;environment='test';workload='test';pairs=$pairs}
    })
    $spec = @{reference_build='base.json';candidate_build='new.json';scenarios=$scenarios}
    $result = Read-TestResults
    $ntfs = $result.routes | Where-Object { $_.route -eq 'vhdx-ntfs' }
    if ($ntfs.status -ne 'met' -or [math]::Abs($ntfs.ratio-0.65) -gt 0.000001 -or $result.all_targets_met) { throw ($result | ConvertTo-Json -Depth 8) }
    $newPath = 'many-files-new2\verdict.json'
    $oldPath = 'many-files-old2\verdict.json'
    $goodNew = Get-Content -LiteralPath "$root\$newPath" -Raw | ConvertFrom-Json
    $goodOld = Get-Content -LiteralPath "$root\$oldPath" -Raw | ConvertFrom-Json
    foreach ($fault in 'listing','recheck','work-volume','mixed','clock','clock-string','reference','counts','candidate-geometry') {
        $current = $goodNew.PSObject.Copy()
        $prior = $goodOld.PSObject.Copy()
        switch ($fault) {
            'listing' { $current.compare_listing = $false }
            'recheck' { $current.recheck_everything = $true }
            'work-volume' { $current.work_volume = 'other' }
            'mixed' { $current.target_cluster_bytes=65536; $prior.target_cluster_bytes=65536 }
            'clock' {
                'timing-job: {"schema_version":1,"route":"vhdx","exit":0,"active_seconds":65,"elapsed_seconds":1e999,"user_wait_seconds":1e999}' |
                    Set-Content -LiteralPath "$root\many-files-new2\convert.err"
            }
            'clock-string' {
                'timing-job: {"schema_version":1,"route":"vhdx","exit":0,"active_seconds":"65","elapsed_seconds":650,"user_wait_seconds":0}' |
                    Set-Content -LiteralPath "$root\many-files-new2\convert.err"
            }
            'reference' { $prior.active_seconds = '100' }
            'counts' {
                Write-Fixture @{before_objects=10;after_objects=10;difference_count=$false;differences=@()} 'many-files-new2\report.json'
            }
            'candidate-geometry' {
                $current | Add-Member -NotePropertyMembers @{source_bytes=10GB; source_cluster_bytes=4096; sector_bytes=512
                    file_count=10; payload_mib=9; sparse_host_file=$false}
            }
        }
        Write-Fixture $current $newPath
        Write-Fixture $prior $oldPath
        $result = Read-TestResults
        if ($result.scenarios[0].accepted_pairs -ne 2 -or $result.scenarios[0].status -ne 'incomplete') { throw "Accepted invalid $fault evidence" }
        Set-Sample 'many-files-new2' 65
        Write-Fixture @{before_objects=10;after_objects=10;difference_count=0;differences=@()} 'many-files-new2\report.json'
    }
    # Older image records keep the listing choice in their transcripts.
    $goodNew.PSObject.Properties.Remove('compare_listing')
    $goodOld.PSObject.Properties.Remove('compare_listing')
    Write-Fixture $goodNew $newPath
    Write-Fixture $goodOld $oldPath
    foreach ($log in 'many-files-old2\stdout.log','many-files-new2\convert.out') {
        'Listing the converted volume and comparing it with the listing taken before.' | Set-Content -LiteralPath "$root\$log"
    }
    if ((Read-TestResults).scenarios[0].accepted_pairs -ne 3) { throw 'Cannot read prior image listing choices' }
    Set-Sample 'many-files-new1' 90
    $result = Read-TestResults
    if ($result.scenarios[0].required_pairs -ne 5 -or $result.scenarios[0].status -ne 'incomplete') { throw 'Noise failed to require more trials' }
    foreach ($n in 1..3) { Set-Sample "many-files-new$n" 108 }
    $result = Read-TestResults
    if ($result.scenarios[0].status -ne 'regressed') { throw 'Regression not detected' }
    Write-Fixture @{before_objects=10;after_objects=10;difference_count=1;differences=@()} 'many-files-new1\report.json'
    $result = Read-TestResults
    if ($result.scenarios[0].accepted_pairs -ne 2 -or $result.scenarios[0].status -ne 'incomplete') { throw 'Rejected listing was counted' }
    $spec.scenarios[1].pairs[1].candidate = $spec.scenarios[1].pairs[0].candidate
    $result = Read-TestResults
    if ($result.scenarios[1].accepted_pairs -ne 2) { throw 'Repeated log was counted' }
    $oldTrial = 'drive-old'
    $newTrial = 'drive-new'
    foreach ($dir in $oldTrial,$newTrial) {
        $null = New-Item -ItemType Directory -Path "$root\$dir"
        Write-Fixture @{before_objects=10;after_objects=12;difference_count=0;differences=@()} "$dir\manifest-report.json"
    }
    $drive = @{converter_sha256=$old; listing_tool_sha256=('d' * 64); verify='fast'; outcome='converted'
        converter_arguments=@('--drive','V','--memory-limit=320','--compare-listing')
        cleanup_ok=$true; converter=@{exit=0;seconds=100}; manifest=@{result='identical'}
        windows_build=26100; windows_revision=1742; source=@{content='mixed'; observed=@{partition_bytes=50GB
            bytes_per_sector=512;bytes_per_physical_sector=4096;bytes_per_cluster=4096;bytes_per_file_record=1024}}
        target=@{format='standard';cluster_bytes_requested=4096;windows_reports='standard ReFS'} }
    Write-Fixture $drive "$oldTrial\verdict.json"
    $drive.converter_sha256 = $new
    $drive.listing_tool_sha256 = 'e' * 64
    $drive.converter_arguments=@('--drive','V','--compare-listing','--memory-limit','320')
    Write-Fixture $drive "$newTrial\verdict.json"
    $clock = @{schema_version=1;route='drive';exit=0;active_seconds=65;elapsed_seconds=65;user_wait_seconds=0}
    ('timing-job: ' + ($clock | ConvertTo-Json -Compress)) | Set-Content -LiteralPath "$root\$newTrial\stderr.log" -Encoding UTF8
    $spec.scenarios = @(@{name='data';route='lab-data';family='large-volume';environment='test';workload='test'
        pairs=@(@{reference=$oldTrial; candidate=$newTrial; matched=$true; quiet=$true; unattended=$true})})
    if ((Read-TestResults).scenarios[0].accepted_pairs -ne 1) { throw 'Matched drives were rejected' }
    $kept = $drive.converter_arguments
    foreach ($options in @(
        @('--drive','V','--memory-limit','320'),
        @('--drive','V','--compare-listing','--memory-limit=321'),
        @('--drive','V','--compare-listing','--memory-limit=320','--recheck-everything'),
        @('--drive','V','--compare-listing','--memory-limit=320','--sample-stacks','stacks.txt')
    )) {
        $drive.converter_arguments=$options
        Write-Fixture $drive "$newTrial\verdict.json"
        if ((Read-TestResults).scenarios[0].accepted_pairs) { throw "Different drive settings were counted. $options" }
    }
    $drive.converter_arguments=$kept
    $drive.source.observed.bytes_per_cluster = 512
    Write-Fixture $drive "$newTrial\verdict.json"
    if ((Read-TestResults).scenarios[0].accepted_pairs) { throw 'Different source clusters were counted' }
    $drive.source.observed.bytes_per_cluster = 4096
    $drive.listing_tool_sha256 = 'd' * 64
    Write-Fixture $drive "$newTrial\verdict.json"
    if ((Read-TestResults).scenarios[0].accepted_pairs) { throw 'Different listing tool was counted' }
    $drive.listing_tool_sha256 = 'e' * 64
    Write-Fixture $drive "$newTrial\verdict.json"
    $spec.scenarios[0].route = 'physical-data'
    if ((Read-TestResults).scenarios[0].accepted_pairs) { throw 'The virtual disk was counted as a physical one' }
    $spec.scenarios[0].route = 'lab-data'
    Write-Fixture @{before_objects=10;after_objects=11;difference_count=0;differences=@()} "$newTrial\manifest-report.json"
    if ((Read-TestResults).scenarios[0].accepted_pairs) { throw 'Different after-listing counts were counted' }
    Write-Fixture @{before_objects=10;after_objects=12;difference_count=0;differences=@()} "$newTrial\manifest-report.json"
    $spec.scenarios[0].route = 'offline-windows'
    $clock.route = 'offline-windows'
    ('timing-job: ' + ($clock | ConvertTo-Json -Compress)) | Set-Content -LiteralPath "$root\$newTrial\stderr.log" -Encoding UTF8
    $drive.evidence_complete = $true
    $drive.converter.arguments = @('--drive','D','--windows-boot-volume')
    $drive.vm = @{checkpoint='full'; processors=8; memory_bytes=8GB}
    $drive.guest = @{build='26300'; scratch_filesystem='ReFS'; source_partition=3; source_bytes=64GB; source_guid=[guid]::NewGuid().ToString()}
    Write-Fixture $drive "$newTrial\verdict.json"
    $drive.converter_sha256 = $old
    $drive.listing_tool_sha256 = 'd' * 64
    Write-Fixture $drive "$oldTrial\verdict.json"
    if ((Read-TestResults).scenarios[0].accepted_pairs -ne 1) { throw 'Matched Windows fixtures were rejected' }
    $drive.vm.checkpoint = 'thinned'
    Write-Fixture $drive "$oldTrial\verdict.json"
    if ((Read-TestResults).scenarios[0].accepted_pairs) { throw 'Different Windows checkpoints were counted' }
    "Comparison tests passed."
} finally {
    $actual = (Resolve-Path -LiteralPath $root).Path
    if ([IO.Path]::GetDirectoryName($actual).TrimEnd('\') -eq [IO.Path]::GetTempPath().TrimEnd('\') -and
        [IO.Path]::GetFileName($actual) -match '^n2r-comparison-[a-f0-9]{32}$' -and !(Get-Item -LiteralPath $actual).LinkType) {
        Remove-Item -LiteralPath $actual -Recurse -Force
    }
}
