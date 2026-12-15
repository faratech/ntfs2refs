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
    Write-Fixture @{converter=$old;toolchain='test';profile='release';tree='2be3eba4000a24749748f6dfd4e51d16de9af16b'} 'base.json'
    Write-Fixture @{converter=$new;toolchain='test';profile='release';tree=('c' * 40)} 'new.json'
    $scenarios = @(foreach ($family in 'many-files','large-volume') {
        $pairs = @(foreach ($n in 1..3) {
            $prior = "$family-old$n"
            $current = "$family-new$n"
            foreach ($dir in $prior,$current) {
                $null = New-Item -ItemType Directory -Path "$root\$dir"
                $sha = if ($dir -eq $prior) { $old } else { $new }
                Write-Fixture @{converter_sha256=$sha; verify='fast'; outcome='converted'; manifest=@{result='identical'}
                    host_filesystem='NTFS'; input_unchanged=$true; output_detached=$true; input_sha256=('f' * 64)
                    target_cluster_bytes=4096; reference_method='copy-attach-convert-verify-detach-publish'; active_seconds=100
                } "$dir\verdict.json"
                Write-Fixture @{before_objects=10;difference_count=0} "$dir\report.json"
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
    Set-Sample 'many-files-new1' 90
    $result = Read-TestResults
    if ($result.scenarios[0].required_pairs -ne 5 -or $result.scenarios[0].status -ne 'incomplete') { throw 'Noise failed to require more trials' }
    foreach ($n in 1..3) { Set-Sample "many-files-new$n" 108 }
    $result = Read-TestResults
    if ($result.scenarios[0].status -ne 'regressed') { throw 'Regression not detected' }
    Write-Fixture @{before_objects=10;difference_count=1} 'many-files-new1\report.json'
    $result = Read-TestResults
    if ($result.scenarios[0].accepted_pairs -ne 2 -or $result.scenarios[0].status -ne 'incomplete') { throw 'Rejected listing was counted' }
    $spec.scenarios[1].pairs[1].candidate = $spec.scenarios[1].pairs[0].candidate
    $result = Read-TestResults
    if ($result.scenarios[1].accepted_pairs -ne 2) { throw 'Repeated log was counted' }
    "Comparison tests passed."
} finally {
    $actual = (Resolve-Path -LiteralPath $root).Path
    if ([IO.Path]::GetDirectoryName($actual).TrimEnd('\') -eq [IO.Path]::GetTempPath().TrimEnd('\') -and
        [IO.Path]::GetFileName($actual) -match '^n2r-comparison-[a-f0-9]{32}$' -and !(Get-Item -LiteralPath $actual).LinkType) {
        Remove-Item -LiteralPath $actual -Recurse -Force
    }
}
