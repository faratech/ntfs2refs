<#
.SYNOPSIS
Compare previously recorded, paired release jobs. Never starts a conversion.
.DESCRIPTION
The JSON input names both build manifests and the trial folders for each
scenario. Relative paths are relative to that JSON file. See lab/README.md.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$Samples,
    [string]$Report
)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
$base = Split-Path -Parent (Resolve-Path -LiteralPath $Samples).Path
function Resolve-Record([string]$Path) {
    if (![IO.Path]::IsPathRooted($Path)) { $Path = Join-Path $base $Path }
    (Resolve-Path -LiteralPath $Path).Path
}
function Read-Record([string]$Path) {
    Get-Content -LiteralPath $Path -Raw -Encoding UTF8 | ConvertFrom-Json
}
function Get-Median([double[]]$Data) {
    $ordered = @($Data | Sort-Object)
    $n = $ordered.Count
    if (!$n) { throw 'Median of no observations' }
    ($ordered[[int][math]::Floor(($n-1)/2)] + $ordered[[int][math]::Floor($n/2)]) / 2.0
}
function Get-GeometricMean([double[]]$Ratios) {
    if (!$Ratios.Count) { return $null }
    $sum = 0.0
    foreach ($r in $Ratios) { $sum += [math]::Log($r) }
    [math]::Exp($sum / $Ratios.Count)
}
function Test-Noisy([double[]]$Data) {
    $stats = $Data | Measure-Object -Minimum -Maximum
    (($stats.Maximum - $stats.Minimum) / (Get-Median $Data)) -gt 0.10
}
function Read-ActiveJob($Build, [string]$Path, [string]$Route, [bool]$Reference) {
    $dir = Resolve-Record $Path
    if (!$seen.Add($dir)) { throw "Trial folder reused, $dir" }
    $v = Read-Record (Join-Path $dir 'verdict.json')
    if ($v.converter_sha256 -ne $Build.converter -or $v.verify -ne 'fast') { throw "Unexpected binary or verification policy in $dir" }
    if ($v.outcome -notin 'converted','converted-not-booted','BOOTED-ON-REFS') { throw "Incomplete conversion in $dir ($($v.outcome))" }
    if ($v.manifest.result -ne 'identical') { throw "No identical listing in $dir" }
    if (Test-Path -LiteralPath (Join-Path $dir 'stacks.txt')) { throw "Profiled run is ineligible, $dir" }
    $image = $Route -like 'vhdx-*'
    $reportName = if ($image) { 'report.json' } else { 'manifest-report.json' }
    $listing = Read-Record (Join-Path $dir $reportName)
    if ($listing.difference_count -ne 0 -or $listing.before_objects -lt 1) { throw "Listing differs in $dir" }
    $fingerprint = $null
    if ($image) {
        if ($Route -ne ('vhdx-' + $v.host_filesystem) -or $v.input_unchanged -ne $true -or
            $v.output_detached -ne $true -or $v.input_sha256 -notmatch '^[0-9a-f]{64}$') {
            throw "Image filesystem, input protection or detachment differs in $dir"
        }
        $fingerprint = "$($v.input_sha256)/$($v.target_cluster_bytes)"
        if ($Reference) {
            if ($v.reference_method -ne 'copy-attach-convert-verify-detach-publish') {
                throw "The image reference must include all stages in $dir"
            }
            $seconds = [double]$v.active_seconds
        }
    } else {
        if ($v.cleanup_ok -ne $true -or $v.converter.exit -ne 0) { throw "Failed drive job or cleanup in $dir" }
        if ($Route -eq 'physical-data' -and (!$v.PSObject.Properties['physical_disk'] -or $v.physical_disk -ne $true)) {
            throw "A virtual lab disk does not qualify physical hardware in $dir"
        }
        if ($Reference) {
            $seconds = if ($v.converter.PSObject.Properties['wall_seconds']) { [double]$v.converter.wall_seconds } else { [double]$v.converter.seconds }
        }
    }
    if (!$Reference) {
        $logName = if ($image) { 'convert.err' } else { 'stderr.log' }
        $lines = @(Get-Content -LiteralPath (Join-Path $dir $logName) -Encoding UTF8 | Where-Object { $_ -like 'timing-job: *' })
        if ($lines.Count -ne 1) { throw "Missing or repeated timing-job in $dir" }
        $clock = $lines[0].Substring('timing-job: '.Length) | ConvertFrom-Json
        $expectedRoute = if ($image) { 'vhdx' } elseif ($Route -eq 'offline-windows') { 'offline-windows' } else { 'drive' }
        if ($clock.route -ne $expectedRoute -or $clock.exit -ne 0 -or $clock.schema_version -ne 1 -or
            $clock.user_wait_seconds -lt 0 -or [math]::Abs($clock.active_seconds + $clock.user_wait_seconds - $clock.elapsed_seconds) -gt 0.01) {
            throw "Inconsistent job clock in $dir"
        }
        $seconds = [double]$clock.active_seconds
    }
    if ($seconds -le 0 -or [double]::IsNaN($seconds) -or [double]::IsInfinity($seconds)) { throw "Invalid active seconds in $dir" }
    [pscustomobject]@{ seconds=$seconds; objects=$listing.before_objects; image=$fingerprint }
}
$spec = Read-Record $Samples
$reference = Read-Record (Resolve-Record $spec.reference_build)
$candidate = Read-Record (Resolve-Record $spec.candidate_build)
foreach ($build in $reference,$candidate) {
    if ($build.profile -ne 'release' -or $build.converter -notmatch '^[0-9a-f]{64}$' -or $build.tree -notmatch '^[0-9a-f]{40}$') { throw 'Invalid release build record' }
}
if ($reference.tree -ne '2be3eba4000a24749748f6dfd4e51d16de9af16b' -or $candidate.converter -eq $reference.converter -or
    $reference.toolchain -ne $candidate.toolchain) { throw 'Expected matching release toolchains and a distinct candidate against 541f55f7' }
$seen = [Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
$names = [Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
$routes = @('physical-data','offline-windows','vhdx-ntfs','vhdx-refs')
$families = @('large-volume','many-files')
$cases = @(foreach ($case in $spec.scenarios) {
    if ($case.route -notin ($routes + 'lab-data') -or $case.family -notin $families -or !$case.name -or
        !$case.environment -or !$case.workload -or !$names.Add("$($case.route)/$($case.name)")) { throw 'Missing, invalid or duplicate comparison scenario' }
    $issues = [Collections.Generic.List[string]]::new()
    $pairs = @(foreach ($pair in $case.pairs) {
        try {
            if ($pair.quiet -ne $true -or $pair.matched -ne $true -or $pair.unattended -ne $true) { throw 'Trial lacked an undisturbed, matched, unattended pair' }
            $prior = Read-ActiveJob $reference $pair.reference $case.route $true
            $current = Read-ActiveJob $candidate $pair.candidate $case.route $false
            if ($prior.objects -ne $current.objects -or $prior.image -ne $current.image) { throw 'Different input counts, image bytes or target clusters' }
            [pscustomobject]@{ before=$prior.seconds; after=$current.seconds; ratio=($current.seconds/$prior.seconds) }
        } catch { $issues.Add($_.Exception.Message) }
    })
    $minPairs = 3
    $ratio = $null
    if ($pairs.Count) {
        if ((Test-Noisy $pairs.before) -or (Test-Noisy $pairs.after) -or (Test-Noisy $pairs.ratio)) { $minPairs = 5 }
        $ratio = Get-Median $pairs.ratio
    }
    $status = if ($issues.Count -or $pairs.Count -lt $minPairs) { 'incomplete' } elseif ($ratio -gt 1.05) { 'regressed' } else { 'eligible' }
    [pscustomobject]@{ name=$case.name; route=$case.route; family=$case.family; workload=$case.workload; environment=$case.environment
        status=$status; required_pairs=$minPairs; accepted_pairs=$pairs.Count; median_ratio=$ratio; pairs=$pairs; exclusions=$issues.ToArray() }
})
$summary = @(foreach ($route in $routes + 'lab-data') {
    $items = @($cases | Where-Object { $_.route -eq $route })
    $complete = $items.Count -gt 0 -and !@($items | Where-Object { $_.status -eq 'incomplete' }).Count
    $byFamily = [ordered]@{}
    foreach ($family in $families) {
        $members = @($items | Where-Object { $_.family -eq $family -and $_.status -ne 'incomplete' })
        if (!$members.Count) { $complete = $false; $byFamily[$family] = $null }
        else { $byFamily[$family] = Get-GeometricMean $members.median_ratio }
    }
    $ratio = if ($complete) { Get-GeometricMean $items.median_ratio } else { $null }
    $status = if (!$complete) { 'incomplete' }
        elseif (@($items | Where-Object { $_.status -eq 'regressed' }).Count) { 'regressed' }
        elseif ($ratio -gt 0.70 -or @($byFamily.Values | Where-Object { $_ -gt 0.90 }).Count) { 'below-target' }
        elseif ($route -eq 'lab-data') { 'lab-only' } else { 'met' }
    [pscustomobject]@{ route=$route; status=$status; ratio=$ratio; family_ratios=$byFamily }
})
$result = [ordered]@{
    schema_version=1; reference=$reference; candidate=$candidate
    all_targets_met=(@($summary | Where-Object { $_.status -eq 'met' }).Count -eq $routes.Count)
    routes=$summary; scenarios=$cases
}
$json = $result | ConvertTo-Json -Depth 12
if ($Report) {
    $file = [IO.File]::Open($Report,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None)
    try { $data=[Text.Encoding]::UTF8.GetBytes($json); $file.Write($data,0,$data.Length); $file.Flush($true) } finally { $file.Dispose() }
}
$json
