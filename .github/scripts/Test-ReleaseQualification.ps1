#Requires -Version 7.2
$ErrorActionPreference = 'Stop'
& "$PSScriptRoot/Test-SoakFixture.ps1"
& "$PSScriptRoot/../../lab/Test-WindowsAcceptance.ps1"
& "$PSScriptRoot/../../lab/Test-GuestPassword.ps1"
& "$PSScriptRoot/../../lab/Test-FixtureObservation.ps1"
& "$PSScriptRoot/../../lab/Test-FixtureRetention.ps1"
& "$PSScriptRoot/../../lab/Test-AcceptanceDetach.ps1"
& "$PSScriptRoot/../../lab/Test-ConversionJobComparison.ps1"
. "$PSScriptRoot\NativeRegressionCases.ps1"
. "$PSScriptRoot/../../lab/QualificationInterruption.ps1"
. "$PSScriptRoot/../../lab/BootObservation.ps1"
. "$PSScriptRoot/SeededSoakPlan.ps1"
. "$PSScriptRoot/../../lab/IntegrityWindowProof.ps1"
. "$PSScriptRoot/../../lab/ReleaseArchiveDocuments.ps1"

$history = @('## Unreleased', 'Later', '## 1.2.30', 'Different patch', '## 1.2.3', '',
    'Changes', '### Recovery', 'Details', '', '## 1.2.2', 'Older')
foreach ($separator in "`n", "`r`n") {
    $section = Get-ReleaseChanges '1.2.3' ($history -join $separator)
    if ($section -cne (@('Changes', '### Recovery', 'Details') -join $separator) -or
        (Get-ReleaseChanges '1.2.2' ($history -join $separator)) -cne 'Older' -or
        (Get-ReleaseChanges '1.2.0' ($history -join $separator))) {
        throw 'Release notes must contain only the matching version and all its subsections.'
    }
}

$routeNotes = @(Get-ReleaseConversionRoutes @{ conversion_routes = @(
    @{ option = '--drive C'; status = 'Restart into WinRE.'; in_help = $true }
    @{ option = '--windows-boot-volume'; status = 'Offline Windows.'; in_help = $true }
    @{ option = '--internal'; status = 'Hidden.'; in_help = $false }
) })
if ($routeNotes.Count -ne 2 -or $routeNotes[0] -cne '- `--drive C` Restart into WinRE.' -or
    $routeNotes[1] -cne '- `--windows-boot-volume` Offline Windows.') {
    throw 'Release notes must describe each public conversion route reported by the packaged executable.'
}

# Exercise the runner's own settling policy. Seed 315781002 left a
# zero-length settings file in a three-entry inventory on hosted x64.
$svi = '{"path":"\\System Volume Information","directory":true}'
$database = '{"path":"\\System Volume Information\\MountPointManagerRemoteDatabase","directory":false,"bytes":64}'
$emptyWp = '{"path":"\\System Volume Information\\WPSettings.dat","directory":false,"bytes":0}'
$fullWp = '{"path":"\\System Volume Information\\WPSettings.dat","directory":false,"bytes":12}'
$emptySvi = @($svi,$database,$emptyWp)
$readySvi = @($svi,$database,$fullWp)
$writing = Get-SoakBaselineState $emptySvi $true 22 22 1 $false $null $false
$retry = Get-SoakBaselineState $emptySvi $true 60 60 1 $true $writing.current $false
$timedOut = Get-SoakBaselineState $emptySvi $true 151 90 2 $true $retry.current $false
$lost = Get-SoakBaselineState @($svi,$database) $true 151 91 2 $true $null $false
$mustWait = Get-SoakBaselineState @($svi,$fullWp) $true 30 30 1 $true $null $false
$first = Get-SoakBaselineState $readySvi $true 64 2 2 $true $null $false
$second = Get-SoakBaselineState $readySvi $true 66 4 2 $true $first.current $false
$changed = Get-SoakBaselineState @($svi,$database,$fullWp.Replace('12','16')) $true 66 4 2 $true $first.current $false
if (!$writing.seen -or $writing.bytes -ne 0 -or $writing.action -ne 'wait' -or $retry.action -ne 'remount' -or
    $timedOut.action -ne 'timeout' -or $lost.action -ne 'timeout' -or $mustWait.initialized -or
    $first.action -ne 'wait' -or $second.action -ne 'ready' -or $changed.action -eq 'ready') {
    throw 'A missing, empty or changing Windows settings record cannot establish the hosted baseline'
}
$neverMade = Get-SoakBaselineState @($svi) $false 46 2 3 $false $null $false
$neverMadeAgain = Get-SoakBaselineState @($svi) $false 49 5 3 $false $neverMade.current $false
$long = Get-SoakBaselineState $readySvi $true 175 175 1 $false $null $false
$confirmed = Get-SoakBaselineState $readySvi $true 351 351 1 $true $long.current $true
$failed = Get-SoakBaselineState $emptySvi $true 351 351 1 $true $long.current $true
if ($neverMade.action -ne 'wait' -or $neverMadeAgain.action -ne 'ready' -or
    $long.action -ne 'confirm' -or $confirmed.action -ne 'ready' -or $failed.action -ne 'timeout') {
    throw 'Hosted baseline requires two consistent initialized inventories, including slow captures'
}
# A storage service that runs writes the file sooner or later, so no baseline
# without it before 150 seconds. The file came 61 seconds after the first
# mount in run 50992222016, 11 seconds after a baseline without it (#576).
$late = @(foreach ($at in @(20, 20, 1), @(43, 18, 2), @(50, 25, 2), @(84, 59, 2), @(85, 60, 2), @(151, 60, 3)) {
    (Get-SoakBaselineState @($svi) $false $at[0] $at[1] $at[2] $false $null $false $true).action
})
$arrived = Get-SoakBaselineState @($svi,$fullWp) $false 62 37 2 $false $null $false $true
$arrivedAgain = Get-SoakBaselineState @($svi,$fullWp) $false 64 39 2 $true $arrived.current $false $true
$none = Get-SoakBaselineState @($svi) $false 153 62 3 $false $neverMade.current $true $true
if (($late -join ' ') -cne 'remount wait wait wait remount confirm' -or $arrived.action -ne 'wait' -or
    $arrivedAgain.action -ne 'ready' -or $none.action -ne 'ready') {
    throw "A running storage service was not waited for: $($late -join ' '), $($arrived.action), $($arrivedAgain.action), $($none.action)"
}

foreach ($duration in 165, 254) {
    $absent = @($svi, $database)
    $slow = Get-SoakBaselineState $absent $true $duration $duration 1 $false $null $false
    $again = Get-SoakBaselineState $absent $true 510 255 2 $false $null $false
    $match = Get-SoakBaselineState $absent $true 765 510 2 $false $again.current $true
    $different = Get-SoakBaselineState $readySvi $true 765 510 2 $false $again.current $true
    $incomplete = Get-SoakBaselineState @($svi) $true 510 255 2 $false $null $false
    $empty = Get-SoakBaselineState $emptySvi $true $duration $duration 1 $false $null $false
    if ($slow.action -ne 'remount' -or $slow.initialized -or $again.action -ne 'confirm' -or
        $match.action -ne 'ready' -or $different.action -ne 'timeout' -or
        $incomplete.action -ne 'timeout' -or $empty.action -ne 'timeout') {
        throw "Slow baseline at $duration seconds must remount once and confirm a stable inventory"
    }
}

$decideListing = [scriptblock]::Create((Get-Content -LiteralPath "$PSScriptRoot/../../lab/guest/Get-FixtureListingState.ps1" -Raw))
$requiredFiles = @('WPSettings.dat', 'IndexerVolumeGuid')
$fixtureRows = @('{"path":"\\System Volume Information\\WPSettings.dat"}', '{"path":"\\System Volume Information\\IndexerVolumeGuid"}')
$longCapture = & $decideListing $fixtureRows $requiredFiles $null $true $true
$firstCapture = & $decideListing $fixtureRows $requiredFiles $null $false $true
$secondCapture = & $decideListing $fixtureRows $requiredFiles $firstCapture.current $false $true
$changedRows = @($fixtureRows[0], '{"path":"\\System Volume Information\\IndexerVolumeGuid","changed":123}')
$replaced = & $decideListing $changedRows $requiredFiles $firstCapture.current $false $true
$incomplete = & $decideListing @($fixtureRows[0]) $requiredFiles $null $false $true
$expired = & $decideListing @() $requiredFiles $null $true $true
if ($longCapture.action -ne 'finish' -or $longCapture.settled -or $longCapture.missing.Count -or
    $firstCapture.action -ne 'repeat' -or $secondCapture.action -ne 'finish' -or !$secondCapture.settled -or
    $replaced.action -ne 'repeat' -or $replaced.settled -or
    $incomplete.action -ne 'remount' -or $incomplete.missing[0] -ne 'IndexerVolumeGuid' -or
    $expired.action -ne 'finish' -or $expired.settled -or $expired.missing.Count -ne 2) {
    throw 'Data listing readiness lost the last capture or remounted without a missing file and time to check it'
}

$fixtureCount = Get-RunningDataListingCount 0 '{"objects":12}' 10
$dataListing = @{ capture_exit = 0; after = '{"objects":13}'; exit = 0
    summary = '{"before_objects":12,"after_objects":13,"identical":true,"differences":0}' }
if ($fixtureCount -ne 12 -or !(Test-RunningDataListing $fixtureCount $dataListing 10)) {
    throw 'An identical WinRE data listing may include short-name links on ReFS'
}
if ((Get-RunningDataListingCount 1 '{"objects":12}' 10) -or
    (Get-RunningDataListingCount 0 '{"objects":9}' 10) -or
    (Test-RunningDataListing 11 $dataListing 10)) {
    throw 'WinRE accepted a failed, short or mismatched baseline listing'
}
foreach ($change in @(
    @{ capture_exit = 1 }, @{ exit = 2 }, @{ exit = $null }, @{ summary = '{' },
    @{ after = '{"objects":12}' },
    @{ summary = '{"before_objects":12,"after_objects":13,"identical":false,"differences":2}' },
    @{ summary = '{"before_objects":12,"after_objects":13,"identical":true,"differences":1}' }
)) {
    $badListing = $dataListing.Clone()
    foreach ($key in $change.Keys) { $badListing[$key] = $change[$key] }
    if (Test-RunningDataListing $fixtureCount $badListing 10) {
        throw "WinRE accepted incomplete or differing data evidence for $($change.Keys)"
    }
}

$cut = @{ hold_at = 'apply-mid-ranges'; hold_reported = $true; recovered_after_it = $true
    recovery_mode = Get-RunningRecoveryMode 'The recovery finished: the volume is converted.' }
$observed = Get-QualificationInterruption 'running' 'c-cut-apply-mid' @{ cut = $cut }
if ($observed.hold -cne 'apply-mid-ranges' -or $observed.reached_hold -ne $true -or
    $observed.kind -cne 'vm-turned-off' -or $observed.recovery -cne 'resume') {
    throw 'Running-Windows interruption lost its reported hold or recovery'
}
$cut.hold_reported = $false
$cut.recovered_after_it = $false
$observed = Get-QualificationInterruption 'running' 'c-cut-apply-mid' @{ cut = $cut }
if ($observed.reached_hold -ne $false -or $null -ne $observed.recovery) {
    throw 'Running-Windows interruption claimed a missed hold or unobserved recovery'
}
$cut.hold_at = 'none'
$cut.recovered_after_it = $true
$cut.recovery_mode = Get-RunningRecoveryMode 'The recovery finished: the run had not started writing, and the volume is NTFS as it was.'
$observed = Get-QualificationInterruption 'running' 'c-cut-preparation' @{ cut = $cut }
if ($null -ne $observed.hold -or $null -ne $observed.reached_hold -or $observed.recovery -cne 'cancel' -or
    (Get-RunningRecoveryMode 'The recovery put the NTFS volume back.') -cne 'rollback') {
    throw 'Timed preparation cancellation was reported as a named hold'
}
$temp = [IO.Path]::GetTempPath()
$root = Join-Path $temp ('n2r-release-check-' + [guid]::NewGuid().ToString('N'))
$candidate = Join-Path $root 'candidate'
$evidence = Join-Path $root 'evidence'
$bin = Join-Path $candidate 'bin'
$null = New-Item -ItemType Directory -Path $bin, $evidence -Force

function Save-Json($Value, [string]$Path) {
    $null = New-Item -ItemType Directory -Path (Split-Path -Parent $Path) -Force
    ConvertTo-Json -InputObject $Value -Depth 12 -Compress | Set-Content -LiteralPath $Path -Encoding utf8
}
function Invoke-Gate([string]$Name, [string]$ErrorPattern) {
    $failure = $null
    $output = Join-Path $root $Name
    try {
        & "$PSScriptRoot\Confirm-ReleaseQualification.ps1" -Candidate $candidate -Evidence $evidence -Output $output `
            -Commit $identity.commit -Request $identity.request -Tag $identity.tag
    } catch { $failure = $_ }
    if ($ErrorPattern) {
        if (-not $failure -or "$failure" -notmatch $ErrorPattern -or (Test-Path -LiteralPath $output)) { throw "$Name did not fail closed: $failure" }
    } elseif ($failure -or -not (Test-Path -LiteralPath (Join-Path $output 'QUALIFICATION.json'))) { throw "$Name failed: $failure" }
}

function Test-ReleaseArchive([string]$Qualification) {
    $distribution = Join-Path $root 'distribution'
    $null = New-Item -ItemType Directory -Path $distribution
    $archive = Join-Path $distribution 'candidate.zip'
    $reports = 'QUALIFICATION.json', 'QUALIFICATION.md' | ForEach-Object { Join-Path $Qualification $_ }
    Copy-Item -LiteralPath $reports -Destination $distribution
    $stage = Join-Path $root 'archive-stage'
    $null = New-Item -ItemType Directory -Path (Join-Path $stage 'docs') -Force
    $files = @(Get-ChildItem -LiteralPath $bin -File | ForEach-Object FullName) + $reports
    Copy-Item -LiteralPath $files -Destination $stage
    $source = Join-Path $PSScriptRoot '../..'
    foreach ($name in Get-ReleaseArchiveSourceDocuments $source) {
        Copy-Item -LiteralPath (Join-Path $source $name) -Destination (Join-Path $stage $name)
    }
    foreach ($name in 'RELEASE-NOTES.md', 'capabilities.json') {
        $path = Join-Path $distribution $name
        Set-Content -LiteralPath $path -Value $name
        Copy-Item -LiteralPath $path -Destination $stage
    }
    Compress-Archive -Path (Join-Path $stage '*') -DestinationPath $archive
    $archiveHash = (Get-FileHash -LiteralPath $archive -Algorithm SHA256).Hash.ToLowerInvariant()
    "$archiveHash  candidate.zip" | Set-Content -LiteralPath "$archive.sha256"

    function Check-Archive([string]$ErrorPattern) {
        $failure = $null
        try {
            & "$PSScriptRoot/Confirm-ReleaseArchive.ps1" -Archive $archive -Candidate $candidate -Qualification $Qualification
        } catch { $failure = $_ }
        if ($ErrorPattern) {
            if (-not $failure -or "$failure" -notmatch $ErrorPattern) { throw "Archive should have been rejected: $failure" }
        } elseif ($failure) { throw "Valid archive was rejected: $failure" }
    }

    Check-Archive
    # A link may work in the checkout yet lead nowhere in the published ZIP.
    # Resolve local Markdown targets relative to the document in the package.
    $zip = [IO.Compression.ZipFile]::OpenRead($archive)
    try {
        foreach ($entry in $zip.Entries | Where-Object FullName -like '*.md') {
            $reader = [IO.StreamReader]::new($entry.Open())
            try { $text = $reader.ReadToEnd() } finally { $reader.Dispose() }
            $directory = Split-Path -Parent (Join-Path $stage $entry.FullName)
            foreach ($link in [regex]::Matches($text, '\]\(([^#\s)]+)')) {
                $target = $link.Groups[1].Value
                if ($target -match '://|^mailto:') { continue }
                $path = [IO.Path]::GetFullPath($target, $directory)
                $name = [IO.Path]::GetRelativePath($stage, $path).Replace('\','/')
                if (!$zip.GetEntry($name)) { throw "Missing ZIP link target $name in $($entry.FullName)" }
            }
        }
    } finally { $zip.Dispose() }
    "$archiveHash  other.zip" | Set-Content -LiteralPath "$archive.sha256"
    Check-Archive 'Published archive checksum differs from the verified ZIP'
    "$archiveHash  candidate.zip" | Set-Content -LiteralPath "$archive.sha256"
    $published = Join-Path $distribution 'QUALIFICATION.json'
    Add-Content -LiteralPath $published -Value 'changed'
    Check-Archive 'Published qualification file differs for QUALIFICATION\.json'
    Copy-Item -LiteralPath (Join-Path $Qualification 'QUALIFICATION.json') -Destination $distribution -Force

    $zip = [IO.Compression.ZipFile]::Open($archive, [IO.Compression.ZipArchiveMode]::Update)
    try { $zip.GetEntry('QUALIFICATION.md').Delete() } finally { $zip.Dispose() }
    Check-Archive 'Expected one ZIP entry named QUALIFICATION\.md'
    $zip = [IO.Compression.ZipFile]::Open($archive, [IO.Compression.ZipArchiveMode]::Update)
    try {
        $writer = [IO.StreamWriter]::new($zip.CreateEntry('QUALIFICATION.md').Open())
        try { $writer.Write('changed') } finally { $writer.Dispose() }
    } finally { $zip.Dispose() }
    Check-Archive 'ZIP entry differs for QUALIFICATION\.md'

    $zip = [IO.Compression.ZipFile]::Open($archive, [IO.Compression.ZipArchiveMode]::Update)
    try {
        $zip.GetEntry('QUALIFICATION.md').Delete()
        $null = [IO.Compression.ZipFileExtensions]::CreateEntryFromFile(
            $zip, (Join-Path $Qualification 'QUALIFICATION.md'), 'QUALIFICATION.md')
        $null = $zip.CreateEntry('extra.txt')
    } finally { $zip.Dispose() }
    Check-Archive 'Unexpected ZIP entry: extra\.txt'
    $zip = [IO.Compression.ZipFile]::Open($archive, [IO.Compression.ZipArchiveMode]::Update)
    try {
        $zip.GetEntry('extra.txt').Delete()
        $null = $zip.CreateEntry('Ntfs2refs.exe')
    } finally { $zip.Dispose() }
    Check-Archive 'Expected one ZIP entry named ntfs2refs\.exe'
}

try {
    $hashes = @{}
    foreach ($file in 'ntfs2refs.exe', 'lab-volume-manifest.exe', 'ntfs2refs-recovery.exe') {
        $path = Join-Path $bin $file
        Set-Content -LiteralPath $path -Value $file
        $hashes[$file] = (Get-FileHash -LiteralPath $path).Hash.ToLowerInvariant()
    }
    $identity = @{ schema = 1; tag = '0.0.5'; commit = '1' * 40; request = '123-1'; hashes = $hashes }
    Save-Json $identity (Join-Path $candidate 'candidate.json')
    $targetVolume = '\\?\Volume{11111111-1111-1111-1111-111111111111}'
    $otherVolume = '\\?\Volume{22222222-2222-2222-2222-222222222222}'
    $hosted = @{ converter_sha256 = $hashes['ntfs2refs.exe']; listing_tool_sha256 = $hashes['lab-volume-manifest.exe']
        manifest_matches = $true; refs_version = '3.14'; cleanup_ok = $true; outcome = 'converted'; terminated = $true
        passed = $true; failures = @(); retention = 'not requested'; events = @()
        event_observation = @{ schema = 2; reads = 2; completed = $true; started_utc = '2026-11-26T00:00:00Z'; ended_utc = '2026-11-26T00:01:00Z'
            target = @{ image = 'C:/test/image.vhdx'; disk_number = 5; disk_id = 'disk-five'; volume_id = $targetVolume
                partition_guid = '33333333-3333-3333-3333-333333333333'; aliases = @($targetVolume); other_aliases = @($otherVolume) }
            detach = @{ schema = 1; image = 'C:/test/image.vhdx'; disk_number = 5; disk_id = 'disk-five'; volume_id = $targetVolume
                partition = '33333333-3333-3333-3333-333333333333'; other_disk_numbers = @(0, 1)
                started_utc = '2026-11-26T00:00:55.300Z'; finished_utc = '2026-11-26T00:00:58Z'
                cache_flushed = $true; volumes_absent = $true; verified_detached = $true } } }
    $nativeRows = @{}
    foreach ($case in $NativeRegressionCases.Keys) {
        $spec = $NativeRegressionCases[$case]
        $row = $hosted + @{ case_id = $case; seed = ($spec.Soak.Seed ?? 315781002); profile = ($spec.Soak.Profile ?? 'convert')
            scenario = ($spec.Soak.Scenario ?? 'seeded'); refs_cluster = ($spec.Soak.TargetClusterBytes ?? 4096)
            hold_at = ($spec.Hold ?? ''); reached_hold = [bool]$spec.Hold; recovery_mode = ($spec.Recovery ?? 'none')
            end_after_seconds = 0; attached_before_cleanup = @() }
        if ($spec.NtfsClusterBytes) { $row.ntfs_cluster = $spec.NtfsClusterBytes }
        if ($spec.Verify) { $row.verify = $spec.Verify }
        $row.outcome = $spec.Outcome
        $row.terminated = [bool]$spec.Hold
        if ($case -eq 'rollback') {
            $receipt = @{
                kind = 'resource-allocation-recovery-v1'; direction = 'rollback'; initial_lifecycle = 'apply_intent'
                ntfs_mounted = $true; journal_aborted = $true
                source = @{ disk_number = 5; identity = @{ partition_guid = '{33333333-3333-3333-3333-333333333333}' } }
                source_fingerprint_verified = $true; restore_required_selected_bytes_verified = $true
                verified_source_free_bytes = 4096; selected_replay = @{ selected_bytes = 12288; old_restoration_bytes = 8192 }
            }
            $row.rollback_proof = Get-SoakRollbackProof $receipt
            $proof = $row.rollback_proof.Clone()
            $proof.verified_source_free_bytes = 0
            $proof.old_restoration_bytes = $null
            if (!(Test-SoakRollbackProof $proof $row.event_observation.target)) { throw 'Refused a rollback with no omissions' }
            foreach ($bad in @(
                @('verified_source_free_bytes', -4096), @('verified_source_free_bytes', 16384),
                @('verified_source_free_bytes', 0), @('old_restoration_bytes', $null), @('old_restoration_bytes', 4096),
                @('verified_source_free_bytes', 1), @('verified_source_free_bytes', '4096'),
                @('source_fingerprint_verified', 'true'), @('restore_required_selected_bytes_verified', $false),
                @('disk_number', 4), @('partition_guid', '11111111-1111-1111-1111-111111111111')
            )) {
                $proof = $row.rollback_proof.Clone()
                $proof[$bad[0]] = $bad[1]
                if (Test-SoakRollbackProof $proof $row.event_observation.target) { throw "Accepted invalid rollback evidence for $($bad[0])" }
            }
        }
        if ($case -in 'abandoned-shadow','abandoned-partition','cancel','cancel-preparation','cancel-observation') {
            $image = 'C:/test/0123456789abcdef0123456789abcdef/shadow.vhdx'
            if ($case -like 'abandoned-*') {
                $row.attached_before_cleanup = @($image)
                $row.working_image_probe = @{ image=$image; disk_number=6; disk_id='working-six'; exit=0; remained_attached=$true }
            } else {
                $row.attached_before_recovery = @($image)
            }
            $row.event_observation = $hosted.event_observation + @{
                working_detach=@{ schema=1; image=$image; disk_number=6; disk_id='working-six'; other_disk_numbers=@(0,1)
                    started_utc='2026-11-26T00:00:53.000Z'; finished_utc='2026-11-26T00:00:55.200Z'; verified_detached=$true }
            }
        }
        $nativeRows[$case] = $row
        Save-Json $row (Join-Path $evidence "native-$case/regression.json")
    }
    function Save-SoakFixture([string]$Profile, $Row) {
        $dir = Join-Path $evidence "soak-records-$Profile"
        $path = Join-Path $dir 'rounds.jsonl'
        Save-Json $Row $path
        Save-Json @{ schema = 1; workflow_run = '123'; workflow_attempt = '1'; profiles = @($Profile); minutes = 5; round_limit = 0
            first_seed = $Row.seed; rounds = 1; stop_reason = 'duration'; elapsed_seconds = 303
            rows_sha256 = (Get-FileHash -LiteralPath $path).Hash.ToLowerInvariant() } (Join-Path $dir 'campaign.json')
    }
    $soakRows = @{}
    foreach ($case in 'convert', 'many', 'resume', 'rollback', 'cancel') {
        $round = $nativeRows[$case].Clone()
        if ($case -eq 'cancel') {
            $null = $round.Remove('attached_before_recovery')
            $round.event_observation = $hosted.event_observation
        }
        $plan = Get-SeededSoakPlan $round.seed $case
        $round.verify = $plan.verify
        $round.hold_at = $plan.hold_at
        $round.reached_hold = [bool]$plan.hold_at
        $round.end_after_seconds = $plan.end_after_seconds
        $round.round = 1
        $soakRows[$case] = $round
        Save-SoakFixture $case $round
    }
    $cases = @(foreach ($name in 'fixture10', 'admin-fixture40', 'full-system', 'apply-mid-resume', 'apply-mid-rollback', 'seal-recorded-resume', 'handoff-sealed-resume', 'verify-readonly-rollback', 'torn-handoff-resume', 'vm-verify-passed-rollback', 'vm-thorough-verify-passed-resume', 'vm-thorough-verify-passed-rollback', 'lived-in', 'lived-in-64k', 'std-4k', 'std-64k', 'devdrive', 'restart-convert', 'restart-cancel', 'restart-refs-refusal', 'integrity-native-idle', 'integrity-converted-idle', 'integrity-native-loaded', 'integrity-converted-loaded', 'integrity-lived-in', 'integrity-event-131') {
        $outcome = switch -Wildcard ($name) {
            '*fixture*' { 'converted-not-booted' }
            '*-resume' { 'RESUMED-NOT-BOOTED' }
            '*-rollback' { 'ROLLED-BACK-NOT-BOOTED' }
            'restart-cancel' { 'cancelled-volume-as-before' }
            'restart-refs-refusal' { 'refused-source-unchanged' }
            'integrity-native-*' { 'control-passed' }
            default { 'converted' }
        }
        @{ case_id = $name; outcome = $outcome; expected = $outcome; passed = $true; manifest = 'identical'; exact_manifest = $true
            verify = 'fast'; reached_hold = $true; interruption = 'process-termination'; recovery = 'resume'
            reboot_use = $true; cleanup_ok = $true; integrity_events = @(); guest_bugchecks = 0
            integrity_event_scope = @{ completed = $true; started_utc = '2026-11-24T12:00:00Z'; ended_utc = '2026-11-24T12:01:00Z'
                partition = '87480000-1234-1234-1234-000000000001'; aliases = @('\\?\Volume{87480000-1234-1234-1234-000000000002}\')
                snapshot = if ($name -like 'integrity-*' -and $name -notlike 'integrity-native-*') {
                    @{ schema=1; partition='87480000-1234-1234-1234-000000000001'; verified_detached=$true; locked_and_dismounted=$true
                        started_utc='2026-11-24T12:00:02Z'; detached_utc='2026-11-24T12:00:04Z'; finished_utc='2026-11-24T12:00:06Z'
                        disk_number=7; other_disk_numbers=@(0,1); file_id='b'*32; disk_id='source'; sha256='c'*64; bytes=1MB }
                }
                other_aliases = @('\\?\Volume{87480000-1234-1234-1234-000000000003}\')
                detach = @{ schema = 1; verified_detached = $true; partition = '87480000-1234-1234-1234-000000000001'
                    disk_number = 5; other_disk_numbers = @(0, 1)
                    started_utc = '2026-11-24T12:00:55Z'; finished_utc = '2026-11-24T12:00:58Z' } } }
    })
    $holds = @{'apply-mid-resume'='apply-mid-ranges'; 'apply-mid-rollback'='apply-mid-ranges'; 'seal-recorded-resume'='apply-seal-recorded';
        'handoff-sealed-resume'='handoff-sealed'; 'verify-readonly-rollback'='verify-source-readonly'; 'torn-handoff-resume'='verify-passed'; 'vm-verify-passed-rollback'='verify-passed';
        'vm-thorough-verify-passed-resume'='verify-passed'; 'vm-thorough-verify-passed-rollback'='verify-passed'; 'restart-cancel'='restart-after-arm' }
    foreach ($row in $cases) {
        $row.hold = $holds[$row.case_id]
        if ($row.case_id -like 'vm-*') { $row.interruption = 'vm-turned-off' }
        if ($row.case_id -like 'restart-*') {
            $row.route = 'restart'
            $null = $row.Remove('cleanup_ok')
            $row.cleanup_outcome = 'working storage retained by harness'
        } elseif ($row.outcome -like '*-not-booted') {
            $row.route = 'boot'
        }
        if ($row.case_id -like '*-rollback' -or $row.case_id -eq 'restart-cancel') { $row.recovery = 'rollback' }
        if ($row.case_id -eq 'restart-cancel') { $row.interruption = 'injected failure'; $row.working_filesystem = 'NTFS' }
        if ($row.case_id -eq 'restart-convert') { $row.working_filesystem = 'NTFS' }
        if ($row.case_id -eq 'restart-refs-refusal') { $row.working_filesystem = 'ReFS'; $row.scratch_refusal = $true }
        if ($row.case_id -like 'vm-thorough-*') { $row.verify = 'thorough' }
    }
    foreach ($mode in 'resume', 'rollback') {
        $outcome = if ($mode -eq 'resume') { 'resumed' } else { 'rolled-back' }
        $cases += @{
            case_id = "restart-postflush-$mode"; route = 'restart'; verify = 'fast'; passed = $true
            outcome = $outcome; expected = $outcome; manifest = 'identical'; working_filesystem = 'NTFS'
            exact_manifest = $mode -ceq 'rollback'
            hold = 'winpe-postflush-before-discovery'; reached_hold = $true; interruption = 'vm-turned-off'; recovery = $mode
            boot = @{ filesystem = 'NTFS'; boot_utc = '2026-11-24T12:00:00Z' }
            restart_power_cut = @{ cut_utc = '2026-11-24T11:57:00Z'; observed_vm_off = $true; previous_boot_utc = '2026-11-24T11:00:00Z' }
            cleanup_outcome = 'working storage retained by harness'
            prompt_wait_seconds = if ($mode -eq 'resume') { 186 } else { 1 }
            postflush = @{ native_bytes_written = 4096; delayed_discovery_bytes = 4096; released = $false
                flush_and_pending_readback_succeeded = $true; native_writer_revalidation_succeeded = $true; discovery_write_not_requested = $true }
        }
    }
    $torn = $cases | Where-Object { $_.case_id -eq 'torn-handoff-resume' }
    $torn.simulated_torn_marker = $true; $torn.torn_marker_settled = $true
    $boot = $cases | Where-Object { $_.case_id -eq 'full-system' }
    $boot.outcome = 'BOOTED-ON-REFS'; $boot.expected = $boot.outcome; $boot.manifest = 'identical'; $boot.refs = '3.14'
    $boot.route = 'boot'; $boot.windows = '26300'; $boot.windows_edition = 48; $boot.windows_revision = 9457
    $boot.observed_target_format = 'dev-drive'; $boot.observed_target_clusters = 4096; $boot.observed_target_sectors = 512
    $partitionId = [guid]::NewGuid().ToString('B')
    $booted = @{ filesystem = 'ReFS'; disk = 0; disks = @(@{ Number = 0 }); partition = 3; cluster_bytes = 4096; secure_boot = $true
        system_drive = 'C:'; health = 'Healthy'; newer_than_control_boot = $true; partition_guid = $partitionId; windows_directory = 'C:\Windows'
        build = '26300'; windows_edition = 48; windows_revision = 9457; refs_version = '3.14'; sector_bytes = 512
        signatures = @(
            @{ file = 'System32\winload.efi'; status = 'Valid'; signer = 'CN=Microsoft Windows, O=Microsoft Corporation'; sha256 = '1' * 64 },
            @{ file = 'System32\drivers\refs.sys'; status = 'Valid'; signer = 'CN=Microsoft Windows, O=Microsoft Corporation'; sha256 = '2' * 64 }
        ) }
    $originalBoot = @{ guest = @{ source_partition=3; source_guid=$partitionId }
        boot = @{ observed=$booted; desktop_checked=$true; reached_windows=$true; desktop=@{ shell=$true; user='LabAdmin' } } }
    $boot.boot = Get-Disk0QualificationRecord $originalBoot
    $export = $boot.boot | ConvertTo-Json -Depth 8
    if (!$boot.boot.original_partition -or !$boot.boot.desktop_verified -or $export -match 'LabAdmin|windows_directory' -or
        $export.Contains($partitionId)) { throw 'Incorrect public projection of the private boot observation' }
    $originalBoot.guest.source_guid = [guid]::NewGuid()
    $originalBoot.boot.desktop_checked = $false
    $mismatchBoot = Get-Disk0QualificationRecord $originalBoot
    if ($mismatchBoot.original_partition -or $mismatchBoot.desktop_verified) { throw 'Exported an unproven boot' }
    $data = $cases | Where-Object { $_.case_id -eq 'lived-in' }
    $data.route = 'data'; $data.windows = '26300'; $data.windows_edition = 48; $data.refs = '3.14'
    $data.observed_target_format = 'dev-drive'; $data.observed_target_clusters = 4096
    $running = Get-QualificationInterruption 'running' 'c-cut-apply-mid' @{ cut = @{
        hold_at = 'apply-mid-ranges'; hold_reported = $true; recovered_after_it = $true
        recovery_mode = Get-RunningRecoveryMode 'The recovery finished: the volume is converted.'
    } }
    $cases += @{
        case_id = 'c-cut-apply-mid'; route = 'running'; passed = $true
        expected = 'CUT-RECOVERED-TO-REFS'; outcome = 'CUT-RECOVERED-TO-REFS'; verify = 'thorough'
        hold = $running.hold; reached_hold = $running.reached_hold; interruption = $running.kind; recovery = $running.recovery
        boot = @{ filesystem = 'ReFS'; cluster_bytes = 4096 }
    }
    $restartProfile = $cases | Where-Object case_id -EQ 'restart-convert'
    $restartProfile.route = 'restart'; $restartProfile.windows = 26100; $restartProfile.windows_edition = 7; $restartProfile.windows_revision = 2886
    $restartProfile.refs = '3.14'; $restartProfile.observed_target_format = 'dev-drive'; $restartProfile.observed_target_clusters = 4096
    $restartProfile.observed_target_sectors = 512
    $resumedProfile = $cases | Where-Object case_id -EQ 'restart-postflush-resume'
    $resumedProfile.windows = 26100; $resumedProfile.windows_edition = 7; $resumedProfile.windows_revision = 2886
    $resumedProfile.refs = '3.14'; $resumedProfile.observed_target_format = 'dev-drive'; $resumedProfile.observed_target_clusters = 4096
    $resumedProfile.observed_target_sectors = 512
    foreach ($mode in 'resume', 'rollback') {
        $source = $cases | Where-Object case_id -EQ "restart-postflush-$mode"
        $client = $source.Clone()
        $client.postflush = $source.postflush.Clone()
        $client.boot = $source.boot.Clone()
        $client.case_id = "restart-w11-postflush-$mode"
        $client.windows = 26300; $client.windows_edition = 48; $client.windows_revision = 9457
        $client.boot.windows_build = 26300; $client.boot.windows_edition = 48; $client.boot.windows_revision = 9457
        $client.restart_fixture = @{ windows_build = 26300; windows_edition = 48; windows_revision = 9457 }
        $client.prompt_wait_seconds = 1
        $cases += $client
    }
    foreach ($case in Get-VerifiedRestartCases) {
        $source = $cases | Where-Object case_id -EQ "restart-w11-postflush-$($case.recovery)"
        $verified = $source.Clone()
        $verified.Remove('postflush')
        $verified.case_id = $case.case_id
        $verified.verify = $case.verify
        $verified.hold = $case.hold
        $verified.exact_manifest = $case.recovery -ceq 'rollback'
        $verified.verified_source = @{ disk_guid = '52ab4bae-0fd4-40cc-9d06-6819cd8df7a3'; partition_guid = '71c07f5c-8a3f-4e36-9e40-5f59673dcf02'
            partition_offset = 32GB; partition_bytes = 2GB }
        $verified.verified_returned_source = $verified.verified_source.Clone()
        $verified.verified_handoff = @{
            kind = 'offline-prepared-readonly-verification-stop-v1'
            source = $verified.verified_source.Clone()
            partition_offset = 32GB; partition_bytes = 2GB; selected_sha256 = 'b' * 64
            expected_restored_selected_sha256 = 'a' * 64
            native_objects_verified = 241; retained_map_bindings = 21
            verification_policy = if ($case.verify -eq 'thorough') { 'full_content' } else { 'extent_identity_v1' }
            streams_hashed = if ($case.verify -eq 'thorough') { 140 } else { 120 }
            streams_without_content_baseline = if ($case.verify -eq 'thorough') { 0 } else { 20 }
            read_only_verification_completed = $true; handoff_write_started = $false
        }
        $verified.verified_terminal_results = @(@{
            kind = if ($case.recovery -eq 'resume') { 'actual-cold-verified-before-handoff-v2' } else { 'actual-cold-ABT-native-before-writable-v1' }
            source = $verified.verified_source.Clone()
            replay_closed = $true; actual_native_and_maps_before_writable = $true
            selected_sha256 = if ($case.recovery -eq 'resume') { 'b' * 64 } else { 'a' * 64 }
            readonly_native_metadata_objects = 241; retained_map_bindings = 21
            verification_policy = if ($case.recovery -eq 'resume') { $verified.verified_handoff.verification_policy }
            readonly_streams_hashed = if ($case.recovery -eq 'resume') { $verified.verified_handoff.streams_hashed } else { 0 }
            readonly_streams_without_content_baseline = if ($case.recovery -eq 'resume') { $verified.verified_handoff.streams_without_content_baseline } else { 0 }
            partition_attributes_restored = $true; original_boot_selection_verified = $true; unrelated_boot_entries_preserved = $true
        })
        if ($case.hold -ceq 'winpe-after-verified-handoff') {
            $verified.verified_handoff = @{
                kind = 'offline-prepared-durable-handoff-stop-v1'; source = $verified.verified_source.Clone()
                selected_sha256 = 'b' * 64; handoff_durable = $true; native_read_only = $true; normal_boot_restoration_started = $false
            }
            $verified.verified_terminal_results[0].kind = 'actual-cold-HND-native-before-writable-v1'
            $verified.verified_terminal_results[0].native_bytes_written = 0
            $verified.durable_rollback_probe_exit = 1
            $verified.durable_rollback_refusals = @(@{
                kind = 'offline-prepared-durable-handoff-rollback-refused-v1'; source = $verified.verified_source.Clone()
                selected_sha256 = 'b' * 64; handoff_durable = $true; payload_writer_issued = $false
            })
        }
        if ($case.hold -ceq 'winpe-torn-verified-handoff') {
            $verified.verified_handoff = @{
                kind = 'offline-prepared-torn-handoff-injected-v1'; journal_offset = 0; prefix_bytes = 512
                marker_sha256 = 'c' * 64; selected_sha256 = 'b' * 64
            }
            $verified.torn_handoff_settlement = @{
                kind = 'offline-prepared-torn-handoff-settled-v1'; source = $verified.verified_source.Clone()
                selected_new_bytes_verified = $true; selected_sha256 = 'b' * 64
                settled = @{ marker = 'handoff'; settled_as = 'not written'; journal_offset = 0; found_sha256 = 'c' * 64 }
            }
            $verified.verified_terminal_results[0].native_bytes_written = 0
        }
        if ($case.hold -ceq 'winpe-fail-final-verification') {
            $verified.verified_handoff.kind = 'offline-prepared-final-verification-failure-v1'
            $verified.verified_handoff.observed_native_objects = 241
            $verified.verified_handoff.read_only_verification_completed = $false
        }
        $cases += $verified
    }
    $eventFixture = $cases | Where-Object case_id -eq 'integrity-event-131'
    $eventFixture.route = 'integrity'; $eventFixture.windows = 26300; $eventFixture.windows_edition = 48
    $eventFixture.observed_target_format = 'dev-drive'; $eventFixture.observed_target_clusters = 4096
    $eventFixture.integrity_fixture = @{
        content = 'lived-in'; directory_entries = 4000; check_agrees = $true; source_bytes = 50GB
        ntfs_sector_bytes = 512; ntfs_cluster_bytes = 4096; ntfs_record_bytes = 1024
        mounted_refs_clusters = 4096; refs_version = '3.14'
    }
    $acceptance = @{ steps = @(
        @{ step = 'fill the volume and free it'; ok = $true; started_utc = '2026-11-24T12:00:00Z'; finished_utc = '2026-11-24T12:00:30Z' }
        @{ step = 'mount again'; ok = $true; started_utc = '2026-11-24T12:00:31Z'; finished_utc = '2026-11-24T12:00:36Z' }
    ) }
    $eventFixture.integrity_clock = @{
        before = @{ host_before_utc = '2026-11-24T11:59:59Z'; guest_utc = '2026-11-24T11:59:58Z'; host_after_utc = '2026-11-24T11:59:59.025Z' }
        after = @{ host_before_utc = '2026-11-24T12:00:38Z'; guest_utc = '2026-11-24T12:00:37Z'; host_after_utc = '2026-11-24T12:00:38.020Z' }
    }
    $cpuBatches = @(
        @{ started_utc = '2026-11-24T11:59:00Z'; finished_utc = '2026-11-24T11:59:01Z'; hashes = 500 }
        @{ started_utc = '2026-11-24T12:00:03Z'; finished_utc = '2026-11-24T12:00:04Z'; hashes = 200 }
        @{ started_utc = '2026-11-24T12:00:32.100Z'; finished_utc = '2026-11-24T12:00:33Z'; hashes = 300 }
    )
    $eventFixture.integrity_windows = @(Get-Integrity131Windows $acceptance $cpuBatches $eventFixture.integrity_clock)
    foreach ($loaded in $cases | Where-Object case_id -in @('integrity-native-loaded', 'integrity-converted-loaded', 'integrity-lived-in')) {
        $loaded.integrity_clock = $eventFixture.integrity_clock
        $loaded.integrity_windows = @(Get-Integrity131Windows $acceptance $cpuBatches $loaded.integrity_clock)
    }
    $wide = $cases | Where-Object case_id -eq 'lived-in-64k'
    $wide.route = 'data'; $wide.windows = '26300'; $wide.windows_edition = 48; $wide.refs = '3.14'
    $wide.observed_target_format = 'dev-drive'; $wide.observed_target_clusters = 65536
    foreach ($server in $cases | Where-Object case_id -in @('std-4k', 'std-64k', 'devdrive')) {
        $server.route = 'data'; $server.windows = '26100'; $server.windows_edition = 79; $server.refs = '3.14'
        $server.observed_target_format = if ($server.case_id -eq 'devdrive') { 'dev-drive' } else { 'standard' }
        $server.observed_target_clusters = if ($server.case_id -eq 'std-64k') { 65536 } else { 4096 }
    }
    foreach ($profile in $cases | Where-Object case_id -in @('lived-in', 'lived-in-64k', 'std-4k', 'std-64k', 'devdrive')) {
        $profile.windows_revision = if ($profile.windows -eq '26300') { 9457 } else { 2886 }
        $profile.observed_target_sectors = 512
        $profile.source_fixture_geometry = @{ ntfs_version = '3.1'; bytes_per_sector = 512; disk_logical_sector = 512; bytes_per_physical_sector = 4096
            bytes_per_cluster = 4096; bytes_per_file_record = 1024 }
    }
    . "$PSScriptRoot/../../lab/GateRoundCases.ps1"
    $gateCases = Get-GateRoundExpectations @('fixtures', 'data', 'full', 'server', 'running')
    foreach ($case in $gateCases.Keys | Where-Object { $_ -notin $cases.case_id }) {
        $cases += @{ case_id = $case; route = Get-GateRoundCaseRoute $case; passed = $true; expected = $gateCases[$case]
            outcome = $gateCases[$case]; manifest = 'identical'; cleanup_ok = $true }
    }
    foreach ($row in $cases | Where-Object route -CEQ 'running') {
        $row.manifest = $null
        $converted = $row.case_id -in 'c-convert', 'c-cut-apply-mid', 'c-cut-verify', 'c-cut-online'
        $row.boot = @{ filesystem = if ($converted) { 'ReFS' } else { 'NTFS' }; health = 'Healthy'; cluster_bytes = 4096
            boot_utc = '2026-11-24T14:00:00Z' }
        if ($converted) {
            $row.windows = 26300; $row.windows_edition = 48; $row.windows_revision = 9457
            $row.refs = '3.14'; $row.observed_target_format = 'dev-drive'
            $row.observed_target_clusters = 4096; $row.observed_target_sectors = 512
        }
    }
    $runningConvert = $cases | Where-Object case_id -CEQ 'c-convert'
    $runningConvert.running_use = @{
        passed = $true; restarts = @('start 1: ReFS Healthy', 'start 2: ReFS Healthy')
        setup_exit = '0xC1900208'
        steps = @(foreach ($step in 'files in a profile', 'Windows checks its own files (sfc)', 'component store (DISM ScanHealth)', 'servicing: enable and disable a feature',
            'Setup compatibility scan from installation media, observed', 'ReFS events') { @{ step = $step; ok = $true } })
    }
    $runningPreparation = $cases | Where-Object case_id -CEQ 'c-cut-preparation'
    $runningPreparation.interruption = 'vm-turned-off'; $runningPreparation.recovery = 'rollback'
    $runningVerify = $cases | Where-Object case_id -CEQ 'c-cut-verify'
    $runningVerify.hold = 'verify-source-readonly'; $runningVerify.reached_hold = $true
    $runningVerify.interruption = 'vm-turned-off'; $runningVerify.recovery = 'resume'
    $runningOnline = $cases | Where-Object case_id -CEQ 'c-cut-online'
    $runningOnline.hold = 'finalize-online'; $runningOnline.reached_hold = $true
    $runningOnline.interruption = 'vm-turned-off'; $runningOnline.recovery = 'resume'
    $unusualGeometryCases = @('512-to-4k', '512-to-64k', '4kn-4k', '4kn-64k-to-64k')
    $unusualGeometryCases += @($unusualGeometryCases | ForEach-Object { "std-$_" })
    $unusualGeometryCases += @('large-records-to-4k', 'large-records-to-64k')
    foreach ($profile in $cases | Where-Object case_id -in $unusualGeometryCases) {
        $server = $profile.case_id.StartsWith('std-')
        $native4k = $profile.case_id -match '4kn'
        $largeRecords = $profile.case_id -like 'large-records-*'
        $profile.windows = if ($server) { 26100 } else { 26300 }
        $profile.windows_edition = if ($server) { 79 } else { 48 }
        $profile.windows_revision = if ($server) { 2886 } else { 9457 }
        $profile.refs = '3.14'
        $profile.observed_target_format = if ($server) { 'standard' } else { 'dev-drive' }
        $profile.observed_target_clusters = if ($profile.case_id.EndsWith('-64k')) { 65536 } else { 4096 }
        $sector = if ($native4k) { 4096 } else { 512 }
        $cluster = if ($native4k) { $profile.observed_target_clusters } elseif ($largeRecords) { 4096 } else { 512 }
        $profile.observed_target_sectors = $sector
        $profile.source_fixture_geometry = @{ ntfs_version = '3.1'; bytes_per_sector = $sector; disk_logical_sector = $sector
            bytes_per_physical_sector = $sector; bytes_per_cluster = $cluster; bytes_per_file_record = if ($largeRecords) { 4096 } else { 1024 } }
    }
    foreach ($row in $cases | Where-Object { $transformationRecoveryCases.Contains($_.case_id) }) {
        $row.hold = 'apply-mid-ranges'; $row.reached_hold = $true; $row.interruption = 'process-termination'
        $row.recovery = if ($row.outcome -eq 'rolled-back') { 'rollback' } else { 'resume' }
        $row.exact_manifest = $row.recovery -eq 'rollback'
        $row.plain_report_fault = @{ original_sha256 = '2' * 64; damaged_sha256 = '3' * 64; worker_sha256 = $hashes['ntfs2refs.exe'] }
        $row.manifest_baseline = if ($row.case_id -cmatch '^(cloud|projfs)-report-') { 'manifest-before-downloaded.jsonl' } else { 'manifest-before.jsonl' }
        if ($requiredRecoveryOmissions.ContainsKey($row.case_id)) { $row.recovery_omissions = @($requiredRecoveryOmissions[$row.case_id]) }
        if ($row.case_id -clike 'efs-report-*') {
            $row.protected_plain_scratch = @{ protected = $true; permissive_parent_verified = $true; copies = 1
                copy_bytes = 5000; copy_directory_checked = $true; shadow_checked = $true }
            $row.scratch_dacl_restored = $true
            $row.preflight_working_directories_left = 0
        }
    }
    $sviResume = $cases | Where-Object case_id -CEQ 'svi-report-resume'
    $sviResume.transformation_facts_fault = @{ original_sha256 = '5' * 64; damaged_sha256 = '6' * 64
        restored_sha256 = '5' * 64; worker_sha256 = $hashes['ntfs2refs.exe']; native_exit = 1; refused = $true }
    $seedDigest = [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData(
        [Text.Encoding]::ASCII.GetBytes('deduplicated text, the same in every file ' * 40000))).ToLowerInvariant()
    foreach ($row in $cases | Where-Object case_id -in 'dedup', 'dedup-report-resume', 'dedup-report-rollback') {
        $row.dedup_content = @{}
        foreach ($phase in 'optimized_source', 'returned_volume') {
            $row.dedup_content[$phase] = @(foreach ($i in 1..4) { @{ path = "\feature-dedup\dedup-$i.bin"; sha256 = $seedDigest } })
        }
    }
    $wofAlgorithms = [ordered]@{ xpress4k = 0; lzx = 1; xpress8k = 2; xpress16k = 3; downloaded = 0 }
    foreach ($row in $cases | Where-Object case_id -in 'wof-plain', 'wof-report-resume', 'wof-report-rollback') {
        $row.wof_content = @{
            source = @(foreach ($name in $wofAlgorithms.Keys) {
                $file = @{ path = "\feature-wof\wof-$name.bin"; wof_algorithm = $wofAlgorithms[$name]; bytes = 721234; sha256 = '9' * 64 }
                if ($name -eq 'downloaded') { $file.streams = @(@{ name = ':Zone.Identifier:$DATA'; bytes = 28; sha256 = '8' * 64 }) }
                $file
            })
        }
        $row.wof_content.returned_volume = @(foreach ($file in $row.wof_content.source) {
            $returned = $file.Clone()
            if ($row.outcome -cne 'rolled-back') { $returned.wof_algorithm = $null }
            $returned
        })
    }
    foreach ($row in $cases) {
        $row.converter_sha256 = $hashes['ntfs2refs.exe']
        if ($row.route -ne 'running') { $row.listing_tool_sha256 = $hashes['lab-volume-manifest.exe'] }
        if ($row.route -eq 'restart') { $row.recovery_sha256 = $hashes['ntfs2refs-recovery.exe'] }
    }
    # The public release runs before any private receipts are present.
    # Its report must neither require nor claim a private Windows boot.
    $hostedOnly = Join-Path $root 'without-lab'
    $gateArguments = @{ Candidate=$candidate; Evidence=$evidence; Output=$hostedOnly
        Commit=$identity.commit; Request=$identity.request; Tag=$identity.tag }
    & "$PSScriptRoot\Confirm-ReleaseQualification.ps1" @gateArguments -WithoutLab
    $public = Get-Content -LiteralPath (Join-Path $hostedOnly 'QUALIFICATION.json') -Raw | ConvertFrom-Json -AsHashtable
    if (!$public.deterministic.Count -or !$public.soak.Count -or @($public.hyper_v).Count -or
        @($public.recovery).Count -or @($public.profiles).Count -or
        !(Select-String -LiteralPath (Join-Path $hostedOnly 'QUALIFICATION.md') -Quiet -Pattern 'private Hyper-V lab qualification.+was not run') -or
        !(Select-String -LiteralPath (Join-Path $hostedOnly 'QUALIFICATION.md') -Quiet -Pattern 'ReFS event 131.+unresolved.+issues/253')) {
        throw 'Incorrect hosted-only qualification evidence'
    }
    $labPath = Join-Path $evidence 'release-lab/lab.json'
    $lab = @{ identity = $identity.Clone(); cases = $cases }
    Save-Json $lab $labPath
    Invoke-Gate 'all-valid'
    Test-ReleaseArchive (Join-Path $root 'all-valid')
    $withoutProviderCase = $lab.Clone()
    $withoutProviderCase.cases = @($cases | Where-Object case_id -ne 'projfs-plain')
    Save-Json $withoutProviderCase $labPath
    Invoke-Gate 'missing-required-provider-case' 'Missing required Hyper-V gate case projfs-plain'
    $reportRollback = $cases | Where-Object case_id -eq 'cloud-report-rollback'
    $damage = $reportRollback.plain_report_fault.damaged_sha256
    $reportRollback.plain_report_fault.damaged_sha256 = $reportRollback.plain_report_fault.original_sha256
    Save-Json $lab $labPath
    Invoke-Gate 'unchanged-optional-transform-report' 'Incomplete transformation recovery evidence for Hyper-V case cloud-report-rollback'
    $reportRollback.plain_report_fault.damaged_sha256 = $damage
    $reportRollback.plain_report_fault.worker_sha256 = '4' * 64
    Save-Json $lab $labPath
    Invoke-Gate 'wrong-transform-recovery-worker' 'Incomplete transformation recovery evidence for Hyper-V case cloud-report-rollback'
    $reportRollback.plain_report_fault.worker_sha256 = $hashes['ntfs2refs.exe']
    $reportRollback.manifest_baseline = 'manifest-before.jsonl'
    Save-Json $lab $labPath
    Invoke-Gate 'cloud-rollback-compared-to-before-hydration' 'Incomplete transformation recovery evidence for Hyper-V case cloud-report-rollback'
    $reportRollback.manifest_baseline = 'manifest-before-downloaded.jsonl'
    $sviResume.transformation_facts_fault.restored_sha256 = '7' * 64
    Save-Json $lab $labPath
    Invoke-Gate 'restored-transform-facts-differ' 'Incomplete authoritative transformation fault evidence for Hyper-V case svi-report-resume'
    $sviResume.transformation_facts_fault.restored_sha256 = $sviResume.transformation_facts_fault.original_sha256
    $omission = $cases | Where-Object case_id -CEQ 'projfs-omit-report-resume'
    $omission.recovery_omissions = @("projfs_left_out`t\feature-projfs-down\projected\present.bin")
    Save-Json $lab $labPath
    Invoke-Gate 'projfs-recovery-omits-a-different-file' 'Unexpected provider omissions after Hyper-V recovery projfs-omit-report-resume'
    $omission.recovery_omissions = @($requiredRecoveryOmissions[$omission.case_id])
    $dedupResume = $cases | Where-Object case_id -CEQ 'dedup-report-resume'
    $dedupResume.dedup_content.returned_volume[0].sha256 = '8' * 64
    Save-Json $lab $labPath
    Invoke-Gate 'dedup-resume-changed-seed-data' 'Incomplete deduplication content evidence for Hyper-V case dedup-report-resume'
    $dedupResume.dedup_content.returned_volume[0].sha256 = $seedDigest
    $efsResume = $cases | Where-Object case_id -CEQ 'efs-report-resume'
    $efsResume.scratch_dacl_restored = $false
    Save-Json $lab $labPath
    Invoke-Gate 'efs-scratch-acl-not-restored' 'Incomplete EFS scratch protection evidence for Hyper-V case efs-report-resume'
    $efsResume.scratch_dacl_restored = $true
    $wofRollback = $cases | Where-Object case_id -CEQ 'wof-report-rollback'
    $wofRollback.wof_content.returned_volume[0].wof_algorithm = 2
    Save-Json $lab $labPath
    Invoke-Gate 'wof-rollback-returned-a-different-algorithm' 'Incomplete WOF algorithm or content evidence for Hyper-V case wof-report-rollback'
    $wofRollback.wof_content.returned_volume[0].wof_algorithm = 0
    $wofPlain = $cases | Where-Object case_id -CEQ 'wof-plain'
    $zone = $wofPlain.wof_content.returned_volume[4].streams
    $wofPlain.wof_content.returned_volume[4].streams = @()
    Save-Json $lab $labPath
    Invoke-Gate 'wof-downloaded-file-lost-its-zone' 'Incomplete Zone.Identifier evidence for Hyper-V case wof-plain'
    $wofPlain.wof_content.returned_volume[4].streams = $zone
    Save-Json $lab $labPath
    foreach ($test in @(
        @('resume', 'hold_at', '', 'Invalid interruption evidence'),
        @('resume', 'hold_at', 'apply-mid-ranges', 'Invalid interruption evidence'),
        @('resume', 'reached_hold', $false, 'Invalid hosted qualification verdict'),
        @('resume', 'terminated', $false, 'Invalid interruption evidence'),
        @('resume', 'recovery_mode', 'none', 'Invalid recovery action or outcome'),
        @('rollback', 'recovery_mode', 'resume', 'Invalid recovery action or outcome'),
        @('rollback', 'outcome', 'converted', 'Invalid recovery action or outcome'),
        @('rollback', 'rollback_proof', $null, 'Invalid hosted qualification verdict'),
        @('cancel', 'end_after_seconds', 0, 'Invalid interruption evidence'),
        @('cancel', 'terminated', $null, 'Invalid interruption evidence'),
        @('cancel', 'outcome', 'converted', 'Invalid recovery action or outcome'),
        @('convert', 'terminated', $true, 'Invalid interruption evidence')
    )) {
        $profile, $key, $value, $message = $test
        $row = $soakRows[$profile].Clone()
        $row[$key] = $value
        Save-SoakFixture $profile $row
        Invoke-Gate "soak-$profile-$key-$value" "$message for soak $profile"
        Save-SoakFixture $profile $soakRows[$profile]
    }

    foreach ($test in @(
        @('resume', $true, 'resume', 'ntfs-as-before'),
        @('cancel', $false, 'none', 'converted'),
        @('cancel', $true, 'none', 'ntfs-as-before'),
        @('cancel', $true, 'resume', 'converted'),
        @('cancel', $true, 'resume', 'ntfs-as-before')
    )) {
        $profile, $terminated, $action, $outcome = $test
        $row = $soakRows[$profile].Clone()
        $row.terminated = $terminated
        $row.recovery_mode = $action
        $row.outcome = $outcome
        Save-SoakFixture $profile $row
        Invoke-Gate "soak-$profile-$terminated-$action-$outcome"
        Save-SoakFixture $profile $soakRows[$profile]
    }

    $campaignPath = Join-Path $evidence 'soak-records-convert/campaign.json'
    $campaign = Get-Content -LiteralPath $campaignPath -Raw | ConvertFrom-Json -AsHashtable
    $short = $campaign.Clone(); $short.elapsed_seconds = 240
    Save-Json $short $campaignPath
    Invoke-Gate 'short-soak-campaign' 'Incomplete or mismatched soak campaign for convert'
    Save-Json $campaign $campaignPath
    $soakPath = Join-Path $evidence 'soak-records-convert/rounds.jsonl'
    Add-Content -LiteralPath $soakPath -Value ' '
    Invoke-Gate 'changed-soak-campaign-log' 'Incomplete or mismatched soak campaign for convert'
    Save-SoakFixture 'convert' $soakRows['convert']

    $otherEvent = $hosted.Clone()
    $otherEvent.events = @(@{ provider = 'Microsoft-Windows-ReFS'; id = 131; attribution = 'other'; volume = $otherVolume; phase = 'conversion' })
    Assert-HostedRoundPassed $otherEvent 'known unrelated volume'
    $invalidObservation = $hosted.event_observation.Clone(); $invalidObservation.completed = $false
    $noDetach = $hosted.event_observation.Clone(); $noDetach.Remove('detach')
    $wrongDisk = $hosted.event_observation.Clone(); $wrongDisk.detach = $wrongDisk.detach.Clone(); $wrongDisk.detach.disk_id = 'changed'
    $oneRead = $hosted.event_observation.Clone(); $oneRead.reads = 1
    $targetWrite = @{ provider = 'disk'; id = 51; time_utc = '2026-11-26T00:00:57.934Z'; storage_device = '\Device\Harddisk5\DR25' }
    $filterError = @{ provider = 'Microsoft-Windows-FilterManager'; id = 3; time_utc = '2026-11-26T00:00:56Z'; storage_device = '\Device\Harddisk5\DR25' }
    $otherWrite = $targetWrite.Clone(); $otherWrite.storage_device = '\Device\Harddisk1\DR1'
    $earlyWrite = $targetWrite.Clone(); $earlyWrite.time_utc = [datetimeoffset]::Parse('2026-11-26T00:00:55.299Z').UtcDateTime
    $otherEvent.events = @($otherWrite, $earlyWrite)
    Assert-HostedRoundPassed $otherEvent 'verified other disk and pre-detach warning'

    foreach ($test in @(
        @('fixture10', 'converter_sha256', 'ntfs2refs.exe'),
        @('lived-in', 'listing_tool_sha256', 'lab-volume-manifest.exe'),
        @('restart-postflush-resume', 'recovery_sha256', 'ntfs2refs-recovery.exe'),
        @('c-cut-apply-mid', 'converter_sha256', 'ntfs2refs.exe')
    )) {
        $case, $key, $file = $test
        $row = $cases | Where-Object case_id -CEQ $case
        $row[$key] = '0' * 64
        Save-Json $lab $labPath
        Invoke-Gate "wrong-$case-$key" "Hyper-V case $case hash differs for $([regex]::Escape($file))"
        $row[$key] = $hashes[$file]
    }
    $restartBinaryCase = $cases | Where-Object case_id -CEQ 'restart-refs-refusal'
    $restartBinaryCase.Remove('recovery_sha256')
    Save-Json $lab $labPath
    Invoke-Gate 'missing-restart-recovery-hash' 'Hyper-V case restart-refs-refusal hash differs for ntfs2refs-recovery\.exe'
    $restartBinaryCase.route = 'running'
    Save-Json $lab $labPath
    Invoke-Gate 'wrong-restart-route' 'Unexpected route for Hyper-V case restart-refs-refusal'
    $restartBinaryCase.route = 'restart'
    $restartBinaryCase.recovery_sha256 = $hashes['ntfs2refs-recovery.exe']
    $eventFixture.integrity_fixture.directory_entries = 20000
    Save-Json $lab $labPath
    Invoke-Gate 'wrong-event-131-directory' 'Incomplete ReFS event 131 fixture evidence'
    $eventFixture.integrity_fixture.directory_entries = 4000
    $eventFixture.integrity_fixture.check_agrees = $null
    Save-Json $lab $labPath
    Invoke-Gate 'missing-event-131-preflight' 'Incomplete ReFS event 131 fixture evidence'
    $eventFixture.integrity_fixture.check_agrees = $true
    $eventFixture.observed_target_format = 'standard'
    Save-Json $lab $labPath
    Invoke-Gate 'wrong-event-131-format' 'Incomplete ReFS event 131 fixture evidence'
    $eventFixture.observed_target_format = 'dev-drive'
    $eventFixture.observed_target_clusters = 65536
    Save-Json $lab $labPath
    Invoke-Gate 'wrong-event-131-allocation-unit' 'Incomplete ReFS event 131 fixture evidence'
    $eventFixture.observed_target_clusters = 4096
    $eventFixture.windows = 26100
    Save-Json $lab $labPath
    Invoke-Gate 'wrong-event-131-windows' 'Incomplete ReFS event 131 fixture evidence'
    $eventFixture.windows = 26300

    $validClock = $eventFixture.integrity_clock
    $eventFixture.integrity_clock = $null
    Save-Json $lab $labPath
    Invoke-Gate 'event-131-no-clock' 'Incomplete ReFS event 131 host and guest clock evidence'
    $eventFixture.integrity_clock = @{
        before = $validClock.after
        after = $validClock.before
    }
    Save-Json $lab $labPath
    Invoke-Gate 'event-131-reversed-clock' 'Incomplete ReFS event 131 host and guest clock evidence'
    $eventFixture.integrity_clock = $validClock
    $validWindows = $eventFixture.integrity_windows
    $eventFixture.host_load = @{ loaded = $true; samples = 12 }
    $eventFixture.integrity_windows = @(Get-Integrity131Windows $acceptance @($cpuBatches[0]) $eventFixture.integrity_clock)
    Save-Json $lab $labPath
    Invoke-Gate 'event-131-whole-run-load-only' 'Incomplete ReFS event 131 CPU load evidence for fill'
    $eventFixture.integrity_windows = @(Get-Integrity131Windows $acceptance $cpuBatches[0..1] $eventFixture.integrity_clock)
    Save-Json $lab $labPath
    Invoke-Gate 'event-131-missing-remount-load' 'Incomplete ReFS event 131 CPU load evidence for mount again'
    $eventFixture.integrity_windows = $validWindows
    $eventFixture.integrity_windows[1].cpu = $cpuBatches[1]
    Save-Json $lab $labPath
    Invoke-Gate 'event-131-outside-remount' 'Incomplete ReFS event 131 CPU load evidence for mount again'
    $eventFixture.integrity_windows = @(Get-Integrity131Windows $acceptance $cpuBatches $eventFixture.integrity_clock)
    $eventFixture.integrity_windows[1].cpu = $eventFixture.integrity_windows[1].cpu.Clone()
    $eventFixture.integrity_windows[1].cpu.hashes = 0
    Save-Json $lab $labPath
    Invoke-Gate 'event-131-idle-worker' 'Incomplete ReFS event 131 CPU load evidence for mount again'
    $eventFixture.integrity_windows = @(Get-Integrity131Windows $acceptance $cpuBatches $eventFixture.integrity_clock)
    $eventFixture.integrity_windows[1].finished_utc = '2026-11-24T12:00:30Z'
    Save-Json $lab $labPath
    Invoke-Gate 'event-131-reversed-remount' 'Incomplete ReFS event 131 CPU load evidence for mount again'
    $eventFixture.integrity_windows = @(Get-Integrity131Windows $acceptance $cpuBatches $eventFixture.integrity_clock)
    Save-Json $lab $labPath
    $loadedControl = $cases | Where-Object case_id -eq 'integrity-native-loaded'
    $controlWindows = $loadedControl.integrity_windows
    $loadedControl.integrity_windows = @()
    Save-Json $lab $labPath
    Invoke-Gate 'native-loaded-missing-window' 'Incomplete integrity-native-loaded acceptance evidence'
    $loadedControl.integrity_windows = $controlWindows
    Save-Json $lab $labPath
    $idleControl = $cases | Where-Object case_id -eq 'integrity-native-idle'
    foreach ($bugchecks in @($null, 1)) {
        $idleControl.guest_bugchecks = $bugchecks
        Save-Json $lab $labPath
        Invoke-Gate "native-idle-bugchecks-$bugchecks" 'Incomplete integrity evidence for Hyper-V case integrity-native-idle'
    }
    $idleControl.guest_bugchecks = 0
    $idleControl.integrity_event_scope.completed = $false
    Save-Json $lab $labPath
    Invoke-Gate 'native-idle-event-observation-incomplete' 'Incomplete integrity evidence for Hyper-V case integrity-native-idle'
    $idleControl.integrity_event_scope.completed = $true
    $withSnapshot = $cases | Where-Object case_id -ceq 'integrity-converted-idle'
    $sourceCopy = $withSnapshot.integrity_event_scope.snapshot
    $withSnapshot.integrity_event_scope.snapshot = $null
    Save-Json $lab $labPath
    Invoke-Gate 'missing-source-snapshot' 'missing source snapshot observation'
    $withSnapshot.integrity_event_scope.snapshot = $sourceCopy
    $sourceCopy.locked_and_dismounted = $false
    Save-Json $lab $labPath
    Invoke-Gate 'unlocked-source-snapshot' 'source snapshot observation is incomplete'
    $sourceCopy.locked_and_dismounted = $true
    $withSnapshot.integrity_events = @(@{ provider='disk'; id=51; time_utc='2026-11-24T12:00:03Z'; storage_device='\Device\Harddisk7\DR6' })
    Save-Json $lab $labPath
    Invoke-Gate 'source-snapshot-disk-warning' ([regex]::Escape('Disk event 51 on \Device\Harddisk7\DR6 during source snapshot'))
    $withSnapshot.integrity_events = @()
    $otherVolume = $idleControl.integrity_event_scope.other_aliases[0]
    $idleControl.integrity_events = @(@{ provider = 'ReFS'; id = 131; attribution = 'other'; volume = $otherVolume; phase = 'test-window' })
    Save-Json $lab $labPath
    Invoke-Gate 'native-idle-other-volume-event'
    $idleControl.integrity_events[0].volume = $idleControl.integrity_event_scope.aliases[0]
    Save-Json $lab $labPath
    Invoke-Gate 'native-idle-misattributed-event' 'Incomplete integrity evidence for Hyper-V case integrity-native-idle'
    $idleControl.integrity_events = @()
    $detach = $idleControl.integrity_event_scope.detach
    $idleControl.integrity_event_scope.detach = $null
    Save-Json $lab $labPath
    Invoke-Gate 'native-idle-missing-detach' 'Invalid detach evidence for Hyper-V case integrity-native-idle'
    $idleControl.integrity_event_scope.detach = $detach
    $idleControl.integrity_event_scope.ended_utc = '2026-11-24T12:00:56Z'
    Save-Json $lab $labPath
    Invoke-Gate 'native-idle-observation-ended-before-detach' 'Invalid detach evidence for Hyper-V case integrity-native-idle'
    $idleControl.integrity_event_scope.ended_utc = '2026-11-24T12:01:00Z'
    $diskEvent = @{ provider = 'disk'; id = 51; time_utc = '2026-11-24T12:00:59Z'; storage_device = '\Device\Harddisk5\DR7' }
    $idleControl.integrity_events = @($diskEvent)
    Save-Json $lab $labPath
    Invoke-Gate 'native-idle-target-detach-event' ([regex]::Escape('Disk event 51 on \Device\Harddisk5\DR7 during fixture detach'))
    $diskEvent.storage_device = '\Device\Harddisk1\DR1'
    Save-Json $lab $labPath
    Invoke-Gate 'native-idle-other-disk-detach-event'
    $diskEvent.storage_device = '\Device\Harddisk9\DR2'
    Save-Json $lab $labPath
    Invoke-Gate 'native-idle-unknown-disk-detach-event' 'Disk event 51 on unverified device'
    $diskEvent.storage_device = $null
    Save-Json $lab $labPath
    Invoke-Gate 'native-idle-unattributed-detach-event' 'Disk event 51 during fixture detach has no attributable device'
    $diskEvent.storage_device = '\Device\Harddisk5\DR7'
    $diskEvent.time_utc = $null
    Save-Json $lab $labPath
    Invoke-Gate 'native-idle-detach-event-missing-time' 'Disk event 51 has no valid time'
    $idleControl.integrity_events = @()
    Save-Json $lab $labPath
    $record = Get-Content -LiteralPath (Join-Path $root 'all-valid/QUALIFICATION.json') -Raw | ConvertFrom-Json
    $bootProfile = $record.profiles | Where-Object case_id -CEQ 'full-system'
    if ($bootProfile.boot_files.winload_efi_sha256 -cne $boot.boot.signatures[0].sha256 -or
        $bootProfile.boot_files.refs_sys_sha256 -cne $boot.boot.signatures[1].sha256) {
        throw 'The Windows boot profile lost the observed loader or ReFS driver hash'
    }
    $bootBinaries = $record.hyper_v | Where-Object case_id -CEQ 'full-system'
    $restartBinaries = $record.hyper_v | Where-Object case_id -CEQ 'restart-postflush-resume'
    $runningBinaries = $record.hyper_v | Where-Object case_id -CEQ 'c-cut-apply-mid'
    if ($bootBinaries.converter_sha256 -cne $hashes['ntfs2refs.exe'] -or $bootBinaries.listing_tool_sha256 -cne $hashes['lab-volume-manifest.exe'] -or
        $restartBinaries.recovery_sha256 -cne $hashes['ntfs2refs-recovery.exe'] -or $runningBinaries.converter_sha256 -cne $hashes['ntfs2refs.exe'] -or
        $null -ne $runningBinaries.listing_tool_sha256 -or $null -ne $runningBinaries.recovery_sha256) {
        throw 'Hyper-V case binary receipts were lost or changed during publication'
    }
    $report = Get-Content -LiteralPath (Join-Path $root 'all-valid/QUALIFICATION.md') -Raw
    $restart = $record.recovery | Where-Object case_id -EQ 'restart-postflush-resume'
    if ($restart.postflush.native_bytes_written -ne 4096 -or $restart.boot.filesystem -cne 'NTFS' -or
        $report -notmatch 'restart-postflush-resume \| restart \| fast \| winpe-postflush-before-discovery \| winpe-postflush-before-discovery \| vm-turned-off \| resume \| resumed \| identical \| NTFS \| working storage retained by harness') {
        throw 'Restart recovery matrix dropped the write, boot or cleanup evidence'
    }
    $postflushResume = $cases | Where-Object case_id -EQ 'restart-postflush-resume'
    if ($restart.restart_power_cut.observed_vm_off -ne $true) { throw 'Recovery matrix dropped the observed VM off state' }
    $postflushResume.restart_power_cut.observed_vm_off = $false
    Save-Json $lab $labPath
    Invoke-Gate 'restart-cut-off-state-missing' 'Incomplete VM power cut or new Windows boot evidence for restart-postflush-resume'
    $postflushResume.restart_power_cut.observed_vm_off = $true
    $savedBoot = $postflushResume.boot.boot_utc
    $postflushResume.boot.boot_utc = $postflushResume.restart_power_cut.previous_boot_utc
    Save-Json $lab $labPath
    Invoke-Gate 'restart-cut-old-guest-boot' 'Incomplete VM power cut or new Windows boot evidence for restart-postflush-resume'
    $postflushResume.boot.boot_utc = ([datetimeoffset]$postflushResume.restart_power_cut.cut_utc).AddSeconds(-1).ToString('o')
    Save-Json $lab $labPath
    Invoke-Gate 'restart-cut-after-reported-new-boot' 'Incomplete VM power cut or new Windows boot evidence for restart-postflush-resume'
    $postflushResume.boot.boot_utc = $savedBoot
    $postflushRollback = $cases | Where-Object case_id -CEQ 'restart-postflush-rollback'
    $postflushRollback.exact_manifest = $false
    Save-Json $lab $labPath
    Invoke-Gate 'postflush-rollback-allows-manifest-changes' 'Missing exact NTFS rollback comparison for restart-postflush-rollback'
    $postflushRollback.exact_manifest = $true
    $verifiedResume = $cases | Where-Object case_id -EQ 'restart-w11-fast-resume'
    $failedVerification = $cases | Where-Object case_id -CEQ 'restart-w11-fast-verification-failure-rollback'
    $failedVerification.verified_handoff.handoff_write_started = $true
    Save-Json $lab $labPath
    Invoke-Gate 'failed-verification-started-handoff' 'Incomplete rollback evidence after failed WinPE verification for restart-w11-fast-verification-failure-rollback'
    $failedVerification.verified_handoff.handoff_write_started = $false
    $failedVerification.verified_terminal_results[0].selected_sha256 = 'b' * 64
    Save-Json $lab $labPath
    Invoke-Gate 'failed-verification-restored-wrong-bytes' 'Incomplete rollback evidence after failed WinPE verification for restart-w11-fast-verification-failure-rollback'
    $failedVerification.verified_terminal_results[0].selected_sha256 = 'a' * 64
    $tornResume = $cases | Where-Object case_id -CEQ 'restart-w11-fast-torn-handoff-resume'
    $tornResume.torn_handoff_settlement.settled.found_sha256 = 'd' * 64
    Save-Json $lab $labPath
    Invoke-Gate 'torn-handoff-settles-a-different-marker' 'Incomplete recovery evidence for torn WinPE handoff in restart-w11-fast-torn-handoff-resume'
    $tornResume.torn_handoff_settlement.settled.found_sha256 = 'c' * 64
    $tornResume.torn_handoff_settlement.selected_new_bytes_verified = $false
    Save-Json $lab $labPath
    Invoke-Gate 'torn-handoff-settled-without-verifying-source' 'Incomplete recovery evidence for torn WinPE handoff in restart-w11-fast-torn-handoff-resume'
    $tornResume.torn_handoff_settlement.selected_new_bytes_verified = $true
    $tornResume.verified_handoff.journal_offset = '0'
    Save-Json $lab $labPath
    Invoke-Gate 'torn-handoff-offset-is-string' 'Incomplete recovery evidence for torn WinPE handoff in restart-w11-fast-torn-handoff-resume'
    $tornResume.verified_handoff.journal_offset = 0
    $durableResume = $cases | Where-Object case_id -CEQ 'restart-w11-fast-after-handoff-resume'
    $durableResume.verified_terminal_results[0].native_bytes_written = 512
    Save-Json $lab $labPath
    Invoke-Gate 'durable-handoff-resume-wrote-source-bytes' 'Incomplete recovery evidence after durable WinPE handoff for restart-w11-fast-after-handoff-resume'
    $durableResume.verified_terminal_results[0].native_bytes_written = $false
    Save-Json $lab $labPath
    Invoke-Gate 'durable-handoff-write-count-is-boolean' 'Incomplete recovery evidence after durable WinPE handoff for restart-w11-fast-after-handoff-resume'
    $durableResume.verified_terminal_results[0].native_bytes_written = 0
    $durableResume.durable_rollback_probe_exit = 0
    Save-Json $lab $labPath
    Invoke-Gate 'durable-handoff-rollback-returned-success' 'Incomplete recovery evidence after durable WinPE handoff for restart-w11-fast-after-handoff-resume'
    $durableResume.durable_rollback_probe_exit = $true
    Save-Json $lab $labPath
    Invoke-Gate 'durable-handoff-rollback-exit-is-boolean' 'Incomplete recovery evidence after durable WinPE handoff for restart-w11-fast-after-handoff-resume'
    $durableResume.durable_rollback_probe_exit = 1
    $durableResume.durable_rollback_refusals[0].payload_writer_issued = $true
    Save-Json $lab $labPath
    Invoke-Gate 'durable-handoff-rollback-issued-writer' 'Incomplete recovery evidence after durable WinPE handoff for restart-w11-fast-after-handoff-resume'
    $durableResume.durable_rollback_refusals[0].payload_writer_issued = $false
    $verifiedResume.verified_handoff.handoff_write_started = $true
    Save-Json $lab $labPath
    Invoke-Gate 'verification-interruption-after-marker-start' 'Incomplete durable WinPE read-only verification evidence for restart-w11-fast-resume'
    $verifiedResume.verified_handoff.handoff_write_started = $false
    $verifiedResume.verified_terminal_results[0].selected_sha256 = 'c' * 64
    Save-Json $lab $labPath
    Invoke-Gate 'verification-recovery-with-different-target' 'Incomplete terminal WinPE recovery evidence for restart-w11-fast-resume'
    $verifiedResume.verified_terminal_results[0].selected_sha256 = 'b' * 64
    $thoroughRestart = $cases | Where-Object case_id -CEQ 'restart-w11-thorough-resume'
    $thoroughRestart.verified_handoff.verification_policy = 'extent_identity_v1'
    Save-Json $lab $labPath
    Invoke-Gate 'thorough-restart-with-fast-verification' 'Incomplete terminal WinPE recovery evidence for restart-w11-thorough-resume'
    $thoroughRestart.verified_handoff.verification_policy = 'full_content'
    $thoroughRestart.verified_handoff.streams_without_content_baseline = 1
    Save-Json $lab $labPath
    Invoke-Gate 'thorough-restart-with-an-unhashed-stream' 'Incomplete terminal WinPE recovery evidence for restart-w11-thorough-resume'
    $thoroughRestart.verified_handoff.streams_without_content_baseline = 0
    $verifiedRollback = $cases | Where-Object case_id -EQ 'restart-w11-fast-rollback'
    $rollbackProof = $record.recovery | Where-Object case_id -CEQ 'restart-w11-fast-rollback'
    if ($rollbackProof.verified_handoff.expected_restored_selected_sha256 -cne ('a' * 64) -or
        $rollbackProof.verified_terminal_results[0].selected_sha256 -cne ('a' * 64)) {
        throw 'Restart rollback matrix dropped the selected-range receipts'
    }
    $verifiedRollback.verified_terminal_results[0].selected_sha256 = 'b' * 64
    Save-Json $lab $labPath
    Invoke-Gate 'verification-rollback-with-new-target-digest' 'Incomplete terminal WinPE recovery evidence for restart-w11-fast-rollback'
    $verifiedRollback.verified_terminal_results[0].selected_sha256 = 'a' * 64
    $verifiedRollback.verified_terminal_results[0].unrelated_boot_entries_preserved = $false
    Save-Json $lab $labPath
    Invoke-Gate 'verification-rollback-with-changed-boot-entries' 'Incomplete terminal WinPE recovery evidence for restart-w11-fast-rollback'
    $verifiedRollback.verified_terminal_results[0].unrelated_boot_entries_preserved = $true
    $verifiedRollback.exact_manifest = $false
    Save-Json $lab $labPath
    Invoke-Gate 'verification-rollback-with-allowances' 'Missing exact NTFS rollback comparison for restart-w11-fast-rollback'
    $verifiedRollback.exact_manifest = $true
    $partition = $verifiedRollback.verified_returned_source.partition_guid
    $verifiedRollback.verified_returned_source.partition_guid = 'fa32feca-3197-4f49-93a9-a0b2c3d4e5f6'
    Save-Json $lab $labPath
    Invoke-Gate 'verification-rollback-with-replaced-partition' 'Mismatched GPT source identity for restart-w11-fast-rollback'
    $verifiedRollback.verified_returned_source.partition_guid = $partition
    $postflushResume.postflush.released = $true
    Save-Json $lab $labPath
    Invoke-Gate 'pause-released-before-cut' 'Incomplete durable WinPE write evidence for restart-postflush-resume'
    $postflushResume.postflush.released = $false
    $postflushResume.prompt_wait_seconds = 184
    Save-Json $lab $labPath
    Invoke-Gate 'missing-delayed-resume' 'Incomplete durable WinPE write evidence for restart-postflush-resume'
    $postflushResume.prompt_wait_seconds = 186
    if ($report -notmatch '4,000-entry lived-in case with a preflight check passed') { throw 'Integrity fixture is missing from the release report' }
    $rollback = $record.recovery | Where-Object case_id -EQ 'vm-verify-passed-rollback'
    if ($rollback.requested_hold -cne 'verify-passed' -or $rollback.reached_hold -cne 'verify-passed' -or
        $rollback.interruption -cne 'vm-turned-off' -or $rollback.recovery -cne 'rollback' -or
        -not $rollback.exact_manifest -or -not $rollback.cleanup_ok -or
        $report -notmatch 'identical \(exact\) \| not booted \| passed' -or
        -not ($record.recovery | Where-Object { $_.suite -eq 'soak' -and $_.recovery -eq 'resume' })) {
        throw 'Recovery matrix dropped validated interruption or outcome evidence'
    }
    $runningRecord = $record.recovery | Where-Object case_id -EQ 'c-cut-apply-mid'
    if ($runningRecord.route -cne 'running' -or $runningRecord.reached_hold -cne 'apply-mid-ranges' -or
        $runningRecord.recovery -cne 'resume' -or $runningRecord.boot.filesystem -cne 'ReFS' -or $null -ne $runningRecord.manifest -or
        $report -notmatch 'c-cut-apply-mid \| running \| thorough \| apply-mid-ranges \| apply-mid-ranges \| vm-turned-off \| resume \| CUT-RECOVERED-TO-REFS \| - \| ReFS \| -') {
        throw 'Recovery matrix dropped the running-Windows cut or claimed unobserved results'
    }
    $bootProfile = $record.profiles | Where-Object case_id -CEQ 'full-system'
    if (@($record.profiles).Count -ne 29 -or
        $bootProfile.windows_build -ne 26300 -or $bootProfile.windows_edition -ne 48 -or
        $report -notmatch 'full-system \| boot \| 26300 \| 48 \| dev-drive \| 3.14 \| 4096' -or
        $report -notmatch 'std-64k \| data \| 26100 \| 79 \| standard \| 3\.14 \| 65536' -or
        $report -notmatch 'std-4kn-64k-to-64k \| data \| 26100 \| 79 \| standard \| 3\.14 \| 65536 \| 2886 \| 4096 \| 3\.1 \| 65536 \| 1024 \| 4096' -or
        $report -notmatch '512-to-64k \| data \| 26300 \| 48 \| dev-drive \| 3\.14 \| 65536 \| 9457 \| 512 \| 3\.1 \| 512 \| 1024 \| 512' -or
        $report -notmatch 'large-records-to-64k \| data \| 26300 \| 48 \| dev-drive \| 3\.14 \| 65536 \| 9457 \| 512 \| 3\.1 \| 4096 \| 4096 \| 512' -or
        $report -notmatch 'c-convert \| running \| 26300 \| 48 \| dev-drive \| 3\.14 \| 4096 \| 9457 \| 512' -or
        $report -notmatch 'lived-in-64k \| data \| 26300 \| 48 \| dev-drive \| 3\.14 \| 65536' -or
        $report -notmatch 'restart-convert \| restart \| 26100 \| 7 \| dev-drive \| 3.14 \| 4096' -or
        $report -notmatch 'restart-postflush-resume \| restart \| 26100 \| 7 \| dev-drive \| 3.14 \| 4096' -or
        $report -notmatch 'restart-w11-postflush-resume \| restart \| 26300 \| 48 \| dev-drive \| 3.14 \| 4096 \| 9457 \| 512' -or
        $report -notmatch 'restart-w11-fast-resume \| restart \| 26300 \| 48 \| dev-drive \| 3.14 \| 4096 \| 9457 \| 512' -or
        $report -notmatch 'restart-w11-thorough-resume \| restart \| 26300 \| 48 \| dev-drive \| 3.14 \| 4096 \| 9457 \| 512') {
        throw 'Platform matrix did not preserve the observed profile or included incomplete evidence'
    }
    $runningConvert.running_use.restarts = @('start 1: ReFS Healthy')
    Save-Json $lab $labPath
    Invoke-Gate 'missing-running-windows-reboot' 'Incomplete running-Windows servicing or reboot evidence for c-convert'
    $runningConvert.running_use.restarts = @('start 1: ReFS Healthy', 'start 2: ReFS Healthy')
    $runningConvert.running_use.setup_exit = $null
    Save-Json $lab $labPath
    Invoke-Gate 'missing-setup-exit' 'Incomplete Windows Setup observation'
    $runningConvert.running_use.setup_exit = '0xC1900208'
    $setupStep = $runningConvert.running_use.steps | Where-Object step -like 'Setup compatibility*'
    $setupStep.ok = $null
    Save-Json $lab $labPath
    Invoke-Gate 'skipped-setup-step' 'Incomplete running-Windows servicing step'
    $setupStep.ok = $true
    $runningVerify.reached_hold = $false
    Save-Json $lab $labPath
    Invoke-Gate 'missing-running-windows-verify-hold' 'Incomplete running-Windows recovery evidence for c-cut-verify'
    $runningVerify.reached_hold = $true
    $runningOnline.hold = 'verify-source-readonly'
    Save-Json $lab $labPath
    Invoke-Gate 'wrong-running-windows-online-hold' 'Incomplete running-Windows recovery evidence for c-cut-online'
    $runningOnline.hold = 'finalize-online'
    $windowsResume = $cases | Where-Object case_id -EQ 'restart-w11-postflush-resume'
    $windowsResume.windows_revision = $null
    Save-Json $lab $labPath
    Invoke-Gate 'missing-windows11-fixture-profile' 'Incomplete Windows 11 fixture profile for restart-w11-postflush-resume'
    $windowsResume.windows_revision = 9457
    $windowsResume.restart_fixture.windows_revision = 9458
    Save-Json $lab $labPath
    Invoke-Gate 'wrong-restarted-windows11-revision' 'Incomplete Windows 11 fixture profile for restart-w11-postflush-resume'
    $windowsResume.restart_fixture.windows_revision = 9457
    $windowsResume.observed_target_sectors = $null
    Save-Json $lab $labPath
    Invoke-Gate 'missing-restarted-refs-sector-size' 'Incomplete observed Windows revision or ReFS sector size for restart-w11-postflush-resume'
    $windowsResume.observed_target_sectors = 512
    $windowsResume.observed_target_format = $null
    Save-Json $lab $labPath
    Invoke-Gate 'missing-windows11-refs-profile' 'Missing observed platform profile for restart-w11-postflush-resume'
    $windowsResume.observed_target_format = 'dev-drive'
    $data.observed_target_clusters = $null
    Save-Json $lab $labPath
    Invoke-Gate 'missing-platform-profile' 'Missing observed platform profile for lived-in'
    $data.observed_target_clusters = 4096
    $lab.cases = $cases | Where-Object case_id -ne 'std-64k'
    Save-Json $lab $labPath
    Invoke-Gate 'missing-server-allocation-unit' 'Missing required Hyper-V gate case std-64k'
    $lab.cases = $cases
    $serverWide = $cases | Where-Object case_id -eq 'std-64k'
    $serverWide.observed_target_clusters = 4096
    Save-Json $lab $labPath
    Invoke-Gate 'wrong-server-allocation-unit' 'Observed platform profile differs for std-64k'
    $serverWide.observed_target_clusters = 65536
    $serverWide.windows_edition = 48
    Save-Json $lab $labPath
    Invoke-Gate 'wrong-server-edition' 'Observed platform profile differs for std-64k'
    $serverWide.windows_edition = 79
    $serverWide.source_fixture_geometry.bytes_per_physical_sector = $null
    Save-Json $lab $labPath
    Invoke-Gate 'missing-observed-server-geometry' 'Incomplete observed Windows revision or filesystem geometry for std-64k'
    $serverWide.source_fixture_geometry.bytes_per_physical_sector = 4096
    $server4kn = $cases | Where-Object case_id -CEQ 'std-4kn-64k-to-64k'
    $server4kn.observed_target_sectors = 512
    $server4kn.source_fixture_geometry.bytes_per_sector = 512
    $server4kn.source_fixture_geometry.disk_logical_sector = 512
    Save-Json $lab $labPath
    Invoke-Gate 'wrong-observed-4kn-geometry' 'Observed source geometry differs for std-4kn-64k-to-64k'
    $server4kn.observed_target_sectors = 4096
    $server4kn.source_fixture_geometry.bytes_per_sector = 4096
    $server4kn.source_fixture_geometry.disk_logical_sector = 4096

    $client512 = $cases | Where-Object case_id -CEQ '512-to-4k'
    $client512.source_fixture_geometry.bytes_per_cluster = 4096
    Save-Json $lab $labPath
    Invoke-Gate 'wrong-observed-512-byte-cluster' 'Observed source geometry differs for 512-to-4k'
    $client512.source_fixture_geometry.bytes_per_cluster = 512
    $largeRecordProfile = $cases | Where-Object case_id -CEQ 'large-records-to-64k'
    $largeRecordProfile.source_fixture_geometry.bytes_per_file_record = 1024
    Save-Json $lab $labPath
    Invoke-Gate 'wrong-observed-ntfs-record-width' 'Observed source geometry differs for large-records-to-64k'
    $largeRecordProfile.source_fixture_geometry.bytes_per_file_record = 4096

    foreach ($test in @(
        @('many-16k-to-64k', 'ntfs_cluster', 4096, 'Wrong source geometry or verification mode'),
        @('many-16k-to-64k', 'refs_cluster', 4096, 'Wrong profile, seed, scenario or target'),
        @('many-16k-to-64k', 'verify', 'fast', 'Wrong source geometry or verification mode'),
        @('many-16k-to-64k', 'seed', 315782001, 'Wrong profile, seed, scenario or target'),
        @('rollback', 'outcome', 'converted', 'Unexpected verdict'),
        @('rollback', 'rollback_proof', $null, 'missing or inconsistent rollback fingerprint evidence'),
        @('resume', 'hold_at', '', 'missed its interruption'),
        @('resume', 'recovery_mode', 'none', 'missed its recovery action'),
        @('thorough-resume', 'hold_at', 'finalize-source-readonly', 'missed its interruption'),
        @('cancel', 'terminated', $false, 'missed its interruption'),
        @('cancel', 'end_after_seconds', 24.8, 'missed its interruption'),
        @('cancel', 'attached_before_recovery', @(), 'cancellation lacks proof'),
        @('cancel-preparation', 'attached_before_cleanup', @('shadow.vhdx'), 'cancellation lacks proof'),
        @('cancel', 'events', @(@{provider='disk'; id=51; time_utc='2026-11-26T00:00:54Z'; storage_device='\Device\Harddisk6\DR3'}), 'during working image detach'),
        @('cancel-preparation', 'events', @(@{provider='ReFS'; id=50; phase='manifest comparison'; attribution='unresolved'; time_utc='2026-11-26T00:00:55.240Z'}), 'Unattributed ReFS event 50'),
        @('cancel-observation', 'attached_before_recovery', @(), 'cancellation lacks proof'),
        @('cancel-observation', 'hold_at', 'preparation-shadow-built', 'missed its interruption'),
        @('handled-preparation', 'attached_before_cleanup', @('shadow.vhdx'), 'shadow detached before cleanup'),
        @('abandoned-shadow', 'attached_before_cleanup', @(), 'working image detach is missing'),
        @('abandoned-shadow', 'working_image_probe', $null, 'diagnosis did not preserve'),
        @('abandoned-partition', 'attached_before_cleanup', @(), 'working image detach is missing'),
        @('abandoned-partition', 'working_image_probe', $null, 'diagnosis did not preserve'),
        @('abandoned-shadow', 'events', @(@{provider='disk'; id=51; time_utc='2026-11-26T00:00:54Z'; storage_device='\Device\Harddisk6\DR1'}), 'during working image detach'),
        @('many', 'events', @(@{provider = 'Microsoft-Windows-ReFS'; id = 131; attribution = 'target'; volume = $targetVolume; phase = 'conversion'}), 'ReFS event 131'),
        @('many', 'events', @(@{provider = 'Microsoft-Windows-ReFS'; id = 134; attribution = 'unresolved'}), 'Unattributed ReFS event 134'),
        @('many', 'event_observation', $invalidObservation, 'storage event observation is incomplete'),
        @('many', 'event_observation', $oneRead, 'storage event observation is incomplete'),
        @('many', 'event_observation', $noDetach, 'hosted fixture detach is missing'),
        @('many', 'event_observation', $wrongDisk, 'hosted fixture detach is missing'),
        @('many', 'events', @($targetWrite), 'Disk event 51 on'),
        @('many', 'events', @($filterError), 'FilterManager event 3 on'),
        @('many', 'events', @(@{ provider = 'disk'; id = 51; time_utc = '2026-11-26T00:00:59Z' }), 'no attributable device'),
        @('many', 'events', @(@{ provider = 'disk'; id = 51; time_utc = '2026-11-26T00:00:59Z'; storage_device = '\Device\Harddisk9\DR1' }), 'unverified device'),
        @('many', 'cleanup_ok', $false, 'cleanup did not pass'),
        @('many', 'retention', 'failed', 'failure evidence retention failed')
    )) {
        $case, $key, $value, $message = $test
        $row = $nativeRows[$case].Clone(); $row[$key] = $value
        $path = Join-Path $evidence "native-$case/regression.json"
        Save-Json $row $path
        Invoke-Gate "native-$case-$key" $message
        Save-Json $nativeRows[$case] $path
    }
    $powerOff = $cases | Where-Object { $_.case_id -eq 'vm-verify-passed-rollback' }
    $null = $powerOff.Remove('cleanup_ok')
    Save-Json $lab $labPath
    Invoke-Gate 'missing-boot-recovery-cleanup' 'Incomplete Hyper-V cleanup evidence for vm-verify-passed-rollback'
    $powerOff.cleanup_ok = $true
    $thoroughRollback = $cases | Where-Object { $_.case_id -eq 'vm-thorough-verify-passed-rollback' }
    $thoroughRollback.hold = 'apply-handoff-durable'
    Save-Json $lab $labPath
    Invoke-Gate 'wrong-thorough-rollback-hold' 'Incomplete recovery evidence for Hyper-V case vm-thorough-verify-passed-rollback'
    $thoroughRollback.hold = 'verify-passed'
    $boot.cleanup_ok = $false
    Save-Json $lab $labPath
    Invoke-Gate 'failed-full-boot-cleanup' 'Incomplete Hyper-V cleanup evidence for full-system'
    $boot.cleanup_ok = $true
    $null = $postflushResume.Remove('cleanup_outcome')
    Save-Json $lab $labPath
    Invoke-Gate 'missing-restart-cleanup' 'Incomplete Hyper-V cleanup evidence for restart-postflush-resume'
    $postflushResume.cleanup_outcome = 'working storage retained by harness'
    $restartProfile.cleanup_ok = $false
    Save-Json $lab $labPath
    Invoke-Gate 'failed-restart-convert-cleanup' 'Incomplete Hyper-V cleanup evidence for restart-convert'
    $null = $restartProfile.Remove('cleanup_ok')
    $restartRefusal = $cases | Where-Object { $_.case_id -eq 'restart-refs-refusal' }
    $restartRefusal.cleanup_outcome = 'working storage cleanup failed'
    Save-Json $lab $labPath
    Invoke-Gate 'failed-restart-refusal-cleanup' 'Incomplete Hyper-V cleanup evidence for restart-refs-refusal'
    $restartRefusal.cleanup_outcome = 'working storage retained by harness'
    $verifyReadOnly = $cases | Where-Object { $_.case_id -eq 'verify-readonly-rollback' }
    $verifyReadOnly.cleanup_ok = $false
    Save-Json $lab $labPath
    Invoke-Gate 'failed-available-boot-cleanup' 'Incomplete Hyper-V cleanup evidence for verify-readonly-rollback'
    $verifyReadOnly.route = 'data'
    Save-Json $lab $labPath
    Invoke-Gate 'relabeled-boot-route' 'Unexpected route for Hyper-V case verify-readonly-rollback'
    $verifyReadOnly.route = 'boot'
    $verifyReadOnly.cleanup_ok = $true
    $lab.cases = $cases | Where-Object { $_.case_id -ne 'verify-readonly-rollback' }
    Save-Json $lab $labPath
    Invoke-Gate 'missing-required-readonly-rollback' 'Missing required Hyper-V gate case verify-readonly-rollback'
    $lab.cases = $cases
    $powerOff.interruption = 'process-termination'
    Save-Json $lab $labPath
    Invoke-Gate 'wrong-vm-interruption' 'Incomplete recovery evidence'
    $powerOff.interruption = 'vm-turned-off'
    $torn.torn_marker_settled = $false
    Save-Json $lab $labPath
    Invoke-Gate 'unsettled-torn-marker' 'Incomplete torn handoff evidence'
    $torn.torn_marker_settled = $true

    $boot.boot.signatures[1].file = 'System32\drivers\other.sys'
    Save-Json $lab $labPath
    Invoke-Gate 'wrong-boot-signature' 'Full Windows boot proof is incomplete'
    $boot.boot.signatures[1].file = 'System32\drivers\refs.sys'
    $boot.boot.signatures[1].sha256 = $null
    Save-Json $lab $labPath
    Invoke-Gate 'missing-boot-driver-hash' 'Full Windows boot proof is incomplete'
    $boot.boot.signatures[1].sha256 = '2' * 64
    $signatures = $boot.boot.signatures
    $boot.boot.signatures += $signatures[0]
    Save-Json $lab $labPath
    Invoke-Gate 'ambiguous-boot-loader-hash' 'Full Windows boot proof is incomplete'
    $boot.boot.signatures = $signatures
    foreach ($change in @(
        @{ field = 'secure_boot'; value = 'false' },
        @{ field = 'newer_than_control_boot'; value = $false },
        @{ field = 'desktop_verified'; value = $null },
        @{ field = 'original_partition'; value = $false },
        @{ field = 'system_drive'; value = 'E:' },
        @{ field = 'health'; value = 'Warning' },
        @{ field = 'disks'; value = @(@{ Number = 1 }) }
    )) {
        $prior = $boot.boot[$change.field]
        $boot.boot[$change.field] = $change.value
        Save-Json $lab $labPath
        Invoke-Gate "incomplete-boot-$($change.field)" 'Full Windows boot proof is incomplete'
        $boot.boot[$change.field] = $prior
    }

    foreach ($mismatch in @(
        @{ field = 'windows'; value = '26100' },
        @{ field = 'windows_edition'; value = 79 },
        @{ field = 'observed_target_format'; value = 'standard' },
        @{ field = 'observed_target_clusters'; value = 65536 }
    )) {
        $prior = $boot[$mismatch.field]
        $boot[$mismatch.field] = $mismatch.value
        Save-Json $lab $labPath
        Invoke-Gate "wrong-boot-profile-$($mismatch.field)" 'Full Windows boot platform differs from the observed boot'
        $boot[$mismatch.field] = $prior
    }
    $boot.boot.refs_version = '3.15'
    Save-Json $lab $labPath
    Invoke-Gate 'wrong-observed-boot-refs-version' 'Full Windows boot platform differs from the observed boot'
    $boot.boot.refs_version = '3.14'

    $restartCancel = $cases | Where-Object { $_.case_id -eq 'restart-cancel' }
    $restartCancel.working_filesystem = 'ReFS'
    Save-Json $lab $labPath
    Invoke-Gate 'wrong-restart-working-filesystem' 'Restart working filesystem evidence differs'
    $restartCancel.working_filesystem = 'NTFS'

    $restartRefusal.scratch_refusal = $false
    Save-Json $lab $labPath
    Invoke-Gate 'missing-refs-refusal' 'Incomplete ReFS working storage refusal evidence'
    $restartRefusal.scratch_refusal = $true

    $lab.cases = $cases | Where-Object { $_.case_id -ne 'restart-cancel' }
    Save-Json $lab $labPath
    Invoke-Gate 'missing-case' 'Missing required Hyper-V case restart-cancel'

    $lab.cases = $cases; $cases[0].passed = $false
    Save-Json $lab $labPath
    Invoke-Gate 'failed-case' 'invalid Hyper-V case fixture10'

    $cases[0].passed = $true; $lab.identity.commit = '0' * 40
    Save-Json $lab $labPath
    Invoke-Gate 'stale-commit' 'Hyper-V record does not identify this candidate'

    $lab.identity.commit = $identity.commit
    Save-Json $lab $labPath
    Add-Content -LiteralPath (Join-Path $bin 'ntfs2refs-recovery.exe') -Value 'replaced'
    Invoke-Gate 'changed-binary' 'Signed candidate hash differs for ntfs2refs-recovery.exe'
    & {
        . "$PSScriptRoot\..\..\lab\IntegrityEvidence.ps1"
        $vm = [guid]'8f7fc646-8c9f-41d0-b65a-ecfadccfc36a'
        $started = [datetime]::UtcNow.AddMinutes(-1)
        function Get-WinEvent($FilterHashtable, $ErrorAction) {
            if ($FilterHashtable.Id -ne 18590 -or $FilterHashtable.LogName -ne 'Microsoft-Windows-Hyper-V-Worker-Admin' -or
                $FilterHashtable.StartTime.Kind -ne 'Local' -or $FilterHashtable.StartTime.ToUniversalTime() -ne $started) {
                throw 'The host query must use the attempt start in local time'
            }
            foreach ($id in $vm, [guid]::NewGuid()) {
                $event = [pscustomobject]@{ VmId = $id; RecordId = 42; TimeCreated = $started.AddSeconds(1) }
                $event | Add-Member ScriptMethod ToXml {
                    "<Event><UserData><VmlEventLog><VmId>$($this.VmId)</VmId><VmErrorCode0>0x139</VmErrorCode0></VmlEventLog></UserData></Event>"
                }
                $event
            }
        }
        $null = Save-IntegrityHostCrashes -VmId $vm -Started $started -Output $root
        $crashes = Get-Content -LiteralPath (Join-Path $root 'host-guest-crashes.json') -Raw | ConvertFrom-Json -NoEnumerate
        if ($crashes -isnot [array] -or $crashes.Count -ne 1 -or $crashes[0].record -ne 42 -or
            $crashes[0].bugcheck -ne '0x139' -or ([datetimeoffset]$crashes[0].time_utc).UtcDateTime -ne $started.AddSeconds(1) -or
            $crashes[0].xml -notmatch $vm.ToString()) { throw 'Host crash evidence did not isolate the expected VM event' }
    }
    & {
        . "$PSScriptRoot\..\..\lab\IntegrityEvidence.ps1"
        $started = [datetime]'2026-11-24T12:00:00Z'
        $partition = '87480000-1234-1234-1234-000000000001'
        $volume = '\\?\Volume{87480000-1234-1234-1234-000000000002}\'
        $detach = @{ schema = 1; verified_detached = $true; partition = $partition; disk_number = 5; other_disk_numbers = @(0, 1)
            started_utc = '2026-11-24T12:00:55Z'; finished_utc = '2026-11-24T12:00:58Z' }
        function Invoke-Command($Session, $ArgumentList, $ScriptBlock) {
            if ($ArgumentList[0] -ne $started -or $ArgumentList[1] -cne 'S:\datalab\records\detach-test') {
                throw 'The event query lost the attempt start or guest records path'
            }
            [pscustomobject]@{
                windows = '26300'; ended_utc = '2026-11-24T12:01:00Z'
                events = @(@{ provider = 'disk'; id = 51; record = 1722
                    time = '2026-11-24T12:00:59Z'; time_utc = '2026-11-24T12:00:59Z'
                    xml = '<Event><EventData><Data>\Device\Harddisk5\DR7</Data><Binary>ABCD</Binary></EventData></Event>' })
            }
        }
        $mounted = @{ volume = @{Path=$volume}; partition = @{Guid="{$partition}"}; refs = '3.14'; other_volumes = @() }
        $before = @{ target=$volume; partition=$partition; other=@() }
        $observation = Save-IntegrityEvents -Session $null -Started $started -GuestRoot 'S:\datalab\records\detach-test' -Output $root -Acceptance $null -BeforeVolumes $before -Mounted $mounted -Detach $detach
        if (!$observation.event_scope.completed -or $observation.events.Count -ne 1 -or
            $observation.events[0].phase -cne 'fixture-detach' -or $observation.events[0].storage_device -cne '\Device\Harddisk5\DR7' -or
            @(Get-IntegrityDetachFailures $observation.event_scope $observation.events).Count -ne 1) {
            throw 'Raw detach event did not survive attribution and qualification'
        }
        $raw = Get-Content -LiteralPath (Join-Path $root 'storage-events.json') -Raw | ConvertFrom-Json -AsHashtable
        if ($raw.events[0].xml -notmatch '<Binary>ABCD</Binary>' -or $raw.detach.partition -ne $partition) {
            throw 'Private detach evidence lost its raw XML or bound partition'
        }
        $detach.events = @($raw.events[0], @{
            provider = 'Microsoft-Windows-FilterManager'; id = 3; record = 1721
            time = '2026-11-24T12:00:56Z'; time_utc = '2026-11-24T12:00:56Z'
            xml = '<Event><EventData><Data>\Device\Harddisk5\DR7</Data></EventData></Event>'
        })
        $retained = Save-IntegrityEvents -Session $null -Started $started -GuestRoot 'S:\datalab\records\detach-test' -Output $root -Acceptance $null -BeforeVolumes $before -Mounted $mounted -Detach $detach
        if ($retained.events.Count -ne 2 -or @(Get-IntegrityDetachFailures $retained.event_scope $retained.events).Count -ne 2) {
            throw 'A separate fixture observation must retain both removal errors and count the duplicate only once'
        }
    }
    & {
        . "$PSScriptRoot\..\..\lab\ScaleHostStorage.ps1"
        $worker = 'S:\datalab\records\scale-test'
        $backing = 'C:\lab\scratch.vhdx'
        $sample = {
            param($length, $allocated, $free)
            @{ sampled_utc = '2026-11-24T12:00:00Z'; worker_directory = $worker
                volumes = @(@{ path = 'host-volume'; capacity_bytes = 1000L; free_bytes = $free })
                backing_files = @(@{ path = $backing; file_length_bytes = $length; allocated_bytes = $allocated }) }
        }
        $fixture = @{ before = (& $sample 200L 100L 900L); after = (& $sample 400L 300L 700L) }
        $trace = Join-Path $root 'backing-samples.jsonl'
        @((& $sample 600L 350L 600L), (& $sample 500L 450L 550L), (& $sample 400L 200L 800L)) |
            ForEach-Object { ConvertTo-Json -InputObject $_ -Compress -Depth 4 } |
            Set-Content -LiteralPath $trace -Encoding utf8
        $proof = Read-ScaleHostStorageEvidence $trace $fixture @($worker)
        $usage = $proof.backing_files[$backing]
        if (!$proof.complete -or $proof.volumes['host-volume'].minimum_free_bytes -ne 550 -or
            $usage.initial_allocated_bytes -ne 100 -or $usage.peak_allocated_bytes -ne 450 -or
            $usage.peak_file_length_bytes -ne 600) { throw 'Scale storage evidence lost the initial or peak backing allocation' }
        $fixture.before.worker_directory = 'S:\datalab\records\different-attempt'
        $wrongFixture = Read-ScaleHostStorageEvidence $trace $fixture @($worker)
        if ($wrongFixture.complete -or $wrongFixture.error -notlike '*different attempt directory*') {
            throw 'Scale storage evidence accepted a fixture snapshot from a different attempt'
        }
    }
    & {
        # Exercise the real matrix planner and reader without starting a VM
        # or handing its worker script to the job scheduler.
        . "$PSScriptRoot\..\..\lab\ScaleHostStorage.ps1"
        $testVm = [guid]::NewGuid().ToString('D')
        function Get-VM($Id) {
            if ($Id -ne $testVm) { throw 'Unexpected scale selection VM' }
            [pscustomobject]@{ Id=[guid]$Id; Name = 'scale selection test'; State = 'Running' }
        }
        function Start-Job($ScriptBlock, $ArgumentList) {
            $case = ConvertFrom-Json -AsHashtable -InputObject $ArgumentList[4]
            $recoveryOnly = $case.Name -match '-recovery-limited-(resume|rollback)$'
            $limitedConversion = $case.Name.StartsWith('both-workers-')
            $rollback = $case.Name.EndsWith('-rollback')
            $interrupted = $recoveryOnly -or $limitedConversion -or $case.Name.EndsWith('-default-resume')
            $direction = if ($rollback) { 'rollback' } else { 'resume' }
            if ($case.FileCount -ne 2000000 -or
                ($limitedConversion -and $case['ConverterArgs'] -cne '--memory-limit=2048') -or
                (!$limitedConversion -and $case.Contains('ConverterArgs')) -or
                ($recoveryOnly -and $case['RecoveryMemoryLimitMiB'] -ne 2048) -or
                (!$recoveryOnly -and $case.Contains('RecoveryMemoryLimitMiB')) -or
                ($interrupted -and ($case.InterruptAt -ne 'apply-mid-ranges' -or $case.RecoverMode -ne $direction)) -or
                (!$interrupted -and $case.Contains('InterruptAt'))) {
                throw 'Unexpected scale case arguments'
            }
            $directory = Join-Path $case.RecordsDirectory $case.Name
            $null = New-Item -ItemType Directory -Path $directory
            $guest = "S:\datalab\records\$($case.Name)"
            $recovery = if ($interrupted) { "$guest\recover\ntfs2refs.exe" }
            $trace = Join-Path $directory 'worker-resources.jsonl'
            $samples = @(@{ executable = "$guest\ntfs2refs.exe"; process_id = 100; started_utc = '2026-11-24T12:00:00Z'
                    handles = 513; working_set_bytes = 1024; private_bytes = 2048 })
            if ($interrupted) {
                $samples += @{ executable = $recovery; process_id = 101; started_utc = '2026-11-24T12:01:00Z'
                    handles = 64; working_set_bytes = 512
                    private_bytes = $(if ($case.Name.StartsWith('peak-above-limit-')) { 3GB } else { 1024 }) }
            }
            $samples | ForEach-Object { ConvertTo-Json -InputObject $_ -Compress } | Set-Content -LiteralPath $trace -Encoding utf8
            $workers = Read-ScaleWorkerSamples $trace "$guest\ntfs2refs.exe" $recovery
            if (!$interrupted) { $workers.recovery = @() }
            $workers.separate_recovery_observed = $interrupted
            $workers.trace_sha256 = (Get-FileHash -LiteralPath $trace).Hash.ToLowerInvariant()
            $hostSamples = @($samples | ForEach-Object {
                @{ sampled_utc = $_.started_utc; worker_directory = [IO.Path]::GetDirectoryName($_.executable)
                    volumes = @(@{ path = 'test-host-volume'; free_bytes = 5000; capacity_bytes = 10000 })
                    backing_files = @(@{ path = 'test-backing-file'; file_length_bytes = 500; allocated_bytes = 400 }) }
            })
            $hostSamples | ForEach-Object { ConvertTo-Json -InputObject $_ -Compress -Depth 4 } |
                Set-Content -LiteralPath (Join-Path $directory 'host-storage.jsonl') -Encoding utf8
            $outcome = if ($rollback) { 'rolled-back' } elseif ($interrupted) { 'resumed' } else { 'converted' }
            $verdict = @{ name=$case.Name; vm_id=$ArgumentList[3]; outcome = $outcome; cleanup_ok = $true; manifest = @{result = 'identical'; differences = 0; exact = $rollback}
                converter_sha256 = (Get-FileHash -LiteralPath $case.Binary).Hash.ToLowerInvariant()
                listing_tool_sha256 = (Get-FileHash -LiteralPath $case.ManifestBinary).Hash.ToLowerInvariant()
                converter_arguments = @('--drive', 'V')
                recovery_arguments = if ($interrupted) { @('--recover', 'test') }
                resources = @{ ledger_complete = !$interrupted }; recovery_resources = @{ ledger_complete = $interrupted }
                interrupted_at = $case['InterruptAt']; recover_mode = $case['RecoverMode']; guest_records_directory = $guest
                windows_build = '26300'; windows_revision = 9457; windows_edition = 'Professional'
                volume_after = @{ health = 'Healthy'; mounted = $true; disk_offline = $false; disk_read_only = $false
                    filesystem = $(if ($rollback) { 'NTFS' } else { 'ReFS' })
                    observed_format = 'dev-drive'; refs_bytes_per_cluster = 4096; refs_bytes_per_sector = 512 }
                source = @{ fixture_layout = 'grouped'; requested_fixture_files = 2000000
                    features = @{ manyfiles = '2000000 files in 2000 directories, test fixture' }
                    listing_before = @{ objects = 2000006; logical_bytes = 1048576; unreadable_objects = 0 }
                    observed = @{ bytes_per_sector = 512; bytes_per_cluster = 4096 } }
                sampled_workers = $workers; fixture_host_storage = @{ before = $hostSamples[0]; after = $hostSamples[0] } }
            if ($limitedConversion) {
                $verdict.converter_arguments += '--memory-limit=2048'
                $verdict.resources.reserved_limit_mib = 2048
            }
            if ($recoveryOnly -or $limitedConversion) {
                $verdict.recovery_arguments = @('--recover', '--memory-limit=2048')
                $verdict.recovery_resources.reserved_limit_mib = if ($case.Name.StartsWith('wrong-limit-')) { 3000 } else { 2048 }
            }
            if ($case.Name.StartsWith('missing-conversion-')) { $verdict.Remove('converter_arguments') }
            Save-Json $verdict (Join-Path $directory 'verdict.json')
            [pscustomobject]@{ State = 'Completed'; Result = [pscustomobject]@{
                name = $case.Name; vm = $ArgumentList[3]; outcome = $outcome; seconds = 1; detail = 'synthetic'; cleanup_ok = $verdict.cleanup_ok
            } }
        }
        function Receive-Job($Job, $ErrorAction) { $Job.Result }
        function Remove-Job($Job, [switch]$Force) {}
        $scaleRecords = Join-Path $root 'scale selection records'
        $null = New-Item -ItemType Directory -Path $scaleRecords
        & "$PSScriptRoot\..\..\lab\Invoke-DataVolumeMatrix.ps1" -Prefix 'scope' -VmId $testVm -ScaleFileCounts 2000000 `
            -ScaleModes default,default-resume -ScaleTimeoutMinutes 60 -ScaleTargetFormat dev-drive -ScaleGuestRecordsOnScratch `
            -Binary (Join-Path $bin 'ntfs2refs.exe') -ManifestBinary (Join-Path $bin 'lab-volume-manifest.exe') `
            -RecordsDirectory $scaleRecords -LogDirectory $scaleRecords 6>$null | Out-Null
        $report = Get-Content -LiteralPath (Join-Path $scaleRecords 'scope-scale.json') -Raw | ConvertFrom-Json -AsHashtable
        if ($report.complete -or !$report.requested_cases_complete -or $report.cases.Count -ne 2 -or
            ($report.requested_modes -join ',') -ne 'default,default-resume') {
            $details = $report.cases | Select-Object mode, outcome, complete, candidate_matches, layout_matches, worker_measurement_complete,
                process_trace_error, hold_matches, target_matches | ConvertTo-Json -Compress
            throw "Selected baseline scope or completion differs ($($report.requested_modes -join ', ')): $details"
        }
        $v = Get-Content -LiteralPath $report.cases[1].verdict -Raw | ConvertFrom-Json -AsHashtable
        $v.sampled_workers.conversion[0].peak_handles++
        $trace = Join-Path (Split-Path -Parent $report.cases[1].verdict) 'worker-resources.jsonl'
        $tampered = Read-ScaleWorkerEvidence $trace $v.sampled_workers $v.guest_records_directory $true
        if ($tampered.complete -or $tampered.error -notlike '*peak_handles*') {
            throw 'A modified worker summary passed against an unchanged raw trace'
        }
        $recoveryModes = @('recovery-limited-resume', 'recovery-limited-rollback')
        $matrix = @{
            VmId = $testVm; ScaleFileCounts = 2000000; ScaleModes = $recoveryModes
            ScaleTimeoutMinutes = 60; ScaleTargetFormat = 'dev-drive'; ScaleGuestRecordsOnScratch = $true
            Binary = (Join-Path $bin 'ntfs2refs.exe'); ManifestBinary = (Join-Path $bin 'lab-volume-manifest.exe')
            RecordsDirectory = $scaleRecords; LogDirectory = $scaleRecords
        }
        $failure = $null
        try {
            & "$PSScriptRoot\..\..\lab\Invoke-DataVolumeMatrix.ps1" @matrix -Prefix 'missing-limit'
        } catch { $failure = $_ }
        if ("$failure" -cne 'Scale modes with a memory ceiling need -ScaleMemoryLimitMiB') { throw "Unexpected missing-ceiling result: $failure" }
        & "$PSScriptRoot\..\..\lab\Invoke-DataVolumeMatrix.ps1" @matrix -Prefix 'only-recovery' -ScaleMemoryLimitMiB 2048 6>$null | Out-Null
        $report = Get-Content -LiteralPath (Join-Path $scaleRecords 'only-recovery-scale.json') -Raw | ConvertFrom-Json -AsHashtable
        if ($report.complete -or !$report.requested_cases_complete -or $report.cases.Count -ne 2 -or
            @($report.cases | Where-Object { !$_.conversion_limit_matches -or $null -ne $_.requested_conversion_limit_mib -or
                !$_.recovery_limit_matches -or $_.requested_recovery_limit_mib -ne 2048 -or
                !$_.sampled_recovery_private_within_limit -or $null -ne $_.sampled_conversion_private_within_limit }).Count) {
            throw 'Selected recovery-only ceilings did not validate with a default-budget conversion'
        }
        & "$PSScriptRoot\..\..\lab\Invoke-DataVolumeMatrix.ps1" @matrix -Prefix 'peak-above-limit' -ScaleMemoryLimitMiB 2048 6>$null | Out-Null
        $report = Get-Content -LiteralPath (Join-Path $scaleRecords 'peak-above-limit-scale.json') -Raw | ConvertFrom-Json -AsHashtable
        if (!$report.requested_cases_complete -or $report.cases.Count -ne 2 -or
            @($report.cases | Where-Object { !$_.recovery_limit_matches -or $_.recovery_peak_private_bytes -ne 3GB -or
                $_.sampled_recovery_private_within_limit -ne $false }).Count) {
            throw 'The report confused a verified private-memory overage with the reservation ledger result'
        }
        & "$PSScriptRoot\..\..\lab\Invoke-DataVolumeMatrix.ps1" @matrix -Prefix 'wrong-limit' -ScaleMemoryLimitMiB 2048 6>$null | Out-Null
        $report = Get-Content -LiteralPath (Join-Path $scaleRecords 'wrong-limit-scale.json') -Raw | ConvertFrom-Json -AsHashtable
        if ($report.requested_cases_complete -or $report.cases.Count -ne 2 -or
            @($report.cases | Where-Object { !$_.conversion_limit_matches -or $_.recovery_limit_matches }).Count) {
            throw 'Recovery ledgers outside the requested ceiling passed or were attributed to conversion'
        }
        & "$PSScriptRoot\..\..\lab\Invoke-DataVolumeMatrix.ps1" @matrix -Prefix 'missing-conversion' -ScaleMemoryLimitMiB 2048 6>$null | Out-Null
        $report = Get-Content -LiteralPath (Join-Path $scaleRecords 'missing-conversion-scale.json') -Raw | ConvertFrom-Json -AsHashtable
        if ($report.requested_cases_complete -or $report.cases.Count -ne 2 -or
            @($report.cases | Where-Object { $_.conversion_limit_matches -or !$_.recovery_limit_matches }).Count) {
            throw 'Missing conversion arguments were accepted as proof of the default budget'
        }
        $matrix.ScaleModes = @('resume', 'rollback')
        & "$PSScriptRoot\..\..\lab\Invoke-DataVolumeMatrix.ps1" @matrix -Prefix 'both-workers' -ScaleMemoryLimitMiB 2048 6>$null | Out-Null
        $report = Get-Content -LiteralPath (Join-Path $scaleRecords 'both-workers-scale.json') -Raw | ConvertFrom-Json -AsHashtable
        if (!$report.requested_cases_complete -or $report.cases.Count -ne 2 -or
            @($report.cases | Where-Object { $_.requested_conversion_limit_mib -ne 2048 -or $_.requested_recovery_limit_mib -ne 2048 }).Count) {
            throw 'The original limited interruption modes lost a conversion or recovery ceiling'
        }
    }
    'Release archive, qualification gate, integrity evidence, scale storage, and platform reporting checks passed.'
} finally {
    $resolved = (Resolve-Path -LiteralPath $root).Path
    if ($resolved -ceq $root -and $resolved.StartsWith($temp, [StringComparison]::OrdinalIgnoreCase)) {
        Remove-Item -LiteralPath $resolved -Recurse -Force
    }
}
