function Get-VerifiedRestartCases {
    foreach ($verify in 'fast', 'thorough') {
        foreach ($recovery in 'resume', 'rollback') {
            @{
                case_id = "restart-w11-$verify-$recovery"
                verify = $verify
                recovery = $recovery
                hold = 'winpe-before-verified-handoff'
            }
        }
        @{
            case_id = "restart-w11-$verify-after-handoff-resume"
            verify = $verify
            recovery = 'resume'
            hold = 'winpe-after-verified-handoff'
        }
        @{
            case_id = "restart-w11-$verify-torn-handoff-resume"
            verify = $verify
            recovery = 'resume'
            hold = 'winpe-torn-verified-handoff'
        }
        @{
            case_id = "restart-w11-$verify-verification-failure-rollback"
            verify = $verify
            recovery = 'rollback'
            hold = 'winpe-fail-final-verification'
        }
    }
}

function Test-RestartReceiptCount($Value) {
    return ($Value -is [int] -or $Value -is [long] -or $Value -is [uint32] -or $Value -is [uint64]) -and $Value -ge 0
}

function Get-RunningDataListingCount($ExitCode, $Summary, [long]$RequiredFiles) {
    if (!(Test-RestartReceiptCount $ExitCode) -or $ExitCode -ne 0) { return $null }
    try { $capture = ConvertFrom-Json -InputObject $Summary -ErrorAction Stop } catch { return $null }
    if (!(Test-RestartReceiptCount $capture.objects) -or $capture.objects -lt $RequiredFiles) { return $null }
    return $capture.objects
}

function Test-RunningDataListing($BeforeCount, $Listing, [long]$RequiredFiles) {
    if (!(Test-RestartReceiptCount $BeforeCount) -or $BeforeCount -lt $RequiredFiles -or
        !(Test-RestartReceiptCount $Listing.exit) -or $Listing.exit -ne 0) { return $false }
    $afterCount = Get-RunningDataListingCount $Listing.capture_exit $Listing.after $RequiredFiles
    if ($null -eq $afterCount) { return $false }
    try { $report = ConvertFrom-Json -InputObject $Listing.summary -ErrorAction Stop } catch { return $false }
    return $report.identical -is [bool] -and $report.identical -and
        (Test-RestartReceiptCount $report.differences) -and $report.differences -eq 0 -and
        (Test-RestartReceiptCount $report.before_objects) -and (Test-RestartReceiptCount $report.after_objects) -and
        $report.before_objects -eq $BeforeCount -and $report.after_objects -eq $afterCount
}

function Test-RestartContentReceipt($Result, [string]$Verify) {
    return (Test-RestartReceiptCount $Result.readonly_streams_hashed) -and
        (Test-RestartReceiptCount $Result.readonly_streams_without_content_baseline) -and
        ($Verify -cne 'thorough' -or ($Result.readonly_streams_hashed -gt 0 -and $Result.readonly_streams_without_content_baseline -eq 0))
}

function Test-RestartTerminalRestoration($Stop, $Result) {
    if (!(Test-RestartSourceIdentity $Stop.source $Result.source) -or
        $Result.replay_closed -isnot [bool] -or !$Result.replay_closed -or
        $Result.actual_native_and_maps_before_writable -isnot [bool] -or !$Result.actual_native_and_maps_before_writable) {
        return $false
    }
    foreach ($field in 'partition_attributes_restored', 'original_boot_selection_verified', 'unrelated_boot_entries_preserved') {
        if ($Result.$field -isnot [bool] -or !$Result.$field) { return $false }
    }
    return $true
}

function Test-DurableRestartTerminal($Stop, $Results, [string]$Verify) {
    if ($null -eq $Results -or @($Results).Count -ne 1) { return $false }
    $result = @($Results)[0]
    $policy = if ($Verify -ceq 'thorough') { 'full_content' } else { 'extent_identity_v1' }
    return $Stop.kind -ceq 'offline-prepared-durable-handoff-stop-v1' -and
        $Stop.handoff_durable -is [bool] -and $Stop.handoff_durable -and
        $Stop.native_read_only -is [bool] -and $Stop.native_read_only -and
        $Stop.normal_boot_restoration_started -is [bool] -and !$Stop.normal_boot_restoration_started -and
        $Stop.selected_sha256 -cmatch '^[0-9a-f]{64}$' -and
        (Test-RestartTerminalRestoration $Stop $result) -and
        $result.kind -ceq 'actual-cold-HND-native-before-writable-v1' -and
        (Test-RestartReceiptCount $result.native_bytes_written) -and $result.native_bytes_written -eq 0 -and
        $result.selected_sha256 -ceq $Stop.selected_sha256 -and $result.verification_policy -ceq $policy -and
        (Test-RestartContentReceipt $result $Verify)
}

function Test-DurableRestartRollbackRefusal($Stop, $Refusals) {
    if ($null -eq $Refusals -or @($Refusals).Count -ne 1) { return $false }
    $refusal = @($Refusals)[0]
    return $refusal.kind -ceq 'offline-prepared-durable-handoff-rollback-refused-v1' -and
        (Test-RestartSourceIdentity $Stop.source $refusal.source) -and
        $refusal.selected_sha256 -ceq $Stop.selected_sha256 -and
        $refusal.handoff_durable -is [bool] -and $refusal.handoff_durable -and
        $refusal.payload_writer_issued -is [bool] -and !$refusal.payload_writer_issued
}

function Test-TornRestartTerminal($Injected, $Settlement, $Results, [string]$Verify) {
    if ($null -eq $Results -or @($Results).Count -ne 1) { return $false }
    $result = @($Results)[0]
    $policy = if ($Verify -ceq 'thorough') { 'full_content' } else { 'extent_identity_v1' }
    return $Injected.kind -ceq 'offline-prepared-torn-handoff-injected-v1' -and
        (Test-RestartReceiptCount $Injected.journal_offset) -and (Test-RestartReceiptCount $Injected.prefix_bytes) -and
        $Injected.journal_offset -eq 0 -and $Injected.prefix_bytes -eq 512 -and
        $Injected.marker_sha256 -cmatch '^[0-9a-f]{64}$' -and $Injected.selected_sha256 -cmatch '^[0-9a-f]{64}$' -and
        $Settlement.kind -ceq 'offline-prepared-torn-handoff-settled-v1' -and
        $Settlement.selected_new_bytes_verified -is [bool] -and $Settlement.selected_new_bytes_verified -and
        $Settlement.settled.marker -ceq 'handoff' -and $Settlement.settled.settled_as -ceq 'not written' -and
        (Test-RestartReceiptCount $Settlement.settled.journal_offset) -and
        $Settlement.settled.journal_offset -eq $Injected.journal_offset -and $Settlement.settled.found_sha256 -ceq $Injected.marker_sha256 -and
        $Settlement.selected_sha256 -ceq $Injected.selected_sha256 -and
        (Test-RestartTerminalRestoration $Settlement $result) -and
        $result.kind -ceq 'actual-cold-verified-before-handoff-v2' -and $result.selected_sha256 -ceq $Injected.selected_sha256 -and
        (Test-RestartReceiptCount $result.native_bytes_written) -and $result.native_bytes_written -eq 0 -and
        $result.verification_policy -ceq $policy -and
        (Test-RestartContentReceipt $result $Verify)
}

function Test-FailedVerificationRollback($Stop, $Results, [string]$Verify) {
    if ($null -eq $Results -or @($Results).Count -ne 1) { return $false }
    $result = @($Results)[0]
    $policy = if ($Verify -ceq 'thorough') { 'full_content' } else { 'extent_identity_v1' }
    return $Stop.kind -ceq 'offline-prepared-final-verification-failure-v1' -and
        $Stop.selected_sha256 -cmatch '^[0-9a-f]{64}$' -and
        $Stop.expected_restored_selected_sha256 -cmatch '^[0-9a-f]{64}$' -and
        $Stop.verification_policy -ceq $policy -and $Stop.observed_native_objects -gt 0 -and
        $Stop.read_only_verification_completed -is [bool] -and !$Stop.read_only_verification_completed -and
        $Stop.handoff_write_started -is [bool] -and !$Stop.handoff_write_started -and
        (Test-RestartTerminalRestoration $Stop $result) -and
        $result.kind -ceq 'actual-cold-ABT-native-before-writable-v1' -and
        $result.selected_sha256 -ceq $Stop.expected_restored_selected_sha256
}

function Test-RestartSourceIdentity($Expected, $Observed) {
    if (!$Expected -or !$Observed) { return $false }
    foreach ($field in 'disk_guid', 'partition_guid') {
        $before = [guid]::Empty
        $after = [guid]::Empty
        if (![guid]::TryParse([string]$Expected.$field, [ref]$before) -or $before -eq [guid]::Empty -or
            ![guid]::TryParse([string]$Observed.$field, [ref]$after) -or $before -ne $after) { return $false }
    }
    return $Expected.partition_offset -gt 0 -and $Expected.partition_bytes -gt 0 -and
        $Expected.partition_offset -eq $Observed.partition_offset -and
        $Expected.partition_bytes -eq $Observed.partition_bytes
}

function Test-RestartPowerCut($CutUtc, $ObservedOff, $BeforeBootUtc, $AfterBootUtc) {
    $cut = [datetimeoffset]::MinValue
    $before = [datetimeoffset]::MinValue
    $after = [datetimeoffset]::MinValue
    return $ObservedOff -is [bool] -and $ObservedOff -and
        [datetimeoffset]::TryParse([string]$CutUtc, [ref]$cut) -and
        [datetimeoffset]::TryParse([string]$BeforeBootUtc, [ref]$before) -and
        [datetimeoffset]::TryParse([string]$AfterBootUtc, [ref]$after) -and
        $before -lt $cut -and $cut -lt $after
}

function Test-VerifiedRestartTerminal($Stop, $Results, [string]$Recovery, [string]$Verify) {
    $policy = switch -CaseSensitive ($Verify) {
        'fast' { 'extent_identity_v1' }
        'thorough' { 'full_content' }
    }
    if (!$policy -or $Stop.verification_policy -cne $policy -or
        ($Stop.streams_hashed -isnot [int] -and $Stop.streams_hashed -isnot [long]) -or $Stop.streams_hashed -lt 0 -or
        ($Stop.streams_without_content_baseline -isnot [int] -and $Stop.streams_without_content_baseline -isnot [long]) -or
        $Stop.streams_without_content_baseline -lt 0 -or
        ($Verify -ceq 'thorough' -and ($Stop.streams_without_content_baseline -ne 0 -or $Stop.streams_hashed -le 0))) {
        return $false
    }
    if ($null -eq $Results -or @($Results).Count -ne 1) { return $false }
    $result = @($Results)[0]
    if (!(Test-RestartTerminalRestoration $Stop $result)) { return $false }
    if ($Recovery -ceq 'rollback') {
        return $result.kind -ceq 'actual-cold-ABT-native-before-writable-v1' -and
            $Stop.expected_restored_selected_sha256 -cmatch '^[0-9a-f]{64}$' -and
            $result.selected_sha256 -ceq $Stop.expected_restored_selected_sha256
    }
    return $Recovery -ceq 'resume' -and $result.kind -ceq 'actual-cold-verified-before-handoff-v2' -and
        $result.selected_sha256 -ceq $Stop.selected_sha256 -and
        $result.verification_policy -ceq $policy -and
        $null -ne $result.readonly_streams_hashed -and $null -ne $result.readonly_streams_without_content_baseline -and
        $result.readonly_streams_hashed -eq $Stop.streams_hashed -and
        $result.readonly_streams_without_content_baseline -eq $Stop.streams_without_content_baseline -and
        $null -ne $result.readonly_native_metadata_objects -and $null -ne $result.retained_map_bindings -and
        $result.readonly_native_metadata_objects -eq $Stop.native_objects_verified -and
        $result.retained_map_bindings -eq $Stop.retained_map_bindings
}

function Get-RunningRecoveryMode([string]$Report) {
    if ($Report -match 'The recovery finished: the volume is converted') { 'resume' }
    elseif ($Report -match 'The recovery finished: the run had not started writing') { 'cancel' }
    elseif ($Report -match 'The recovery put the NTFS volume back') { 'rollback' }
}

function Get-QualificationInterruption([string]$Route, [string]$Case, $Verdict) {
    if ($Route -eq 'running' -and $Verdict.cut) {
        $hold = if ($Verdict.cut.hold_at -ne 'none') { $Verdict.cut.hold_at }
        return @{
            hold = $hold
            reached_hold = if ($hold) { $Verdict.cut.hold_reported }
            kind = 'vm-turned-off'
            recovery = if ($Verdict.cut.recovered_after_it) { $Verdict.cut.recovery_mode }
        }
    }
    @{
        hold = if ($Verdict.interrupt) { $Verdict.interrupt.point } elseif ($Verdict.interrupted_at) { $Verdict.interrupted_at } elseif ($Route -eq 'restart') { $Verdict.lab_fail_at }
        reached_hold = if ($Verdict.interrupt) { [bool]$Verdict.interrupt.held } elseif ($Verdict.lab_fail_at) { $Verdict.reached_lab_fail_at } elseif ($Verdict.interrupted_at) { $true }
        kind = if ($Verdict.interrupt) { $Verdict.interrupt.kind } elseif ($Verdict.interrupted_at) { 'process-termination' } elseif ($Verdict.lab_fail_at) { 'injected failure' }
        recovery = if ($Verdict.recovery -is [System.Collections.IDictionary]) { $Verdict.recovery.mode } elseif ($Verdict.recover_mode) { $Verdict.recover_mode } elseif ($Case -eq 'restart-cancel') { 'rollback' }
    }
}
