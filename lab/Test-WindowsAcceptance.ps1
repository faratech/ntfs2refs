# Host-only checks. The virtual DVD, Windows Setup and guest session are simulated.
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
. "$PSScriptRoot\WindowsAcceptance.ps1"
. "$PSScriptRoot\BootObservation.ps1"

function Read-LabScript([string]$Path) {
    $errors = $null
    $tree = [Management.Automation.Language.Parser]::ParseFile(
        (Join-Path $PSScriptRoot $Path), [ref]$null, [ref]$errors)
    if ($errors.Count) { throw $errors[0] }
    $tree
}

$boot = Read-LabScript 'Invoke-BootConversionAttempt.ps1'
$running = Read-LabScript 'Invoke-RunningWindowsAttempt.ps1'

# A log read denied by Windows must never turn into a measured zero.
# Replay the actual remote query against a simulated control guest.
& {
    $start = (Get-Date).AddMinutes(-5)
    function Invoke-Command {
        [CmdletBinding()]param($Session, [scriptblock]$ScriptBlock)
        if ($Session -ne 'test') { throw 'Unexpected guest' }
        & $ScriptBlock
    }
    function Get-CimInstance {
        [CmdletBinding()]param($ClassName)
        if ($ClassName -ne 'Win32_OperatingSystem') { throw 'Wrong clock source' }
        [pscustomobject]@{LastBootUpTime=$start}
    }
    function Get-ScheduledTask {
        [CmdletBinding()]param($TaskPath,$TaskName)
        if ($mode -eq 'no-task') { throw 'History denied' }
        [pscustomobject]@{Name=$TaskName}
    }
    function Get-ScheduledTaskInfo {
        [CmdletBinding()]param([Parameter(ValueFromPipeline)]$Task)
        process { [pscustomobject]@{ LastRunTime=$start.AddSeconds(1) } }
    }
    function Get-WinEvent {
        [CmdletBinding()]param($FilterHashtable,$ListLog)
        if ($ListLog) { return [pscustomobject]@{IsEnabled=$mode -ne 'disabled'} }
        if ($FilterHashtable.LogName -ne 'Microsoft-Windows-Storage-Storport/Operational' -or
            $FilterHashtable.Id -ne 557 -or $FilterHashtable.StartTime -ne $start -or
            $FilterHashtable.EndTime -lt $start) { throw 'Invalid event filter' }
        if ($mode -eq 'empty') { Write-Error 'No events' -ErrorId NoMatchingEventsFound; return }
        if ($mode -eq 'denied') { Write-Error 'Channel access denied' -ErrorId AccessDenied; return }
        foreach ($n in 2,1) {
            $event = [pscustomobject]@{ProviderName='Microsoft-Windows-Storage-Storport'; Id=557
                RecordId=$n; TimeCreated=$start.AddSeconds($n)}
            $event | Add-Member -MemberType ScriptMethod -Name ToXml -Value { "<Event>$($this.RecordId)</Event>" }
            $event
            if ($mode -eq 'partial') { throw 'Event read interrupted' }
        }
    }
    foreach ($mode in 'events','empty','denied','disabled','partial','no-task') {
        $window = Read-ControlDiskEvents test | ConvertFrom-Json
        $fields = $window.summary
        if ([datetimeoffset]$window.boot_utc -ne [datetimeoffset]$start -or $window.events -isnot [Collections.IList]) {
            throw "Lost the control OS event window for $mode"
        }
        if ($mode -in 'denied','disabled','partial') {
            if ($null -ne $fields.disk_io_over_30_seconds -or $fields.first -or $fields.last -or
                !$fields.disk_io_error -or !$fields.maintenance_started -or
                ($mode -eq 'partial' -and ($window.events.Count -ne 1 -or $window.events[0].xml -cne '<Event>2</Event>'))) {
                throw "Incomplete log reported as measured or lost partial evidence for $mode"
            }
        } elseif ($mode -eq 'empty') {
            if ($null -eq $fields.disk_io_over_30_seconds -or $fields.disk_io_over_30_seconds -ne 0 -or
                $window.events.Count -or $fields.disk_io_error) { throw 'A successful empty query did not record zero' }
        } elseif ($fields.disk_io_over_30_seconds -ne 2 -or $window.events.Count -ne 2 -or
            $fields.first -ne $start.AddSeconds(1).ToString('HH:mm:ss') -or
            $fields.last -ne $start.AddSeconds(2).ToString('HH:mm:ss') -or
            $window.events[1].record -ne 1 -or $window.events[1].xml -cne '<Event>1</Event>' -or
            [datetimeoffset]$window.events[0].time_utc -ne [datetimeoffset]$start.AddSeconds(2) -or
            ($mode -eq 'no-task' -and (!$fields.maintenance_error -or $fields.maintenance_started))) {
            throw "Incomplete event observation for $mode"
        }
    }
}
foreach ($scriptTree in $boot, $running) {
    $routes = @($scriptTree.FindAll({ param($n)
        $n -is [Management.Automation.Language.CommandAst] -and $n.GetCommandName() -eq 'Invoke-WindowsAcceptance'
    }, $true))
    $expected = if ($scriptTree -eq $boot) { 'NTFS,ReFS' } else { 'ReFS' }
    if ((@($routes | ForEach-Object { $_.CommandElements[1].Value }) -join ',') -ne $expected -or
        @($routes | Where-Object { $_.CommandElements[2].Extent.Text -ne '$acceptanceMedia' }).Count) {
        throw 'Both post-boot routes must receive the preserved DVD identity'
    }
}

& {
    $state = @{ vm=[pscustomobject]@{ Name='test'; Id=[guid]::NewGuid() }; mounted=$null; disk=$false
        actions=0; uses=0; wait=0; failure=''; code='0xC1900208'; observation=$true }
    $original = [pscustomobject]@{ VMId=$state.vm.Id; Path='windows.iso'; ControllerNumber=0; ControllerLocation=3 }
    function Say($Text) {}
    function Get-LabVm { $state.vm }
    function Invoke-DriveChange([scriptblock]$Change) { & $Change }
    function Start-Sleep($Milliseconds) { $state.wait++ }
    function Get-VMDvdDrive {
        [CmdletBinding()]param($VM, $VMSnapshot)
        if ($VMSnapshot) { return $original }
        if (!$state.mounted -or $state.failure -eq 'absent' -or (!$state.wait -and $state.failure -eq 'late')) { return }
        $state.mounted
    }
    function Get-VMHardDiskDrive {
        [CmdletBinding()]param($VM)
        if ($state.disk) { [pscustomobject]@{ ControllerNumber=0; ControllerLocation=3 } }
    }
    function Add-VMDvdDrive {
        [CmdletBinding()]param($VM, $Path, $ControllerNumber, $ControllerLocation)
        if ($VM.Id -ne $state.vm.Id -or $Path -ne 'windows.iso' -or
            $state.disk -eq $PSBoundParameters.ContainsKey('ControllerLocation') -or
            (!$state.disk -and ($ControllerNumber -ne 0 -or $ControllerLocation -ne 3))) {
            throw 'Unexpected attach'
        }
        $state.actions++
        if ($state.failure -eq 'denied') { throw 'Access is denied' }
        $state.mounted = [pscustomobject]@{ VMId=$VM.Id; Path=$Path }
        if ($state.failure -eq 'other') { $state.mounted.Path = 'unrelated.iso' }
    }
    function Invoke-WindowsUseTest($Expected) {
        if ($state.mounted.Path -ne 'windows.iso') { throw 'Incorrect media' }
        $state.uses++
        $step = [pscustomobject]@{ step='Setup compatibility scan from installation media, observed'; ok=$state.observation }
        [pscustomobject]@{ passed=$true; steps=@($step); setup_exit=$state.code }
    }
    # Read the real assignment in the caller's scope. The drive object is
    # changed on removal, and a same-named variable in a child scope is lost.
    $assignment = @($boot.FindAll({ param($n)
        $n -is [Management.Automation.Language.AssignmentStatementAst] -and $n.Left.Extent.Text -eq '$acceptanceMedia'
    }, $true))
    if ($assignment.Count -ne 1 -or $assignment[0].Parent.Parent -isnot [Management.Automation.Language.IfStatementAst]) {
        throw 'Boot harness did not preserve the checkpoint media before boot'
    }
    $vm = $state.vm
    $snapshots = @('baseline')
    . ([scriptblock]::Create($assignment[0].Extent.Text))
    foreach ($bad in @(@{ drives=@() }, @{ drives=@($original,$original) })) {
        $rejected = $false
        try { Get-WindowsAcceptanceMedia $vm $bad.drives } catch { $rejected = $true }
        if (!$rejected) { throw 'Accepted missing or ambiguous checkpoint media' }
    }
    $original.Path = $null
    foreach ($route in 'NTFS','ReFS') {
        $state.disk = $route -eq 'ReFS'
        $state.mounted = $null; $state.failure = 'late'; $state.wait = 0
        $result = Invoke-WindowsAcceptance $route $acceptanceMedia
        if (!$result.passed -or $state.wait -ne 1) { throw "Lost the original DVD on $route" }
    }
    $state.failure = ''
    if (!(Invoke-WindowsAcceptance 'ReFS' $acceptanceMedia).passed -or $state.actions -ne 2 -or $state.uses -ne 3) {
        throw 'Reattached a DVD already present or refused a reported compatibility block'
    }
    foreach ($problem in 'denied','absent','other') {
        $state.mounted = $null; $state.failure = $problem
        $result = Invoke-WindowsAcceptance 'NTFS' $acceptanceMedia
        if ($result.passed -or $state.uses -ne 3 -or $result.error -notlike '*windows.iso*') {
            throw "Accepted $problem media or lost its identity"
        }
    }
    $state.failure = ''
    $state.mounted = [pscustomobject]@{ VMId=$state.vm.Id; Path='windows.iso' }
    $state.observation = $null
    if ((Invoke-WindowsAcceptance 'ReFS' $acceptanceMedia).passed) { throw 'A skipped scan passed' }
    $state.observation = $true
    foreach ($bad in $null, 'no exit', '0x123') {
        $state.code = $bad
        if ((Invoke-WindowsAcceptance 'ReFS' $acceptanceMedia).passed) { throw 'A missing or incomplete Setup exit passed' }
    }
    $state.vm.Id = [guid]::NewGuid()
    if ((Invoke-WindowsAcceptance 'ReFS' $acceptanceMedia).passed) { throw 'A different VM was accepted' }
}

# Use the guest's actual scan step, with no executable or disk access.
& {
    $guest = Read-LabScript 'guest\Test-ConvertedWindowsUse.ps1'
    $statement = @($guest.FindAll({ param($n)
        $n -is [Management.Automation.Language.CommandAst] -and $n.GetCommandName() -eq 'Step' -and
            $n.CommandElements[1].Value -like 'Setup compatibility scan*'
    }, $true))
    if ($statement.Count -ne 1) { throw 'Expected one Windows Setup observation' }
    $body = $statement[0].CommandElements[2].ScriptBlock.GetScriptBlock()
    $state = @{ reads=0; starts=0; mode='late' }
    $system = 'C:'
    $scan = @{ exit_code=$null }
    $RequireInstallationMedia = $true
    function Start-Sleep($Milliseconds) {}
    function Get-Volume {
        $state.reads++
        if ($state.mode -eq 'missing' -or $state.reads -lt 3) { return }
        [pscustomobject]@{ DriveType='CD-ROM'; DriveLetter='R' }
        if ($state.mode -eq 'ambiguous') { [pscustomobject]@{ DriveType='CD-ROM'; DriveLetter='T' } }
    }
    function Test-Path($LiteralPath) { $LiteralPath -match '^[RT]:\\setup\.exe$' }
    function Get-ChildItem { [CmdletBinding()]param($LiteralPath, $Filter) }
    function Start-Process($FilePath, $ArgumentList, $WindowStyle, [switch]$PassThru, [switch]$Wait) {
        if ($FilePath -ne 'R:\setup.exe' -or !$Wait -or !$PassThru -or 'ScanOnly' -notin $ArgumentList) {
            throw 'Unexpected Setup command'
        }
        $state.starts++
        [pscustomobject]@{ ExitCode=[int]0xC1900208 }
    }
    $detail = & $body
    if ($state.reads -ne 3 -or $state.starts -ne 1 -or $scan.exit_code -cne '0xC1900208' -or
        $detail -notlike '*0xC1900208*') { throw 'Lost the guest Setup observation' }
    foreach ($reason in 'missing','ambiguous') {
        $state.mode = $reason; $failure = ''
        try { $null = & $body } catch { $failure = $_.Exception.Message }
        if (!$failure -or $failure -like 'skipped:*' -or $state.starts -ne 1) { throw "Accepted $reason guest media" }
    }
}

# A connected guest must prove the identity of the running Windows. The
# original payload and a lock screen alone cannot prove a desktop boot.
& {
    function Say($Text) {}
    $source = [pscustomobject]@{ source_partition=3; source_guid=[guid]::NewGuid().ToString('B') }
    $timeout = @($boot.FindAll({ param($n)
        $n -is [Management.Automation.Language.AssignmentStatementAst] -and
            $n.Left.Extent.Text -eq '$verdict.boot' -and $n.Right.Extent.Text.Contains('guest_connection_error')
    }, $true))
    if ($timeout.Count -ne 1) { throw 'Missing guest timeout record' }
    function Get-LabVm { [pscustomobject]@{ State='Running' } }
    function Get-VMIntegrationService($VM, $Name) { [pscustomobject]@{ PrimaryStatusDescription='OK' } }
    $script:lastGuestError = 'connection timed out'
    function New-BootObservation {
        $files = foreach ($name in 'System32\winload.efi','System32\drivers\refs.sys') {
            [pscustomobject]@{ file=$name; status='Valid'; signer='CN=Microsoft Windows, O=Microsoft Corporation, C=US'
                sha256=('a' * 64) }
        }
        [pscustomobject]@{
            observed=[pscustomobject]@{ disks=@([pscustomobject]@{ Number=0 }); disk=0; system_drive='C:'
                windows_directory='C:\Windows'; partition=3; partition_guid=$source.source_guid; secure_boot=$true
                newer_than_control_boot=$true; health='Healthy'; filesystem='ReFS'; refs_version='3.14'
                cluster_bytes=4096; signatures=$files }
            desktop=[ordered]@{ shell=$true; user='LabAdmin' }
        }
    }
    foreach ($route in 'control','rollback','conversion','resume') {
        $verdict = [ordered]@{ boot=$null }
        . ([scriptblock]::Create($timeout[0].Extent.Text))
        if ((Confirm-Disk0Boot $verdict $null $source $route) -or $verdict.outcome -ne "$route-guest-session-timeout" -or
            $null -ne $verdict.boot.reached_windows -or $verdict.boot.desktop_checked -or
            $verdict.boot.guest_connection_error -ne 'connection timed out') { throw "Lost transport failure on $route" }
        $started = New-BootObservation
        if ($route -in 'control','rollback') { $started.observed.filesystem = 'NTFS' }
        if (!(Confirm-Disk0Boot $verdict $started $source $route)) { throw "Refused complete $route evidence" }
        $started.desktop.shell = $false
        if ((Confirm-Disk0Boot $verdict $started $source $route) -or $verdict.outcome -notlike '*-without-desktop' -or
            !$verdict.boot.reached_windows -or !$verdict.boot.desktop_checked) { throw "Lost desktop failure on $route" }
        $started.desktop.shell = $true; $started.desktop.user = 'other'
        if (Confirm-Disk0Boot $verdict $started $source $route) { throw "Accepted another desktop on $route" }
    }
    foreach ($change in 'none-signed','missing-driver','duplicate','extra','invalid','bad-hash','other-signer',
            'drive','directory','disk','disk-list','extra-disk','partition','guid','boot','old-boot','health',
            'filesystem','cluster','version','incomplete') {
        $started = New-BootObservation
        $os = $started.observed
        switch ($change) {
            'none-signed'    { $os.signatures = @() }
            'missing-driver' { $os.signatures = @($os.signatures[0]) }
            'duplicate'      { $os.signatures[1] = $os.signatures[0] }
            'extra'          { $os.signatures += $os.signatures[1] }
            'invalid'        { $os.signatures[0].status = 'NotSigned' }
            'bad-hash'       { $os.signatures[1].sha256 = 'short' }
            'other-signer'   { $os.signatures[1].signer = 'CN=Other, O=Other' }
            'drive'          { $os.system_drive = 'D:' }
            'directory'      { $os.windows_directory = 'D:\Windows' }
            'disk'           { $os.disk = 2 }
            'disk-list'      { $os.disks[0].Number = 1 }
            'extra-disk'     { $os.disks += [pscustomobject]@{ Number=1 } }
            'partition'      { $os.partition = 4 }
            'guid'           { $os.partition_guid = [guid]::Empty }
            'boot'           { $os.secure_boot = 'false' }
            'old-boot'       { $os.newer_than_control_boot = $false }
            'health'         { $os.health = 'Warning' }
            'filesystem'     { $os.filesystem = 'NTFS' }
            'cluster'        { $os.cluster_bytes = 65536 }
            'version'        { $os.refs_version = '3.13' }
            'incomplete'     { $os.PSObject.Properties.Remove('signatures') }
        }
        if ((Confirm-Disk0Boot $verdict $started $source conversion) -or $verdict.outcome -ne 'booted-but-checks-failed' -or
            !$verdict.boot.check_failures.Count) { throw "Accepted $change or lost the boot failure reason" }
    }
}

& {
    $diagnostic = @($boot.FindAll({ param($n)
        $n -is [Management.Automation.Language.AssignmentStatementAst] -and $n.Left.Extent.Text -eq '$verdict.outcome' -and
            $n.Right.Extent.Text.Contains('diagnose-clean')
    }, $true))
    if ($diagnostic.Count -ne 1) { throw 'Expected the Windows diagnosis decision' }
    $decide = [scriptblock]::Create($diagnostic[0].Extent.Text)
    $verdict = @{}; $exit = 0; $sourceIntact = $true
    $diagnosis = @{ failures=0; examined_all_objects=$true }
    foreach ($listing in 'not-run','not-compared','tool-failed','unknown','differs','identical') {
        . $decide
        $wanted = switch ($listing) {
            'identical' { 'diagnose-clean' }
            'differs' { 'diagnose-source-listing-differs' }
            default { 'diagnose-source-not-compared' }
        }
        if ($verdict.outcome -ne $wanted) { throw "Unexpected diagnosis for $listing" }
        foreach ($resumed in $true,$false) {
            $offline = Get-WindowsConversionOutcome $listing $resumed
            $online = Get-WindowsConversionOutcome $listing $resumed -Booted
            $want = switch ($listing) {
                'identical' {
                    if ($resumed) { 'RESUMED-NOT-BOOTED RESUMED-BOOTED-ON-REFS' }
                    else { 'converted-not-booted BOOTED-ON-REFS' }
                }
                'differs' { 'converted-but-listing-differs booted-but-listing-differs' }
                { $_ -in 'not-run','not-compared' } { 'converted-not-compared booted-not-compared' }
                default { 'converted-listing-tool-failed booted-listing-tool-failed' }
            }
            if ("$offline $online" -cne $want) { throw "Unexpected conversion outcomes for $listing, resumed=$resumed" }
        }
    }
    $sourceIntact = $false; $listing = 'not-run'
    . $decide
    if ($verdict.outcome -ne 'diagnose-changed-source') { throw 'Skipped listing hid a changed source' }
}

'Windows acceptance media, boot and listing checks passed.'
