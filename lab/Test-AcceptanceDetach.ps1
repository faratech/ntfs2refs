# Synthetic receipts only. No guest or disk is opened.
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
. "$PSScriptRoot\AcceptanceDetach.ps1"
# Run the guest departure check against simulated Windows mount views.
& {
    $checks = @((Get-Command Invoke-AcceptanceDetach).ScriptBlock.Ast.FindAll({
        param($node) $node -is [Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -eq 'Wait-AcceptanceOffline'
    }, $true))
    if ($checks.Count -ne 1) { throw 'Expected one guest departure check' }
    . ([scriptblock]::Create($checks[0].Extent.Text))
    $original = @{Number=5; UniqueId='test-disk'}
    $state = @{count=0; disk='test-disk'; offline=$true; visible=$true}
    function Get-AcceptanceDisk { @{UniqueId=$state.disk; IsOffline=$state.offline} }
    function Get-Volume {
        [CmdletBinding()]param()
        $state.count++
        if (!$state.visible) { return }
        [pscustomobject]@{DriveLetter='C'; UniqueId='control'}
        if ($state.count -eq 2) { [pscustomobject]@{DriveLetter='W'; UniqueId='different'} }
        if ($state.count -eq 3) { [pscustomobject]@{DriveLetter=$null; UniqueId='original'} }
    }
    $probes = Wait-AcceptanceOffline $original @('V','W','X') @('original','other','protected') {
        'C:\'
        if ($state.count -eq 1) { 'X:\' }
    }
    if ($probes -ne 4) { throw "Did not wait for all mount views to clear ($probes observations)" }
    foreach ($change in 'empty','changed','online','no-drives') {
        $state.disk = if ($change -eq 'changed') { 'different' } else { 'test-disk' }
        $state.offline = $change -ne 'online'
        $state.visible = $change -ne 'empty'
        $rejected = $false
        try { Wait-AcceptanceOffline $original @('V') @('original') { if ($change -ne 'no-drives') { 'C:\' } } }
        catch { $rejected = $true }
        if (!$rejected) { throw "Accepted $change before detach" }
    }
}
# The host can be PowerShell 7 while the guest parses remote script
# blocks with Windows PowerShell. Exercise this file with both shells.
$tokens = $null
$parseErrors = $null
$null = [Management.Automation.Language.Parser]::ParseFile(
    (Join-Path $PSScriptRoot 'Invoke-DataVolumeAttempt.ps1'), [ref]$tokens, [ref]$parseErrors)
if ($parseErrors.Count) { throw "Invalid data fixture script on PowerShell $($PSVersionTable.PSVersion): $($parseErrors[0])" }
# Run the same identity checks the guest uses without issuing any disk commands.
$ast = [Management.Automation.Language.Parser]::ParseFile(
    (Join-Path $PSScriptRoot 'guest/Test-ConvertedVolumeUse.ps1'), [ref]$null, [ref]$parseErrors)
if ($parseErrors.Count) { throw "Invalid remount script on PowerShell $($PSVersionTable.PSVersion): $($parseErrors[0])" }
foreach ($name in 'Assert-UseDisk','Assert-UsePartition') {
    $checks = @($ast.FindAll({param($node) $node -is [Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -eq $name}, $true))
    if ($checks.Count -ne 1) { throw "Expected one guest check for $name" }
    . ([scriptblock]::Create($checks[0].Extent.Text))
}
$identity = @{UniqueId='disk-id'; Number=7; IsSystem=$false; IsBoot=$false}
Assert-UseDisk $identity $identity 1
foreach ($change in @(@{Number=3}, @{UniqueId='other'}, @{IsBoot=$true}, @{IsSystem=$true})) {
    $other = $identity.Clone()
    foreach ($key in $change.Keys) { $other[$key] = $change[$key] }
    $failed = $false
    try { Assert-UseDisk $identity $other 2 } catch { $failed = $true }
    if (!$failed) { throw "Accepted changed disk identity during remount: $($change.Keys)" }
}
$identity = @{DiskNumber=7; PartitionNumber=2; Guid=[guid]::NewGuid(); Offset=1MB; Size=64GB}
Assert-UsePartition $identity $identity 1
foreach ($change in @(@{DiskNumber=1}, @{PartitionNumber=4}, @{Guid=[guid]::NewGuid()}, @{Offset=4MB}, @{Size=1GB})) {
    $other = $identity.Clone()
    foreach ($key in $change.Keys) { $other[$key] = $change[$key] }
    $failed = $false
    try { Assert-UsePartition $identity $other 2 } catch { $failed = $true }
    if (!$failed) { throw "Accepted changed partition identity during remount: $($change.Keys)" }
}
# Exercise the transcript expression without running the VM harness.
$patterns = @($tokens | Where-Object { $_.Kind -eq 'StringLiteral' -and $_.Value.Contains('Recovery completed\. Records:') })
if ($patterns.Count -ne 1) { throw 'Expected one recovery output expression' }
$linePattern = $patterns[0].Value
$folder = 'S:\ntfs2refs-recovery-' + [guid]::NewGuid().ToString('N')
$line = "Recovery completed. Records: $folder"
foreach ($transcript in $line, "Proceed with this resource-profile recovery? [y/N] $line") {
    if ($transcript -notmatch $linePattern -or $Matches[1] -cne $folder) { throw "Missed recovery folder in $transcript" }
}
foreach ($bad in "unrelated $line", "$line\extra", 'Recovery completed. Records: S:\other', $line.Substring(0,$line.Length-1)) {
    if ($bad -match $linePattern) { throw "Accepted unexpected output folder in $bad" }
}
$partition = [guid]::NewGuid()
$now = [datetime]::UtcNow
$ok = @{ image='S:\datalab\example.vhdx'; partition=$partition.ToString(); disk=5; verified_detached=$true; filesystem='ReFS'
    offline_observations=1; offline_volumes=@('target')
    device_absent=$true; failure=$null; event_error=$null
    started_utc=$now.ToString('o'); finished_utc=$now.AddSeconds(1).ToString('o'); events=@() }
Assert-AcceptanceDetach $ok example $partition 5
$small = $ok.Clone()
$small.image = 'S:\datalab\example.vhd'
Assert-AcceptanceDetach $small example $partition 5 -Container vhd
$wrong = $false
try { Assert-AcceptanceDetach $small example $partition 5 } catch { $wrong = $true }
if (!$wrong) { throw 'A VHD detach was accepted for a VHDX fixture' }
$rollback = $ok.Clone()
$rollback.filesystem = 'NTFS'
Assert-AcceptanceDetach $rollback example $partition 5 NTFS
$peers = @{ w=[guid]::NewGuid(); x=[guid]::NewGuid() }
$shared = $ok.Clone()
$shared.siblings = $peers.Clone()
$shared.siblings.read_only = $true
$shared.offline_volumes = @('target','first','second')
Assert-AcceptanceDetach $shared example $partition 5 ReFS $peers
foreach ($volumes in @(@('target','first'), @('target','first','FIRST'), @('target','','second'))) {
    $fault = $shared.Clone()
    $fault.offline_volumes = $volumes
    $failed = $false
    try { Assert-AcceptanceDetach $fault example $partition 5 ReFS $peers } catch { $failed = $true }
    if (!$failed) { throw 'Incomplete sibling departure accepted' }
}
foreach ($bad in @(@{x=[guid]::NewGuid()}, @{w=[guid]::NewGuid()}, @{read_only=$false})) {
    $fault = $shared.Clone()
    $fault.siblings = $shared.siblings.Clone()
    foreach ($key in $bad.Keys) { $fault.siblings[$key] = $bad[$key] }
    $failed = $false
    try { Assert-AcceptanceDetach $fault example $partition 5 ReFS $peers } catch { $failed = $true }
    if (!$failed) { throw "Accepted changed sibling evidence $($bad.Keys)" }
}
$wrong = $false
try { Assert-AcceptanceDetach $ok example $partition 5 NTFS } catch { $wrong = $true }
if (!$wrong) { throw 'A ReFS receipt was accepted for a rollback to NTFS' }
$withEvents = $ok.Clone()
$withEvents.events = @(@{provider='disk'; id=157; level=4; xml='<Event/>'})
Assert-AcceptanceDetach $withEvents example $partition 5
foreach ($change in @(
    @{verified_detached=$false}, @{verified_detached='true'}, @{image='S:\other.vhdx'}, @{disk=4},
    @{partition=[guid]::NewGuid()}, @{filesystem='NTFS'}, @{events=$null}, @{started_utc=$now.AddMinutes(1).ToString('o')},
    @{device_absent=$false}, @{device_absent='false'}, @{failure='Still attached'}, @{event_error='Access denied'},
    @{offline_observations=0}, @{offline_observations='1'}, @{offline_volumes=$null}, @{offline_volumes='target'},
    @{events=@(@{provider='disk'; id=51; level=4; xml='<Event/>'})},
    @{events=@(@{provider='Microsoft-Windows-ReFS'; id=131; level=4; xml='<Event/>'})},
    @{events=@(@{provider='Microsoft-Windows-ReFS'; id=134; level=4; xml='<Event/>'})},
    @{events=@(@{provider='Microsoft-Windows-ReFS'; id=135; level=4; xml='<Event/>'})},
    @{events=@(@{provider='Microsoft-Windows-FilterManager'; id=3; level=2; xml='<Event/>'})},
    @{events=@(@{provider='Microsoft-Windows-Ntfs'; id=137; level=3; xml='<Event/>'})},
    @{events=@(@{provider='disk'; id=157; level=3; xml='<Event/>'})},
    @{events=@(@{provider='disk'; id=50; level=4; xml=''})},
    @{events=@(@{provider='disk'; id=50; xml='<Event/>'})}
)) {
    $trial = $ok.Clone()
    foreach ($key in $change.Keys) { $trial[$key] = $change[$key] }
    $failed = $false
    try { Assert-AcceptanceDetach $trial example $partition 5 } catch { $failed = $true }
    if (!$failed) { throw "Unverified detach accepted with changed $($change.Keys)" }
}
"Acceptance detach receipt checks passed."
