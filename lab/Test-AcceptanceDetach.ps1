# Synthetic receipts only. No guest or disk is opened.
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
. "$PSScriptRoot\AcceptanceDetach.ps1"
# The host can be PowerShell 7 while the guest parses remote script
# blocks with Windows PowerShell. Exercise this file with both shells.
$tokens = $null
$parseErrors = $null
$null = [Management.Automation.Language.Parser]::ParseFile(
    (Join-Path $PSScriptRoot 'Invoke-DataVolumeAttempt.ps1'), [ref]$tokens, [ref]$parseErrors)
if ($parseErrors.Count) { throw "Invalid data fixture script on PowerShell $($PSVersionTable.PSVersion): $($parseErrors[0])" }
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
Assert-AcceptanceDetach $shared example $partition 5 ReFS $peers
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
$withEvents.events = @(@{provider='disk'; id=157; xml='<Event/>'})
Assert-AcceptanceDetach $withEvents example $partition 5
foreach ($change in @(
    @{verified_detached=$false}, @{verified_detached='true'}, @{image='S:\other.vhdx'}, @{disk=4},
    @{partition=[guid]::NewGuid()}, @{filesystem='NTFS'}, @{events=$null}, @{started_utc=$now.AddMinutes(1).ToString('o')},
    @{events=@(@{provider='disk'; id=51; xml='<Event/>'})},
    @{events=@(@{provider='Microsoft-Windows-ReFS'; id=131; xml='<Event/>'})},
    @{events=@(@{provider='Microsoft-Windows-ReFS'; id=134; xml='<Event/>'})},
    @{events=@(@{provider='Microsoft-Windows-ReFS'; id=135; xml='<Event/>'})},
    @{events=@(@{provider='disk'; id=50; xml=''})}
)) {
    $trial = $ok.Clone()
    foreach ($key in $change.Keys) { $trial[$key] = $change[$key] }
    $failed = $false
    try { Assert-AcceptanceDetach $trial example $partition 5 } catch { $failed = $true }
    if (!$failed) { throw "Unverified detach accepted with changed $($change.Keys)" }
}
"Acceptance detach receipt checks passed."
