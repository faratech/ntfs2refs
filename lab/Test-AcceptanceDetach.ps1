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
$partition = [guid]::NewGuid()
$now = [datetime]::UtcNow
$ok = @{ image='S:\datalab\example.vhdx'; partition=$partition.ToString(); disk=5; verified_detached=$true; filesystem='ReFS'
    started_utc=$now.ToString('o'); finished_utc=$now.AddSeconds(1).ToString('o'); events=@() }
Assert-AcceptanceDetach $ok example $partition 5
$rollback = $ok.Clone()
$rollback.filesystem = 'NTFS'
Assert-AcceptanceDetach $rollback example $partition 5 NTFS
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
    @{events=@(@{provider='disk'; id=50; xml=''})}
)) {
    $trial = $ok.Clone()
    foreach ($key in $change.Keys) { $trial[$key] = $change[$key] }
    $failed = $false
    try { Assert-AcceptanceDetach $trial example $partition 5 } catch { $failed = $true }
    if (!$failed) { throw "Unverified detach accepted with changed $($change.Keys)" }
}
"Acceptance detach receipt checks passed."
