# Host-only checks. The virtual DVD, Windows Setup and guest session are simulated.
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
. "$PSScriptRoot\WindowsAcceptance.ps1"

function Read-LabScript([string]$Path) {
    $errors = $null
    $tree = [Management.Automation.Language.Parser]::ParseFile(
        (Join-Path $PSScriptRoot $Path), [ref]$null, [ref]$errors)
    if ($errors.Count) { throw $errors[0] }
    $tree
}

$boot = Read-LabScript 'Invoke-BootConversionAttempt.ps1'
$running = Read-LabScript 'Invoke-RunningWindowsAttempt.ps1'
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

'Windows acceptance media checks passed.'
