# Windows expires a local account's password 42 days after it was last set. A
# checkpoint keeps that date while the guest's clock follows the host's, so a
# restored lab Windows refuses the lab account from that day on: PowerShell
# Direct says only "The credential is invalid", and the console asks for a new
# password. This answers the console with the same password, so the saved
# credential stays right. Only the running guest is changed, never a checkpoint.

# What a wait for a guest keeps between its tries.
function New-GuestPasswordRenewal {
    [pscustomobject]@{ refused_since = $null; tries = 0 }
}
# The guest's keyboard, as Enter-Desktop uses it, and its console's picture.
function Get-GuestConsole([string]$VmId) {
    $ns = 'root\virtualization\v2'
    $system = Get-CimInstance -Namespace $ns -ClassName Msvm_ComputerSystem -Filter "Name='$($VmId.ToUpperInvariant())'"
    [pscustomobject]@{
        keyboard = Get-CimAssociatedInstance -InputObject $system -ResultClassName Msvm_Keyboard
        settings = Get-CimAssociatedInstance -InputObject $system -ResultClassName Msvm_VirtualSystemSettingData | Where-Object VirtualSystemType -eq 'Microsoft:Hyper-V:System:Realized'
        service = Get-CimInstance -Namespace $ns -ClassName Msvm_VirtualSystemManagementService
    }
}
function Get-ConsolePicture($Console) {
    $picture = Invoke-CimMethod -InputObject $Console.service -MethodName GetVirtualSystemThumbnailImage -Arguments @{ TargetSystem = $Console.settings; WidthPixels = [uint16]320; HeightPixels = [uint16]240 }
    if ($picture.ReturnValue -ne 0 -or -not $picture.ImageData) { throw 'the console has no picture' }
    , [byte[]]$picture.ImageData
}
# How many of a picture's 76,800 pixels (two bytes each) differ from another's.
function Measure-PictureChange([byte[]]$Before, [byte[]]$After) {
    $changed = 0
    for ($at = 0; $at -lt $Before.Length; $at += 2) { if ($Before[$at] -ne $After[$at] -or $Before[$at + 1] -ne $After[$at + 1]) { $changed++ } }
    $changed
}
# Does one thing at the console and waits until the screen has changed and
# then stood still for three seconds: a guest that has just started takes from
# one second to most of a minute for a step, and what is typed meanwhile is
# lost. Where a text field is expected its cursor may blink, a few pixels.
# Where only a message is expected nothing may move: the "Welcome" that comes
# first differs from it by no more than its small turning ring.
# Between the lock screen and the sign-in nearly the whole picture changes
# (76,000 of 76,800 pixels), at any step of the sign-in under 7,000, and at
# each minute of the lock screen's clock 700: that is no answer to a key.
function Step-Console($Console, [string]$What, [string]$Method, $Arguments, [switch]$Message, [switch]$Opens, [int]$Seconds = 120) {
    $before = Get-ConsolePicture $Console; $last = $before; $still = 0; $moving = if ($Message) { 1 } else { 30 }
    $null = Invoke-CimMethod -InputObject $Console.keyboard -MethodName $Method -Arguments $Arguments
    for ($second = 0; $second -lt $Seconds; $second++) {
        Start-Sleep -Seconds 1
        $now = Get-ConsolePicture $Console
        $still = if ((Measure-PictureChange $last $now) -lt $moving) { $still + 1 } else { 0 }
        $last = $now
        if ($still -lt 3) { continue }
        $changed = Measure-PictureChange $before $now; $whole = $changed -ge $now.Length / 4
        if ($Opens -and $whole) { return }
        if (!$Opens -and $whole) { throw "the console left the sign-in at $What" }
        if (!$Opens -and $changed -ge 30) { return }
    }
    throw "the console did not answer $What within $Seconds seconds"
}
function Test-GuestSession([string]$VmId, [pscredential]$Credential) {
    try { Remove-PSSession (New-PSSession -VMId $VmId -Credential $Credential -ErrorAction Stop); $true } catch { $false }
}
# Called with the error of each failed try to reach a guest. Once the
# credential alone has been refused for two minutes (a Windows that is still
# starting refuses it for a moment too), signs in at the console and renews an
# expired password; again after two more, three times at most. True when it is
# done.
function Update-ExpiredGuestPassword($Renewal, [string]$VmId, [pscredential]$Credential, [string]$LastError, [scriptblock]$Log) {
    if ($LastError -notmatch 'credential is invalid') { $Renewal.refused_since = $null; return $false }
    if ($null -eq $Renewal.refused_since) { $Renewal.refused_since = Get-Date; return $false }
    if ($Renewal.tries -ge 3 -or ((Get-Date) - $Renewal.refused_since).TotalSeconds -lt 120) { return $false }
    $Renewal.tries++; $Renewal.refused_since = $null
    try {
        $console = Get-GuestConsole $VmId
        $password = @{ asciiText = $Credential.GetNetworkCredential().Password }
        $enter = @{ keyCode = [uint32]0x0D }
        # Every try begins at the lock screen. A key opens it, and what is typed
        # before it has opened is lost, so the password waits for that.
        $open = { Step-Console $console 'a key at the lock screen' TypeKey @{ keyCode = [uint32]0x08 } -Opens -Seconds 60 }
        if ($Renewal.tries -eq 1) { & $open }
        else {
            # An earlier try may have left any page. Escape cancels one, and
            # goes from the sign-in to the lock screen or back; a sign-in left
            # alone for 30 seconds goes back to the lock screen too. Only a
            # message with nothing but an OK stays, and takes Enter.
            $leave = { param($code) $null = Invoke-CimMethod -InputObject $console.keyboard -MethodName TypeKey -Arguments @{ keyCode = [uint32]$code }; Start-Sleep -Seconds 60 }
            & $leave 0x1B
            try { & $open } catch { & $leave 0x0D; & $open }
        }
        Step-Console $console 'the password' TypeText $password
        $signedIn = $null
        try { Step-Console $console 'the sign-in' TypeKey $enter -Message } catch { $signedIn = $_ }
        # Signed in: it had not expired, and nothing more may be typed.
        if (Test-GuestSession $VmId $Credential) { & $Log 'the guest accepted the lab account at its console'; return $true }
        if ($signedIn) { throw $signedIn }
        Step-Console $console 'OK to a password that must be changed' TypeKey $enter
        Step-Console $console 'the new password' TypeText $password      # the old one is filled in
        Step-Console $console 'the key to the next field' TypeKey @{ keyCode = [uint32]0x09 }
        Step-Console $console 'the new password again' TypeText $password
        # "Your password has been changed", which it has. Its OK is left alone:
        # that signs in to the desktop, the first time for minutes, in which
        # Windows ends every PowerShell Direct session.
        Step-Console $console 'the change' TypeKey $enter -Message
        if (-not (Test-GuestSession $VmId $Credential)) { throw 'everything was typed, and the guest still refuses the credential' }
        & $Log 'the lab password had expired: renewed it at the console with the same one'
        return $true
    } catch { & $Log "renewing the guest's password at its console failed: $($_.Exception.Message)"; return $false }
}
