# Host-only checks of GuestPassword.ps1. The guest's console and the clock are simulated.
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
. "$PSScriptRoot\GuestPassword.ps1"
$invalid = 'The credential is invalid.'
$credential = [pscredential]::new('LabAdmin', (ConvertTo-SecureString 'simulated' -AsPlainText -Force))
$script:clock = [datetime]'2026-12-22T00:00:00'
function Get-Date { $script:clock }
function Start-Sleep([int]$Seconds) { $script:clock = $script:clock.AddSeconds($Seconds) }

# The console of a Windows 11 whose lab password has expired, as pictures of
# it showed it: a page answers $slow seconds after a key; the key that opens
# the lock screen is not typed into the field; a sign-in left alone for 30
# seconds goes back to the lock screen; Escape goes from either to the other.
function Reset-Console([string]$Page = 'lock', [string]$Field = '', [switch]$Expired, [switch]$Deaf, [switch]$Refuses) {
    $script:page = $Page; $script:fields = @($Field, ''); $script:at = 0; $script:expired = [bool]$Expired
    $script:deaf = [bool]$Deaf; $script:refuses = [bool]$Refuses; $script:session = $false
    $script:shown = "$Page|$Field||0"; $script:turns = $script:clock; $script:typed = @(); $script:said = @()
}
$script:slow = 20
function Update-Console {
    if ($script:turns -gt $script:clock) { return }
    if ($script:page -eq 'sign-in' -and ($script:clock - $script:turns).TotalSeconds -ge 30) { $script:page = 'lock'; $script:fields = @('', ''); $script:at = 0 }
    $script:shown = "$($script:page)|$($script:fields -join '|')|$($script:at)"
}
function Get-GuestConsole([string]$VmId) { [pscustomobject]@{ keyboard = 'keyboard' } }
function Get-ConsolePicture($Console) {
    Update-Console
    # The lock screen has a clock, and its background is not the sign-in's.
    $background = "$($script:shown.Split('|')[0])" -replace '^(expired|form|wrong|changed)$', 'sign-in'
    $text = $script:shown; if ($background -eq 'lock') { $text += $script:clock.ToString('HH:mm') }
    $picture = [byte[]]::new(2000); $seed = [Security.Cryptography.SHA256]::HashData([Text.Encoding]::UTF8.GetBytes($text))
    for ($i = 0; $i -lt 200; $i++) { $picture[$i] = $seed[$i % 32] }
    for ($i = 200; $i -lt 1900; $i++) { $picture[$i] = @{ lock = 1; 'sign-in' = 2; desktop = 3 }[$background] }
    # A ring turns until the new page is there; a cursor blinks beside a field.
    if ($script:turns -gt $script:clock -or $script:page -in 'sign-in', 'form') { $picture[1999] = $script:clock.Second % 5 }
    , $picture
}
function Invoke-CimMethod($InputObject, $MethodName, $Arguments) {
    if ($InputObject -ne 'keyboard') { throw 'typed at something else' }
    if ($script:turns -gt $script:clock) { throw "typed before the console had answered: $($script:typed -join ' ')" }
    Update-Console
    $key = if ($MethodName -eq 'TypeText') { $Arguments.asciiText } else { '{0:x2}' -f $Arguments.keyCode }
    $script:typed += $key
    if ($script:deaf) { return }
    $right = $credential.GetNetworkCredential().Password
    $to = switch ("$($script:page) $key") {
        'lock 1b' { 'sign-in' }
        'sign-in 1b' { 'lock' }
        'expired 1b' { 'sign-in' }
        'form 1b' { 'sign-in' }
        'wrong 0d' { 'sign-in' }
        'sign-in 0d' { if ($script:fields[0] -cne $right) { 'wrong' } elseif ($script:expired) { 'expired' } else { $script:session = $true; 'desktop' } }
        'expired 0d' { 'form' }
        'form 0d' { if ($script:fields[0] -ceq $right -and $script:fields[1] -ceq $right) { $script:session = -not $script:refuses; 'changed' } else { 'wrong' } }
        { $_ -match '^(changed|desktop) ' } { throw "typed $key at $($script:page)" }
        { $_ -match '^lock ' } { 'sign-in' }
        default { $null }
    }
    if ($to) {
        $lost = $script:page -eq 'lock' -and $MethodName -eq 'TypeText'
        $script:page = $to; $script:at = 0; $script:fields = @($(if ($lost) { $key.Substring(4) } else { '' }), '')
    }
    elseif ($MethodName -eq 'TypeText') { $script:fields[$script:at] += $key }
    elseif ($key -eq '09' -and $script:page -eq 'form') { $script:at = 1 }
    else { return }
    $script:turns = $script:clock.AddSeconds($script:slow)
}
function Test-GuestSession([string]$VmId, [pscredential]$Credential) { $script:session }
function Step([string]$ErrorText, [int]$Seconds) {
    $script:clock = $script:clock.AddSeconds($Seconds)
    Update-ExpiredGuestPassword $renewal 'vm' $credential $ErrorText { param($text) $script:said += $text }
}
function Assert([bool]$Condition, [string]$What) { if (-not $Condition) { throw "guest password: $What (page $($script:page); typed: $($script:typed -join ' '); said: $($script:said -join '; '))" } }

# Nothing is typed for another error, for a short refusal, or for one that was interrupted.
Reset-Console -Expired; $renewal = New-GuestPasswordRenewal
Assert (-not (Step $invalid 0) -and -not (Step $invalid 110)) 'typed too soon'
Assert (-not (Step 'The virtual machine is not in running state.' 5)) 'typed for another error'
Assert (-not (Step $invalid 5) -and -not (Step $invalid 110) -and $script:typed.Count -eq 0) 'the refusal has to be unbroken'
# Refused for two minutes: the whole exchange, once, each step after the
# console has answered the one before, and nothing after the change.
Assert (Step $invalid 15) 'an expired password was not renewed'
Assert ($script:page -eq 'changed' -and ($script:typed -join ' ') -eq '08 simulated 0d 0d simulated 09 simulated 0d') 'the exchange differs'
Assert ($script:said.Count -eq 1 -and $script:said[0] -notmatch 'simulated') 'the log is missing or holds the password'
# The lock screen's clock goes on while the sign-in is still opening.
foreach ($second in 0..11) {
    Reset-Console -Expired; $renewal = New-GuestPasswordRenewal; $script:clock = [datetime]'2026-12-22T01:57:00'; $script:turns = $script:clock
    Assert (-not (Step $invalid (5 * $second)) -and (Step $invalid 121)) "a minute that passed while the lock screen opened ($second)"
}
# A later try begins at the lock screen, whatever page an earlier one left.
foreach ($left in 'lock', 'sign-in', 'expired', 'form', 'wrong') {
    Reset-Console $left 'sim' -Expired; $renewal = New-GuestPasswordRenewal; $renewal.tries = 1
    Assert (-not (Step $invalid 1) -and (Step $invalid 121) -and $script:page -eq 'changed') "a second try from the page '$left'"
}
# A console that does not answer ends the try, and the log says at what. There is no fourth try.
Reset-Console -Expired -Deaf; $renewal = New-GuestPasswordRenewal
Assert (-not (Step $invalid 1) -and -not (Step $invalid 121)) 'a deaf console was renewed'
Assert (($script:typed -join ' ') -eq '08') 'typed on at a console that does not answer'
Assert ($script:said.Count -eq 1 -and $script:said[0] -match 'did not answer a key at the lock screen within') 'the log does not say where it ended'
foreach ($try in 2, 3) { Assert (-not (Step $invalid 1) -and -not (Step $invalid 121) -and $script:said.Count -eq $try) "try $try" }
$script:typed = @()
Assert (-not (Step $invalid 1) -and -not (Step $invalid 500) -and $script:typed.Count -eq 0) 'a fourth try'
# Everything typed and still refused is a failure that says so.
Reset-Console -Expired -Refuses; $renewal = New-GuestPasswordRenewal
Assert (-not (Step $invalid 1) -and -not (Step $invalid 121)) 'a refused renewal counted as one'
Assert ($script:said[0] -match 'still refuses the credential') 'the log claims a renewal'
# A password that had not expired signs in, and nothing is typed into the desktop.
Reset-Console; $renewal = New-GuestPasswordRenewal
Assert (-not (Step $invalid 1) -and (Step $invalid 121) -and $script:page -eq 'desktop') 'the sign-in was not tried'
Write-Host 'Guest password checks passed'
