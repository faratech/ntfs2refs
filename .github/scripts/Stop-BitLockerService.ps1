#Requires -Version 7.2
#Requires -RunAsAdministrator
<#
.SYNOPSIS
Stops and disables the BitLocker service (BDESVC) on a hosted runner, before
the native regression or the soak makes its volumes.
.DESCRIPTION
On windows-11-arm (Windows 11, build 26200) the BitLocker service makes four
folders in a new volume's System Volume Information (AadRecoveryPasswordDelete,
ClientRecoveryPasswordRotation, FveDecryptedVolumeFolder,
ResumeProtectionFolder) and changes AadRecoveryPasswordDelete's change time
each time the volume is mounted, whatever was done to it. A remount of a
fresh NTFS volume, with nothing else done, differed so in an exact listing;
with the service stopped, the folders were never made and three remounts in
a row compared identical. Every case that gives a volume back as NTFS and
compares it exactly (cancel, cancel-preparation, handled-preparation,
rollback) failed there on that one change, the x64 executables as much as
the ARM64 ones.

The service is stopped so that the comparison stays exact: nothing is
allowed that was not allowed before. A runner without the service is left
as it is. It refuses to run anywhere but a hosted runner.
#>
$ErrorActionPreference = 'Stop'
if ($env:GITHUB_ACTIONS -ne 'true') {
    throw 'This stops the BitLocker service of the machine it runs on: it runs only on a GitHub Actions runner.'
}
$service = Get-Service -Name BDESVC -ErrorAction SilentlyContinue
if (-not $service) {
    'The BitLocker service is not installed on this runner: nothing to stop.'
    return
}
"The BitLocker service was $($service.Status), started $($service.StartType)."
Set-Service -Name BDESVC -StartupType Disabled
Stop-Service -Name BDESVC -Force
$service = Get-Service -Name BDESVC
if ($service.Status -ne 'Stopped') { throw "The BitLocker service is $($service.Status), not stopped." }
"The BitLocker service is now $($service.Status), started $($service.StartType)."
