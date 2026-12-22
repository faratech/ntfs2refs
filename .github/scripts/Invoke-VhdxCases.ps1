#Requires -Version 7.2
#Requires -RunAsAdministrator
<#
.SYNOPSIS
Runs the MBR and failure cases of lab/guest/Test-VhdxConversion.ps1 on this
machine, on images they make themselves.
.DESCRIPTION
The unit tests of these paths read partition tables built by hand, and what
Windows lists of a real disk differed from them (#546). The case names and
arguments are those of lab/README.md. The lab runs the script in Windows
PowerShell, and so does this.
#>
param(
    # A directory with ntfs2refs.exe and lab-volume-manifest.exe.
    [Parameter(Mandatory)][string]$Binaries,
    # A new local directory: letters, digits, spaces, _ and - only.
    [Parameter(Mandatory)][string]$Records,
    [Parameter(Mandatory)][string]$Images
)
$ErrorActionPreference = 'Stop'; Set-StrictMode -Version Latest
$cases = [ordered]@{
    case5 = '-Style', 'MBR', '-LogicalDrives', '-Siblings', '-Refusals', '-CompareListing'
    case6 = '-Style', 'MBR', '-LogicalDrives', '-Siblings', '-PartitionMiB', '2051', '-Check', '-CompareListing'
    case7 = '-ListingMismatch', '-HoldTemporary'
    case8 = '-Style', 'MBR', '-LogicalDrives', '-Siblings', '-PartitionMiB', '2051', '-Attached'
}
$script = (Resolve-Path -LiteralPath "$PSScriptRoot/../../lab/guest/Test-VhdxConversion.ps1").Path
$null = New-Item -ItemType Directory -Path $Records, $Images
# As the soak does: the hosted runners do not mount new volumes by themselves.
$null = & mountvol.exe /E
$failed = @(foreach ($name in $cases.Keys) {
    $clock = [Diagnostics.Stopwatch]::StartNew()
    & powershell.exe -NoProfile -ExecutionPolicy Bypass -File $script -Tools $Binaries -Records "$Records\$name" -ImageDirectory "$Images\$name" @($cases[$name]) *>&1 |
        Tee-Object -FilePath "$Records\$name.log" | Out-Host
    $exit = $LASTEXITCODE
    $verdict = "$Records\$name\verdict.json"
    $attached = @(Get-Disk | Where-Object { $_.BusType -eq 'File Backed Virtual' -and $_.Location -like "$Images\*" })
    $passed = $exit -eq 0 -and (Test-Path -LiteralPath $verdict) -and !$attached
    Write-Host "=== ${name}: $(if ($passed) { 'passed' } else { 'FAILED' }) (exit $exit, $($attached.Count) images attached) after $([int]$clock.Elapsed.TotalSeconds) s: $($cases[$name] -join ' ')"
    $attached | ForEach-Object { Dismount-DiskImage -ImagePath $_.Location | Out-Null }
    Remove-Item -LiteralPath "$Images\$name" -Recurse -Force -ErrorAction SilentlyContinue
    if (!$passed) { $name }
})
if ($failed) { throw "VHDX cases that failed: $($failed -join ', ')" }
