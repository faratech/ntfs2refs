# For an isolated Windows guest and a disposable standalone image.
# The process terminated here is the one just started by this invocation.
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$Tools,
    [Parameter(Mandatory)][string]$Source,
    [Parameter(Mandatory)][string]$Records,
    [Parameter(Mandatory)][int]$Partition,
    [Parameter(Mandatory)][string]$Serial,
    [switch]$WindowsBootVolume,
    [switch]$Restart,
    [int]$TimeoutMinutes = 45
)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
if ($Partition -lt 1 -or $Serial -notmatch '^[0-9A-F]{4}-[0-9A-F]{4}$') { throw 'Invalid partition or serial' }
if ($Source -notmatch '^[A-Za-z]:\\[^"]+\.vhdx$' -or $Records -notmatch '^[A-Za-z]:\\[^"]+[^"\\]$') { throw 'Expected absolute local paths' }
if ((Get-DiskImage -ImagePath $Source).Attached -or (Test-Path -LiteralPath $Records)) { throw 'Need a detached input and a new test directory' }
$app = Join-Path $Tools 'ntfs2refs.exe'
$original = (Get-FileHash -LiteralPath $Source).Hash
$build = (Get-FileHash -LiteralPath $app).Hash
$null = New-Item -ItemType Directory -Path $Records
$new = Join-Path $Records 'result.vhdx'
$options = @('vhdx','--input',$Source,'--output',$new,'--partition',"$Partition",'--yes','--volume-serial',$Serial,'--scratch-directory',$Records,'--progress','text','--compare-listing')
if ($WindowsBootVolume) { $options += @('--windows-boot-volume','--target-format','dev-drive') }
$command = ($options | ForEach-Object {'"' + $_ + '"'}) -join ' '
$log = Join-Path $Records 'interrupted.out'
$logErrors = Join-Path $Records 'interrupted.err'
$cut = $false
$clock = [Diagnostics.Stopwatch]::StartNew()
$job = Start-Process -FilePath $app -WindowStyle Hidden -ArgumentList $command -RedirectStandardOutput $log -RedirectStandardError $logErrors -PassThru
while (!$job.HasExited) {
    if ((Test-Path -LiteralPath $log) -and (Select-String -LiteralPath $log -SimpleMatch 'Writing the verified ReFS layout' -Quiet)) {
        if (Test-Path -LiteralPath $new) { throw 'Output already visible before verification' }
        Stop-Process -InputObject $job -Force
        $cut = $true
        break
    }
    if ($clock.Elapsed.TotalMinutes -ge $TimeoutMinutes) {
        Stop-Process -InputObject $job -Force
        throw 'Timed out before independent export'
    }
    Start-Sleep -Milliseconds 100
}
$job.WaitForExit()
if (!$cut) { throw 'The independent export was not interrupted' }
$files = @(Get-ChildItem -LiteralPath $Records -Recurse -Filter '*.vhdx' -File)
if (!$files.Count) { throw 'Did not observe any interrupted work images' }
foreach ($path in @($Source) + @($files.FullName)) {
    $limit = (Get-Date).AddMinutes(1)
    do {
        $attached = (Get-DiskImage -ImagePath $path).Attached
        if (!$attached) { break }
        Start-Sleep -Milliseconds 250
    } while ((Get-Date) -lt $limit)
    if ($attached) { throw "Image remains attached after interruption, $path" }
}
if ((Test-Path -LiteralPath $new) -or (Get-FileHash -LiteralPath $Source).Hash -ne $original) { throw 'Output published or input changed on interruption' }
$verdict = [ordered]@{
    converter_sha256 = $build
    input_sha256 = $original
    interrupted = $true
    unpublished = $true
    detached = $true
    temporary_files = @($files.FullName)
    restarted = $false
}
$record = Join-Path $Records 'interruption.json'
$verdict | ConvertTo-Json | Set-Content -LiteralPath $record -Encoding UTF8
if ($Restart) {
    $retry = Start-Process -FilePath $app -WindowStyle Hidden -ArgumentList $command -RedirectStandardOutput "$Records\restart.out" -RedirectStandardError "$Records\restart.err" -Wait -PassThru
    if ($retry.ExitCode -ne 0 -or !(Test-Path -LiteralPath $new) -or (Get-DiskImage -ImagePath $new).Attached -or (Get-FileHash -LiteralPath $Source).Hash -ne $original) {
        Get-Content -LiteralPath "$Records\restart.err" -Tail 3
        throw 'Fresh conversion from the immutable input failed'
    }
    $verdict.restarted = $true
    $verdict | ConvertTo-Json | Set-Content -LiteralPath $record -Encoding UTF8
}
$verdict | ConvertTo-Json -Compress
