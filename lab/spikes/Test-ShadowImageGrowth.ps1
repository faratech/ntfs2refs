# Spike: why a dynamic VHDX that holds a ReFS under construction grows far
# beyond what the ReFS holds, and what gives the space back. Run in the lab
# VM's own Windows by Invoke-RunningWindowsAttempt.ps1 -GuestScript.
#   1. A dynamic VHDX (2 MiB blocks) on C:, formatted as a Dev Drive.
#   2. 20,000 small files in 200 folders, then each file's security and times
#      changed (the kind of metadata work a conversion's restore steps do).
#   3. After each step: the VHDX file's size against what ReFS says is in use.
#   4. A retrim of the volume; then the VHDX detached and compacted.
$ErrorActionPreference = 'Stop'
function Step([string]$text) { "{0:HH:mm:ss} {1}" -f (Get-Date), $text }
$vhd = 'C:\spike-shadow.vhdx'
function Dp([string]$script) {
    $file = Join-Path $env:TEMP 'spk-dp.txt'
    Set-Content -LiteralPath $file -Encoding ASCII -Value $script
    (& diskpart.exe /s $file 2>&1 | Out-String)
}
function Sizes([string]$at) {
    $file = (Get-Item -LiteralPath $vhd).Length
    $v = Get-Volume -DriveLetter V
    Step ("{0}: VHDX file {1:N2} GB; ReFS in use {2:N2} GB of {3:N1} GB" -f $at, ($file / 1GB), (($v.Size - $v.SizeRemaining) / 1GB), ($v.Size / 1GB))
}
Step ("delete notify: " + ((fsutil behavior query DisableDeleteNotify | Out-String) -replace '\s+', ' '))
$null = Dp "create vdisk file=$vhd maximum=30000 type=expandable`r`nselect vdisk file=$vhd`r`nattach vdisk`r`nconvert gpt`r`ncreate partition primary`r`nassign letter=V`r`nexit"
$null = Format-Volume -DriveLetter V -DevDrive -Confirm:$false
Sizes 'formatted'
$payload = [byte[]]::new(700)
foreach ($d in 0..199) {
    $dir = "V:\d$d"; $null = New-Item -ItemType Directory -Path $dir
    foreach ($f in 0..99) { [IO.File]::WriteAllBytes("$dir\f$f.bin", $payload) }
}
Sizes '20,000 files created'
$acl = Get-Acl 'V:\d0'
$when = Get-Date '2020-01-02'
foreach ($d in 0..199) {
    foreach ($item in Get-ChildItem "V:\d$d" -File) {
        Set-Acl -LiteralPath $item.FullName -AclObject $acl
        $item.CreationTime = $when; $item.LastWriteTime = $when
    }
}
Sizes 'security and times set on every file'
foreach ($d in 0..199) { foreach ($item in Get-ChildItem "V:\d$d" -File) { $item.LastAccessTime = $when; $item.Attributes = 'Archive, NotContentIndexed' } }
Sizes 'attributes set on every file'
try { Optimize-Volume -DriveLetter V -ReTrim; Start-Sleep 5; Sizes 'after retrim' } catch { Step "retrim failed: $($_.Exception.Message)" }
Step ("detach: " + ((Dp "select vdisk file=$vhd`r`ndetach vdisk`r`nexit") -replace '\s+', ' ').Substring(0, 60))
Step ("detached: VHDX file {0:N2} GB" -f ((Get-Item -LiteralPath $vhd).Length / 1GB))
$compact = Dp "select vdisk file=$vhd`r`ncompact vdisk`r`nexit"
Step ("compact: " + (($compact -split "`n" | Select-String 'success|error|percent' | Select-Object -Last 1) -join ''))
Step ("compacted detached: VHDX file {0:N2} GB" -f ((Get-Item -LiteralPath $vhd).Length / 1GB))
$null = Dp "select vdisk file=$vhd`r`nattach vdisk readonly`r`ncompact vdisk`r`ndetach vdisk`r`nexit"
Step ("compacted attached read-only: VHDX file {0:N2} GB" -f ((Get-Item -LiteralPath $vhd).Length / 1GB))
Remove-Item -LiteralPath $vhd -Force
Step 'done'
