#Requires -RunAsAdministrator
# Under full CPU load a conversion on windows-11-arm cannot lock its working
# volume. Is a low-priority system component starved of processor time? One
# thing is changed per variant, three rounds each.
param([Parameter(Mandatory)][string]$Binaries,[Parameter(Mandatory)][string]$Variant,[Parameter(Mandatory)][string]$Records)
$ErrorActionPreference='Stop'
$null=New-Item -ItemType Directory -Force $Records
$exe=(Resolve-Path "$Binaries/ntfs2refs.exe").Path
if($Variant -eq 'no-search'){ Set-Service WSearch -StartupType Disabled; Stop-Service WSearch -Force }
"variant=$Variant processors=$([Environment]::ProcessorCount) WSearch=$((Get-Service WSearch -EA 0).Status)"
$d=(Get-Volume | ? { $_.DriveLetter -and $_.DriveType -eq 'Fixed' -and $_.FileSystem -eq 'NTFS' } | sort SizeRemaining -Descending)[0].DriveLetter
$base="${d}:\h253"; $null=New-Item -ItemType Directory -Force $base
foreach($round in 1..3){
  $vhd="$base\r$round.vhdx"; $work="$base\work-$round"; $null=New-Item -ItemType Directory -Force $work
  "create vdisk file=`"$vhd`" maximum=53248 type=expandable" | Set-Content -Encoding ascii "$base\d.txt"; $null=diskpart /s "$base\d.txt"
  $disk=Mount-DiskImage -ImagePath $vhd -PassThru | Get-Disk; Initialize-Disk -Number $disk.Number -PartitionStyle GPT
  $part=New-Partition -DiskNumber $disk.Number -UseMaximumSize -DriveLetter V
  $null=Format-Volume -Partition $part -FileSystem NTFS -AllocationUnitSize 4096 -Confirm:$false -Force
  foreach($n in 0..299){ [IO.File]::WriteAllBytes("V:\f-$n.bin",[byte[]]::new(50000)) }
  $count=[Environment]::ProcessorCount; if($Variant -eq 'one-free'){ $count-- }
  $jobs=@(1..$count | % { Start-Process pwsh -PassThru -WindowStyle Hidden -ArgumentList '-NoProfile','-Command','$s=[Security.Cryptography.SHA256]::Create();$b=[byte[]]::new(1MB);while($true){$null=$s.ComputeHash($b)}' })
  foreach($j in $jobs){ $j.PriorityClass=if($Variant -eq 'idle-load'){'Idle'}else{'BelowNormal'} }
  'y' | Set-Content "$base\y.txt"; $log="$Records\r$round.log"; $watch=[Diagnostics.Stopwatch]::StartNew(); $waiting=$null; $released=$null
  $run=Start-Process $exe -PassThru -NoNewWindow -RedirectStandardInput "$base\y.txt" -RedirectStandardOutput $log -RedirectStandardError "$log.err" -ArgumentList "--drive V --scratch-directory `"$work`" --target-format dev-drive"
  $null=$run.Handle
  while(!$run.WaitForExit(500)){
    $now=$watch.Elapsed.TotalSeconds
    if($null -eq $waiting -and (Select-String -Path $log,"$log.err" -Pattern 'shadow-freeze' -Quiet -EA 0)){ $waiting=$now }
    # 25 s into the wait of a minute, take the load away and nothing else.
    if($Variant -eq 'release' -and $null -ne $waiting -and $null -eq $released -and $now -gt $waiting+25){ $released=$now; $jobs | % { Stop-Process -Id $_.Id -Force -EA 0 } }
  }
  "== $Variant round $round : exit $($run.ExitCode) after $([int]$watch.Elapsed.TotalSeconds) s; freeze began at $([int]$waiting) s; load stopped at $(if($null -ne $released){"$([int]$released) s"}else{'the end'})"
  (Get-Content "$log","$log.err" -EA 0 | ? { $_ -match '^error:' } | select -Last 1) -replace '^(.{300}).*','$1'
  $jobs | % { Stop-Process -Id $_.Id -Force -EA 0 }; Start-Sleep 5
  Get-ChildItem $work -Recurse -Filter *.vhdx -EA 0 | % { $null=Dismount-DiskImage -ImagePath $_.FullName -EA 0 }; $null=Dismount-DiskImage -ImagePath $vhd -EA 0
}
exit 0
