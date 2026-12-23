#Requires -RunAsAdministrator
# #253, second campaign. ReFS event 131 was logged once, on Windows 11, on a
# converted 4 KiB Dev Drive with 'lived-in' content, under heavy load, by the
# use test of 2026-11-13. That test takes the disk offline without a flush and
# brings it straight back (Use-20261113.ps1 is that file, unchanged). Here the
# same test runs on converted Dev Drives and, every other round, on Dev Drives
# that Windows formatted itself. Then the same volume is taken offline many
# more times, each time right after writes that were not flushed. A third kind
# of round converts with the build that logged the event (4c06b3ba).
param([Parameter(Mandatory)][string]$Binaries,[int]$Minutes=60,[int]$Index=1,[int]$Remounts=25,[string]$OldBinary='',[string[]]$Only=@(),[Parameter(Mandatory)][string]$Records)
$ErrorActionPreference='Stop'; $letter='V'; $repo=(Resolve-Path "$PSScriptRoot/../..").Path
$exe=(Resolve-Path "$Binaries/ntfs2refs.exe").Path; $null=New-Item -ItemType Directory -Force $Records
$drives=@(Get-Volume | ? { $_.DriveLetter -and $_.DriveType -eq 'Fixed' -and $_.FileSystem -eq 'NTFS' } | sort SizeRemaining -Descending)
$base="$($drives[0].DriveLetter):\c253"; $null=New-Item -ItemType Directory -Force "$base\disks","$base\work"
$os=Get-CimInstance Win32_OperatingSystem
"disks on $base, $([math]::Round($drives[0].SizeRemaining/1GB)) GB free; $($os.Caption) $($os.BuildNumber), $env:PROCESSOR_ARCHITECTURE, $([Environment]::ProcessorCount) processors"
fsutil devdrv query
$kinds=@(if($Only){$Only}else{@('native','converted')+@(if($OldBinary){'old'})}); $old=if($OldBinary){(Resolve-Path $OldBinary).Path}
function Add-Content2([string]$root,[int]$seed){
  $r=[Random]::new($seed); foreach($n in 0..1199){ $d="$root\set-$($n%40)"; $null=[IO.Directory]::CreateDirectory($d); $b=[byte[]]::new($(if($n%97 -eq 0){8MB}elseif($n%7 -eq 0){$r.Next(1,700)}else{$r.Next(700,300000)})); $r.NextBytes($b); [IO.File]::WriteAllBytes("$d\f-$n.bin",$b) } }
function Get-ReFSEvents([datetime]$since){ @(Get-WinEvent -FilterHashtable @{LogName='System';StartTime=$since} -EA 0 | ? { $_.ProviderName -match 'ReFS' -and ($_.Level -le 3 -and $_.Level -ge 1 -or $_.Id -in 131,133,134,135) }) }
function Group-Events($events){ $h=[ordered]@{}; foreach($g in $events | group Id | sort Name){ $h["$($g.Name)"]=$g.Count }; $h }
$log="$Records\rounds.jsonl"; $clock=[Diagnostics.Stopwatch]::StartNew(); $round=0; $bad=0
while($clock.Elapsed.TotalMinutes -lt $Minutes){
  $round++; $seed=$Index*10000+$round; $sort=$kinds[($round+$Index)%$kinds.Count]; $native=$sort -eq 'native'
  $name="i$Index-r$round-$sort"; $dir="$Records\$name"; $null=New-Item -ItemType Directory $dir
  $vhd="$base\disks\$name.vhdx"; $work="$base\work\$name"
  $row=[ordered]@{name=$name;os=$os.BuildNumber;arch=$env:PROCESSOR_ARCHITECTURE;kind=$sort;seed=$seed;stage='make';dev_drive=$null;use_passed=$null;use_failed=@();use_events=@{};remounts=0;remount_events=@{};health=@();serious=@();seconds=0;error=''}
  $watch=[Diagnostics.Stopwatch]::StartNew(); $began=Get-Date; $load=@()
  try {
    $load=@(1..[Environment]::ProcessorCount | % { Start-Process pwsh -PassThru -WindowStyle Hidden -ArgumentList '-NoProfile','-Command','$s=[Security.Cryptography.SHA256]::Create();$b=[byte[]]::new(1MB);while($true){$null=$s.ComputeHash($b)}' })
    $load+=Start-Process pwsh -PassThru -WindowStyle Hidden -ArgumentList '-NoProfile','-Command',"`$b=[byte[]]::new(16MB);while(`$true){`$f=[IO.File]::Create('$base\work\load.bin',1MB,[IO.FileOptions]::WriteThrough);1..32|%{`$f.Write(`$b,0,`$b.Length)};`$f.Dispose()}"
    # The November load was outside the machine: it must not starve the
    # machine's own services, or they keep the volumes open for minutes.
    foreach($p in $load){ try{ $p.PriorityClass='BelowNormal' }catch{} }
    # A Dev Drive has to be 50 GB; the image grows only by what is written.
    "create vdisk file=`"$vhd`" maximum=53248 type=expandable" | Set-Content -Encoding ascii "$base\d.txt"; $said=diskpart /s "$base\d.txt" | Out-String; if($LASTEXITCODE){ throw $said }
    $disk=Mount-DiskImage -ImagePath $vhd -PassThru | Get-Disk; Initialize-Disk -Number $disk.Number -PartitionStyle GPT
    $part=New-Partition -DiskNumber $disk.Number -UseMaximumSize -DriveLetter $letter
    if($native){ $said=cmd /c "format.com ${letter}: /FS:ReFS /DevDrv /A:4096 /Q /Y /V:t253" 2>&1 | Out-String; if($LASTEXITCODE){ throw "format: $said" } }
    else { $null=Format-Volume -Partition $part -FileSystem NTFS -AllocationUnitSize 4096 -NewFileSystemLabel t253 -Confirm:$false -Force; $null=fsutil 8dot3name set "${letter}:" 1 }
    Add-Content2 "${letter}:" $seed
    if($native){
      robocopy "$env:SystemRoot\INF" "${letter}:\feature-copy" /E /COPYALL /SL /XJ /R:0 /W:0 /NFL /NDL /NP /NJH /NJS | Out-Null
      $null=[IO.Directory]::CreateDirectory("${letter}:\big"); foreach($n in 0..3999){ [IO.File]::WriteAllText("${letter}:\big\entry-$n.txt","entry $n") }
    } else {
      # 'lived-in' of the data harness; the copy is smaller than Program Files.
      # (The November build refuses a root folder that has an object ID.)
      foreach($more in @('copy')+@(if($sort -ne 'old'){'objectids'})+@('security','ea','links','longpath','deep','bigdir','usn')){
        $row.stage="feature $more"
        $f=powershell.exe -NoProfile -ExecutionPolicy Bypass -File "$repo\lab\guest\Add-VolumeFeatures.ps1" -Root "${letter}:" -Features $more -DirectoryEntries 4000 -CopyFrom "$env:SystemRoot\INF" 2>&1 | Out-String; if($LASTEXITCODE){ throw "feature $more`: $f" } }
      $row.stage='convert'; $null=New-Item -ItemType Directory $work
      'y' | & $(if($sort -eq 'old'){$old}else{$exe}) --drive $letter --scratch-directory $work --target-format dev-drive *> "$dir\convert.log"; if($LASTEXITCODE){ throw "the conversion ended with $LASTEXITCODE" }
    }
    $row.dev_drive=[bool]((fsutil devdrv query "${letter}:" | Out-String) -match '(?i)trusted|is a developer volume')
    $row.stage='use'; $used=Get-Date
    $json=powershell.exe -NoProfile -ExecutionPolicy Bypass -File "$repo\.github\proof\Use-20261113.ps1" -Root "${letter}:\" -WorkDirectory "$base\use" -ProgressFile "$dir\progress.log" 2>"$dir\use.err" | select -Last 1; Set-Content "$dir\use.json" $json; $v=$json | ConvertFrom-Json
    $row.use_failed=@($v.steps | ? { $_.ok -eq $false } | % { "$($_.step): $($_.detail)" }); $row.use_passed=[bool]$v.passed; $row.use_events=Group-Events (Get-ReFSEvents $used)
    # Writes that nothing flushed, then the disk away at once, again and again.
    $row.stage='remounts'; $again=Get-Date; $r=[Random]::new($seed); $d="${letter}:\after"; $number=(Get-Partition -DriveLetter $letter).DiskNumber
    foreach($k in 1..$Remounts){
      $null=[IO.Directory]::CreateDirectory("$d\$k")
      foreach($n in 1..80){ $b=[byte[]]::new($r.Next(1,300000)); $r.NextBytes($b); [IO.File]::WriteAllBytes("$d\$k\f-$n.bin",$b) }
      if($k -gt 1){ foreach($o in @([IO.Directory]::GetFiles("$d\$($k-1)")) | select -First 40){ try{ [IO.File]::Delete($o) }catch{ $row.health+="delete $k`: $($_.Exception.InnerException.Message)" } } }
      Set-Disk -Number $number -IsOffline $true; Set-Disk -Number $number -IsOffline $false
      $until=(Get-Date).AddSeconds(90); do { Start-Sleep -Milliseconds 400; $vol=Get-Volume -DriveLetter $letter -EA 0 } until (($vol -and $vol.FileSystem -eq 'ReFS') -or (Get-Date) -gt $until)
      $row.remounts=$k; if(!$vol -or $vol.FileSystem -ne 'ReFS'){ throw "remount $k`: the volume is not ReFS" }; if("$($vol.HealthStatus)" -ne 'Healthy'){ $row.health+="remount $k`: $($vol.HealthStatus)" }
    }
    $row.remount_events=Group-Events (Get-ReFSEvents $again); $row.stage='done'
  } catch { $row.error="$_"; if($again -and $row.stage -eq 'remounts'){ $row.remount_events=Group-Events (Get-ReFSEvents $again) } }
  $serious=@(Get-ReFSEvents $began | ? { $_.Id -ne 135 -and $_.Level -le 2 -or $_.Id -in 131,133,134 })
  $row.serious=@($serious | select -First 12 | % { "$($_.Id)@$($_.TimeCreated.ToUniversalTime().ToString('HH:mm:ss')) $((($_.Message -split "`n")[0]).Trim())" })
  if($serious){ Get-WinEvent -FilterHashtable @{LogName='System';StartTime=$began} | % { $_.ToXml() } | Set-Content "$dir\system.xml" }
  $load | % { Stop-Process -Id $_.Id -Force -EA 0 }; $row.seconds=[int]$watch.Elapsed.TotalSeconds
  Dismount-DiskImage -ImagePath $vhd -EA 0 | Out-Null
  Get-ChildItem $work -Recurse -Filter *.vhdx -EA 0 | % { Dismount-DiskImage -ImagePath $_.FullName -EA 0 | Out-Null }
  # The first volume of each kind that logged it stays, for a closer look.
  $kind="$Records\volume-$sort.vhdx"
  if(@($serious | ? Id -eq 131) -and !(Test-Path $kind) -and (Get-Item $vhd).Length -lt 9GB){ Move-Item $vhd $kind -EA 0 }
  Remove-Item $vhd,$work,"$base\use","$base\work\load.bin" -Recurse -Force -EA 0; $again=$null
  $row | ConvertTo-Json -Compress -Depth 4 | Tee-Object -FilePath $log -Append; if($row.error -or !$row.use_passed -or $serious){ $bad++ } else { Remove-Item $dir -Recurse -Force -EA 0 }
  if((Get-PSDrive ($base[0])).Free -lt 25GB){ 'disk space is short: stopping'; break }
}
"$round rounds, $bad with something to look at"; exit 0
