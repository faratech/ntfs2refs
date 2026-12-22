#Requires -RunAsAdministrator
# #253: ReFS event 131 while a converted 4 KiB volume was used, once in 7 runs
# under heavy host load. Rounds: converted and Windows-formatted volumes with
# the same content, used in the same way, taken offline mounted (as when the
# event was seen) or after a locked dismount, always under load.
param([Parameter(Mandatory)][string]$Binaries,[int]$Minutes=60,[int]$Index=1,[Parameter(Mandatory)][string]$Records)
$ErrorActionPreference='Stop'; $letter='V'; $repo=(Resolve-Path "$PSScriptRoot/../..").Path
$exe=(Resolve-Path "$Binaries/ntfs2refs.exe").Path; $null=New-Item -ItemType Directory -Force $Records
$drives=@(Get-Volume | ? { $_.DriveLetter -and $_.DriveType -eq 'Fixed' -and $_.FileSystem -eq 'NTFS' } | sort SizeRemaining -Descending)
$base="$($drives[0].DriveLetter):\c131"; $null=New-Item -ItemType Directory -Force "$base\disks","$base\work"
"disks on $base, $([math]::Round($drives[0].SizeRemaining/1GB)) GB free; Windows $((Get-CimInstance Win32_OperatingSystem).BuildNumber), $([Environment]::ProcessorCount) processors"
$use=(Get-Content "$repo\lab\guest\Test-ConvertedVolumeUse.ps1" -Raw).Replace("'S:\datalab'","'$base\disks'"); $useFile="$base\use.ps1"; Set-Content -LiteralPath $useFile -Value $use -Encoding utf8BOM
$content={ param($root)
  $r=[Random]::new($using:seed); foreach($n in 0..1199){ $d="$root\set-$($n%40)"; $null=[IO.Directory]::CreateDirectory($d); $b=[byte[]]::new($(if($n%97 -eq 0){8MB}elseif($n%7 -eq 0){$r.Next(1,700)}else{$r.Next(700,300000)})); $r.NextBytes($b); [IO.File]::WriteAllBytes("$d\f-$n.bin",$b) }
}
$log="$Records\rounds.jsonl"; $clock=[Diagnostics.Stopwatch]::StartNew(); $round=0; $bad=0
while($clock.Elapsed.TotalMinutes -lt $Minutes){
  $round++; $seed=$Index*10000+$round; $native=$round%3 -eq 0; $locked=[math]::Floor($round/3)%2 -eq 1
  $name="i$Index-r$round-$(if($native){'native'}else{'converted'})-$(if($locked){'locked'}else{'mounted'})"; $dir="$Records\$name"; $null=New-Item -ItemType Directory $dir
  $vhd="$base\disks\$name.vhdx"; $work="$base\work\$name"; $row=[ordered]@{name=$name;native=$native;locked=$locked;seed=$seed;stage='make';passed=$false;events=@();failed=@();seconds=0;error=''}
  $watch=[Diagnostics.Stopwatch]::StartNew(); $began=Get-Date; $load=@()
  try {
    # Every processor busy, and the disk under the images as well.
    $load=@(1..[Environment]::ProcessorCount | % { Start-Process pwsh -PassThru -WindowStyle Hidden -ArgumentList '-NoProfile','-Command','$s=[Security.Cryptography.SHA256]::Create();$b=[byte[]]::new(1MB);while($true){$null=$s.ComputeHash($b)}' })
    $load+=Start-Process pwsh -PassThru -WindowStyle Hidden -ArgumentList '-NoProfile','-Command',"`$b=[byte[]]::new(16MB);while(`$true){`$f=[IO.File]::Create('$base\work\load.bin',1MB,[IO.FileOptions]::WriteThrough);1..32|%{`$f.Write(`$b,0,`$b.Length)};`$f.Dispose()}"
    "create vdisk file=`"$vhd`" maximum=12288 type=expandable" | Set-Content -Encoding ascii "$base\d.txt"; $said=diskpart /s "$base\d.txt" | Out-String; if($LASTEXITCODE){ throw $said }
    $disk=Mount-DiskImage -ImagePath $vhd -NoDriveLetter -PassThru | Get-Disk; Initialize-Disk -Number $disk.Number -PartitionStyle GPT
    $part=New-Partition -DiskNumber $disk.Number -UseMaximumSize -DriveLetter $letter
    $null=Format-Volume -Partition $part -FileSystem $(if($native){'ReFS'}else{'NTFS'}) -AllocationUnitSize 4096 -NewFileSystemLabel t253 -Confirm:$false -Force
    if(!$native){ $null=fsutil 8dot3name set "${letter}:" 1 }
    & ([scriptblock]::Create($content.ToString().Replace('$using:seed',"$seed"))) "${letter}:"
    if(!$native){
      $row.stage='features'
      $f=powershell.exe -NoProfile -ExecutionPolicy Bypass -File "$repo\lab\guest\Add-VolumeFeatures.ps1" -Root "${letter}:" -Features security -DirectoryEntries 4000 2>&1 | Out-String; if($LASTEXITCODE){ throw "features: $f" }
      foreach($more in 'ea','links','longpath','deep','bigdir'){ $f=powershell.exe -NoProfile -ExecutionPolicy Bypass -File "$repo\lab\guest\Add-VolumeFeatures.ps1" -Root "${letter}:" -Features $more -DirectoryEntries 4000 2>&1 | Out-String; if($LASTEXITCODE){ throw "features $more`: $f" } }
      $row.stage='convert'; $null=New-Item -ItemType Directory $work
      'y' | & $exe --drive $letter --scratch-directory $work --target-cluster-bytes 4096 *> "$dir\convert.log"; if($LASTEXITCODE){ throw "the conversion ended with $LASTEXITCODE" }
    } else { foreach($n in 0..3999){ [IO.File]::WriteAllText("${letter}:\big-$n.txt","entry $n") } }
    $row.stage='use'; $part=Get-Partition -DriveLetter $letter; $disk=Get-Disk -Number $part.DiskNumber
    $image=if($locked){ ". ([scriptblock]::Create((Get-Content '$repo\lab\guest\UseVolumeLock.ps1' -Raw))); `$i=@{image='$vhd';disk=$($disk.Number);id='$($disk.UniqueId)';style='gpt';partition=$($part.PartitionNumber);offset=[uint64]$($part.Offset);guid='$($part.Guid)'}" } else { '$i=$null' }
    "$image`n& ([scriptblock]::Create((Get-Content '$useFile' -Raw))) -Root '${letter}:\' -WorkDirectory '$base\use' -ProgressFile '$dir\progress.log' -FixtureImage `$i" | Set-Content -Encoding utf8BOM "$dir\run.ps1"
    $json=powershell.exe -NoProfile -ExecutionPolicy Bypass -File "$dir\run.ps1" 2>"$dir\use.err" | select -Last 1; Set-Content "$dir\use.json" $json; $v=$json | ConvertFrom-Json
    $row.failed=@($v.steps | ? { $_.ok -eq $false } | % { "$($_.step): $($_.detail)" }); $row.passed=[bool]$v.passed; $row.stage='done'
  } catch { $row.error="$_" }
  $row.events=@(Get-WinEvent -FilterHashtable @{LogName='System';StartTime=$began} -EA 0 | ? { $_.ProviderName -match 'ReFS' -and ($_.Level -le 3 -or $_.Id -in 131,134,135) } | % { "$($_.Id)@$($_.TimeCreated.ToUniversalTime().ToString('HH:mm:ss'))" })
  if($row.events -match '^13[14]@'){ Get-WinEvent -FilterHashtable @{LogName='System';StartTime=$began} | % { $_.ToXml() } | Set-Content "$dir\system.xml" }
  $load | % { Stop-Process -Id $_.Id -Force -EA 0 }; $row.seconds=[int]$watch.Elapsed.TotalSeconds
  Dismount-DiskImage -ImagePath $vhd -EA 0 | Out-Null; $keep=@($row.events -match '^13[14]@').Count -gt 0
  if($keep -and !(Test-Path "$Records\volume.vhdx")){ Move-Item $vhd "$Records\volume.vhdx" -EA 0; if(Test-Path $work){ robocopy $work "$Records\volume-work" /e /xf *.vhdx /max:67108864 /njh /njs /nfl /ndl | Out-Null } }
  Get-ChildItem $work -Recurse -Filter *.vhdx -EA 0 | % { Dismount-DiskImage -ImagePath $_.FullName -EA 0 | Out-Null }
  Remove-Item $vhd,$work,"$base\use","$base\work\load.bin" -Recurse -Force -EA 0
  $row | ConvertTo-Json -Compress -Depth 4 | Tee-Object -FilePath $log -Append; if(!$row.passed){ $bad++ } elseif(!$keep){ Remove-Item $dir -Recurse -Force -EA 0 }
  if((Get-PSDrive ($base[0])).Free -lt 20GB){ 'disk space is short: stopping'; break }
}
"$round rounds, $bad not passed"; exit 0
