#Requires -RunAsAdministrator
# On windows-11-arm every conversion of the campaign's content found a volume
# held open. Who holds it? Processes with a file open on each test volume,
# sampled during a conversion, with and without load and Defender.
param([Parameter(Mandatory)][string]$Binaries,[bool]$Load,[bool]$Defender,[Parameter(Mandatory)][string]$Records)
$ErrorActionPreference='Stop'; $repo=(Resolve-Path "$PSScriptRoot/../..").Path; $null=New-Item -ItemType Directory -Force $Records
$exe=(Resolve-Path "$Binaries/ntfs2refs.exe").Path
Add-Type -TypeDefinition @'
using System;using System.Collections.Generic;using System.Runtime.InteropServices;using Microsoft.Win32.SafeHandles;
public static class Holders{
 [DllImport("kernel32.dll",SetLastError=true,CharSet=CharSet.Unicode)] static extern SafeFileHandle CreateFileW(string n,uint a,uint s,IntPtr p,uint d,uint f,IntPtr t);
 [StructLayout(LayoutKind.Sequential)] struct IOSB{public IntPtr Status;public IntPtr Info;}
 [DllImport("ntdll.dll")] static extern int NtQueryInformationFile(SafeFileHandle h,out IOSB i,IntPtr b,uint l,int c);
 public static string Of(string path){ using(var h=CreateFileW(path,0x80,7,IntPtr.Zero,3,0x02000000,IntPtr.Zero)){ if(h.IsInvalid) return "open "+Marshal.GetLastWin32Error();
  IntPtr b=Marshal.AllocHGlobal(65536); try{ IOSB i; int s=NtQueryInformationFile(h,out i,b,65536,47); if(s!=0) return "status 0x"+s.ToString("x8");
  int n=Marshal.ReadInt32(b); var l=new List<string>(); for(int k=0;k<n;k++) l.Add(Marshal.ReadIntPtr(b,IntPtr.Size*(k+1)).ToInt64().ToString()); return string.Join(",",l);} finally{Marshal.FreeHGlobal(b);} } }
}
'@
if(!$Defender){ Set-MpPreference -DisableRealtimeMonitoring $true -EA Continue }
"load=$Load defender-off-asked=$(!$Defender) realtime=$((Get-MpComputerStatus -EA 0).RealTimeProtectionEnabled) WSearch=$((Get-Service WSearch -EA 0).Status)"
$d=(Get-Volume | ? { $_.DriveLetter -and $_.DriveType -eq 'Fixed' -and $_.FileSystem -eq 'NTFS' } | sort SizeRemaining -Descending)[0].DriveLetter; $base="${d}:\h253"; $null=New-Item -ItemType Directory -Force $base
foreach($set in @('none'),@('security','ea','links','longpath','deep','bigdir','usn'),@('objectids'),@('copy')){
  $name=$set[0]; $vhd="$base\$name.vhdx"; $work="$base\work-$name"; $null=New-Item -ItemType Directory -Force $work; $jobs=@()
  "create vdisk file=`"$vhd`" maximum=53248 type=expandable" | Set-Content -Encoding ascii "$base\d.txt"; $null=diskpart /s "$base\d.txt"
  $disk=Mount-DiskImage -ImagePath $vhd -PassThru | Get-Disk; Initialize-Disk -Number $disk.Number -PartitionStyle GPT
  $part=New-Partition -DiskNumber $disk.Number -UseMaximumSize -DriveLetter V; $null=Format-Volume -Partition $part -FileSystem NTFS -AllocationUnitSize 4096 -Confirm:$false -Force; $null=fsutil 8dot3name set V: 1
  foreach($n in 0..299){ [IO.File]::WriteAllBytes("V:\f-$n.bin",[byte[]]::new(50000)) }
  foreach($f in $set | ? { $_ -ne 'none' }){ $said=powershell.exe -NoProfile -ExecutionPolicy Bypass -File "$repo\lab\guest\Add-VolumeFeatures.ps1" -Root V: -Features $f -DirectoryEntries 4000 -CopyFrom "$env:SystemRoot\INF" 2>&1 | Out-String; if($LASTEXITCODE){ "feature $f failed: $said" } }
  if($Load){ $jobs=@(1..[Environment]::ProcessorCount | % { Start-Process pwsh -PassThru -WindowStyle Hidden -ArgumentList '-NoProfile','-Command','$s=[Security.Cryptography.SHA256]::Create();$b=[byte[]]::new(1MB);while($true){$null=$s.ComputeHash($b)}' }); foreach($j in $jobs){ $j.PriorityClass='BelowNormal' } }
  'y' | Set-Content "$base\y.txt"; $log="$Records\$name.log"; $watch=[Diagnostics.Stopwatch]::StartNew()
  $run=Start-Process $exe -PassThru -NoNewWindow -RedirectStandardInput "$base\y.txt" -RedirectStandardOutput $log -RedirectStandardError "$log.err" -ArgumentList "--drive V --scratch-directory `"$work`" --target-format dev-drive"; $null=$run.Handle
  $seen=@{}
  while(!$run.WaitForExit(4000)){
    foreach($v in Get-CimInstance Win32_Volume | ? { $_.DeviceID -and $_.Capacity -gt 40GB -and $_.DriveLetter -notin 'C:','D:' }){
      foreach($p in ([Holders]::Of($v.DeviceID)) -split ','){ $who=if($p -match '^\d+$'){ $q=Get-Process -Id $p -EA 0; $svc=(Get-CimInstance Win32_Service -Filter "ProcessId=$p" -EA 0).Name -join '+'; "$($q.Name) $svc" }else{ $p }
        $key="$($v.DriveLetter) $($v.FileSystem) | $who"; if(!$seen[$key]){ $seen[$key]=@($watch.Elapsed.TotalSeconds,0,0) }; $seen[$key][1]=$watch.Elapsed.TotalSeconds; $seen[$key][2]++ } } }
  "== $name : exit $($run.ExitCode) after $([int]$watch.Elapsed.TotalSeconds) s"; (Get-Content "$log","$log.err" -EA 0 | ? { $_ -match '^error:' } | select -Last 1) -replace '^(.{420}).*','$1'
  $seen.GetEnumerator() | sort { -$_.Value[2] } | select -First 14 | % { '   {0} : {1} samples, {2:n0}-{3:n0} s' -f $_.Key,$_.Value[2],$_.Value[0],$_.Value[1] }
  $jobs | % { Stop-Process -Id $_.Id -Force -EA 0 }; Get-ChildItem $work -Recurse -Filter *.vhdx -EA 0 | % { $null=Dismount-DiskImage -ImagePath $_.FullName -EA 0 }; $null=Dismount-DiskImage -ImagePath $vhd -EA 0
}
exit 0
