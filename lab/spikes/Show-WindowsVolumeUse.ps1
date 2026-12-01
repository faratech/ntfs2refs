# What takes the space of the lab VM's Windows volume: the system files
# Windows keeps on C: (page file, hibernation, swap) and the largest folders.
foreach ($name in 'pagefile.sys', 'hiberfil.sys', 'swapfile.sys') {
    $file = Get-Item -LiteralPath "C:\$name" -Force -ErrorAction SilentlyContinue
    '{0,-14} {1,8:N2} GB' -f $name, $(if ($file) { $file.Length / 1GB } else { 0 })
}
$volume = Get-Volume -DriveLetter C
'C: {0:N2} GB in use of {1:N2} GB' -f (($volume.Size - $volume.SizeRemaining) / 1GB), ($volume.Size / 1GB)
'page file settings: ' + ((Get-CimInstance Win32_ComputerSystem).AutomaticManagedPagefile)
Get-CimInstance Win32_PageFileUsage | ForEach-Object { "page file {0}: allocated {1} MB" -f $_.Name, $_.AllocatedBaseSize }
foreach ($dir in Get-ChildItem -LiteralPath C:\ -Directory -Force -ErrorAction SilentlyContinue) {
    $bytes = (Get-ChildItem -LiteralPath $dir.FullName -Recurse -File -Force -ErrorAction SilentlyContinue | Measure-Object Length -Sum).Sum
    '{0,-30} {1,8:N2} GB' -f $dir.Name, ($bytes / 1GB)
}
