# Lists (and with -Remove, removes) the short-name links a conversion left
# below a folder: symbolic links to a sibling in the same directory whose
# name has the shape of an 8.3 name. A link is never walked into, and only
# the link itself is removed.
param(
    [Parameter(Mandatory)][string]$Root,
    [switch]$Remove,
    [string]$Report = ''
)
$ErrorActionPreference = 'Stop'
$shape = '^[A-Z0-9!#$%&''()\-@^_`{}]{1,6}~[0-9]{1,5}(\.[A-Z0-9!#$%&''()\-@^_`{}~]{1,3})?$'
$found = New-Object System.Collections.Generic.List[object]
$other = New-Object System.Collections.Generic.List[string]
$pending = New-Object System.Collections.Generic.Stack[string]
$pending.Push((Resolve-Path -LiteralPath $Root).Path)
while ($pending.Count) {
    $directory = $pending.Pop()
    try { $entries = [IO.Directory]::GetFileSystemEntries($directory) } catch { $other.Add("unreadable: $directory"); continue }
    foreach ($path in $entries) {
        $attributes = [IO.File]::GetAttributes($path)
        $isDirectory = [bool]($attributes -band [IO.FileAttributes]::Directory)
        if (-not ($attributes -band [IO.FileAttributes]::ReparsePoint)) {
            if ($isDirectory) { $pending.Push($path) }
            continue
        }
        $item = Get-Item -LiteralPath $path -Force
        $name = [IO.Path]::GetFileName($path)
        $target = @($item.Target)[0]
        $sibling = if ($target -and $target -notmatch '[\\/:]') { Join-Path $directory $target } else { $null }
        $isLink = $item.LinkType -eq 'SymbolicLink' -and $sibling -and $target -ne $name -and ($name -cmatch $shape) -and
            (Test-Path -LiteralPath $sibling) -and
            ([bool]([IO.File]::GetAttributes($sibling) -band [IO.FileAttributes]::Directory) -eq $isDirectory)
        if ($isLink) { $found.Add([pscustomobject]@{ Path = $path; Target = $target; Directory = $isDirectory }) }
        else { $other.Add("left alone: $path -> $target") }
    }
}
$removed = 0; $failed = @()
if ($Remove) {
    foreach ($link in $found) {
        try {
            # The link itself: a directory link is deleted as an empty directory.
            if ($link.Directory) { [IO.Directory]::Delete($link.Path, $false) } else { [IO.File]::Delete($link.Path) }
            $removed++
        } catch { $failed += "$($link.Path): $($_.Exception.Message)" }
    }
}
if ($Report) { $found | ForEach-Object { "$($_.Path)`t$($_.Target)" } | Set-Content -LiteralPath $Report -Encoding utf8 }
[pscustomobject]@{
    root = $Root; links = $found.Count; directory_links = @($found | Where-Object Directory).Count
    removed = $removed; failed = $failed.Count; other_reparse_points = $other.Count
} | ConvertTo-Json -Compress
$other | Select-Object -First 8
$failed | Select-Object -First 8
