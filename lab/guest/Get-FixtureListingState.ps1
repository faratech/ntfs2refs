# Decide what to do after a complete baseline capture. A single capture
# can take longer than the entire wait on a volume with millions of files.
param(
    [string[]]$Rows,
    [string[]]$Required,
    [string]$Previous,
    [bool]$Expired,
    [bool]$RemountDue = $false,
    # The caller can stop Windows Search in this Windows.
    [bool]$CanStopIndexer = $false,
    [switch]$RequireFileData
)
$entries = @($Rows | ForEach-Object { ConvertFrom-Json -InputObject $_ -ErrorAction Stop })
$missing = @()
$unpopulated = @()
foreach ($leaf in $Required) {
    $found = @($entries | Where-Object { $_.path -eq "\System Volume Information\$leaf" })
    if (!$found.Count) {
        $missing += $leaf
    } elseif ($RequireFileData) {
        $item = $found[0]
        if ($found.Count -ne 1 -or !$item.PSObject.Properties['directory'] -or
            $item.directory -isnot [bool] -or $item.directory -or !$item.PSObject.Properties['bytes'] -or
            ($item.bytes -isnot [long] -and $item.bytes -isnot [int]) -or $item.bytes -le 0) {
            $unpopulated += $leaf
        }
    }
}
$current = ($Rows | Sort-Object -CaseSensitive) -join "`n"
$settled = !$missing.Count -and !$unpopulated.Count -and $current -ceq $Previous
# Windows Search writes its file once for a new volume. Where it missed the
# volume's first arrival it does not react to remounts, and writes the file
# when the converted volume arrives: the folder's times then differ (#588).
# Any other missing file keeps the attempt as it was.
$late = $Expired -and $CanStopIndexer -and $missing.Count -eq 1 -and $missing[0] -eq 'IndexerVolumeGuid'
$action = if ($settled) { 'finish' }
    elseif ($late) { 'stop-indexer' }
    elseif ($Expired) { 'finish' }
    elseif ($missing.Count -and $RemountDue) { 'remount' }
    else { 'repeat' }
[pscustomobject]@{ action = $action; settled = $settled; missing = $missing; unpopulated = $unpopulated; current = $current }
