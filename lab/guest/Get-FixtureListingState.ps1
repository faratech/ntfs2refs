# Decide what to do after a complete baseline capture. A single capture
# can take longer than the entire wait on a volume with millions of files.
param(
    [string[]]$Rows,
    [string[]]$Required,
    [string]$Previous,
    [bool]$Expired,
    [bool]$RemountDue = $false
)
$paths = @($Rows | ForEach-Object { (ConvertFrom-Json -InputObject $_ -ErrorAction Stop).path })
$missing = @($Required | Where-Object { "\System Volume Information\$_" -notin $paths })
$current = ($Rows | Sort-Object) -join "`n"
$settled = !$missing.Count -and $current -ceq $Previous
$action = if ($settled -or $Expired) { 'finish' }
    elseif ($missing.Count -and $RemountDue) { 'remount' }
    else { 'repeat' }
[pscustomobject]@{ action = $action; settled = $settled; missing = $missing; current = $current }
