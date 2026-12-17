# Copy the original DVD identity before removing the drive. Both the NTFS
# control and the converted Windows must use the same installation media.
function Get-WindowsAcceptanceMedia($Vm, $Drives) {
    $loaded = @($Drives | Where-Object Path)
    if ($loaded.Count -ne 1 -or !$Vm.Id -or $loaded[0].VMId -ne $Vm.Id -or
        [string]::IsNullOrWhiteSpace($loaded[0].Path)) {
        throw "Windows acceptance on $($Vm.Name) requires one installation DVD. Found $($loaded.Count)."
    }
    [pscustomobject]@{ vm_id=$Vm.Id; path=[string]$loaded[0].Path
        controller=$loaded[0].ControllerNumber; location=$loaded[0].ControllerLocation }
}

function Restore-WindowsAcceptanceMedia($Media) {
    $vm = Get-LabVm
    if (!$Media -or $vm.Id -ne $Media.vm_id -or !$Media.path) {
        throw "Missing or mismatched installation DVD for $($vm.Name)"
    }
    $drives = @(Get-VMDvdDrive -VM $vm -ErrorAction Stop)
    if (!@($drives | Where-Object Path).Count) {
        # Prefer the DVD's original slot. A working disk may occupy it on
        # the running-Windows route. Never displace a disk to attach media.
        $devices = $drives + @(Get-VMHardDiskDrive -VM $vm -ErrorAction Stop)
        $slot = @{}
        if (!($devices | Where-Object { $_.ControllerNumber -eq $Media.controller -and $_.ControllerLocation -eq $Media.location })) {
            $slot = @{ ControllerNumber=$Media.controller; ControllerLocation=$Media.location }
        }
        try {
            $null = Invoke-DriveChange { Add-VMDvdDrive -VM $vm @slot -Path $Media.path -ErrorAction Stop }
        } catch {
            throw "Attaching $($Media.path) to $($vm.Name) failed. $($_.Exception.Message)"
        }
    }
    # A successful Add can precede the updated Hyper-V drive view.
    for ($attempt = 0; $attempt -lt 60; $attempt++) {
        if ($attempt) { Start-Sleep -Milliseconds 500 }
        $loaded = @(Get-VMDvdDrive -VM $vm -ErrorAction Stop | Where-Object Path)
        if (!$loaded.Count) { continue }
        if ($loaded.Count -eq 1 -and $loaded[0].VMId -eq $Media.vm_id -and $loaded[0].Path -ieq $Media.path) { return }
        throw "Unexpected DVD on $($vm.Name) while verifying $($Media.path). Found $($loaded.Path -join ', ')."
    }
    throw "Installation DVD $($Media.path) did not appear on $($vm.Name)"
}

function Invoke-WindowsAcceptance([string]$Expected, $Media) {
    try {
        Restore-WindowsAcceptanceMedia $Media
    } catch {
        $reason = "Preparing the $Expected acceptance DVD failed. $($_.Exception.Message)"
        Say $reason
        return [pscustomobject]@{ passed=$false; error=$reason; steps=@(); restarts=@() }
    }
    Say "Verified installation media for the $Expected use test: $($Media.path)"
    $result = Invoke-WindowsUseTest $Expected | Select-Object -Last 1
    # Setup's decision is observational. An upgrade block is a result.
    # A skipped scan, or a receipt with no exit code, is not.
    if ($result.passed) {
        $scan = @($result.steps | Where-Object step -eq 'Setup compatibility scan from installation media, observed')
        if ($scan.Count -ne 1 -or $scan[0].ok -isnot [bool] -or !$scan[0].ok -or
            !$result.PSObject.Properties['setup_exit'] -or $result.setup_exit -isnot [string] -or
            $result.setup_exit -cnotmatch '^0x[0-9A-F]{8}$') {
            $result.passed = $false
            $result | Add-Member -NotePropertyName error -NotePropertyValue "Missing Windows Setup scan result for $($Media.path)" -Force
            Say $result.error
        }
    }
    $result
}
