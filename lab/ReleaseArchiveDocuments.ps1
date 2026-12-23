function Get-ReleaseArchiveSourceDocuments([string]$Source) {
    'README.md'
    'DISCLAIMER.md'
    'CHANGELOG.md'
    'SECURITY.md'
    'docs/cli-workflow.md'
    'docs/guide-check.md'
    'docs/guide-data-drive.md'
    'docs/guide-files.md'
    'docs/guide-options.md'
    'docs/guide-recovery.md'
    'docs/guide-start.md'
    'docs/guide-vhdx.md'
    'docs/guide-windows.md'
    'docs/feature-matrix.md'
    'docs/performance.md'
    'docs/recovery-matrix.md'
    # The trial on a virtual disk, beside the converter it runs.
    'Try-Ntfs2Refs.ps1'
    if (Test-Path -LiteralPath (Join-Path $Source 'LICENSE') -PathType Leaf) { 'LICENSE' }
}

function Get-ReleaseChanges([string]$Version, [string]$Changelog) {
    # The same section goes into both Windows archives and the GitHub release.
    # Match a complete version heading, retaining any subsections below it.
    $pattern = '(?ms)^## ' + [regex]::Escape($Version) + '[ \t]*\r?\n(.*?)(?=^## |\z)'
    $sections = [regex]::Matches($Changelog, $pattern)
    if ($sections.Count -gt 1) { throw "Multiple changelog entries for $Version" }
    if ($sections.Count -eq 1) { $sections[0].Groups[1].Value.Trim() }
}

function Get-ReleaseConversionRoutes($Capabilities) {
    # Use the packaged executable's own public routes, including builds
    # that predate the standalone image command.
    foreach ($route in $Capabilities.conversion_routes) {
        if ($route.in_help) {
            '- `{0}` {1}' -f $route.option, $route.status
        }
    }
}

function Get-ReleaseQualificationNote($Report, [ValidateSet('x64', 'arm64')][string]$Architecture, [string]$AssetBase) {
    # Both archives use the same local filenames. Only the separately
    # published ARM64 assets receive the suffix to distinguish them on GitHub.
    $label = if ($Architecture -eq 'arm64') { 'ARM64' } else { 'x64' }
    $stem = if ($AssetBase -and $Architecture -eq 'arm64') { 'QUALIFICATION-arm64' } else { 'QUALIFICATION' }
    $link = "$AssetBase$stem"
    $note = "For Windows on $label, [$stem.md]($link.md) summarizes qualification. [$stem.json]($link.json) lists the executable hashes and individual results."
    $fields = if ($Report -is [Collections.IDictionary]) { $Report.Keys } else { $Report.PSObject.Properties.Name }
    if ('hyper_v' -notin $fields -or $Report.hyper_v -isnot [array]) { return $note }
    if (!$Report.hyper_v.Count) {
        return "$note This package records hosted checks only. The private Hyper-V lab was not run."
    }
    if ('profiles' -in $fields -and 'recovery' -in $fields -and
        $Report.profiles -is [array] -and $Report.profiles.Count -and
        $Report.recovery -is [array] -and $Report.recovery.Count) {
        return "$note The report includes the private lab's platform and recovery matrices."
    }
    $note
}
