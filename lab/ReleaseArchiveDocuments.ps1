function Get-ReleaseArchiveSourceDocuments([string]$Source) {
    'README.md'
    'DISCLAIMER.md'
    'docs/cli-workflow.md'
    'docs/feature-matrix.md'
    'docs/recovery-matrix.md'
    # The trial on a virtual disk, beside the converter it runs.
    'Try-Ntfs2Refs.ps1'
    if (Test-Path -LiteralPath (Join-Path $Source 'LICENSE') -PathType Leaf) { 'LICENSE' }
}
