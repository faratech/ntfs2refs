<#
.SYNOPSIS
Builds a profile-guided ntfs2refs.exe for measuring (an experiment; nothing in
CI or a release uses it).

.DESCRIPTION
Two steps, run one after the other with a training run between them:

  -Stage instrument
      Builds ntfs2refs.exe and lab-volume-manifest.exe with
      -Cprofile-generate into <Output>\instrumented. Every run of that
      executable writes a .profraw file when it exits: into <Output>\profraw
      on this host, or, in a guest, where LLVM_PROFILE_FILE points (for
      example C:\n2r-profraw\ntfs2refs-%p-%m.profraw). Run it as a lab
      attempt runs a build (-Build <Output>\instrumented), then copy the
      guest's .profraw files into <Output>\profraw.

  -Stage optimize
      Merges <Output>\profraw\*.profraw into <Output>\merged.profdata with
      llvm-profdata from the rustup component llvm-tools (installed if it is
      missing), then builds with -Cprofile-use into <Output>\optimized.

-BuildProfile release-max builds both stages with one code generation unit and fat
LTO (Cargo.toml); the default is the release profile. Compare the result with
a release build of the same commit by `timing: TOTAL` over three runs.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)][ValidateSet('instrument', 'optimize')][string]$Stage,
    # The working directory of the experiment; the same for both stages.
    [Parameter(Mandatory)][string]$Output,
    [ValidateSet('release', 'release-max')][string]$BuildProfile = 'release'
)
$ErrorActionPreference = 'Stop'; Set-StrictMode -Version Latest
$workspace = Split-Path -Parent $PSScriptRoot
$cargoBin = Join-Path $env:USERPROFILE '.cargo\bin'
$cargo = Join-Path $cargoBin 'cargo.exe'
$rustup = Join-Path $cargoBin 'rustup.exe'
$rustc = Join-Path $cargoBin 'rustc.exe'
New-Item -ItemType Directory -Force $Output | Out-Null
$Output = (Resolve-Path $Output).Path
$profraw = Join-Path $Output 'profraw'
$merged = Join-Path $Output 'merged.profdata'

function Invoke-PgoCargoBuild([string]$flag, [string]$into) {
    $target = Join-Path $Output "target-$Stage"
    $previous = $env:RUSTFLAGS
    try {
        $env:RUSTFLAGS = $flag
        Push-Location $workspace
        & $cargo build --locked --profile $BuildProfile --target-dir $target --bin ntfs2refs --bin lab-volume-manifest
        if ($LASTEXITCODE) { throw "cargo build ($Stage) exited with $LASTEXITCODE" }
    } finally {
        Pop-Location
        $env:RUSTFLAGS = $previous
    }
    New-Item -ItemType Directory -Force $into | Out-Null
    foreach ($name in 'ntfs2refs.exe', 'ntfs2refs.pdb', 'lab-volume-manifest.exe') {
        $built = Join-Path $target "$BuildProfile\$name"
        if (Test-Path $built) { Copy-Item $built $into -Force }
    }
    Write-Host "built: $into"
}

switch ($Stage) {
    'instrument' {
        New-Item -ItemType Directory -Force $profraw | Out-Null
        Invoke-PgoCargoBuild "-Cprofile-generate=$profraw" (Join-Path $Output 'instrumented')
        Write-Host "Run the training conversion with $Output\instrumented, put its .profraw files in $profraw, then run -Stage optimize."
    }
    'optimize' {
        $raw = @(Get-ChildItem -Path $profraw -Filter '*.profraw' -File -ErrorAction SilentlyContinue)
        if (-not $raw) { throw "no .profraw files in ${profraw}: run the instrumented build first" }
        $components = & $rustup component list --installed
        if (-not ($components | Where-Object { $_ -like 'llvm-tools*' })) {
            & $rustup component add llvm-tools
            if ($LASTEXITCODE) { throw "rustup component add llvm-tools exited with $LASTEXITCODE" }
        }
        $sysroot = (& $rustc --print sysroot).Trim()
        $hostTriple = ((& $rustc -vV) | Where-Object { $_ -like 'host:*' }).Substring(5).Trim()
        $profdata = Join-Path $sysroot "lib\rustlib\$hostTriple\bin\llvm-profdata.exe"
        if (-not (Test-Path $profdata)) { throw "llvm-profdata is not at $profdata" }
        & $profdata merge -o $merged @($raw.FullName)
        if ($LASTEXITCODE) { throw "llvm-profdata merge exited with $LASTEXITCODE" }
        Write-Host "merged $($raw.Count) profiles into $merged"
        Invoke-PgoCargoBuild "-Cprofile-use=$merged -Cllvm-args=-pgo-warn-missing-function" (Join-Path $Output 'optimized')
    }
}
