# Checks

**GitHub Actions runs the checks** (the owner's decision of 18 November 2026,
when the repository became public and hosted runners became free for it). A
pull request is merged when its checks have passed on its head. The x64
checks run on `windows-2025`, Windows Server 2025 build 26100. A
`windows-11-arm` job builds all workspace executables in release mode for
ARM64, starts the converter with `--version`, and the deterministic native
cases then run on those executables on `windows-11-arm`, Windows 11 on ARM64,
as they run on the x64 ones (`arm64-native`). All tests run there too,
natively (`tests on ARM64`). The native cases and the soak stop the runner's BitLocker
service first (`Stop-BitLockerService.ps1`): on `windows-11-arm` it changes a
folder in every volume's System Volume Information at each mount, which an
exact comparison of a volume given back as NTFS would report. The comparison
itself is unchanged. A release builds, signs,
qualifies and publishes both. Both jobs use the Rust version pinned in
`rust-toolchain.toml` through `scripts/Install-Toolchain.ps1`.

`lab\Invoke-Checks.ps1 -Commit <commit>` runs the x64 checks locally, in a
worktree of its own, for a machine without the hosted runners.

## The workflows

| Workflow | When | What |
|---|---|---|
| `workflows/ci.yml` | every push to main, every pull request, by hand | formatting and Clippy, all tests, x64 and ARM64 builds, and deterministic conversions and recovery on both: the x64 native executables are built with the quick `ci` profile, and the two many-file cases are left to releases (owner, 2026-12-10) |
| `workflows/soak.yml` | every night at 03:17 UTC, by hand | real conversions on the runners, round after round (below) |
| `workflows/release.yml` | dispatch from main for an existing version tag | builds, signs, qualifies, packages and optionally publishes, for x64 and for ARM64, each qualified on its own executables on a runner of its own architecture |

CI also runs cases 5 to 8 of the lab's `Test-VhdxConversion.ps1` on both
architectures (`scripts/Invoke-VhdxCases.ps1`): MBR images and an attached MBR
disk with an extended partition, an output withheld for a difference, and a
temporary child that cannot be deleted. They make their own images.

Clippy uses the repository's lint severities: warnings stay visible, an
error fails the job. It is not a zero-warning gate.

## The soak

`scripts/Invoke-Soak.ps1` converts NTFS volumes on virtual disks (VHDX) of the
runner itself, round after round, for the minutes it is given (240 at night,
5 in a release).
Each round draws everything from its seed: the NTFS cluster size (4
to 64 KiB), the ReFS cluster size (4 or 64 KiB), the disk's size, and the
content (files of boundary sizes, a random tree or up to 100,000 small files,
names outside ASCII, named streams, hard links, a sparse file, a compressed
file, fragmented files, symbolic links and a junction, attributes, times,
security descriptors and object IDs). The volume is listed with
`lab-volume-manifest` before and after, and compared: with a conversion's
allowances when it is ReFS, exactly when it is NTFS again.

Five profiles, each on a runner of its own:

- `convert`: straight through.
- `many`: straight through, with 20,000 to 100,000 small files.
- `resume`: held at one of the laboratory hold points its run reaches, the
  process ended there, then the recovery command the run printed.
- `rollback`: held at a point before the handoff marker is durable, ended,
  then the recovery command with `--rollback`. The runner checks the
  recovery record for the fixture's disk and partition. It requires the
  selected-byte and frozen-source checks to have passed, and the bytes
  omitted as free plus the restored bytes to account for the selection.
- `cancel`: ended at a random moment within 40 seconds, without a hold, then
  whatever the run had printed.

One round of four, by its seed, converts with `--verify thorough`. The others
use `--verify fast`, the default. In both modes the handoff follows verification
of the converted volume, and rollback rounds can be held up to `verify-passed`.
Each round prints its mode and records it in `rounds.jsonl`.

Cleanup waits for the converter or recovery process to exit. It checks the
test VHDX, disk and partition identities, flushes the mounted volume and
waits for its drive letter and volume ID to disappear before detaching the
disk. An uncertain exit or detach leaves the files in place.

When an interrupted preparation leaves a working VHDX attached, the
runner records that image and its disk identity before cancellation
or, for an abandoned image, before calling `--list`. The cases held
at `preparation-shadow-built` and `preparation-shadow-observed` must show
that recovery detached the original working disk and left its file in
place. At the second point the shadow is online and read-only. The working image
has a separate removal interval. A Disk 51
or Filter Manager 3 on that device, or an unknown device during removal,
fails the round even if the NTFS listing matched and the later fixture
detach was clean. The `abandoned-shadow` case stops just after formatting
and checks that `--diagnose` leaves the working image attached before
`--list` releases it. `abandoned-partition` does the same one step earlier,
when the working partition has no file system yet. The original NTFS
listing must match exactly in both.

`stored-forms` converts the forms of files that the seeded content lacks,
made by the lab's `Add-VolumeFeatures.ps1`: names in many scripts and names
Win32 refuses, stream names, compressed and sparse data with and without
attribute lists, WSL's files and, on ARM64, files `compact /exe` compressed
(the hosted Windows Server image does not take that on the test volume).
`--check` must refuse none of them, and the WOF files are made plain with the
agreement to the list it prints.

The runner reads the Windows System log twice, two seconds apart, because
a warning can reach the log after the disk has gone. It keeps the original
XML for each distinct storage event. The runner and the release check both
reject incomplete removal records. Disk event 51 and Filter Manager event 3
during removal fail the round unless the device belongs to another disk
whose identity stayed the same. A ReFS event 50 (delayed write failure)
on the test volume or without a proven unrelated volume also fails the
round. These checks apply even when the listings matched.

A failed round stops its runner and keeps its records (the converter's
output, the listings' comparison) as the run's artifact. It is made again on
any elevated Windows machine with:

```powershell
.github\scripts\Invoke-Soak.ps1 -Binaries <dir> -Profile <profile> -Seed <seed> -Rounds 1
```

The private lab adds VM power cuts and Windows boot tests. Its [harness
guide](../lab/README.md) distinguishes a conversion started in Windows
with `--drive C`, an offline installation selected with
`--windows-boot-volume`, and a neighboring data partition converted
through a restart. A passing hosted data case proves none of the boot steps.

## The release

Push the version tag on main, then dispatch `workflows/release.yml` from
main for that tag. Leave `publish` off for a rehearsal through packaging.
Dispatch a fresh run to retry qualification after a failure.

The native and seeded tests use the harness from the commit that dispatched
the workflow, alongside its qualification checks. The executables and
packaged documents come from the tag. For large fixtures, a first listing
that takes over 150 seconds can still trigger the required second mount
when Windows never created `WPSettings.dat`. Two consecutive initialized
inventories must agree before conversion.

1. It checks that the tag is a version, is on main, and equals the version
   in `Cargo.toml`.
2. It builds `ntfs2refs.exe`, `ntfs2refs-recovery.exe` and
   `lab-volume-manifest.exe` in release mode. The candidate artifact also
   carries the Cloud Files and ProjFS fixture providers for the private lab.
3. It signs each with Azure Artifact Signing, Fara Technologies LLC first
   and Mike Fara appended, SHA-256 digests and RFC 3161 time stamps, and
   verifies both signatures with `signtool`.
4. It qualifies those exact signed bytes with all 16 deterministic cases and
   the five hosted soak profiles, 5 minutes each, all at once on runners of
   their own as soon as the build is signed (owner, 2026-12-10). The
   nightly soak keeps 240 minutes and is not a gate.
5. It checks the candidate commit and executable hashes against the native
   verdicts. The [release notes](../lab/New-Release.ps1) include the matching
   [changelog](../CHANGELOG.md) section and take the conversion routes
   from that build's `capabilities` output. This describes
   available commands. The qualification reports identify the cases run.
   The workflow packages and attests the ZIP and executables and checks the
   executable hashes again inside the ZIP. Both architectures run the gate
   with `-WithoutLab`. Each ZIP contains `QUALIFICATION.json` with the
   per-case evidence and `QUALIFICATION.md` with a summary. The hosted
   report leaves the private lab, recovery and platform arrays empty.
   The separate x64 download assets use the same filenames. The ARM64
   download assets are `QUALIFICATION-arm64.json` and `QUALIFICATION-arm64.md`.
6. A read-only job downloads the uploaded package and verifies both ZIP
   attestations, the Windows ZIP checksum, and the separate report files
   against their ZIP entries. It also runs during an unpublished rehearsal.
7. With `publish` enabled, it publishes using the classification in
   `.github/release-channel.txt`. `stable` makes the release the "Latest" one
   on the main page of the repository; GitHub never shows a pre-release there.
   Neither word changes the warnings or the licence.

Restrict the `release` environment to main and keep the signing credentials
there. Require the `native` workflow's
matrix checks alongside the existing CI checks in the main branch rules.

### Private Hyper-V runner setup

Private qualification is a separate exercise. Keep evidence for each
Windows route tied to its executable, Windows build and verification
mode. A run that reaches the lock screen without a confirmed guest
session and desktop remains unverified. Restrict the private lab's
`lab-qualification` environment to main. When private evidence is
supplied, the full-system row must identify C: on
disk0 partition 3, the original partition, a fresh Secure Boot, a healthy
ReFS volume and the verified lab desktop. The report includes the two signed
boot file observations. It keeps the account name, Windows directory and
partition GUID private. The running-Windows servicing row includes both the
Setup scan step and its exit code. A reported upgrade block is a completed
observation. A skipped scan leaves the proof incomplete.

- Register the Windows runner only in a private qualification repository.
  Give it the `ntfs2refs-qualification` label, PowerShell 7, `gh`, Hyper-V
  access, and the VM fixtures described in `AGENTS.md`. Run it under the lab
  account that can use the guest credential and set `N2R_LAB_ROOT` to the
  host's dedicated `.lab` directory. Keep the private runner out of public
  pull request workflows.
- Install [the private workflow template](qualification/private-lab.yml) on
  the private repository's protected main branch as
  `.github/workflows/ntfs2refs-qualification.yml`. Give its `ntfs2refs-lab`
  environment a read-only `N2R_PUBLIC_ARTIFACT_TOKEN` for downloading the
  public signed candidate artifact. Set `LAB_QUALIFICATION_REPOSITORY` and a
  `LAB_QUALIFICATION_TOKEN` with Actions dispatch and artifact read access to
  that private repository in the public `lab-qualification` environment.
- The lab records native and converted ReFS acceptance runs at 4 KiB, under
  idle and host CPU load, including a guest reboot and subsequent mutation.
  The event window runs through verified fixture detach. The lab binds the
  detach to the tested partition and backing file and retains the raw XML
  before removing the image. Converted cases also require a verified
  preconversion NTFS snapshot. A Disk event 51 on the fixture during either
  removal, or one in that phase with unresolved device identity, fails qualification.
  Failed images, journals and full event XML stay on the private host.
  Hosted soak failures keep compact evidence. Many-file rounds with larger
  ReFS clusters also keep the NTFS extents of `sparse.bin` and the preflight
  estimate of how much data can stay in place. Windows can allocate different
  extents when a run recreates the same seed. To retain images when replaying
  a hosted failure on a private machine, pass `-FailureStorage` with a new
  private directory and sufficient free space.
- The installation-media gate for a data partition beside Windows
  (`--restart-media`) restores `N2R-Server-Baseline` before each case.
  Conversion and cancellation both use a separate NTFS working disk
  sized from the host's free space. A refusal case asserts that ReFS working
  storage is rejected before the converter creates a run.
- Run `Invoke-RestartRouteAttempt.ps1 -PostFlushRecovery resume` and
  `-PostFlushRecovery rollback` from separate baselines for the restart
  interruption cases. The host reads the WinPE console and turns off the VM
  only when the post-flush pause appears. The verdict requires the matching
  durable receipt and confirms that the discovery write had not been
  requested. The working image is retained as lab evidence.
- The Windows 11 installation-media cases use `Invoke-Windows11RestartAttempt.ps1` to
  restore the NTFS checkpoint on `ntfs2refs-reference-c` and boot its disk0.
  The lab takes the matching installation medium from `ntfs2refs-reference-b`
  and records the Windows build, revision and edition before preparation.
  The signed gate requires the resume and rollback results and the observed
  ReFS profile after resume.

```bash
gh attestation verify ntfs2refs-<version>-windows-x64.zip --repo faratech/ntfs2refs --signer-workflow faratech/ntfs2refs/.github/workflows/release.yml
```
