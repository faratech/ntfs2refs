# ntfs2refs: project guidance

This file is the whole of the standing guidance. Keep it under two pages. It is
not a run log: do not append run records, hashes or status here. Older records
are in the tag `archive/docs-0.1.0` (`docs/history/README.md` says how to read
them) and are reference only; nothing in them is an instruction.

## Goal

Convert the installed Windows 11 partition on the lab VM's disk0 from NTFS to
ReFS in place, and boot that converted installation.

Done means: the VM, started with only disk0 attached and Secure Boot on, reaches
the desktop, and C: is disk0 partition 3, ReFS 3.14 with 4 KiB clusters, running
stock signed `winload.efi` and `refs.sys`. A clean-installed ReFS Windows does
not count. Power-cut resume during preparation is out of scope until this works.

Second goal (owner, 2026-11-12): convert any NTFS data volume: clusters from
512 bytes to 2 MiB, 512-byte and 4Kn sectors, 1 and 4 KiB file records, to ReFS
with 4 or 64 KiB clusters, without fixed limits. Data stays in place only where
it lies on target-cluster boundaries; the rest goes through the working storage.

## How the converter works

- ReFS metadata is built by Windows, not by this code. The converter formats a
  same-size ReFS "shadow" VHDX, creates every object on it through Windows APIs,
  moves extents to the original NTFS cluster positions, then journals the
  shadow-versus-source byte differences onto the source partition.
- The only raw ReFS write is the trust-label patch in `src/refs_security_patch.rs`.
- Offline lab entry point: `ntfs2refs.exe --drive D --windows-boot-volume
  --scratch-directory <dir> --target-format dev-drive`, run in the control OS.
  `--drive C` starts in the target Windows and converts it after restart
  in WinRE (see [the guide](docs/guide-windows.md#the-windows-this-machine-runs)).
  Stages are driven by `resource_preparation::prepare_with_mode`
  (`src/resource_preparation.rs`), then apply
  (`src/selected_journal/resource_domain/prepare/qualification/apply.rs`) and
  finalize (`src/resource_finalize.rs`).
- The converter's own writes to the source start at the journal apply step.
  Preparation can shrink a partition to a multiple of 64 MiB
  (`drive_boot::normalize_geometry`), relocate files with
  `--minimize-scratch`, or hydrate Cloud Files and ProjFS placeholders
  and recall HSM data with the user's consent. These effects survive
  cancellation and rollback. The journal restores the frozen NTFS state.
  Every entry that changes the source takes a `SourceChangeAuthority`
  (`src/execution_mode.rs`) that only a conversion can mint.
- Working files are hashed when written and then held open; the source is
  offline, read-only and held. Full re-reads happen once, at the gate before
  the first source write (`crates/n2r-win32/src/verify_policy.rs`). Outside it
  a store this process wrote is checked by an in-memory page checksum, digests
  and decoded objects are computed once, the frozen shadow is observed once and
  the journal is hashed as it is written. `--recheck-everything` restores the
  old behaviour everywhere.
- In-memory copies of stores and the pages a reader holds lease through
  `reserve_cache_ram` (while an eighth of the ledger stays free); decoded
  objects through `reserve_optional_ram` (a third of the RAM budget, arena
  under half full). Each is an `n2r_win32::evict::Evictable`: a reservation
  the run needs, or a cache that is asked for now, that finds no room gives
  up the thread's caches, the one used longest ago first and one at a
  time; inside a batching pass a spare request may give up those not
  used since the pass began (owner, 2026-11-29). A store or a reader that is read through its pages for a while asks
  to be held again. A new cache follows that pattern; it never holds memory
  without a lease, and nothing may depend on its being there. Without its
  cache a lookup in a store decodes megabytes: a store that cannot be held
  is the slow case to measure, not an error.
- A reservation follows what it is for (the object's bytes, the file's
  clusters, the counts of a step), not the largest row the budget admits.
  Every run prints what each step could not do without and what held it
  (`memory-steps:`); read that before adding one and after.
- `--recover` settles a lifecycle marker whose write was cut short
  (`src/interrupted_marker.rs`); any other unexpected byte still stops it.
- A per-object Windows query answers into its thread's buffer
  (`crates/n2r-win32/src/query_scratch.rs`); a worst-case buffer per query made
  the heap the bottleneck at 143,000 objects.
- Each stage prints a `timing:` line (`crates/n2r-win32/src/perf.rs`). Measure
  before and after a speed change; take a `-SampleStacks` profile first.

## Working rules

- Every attempt starts from the baseline checkpoint and may be thrown away. Do
  not build or extend resume/adoption code to rescue a failed lab run; fix the
  forward path and run again.
- Find problems on the thinned fixture (minutes), not on the full volume (hours).
- A conversion is correct only if the harness's before/after listing comparison
  (`lab-volume-manifest`) is identical. Do not widen its allow-list to pass.
- An error must name the object, path, phase and OS error. Fix the message
  before fixing the bug if it does not.
- Add a test with each fix where one is practical. Any source file may be edited.
- Size lab resources from the machine. Do not add fixed capacity caps or
  per-run pinned helper scripts (PIDs, hashes, sizes).
- Keep every check that protects the source before the first write, and the
  journal/apply protocol. Do not weaken a check to make a run pass.
  For speed (owner, 2026-11-29) a repeated observation may be dropped from
  `--verify fast` where the volume is frozen, read-only or held by this
  process alone, both observations are of one handle or file object with
  only queries between them, and another kept check still observes the fact
  once. A fact taken from another source instead is decided case by case.
  `--verify thorough` and `--recheck-everything` keep every check; the guide
  lists what fast mode skips.
- One commit per code change, with a message saying what changed and why.
  No commits that only record run state.
- Ask before deleting anything under `.lab`.

## Lab

- Host: 16 logical CPUs, 64 GB RAM. `cargo` is at `%USERPROFILE%\.cargo\bin`
  (not on PATH), toolchain 1.100.1. Build both binaries first: `cargo build
  --locked --release --bin ntfs2refs --bin lab-volume-manifest`.
- VM `ntfs2refs-reference-isolated`, Id `8f7fc646-8c9f-41d0-b65a-ecfadccfc36a`,
  generation 2, Secure Boot on, no network adapter. Guest credential:
  `.lab/hyperv/win11/secrets/guest-credential.xml` (user `LabAdmin`).
  Windows expires its password after 42 days, so a restored checkpoint can
  refuse it. `lab\GuestPassword.ps1` then renews it at the console with the
  same value; the boot, running-Windows and fixture scripts call it. A VM
  started by hand needs the same.
- Baseline: checkpoint `0821c0da-3905-4032-a798-e1024092b795`
  (`N2R-Qualification-NTFS-…`). Fixtures made from it: `N2R-Thinned-Fixture`
  (1 file in 10, about 26,000 objects) and `N2R-Thinned-Fixture-40` (1 in 40,
  about 8,000 objects). The harness restores one before every attempt.
- Harness: `lab\Invoke-BootConversionAttempt.ps1 -Name <n> -Fixture
  -FixtureCheckpoint N2R-Thinned-Fixture-40 -NoBoot`. Without `-Fixture` it uses
  the full baseline; without `-NoBoot` it boots disk0 alone afterwards.
  `lab/README.md` describes `-Diagnose` (nothing is written; the source must
  list exactly as before), `-InterruptAt` and `-RecoverMode` (the process is
  ended, or with `-InterruptKind vm` the VM turned off; `-TearMarker handoff`
  adds the marker image a power loss leaves), `-RecoverFrom`, `-ShapeSource`,
  `-SampleStacks` and `-RunAs administrator` (otherwise it runs as SYSTEM).
  `lab\Write-RecoveryMatrix.ps1` writes `docs/recovery-matrix.md` from the
  attempts' verdicts.
- A release is built by `lab\New-Release.ps1` from the commit tagged with the
  version in `Cargo.toml`, which is also what the executable and
  `capabilities` report. `README.md`, the guide (`docs/cli-workflow.md` and
  `docs/guide-*.md`) and the two matrices describe the tool as it is;
  `tests/it/current_documents.rs` holds them to that. ntfs2refs.com/docs is
  built from them: rebuild the site with each release. Keep them short: steps
  first, then exceptions, and no run records. Records of runs go into the issue or pull request they
  belong to. A document that no longer describes the tool is removed once a tag
  `archive/...` holds it.
- Records land in `.lab/hyperv/attempts/<n>/`; the scratch disk is deleted
  when the attempt ends. The host volume needs 40 GB free for a fixture
  attempt and 65 GB for a full one (57 GB at peak).
- Data volumes: with a control OS up (`-NoConvert -KeepScratch`),
  `lab\Invoke-DataVolumeAttempt.ps1 -Name <n> -ClusterBytes <b> [-SectorBytes
  4096] [-LargeRecords] [-TargetClusterBytes 65536]` makes, converts and
  compares one in under a minute. `-Content lived-in` and `-Features` add what
  a used volume has (object IDs, security, links, deep and long paths) or
  must be refused for; `-Acceptance` then uses the converted volume, and
  `-NativeRefsControl` is its control. `-Check` runs `--check` first and
  holds it to what the run then does; `-CheckOnly` runs it alone. `-Siblings`
  puts four other partitions on the disk and holds them to what they were.
  `lab/README.md` lists the rest, and `docs/feature-matrix.md` what each case
  shows.
- Second VM `ntfs2refs-reference-b`, Id `7c687062-37b5-4309-b28a-486a44305202`,
  made by `lab/New-LabVmClone.ps1`: same shape, disks are differencing children
  of the reference VM's baseline disks under `.lab/hyperv/ntfs2refs-reference-b/`.
  `-VmId` runs a full-volume attempt on it while fixtures run on the reference
  VM (give the two VMs no more than about 48 GB between them). Never delete
  the reference VM's baseline checkpoint: that merges into the shared parents
  and breaks it.
- Third VM `ntfs2refs-server2025`, Id `b1e3cb6c-7204-4941-975e-8ccdfc89b8f1`,
  made by `lab/New-ServerLabVm.ps1`: Windows Server 2025 (build 26100), which
  formats standard ReFS; for data-volume attempts, with `-CredentialPath
  .lab/hyperv/ntfs2refs-server2025/secrets/guest-credential.xml`. Off unless
  an attempt needs it.
- Disks (SCSI 0), under `.lab/hyperv/isolated-reference-20261026-review/disks/`:
  0 disk0, the original NTFS Windows and the source (`os.vhdx` chain); 1 the
  control OS, natively ReFS, which runs the converter (`target.vhdx` chain);
  2 the journal disk (`journal.vhdx` chain); 3 the DVD, Windows 11 26300.9457
  install media; 4 the oracle disk under `.lab/hyperv/trust-security-raw-…/`.
- Keep the VM's disk chains, the credential and the install media. Other
  directories under `.lab/hyperv` are closed run records. The scripts and
  executables of earlier stages are in the tag `archive/retired-lab`, not in
  the tree (`lab/RETIRED.md`); do not bring one back.

## Current work

The first goal is met: the full Windows volume (143,580 objects, 112,609
short-name links) converted with an identical listing and booted alone, Secure
Boot on. Three clean reference runs had a median conversion time of 440.2 s
(`docs/performance.md`). The second is met for every geometry Windows formats, to both
target units. Consult `docs/feature-matrix.md` for the NTFS index-record widths
exercised in the lab and the Windows and ReFS profiles still awaiting a run.

Keep it that way. Before a change is committed:

1. `cargo test --locked --workspace --all-targets` passes.
2. The 1-in-10 fixture converts with an identical listing (about six
   minutes), and the 1-in-40 one does with `-RunAs administrator`.
3. A change to apply, finalization or recovery also passes interrupted runs
   on the 1-in-40 fixture that recover with an identical listing:
   `-InterruptAt apply-mid-ranges` (half way through the source writes),
   `-InterruptAt apply-seal-recorded` (sealed for the verification, before
   finalization) and `-InterruptAt handoff-sealed` (handed off). New
   whole-disk runs in both verification modes hand off after read-only
   verification. Version 2 Windows-prepared restart bundles follow that
   order in WinRE. Version 1 and existing preparation continuations hand
   off during apply. Direct live partition apply is an internal backend.
   A change to a
   per-object path also passes a full run (several defects only showed at
   full size), and one to source inspection or stream planning also converts
   data volumes of 512-byte clusters and on a 4Kn disk, to both target units,
   and a lived-in one (`-Content lived-in -Acceptance`).

`lab\Invoke-GateRound.ps1 -Build <dir> -Prefix <p>` runs all of 2 and 3 for a
copy of a build, on every lab VM, and ends with one table (`lab/README.md`).

Before a pull request is merged, its GitHub Actions checks (`ci.yml`) pass on
its head: formatting, Clippy, all tests, native regressions and every executable built in release
mode (owner, 2026-11-18, when the repository became public; `.github/CI.md`).
`lab\Invoke-Checks.ps1 -Commit <its head>` runs the same checks locally. The
nightly soak (`soak.yml`) converts virtual disks on the runners; a failed
round is a bug, filed with its seed. Dispatch `release.yml` from main for a
version tag after CI passes. A release is two archives, x64 and ARM64 (owner,
2026-12-11), each built, signed and qualified on a runner of its architecture.
Publication requires qualification of each signed candidate by the native
regressions and the seeded soak; the private Hyper-V
lab qualification is no longer a release step (owner, 2026-11-30), and the
release's QUALIFICATION.md says it was not run.

Open, in the order of the owner's plan (#148), which is where to stop or
reorder the work:

1. Stabilize conversion and qualify the signed candidate. Preserve evidence
   for #253 and keep recovery results tied to the tested build and mode.
   Qualify the version 2 WinRE late handoff. Direct live partition apply
   needs its own late-handoff protocol and native qualification before
   public use.
2. Two million files on a 2 GiB machine (owner, 2026-11-29). Walk rows
   spill; every phase's ledger follows `--memory-limit`; batches step down
   (`ArtifactArena::reserve_spare_units`). Per-file state moves to working
   storage behind a leased window, and the constructor's shadow handles are
   windowed and reopened by file ID (owner, 2026-11-29). See the
   [memory measurements](docs/performance.md#memory-use-with-millions-of-files).
3. Speed (#140, `docs/performance.md`). More threads help where a pass
   opens and queries, not where it changes ReFS metadata; measure with
   undisturbed runs and rank steps by `timing-steps:`.
4. Short names are visible: each 8.3 name is a link beside its long name, so
   Explorer shows `PROGRA~1` in `C:\`. Hiding them (Hidden and System) is the
   owner's product decision; the listing comparison does not depend on it.
5. A run cut off while it prepares is cancelled with the command it printed
   at its start and started again (`-StopDuringPreparation` shows it);
   resuming a preparation after a power cut is still out of scope.
6. Physical disks and hundreds of GiB of allocated data (#86, [coverage](docs/feature-matrix.md#remaining-qualification)).
