# Hyper-V qualification lab

How to run each check. [AGENTS.md](../AGENTS.md) has the VM identities and the standing
rules, and the [feature matrix](../docs/feature-matrix.md) and
[recovery matrix](../docs/recovery-matrix.md) have what the attempts showed. The longer
earlier form of this guide, with the runs behind each rule, is
[in the archive](https://github.com/faratech/ntfs2refs/blob/archive/docs-0.1.0/lab/README.md).

| What you want to verify | Harness |
|---|---|
| [The Windows a VM runs from](#the-windows-a-vm-runs-from), `--drive C` | `Invoke-RunningWindowsAttempt.ps1`, with `-BuiltInCarve` for one disk |
| [Offline Windows](#existing-checks), `--windows-boot-volume` | `Invoke-BootConversionAttempt.ps1` |
| A data partition beside Windows, through WinRE | `Invoke-RunningWindowsAttempt.ps1 -DataPartitionGB <size> -Listing`. C: must stay healthy NTFS |
| The same with installation media, `--restart-media` | `Invoke-RestartRouteAttempt.ps1` or `Invoke-Windows11RestartAttempt.ps1` |
| [A data volume on its own disk](#data-volumes-of-other-geometries) | `Invoke-DataVolumeAttempt.ps1`, or `Invoke-DataVolumeMatrix.ps1` for a set |
| [A VHDX file](#standalone-vhdx-checks) | `guest\Test-VhdxConversion.ps1` |

The hosted release workflow qualifies each signed x64 and ARM64 candidate with native
virtual-disk cases and the seeded soak. It doesn't run this lab, and its `QUALIFICATION.md`
says so. See the [release workflow guide](../.github/CI.md#the-release).

## The gate round

Everything AGENTS.md asks for before a converter change is committed, for one build, on every
lab VM:

```powershell
cargo build --locked --release --bin ntfs2refs --bin lab-volume-manifest
Copy-Item target\release\ntfs2refs.exe, target\release\ntfs2refs.pdb, target\release\lab-volume-manifest.exe D:\builds\candidate
.\lab\Invoke-GateRound.ps1 -Build D:\builds\candidate -Prefix g7
```

The build is a copy, so the tree can be built again meanwhile. The round counts for a commit only
if its Rust sources are the ones the copy was built from. Start with the VMs off. `-Sets` picks
among five sets, all by default:

| Set | What runs |
|---|---|
| `fixtures` | Fixtures and interrupted runs on the reference VM, beside `data` |
| `data` | Data-volume cases on the other Windows 11 VMs, review cases among them |
| `full` | The full Windows volume, converted and booted, with the host to itself |
| `server` | The Windows Server cases |
| `running` | The Windows each other Windows 11 VM runs from, converted through its own WinRE |

It prints one row a case and exits 1 if a case ended otherwise than it had to. Its output is in
`<Build>\gate-<Prefix>`, and each case is an attempt `.lab\hyperv\attempts\<Prefix>-<case>`. Plan for
45 minutes for the first two sets, half an hour each for `full` and `server`, and about three hours
for `running`. A VM whose cleanup is unconfirmed is left intact and gets no more cases.

The running set uses `-RunningVm` (the data VMs by default), as many as the host has room for: 8 GB of
memory and 65 GB of disk each. Every case runs with `-Restore -Reattach`:

| Case | How | Must end as |
|---|---|---|
| `c-diagnose` | `-Diagnose` | `PASSED`: C: is healthy NTFS |
| `c-convert` | `-Acceptance` | `PASSED`: C: is healthy ReFS; the use test and two more starts pass |
| `c-cut-preparation` | `-HoldAt none -CutAfterMinutes 3` | `CUT-BACK-TO-NTFS` |
| `c-cut-apply-mid` | `-HoldAt apply-mid-ranges -HoldAfterMinutes 15 -CutAfterMinutes 60 -AwayMinutes 180` | `CUT-RECOVERED-TO-REFS` |

Formatting, Clippy, tests and the release build are `ci.yml` on every pull request.
`lab\Invoke-Checks.ps1 -Commit <commit> -Report checks.md` runs the same checks locally in a worktree of
its own. The nightly `soak.yml` converts virtual disks on hosted runners. The lab does what those cannot:
power cuts, Windows boot volumes, the restart routes and Windows 11.

## Existing checks

```powershell
cargo build --locked --release --bin ntfs2refs --bin lab-volume-manifest
# The normal regression case, on a thinned 1-in-10 fixture
.\lab\Invoke-BootConversionAttempt.ps1 -Name fixture-check -Fixture -FixtureCheckpoint N2R-Thinned-Fixture -NoBoot -KeepScratch
# A full run, which also starts the original disk alone and looks at the desktop
.\lab\Invoke-BootConversionAttempt.ps1 -Name full-check -KeepScratch
```

| Switch | What it does |
|---|---|
| `-Binary`, `-ManifestBinary` | Use a build made earlier. The default is `target/release` |
| `-VmId` | Another lab VM |
| `-NoInstallMedia` | Leaves the DVD drive empty. `-Acceptance` needs the media |
| `-Acceptance` | Runs the use test, a Setup compatibility scan (`setup_exit`; a block is only recorded) and two more starts |
| `-BootScreensOnly -BootTimeoutMinutes 3` | For an installation without a lab login: saves the console each minute. `boot-unverified` never passes a gate |
| `-NoManifest` | No listings. Ends `converted-not-compared`, `booted-not-compared` or `diagnose-source-not-compared`, none of which qualifies anything |
| `-Verify fast\|thorough`, `-ConverterArgs` | Passed to the converter |
| `-RunAs administrator` | Runs the converter as the elevated administrator, not SYSTEM. **Check any change to how an object is opened or created both ways** |
| `-SampleStacks` | Writes `stacks.txt`. Needs the matching PDB beside the executable |
| `-WithDriveOptimization` | Leaves Windows' scheduled optimization on; it is off otherwise (#132) |
| `-ScratchHostDirectory` | Puts the scratch VHDX in another existing host directory |

**A verified boot** needs C: on its original partition with only disk 0 attached, Secure Boot, a healthy
file system after a fresh start, ReFS 3.14 with 4 KiB clusters, one valid Microsoft signature and SHA-256
each for `winload.efi` and `refs.sys`, a matching listing and the Explorer desktop. `boot.check_failures`
names what is missing. Outcomes that end in `-guest-session-timeout` or `-without-desktop` don't pass.
`lab\Test-WindowsAcceptance.ps1` checks the acceptance paths with simulated devices.

`control-disk-events.json` keeps the control OS's slow-request events (Storport 557). If the log could not
be read, `control_os.disk_io_over_30_seconds` is null, not zero.

### Interrupted runs

```powershell
.\lab\Invoke-BootConversionAttempt.ps1 -Name resume-check -Fixture -FixtureCheckpoint N2R-Thinned-Fixture-40 -NoBoot -InterruptAt apply-mid-ranges
.\lab\Invoke-BootConversionAttempt.ps1 -Name rollback-check -Fixture -FixtureCheckpoint N2R-Thinned-Fixture-40 -NoBoot -InterruptAt apply-mid-ranges -RecoverMode rollback
```

The converter is stopped at a named hold (`crates/n2r-win32/src/lab_hold.rs` lists them), and the recovery
command it printed is run. A resume ends `RESUMED-NOT-BOOTED` and is compared as a conversion. A rollback
ends `ROLLED-BACK-NOT-BOOTED` and is compared with `compare --exact`.

| Switch | What it does |
|---|---|
| `-InterruptKind vm` | Turns the VM off instead of ending the process. The lab cannot cut power to the storage itself |
| `-RecoverMode none -CheckpointAfterConvert <name>` | Keeps the interrupted state; `-RecoverFrom <attempt>` recovers it later |
| `-TearMarker handoff` | Leaves the handoff marker half written |
| `-RecoveryMemoryLimitMiB` | Limits the recovery process alone |

### Reading the timing

Rank steps by the `timing-steps:` lines, which are wall clock. The stack sampler does not see inside a
file-system call and slows steps that are mostly such calls. Compare builds with runs that have the host to
themselves; [performance.md](../docs/performance.md#how-a-conversion-is-timed) has the rules. `lab\perf`
(Python 3) reads the records:

| Script | What it prints |
|---|---|
| `attempts.py <repo> <prefix>` | The outcome of every attempt with the prefix |
| `steps_compare.py <repo> <before> <after> [seconds]` | Steps of two attempts side by side |
| `stacks_cover.py <repo> <attempt>` | What the sampler did not see in each step |
| `stacks_busy.py <stacks.txt>` | Seconds each thread waited and worked |
| `stacks_under.py <stacks.txt> <function>` | Everything under one function |
| `stacks_leaf.py <stacks.txt> <leaf>` | The samples that end in one leaf |
| `stacks_split.py`, `stacks_levels.py`, `stacks_near.py` | One step by thread, by depth, by nearest frames |

## Data volumes of other geometries

The control OS has to be up. Each attempt makes a volume, fills it, lists it, converts it, lists it again and
compares.

```powershell
lab\Invoke-BootConversionAttempt.ps1 -Name prep-01 -NoConvert -KeepScratch -VmId <vm>
lab\Invoke-DataVolumeAttempt.ps1 -Name d-512-01 -VmId <vm> -ClusterBytes 512
lab\Invoke-DataVolumeAttempt.ps1 -Name d-4kn-01 -VmId <vm> -SectorBytes 4096 -ClusterBytes 65536
lab\Invoke-DataVolumeMatrix.ps1 -Prefix x1 -VmId <vm b>, <vm c> -Binary <frozen>\ntfs2refs.exe -ManifestBinary <frozen>\lab-volume-manifest.exe `
    -Cases 'plain|-Check', 'lived-in|-Content lived-in -Check -Acceptance', 'shared|-Siblings -Check'
```

`New-LabVmClone.ps1 -Name <new vm>` makes another VM from differencing disks; `-MemoryGB 12` is enough for data
volumes. `New-ServerLabVm.ps1 -Iso <Windows Server ISO>` makes a Windows Server VM: pass its `-VmId` and
`-CredentialPath`.

### Shape of the volume and of the run

| Switch | What it does |
|---|---|
| `-ClusterBytes` | NTFS clusters, 512 bytes to 2 MiB |
| `-SectorBytes 4096` | A 4Kn disk, made by the host |
| `-LargeRecords` | 4096-byte file records |
| `-PartitionMB` | Partition size. One that is not a multiple of 64 is shrunk first |
| `-SourceMbr`, `-MbrBeside` | An MBR disk; with a second NTFS partition on W: |
| `-TargetClusterBytes 65536` | 64 KiB ReFS clusters |
| `-TargetFormat standard\|dev-drive\|default`, `-ExpectTarget <pattern>` | What to format, and what Windows must then report |
| `-Unattended`, `-WrongSerial` | Runs with `--yes --volume-serial`; or with a wrong serial, which must be refused (`-ExpectRefusal volume-serial`) |
| `-ExpectRefusal <pattern>` | The converter must refuse, by that reason |
| `-CompareListing` | Runs `--compare-listing` too; `-but-own-listing-disagreed` if it says otherwise |
| `-ShapeSource <script>` | Runs a script of `lab\guest` first: `Add-NamedStreams.ps1`, `Add-UsedWindowsObjects.ps1`, `Add-DirectoryStream.ps1` |
| `-KeepVolume` | Leaves the volume attached |

`-RunAs`, `-ConverterArgs`, `-Verify`, `-Binary`, `-ManifestBinary` and `-SampleStacks` are those of the boot
harness.

### Content and features

`-Content` is `minimal`, `mixed` (the default), `lived-in`, or `many` (a file with `-NamedStreams` streams and a
sparse file with `-Islands` islands). `-Features <name,...>` adds more, made by `guest\Add-VolumeFeatures.ps1`. A
feature that cannot be made ends the attempt as `feature-not-made`.

| Features | What they are for |
|---|---|
| `quota`, `objectids`, `manyobjectids`, `security`, `ea`, `links`, `longpath`, `deep`, `bigdir`, `usn`, `copy` | What a used volume has. `-DirectoryEntries` sets the size of `bigdir` and `manyobjectids` |
| `bigfile`, `full` | A dense file of `-BigFileGB`; a nearly full, fragmented volume |
| `manyfiles`, `manyfiles-wide` | `-FileCount` files, in folders of 1,000 or in one folder |
| `casemark`, `casemark-root`, `casesensitive` | Case-sensitive folders, a marked root, and two names that differ only by case (refused) |
| `shortnames`, `shortnames-wide`, `shortnames-stripped` | 8.3 names. `-DropShortNames` is the default behaviour; `-RefuseShortNames` must be refused |
| `temporary`, `offline`, `wof`, `efs`, `dedup`, `cloud`, `cloud-down`, `projfs`, `projfs-down` | Files made plain. They need `-AcceptPlain` |
| `svi-deep` | Folders in `System Volume Information`, which arrive empty |
| `dirstream`, `names`, `streamnames`, `compressed-sparse`, `compressed-folder-list` | Unusual names and stored forms. The last two need clusters of 4 KiB or less |
| `snapshot`, `bitlocker` | Refused. Run `bitlocker` last: Windows then writes to every volume that arrives |

**Plain files.** `-AcceptPlain` agrees to the list. Unattended, it needs `-Check`, whose checksum it passes on.
Without it the run must stop with the volume unchanged (`plain-declined`). The comparison gets the run's ledger,
which has to name exactly what the features planted.

- `efs` needs `-RunAs administrator`: SYSTEM has no key, and is refused.
- `dedup` needs the Windows Server VM.
- `cloud` and `projfs` need `-RunAs administrator`, and `lab-cloud-provider.exe` or `lab-projfs-provider.exe`
  (`cargo build --bin <name>`) beside the converter. The harness starts the provider in the converter's session and
  stops it on the `cloud-downloads-done-v1` line, because it holds its root open. `cloud-provider-not-serving` and
  `projfs-not-available` mean the case could not run.
- With `cloud-down` and `projfs-down` nothing serves the files: the run must stop unchanged, or convert without them
  with `-LeaveOutCloud` (and `-Check -AcceptPlain -Unattended`).

**Backup providers.** `-VssProvider answering` installs `iSCSITarget-VSS-VDS` on Windows Server, and the check and
the run must each name it. Remove it afterwards with `Uninstall-WindowsFeature iSCSITarget-VSS-VDS` and a restart.
`silent` registers a provider that cannot answer, and the volume must be refused.

**Case marks and short names.** Listings are compared with `--case-marks-not-carried` or `--short-names-dropped`
where the run said it would lose them. The counts must match what was there before.

### Checks before the run

| Switch | What it does |
|---|---|
| `-Check` | Runs `--check` first. If it and the conversion disagree, the outcome gets `-but-check-disagreed` or `-but-check-named-another-refusal` |
| `-CheckOnly` | Only the check. Ends `check-clean`, `check-found-refusals`, `check-refused-as-expected`, `check-plain-to-agree`, `check-inconclusive` or `check-changed-the-source` |
| `-WriteLoad` | With `-CheckOnly`: writes and deletes files while it reads |
| `-FreshFile` | Makes a file just before the check, which must see it (`check-missed-what-was-just-written`) |
| `-DeletedWhileOpen` | Holds a deleted file open. The check must not refuse for it |
| `-Diagnose` | Runs `--diagnose`. The volume must list exactly as before (`diagnose-clean`, `diagnose-found-failures`) |

### Neighbours on the disk

`-Siblings` adds an EFI partition, `W:` (NTFS), `X:` (NTFS, read-only in the partition table) and a partition Windows
does not know. Afterwards `W:` is compared exactly, the others by hash, and both letters must be back. A difference adds
`-but-siblings-changed`; missing evidence adds `-but-siblings-unverified`. Both fail. `-SiblingState busy`, `snapshot` or
`dump` arranges something on `W:` for which the disk must be refused.

If the search service has not written its file on `V:` within 150 seconds, the attempt stops the service until its end
(`source.search_indexer_stopped`).

### Interruptions

| Switch | What it does |
|---|---|
| `-InterruptAt <point>` | Ends the converter at a hold and recovers: `resumed`, or `rolled-back` with `-RecoverMode rollback`. A rollback must record `source_fingerprint_verified` |
| `-StopDuringPreparation <phase>` | Ends it before a recovery command exists, then cancels (`preparation-cancelled`) |
| `-AfterStop restart` | First starts the same conversion again, which must be refused (`restart-refused-then-cancelled`) |
| `-PowerOffDuringPreparation` | Turns the VM off during preparation |
| `-RejectDamagedRecoveryFacts` | First tries recovery with a damaged record, which must be refused |
| `-RecoveryMemoryLimitMiB` | Limits the recovery process alone |
| `-TakeMemoryMB`, `-TakeMemoryAt`, `-ReleaseTakenMemoryAfterSeconds` | Takes memory away in the middle |

`Invoke-CapturePressureAttempt.ps1` fills the working volume during capture. The gate cases `scratch-standard` and
`scratch-minimized` compare `resources.peak_working_storage_bytes`.

#### `--review`

`-Review` stops the run before its handoff. The harness checks that the disk is online and read-only, that a write is
refused and that the listing matches, then runs one printed command: `resumed`, or `rolled-back` with
`-RecoverMode rollback`. `-Tamper` writes to the volume after the stop: both commands must refuse, change nothing and leave
the disk sealed (`review-tampered-both-refused`). It hashes the whole partition, so use `-PartitionMB 8192`. The holds
`review-sealed` and `review-recorded` exist only here.

The round runs `review-commit`, `review-rollback`, `review-tamper-commit`, `review-tamper-rollback`, and resume and rollback
at `review-sealed` and `review-recorded`. **The harness cannot yet:**

- set the disk writable without a write, or keep Explorer open on `V:`;
- turn the VM off at `review-sealed`, or restart the control OS at the stop;
- end a recovery after it sealed the disk again, or after it made the disk writable, and recover once more.

### Large volumes and many files

`Get-LargePayloadCases` in `lab/GateRoundCases.ps1` has the 100 and 500 GiB cases of #86 for the matrix. For 100,000, 500,000
and 2,000,000 files on one prepared VM, run the matrix with `-ScaleMemoryLimitMiB`, `-ScaleTimeoutMinutes` and
`-ScaleTargetFormat`; the result is `<prefix>-scale.json`.

| Switch | What it does |
|---|---|
| `-ScaleFileCounts 2000000 -ScaleModes default,default-resume` | Only those cases. `requested_cases_complete` is their result; `complete` needs the whole series |
| `-ScaleModes recovery-limited-resume,recovery-limited-rollback` | Limits only the recovery |
| `-ScaleLayout wide` | All files in one folder. Use a new prefix |
| `-ScaleGuestRecordsOnScratch`, `-GuestRecordsOnScratch` | Keeps guest records on the scratch disk, for the series or for one attempt |
| `-RecordsDirectory` | Keeps the host's records on another volume |

The verdict's `resources` and `recovery_resources` have each worker's peaks, sampled every two seconds, and
`payload_supply` what stayed in place. `worker-resources.jsonl` and `host-storage.jsonl` have the samples. ReFS can share
blocks among files, so take the host's use from its free space.

### NTFS forms Windows no longer makes

`guest\Use-RawNtfs.ps1` changes the disk itself, offline, just before the run. Use one of the version features at a time, and
not with `-NativeRefsControl` or `-CheckOnly`.

| Feature | What it makes |
|---|---|
| `lfs2` | A log of version 2.0. Add `-RestartForLfs2` if Windows only reads the setting at start (`lfs2-not-produced`) |
| `ntfs30` | `$Volume` says 3.0, with records in the 3.1 form |
| `ntfs30-headers` | Records in the 3.0 form too. `-Ntfs30HeaderLayout packed\|in-place`; `-Ntfs30HeaderFrom 16` leaves the system files |
| `ntfs12-version` | `$Volume` says 1.2 |
| `ntfs12` | A whole NT 4.0 volume, from `-Ntfs12Image`. `-Ntfs12Chkdsk` runs `chkdsk V: /f /x` if Windows leaves it dirty |

A converted run must not have tried to upgrade NTFS (`-but-ntfs-upgrade-attempted`). An outcome such as
`ntfs30-upgraded-by-windows-before-the-run`, `ntfs30-headers-rewritten-by-windows-before-the-run`,
`ntfs30-headers-volume-not-mounted`, `ntfs12-volume-not-mounted`, `ntfs12-volume-did-not-settle` or
`ntfs12-fixture-unhealthy-after-mount` is about the fixture, not the converter. See `raw-feature-diagnostics.json`.

Make the NT 4.0 image for the partition's length (2048 MiB here). `$env:N2R_NTFS12_ATTRDEF = 'nt4'` gives it NT 4.0's own
attribute definitions, with which Windows 11 left the volume dirty.

```powershell
$env:N2R_NTFS12_IMAGE = "$PWD\.lab\ntfs12-2048.img"
$env:N2R_NTFS12_PARTITION_BYTES = 2147483648
cargo test --locked --test it ntfs12::write_the_lab_ntfs12_image -- --ignored
```

### Preformatted NTFS index records

`fixtures/make_ntfs_index_fixtures.py` makes VHDX files with 2, 4 and 8 KiB index records. Run it on Linux with Python 3, a C
compiler, Make, tar, sfdisk and qemu-img, on the
[NTFS-3G 2026.9.28 archive](https://github.com/tuxera/ntfs-3g/releases/tag/2026.9.28):

```sh
python3 lab/fixtures/make_ntfs_index_fixtures.py ntfs-3g_ntfsprogs-2026.9.28.tgz index-fixtures
```

Copy an image and `fixtures.json` to the guest. The helper there mounts a writable copy and fills it:

```powershell
$fixture = .\Prepare-NtfsIndexFixture.ps1 -ImagePath S:\fixtures\ntfs-index-2048.vhdx -CopyPath S:\index-test.vhdx
.\ntfs2refs.exe --drive $fixture.drive --check --scratch-directory S:\runs --target-format standard --target-cluster-bytes 4096
.\lab-volume-manifest.exe capture --root V:\ --output before.jsonl
.\ntfs2refs.exe --drive $fixture.drive --scratch-directory S:\runs --target-format standard --target-cluster-bytes 4096
.\lab-volume-manifest.exe capture --root V:\ --output after.jsonl
.\lab-volume-manifest.exe compare --before before.jsonl --after after.jsonl --report comparison.json
Dismount-DiskImage -ImagePath $fixture.copy_path
```

Windows does not mount the 8 KiB image (error 1392).

### Outcomes and the use test

| Outcome | Meaning |
|---|---|
| `converted` | ReFS, and the listing is identical |
| `converted-but-listing-differs`, `converted-not-compared` | Not a pass |
| `refused-source-unchanged`, `refused-as-expected` | NTFS, listing exactly as before |
| `refused-after-shrinking-the-partition` | A refusal left the partition shorter |
| `converted-but-use-failed` | `-Acceptance` found something: see `acceptance.json` |
| `use-integrity-event`, `use-observation-incomplete` | A late ReFS event, or logs that could not be read |
| `acceptance-detach-failed` | An error or an incomplete observation while the disk was removed |
| `incomplete-evidence` | A success without all its records |

`-Acceptance` runs `guest\Test-ConvertedVolumeUse.ps1`: it reads, writes, renames, links, deletes, fills and frees the volume,
makes a shadow copy, scans it, takes it offline and back five times, and reads the ReFS and storage events.
**`-NativeRefsControl` runs the same test on a volume Windows formatted** (`control-passed`, `control-use-failed`). Use it to
tell a Windows problem from a conversion problem.

Reading the events:

- ReFS events 50, 131 and 134, and any mount with `LastShutdownWasDirty=true`, fail the test. A later clean mount does not clear
  them.
- Event 135 is accepted only for the test drive, with `FailureReason=0xc000000e`, during one remount. Status `0xc0000032` was seen on
  Windows' own volumes too (#462) and still fails.
- Event 131 (#253) could not be reproduced. `-IntegrityRecords` keeps everything for it.

**Removing the disk.** The harness locks and dismounts the volume before it detaches the image. On Windows 11 build 26300 a detach
can take three minutes, also on Windows' own volumes. `-RestartForDetach` (with `-Acceptance` or `-NativeRefsControl`) restarts the
guest instead; choose it before the run. It cannot be combined with `-KeepVolume` or `-IntegrityRecords`.

**When something fails, the evidence stays:** the image, the working files and the records named in `retained_fixture`. Save them
before you restore a checkpoint, and never start a new fixture over a retained `V:`. `cleanup_deferred_for_worker` means that the
converter may still be running. Open live logs with write sharing. `lab\Test-FixtureRetention.ps1` tests this logic without a VM.

**Do not widen the manifest's allow-list to make a comparison pass.**

To test the cleanup of an unpublished shadow, build it with
`cargo test --locked -p n2r-win32 --test unpublished_shadow --no-run`, copy the executable to a disposable VM, set
`N2R_SHADOW_TEST_DIRECTORY` and run it elevated with `--ignored --nocapture`.

## The Windows a VM runs from

`Invoke-RunningWindowsAttempt.ps1` starts the conversion in the VM's Windows, which restarts into its WinRE. Use a disposable NTFS
checkpoint with a working lab sign-in.

```powershell
# One disk
lab\Invoke-RunningWindowsAttempt.ps1 -Name c-single -VmId <vm> -Binary <frozen>\ntfs2refs.exe -Restore -BuiltInCarve -Acceptance -Reattach

# A separate working disk, which -Diagnose needs
lab\Invoke-BootConversionAttempt.ps1 -Name c-work -NoConvert -KeepScratch -ScratchFileSystem NTFS -VmId <vm>
Stop-VM -Id <vm>
lab\Invoke-RunningWindowsAttempt.ps1 -Name c-01 -VmId <vm> -Binary <frozen>\ntfs2refs.exe `
    -ScratchVhdx .lab\hyperv\attempts\c-work\scratch.vhdx -Restore -Acceptance -Reattach
```

The harness makes a 1 GB boot disk of its own beside the working disk. It removes what earlier attempts left on the working volume
(`runs-*`, `ntfs2refs-preparation-cancel-*`, `ntfs2refs-recovery-*`).

| Switch | What it does |
|---|---|
| `-Restore`, `-Checkpoint` | Restores the VM's `N2R-Qualification-NTFS-*` checkpoint first, or the one named |
| `-Reattach` | Gives the VM its disks and media back at the end |
| `-CredentialPath` | The saved credential of another VM |
| `-DataPartitionGB`, `-Listing` | Converts a data partition beside C:. A missing or different listing fails |
| `-Diagnose` | C: must come back as NTFS |
| `-HoldAt <point>` | Cuts the power when the converter is held there. The harness sees that by the screen not changing for two minutes, after `-HoldAfterMinutes` (5) |
| `-HoldAt none`, `-CutAfterMinutes` (40) | Cuts the power after that time, wherever the run is |
| `-AwayMinutes` | How long Windows may be away |
| `-Acceptance` | The use test in the converted Windows, and two more starts |
| `-Hold` | Stops at a prompt in WinRE; type into it with `Send-VmKeys.ps1` |

| Outcome | Meaning |
|---|---|
| `PASSED` | C: is what the run was to leave, healthy, and the converter ended with 0. `-BUT-USE-FAILED` is added when acceptance failed |
| `CUT-RECOVERED-TO-REFS`, `CUT-BACK-TO-NTFS` | The start after the cut finished the conversion, or cancelled it |
| `CUT-NOT-AT-THE-HOLD`, `CUT-BEFORE-THE-RUN-BEGAN`, `RUN-ENDED-BEFORE-THE-CUT` | The cut missed its moment |
| `CUT-RECOVERY-UNCLEAR-C-IS-<fs>`, `C-IS-<fs>`, `C-IS-<fs>-<health>`, `CONVERTER-EXIT-<n>` | Look into it |
| `REFUSED-IN-WINDOWS` | Nothing restarted |
| `no-return` | Windows did not come back in time: see `screen-no-return.png` |
| `harness-error` | The harness failed. `result` has the outcome until then |

### Rehearsing it without a restart: a thin clone

A clone of the Windows disk on a dynamic VHDX has the same file records, indexes and security, without the data of the large files you
name:

```powershell
lab\Invoke-ThinCloneRehearsal.ps1 -Stage build -SkipDataUnder '\n2r-junk' -SkipDataOver 1048576
lab\Invoke-ThinCloneRehearsal.ps1 -Stage diagnose      # as often as it takes
lab\Invoke-ThinCloneRehearsal.ps1 -Stage convert -ContentNotReadUnder '\n2r-junk'  # once it is clean
lab\Invoke-ThinCloneRehearsal.ps1 -Stage remove
```

- `build` reads from a shadow copy and deletes it again. `New-ThinClone.ps1 -PlanOnly` only says what a clone would hold, and
  `-PartitionBytes` sets the length a run would leave. Link tracking (`TrkWks`) is stopped until `remove`.
- `diagnose` passes what the recovery environment is told (`--running-windows-build`, `--plain-wof-files`, `--drop-origin-claims`) and
  `--defender-exclusion add`.
- `convert` works on a differencing child and compares it. Its `working-storage:` lines say what a run needs.

It is a rehearsal, not a qualification: it does not show the recovery environment's drivers and memory, the restart, or the data left
out.

### Two small checks

- `lab\Test-HeldOutput.ps1 -Converter <ntfs2refs.exe>` converts a small volume while nobody reads its output.
- `lab\Find-ShortNameLinks.ps1 -Root <folder>` lists the short-name links a Windows conversion left. `-Remove` removes the links only; it
  has not been run.

## Storage and preservation

Each attempt writes `.lab/hyperv/attempts/<Name>/`. Choose a new name. A full attempt needs 65 GiB free on the host, a fixture 40 GiB.
`-KeepScratch` keeps the scratch disk. For the WinRE restart fixture, `Invoke-Windows11RestartAttempt.ps1 -WorkingDiskDirectory` puts the
working disk on another volume.

Before any cleanup, save the verdict, progress, listings, comparison, binary hashes, recovery output and boot evidence, with hashes.
**Do not delete the reference baseline checkpoint:** the other VMs' disks depend on it. **Ask before deleting `.lab` artifacts.**

## Standalone VHDX checks

Run these elevated in the isolated control OS, with new directories each time. CI runs cases 5 to 8 (`Invoke-VhdxCases.ps1`).

```powershell
.\guest\Test-VhdxConversion.ps1 -Tools S:\build -Records S:\case1 -ImageDirectory S:\input1 -OutputDirectory S:\output1 -Check -Diagnose -CompareListing -Siblings -Refusals
.\guest\Test-VhdxConversion.ps1 -Tools S:\build -Records S:\case2 -ImageDirectory C:\images2 -Allocation fixed -Style MBR -Verify thorough -TargetCluster 65536
.\guest\Test-VhdxConversion.ps1 -Tools S:\build -Records S:\case3 -ImageDirectory S:\images3 -SectorBytes 4096 -BlankTemplate S:\empty4kn.vhdx -TargetCluster 65536
.\guest\Test-VhdxConversion.ps1 -Tools S:\build -Records S:\case4 -ImageDirectory C:\images4 -SparseHostFile -Check -CompareListing
.\guest\Test-VhdxConversion.ps1 -Tools S:\build -Records S:\case5 -ImageDirectory C:\images5 -Style MBR -LogicalDrives -Siblings -Refusals -CompareListing
.\guest\Test-VhdxConversion.ps1 -Tools S:\build -Records S:\case6 -ImageDirectory C:\images6 -Style MBR -LogicalDrives -Siblings -PartitionMiB 2051 -Check -CompareListing
.\guest\Test-VhdxConversion.ps1 -Tools S:\build -Records S:\case7 -ImageDirectory C:\images7 -ListingMismatch -HoldTemporary
.\guest\Test-VhdxConversion.ps1 -Tools S:\build -Records S:\case8 -ImageDirectory C:\images8 -Style MBR -LogicalDrives -Siblings -PartitionMiB 2051 -Attached
```

| Switch | What it does |
|---|---|
| `-BlankTemplate` | A **new, detached, unpartitioned** VHDX of `PartitionMiB + 512` MiB, for a sector size Windows would not make. Also for `-SourceCluster 512` |
| `-FileCount`, `-PayloadMiB` | Many files (needs `Add-VolumeFeatures.ps1` beside it); the size of the dense file |
| `-SparseHostFile` | A sparse input. Use a ReFS host: block cloning must be skipped |
| `-PartitionMiB 2051 -Check` | On an NTFS host, forces the private copy that a shrink needs |
| `-Siblings`, `-LogicalDrives` | Other partitions, which must come out unchanged. `-LogicalDrives` needs `-Style MBR` |
| `-Refusals` | An attached or differencing image, a wrong serial, a missing partition, a path alias, an existing output, and each logical drive |
| `-Attached` | Runs `--drive` on an attached copy instead |
| `-ListingMismatch` | Changes a digest during the job, which must exit 6 and publish nothing |
| `-HoldTemporary` | Keeps a temporary file open. The job must name it in a warning, exit 0 and publish. Needs an NTFS host and whole 64 MiB units |

To stop a job in the middle of a direct export, use `guest\Test-VhdxInterruption.ps1 -Tools S:\build -Source <original.vhdx> -Records
<new-directory> -Partition <number> -Serial <XXXX-XXXX> -Restart`, with `-WindowsBootVolume` for an offline Windows. Choose an aligned
image on NTFS.

## Comparing complete jobs

`Compare-ConversionJobs.ps1` reads saved evidence only:

```powershell
lab\Compare-ConversionJobs.ps1 -Samples samples.json -Report result.json
```

```json
{
  "reference_build": "reference/build.json",
  "candidate_build": "candidate/build.json",
  "scenarios": [{
    "route": "vhdx-ntfs",
    "family": "many-files",
    "name": "grouped",
    "environment": "Win11 x64, NTFS, same storage and memory",
    "workload": "same detached GPT image, partition 2, 4 KiB target",
    "pairs": [{
      "reference": "reference/first",
      "candidate": "candidate/first",
      "quiet": true,
      "matched": true,
      "unattended": true
    }]
  }]
}
```

- Each build JSON has `tree` (Git tree ID), `converter` and `listing` (SHA-256 of each executable), `toolchain` and `profile`
  (`release`).
- `route` is `physical-data` (needs an explicit `physical_disk` verdict), `offline-windows`, `vhdx-ntfs`, `vhdx-refs` or `lab-data`.
  `lab-data` never qualifies a physical disk. `family` is `large-volume` or `many-files`.
- Set the three flags only for an undisturbed pair with the same fixture, hardware and options, and no waiting for a person. Use separate
  scenarios for different workloads. Keep `stdout.log` and `convert.out` of older pairs, which show their options.
- It rejects reused folders, sampled runs, malformed clocks and pairs whose options, geometry or object counts differ. Candidates need a
  successful `timing-job:` record, and both listings must match.

For a copy-based image reference, `Measure-VhdxReferenceJob.ps1` takes `-FixtureRecords`, `-ReferenceTools` and a new `-Records` folder on the
same scratch volume. `lab\Test-ConversionJobComparison.ps1` tests the calculation. The criteria are in
[performance.md](../docs/performance.md#end-to-end-optimization-criteria).

## Building a release

The [release workflow](../.github/CI.md#the-release) builds, signs, qualifies and publishes. `New-Release.ps1` packages a clean checkout
tagged with the version in `Cargo.toml`: the ZIPs with the [archive documents and trial](ReleaseArchiveDocuments.ps1), their checksums and a
source archive. It rejects uncommitted changes and mismatched versions.

```powershell
lab\New-Release.ps1 -AllowUntagged                     # a rehearsal of any commit
lab\New-Release.ps1 -ComparedWith <dir of the lab's build>
```

`-ComparedWith` requires the release's executables to equal the lab's frozen copy, apart from the linker's stamps.

## Build experiments

For measuring only; nothing in CI or a release uses them. Adopt one only if `timing: TOTAL` moves by more than 2% over three runs.

- `cargo build --locked --profile release-max --bin ntfs2refs`: one code generation unit and fat LTO.
- `lab\New-PgoBuild.ps1 -Stage instrument -Output <dir>`: run a training conversion with `<dir>\instrumented` (in a guest, set
  `LLVM_PROFILE_FILE`, such as `C:\n2r-profraw\ntfs2refs-%p-%m.profraw`), copy the `.profraw` files to `<dir>\profraw`, then use
  `-Stage optimize -Output <dir>`. It needs the rustup component `llvm-tools`. `-BuildProfile release-max` combines the two.
- `cargo build --locked --release --features mimalloc --bin ntfs2refs`: another allocator. Try it with `--memory-limit` too: the ledger
  does not see what the allocator keeps.

## The reference VM and the fixtures

`Provision-IsolatedReference.ps1` built the reference VM and `Test-IsolatedReferenceReadiness.ps1` checks it (with `Lab.psm1`,
`IsolatedBaselineGuards.psm1` and `lab.config.json`). `New-ThinnedWindowsFixture.ps1` makes the thinned checkpoints, with
`guest\Thin-WindowsSource.ps1`.

## Earlier stages

Scripts written for a VM or checkpoint that is gone are no longer in the tree. [RETIRED.md](RETIRED.md) names the tag that has them, and a
test fails if a script here names one of those VMs.
