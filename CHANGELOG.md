# Changelog

## 0.1.1

This experimental release fixes what you are told about a data partition on
the Windows disk, such as D: beside C:, before the PC restarts to convert it.
Conversions themselves work as in 0.1.0.
[Compare all changes since 0.1.0](https://github.com/faratech/ntfs2refs/compare/0.1.0...0.1.1).

### Upgrading from 0.1.0

- **Run `ntfs2refs update`** from an administrator console, or download the
  ZIP for your architecture from the
  [0.1.1 release](https://github.com/faratech/ntfs2refs/releases/tag/0.1.1)
  and extract it into a new folder. `ntfs2refs --version` should print
  `ntfs2refs 0.1.1`. Finish or cancel an unfinished job first, and keep its
  working directory and recovery command.
- **Back up and test the restore first.** This software is for evaluation
  only. The
  [operating and recovery guide](https://github.com/faratech/ntfs2refs/blob/0.1.1/docs/cli-workflow.md)
  covers storage requirements, refusals and recovery.

### A data partition beside Windows

- **`--check` reads it** (#598). It used to say that a conversion would refuse
  the partition, although it converts through a restart. It now looks at the
  files as it does on any data drive, and says that a conversion restarts the
  PC.
- **You are told about short names before the restart** (#599). The run used
  to say that it drops them only afterwards, when nobody could answer. It now
  says how many there are before it asks, and takes
  `--short-names refuse|drop`: `refuse` keeps the partition as NTFS.
- **Files the converter does not take stop the run before the restart,** by
  name (#599). They used to stop it only afterwards, in the recovery
  environment.
- **Shadow copies on C: are found before the restart** (#602). Restore points
  on the Windows volume stop the conversion of a partition beside it. That
  used to come up only after the restart.
- The last question names the partition: `Restart now to convert D:? [y/N]`.
- A run that had shrunk the partition to whole 64 MiB units and then stopped
  said that nothing was changed. It now names the shrink.

### Checks

- `--check` on the Windows you are using says that it reads data volumes only
  and points to `--diagnose`. It exits 5 instead of 3, because nothing is
  refused.

### Documentation

- The guide is shorter, split into nine pages, and also on
  [ntfs2refs.com](https://ntfs2refs.com/docs/). The ZIP contains all of them.

## 0.1.0

This experimental prerelease fixes one bug: on a PC whose processors are all
busy, a refused conversion could leave its working disk attached. The source
was put back as NTFS each time. The new version number does not mean that the
software has left evaluation.
[Compare all changes since 0.0.9](https://github.com/faratech/ntfs2refs/compare/0.0.9...0.1.0).

### Upgrading from 0.0.9

- **Run `ntfs2refs update`** from an administrator console, or download the
  ZIP for your architecture from the
  [0.1.0 release](https://github.com/faratech/ntfs2refs/releases/tag/0.1.0)
  and extract it into a new folder. `ntfs2refs --version` should print
  `ntfs2refs 0.1.0`. Finish or cancel an unfinished job first, and keep its
  working directory and recovery command.
- **Back up and test the restore first.** This software is for evaluation
  only. The
  [operating and recovery guide](https://github.com/faratech/ntfs2refs/blob/0.1.0/docs/cli-workflow.md)
  covers storage requirements, refusals and recovery.

### Conversions on a busy PC

- A working disk that is discarded before anything was published is now
  detached and deleted even if something still has it open (#592). Source
  volumes, and working volumes that are kept, need their lock as before.
- A conversion can still be refused while every processor is busy, because
  Windows then keeps a volume open for longer than the converter waits. The
  message now says so. Stop heavy programs and run it again.

## 0.0.9

This experimental prerelease fixes the bugs found in a code review of the
converter: a working disk left attached after a cancelled run, a PC that
could start into an incomplete recovery image, recovery that could stop
after a power cut, and volumes refused for names and files that Windows
itself writes. No case was found in which source data was lost.
[Compare all changes since 0.0.8](https://github.com/faratech/ntfs2refs/compare/0.0.8...0.0.9).

### Upgrading from 0.0.8

- **Run `ntfs2refs update`** from an administrator console, or download the
  ZIP for your architecture from the
  [0.0.9 release](https://github.com/faratech/ntfs2refs/releases/tag/0.0.9)
  and extract it into a new folder. `ntfs2refs --version` should print
  `ntfs2refs 0.0.9`. Finish or cancel an unfinished job first, and keep its
  working directory and recovery command.
- **If a cancelled 0.0.8 run left its working disk attached**, run the
  cancellation command that 0.0.8 printed again, with 0.0.9. It detaches the
  disk.
- **Back up and test the restore first.** This software is for evaluation
  only. The
  [operating and recovery guide](https://github.com/faratech/ntfs2refs/blob/0.0.9/docs/cli-workflow.md)
  covers storage requirements, refusals and recovery.

### Cancelling and cleaning up

- A run ended while its working disk was being observed, or before it was
  formatted, no longer leaves that disk attached (#536, #537). The nightly
  soak had failed on this for four nights.

### Converting the Windows in use (`--drive C`)

- The boot default is changed last, once the recovery image, its files and
  the recovery command are complete. An interruption before that leaves the
  PC starting as it did (#538). If restoring the boot order fails, the
  message says so and gives the commands (#538).
- A run on one disk that is closed or loses power before its restart, even
  while it shrinks C:, no longer leaves its working partition for good.
  Windows returns the space at its next start, and
  `ntfs2refs --give-back-working-storage` does it at once. A new run says
  that the partition is an earlier run's (#578).
- A recovery that was cut off after it had finished the volume, and before
  it had put the boot order back, now finishes on the next start (#539). The
  record that the run has ended is written before that order changes, so
  Windows gives the working space back after such a cut too (#582). It also
  does so where the recovery environment did not find the volume, and
  converted nothing (#585).
- `ntfs2refs --give-back-working-storage --yes` refuses while the PC still
  starts from the working partition, and keeps files that are not the
  run's (#583).
- With `--boot-partition`, a boot order that could not be put back is now
  reported, with the commands, and the recovery image is kept (#584).
- The commands printed when the recovery environment stops before a
  conversion now make the volume writable again. Without that, Windows
  started with its own volume read-only (#586).
- A disk without exactly three partitions that hold a file system is
  refused in Windows, before the restart, and so is a BitLocker-protected
  working volume (#540, #543).
- A C: whose size is not a whole number of MiB is aligned before the restart
  (#541). Recovery no longer depends on the language of Windows (#544).
- The text after staging says that `shutdown /a` stops one restart only and
  prints the commands that undo the preparation (#542). The recovery command
  is printed with its full path, and offers `--rollback` only while rollback
  is possible (#545). A staging folder that was never finished no longer
  refuses the next run (#563, #578).
- With a separate working disk, a power cut just after the finished volume
  went online in WinRE no longer stops recovery (#550).

### Standalone images and data volumes

- An NTFS partition on an MBR disk that also has an extended partition with
  logical drives is converted, as a volume in use (`--drive`) and in a
  standalone image. Every such disk was refused before (#546). An MBR
  partition whose size is not a multiple of 64 MiB can be shrunk and
  converted (#569).
- A VHDX job that stops says that nothing was published and to start again
  from the original, instead of naming recovery commands that it refuses
  (#547). A listing mismatch says that the output was withheld (#548).
- A finished export is published even if another program holds its temporary
  working file (#549). `--recover` removes a Defender exclusion that an
  interrupted VHDX job recorded (#570).

### What is carried over

- File names with the characters U+007F to U+009F, and every stream name
  that NTFS and ReFS both take, are converted (#553, #554). `--check` now
  reports unsupported names and times, by file name.
- Converted as well: a file that `compact /exe` compressed and that has
  another stream, such as `Zone.Identifier` (#555); a compressed folder or an
  encrypted file with an attribute list (#556); a volume whose `$MFT` has
  extension records 12 to 15 (#557); a file that is both compressed and
  sparse (#560); a fragmented file that was compressed once and expanded
  later (#574); a small or empty file marked sparse (#575, #579); and an
  NTFS 1.2 volume with a heavily fragmented `$MFT` (#580).
- The listing comparison reads the owner, mode and device number of WSL
  links and special files, so that losing them would be seen (#558).

### Recovery, updates and memory

- A preparation checkpoint cut short by a power loss no longer blocks a
  resume (#551).
- When an update fails and a file cannot be put back, `ntfs2refs update`
  names it, keeps its earlier copy and gives the command that restores it
  (#552).
- The guide says when a block of formerly unused space that is part old and
  part new stops recovery, and why. The refusal names the block (#561).
- Two indexes that grew with the volume reserve their memory first (#559).

## 0.0.8

This experimental prerelease adds standalone VHDX conversion, protects
the source during diagnosis, strengthens Windows restart and recovery
checks, and ships separate signed builds for x64 and ARM64.
[Compare all changes since 0.0.7](https://github.com/faratech/ntfs2refs/compare/0.0.7...0.0.8).

### Upgrading from 0.0.7

- **Download the ZIP for your architecture** from the
  [0.0.8 release](https://github.com/faratech/ntfs2refs/releases/tag/0.0.8).
  Check its SHA-256 against the companion file. Extract the entire archive
  into a new folder and run `ntfs2refs --version`. It should print
  `ntfs2refs 0.0.8`. Keep the executable, recovery tool and listing tool
  together. Keep any unfinished job's working directory and recovery command.
- **Use 0.0.8 for diagnosis.** The 0.0.7 download could shrink a partition,
  expand Windows Overlay Filter (WOF) files or disable hibernation during
  `--diagnose`. The new command reports required preparation and leaves
  those changes to a conversion. This also applies with `--yes`.
- **Back up and test the restore first.** Use disposable test data.
  This software is for evaluation only. The
  [operating and recovery guide](https://github.com/faratech/ntfs2refs/blob/0.0.8/docs/cli-workflow.md)
  covers storage requirements, refusals and recovery.

### Standalone images

- `ntfs2refs vhdx` converts one partition in a detached fixed or dynamic
  VHDX. The source stays read-only. The output is an independent disk
  image that preserves the guest disk identity, partition identities,
  sector sizes, allocation type and neighboring partitions.
- `--check` inspects a data partition. Use
  `--windows-boot-volume --diagnose` for an offline Windows partition.
  Add `--compare-listing` to check the original against the finished image
  before publication. A mismatch prevents publication.
- The converter can clone blocks on a compatible ReFS host volume, use
  a private copy or stream the required data to a new disk. It checks the
  output read-only and detaches it before publishing. It refuses to
  replace an existing file. If interrupted, start again from the original.
  **Attach only one copy at a time.**

### Windows and data volumes

- The existing `--drive C` route starts inside Windows. It can use one disk
  with approval to create a temporary working partition. The machine
  restarts into WinRE, converts C: offline and boots the same installation.
  `--help`, `--list`, `capabilities` and the guides now distinguish it
  from `--drive D --windows-boot-volume` for a separate offline installation
  and `--restart-media` for a neighboring data partition.
- For `--drive C --diagnose`, provide existing working space and a FAT32
  boot partition. Missing working space, required alignment changes,
  hibernation or WOF preparation are reported with exit code 3 before
  restart. On a ready system the rehearsal still restarts into WinRE.
- Boot checks bind the Windows build, loader and ReFS driver across the
  restart. They check geometry, format and the actual ReFS version before
  applying changes. The qualified boot profile remains Windows 11 build
  26300 with 512-byte logical sectors, Dev Drive and ReFS 3.14 with
  4 KiB clusters.
- The converter handles object IDs on the root directory and supported
  app execution aliases. Storage planning accounts for sparse allocations,
  partial extent moves and the space needed for temporary working files.

### Recovery and cleanup

- WinRE saves and verifies the recovery command independently of console
  output. Returning temporary working space requires matching disk,
  partition and session identities and no pending recovery. Uncertain
  cases preserve working storage for investigation.
- New version 2 bundles for a data partition converted through
  `--restart-media` verify ReFS read-only before handoff. Rollback remains
  available until that handoff. Older journals and bundles follow the
  order they recorded. Approved preparation changes can survive rollback.
- Rollback verifies the frozen NTFS fingerprint even with
  `--minimize-scratch`. It checks omitted free ranges against the
  journal and source allocations and uses the recorded page size when
  the recovery memory budget differs.
- Checks and diagnosis report abandoned working images without detaching
  them. Cleanup verifies ownership and pending recovery state, locks and
  dismounts a live ReFS working volume, and verifies removal. If ownership
  cannot be established, the image stays attached.

### Performance and progress

- Drive conversion reuses verified records, batches bitmap hashing,
  groups adjacent reads and limits open handles. Large indexes, placement
  reports and payload plans can use working storage when RAM is tight.
  The pre-write verification gate, journal ordering and readback remain.
- Console progress shows the current operation, count and rate. Time
  estimates wait for the rate to settle. A paused console no longer
  stalls the conversion. Text logs include a `timing-job:` record for
  the process, including VHDX preparation, verification and publication.
- Earlier development builds converted two million files on a 2 GiB
  guest and resumed an interrupted conversion of the same layout.
  A 100 GiB virtual data volume with a fully allocated 60 GiB file
  also passed conversion and recovery. These are correctness and scale
  results. No percentage speedup over 0.0.7 has been established.
  See the [measurements and comparison criteria](https://github.com/faratech/ntfs2refs/blob/0.0.8/docs/performance.md).

### Installation, verification and remaining limits

- `Try-Ntfs2Refs.ps1` creates a disposable virtual disk, converts it and
  compares the files independently. The
  [result form](https://github.com/faratech/ntfs2refs/issues/new?template=report.yml)
  distinguishes Windows, data, image and recovery cases.
- For subsequent upgrades, `ntfs2refs update --check` checks releases
  including prereleases. `ntfs2refs update` checks the archive checksum,
  architecture, executable names, versions and publisher signatures
  before replacing files. It refuses downgrades and concurrent use.
  The archive reader uses `zip` 9.10.0. Windows bindings use
  `windows-sys` 0.101.0.
- The release workflow signs and tests x64 and ARM64 independently.
  Each ZIP includes `QUALIFICATION.md` and `QUALIFICATION.json` for
  its exact executables. Hosted tests check conversion, recovery,
  cleanup and storage events. The private Hyper-V boot tests are
  separate from signed-package qualification.
- [Outstanding qualification](https://github.com/faratech/ntfs2refs/blob/0.0.8/README.md#remaining-qualification)
  includes physical disks, larger fully allocated test volumes, additional
  Windows and ReFS profiles, a desktop retest, an intermittent ReFS event
  131 and matched performance comparisons.

The [0.0.8 development notes](https://github.com/faratech/ntfs2refs/blob/0.0.8/CHANGELOG.md#008-development-notes)
describe the 10 TB layout, large-directory fixes and progress reporting.

## 0.0.8 development notes

These changes landed after the 0.0.7 tag in
[the progress and Windows conversion work](https://github.com/faratech/ntfs2refs/pull/386).
The observations below describe the builds used at the time.
The published entries for 0.0.7 and earlier follow these notes.

- **A window that holds its output no longer holds the run**: the first
  conversion of a 10 TB Windows volume on its own disk took 21 h 40 min, of
  which 17 h 11 min it stood still. A click in the recovery environment's
  window had selected text, a console holds its output while text is
  selected, the session's relay waited for the window before it read on,
  the converter's two pipes filled, and the converter waited at its next
  line (the work itself took 4 h 28 min). Now nothing the converter or the
  session prints is written by the thread that prints it: one writer thread
  takes it from a bounded queue, and what a window does not take delays
  neither a step of the run, nor what is kept of its output, nor the
  restart at its end. When the window takes output again it says how long
  it was held and how many progress lines it did not show; `status.json`
  carries `output_held_seconds` meanwhile. For the length of a run a click
  in its console window starts no selection (QuickEdit is put back at its
  end).
- **Text progress.** `--progress auto|bar|json|text|none` selects the display.
  The default is `auto`.
- **Live readout**: each long step counts what it does (MFT records, files,
  ranges, bytes) with its rate and time left, in the bar, the console's
  title, and with `--progress text` one whole line every five seconds, as
  chkdsk shows it. The running-Windows route uses text in its recovery
  environment, shows the converter's notes and timing lines as they come
  rather than after it ends, and keeps `status.json` current beside the
  run's records, so a long step is never silent. Every step gives a time
  left: Windows' shrink of the volume, which reports nothing, an estimate
  from the disk's measured speed, said to be one.
- **App execution aliases with object IDs**: a reparse point that Windows
  gave an object ID (Windows Terminal's `wt.exe` alias) no longer stops a
  Windows conversion in its recovery environment; the object ID is kept in
  the run's records like every other.
- **An object ID on the root directory**: a volume whose root has one (a
  shortcut to the drive leaves it; a Windows 11 `C:\` had) converts, as a
  data volume and as a Windows volume; the ID is kept in the run's records
  like a file's. Before, `--check` of such a data volume said the volume
  had changed while it was read, and a Windows conversion stopped in its
  recovery environment.
- **Windows' markers in the recovery environment**: the memory set aside
  for what Windows says of each TxF marker and object ID is what is kept
  (about 2 KiB each, not 512 KiB: 28,199 markers were 14 GB on a machine
  with 8); a refusal names every file that fails, the first twenty by
  record, not the first alone.
- **Shadow copies of the running Windows**: a restore point or a backup's
  shadow copy is found before the restart, not after it. The empty storage
  association Windows keeps once any shadow copy has been made holds
  nothing, and is not refused before the restart.
- **Rehearsed on a copy, without a restart**: `lab\Invoke-ThinCloneRehearsal.ps1`
  runs the converter's Windows route on a copy of the running Windows'
  volume that keeps every structure and none of the large files' data
  (`lab\README.md`). On a 10 TB Windows 11 volume it found, and these are
  fixed:
  - Windows 11's `IMAGELOAD` resource attribute (on `Downloads` and below
    it) was not asked of Windows, so the security of every such file
    differed from what Windows answered;
  - the registry of the files a run creates was held to the bare memory
    budget, with caches in it, and refused after the whole inspection on a
    machine of 8 GB;
  - a diagnosis, or a `--verify thorough` run, of a Windows volume with
    files WOF keeps compressed stopped with "native reparse tag/attribute
    differs from raw source": the second check of each object held it to
    its raw record, the first to WOF's view of it;
  - a Windows volume larger than 128 GiB stopped as the first resume
    checkpoint of its preparation was written ("source and shadow geometry
    exceeds comparison profile"): the checkpoint's record of the volume was
    held to an older size bound that the rest of the run does not have;
  - a Windows that had made a restore point stopped as its new tree was
    made ("system namespace exceeds ordinary root files and empty immediate
    directories"): System Restore keeps caches two folders down in `System
    Volume Information` (`SPP\OnlineMetadataCache`, `SPP\SppGroupCache`).
    What lies below that folder's own folders is now left out of a Windows
    volume as it is of a data volume, with its 8.3 names, and recorded in
    the run's records; before, only a data volume's was;
  - a diagnosis placed the new volume's extents as a `--verify thorough`
    run does, recording each file's whole mapping with every move of it:
    87 GB of proofs and 72 minutes for the volume's fragmented files, more
    than the working storage carved from the volume's own disk. A
    diagnosis of a `--verify fast` run now places them as the conversion
    does, each file's complete mapping compared once when placement ends;
    every other check of the diagnosis is kept;
  - a refusal for memory that what Windows can still commit set now says
    how much of the commit this process holds and how much other programs
    and the system hold; one that `--memory-limit` set says so, where it
    was taken for Windows' commit;
  - a volume whose sparse files or large named streams are built in
    carriers stopped as its metadata was completed with only "The
    parameter is incorrect. (os error 87)": a carrier closed to keep the
    run's open files within its memory was opened again by its file ID,
    and Windows refuses to delete a file through such a handle when the
    carrier is retired. A carrier is now found by its file ID and opened
    by its path, and a failure there names the stream;
  - the comparison of every file's complete mapping when placement ends
    ran on helper threads that each reserved their file's query workspace,
    and stopped the run as out of memory with 474 MB of caches held that
    only the placing thread could give up. The workspaces are now paid
    for on that thread, as spare memory, and a file whose workspace is
    refused is compared there;
  - a Windows volume whose TxF log containers have 8.3 names (Windows
    makes them where short-name creation is on) stopped as its short-name
    links were made ("Windows alias canonical source object is absent from
    the expected tree"): the links were planned for NTFS's own objects,
    which the new tree leaves out. They have none now, and such a refusal
    names the link and its MFT record;
  - the working storage carved from a Windows volume's own disk was sized
    from its file records alone, which holds a volume whose files lie
    close together. Every write into the new file system's image takes the
    1 MiB block around it, and on the 10 TB volume, whose files are spread
    out, the image outgrew it (48 GiB before its capture, 38 GiB carved).
    The run now reads the volume's file layout before the restart (the
    blocks that hold its streams' partial last clusters, what may make way
    for the new file system's metadata, what is written whole) and carves
    up to what that bounds where the volume can spare it, never less than
    before;
  - a clean diagnosis said its temporary shadow could not be removed: the
    working-storage readout still held the image's file, which outlived its
    deletion. The readout now lets go first, as it does when a conversion
    gives the image up after its capture.
  - a Windows volume with many directories stopped as the new volume's
    trust labels were restored ("trust-label graph page budget exhausted"):
    the plan read at most 4,096 pages of the new volume's Object and
    Security Tables, four walks of them, where one with 84,648 directories
    needs more. The bound now follows the volume's directories and
    distinct security descriptors; the pages read are paid for as before;
  - a `--verify fast` conversion of a volume with a hard-linked file
    without the ARCHIVE attribute (a catalog of `WinSxS\Catalogs`, linked
    into `System32\CatRoot`) stopped at its capture: ReFS marks a file
    ARCHIVE when the handle its security was changed through closes,
    unless that handle has set its attributes since, and such files were
    given their attributes only through their names. Every file is given
    them through its own handle last, as a diagnosis already did;
  - a Windows volume with files WOF keeps compressed that the conversion
    makes plain, or with System Volume Information below its folders,
    stopped as its recovery records were written ("dedicated recovery
    transformation facts do not match the live source route"): the records
    took only a data volume to have a conversion ledger. A Windows volume's
    records now carry it too, and its recovery counts what the new tree
    leaves out from it, as a data volume's does;
  - restoring the trust labels of that volume set aside 7.8 GB it could not
    do without, more than a recovery environment of 8 GB has: each byte of
    ReFS's bootstrap read was charged 64 bytes, and each page of the
    Object and Security Tables 64 KiB for as long as the walk ran. The
    bootstrap of the 10 TB volume read 122.8 MB and held 12.8 MB at its
    peak; a byte read is now charged 2, a page what its indexes keep
    (1 KiB), and a changed cluster its two copies when it is kept: about
    300 MB in all. A walk that pays for its pages reads as many as the
    volume's tables hold, past the 65,536 it was held to;
  - The thin clone of the 10 TB Windows 11 volume (383,341 objects,
    286,052 short-name links) now diagnoses clean: every object examined,
    no failures, the source unchanged.
- **The report after a run on its own disk**: the report opens at logon
  from `ProgramData\ntfs2refs\runs`, where the records are kept once the
  working partition is gone; a record too large to keep whole keeps its
  first 4 MiB, and an earlier run's copy is never left in its place. A
  refusal shows its reason on the screen, its native evidence in the
  run's files.

## 0.0.7

- **Working storage on the same disk**: a data volume converts without a
  second disk. File data may stay in the zone ReFS keeps for its metadata,
  working storage is carved from the source's own disk, and placement is
  paged (#380).
- **The running Windows (C:)**: its build reaches the converter in the
  recovery environment, so an updated Windows is no longer refused there.
  Boot profile file stamps compare by build number alone. The boot default
  is kept by its identifier, and a staging that failed before the restart
  is taken away.
- **CompactOS and WOF**: before anything is changed, the running Windows'
  route finds every file WOF keeps compressed, says what they take expanded,
  and with a yes expands them. The files it cannot expand it names, and with
  a yes the conversion makes them plain.
- **Full volumes in use**: a 10 TB Windows volume 95% full gets through
  source preparation. The paged resolver assembles `$Extend` members behind
  an attribute list.
- **Fixed**: `ntfs2refs.exe` did not start in the recovery environment,
  because it imported `cldapi.dll` and `rstrtmgr.dll` statically. They are
  now loaded when first used (#351). `--recheck-everything` compared a
  re-derived projection by the wrong digest and always stopped before
  publication (#352). The free-space check refused every volume with less
  than 4 GiB free (#381).

## 0.0.6

- **Memory**: every phase of a run follows `--memory-limit`; open handles are
  windowed, so two million files convert on a machine with 2 GiB. A run
  short of working storage by its own growth says so at once instead of
  waiting (#347).
- **Progress**: at a console a run shows one line with its step, the time so
  far and the time left (a range at first, one figure once its pace is
  known), covering the whole run. Redirected output keeps the JSON rows.
  `--progress auto|bar|json|none` chooses; auto is the default.
- **Shorter start**: the explanations printed before the question appear only
  with `--explain`; the volume, target, mode, verification and the way back
  to NTFS are always printed.
- **Defender**: `--defender-exclusion add|skip` excludes the converter's own
  process from Microsoft Defender for the length of the run, with consent;
  an exclusion that existed before is never removed.
- **Fewer system calls**: queries per run fell by a fifth and seeks to none
  on the full Windows volume; the run's wall time is unchanged within the
  lab's spread (`docs/performance.md`).
- **Fixed**: a conversion of a volume with EFS-encrypted (or deduplicated)
  files stopped at finalization, unable to reopen its recovery journal,
  leaving the volume offline until `--recover` (#348). Conversion scratch is
  protected from inherited parent permissions.

## 0.0.5

- Fixed journal preparation for `--minimize-scratch` when a record stores
  digests of unused NTFS space. The lab exercises conversion, resume, and
  rollback with that option.
- Fixed conversion failures when an NTFS alternate data stream uses a ReFS
  carrier and its tail would have joined a parallel write. A failed batch
  identifies the object and stream that failed.
- A handled preparation failure detaches its working shadow after the
  original NTFS volume has been restored and guarded cancellation has closed.
- Both `--verify fast` and `--verify thorough` verify the converted volume
  before recording handoff, so rollback remains available during verification.
- With approval, cloud and ProjFS placeholders can become ordinary files.
  The converter tries to bring missing data onto the volume before the freeze.
  Leaving unavailable placeholders out requires separate approval. The
  ProjFS cases were exercised on Windows Server 2025 (#318, #321).
- The evaluation release workflow requires native conversion and recovery
  evidence for the exact signed executables before packaging or publication.

## 0.0.4

What changed since 0.0.3:

- **Faster**: the full Windows volume (143,580 objects, 22.9 GB) converts in
  440 s, the median of three clean runs (was 525 s). Source inspection reads
  ahead on read lanes and does not decode what it has just written; the
  expected tree is projected on several threads; under `--verify fast` the
  payload verification and the journal's preparation do not read again what
  another step of the run already checks. `--verify thorough` keeps every
  check (#269).
- **Memory**: four places that held memory without reserving it now reserve
  it, up to some 530 MiB on the full volume (#265, #266, #267, #268). A volume
  of 500,000 files converts on a machine with 8 GB while another process takes
  3 GB (#129).
- **Fixes**: a finished recovery detaches the run's working volume (#182); a
  bare "Failed" from Windows' partition shrink is tried once more after the
  source is checked again (#254); aligned buffers for the object-ID and TxF
  queries (#238); a paged write policy gives way when memory is short (#239);
  both names of a case collision are named on every path (#103).

## 0.0.2

What changed since 0.0.1:

### What it converts

- **The Windows the machine runs from (C:), with one command and a
  restart**: `ntfs2refs --drive C --scratch-directory E:\runs --boot-partition
  B`. In Windows the run only checks C: and changes nothing on it. It puts the
  converter inside the machine's own recovery environment and restarts. It
  converts C: there and starts Windows again, on ReFS. `E:` holds the working
  files: twice what C: holds, plus the reserve the run keeps. `B:` is a FAT32
  partition of 100 MB or more. Both must be on a disk other than Windows', for
  example one USB drive. Without `--boot-partition`, the one FAT32 partition
  on the working directory's disk is used. If power is lost or the machine is
  reset during the conversion, the next start goes back into the recovery
  environment, which recovers from the run's journal. A recovery that cannot
  finish stops at a prompt rather than start a Windows that may be half
  converted. Windows' own boot files and boot store are not changed. Shown on
  Windows 11 build 26300; not yet on Windows Server (#115, #186).
- **A volume that shares an MBR disk with other partitions**: the disk's
  other partitions go offline for the length of the run. An installed Windows
  on such a disk is still refused (#168).
- **A directory's case-sensitive mark is carried over on Windows Server
  2025**: for a data volume converted there, every directory of the new
  volume is made with the mark its source directory has, and the mark is
  read back and verified. Everywhere else the mark is still not set, and the
  run and `--check` now say why: on Windows 11 build 26300 Windows itself
  stops with a bugcheck when a ReFS volume holding such a directory is taken
  offline. A volume whose root directory is itself marked converts without
  any mark, as before. Two names that differ only by case are still refused
  (#103, #120).

### Verification and ways back

- **`--verify fast|thorough`** names the verification a conversion makes.
  `fast`, the default, proves data that stays in place by its extents.
  `thorough` reads every byte, as `--verify-full-content` did; that spelling
  still works (#148).
- **`--verify thorough` converts again**. On the default route it stopped
  before publication on every volume, with the NTFS volume given back: the
  payload supply accepted only the fast verification, as it had since the
  earlier spelling `--verify-full-content` (#212).
- **With `--verify fast` a rollback stays open until the converted volume has
  passed its verification.** Every new sector is written and read back, the
  disk is sealed again, the converted volume is mounted read-only and
  verified, and only then is the conversion committed and the volume put
  online. If the verification does not pass, nothing is committed and
  nothing is rolled back: the run gives both commands, to verify again and
  finish, or to put NTFS back. A rollback that follows checks the restored
  NTFS volume against the fingerprint taken before the conversion. With
  `--verify thorough` the conversion commits as before, once every new
  sector is written and read back (#148, #110).
- **A fast run checks each thing once**: where two checks prove the same
  thing, it makes one. A moved extent is held to the mapping of the range it
  moved, with each file's complete mapping compared once when placement
  ends. A changed range is held to its old contents before the apply and
  read back after it is written, and not read again just before. The
  journal's stored contents are compared with their digests as they are
  read back. Windows no longer reads again the contents of a plain stream
  (uncompressed, not sparse, all of it on disk): it confirms where the
  stream lies and that its data is written to its end, and every other
  comparison of what Windows shows with the converter's own reading of the
  volume stays. The new volume is not read back a second time before it is
  captured, and a converted Windows volume's short-name links are probed
  once. A fast run's preparation that was cut off is cancelled and started
  again, not resumed. `--verify thorough` and `--recheck-everything` make
  every check (#140).
- **The Windows the machine runs from is converted with the verification
  asked for**: `--verify thorough`, `--recheck-everything` and
  `--memory-limit` reach the converter in the recovery environment, and
  options that do not apply there are refused before the restart.
- **`--review`**, for a data volume on a disk of its own: the conversion stops
  before the handoff, with the new ReFS volume mounted read-only. Look at it,
  then commit with `--recover`, or give the NTFS volume back with
  `--recover --rollback`. A write made during the review refuses both (#110).
- **A rollback gives the drive letter back** where Windows does not mount
  volumes by itself (#174).
- **A finished recovery or cancellation detaches the run's working volume**
  (`shadow.vhdx`), so that the run folder can be deleted. In the recovery
  environment it is tried again once the recovery has ended. If it is still
  refused, the report says how to detach it by hand (#175, #182).
- **A run cut off before it started writing** gets the NTFS volume back from
  the `--recover` command it printed. There is nothing to resume (#177).
- **A run cut off while it wrote its preparation state** can be given back:
  the recovery takes what was last made durable of its two copies, and
  refuses any other disagreement as before (#200).
- **A run cut off in its first seconds** no longer leaves its working volume
  attached: one that stops on an error detaches it, and the next run or
  `--list` detaches what a killed run left, never one still running (#201).
- **In the recovery environment**, a rollback finds the source's fingerprint
  wherever the working volume is mounted now, and a marker torn there is
  settled although every disk comes up offline and read-only (#148).
- **A recovery that finds the conversion already online** detaches the
  run's working volume, as every other completed recovery does (#216).
- **Cancelling a preparation that had already published its records** says
  which command puts NTFS back now, instead of only the one that finishes.
- **The recovery the running Windows starts by itself** keeps to the memory
  limit the conversion was given, and is made once more without it if it
  does not finish under it.

### Speed and memory

- **Several threads where one did the work**: observing the source's objects,
  building the new volume's metadata, hard links and short-name links,
  reading the converted files back, and hashing the working files before the
  first write. Every check is the same. Where order matters, results are taken
  in the order one thread would have taken them. Helpers are as many as the
  processors and the memory budget allow (#140).
- **Less repeated work**: a working file is hashed once per check, not once
  for each record store that holds it. Extent placement costs less per move.
  Waits for a volume to appear look again sooner (#140).
- **BLAKE3 for bulk hashing**: working files, the recovery journal and the
  capture's file are hashed with BLAKE3 on several threads, where SHA-256
  ran at about 250 MB/s on a processor without SHA instructions. Every
  check is the same. A run started by an earlier build is still recovered
  with its SHA-256 digests; a run of this build cannot be recovered by an
  earlier build (#140).
- **Memory follows the volume, not the budget**. The sorts, the MFT
  bootstrap, placement and the recovery audit reserve what the volume needs.
  Caches are given back before a run goes beyond its budget (#129).
- **A recovery makes each identical check once** while it holds what it
  checks: the journal and the working files are hashed once, each changed
  range is read back once, ranges already on the side being restored are
  not written again, and every pass over the changed ranges reads ahead as
  the apply does. For a run made with `--verify fast` it also writes without
  reading each range first and probes short-name links once. The journal is
  scanned in order through one buffer. A recovery of the full Windows volume
  read the changed ranges four times and scanned its 13 GB journal two to
  three times, one row at a time (#140).
- **Less work in the conversion**: a row of the source's file store is
  decoded once and lent where it was decoded at every pass; the expected
  tree is built in one pass; the payload supply's and the metadata passes'
  read-only questions to Windows are asked on several threads; the capture
  decodes a route once for its neighbours, writes the new bytes in runs and
  reads the source and the new volume ahead; the waits for the working
  volume back off. Every check is the same (#140).

### What it says

- **The `memory:` line** says what the run set aside at its start, its peak
  and how much of that was caches, and what the process itself took (#167).
- **Windows' drive optimization**: a conversion or recovery that sees it
  running says what it is and how to turn its task off for a conversion
  (#132).

## 0.0.1

The first release. The builds before it, 0.0.1-alpha to 0.3.0-beta.1, were
pre-releases; what changed since the last of them:

### What it converts

- **A data partition on the disk of the running Windows**, through a restart:
  `--restart-media <Windows installation media>`. The run prepares in Windows,
  restarts into a minimal Windows made from the media, converts there and
  returns. Until the conversion itself has started it can be cancelled, and
  cancels itself if it cannot go on, with the volume given back as the NTFS
  it was (#109). Shown on Windows Server 2025; see the guide for what it
  needs and what the lab has not shown.
- **MBR disks**: a volume that is the one partition of an MBR disk converts,
  and the working directory may be on any MBR disk. A volume that shares an
  MBR disk with other partitions is refused with what to do (#108).
- **What the Windows Subsystem for Linux leaves on a volume**: owner and mode
  on files and directories, and its symbolic links, sockets, FIFOs and device
  files (#104).
- **Names Win32 does not take and the file systems hold**: `con`, `aux.c`,
  `nul`, a trailing dot or space, a name of dots only. A name that is refused
  is named, with why.
- `--list` says of an optical drive or a mounted disc image what it is,
  instead of printing "Incorrect function (os error 1)" for it, and names a
  volume whose query fails by its drive letter (#147).
- A machine turned off while a run prepares: the cancellation afterwards
  gives the volume back and names the working files left (#112).
- A converted Windows meets Windows' own tools: its recovery environment
  starts, and Windows Setup repairs it in place from the installation media
  of its build (#113).

### Memory

- **A run fits itself to the memory there is.** Without `--memory-limit` it
  is no longer refused, and no longer stops, because a volume needs more
  than its share of the free memory: it goes on with the page file, is
  slower, and says so. `--check`'s figure is advice.
- **What a run holds only to go faster follows the machine while it runs**:
  it uses memory that becomes free and gives its caches back when another
  program needs the memory. 100,000 files converted as fast with 5 GB taken
  away half way as without.
- **A Windows volume converts on a machine with 4 GB of RAM** (143,552
  files and directories; converted and started in the lab), where it stopped
  with 1.8 GB for the run (#129, #158).
- `--memory-limit <MiB>` is a ceiling: a run given one keeps to it, and a
  limit below what the volume needs is refused before anything is built
  (#159).
- A run's memory follows the volume instead of fixed reservations: a volume
  of 500,000 files converts with 13 GB free, where it was refused with
  15.6 GiB free (#157, #160, #162, #164).

### Speed

- A full Windows volume converts faster than with 0.3.0-beta.1: parallel
  metadata passes where memory is spare, digests computed off the writing
  thread, records parsed as text, stream tails read in parallel (#141, #142,
  #143, #145, #152). `docs/performance.md` has the figures.

### Removed

- The routes and commands of earlier designs that `--help` did not list:
  `--whole-image-verification`, `--experimental-thin-shadow`,
  `--experimental-thin-backing-bytes`, `--experimental-allocation-bounded`,
  and the subcommands `inspect`, `plan`, `verify`, `diff`, `compare-retained`,
  `convert`, `resume`, `rollback`, `finalize`, `complete-label`,
  `operation-state` and `cancel`. `capabilities` is the one subcommand left.
  The executable is about a sixth smaller (25.8 MB for 31.2 MB). The tag `archive/hidden-routes`
  keeps the removed code. `--recover` and `--recover --rollback` are
  unchanged.

### For those who build it

- The checks and gates are two local commands, `lab\Invoke-Checks.ps1` and
  `lab\Invoke-GateRound.ps1`; the unit tests run in seconds (#153).
- The gate round has a case with middling memory: 100,000 files held to
  1,240 MiB, with a time bound (#164).
- The gate round has cases for MBR disks, WSL files, awkward names, a
  machine turned off while a run prepares, and memory taken away from a run;
  lab VMs fit the host's free memory and wait for it (#165).

## 0.3.0-beta.1 (2026-11-15)

- `--check`: reads a volume while it stays online and says every refusal a
  conversion would give, and what a conversion takes in working storage,
  memory and time. A conversion runs the same check before it changes
  anything (#119, #121).
- A data volume on a disk it shares with other partitions converts (#126).
- `--short-names drop` converts a data volume that has 8.3 short names (#133).
- `--compare-listing`: a run lists the volume before and after and compares
  the two (#122).
- Windows Server 2025 and standard ReFS as a target (#119).
- A directory's case-sensitive mark no longer refuses a volume when no two
  names in it differ only by case; the mark is not carried over (#121).
- Backup software's shadow-copy provider refuses a volume only if it holds
  something (#134).
- A disk that goes offline is given time to lose its volumes before it comes
  online again; a cancelled run says what it left behind (#128, #130).

## 0.2.0-beta.1 (2026-11-13)

- A used data volume converts; refusals say what to do; feature and recovery
  matrices (#93).
- A run that is cut off while it prepares can be cancelled with
  `--recover ... --rollback` (#97).

## 0.0.1-alpha (2026-11-11)

- A Windows boot volume converted in place from another Windows installation
  and started from ReFS in the lab (#27).
