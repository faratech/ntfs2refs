# Changelog

What changed for someone who runs the converter. The measurements behind each
entry are in the pull request named beside it and in `docs/performance.md`.

## 0.0.6

- **Memory**: every phase of a run follows `--memory-limit`; open handles are
  windowed, so two million files convert on a machine with 2 GiB. A run
  short of working storage by its own growth says so at once instead of
  waiting (#347).
- **Progress**: at a console a run shows one line with its step, the time so
  far and the time left (a range at first, one figure once its pace is
  known), covering the whole run. Redirected output keeps the JSON rows.
  `--progress auto|bar|json|text|none` chooses; auto is the default.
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
  shadow copy is found before the restart, not after it.
- **The report after a run on its own disk**: the report opens at logon
  from `ProgramData\ntfs2refs\runs`, where the records are kept once the
  working partition is gone; a record too large to keep whole keeps its
  first 4 MiB, and an earlier run's copy is never left in its place. A
  refusal shows its reason on the screen, its native evidence in the
  run's files.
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
