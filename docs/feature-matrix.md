# What a conversion does with each NTFS feature

One row per feature of a volume, with what the default route does with it and
the lab case that shows it. A lab case is an attempt of
`lab\Invoke-DataVolumeAttempt.ps1` (its `-Content` or `-Features` name is the
last word of the case), `lab\Invoke-BootConversionAttempt.ps1` or
`lab\Invoke-RunningWindowsAttempt.ps1`. The
preformatted index-record fixtures use `lab/guest/Prepare-NtfsIndexFixture.ps1`.
`lab/README.md` describes the fixture and harness procedures. "Identical" means that the listing of the volume before and
after the conversion is the same under `lab-volume-manifest compare`, which
reads every file and stream in full.

`tests/it/feature_matrix.rs` keeps the remedies quoted here equal to what the
converter prints.

## Windows conversion routes

Choose the target by its role. A Windows installation and a data partition
on its disk have different boot and recovery requirements.

| Target | How conversion runs | Evidence |
|---|---|---|
| [The Windows installation in use](guide-windows.md#the-windows-this-machine-runs) | Start `--drive C` in Windows. WinRE applies the changes after restart. With enough space, the converter can create a temporary working partition on the Windows disk with approval. | Windows 11 build 26300 returned with a healthy ReFS C: drive in the single-disk case `runc-convert3`. SFC and DISM passed. |
| [An offline Windows installation](guide-windows.md#from-a-second-windows-installation) | Start a second Windows installation and select the target with `--windows-boot-volume`. | In `pp0441` the original installation reached the desktop with only disk 0 attached, Secure Boot on and valid Microsoft signatures. A later guest-session timeout is tracked separately in [#408](https://github.com/faratech/ntfs2refs/issues/408). |
| [Data beside Windows](guide-windows.md#a-partition-on-the-windows-disk) | Select the data partition. The default uses WinRE. The `--restart-media` option selects a minimal Windows built from installation media. | The installation-media route passed on Windows Server 2025 and Windows 11 Pro build 26300.9457. These results cover the data partition only. |

Both boot-volume routes require a matching Windows profile, 512-byte
logical sectors, a Dev Drive and ReFS 3.14 with 4 KiB clusters. Run
`ntfs2refs capabilities` to see the profiles in the executable.

## Carried over

| Feature | Lab case |
|---|---|
| Files of every size around the resident, cluster and megabyte boundaries; nested and empty directories; names outside ASCII; a 200-character name | `mixed` (every data-volume case that is not `minimal`) |
| Named data streams on files, small and larger than the file. Every stream name both file systems take is carried over, among them the ones Windows writes with a control character (`\u0005SummaryInformation`), with `<`, `>`, `|`, `?`, `*` or a quotation mark, and with a space or a dot at the end; tests cover these names, and their lab result is pending | `mixed` |
| Named data streams on directories, as the same directory's named streams on ReFS: one of 31 bytes, and one of 1,115,200 bytes that ends inside a cluster. Converted with identical listings and passed acceptance alone (`ds3-dirstream-minimal`) and with a lived-in volume (`ds3-dirstream-lived-in`), each with `-Check -Acceptance`. One on the root directory, on a reparse-point directory, or one that is encrypted, compressed or sparse is still refused, by name | `dirstream` |
| Hard links, in one directory and across two | `mixed` |
| Sparse files, up to 70,000 separately allocated islands | `mixed`, `many` |
| Small files and small named streams marked sparse, whose data NTFS keeps in the MFT record, as small sparse ones. Tests cover them; the lab result is pending | `compressed-sparse` |
| Files that are NTFS-compressed and marked sparse, as sparse files without compression: each compression unit that holds no cluster stays a hole. Tests cover them; the lab result is pending | `compressed-sparse` |
| Fragmented files that were compressed or marked sparse once and are not any more, or the other way round, as what they are now. NTFS changes the marks at the start of the file's data only and leaves the others, which an inspection used to stop at. Tests cover every order; the lab result is pending | `compressed-sparse` |
| A compressed folder whose attributes NTFS keeps in several MFT records, for example because it has several named streams. A test covers it; the lab result is pending | `compressed-folder-list` |
| A fully allocated 60 GiB file and a 60 GiB sparse file with two allocated ranges on the same 100 GiB virtual volume. Both the initial conversion and a separate recovery after interruption during source writes matched all 80 objects and passed the use test. | `wrbench6dense`, `dv27largeresume` ([allocation and memory](performance.md#data-volume-size-and-allocation)) |
| Two million generated files in 2,000 directories on a 2 GiB Windows guest. Ordinary conversion and separate-process resume after the apply seal returned healthy ReFS 3.14 with 4 KiB clusters. Both passed exact comparisons of all 2,002,026 objects. | `dvq25two`, `dv27twocut` ([memory measurements](performance.md#memory-use-with-millions-of-files)) |
| 500,000 files in one directory on a 2 GiB Windows guest. Rollback after interruption during source writes verified the frozen NTFS fingerprint and matched all 500,006 objects exactly. This also passed with a 320 MiB limit on recovery. | `dv29widerollback`, `dv29widecapped` ([memory measurements](performance.md#memory-use-with-millions-of-files)) |
| Two million generated files on a 22 GiB Windows guest. Recovery after the apply seal returned healthy ReFS 3.14 with 4 KiB clusters. All 2,002,026 objects compared identically. | `scale-compact-constructor-1128-1836-2m-resume` ([memory measurements](performance.md#memory-use-with-millions-of-files)) |
| Fragmented files | `mixed` |
| Read-only, hidden and system attributes; creation and write times of any age | `mixed` |
| Explicit and deny access entries, a protected directory, another owner, an audit entry | `security` |
| Extended attributes, up to 30,000 bytes | `ea` |
| Junctions and symbolic links: to a file, to a directory, relative, dangling | `links` |
| What the Windows Subsystem for Linux leaves on a volume: owner and mode in extended attributes on files and directories, and its own kinds of file (symbolic link, socket, FIFO, character and block device) with their reparse tags. The listing before and after holds the owner, mode and device number of those special files to each other as well (the lab result with that comparison is pending). ReFS as Windows formats it takes them too (`wsl-control`) | `wsl` |
| Names that Win32's path syntax does not take and both file systems hold: `con`, `aux.txt`, a directory `nul`, a trailing dot, a trailing space, a name of dots only; and names in Chinese, Japanese, Korean, Arabic and Hebrew, with a right-to-left override, surrogate pairs, combining marks, a zero-width joiner, and 255 Cyrillic letters. DEL and the C1 control characters (U+007F to U+009F) are ordinary characters in a name to both file systems and are carried over; a test covers them, and the lab result for U+0081 is pending | `names` |
| A path of more than 260 characters | `longpath` |
| A file under 40 nested directories | `deep` |
| A directory of 20,000 entries | `bigdir` |
| Program files copied with the security Windows gave them | `copy` |
| All of these on one volume, to 4 KiB and to 64 KiB ReFS clusters, from 512-byte NTFS clusters, as an administrator, and interrupted and then resumed or rolled back | `lived-in` and its variants |
| Experimental `--minimize-scratch` on an 8 GiB mixed data volume. Conversion and resume gave identical listings. Rollback gave an exact NTFS listing. Sampled peak working storage was 189.4 MiB without the option and 182.0 MiB with it in the paired gate. | `scratch-standard`, `scratch-minimized`, `scratch-minimized-resume`, `scratch-minimized-rollback` |
| Every NTFS cluster size from 512 bytes to 2 MiB; 4Kn disks | the geometry cases (`512-to-4k`, `4kn-4k`, ...) |
| 4096-byte NTFS file records created with `format /L` on a 512-byte-sector disk, to both ReFS cluster sizes | `large-records-to-4k` and `large-records-to-64k` require measured record sizes and matching independent listings. Signed-candidate results are pending. |
| A preformatted NTFS data volume with 2 KiB index records, 512-byte sectors, 4 KiB clusters and 1 KiB file records. Windows Server 2025 build 26100 (SKU 79) converted it to standard ReFS 3.14 with 4 KiB clusters. All 1,029 objects compared identically. The converted volume mounted read-only after a guest restart. | `index184-2k`, with `index184-4k` as the control. [Native verdicts](https://github.com/faratech/ntfs2refs/issues/184#issuecomment-7142377380) |
| A volume that is the one partition of an MBR disk, and a working directory on an MBR disk; both together, interrupted half way through the writes and resumed; a volume that shares its MBR disk with another NTFS volume, which goes offline with it | `mbr-src`, `mbr-work`, `mbr-apply-mid-resume`, `mbr-beside` |
| A primary partition of an MBR disk that also holds an extended partition with two logical drives and a second primary one: through `--drive`, and as a standalone VHDX through the direct export and a private copy | `Test-VhdxConversion.ps1` cases 5, 6 and 8, on the hosted runners |
| A volume that shares its GPT disk with other partitions: an EFI system partition, an NTFS volume, a write-protected NTFS volume and a partition of another operating system. The volume converts; the NTFS volume beside it lists exactly as before, and the bytes of the other three are the same. Also to 64 KiB clusters, as an administrator, with a partition that is shrunk first, interrupted and then resumed or rolled back, and on Windows Server 2025 to standard ReFS | `shared` and its variants (`-Siblings`) |
| A Windows boot volume with its short names, 25 nested directories and 320 object IDs | `used-windows-fixture40` (boot harness, `-ShapeSource Add-UsedWindowsObjects.ps1`) |
| The converted Windows afterwards: used and serviced (`sfc`, DISM, a feature), its recovery environment started, and repaired in place by Windows Setup from the installation media of its build | `rc3-use-1013` (boot harness, `-Acceptance`, then `setup.exe /Auto Upgrade`) |
| On Windows Server 2025 (build 26100), to standard ReFS: the `mixed` set from 512-byte and 4 KiB clusters and on a 4Kn disk, to 4 KiB and 64 KiB ReFS clusters, as an administrator, unattended, and interrupted and then resumed or rolled back; a `lived-in` volume, then used. The `mixed` set there to a Dev Drive as well | the `s6-std-*` cases (`-TargetFormat standard`) and `s6-devdrive`, on the VM that `lab\New-ServerLabVm.ps1` makes |

## Carried over with a stated difference

| Feature | Difference | The run says | Lab case |
|---|---|---|---|
| Object IDs of files and directories, the root directory's too (Windows gives one to the target of a shortcut) | The converter matches each ID with the NTFS index and keeps it in the run's records. The converted volume omits those IDs | "N file(s) and directories have an object ID ... not carried over" | `objectids`, `manyobjectids` (3,050 of them) |
| NTFS (LZNT1) compression | The data is stored uncompressed; the listing accepts the missing flag. A file that is marked sparse as well stays sparse | "NTFS-compressed streams ... are decoded into ordinary ReFS data" | `mixed` on clusters up to 4 KiB |
| The change journal | The converted volume starts a new one | nothing | `usn` |
| Disk quotas (quota management, limits, entries for users) | Both NTFS quota indexes are read in full and every entry is kept in the run's records. The converted volume starts without the NTFS quota limits. The independent listing covers file and directory fidelity | "Disk quotas are set on this volume ... not carried over", before the prompt | Windows 11 build 26300, `rof-quota`. Preflight recorded four entries, the listing matched, and native use passed on ReFS 3.14. Development converter SHA-256 `370073b109b1a2d911370d6f5864dcd7f79f6206897fdfd251ee55980a17001d` |
| Converted to plain, once its list is agreed: the TEMPORARY or OFFLINE attribute of a file or directory without a reparse point | The attribute is cleared; contents and every other attribute stay. Each object is kept in the run's records (`plain-conversions.json`) | "Converted to plain: N object(s) ..." and its own question before the prompt; `--check` exits 7 | Windows 11 build 26300, `pl2-temporary` and `pl2-offline` matched their independent listings on ReFS 3.14. `pl2-temporary-noaccept` declined conversion with an exact NTFS listing. Development converter SHA-256 `bf666dc607083b49ca94d7572c815e65069d73529ac2be894bed8fdeeb1aaae2` |
| Converted to plain, once its list is agreed: a file `compact /exe` or CompactOS keeps compressed with WOF (XPRESS4K, XPRESS8K, XPRESS16K, LZX) | Its bytes are copied through WOF on the frozen volume and the new file is made from the copy, uncompressed; WofCompressedData and the reparse point are not carried over. Its other named streams (a download's `Zone.Identifier`) are; the lab result for one is pending. Refused, with the numbers, where the volume would not have room | "Converted to plain: N object(s) ...", with the extra space, and its own question before the prompt | Windows 11 `rfacts-wof-015451` development cases passed resume and rollback for all four algorithms |
| Converted to plain, once its list is agreed: a cloud placeholder (OneDrive and other Cloud Files API providers), fully present, partly present, not present or pinned, and a folder of them | What is not on the device is downloaded from its provider before the freeze (a change that is not undone); the frozen volume has to hold every byte. The new file is made from a copy read through the Cloud Files filter, without the reparse point and the pin, recall, OFFLINE and sparse marks. The folder stops syncing: the provider does not run on ReFS | "Cloud placeholders: ... wholly on this device, ... partly and ... not at all", the bytes to download, and a warning that the folders stop syncing | Windows 11 `completion-payload-043148-cloud-resume` passed for eight Cloud Files objects on the development build |
| Left out, once agreed apart from the list: cloud placeholders that cannot be brought onto the device (provider stopped, or a folder not listed in full), and everything below a folder left out | Each omitted object has a `cloud_left_out` row. Verification checks the source counts less exactly those objects, streams and bytes. Retrieving omitted content depends on the provider | Their list and its own question (`--leave-out-cloud <sha256>` unattended) | Windows 11 `completion-payload-043148-cloud-omission-resume` passed with two exact omissions on the development build |
| Converted to plain, once its list is agreed: a ProjFS placeholder (Projected File System), hydrated or not, a folder of them, and the virtualization root, whose marker is its reparse point | What is not on the volume is read through its provider (which has to be running) before the freeze, as a cloud placeholder's is downloaded; the new file is made from a copy read through the ProjFS filter, without the reparse point and its marks, and a folder loses its point. The projection ends: the provider does not run on ReFS | The placeholders in the list, and the bytes to bring onto the volume | `projfs-plain` on Windows Server 2025, standard ReFS 3.14, 4 KiB clusters |
| Left out, once agreed apart from the list: ProjFS placeholders that cannot be brought onto the volume (provider stopped) | Each omitted object has a `projfs_left_out` row. Retrieval of its content depends on the provider | Their list and its own question (`--leave-out-cloud <sha256>` unattended) | `projfs-down-leave-out` on Windows Server 2025, standard ReFS 3.14, 4 KiB clusters |
| Converted to plain, once its list is agreed and where the run's account holds the key: an EFS-encrypted file, or a directory marked encrypted | The file is read decrypted and made plain; its $EFS attribute and the encrypted mark are not carried over. Anyone its permissions allow can read it afterwards | the "Converted to plain" section, with its warnings (readable by permissions, plain text in the working storage until the run ends, BitLocker recommended) | Windows 11 `completion-efs-v4-042626` development cases passed protected-scratch resume and rollback. SYSTEM without the key was refused with its source listing unchanged |
| Converted to plain, once its list is agreed and where this Windows has the Data Deduplication filter (Windows Server): a file Data Deduplication has optimized | Read through the filter into a plain copy with the reparse point removed. With the filter unavailable, the run refuses the file by name | the "Converted to plain" section and its own question | Native Server cases `dedup`, `dedup-report-resume` and `dedup-report-rollback` are defined for the signed candidate. Results are pending |
| On a data volume, what `System Volume Information` holds below its own folders (a chkdsk log; Data Deduplication's chunk store, once every deduplicated file is made plain) | Each omitted object is recorded in `plain-conversions.json` as `system_volume_information_not_carried`. Stream records contain their lengths and any SHA-256 that inspection obtained. The folder, its own files and its immediate child folders are preserved. A chunk store still needed by deduplicated files is refused by name | a note of the check, with their number and bytes | `svi-deep`; `dedup` on ntfs2refs-server2025 |
| A partition whose length is not a multiple of 64 MiB | The NTFS driver shrinks it to one first, by less than 64 MiB; not undone if the run stops | the sizes, before the prompt | `odd-size`; on an MBR disk with a partition beside it `mbr-odd-size`, whose result is pending |
| 8.3 short names on a Windows boot volume | Each becomes a link beside its long name | the boot profile line | the Windows fixtures |
| The 8.3 short names of a data volume (the default, or `--short-names drop`) | Not carried over: `--check` and the lines before the question say how many and where they are listed, every object is created under its long name, and each short name is kept in the run's records. On nested directories, a hard-linked file, a file with a named stream and names outside ASCII; the listing is compared with the comparison made for such a run, which counts a short name that is gone and lets nothing else through | "N file(s) and directories have an 8.3 short name ... not carried over" | `shortnames` (the default), `shortnames-drop`, `wide-drop` and its variants (`-DropShortNames`) |
| The case-sensitive mark of a directory in which no two names differ only by case (WSL and Git set it), on Windows 11 | Not set on the new volume. Every name stays reachable, and the directories are kept in the run's records. Windows' own ReFS takes the mark on both lab systems (`casemark-control`); on Windows 11 build 26300 that control stopped Windows with a bugcheck both times it was run, when the volume was taken offline (#120), so the converter sets the mark only where the control passed | "N directories are marked case-sensitive ... The converter does not set the mark on the new volume", with the Windows this is and where the mark is set, before the prompt | `casemark` |
| Case-sensitive directories below an unmarked root on Windows Server 2025 (build 26100) | On standard ReFS and Dev Drive data volumes, the converter sets or clears each mark and reads it back. An ordinary directory inside a marked one stays ordinary. Resume preserves the marks and rollback restores the exact NTFS listing. | Before the prompt, the run reports that it will set the marks and read them back. | `std-casemark`, `devdrive-casemark`, `std-casemark-apply-mid-resume`, `std-casemark-apply-mid-rollback` |
| A case-sensitive NTFS root on Windows 11 or Windows Server 2025 | No directory on the converted volume keeps its mark. The listing must account for every lost mark, including any inherited by directories Windows created. Every name must remain reachable. | `--check` and the conversion both warn that the marks will be lost. | `casemark-root`, `std-casemark-root` |
| On the machine: a shadow-copy provider of backup software that answers Windows and holds no shadow copy | The volume converts. Software that keeps track of what changed on it since its last backup will not recognise it afterwards | "A shadow-copy (VSS) provider that the converter does not know is installed ... make a full backup afterwards" | `vss-answering` (Windows Server's iSCSI target storage provider, on Windows Server) |

## Refused before journal application

These refusals prevent conversion writes. Preparation during an actual
conversion can already have changed the NTFS volume. See the
[recovery guide](guide-recovery.md).

Each is refused with the source unchanged: the volume lists exactly as before.
Each is found before the volume is taken offline: BitLocker from the volume's
first sector, the others by the check a run makes before it asks. `--check`
reports them without a run; in the lab each case is run with `-Check`, and the
check and the run have to give the same refusal.

| Found | What the refusal says to do | Lab case |
|---|---|---|
| 8.3 short names on a data volume, with `--short-names refuse` | `fsutil 8dot3name strip /s /f <drive>:\`, then `fsutil 8dot3name set <drive>: 1` | `shortnames-refuse` (`-RefuseShortNames`); the remedy: `shortnames-stripped`, which converts |
| A BitLocker-encrypted volume | `manage-bde -off <drive>` | `bitlocker` |
| Shadow copies of the volume | `vssadmin delete shadows /for=<drive>:` | `snapshot` |
| A shadow-copy provider of backup software (any but Windows' own, Hyper-V's and Windows Server's for remote file shares) that does not answer when Windows asks it | Repair or remove the provider, which is named: whether it holds shadow copies cannot be known | `vss-silent` (a provider registered without its class) |
| EFS-encrypted files the run's account cannot decrypt, or of a shape not made plain (named streams, compressed or sparse and encrypted), or without the list agreed | run as the user who encrypted them, import their key or use the recovery agent; or `cipher /d` | `efs-nokey`; `efs` without `-AcceptPlain` |
| A file compressed with `compact /exe` on a Windows boot volume, backed by a WIM image, or on a data volume without its list agreed | `compact /u /exe <file>` | `wof` (without `-AcceptPlain`) |
| Cloud placeholders not wholly on the device that could not be downloaded before the freeze (each named), or a folder its provider has not listed in full, without leaving them out agreed; or one the Cloud Files API cannot report on | start the provider, or make the files always available on this device; or agree to leave them out (`--leave-out-cloud`) | Windows 11 `completion-payload-043148-cloud-down` refused and matched the source listing on the development build |
| ProjFS placeholders not wholly on the volume that could not be read through their provider before the freeze (each named), without leaving them out agreed | start the provider; or agree to leave them out (`--leave-out-cloud`) | `projfs-down` on Windows Server 2025, with an identical NTFS listing |
| Two names in one directory that differ only by case | rename one of them, then `fsutil file setCaseSensitiveInfo <directory> disable` | `casesensitive` |
| Beside the volume, on its disk: a volume with shadow copies | `vssadmin delete shadows /for=<drive>:` for that volume | `shared-snapshot`; the shadow copy is still there afterwards |
| On the volume's disk: the crash-dump file of the running Windows | move the dump file (System Properties, Advanced, Startup and Recovery) | `shared-dump` |
| Beside the volume, on its disk: a volume on which a program has a file open | close the program. Found when the run locks that volume, after waiting 20 seconds: the one refusal here that `--check` cannot give | `shared-busy` |

## Refused, and not made in the lab

These take the same paths as rows above, or are checked by tests only.

| Found | Why it is not a lab case |
|---|---|
| A Single Instance Storage link, made plain from its common store file once agreed (`sis_expanded`) | SIS ran on Windows Storage Server only, and the lab has none: covered by unit tests on synthetic records (the reparse point read exactly, the link's shape, the common store file held to the name, record and length the point gives, the room it takes and admission) |
| A file a hierarchical storage manager moved to its store (Remote Storage, HSM), recalled before the freeze and made plain (`hsm_recalled`), or left out once agreed (`hsm_left_out`) | The lab has no storage manager: covered by unit tests (both tags, admission and the refusal of a folder, the recall read through the manager under the before-freeze framework, the failure named with its remedy, the leave-out kind and the content verdict) |
| Data Deduplication when the filter is unavailable | Refused by name. The Windows Server filter is required to read the optimized files as plain data |
| A shadow-copy provider of backup software that holds a shadow copy on the machine | The lab has no backup product that makes one. The decision and its words are covered by a test |
| A named data stream on the root directory or on a reparse-point directory, or one on a directory that is itself encrypted, compressed or sparse (the stream, not the directory) | The lab's `dirstream` makes plain streams on ordinary directories, which convert. The refusals and their words are covered by a test |
| A dirty volume, an NTFS log that was not closed, an open transaction | The lab dismounts its volumes cleanly |
| A program holding a file on the volume open | Not arranged in the lab; the lock is retried for 20 seconds and then refused by name |
| A volume with no file on it | An empty volume is formatted, not converted |
| A file or directory name with a control character below a space (U+0001 to U+001F) or another character Windows refuses in a name, which another system can have written | Windows creates no such name. `--check` and the run name the object; the refusal and its words are covered by a test |
| A creation, access, write or change time that is zero or above the signed range | Windows sets no such time. `--check` and the run name the object and the time; the refusal and its words are covered by a test |
| A data partition beside Windows when the installed recovery environment is unavailable | The default restart route needs WinRE. The [installation-media route](guide-windows.md#using-installation-media) has separate requirements. |
| A data partition on the same disk as the BitLocker-protected running Windows | `--restart-media` refused before preparing the conversion. Windows stayed protected, the boot selection was unchanged, and the data partition was writable NTFS with an identical listing (`w11-bitlocker-1124-102655`). |
| A page file of the running Windows on the volume's disk | Takes a restart with the lab's disk attached; it is refused by the check that refuses the crash-dump file (`shared-dump`) |
| A volume beside the source that stores the shadow copies of another volume | Refused with the shadow copies of the volume itself; the words are covered by a test |

## Remaining qualification

The [10 TB Windows conversion](performance.md#the-10-tb-windows-conversion)
and the [controlled data-volume cases](performance.md#data-volume-size-and-allocation)
answer different questions. The following combinations still need
independent lab evidence.

- A physical test disk or a controlled data-volume case with several
  hundred GiB of fully allocated user data
  ([#86](https://github.com/faratech/ntfs2refs/issues/86)). The capacity of a virtual disk and the logical length of a sparse
  file can each be much larger than the data stored.
- Native conversion of NTFS file-record sizes besides 1 KiB and 4 KiB. The
  converter admits every size the boot sector can state (512 bytes to
  64 KiB); 2 KiB records, which NTFS formats on a disk of 2048-byte sectors,
  and the other sizes are covered by parser tests only. No lab fixture has
  them yet.
- An NTFS volume on a disk of 1024- or 2048-byte sectors. The NTFS readers
  take those sectors and their tests cover them, but the disk checks admit
  only 512- and 4096-byte sectors: the working shadow is a VHDX, which has
  no other sizes, and Hyper-V cannot present such a disk to the lab.
- An NTFS 3.0 volume. It is read as it is: FILE records in both header
  forms (the 3.0 form, update sequence array at 0x2A and no record number,
  and the 3.1 form Windows XP and later write to it) are read, and every
  gate admits 3.0 as it does 3.1. Parser and inspection tests cover both
  forms. Two lab cases, not yet run: `ntfs30` writes 3.0 into `$Volume` of a
  volume whose records keep the 3.1 form, and `ntfs30-headers` first
  rewrites every in-use MFT record (and its `$MFTMirr` copy) into the 3.0
  form; each has to convert with an identical listing and without the
  Windows mount. Neither is a volume Windows 2000 formatted (its first
  attributes stay where the 3.1 form put them, and its `$UpCase` and
  `$AttrDef` are Windows 11's).
- An NTFS 1.2 (Windows NT 4.0) volume. It is read as it is: no `$Extend`
  (so no object-ID, quota or reparse-point index, no USN journal, no
  transaction metadata), record 9 `$Quota` (recognized only empty) and
  records 11 to 15 reserved, every file's own `$SECURITY_DESCRIPTOR` in
  place of `$Secure`, and the 48-byte `$STANDARD_INFORMATION`. A file with
  NT 4.0's attribute 0x40 ($VOLUME_VERSION) or 0xC0 ($SYMBOLIC_LINK) is
  refused. Inspection tests read a synthetic NT 4.0-layout volume
  (`tests/support/ntfs12.rs`). Windows 11 mounts that volume in the lab
  (case `ntfs12`), leaves it at 1.2 and adds `$Extend` with a transaction
  log to it; `chkdsk` upgrades it to 3.1. It was converted at version 1.2
  (`n12-image-6`). No volume that Windows NT 4.0 formatted has been.
- An NTFS log in the LFS 2.0 format, or with restart or log pages other
  than 4 KiB. The restart-page reader takes both formats Windows writes
  (1.1 and 2.0) and pages of 4 to 64 KiB, under the same clean-dismount
  requirements; tests with synthetic restart pages cover them. Every lab
  volume converted so far was dismounted by Windows with the default
  downgrade to LFS 1.1 and 4 KiB pages. The lab case `lfs2` turns the
  downgrade off (`NtfsDisableLfsDowngrade`) and requires LFS 2.0 restart
  pages at a clean dismount before the run; it has not been run.
- Native conversion of NTFS index record sizes besides 2 KiB and 4 KiB.
  On Windows Server 2025 build 26100, the filesystem query for the tested
  8 KiB fixture returned Windows error 1392 before preflight could read its
  NTFS geometry. [Index fixture results](https://github.com/faratech/ntfs2refs/issues/184#issuecomment-7142377380)
- ReFS versions later than 3.14 and Windows builds besides 26100 and 26300.
  Both lab drivers reported 3.14 as their maximum supported ReFS version
  (`index184-2k` on Server 2025 and `pairedio-105413-native` on Windows 11).
  The remaining [#184](https://github.com/faratech/ntfs2refs/issues/184)
  case needs a Windows formatter that produces a later ReFS version.
- A conversion to standard ReFS (`--target-format standard`) on Windows 11.
  On Windows 11 Pro 26300.9457 the formatter refused both allocation units
  before the source was touched. `--list` reports that observation and
  `--check` reports the same refusal (`standard-win11-refused` and
  `standard-win11-64k-refused`). Windows Server formats standard ReFS.
- Booting a converted Windows Server 2025 installation or Windows 11 build
  26100. [#186](https://github.com/faratech/ntfs2refs/issues/186) covers
  both the offline and running-Windows routes for each system.
- The cause of the one [ReFS event 131](guide-data-drive.md#a-known-problem-refs-event-131)
  the lab saw on a converted volume.
- A single directory with two million entries, and a rollback at two million
  files ([#596](https://github.com/faratech/ntfs2refs/issues/596)).
- The restart route (`--restart-media`) and interrupted recovery on a
  physical machine. The [recovery matrix](recovery-matrix.md) distinguishes
  the virtual tests.
