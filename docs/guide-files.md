# What happens to special files

Ordinary files, folders, named streams, permissions, links and timestamps come across.
This page lists what does not, or needs a decision. `--check` finds nearly all of it and
names the files.

It describes a data drive on its own disk. The Windows routes take less: see
[What can change before restart](guide-windows.md#what-can-change-before-restart) and
[A partition on the Windows disk](guide-windows.md#a-partition-on-the-windows-disk).

## Not carried over

| What | What happens |
|---|---|
| Object IDs | Dropped, and listed in the run's records. Shortcuts still find their target by path |
| NTFS compression | The data is stored uncompressed. The drive needs room for it |
| The change journal | The new volume starts a new one |
| Disk quotas | Dropped, and listed in the records. A Windows volume needs quotas off, with no entries |
| 8.3 short names on a data drive | Dropped after you agree, and listed in `source-short-names-not-carried.json`. A program that stored a short path no longer finds it. `--short-names refuse` refuses the volume instead. On a Windows volume each becomes a link |
| Case-sensitive folder marks (WSL, Git) | Kept only on data drives converted directly on Windows Server 2025 build 26100, and only if the root folder is unmarked. Otherwise lost. The run says how many before it asks, and lists them in `source-case-sensitive-directories.json` |
| What Windows keeps in the subfolders of `System Volume Information` | The folders are made, but empty |

> [!CAUTION]
> Do not mark folders case-sensitive by hand on a converted volume you need. On
> Windows 11 build 26300, taking a ReFS volume with such folders offline crashed Windows
> twice in the lab, on a volume Windows itself had formatted.

## Refused, and what to do

A refusal names the finding and leaves the drive as NTFS.

| Found | Do |
|---|---|
| BitLocker | `manage-bde -off E:`. Suspending is not enough |
| Shadow copies of the volume, or stored on it | `vssadmin delete shadows /for=E:` |
| A backup product's shadow copy, or its provider does not answer | Delete its shadow copies or let the backup finish. Repair or remove a provider that does not answer |
| A dirty volume, an NTFS log that was not closed, an open transaction | `chkdsk E: /f`, or dismount cleanly |
| A program with a file open on the volume | Close it. The run waits 20 seconds |
| No file at all on the volume | Format it as ReFS |
| 8.3 short names, with `--short-names refuse` | `fsutil 8dot3name strip /s /f E:\`, then `fsutil 8dot3name set E: 1`; or leave that option out |
| Encrypted (EFS) files this account cannot open | Run as the user who encrypted them, import that user's key, run as the recovery agent, or `cipher /d` |
| Encrypted files that have named streams, or are compressed or sparse | `cipher /d` |
| Cloud files that could not be downloaded, or a folder not listed in full | Start the provider, make the files always available, or agree to [leave them out](#leave-files-out). On a Windows volume, move the folder to another volume |
| Files a storage manager moved away and that could not be recalled | Start the manager, open the file, or agree to leave it out. A folder with a manager's mark, or any on a Windows volume, is refused |
| Data Deduplication without its filter (as on Windows 11), on a Windows volume, or in an unsupported layout | On Windows Server: `Start-DedupJob -Type Unoptimization -Volume <drive>:` |
| A `compact /exe` file on a Windows volume that is not running, or backed by a WIM image | `compact /u /exe <file>` |
| A named stream on the root folder, on a link or junction, or on a folder that is encrypted, compressed or sparse | Remove the stream |
| Two names in a folder that differ only by case | Rename one, then `fsutil file setCaseSensitiveInfo <directory> disable` |
| A cloud file Windows cannot report on, or a ProjFS tombstone (a file deleted from a projection) | The run names the file. No remedy has been tested |
| A Single Instance Storage link that was written to since it was linked | The run names the file. No remedy has been tested |
| A file with one name in a subfolder of `System Volume Information` and another elsewhere | Remove the hard links that leave that folder |
| A name with a control character, or another character Windows refuses | Rename it on the system that wrote it |
| A file time that is zero or out of range | Set it, for example `(Get-Item -Force -LiteralPath <path>).CreationTime = Get-Date` |

## Converted to plain

Some files use an NTFS feature that ReFS does not have. The conversion can make them plain
files with the same contents, **only after you agree to a list that names every one.** Nothing
is made plain silently.

| Files | What changes |
|---|---|
| Marked TEMPORARY or OFFLINE | The mark is cleared |
| Compressed with `compact /exe` or CompactOS | Stored uncompressed |
| Encrypted (EFS), if this account can open them | **Stored decrypted.** Anyone the file's permissions allow can read them. A decrypted copy lies in the working folder during the run, and can remain there after an interruption |
| Cloud files (OneDrive and others) | Downloaded first, then stored as ordinary files. **They stop syncing,** because cloud providers do not run on ReFS. Move the folder to an NTFS volume first to keep it syncing |
| Deduplicated files | Stored whole. The Windows that runs the conversion must have Data Deduplication; afterwards any Windows can read them |
| ProjFS placeholders | Read through their provider, which has to be running |
| Files a storage manager moved to its store | Recalled first. The manager no longer manages them |
| Single Instance Storage links | Each becomes a full copy |

On a Windows volume only two kinds can be made plain: files marked TEMPORARY, and compressed
files that cannot be expanded.

- Downloads happen before the drive is frozen and are **not undone** by a cancellation.
- **After the downloads, close the provider when the run asks** (quit OneDrive, for example). It holds
  the drive open. With `--yes`, the run waits five minutes for that.
- `--check` shows each kind, its size, the extra space it needs and the full list, and
  exits 7. A run is refused if the plain files would not fit.
- The run asks about the list by itself, before the question that starts it:

```text
Convert these 2 object(s) to plain files (list sha256 9f2c...)? [y/N]
```

If you decline, nothing changes and the run exits 0. In a script, `--yes` does **not** answer
this: add `--accept-plain <sha256>` with the checksum of the list. If the frozen drive holds
anything that is not on the list, the run stops. The run's `plain-conversions.json` records
every object.

### Leave files out

Cloud files, ProjFS placeholders and storage manager files that are not fully on this PC can be
left out. The run asks a second question, with its own list:

```text
Leave these 2 cloud placeholder(s) out of the conversion? Retrieval of omitted content depends on its provider or storage manager. List SHA-256 1c1b2b27d456fc98e13947b8b5e782e32dc95c0a3391f86d0ba99b8f27ae99a2. Answer no to have the converter try to retrieve them before freezing the volume. [y/N]
```

**A file you leave out is not on the new volume.** A folder you leave out takes everything in it.
In a script, `--leave-out-cloud <sha256>` agrees to that list. If you answer no, each file is
downloaded, with a time limit of a minute plus a second per MiB. The run stops, with nothing
converted, if one cannot be. A folder its provider has not listed in full can only be left out.

The [feature matrix](feature-matrix.md) shows every NTFS feature and the lab case behind it.
