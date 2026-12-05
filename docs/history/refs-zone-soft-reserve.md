# The zone ReFS keeps at the start of a volume is a reserve, not a closed area

Measured 2026-12-01 on branch `same-disk-working-storage`, in a lab guest
(Windows 11 build 26300, ReFS 3.14 as Dev Drive, dynamic VHDXs). The scripts
are in `lab/spikes`; each run's output is `guest-script.txt` in its attempt
folder under `.lab/hyperv/attempts`.

## Why it was measured

The converter keeps every file's data out of the zone: files that lie there
are moved by NTFS before the freeze or copied through the journal. On a
volume that is nearly full there is nowhere to move them, and the zone is a
tenth of the volume. Three conversions stopped for it ("no independently
free scratch span": nz44, nz62, nz63), and a 10 TB volume with 5% free would
be refused.

## What the volume's allocation bitmap shows

`FSCTL_GET_VOLUME_BITMAP` has two views of a ReFS volume: the ordinary one,
and one that also marks what the file system keeps back for its own metadata
(a second input field of 1; the converter reads both). The zone is the run
allocated from cluster 0 in the second view only.

Fresh formats (`Test-RefsFormatFootprint.ps1`; nz70, nz73, nz77):

| Volume | Clusters | Ordinary view allocated | Zone | Image written |
|---:|---:|---:|---:|---:|
| 32 GB | 4 KiB | 1.13 GiB | none (0.13 GiB) | 0.38 GiB |
| 44 GB | 4 KiB | 1.19 GiB | 5.00 GiB (11.4%) | 0.35 GiB |
| 64 GB | 4 KiB | 1.31 GiB | 6.94 GiB (10.9%) | 0.35 GiB |
| 128 GB | 4 KiB | 1.63 GiB | 13.38 GiB (10.5%) | 0.35 GiB |
| 256 GB | 4 KiB | 2.25 GiB | 26.13 GiB (10.2%) | 0.35 GiB |
| 1 TB | 4 KiB | 6.75 GiB (0.7%) | 103.44 GiB (10.1%) | 0.35 GiB |
| 4 TB | 4 KiB | 22.69 GiB (0.6%) | 410.69 GiB (10.0%) | 0.38 GiB |
| 10 TB | 4 KiB | 54.63 GiB (0.5%) | 1,025.06 GiB (10.0%) | 0.38 GiB |
| 1 TB | 64 KiB | 2.25 GiB (0.2%) | 28.69 GiB (2.8%) | |
| 10 TB | 64 KiB | 9.25 GiB (0.1%) | 277.50 GiB (2.7%) | |

So with 4 KiB clusters the zone is a tenth of the volume and 0.6 GiB, and
what the file system has allocated to itself is about 1 GiB and half a
hundredth of the volume, nearly all of it unwritten.

## Formatting small and extending does not avoid it

`Test-RefsExtendZone.ps1` (nz74): a volume formatted at one size and
extended over the disk (`diskpart extend`).

| Formatted | Extended to | Zone afterwards |
|---:|---:|---|
| 32 GB (no zone) | 1 TB | 129.19 GiB from the start |
| 32 GB (no zone) | 10 TB | 1,031.38 GiB from the start |
| 44 GB | 1 TB | 5.00 GiB at the start and 96.00 GiB at 44 GiB |
| 64 GB | 10 TB | 6.94 GiB at the start and 996.31 GiB at 64 GiB |
| 1 TB | 10 TB | 103.44 GiB at the start and 902.31 GiB at 1,024 GiB |

An extension gets a zone of its own, a tenth of what was added, where the
extension begins.

## File data may lie in the zone

`Test-RefsZoneRelease.ps1` (nz75), on a 64 GB volume (zone 6.94 GiB):

- A 256 MiB file was moved (`FSCTL_MOVE_FILE`, sixteen pieces of 16 MiB) to
  clusters inside the zone that the ordinary view called free. Every piece
  moved. The second view still marked the zone as before.
- A file over all free space but 1 GiB (61 GiB, allocated and called valid,
  not written) was given 4.06 GiB inside the zone by the file system itself.
- With that file deleted the zone was marked as at the start, and a new
  small file was given clusters inside it.

`Test-RefsZoneData.ps1`, first form (nz76): 200 files of 4 MiB of random
bytes were moved into the zone (0.78 GiB). The volume was detached and
attached again, 20,000 small files were made and half deleted, the volume was
filled but for 1 GiB and emptied, and it was attached again. It was ReFS and
healthy each time and the 200 files hashed as written.

The same script in its present form (nz79): 923 files of random bytes (16 MiB,
then 1 MiB, 64 KiB and 4 KiB) were written and moved into the zone until 168
of its clusters were left free in the ordinary view: 5.62 GiB of written data
in a zone of 6.94 GiB, the rest of which the file system had allocated to
itself. Detached and attached again: ReFS, healthy, the files as written.
After 20,000 small files (half deleted), a fill to 1 GiB free and its
removal, and another detach and attach: the same. With the zone full of file
data the second view marked nothing beyond what the ordinary view did; the
file system kept no other zone.

## What this does and does not say about the zone probe of 2026-10-30

That probe (`evidence/refs-zone-probe-20261030.json`) overwrote every zero
granule of a fresh volume's zone with random bytes behind the file system's
back, and the volume mounted RAW. The rule drawn from it stands: the
converter writes every shadow-zero granule, and the zone's zeros are not
skipped.

The measurements here are of something else: clusters of the zone that the
file system itself has given to a file. They are file data like any other,
in the file system's own records, and they need not be zero.

## First conversions with file data allowed in the zone

With the laboratory switch `--lab-data-in-zone` (`n2r_win32::zone_policy`), on
the lab's Windows volume (61.7 GiB, 23 GiB in use), converted in its recovery
environment with the working partition carved from the same disk:

| Run | Volume | Outcome |
|---|---|---|
| nz81-zone-base | as it is | Passed. The listing compares as without the switch (25 short names without a link, 173 files with changed content in live-Windows paths, 8 transient files missing). 11 min 6 s restart to restart against 13 min 2 s (nz71): the files NTFS moved before the freeze are nearly all gone. The image was 11.2 GB against 10.1. |
| nz80-zone-fill14 | 14 GiB of files more: 37 GiB in use, 7.5 GiB left free after the shrink | Placement passed, where it stops without the switch (nz63). The capture then ran 0.2 MB short of working storage: the image was 12.3 GB. NTFS restored. |
| nz82-zone-fill14 | the same with a larger working partition: 3.5 GiB left free | Stopped in placement: "no independently free scratch span". What cannot stay in place is parked outside the zone, and nothing was free there. NTFS restored. |
| nz83-zone-fill10 | 10 GiB more: 7.5 GiB left free | Stopped at placement's final comparison: a move of two clusters into the zone had been refused ("Access is denied") after its first cluster was moved, and the piece's old position was kept on record. NTFS restored. |

With the switch a run had 24 to 33 refused moves into the zone, each one
cluster or two, where a run without it has none: the new file system puts its
own metadata at the lowest free clusters, which are now files' own places.


## The no-scratch round (2026-12-02)

`lab/Invoke-NoScratchRound.ps1`, build of `e9a23597`'s tree, file data allowed
in the zone unless said otherwise. The running Windows (61.7 GiB, 23 GiB in
use, 148,000 file records) with no second disk, its recovery environment
started from the machine's own EFI partition:

| Case | Outcome |
|---|---|
| ns3-c-plain | Passed, listing as before. 4.15 GiB of the converted volume's file data lies in the zone a fresh format of its size keeps (6.77 GiB). |
| ns3-c-fill10 (33 GiB in use) | Passed; 4.38 GiB of file data in the zone. |
| ns4-c-fill14, -fill17, -fill20 | Refused before anything changed: the working partition (20.2 GiB) and what stays free on C: (5.3 GiB) need 25.5 GiB; 24.7 GiB and less were free. On one disk the working partition is now the larger term. |
| ns4-c-files100k | Passed. |
| ns4-c-plain-norule (switch off) | Passed. |
| ns4-c-cut-prep (cut while preparing) | Back to NTFS by itself; Windows' boot store put back; the working partition given back. |
| ns4-c-cut-midranges (cut while writing C:) | Recovered to ReFS by itself. |
| ns4-c-two-disk | Passed. |

Data volumes, converted in the lab guest with working files on its C::

| Case | Outcome |
|---|---|
| ns4-data-1tb: 1,024 GB NTFS, 12.0 GiB free (1.17%), 127 allocated files of 1,011.7 GiB and 2,000 written files | Converted in 82 s; ReFS, 1.22 GiB free afterwards; the written files as before. The bulk files were never written, so this shows limits and space, not where data lands. |
| ns4-data-written: 64 GB, 1.0 GiB free, 62.8 GiB of written data | Stopped while the new file system was built ("not enough space"), NTFS restored, every file as written: below the room the new file system needs (1.3 GiB for itself at 64 GB). The run now refuses this up front. |

`Test-RefsZoneDeleted.ps1` (ns4-zone-deleted): 5.62 GiB of written data was
moved into the zone of a 64 GB volume and deleted, so the zone's free clusters
held old data, not zeros. The volume remounted healthy twice and kept every
file through 20,000 files made and half deleted and a fill. (Its scan step is
not supported on this ReFS, and its last emptying step did not free the
space; it is evidence for the owner's decision on zeroing the zone, not
proof.)

Written data (`Test-WrittenDataVolume.ps1`, ns10-data-written): a 44 GB NTFS
volume, the smallest with a zone, with 95 files of random bytes (23.8 GiB) and
2,000 small ones, 20 GiB left free (the lab host had room for no more
written data). Converted in 33 s with file data allowed in the zone; every
file hashed as written. Two earlier attempts at 64 GB filled the lab host's
disk (the guest's working disk grew and did not shrink), which paused the VM;
they say nothing of the converter.

## Decisions, 2026-12-02

On the evidence above the owner decided:

- File data may stay in the zone by default (`zone_policy`, commit
  e95afbe6). `--keep-zone-clear` keeps the rule of earlier releases. A run
  records its rule in `zone-policy.json` (version 2) and a recovery follows
  it; a run without the record kept the zone clear.
- Zeros only where the new file system has allocated to itself (commit
  e92f81e3): the capture compares with the source, and zeros, what the
  ordinary bitmap view marks, not the whole zone the metadata view marks.
  This replaces the rule of 2026-10-30 for runs with the zone rule. The
  evidence was the zone-deleted spike (the volume stayed sound after zone
  data was deleted, through remounts and churn), whose last step did not run;
  it was chosen over a further spike first.

Checked after the decision (`Test-RefsZoneUnmarked.ps1`, ns17-zone-unmarked):
a 48 GB Dev Drive on a new virtual disk, 100,000 small files in 1,000
directories and 40 large ones, a third deleted and a third renamed, attached
again. Of the 1,065,340 clusters only the metadata view marks, 48,855 were
not zero (among them clusters 56 to 63 and 176 onwards). All of them were
then overwritten with random bytes under a lock, the volume dismounted and
attached again: ReFS, Healthy, all 66,020 files hashed as before; 30,000 files
more and another attach: Healthy, no ReFS error or warning events. ReFS keeps
nothing it needs at clusters its ordinary view calls free; what is there are
old copies.

A power cut in the apply on one disk (ns20-c-cut-midranges, the first build
with zeros only where ReFS allocated) did not recover: NTFS mounted the
half-converted volume as the recovery environment brought the disk online,
wrote its MFT mirror, and the replay refused bytes that were neither old nor
new (#359). The fault is older than the decision: the volume's NTFS boot
sector survives until late in the apply, and the disk came online writable.
The same cut recovered with the build before, probably because with the
whole zone written more of NTFS's structures were already gone, so NTFS
could not mount. Since c4283157 the source partition comes online read-only
in the recovery environment.

The round on build d6966c20 (the zone rule on by default, zeros only where
ReFS allocated, the source read-only as the disk comes online), one case at
a time on one VM for the lab host's disk:

| Case | Outcome |
|---|---|
| ns20 C: plain | PASSED; 1.70 GiB of file data inside the zone afterwards (before the read-only fix) |
| ns20 C: `--keep-zone-clear` | PASSED |
| ns18 data volume, zone holding deleted files' bytes | hashes unchanged; 100,000 files more, attached again: Healthy, no ReFS errors |
| ns22 C: plain | PASSED |
| ns22 cut in preparation | back to NTFS, Windows started |
| ns22 cut mid-apply | recovered to ReFS by itself (the case of #359) |
| ns23 data volume, 13.8 GiB written, 44 GB | converted in 36 s, hashes unchanged |

## Correction, 2026-12-02 evening

The running-Windows and data-partition cases above (ns18 to ns26 C: and
d-part rows) did not test the default zone rule: the lab harness passed
`[bool]$KeepZoneClear` unparenthesised in an `Invoke-Command` argument list,
where it is the string "[bool]False", which is true, so every such run kept
the zone clear (78ce82d6 fixed the harness; a converter now says when and
why it keeps the zone clear). The data-volume trials ran the converter
directly and did use the default.

#359 was not what the first fix assumed. Traced (ns27 to ns30): the mirror
holds the apply's zeros through the whole hold; at the next start it holds
newer NTFS bytes before the session has looked at anything. On the own-EFI
route the source's disk is the recovery environment's boot disk, online and
writable from the start whatever the SAN policy, and something there opens
the half-converted volume, which NTFS mounts read-write while its boot
sector is still its own. 563a0740 makes the source read-only before
`wpeinit`, through the partition table alone; the cut is to be run several
times per route before #359 closes.

## The round on build 0ee34a84, 2026-12-03

The zone rule on by default and actually in force (each run's Windows-side
output says when the zone is kept clear; only the `--keep-zone-clear` case
did), and #359 fixed: in the offline-writable state the source partition's
read-only attribute is written into the GPT on the disk alone, through the
run's own disk handle, so whatever the recovery environment opens after a
cut mounts it read-only.

| Case | Outcome |
|---|---|
| ns36 C: plain | PASSED; 4.17 GiB of file data inside the zone |
| ns36 data partition, cut mid-apply | recovered to ReFS; 20,001 files unchanged |
| ns37 C: 10 GiB filled | PASSED; 4.43 GiB inside the zone |
| ns37 C: `--keep-zone-clear` | PASSED |
| ns37 C: cut in preparation | back to NTFS |
| ns37 C: cut mid-apply | recovered to ReFS |
| ns37 data partition, plenty free | PASSED; hashes unchanged |
| ns37 data partition, cut mid-apply | recovered to ReFS; hashes unchanged |
| ns37 data partition, cut in preparation | back to NTFS; hashes unchanged |
| ns37 data volume, 13.8 GiB written | converted in 35 s; hashes unchanged |
| ns37 data volume, stale zone bytes | converted in 24 s; hashes unchanged |

9 of 9 in ns37 as expected (`lab/Invoke-NoScratchRound.ps1`, 121 minutes,
one case at a time).

## Placement beyond memory, 2026-12-03

A volume with more data runs than placement holds in memory was refused
(since 1b4b0176 before anything changed). Placement now keeps its desired
runs and their places in working storage beyond that ceiling and reads them
a page at a time (7a6f85c6, 0c53b149, 63ca055b): evacuation reads them in
physical order and plans the same moves as from the whole list (unit tests
over 200 randomized volumes and several window sizes), the scratch spans are
merged in one pass, and the kept coordinates are paged too. The memory
estimate asks 96 bytes a run instead of 4 KiB (a million runs: under 1 GiB,
was 3.8). Tracked mappings, owned extents and deferred steps are still
capped by the slot count, so a volume past the ceiling by very many small
files may still be refused later; one of fewer, fragmented files converts.

Lab ns39-data-paged: the written-data volume (55 files of 13.8 GiB and 2,000
of 64 KiB, ~2,055 runs) with the ceiling held to 300 (N2R_LAB_PLACEMENT_SLOTS):
placement said it kept its runs in working storage, converted in 32 s, every
file hashed as written.

Regression on the same build (a92420b9), round ns40: C: plain PASSED; C: cut
mid-apply recovered to ReFS; data partition PASSED, hashes unchanged; data
partition cut mid-apply recovered to ReFS, hashes unchanged; written data
volume converted, hashes unchanged. 5 of 5 as expected.

The remaining slot-capped structures (tracked mappings, owned extents,
deferred holes, deferred steps, blocked intersections) are paged or
streamed beyond the ceiling too (3b0ab01b). Lab ns43 on 0dcc356b, 5 of 5 as
expected: `data-paged-small` (30,000 files of 8 to 40 KiB in 300
directories and 5 GiB larger, ceiling held to 300) kept 30,030 deferred
holes, 30,006 tracked mappings and 30,008 evacuation moves in working
storage and planned deferred steps in batches; converted in 263 s, all
30,030 files hashed as written. C: plain, the data partition, the written
data volume and the 300-run paged trial passed on the same build.

#360 (a hard-linked file's attributes stale under its first name in the
shadow, an intermittent stop before publication): set through every name
since 0935766e. Lab ns44 and ns45 on that build: C: plain, C: filled with
10 GiB and C: cut mid-apply, each twice, 6 of 6 as expected (the cut
recovered to ReFS both times).

## The whole round on one build, 2026-12-03

Every case of `lab/Invoke-NoScratchRound.ps1` on 0935766e (round ns46, one
case at a time, 262 minutes): 22 of 22 as expected.

- C: on one disk: plain, filled with 10 GiB, 100,000 files more, the zone
  kept clear, and with a second disk PASSED; filled with 14, 17 and 20 GiB
  refused in Windows before anything changed; cut in preparation back to
  NTFS; cut mid-apply recovered to ReFS.
- Data partition on the Windows disk: plenty free PASSED with hashes
  unchanged; 5% and 1% of 10 GB free refused in Windows; cut in preparation
  back to NTFS; cut mid-apply recovered to ReFS, hashes unchanged.
- Data volumes: 13.8 GiB written (40 s), the same with placement held to
  300 runs (43 s), 30,000 small files with placement held to 300 (223 s),
  1 TB at 1.17% free (65 s), and stale zone bytes (26 s): every hash
  unchanged.
- The zone spikes: data deleted from the zone, and every metadata-view-only
  cluster overwritten with random bytes: Healthy, files unchanged, no ReFS
  error or warning events.

## 10 TB, 2026-12-03

`lab/spikes/Test-TenTerabyteVolume.ps1` (ns47-data-10tb, build 0935766e): a
10,240 GiB NTFS data volume at 5.00% free (512 GiB), 2,000 written files of
64 KiB and 1,216 allocated, unwritten files of 9,727 GiB on a thin disk.
Converted in 246 s (exit 0): ReFS, 441.7 GiB free (4.31%), the 2,000 written
files hashed as written, the 1,216 files of 9,727 GiB still there. The run
could not do without 1,886 MiB; its reservations peaked at 11,733 MiB, the
rest caches it gives back when memory is short. Its working files on C:
took 0.9 GB. Not shown by it: a 10 TB running Windows volume (the
running-Windows route has been converted at 62 GB), or 10 TB of written
data (the allocated files read as zeros).

## A 10 TB running Windows C:, 2026-12-03

The reference Windows' disk merged into a standalone thin disk, grown to
10 TB, its recovery partition moved to the end and C: extended to
10,237.69 GB (VM ntfs2refs-big-c, checkpoint N2R-Qualification-NTFS-big-c-10tb).
Converted on its own disk with no second disk (ns49-c-10tb, build
0935766e): 30.3 GB in 191,425 objects; the recovery environment staged at
19:33:58, Windows back at 20:02:47 with C: ReFS and Healthy, the working
partition given back and C: its full size again; listing comparison PASSED.
The first try (ns48) was refused before anything changed because the C:
extended to its maximum less 2 GB was not whole 4 KiB units long (#361); C:
was aligned to 64 MiB for the second.

#361 fixed (04ac9491): the running Windows' route shrinks a partition that
is not whole 4 KiB units long to whole 64 MiB units before the carve. Lab
ns50-c-10tb-unaligned: the 10 TB C: made 512 bytes past a whole 4 KiB unit;
the run said so, shrank it by 67,105,280 bytes, converted (staged 20:17:44,
Windows back 20:44:11, ReFS Healthy, working partition given back), listing
comparison PASSED.
