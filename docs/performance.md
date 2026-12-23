# Performance: what is measured, and how

Figures for the lab host (Intel i9-9900K, 16 logical processors, no SHA
instructions; 64 GB of memory; one NVMe disk that holds the VMs). They say
how one build compares with another on that host, not what another machine
will do.

## How a conversion is timed

Record which Windows installation is running when you start. The
[offline Windows](cli-workflow.md#from-a-second-windows-installation)
measurements below use a second Windows installation. When you
[start in the target installation](cli-workflow.md#the-windows-this-machine-runs)
with `--drive C`, preparation, WinRE and startup cleanup span different
processes. Record each phase and the restart delays separately. Keep
these results out of the offline Windows comparison.

For total job time use the **`timing-job:` JSON record** on the error
stream. Run with `--progress text` to capture the timings. The job clock
starts at process entry and includes online inspection, optional live
placement, setup and cleanup. For `vhdx` it also includes staging, the final
read-only reopen, detachment and publication. A failed job has a nonzero
`exit`. A clean exit alone cannot establish that a conversion completed,
since declining a prompt is also a clean exit.

The job counters give exact byte counts. In the accompanying text,
`GiB` means 1,073,741,824 bytes and `GB` means 1,000,000,000 bytes.
Logs through 0.0.7 labelled the binary sizes in `timing:`, `page-loads:`,
`journal-preparation:` and `apply-writes:` as `GB`. Treat those entries as
GiB when reading older logs. The working-storage and journal-class lines
use decimal GB throughout.

| Field | Interpretation |
|---|---|
| `active_seconds` | Elapsed time minus the time waiting for answers. Use this for matched comparisons. |
| `elapsed_seconds`, `user_wait_seconds` | Wall time and the part spent on user input. Each process of a restart has its own clock. Record restart delays separately. |
| `device_read_bytes`, `device_write_bytes`, `logical_read_bytes` | Instrumented device and content operations. The process I/O totals cover other operations too. |
| `image_copy_bytes`, `image_clone_bytes`, `image_verify_bytes` | Bytes transferred, cloned and checked by the image code. A cloned extent is a logical length. These counters are not physical media traffic. |
| `page_loads`, `page_bytes`, `row_decodes`, `directory_lookups`, `full_directory_searches` | Working-page and index activity, including the fallback when a lookup cannot use a hint. |
| `batch_cuts`, `evictions`, `peak_required_bytes`, `peak_reservations_bytes` | Batch and ledger pressure. Process memory and sampled handle counts are separate fields. |
| `inline_tails`, `reopened_tails` | Stream tails verified during the ReFS layout walk and in a separate pass that reopens the streams, respectively. |

Keep `timing: TOTAL` for comparison of the original phases. It starts
after some of the work a user waits for. On a merged-reference attempt with
2,002,026 objects in a 2 GiB guest, optional file placement took 568.7 s
before that total. The attempt stopped during payload planning and restored
NTFS with an exact listing. It is a reliability case and cannot establish a
conversion speedup.

Every run prints, to its error stream, a `timing:` line for each phase and a
`timing-steps:` line with the wall clock of each step, then the totals and
`memory: the run set aside … MiB at its start (…); its reservations peaked at
… MiB, of which … MiB it could not do without …; the process itself peaked at
… MiB of working set and … MiB of private memory`. Two counters in those lines say how much
of the per-object work ran on several threads: `objects at once (thread
time)` and `objects in turn`.

Memory is read from three more lines. `memory-steps:` follows each phase's
`timing-steps:` and gives, for every step that held a sixteenth of the
ledger or more, the most it could not do without and its three largest
reservations by place in the code. `memory-held:` gives the same for the
moment the whole run peaked. `memory-caches:` appears when caches were given
up because a reservation the run needed found no room. A reservation that
is the same share of the ledger on every volume is sized by the machine;
one that grows with the volume is what limits the number of files.

Two builds are compared with runs that have the host to themselves
(`-NoBoot`, one after the other, nothing else building), with the control
OS's scheduled drive optimisation off, which the harness does by itself
(issue 132: with it on, one build took 1,389, 1,451, 1,720 and 2,410 s). A
gate round's fixtures and data-volume cases share the host and are not such
runs. Its full run has the host to itself and usually is, but it starts the
moment the other sets end: one took 1,366 s where the same build, run again
by itself, took 1,306 s. When a total matters, it is taken by a run of its
own.

A step that changes ReFS metadata varies from run to run by a quarter or
more, because ReFS takes metadata changes one at a time: the metadata step
as a whole took 187 s and 156 s in two runs of one build. A difference of
less than about 30 s in that step is not a result until several runs agree.

The stack sampler (`-SampleStacks`) is for processor time. It does not see
inside a file-system call and slows the steps that are mostly such calls, so
steps are ranked by the `timing-steps:` lines. `lab\perf` has the scripts
that read both; `lab/README.md` lists them.

## The full Windows volume

143,552 objects, 22.9 GB, 112,609 short-name links, converted on the
reference VM (8 processors, 24 GB) to a Dev Drive.

| Build | Seconds | |
|---|---|---|
| 0.3.0-beta.1 | 1,815 | with the drive optimisation of issue 132 in it: not comparable with the rows below |
| after #143 | 1,389 | the first undisturbed total |
| after #145 | 1,373 | |
| after #152 | 1,312 | |
| the same converter without the retired lab code | 1,306 | no change to the converter's code; the difference is what two runs of one build differ by |

A volume of 75 objects on 50 GiB takes 19 s.

Where the 1,312 s go:

| Phase | Seconds | Largest steps |
|---|---|---|
| Building the ReFS volume | 396 | metadata 175, place extents 114, supply payloads 66, verify payloads 41 |
| Reading the source | 268 | observe source through Windows 99, compare raw and Windows views 43, scan MFT 28 |
| Capturing the result | 170 | compare shadow with source 88, walk shadow 51, derive source projection 18 |
| Applying | 152 | write changed ranges 72, verify journal and source 40, read back 33 |
| Journal | 79 | |
| Verifying the converted volume | 73 | short-name links 26, walk 24, contents 15 |
| The gate before the first write | 61 | 16 GB of working files hashed |
| Expected tree | 52 | derive source projection 39 |

The run reads 127.5 GB and writes 13.2 GB to convert 22.9 GB. Its memory
ledger peaked at 13,210 MiB of 14,091; 946,996 objects were worked on at
once and 34,519 in turn.

## 0.0.1: memory

Release 0.0.1 changes how a run uses memory, and these runs show what that
does. None of them had the host to itself: the host shares its memory with
other work, the lab VMs were held to 10 or 12 GB for it, and the totals are
not to be compared with the 24 GB rows above.

| Run | Machine | Seconds | Memory |
|---|---|---|---|
| The full Windows volume, converted and started from ReFS (`w12-full-vm4g`) | VM with 4 GB of RAM, no limit | 3,086 | reservations peaked at 1,625 of the 1,725 MiB the run was given; it could not do without 1,195 MiB |
| The same, held to the limit its estimate asks (`v1-win-1620`) | VM with 10 GB, `--memory-limit 1620` | 2,004 | needed 1,272 of 1,614 MiB |
| The same, in the final gate round (`rc3-full-system`) | VM with 12 GB, no limit | 1,506 | needed 3,149 MiB; nothing went beyond what the machine had |
| 100,000 files (`rc3-files-100k-mid`) | VM with 8 GB, `--memory-limit 1240` | 442 | needed 664 MiB; the process peaked at 956 MiB |
| 100,000 files, 3,000 MiB taken by another process in the middle (`rc3-files-100k-memory-taken`) | VM with 8 GB, no limit | 451 | 1.3 GB was the least the machine had free; converted, listing identical |
| 100,000 files, 5,000 MiB taken in the middle (`v2-takemem-100k`) and not (`v2-plain-100k`) | VM with 10 GB, no limit | 425 and 438 | the run gave up 67 caches and went 2,512 MiB beyond its budget on the page file, and was not slower for it |
| 20,000 files (`rc3-files-20k-limit`) | VM with 8 GB, `--memory-limit 480` | 105 | needed 279 MiB; the process peaked at 349 MiB |

The `memory:` line says what the run set aside at its start (its ceiling
under `--memory-limit`; without it, a starting share, since a run that fits
itself to the machine may hold more while memory is free), the peak of its
reservations and how much of that it could not do without (the rest are
caches it gives back when memory is short), and the process's own peak
working set and private memory, which is what to compare with a machine
(#167). Before 0.1.0 it read "peaked at 16,589 MiB of the 6,148 MiB it may
hold" for `rc3-full-system`, which looked like an overrun and was not.

## 0.0.2: same checks, less work

Release 0.0.2 makes the same checks as before with less repeated work: rows
decoded once, the observations of the payload supply and of the walk on
helper threads, a capture compare that reads both disks ahead, and a
recovery that makes each identical check once (#140, #215 to #226). Before
is the build the pass started from (`b0-*`); after is the 0.0.2 candidate
(`g2b-*`, `g2g-*`). Each pair is the same volume on the same VM with the same
memory. Neither had the host to itself throughout (the host shares its
memory with other work), so read the differences to about a tenth.

| Run | Before | 0.0.2 | |
|---|---|---|---|
| The full Windows volume, converted and started from ReFS (VM with 12 GB) | 1,262 s | 1,127 s | 97.6 GB read before, 77.2 GB after; 13.2 GB written by both |
| 100,000 files, `--memory-limit 1240` (`files-100k-mid`, VM with 8 GB) | 442 s (0.0.1's final round) | 387 s | |

Where the full volume's time went:

| Phase | Before | 0.0.2 | Largest changes |
|---|---|---|---|
| Reading the source | 273 | 179 | object ids and transactions 19 → 0.2, observe source through Windows 78 → 61, compare raw and Windows views 52 → 35 |
| Capturing the result | 187 | 141 | compare shadow with source 93 → 60 |
| Building the ReFS volume | 283 | 302 | metadata steps, which vary from run to run by a quarter (above) |
| Applying | 197 | 191 | |

C:, converted in the machine's own recovery environment (Windows 11 build
26300, the same 22.9 GB volume, VM with 8 GB):

| Run | Seconds | |
|---|---|---|
| Converted (`g2b-c-convert`) | 1,107 | 19.4 minutes from the restart until Windows was back, on ReFS |
| Power cut halfway through the writes, recovered on the next start (`g2g-c-cut-apply-mid`) | 385 | the recovery alone; Windows was back, on ReFS, 7 min 8 s after the cut. Before the pass the same cut took 1 h 51 min from the cut until Windows was back (`runc-cut-apply-10`) |

The full volume stopped halfway through the writes (`-InterruptAt
apply-mid-ranges`, VM with 12 GB) and then recovered by `--recover`:

| Recovery | Before | 0.0.2 | Largest changes |
|---|---|---|---|
| Forward, to ReFS (`b0-cut-resume`, `g2r-cut-resume`) | 862 s | 329 s | changed ranges read back 4 times in 370 s before, 3 times in 129 s after; journal scans 254 → 82 s |
| Rollback, to NTFS (`b0-cut-rollback`, `g2r-cut-rollback`) | 1,182 s | 393 s | journal scans 501 → 81 s; changed-range checks 348 → 148 s |

Both recovered volumes started Windows (`RESUMED-BOOTED-ON-REFS`,
`ROLLED-BACK-BOOTED-ON-NTFS`).

## After 0.0.2: spare-RAM sizing, verify-once I/O and syscall elimination

A subsequent optimization pass (`perf/drastic-speed`, on Rust 1.100.0) fixed
spare-RAM workspace overcharges that collapsed parallelism under memory limits,
moved source/journal/read-back I/O onto multi-lane read-ahead and 4 MiB
`HashedBehind` pipelines, stored raw binary page chunks in `observation_pages`,
`paged_storage` and `expected.pages`, folded closing residual tail reads into
the closing shadow walk, fused attestation resource validation with comparison,
and eliminated redundant syscalls and bitmap queries under `--verify fast`
(leaving `--verify thorough` and all source-protection gates unchanged):

| Run | 0.0.2 | After | Change |
|---|---|---|---|
| The full Windows volume, converted and started from ReFS (`perf-final-full-system`, VM with 24 GB) | 1,127 s (1,337 s on `r10-base-full`) | 642 s (10.7 min) | −43% vs 0.0.2, −52% (2.08×) vs `r10-base-full`; `BOOTED-ON-REFS`, identical listing |
| 100,000 files, `--memory-limit 1240` (`perf-final-files-100k-mid`, VM with 24 GB) | 387 s (415 s on `g3b-files-100k-mid`) | 189 s (3.1 min) | −51% vs 0.0.2, 2.20× faster than `g3b-files-100k-mid`; 552 MiB required RAM, identical listing |
| Lived-in data volume, 23,137 objects (`perf-final-lived-in`, `-Check -Acceptance`) | — | 53 s | `check and run: agree`, all acceptance checks passed, identical listing |

Where the full volume's 642 s go:

| Phase | 0.0.2 | After | Largest changes |
|---|---|---|---|
| Building the ReFS volume | 302 | 168 | place extents 90 → 27 s (skip per-move bitmap ioctls under verify-once), supply payloads 83 → 35 s (reuse scan plan & skip redundant tail readback), restore times & attributes 24 → 6 s |
| Capturing the result | 141 | 124 | walk shadow (closing) 48 → 41 s (inline residual tail reads), compare shadow with source 54 → 52 s (8-lane prefetch + identical-chunk fast path) |
| Reading the source | 179 | 117 | observe source through Windows 61 → 18 s (skip non-directory `OpenFileById` + single-pass), compare raw and Windows views 35 → 19 s (fused validation + raw page chunks), fingerprint 8 → 4 s (coalesced lanes) |
| Journal preparation | 79 | 49 | multi-lane source prefetch, 4 MiB `HashedBehind`, read-ahead on COPY source lane, drop unused whole-journal hash |
| Applying | 191 | 47 | read back changed ranges 42 → 12 s (4 MiB `HashedBehind`), verify journal and source 39 → 10 s (QD=2 OLD digest), journal scan window 64 KiB → 4 KiB (16.4 GB → 0.23 GB) |
| Verifying the converted volume | 73 | 48 | check recovered alias links 26 s (trim redundant `GetVolumeInformationByHandleW`, `FSCTL_GET_REPARSE_POINT`, and duplicate `File*Info` queries), walk converted metadata 12 s, contents 5 s |
| Expected tree | 52 | 26 | raw binary chunks & single-pass `ExternalSort` |
| Gate before first write | 61 | 19 | |

A follow-up round (`perf/next-waves`, Waves 6–11) reused routed payload tail
SHA-256 digests to skip redundant source tail re-reads (`capture source tails`
20.8 → 0.4 s), parallelized tail materialization in `PrivateTree` (`plan and
supply payloads` 35.0 → 29.9 s), added shadow read-ahead and a 4-lane sorted
coalesced COPY prefetcher in journal preparation (`native-journal-preparation`
49.1 → 41.5 s; device reads 87,173 → 1,771), reordered converted verification
under `--verify fast` to reuse verified canonical `FileIdInfo`s (`check
recovered alias links` 25.8 → 16.1 s), added an overlapped async apply write
queue (`QD = 4`, verified with VM power-cut recovery), pipelined MFT
stream-evidence serialization with `RowsAhead` (`source-preparation` 113.8 →
93.4 s), and moved physical-range overlap checks to spare RAM with `xxh3` name
buckets (`expected-preparation` 25.3 → 23.4 s):

| Run | Previous (`perf-final`) | After (`perf-v2`) | Change |
|---|---|---|---|
| The full Windows volume, converted and started from ReFS (`perf-v2-full-system`, VM with 24 GB) | 642 s (10.7 min) | 615 s (10.25 min) | −4.2% vs `perf-final`, −54% (2.17×) vs `r10-base-full`; `BOOTED-ON-REFS`, identical listing |
| Lived-in data volume, 23,137 objects (`perf-v2-lived-in`, `-Check -Acceptance`) | 53 s | 50.1 s | `check and run: agree`, all acceptance checks passed, identical listing |
| 100,000 files, `--memory-limit 1240` (`perf-v2-files-100k-mid2`, VM with 24 GB) | 189 s | 222.6 s | 1,049 MiB peak memory, identical listing (within ReFS metadata variance) |

A third round (`perf/deep-waves`, Waves 12–16) reused verified canonical
`FileIdInfo`s in the shadow closing walk, reused already-read source bytes for
in-place routed spans during capture compare, staged 4 MiB journal batches in
spare RAM for single sequential write + byte-exact read-back, skipped redundant
`BackupRead` pre-reads on freshly created shadow objects while capping ReFS
metadata-write helpers to 4 threads (`restore security` 26.6 → 19.2 s,
`restore times and attributes` 33.1 → 19.3 s), skipped duplicate closing stream
re-queries in `verify payloads` under `--verify fast` (15.7 → 8.9 s), and
offloaded `SemanticHash`'s 1.5 GB SHA-256 onto a background worker thread
(`build expected tree` 11.4 → 10.0 s):

| Run | Previous (`perf-v2`) | After (`perf-deep`) | Change |
|---|---|---|---|
| The full Windows volume, converted and started from ReFS (`perf-deep-full-system`, VM with 24 GB) | 615 s (10.25 min) | 611 s (10.19 min) | −54.3% (2.19×) vs `r10-base-full`; `BOOTED-ON-REFS`, identical listing |
| 1-in-10 Windows fixture (`perf-deep-fixture10`, VM with 24 GB) | 133.6 s | 127.7 s | −4.4%, identical listing |

A fourth round (`perf/ultra-waves`, Waves 17–20) coalesced nearby prefetch
chunks (≤64 KiB gap, ≤4 MiB span) inside `OriginalPrefetch` (`compare shadow
with source` 58.2 → 49.9 s; lane reads 102,048 → 40,020), applied fast
kernel-only security and the 4-thread ReFS metadata-write cap to short-name
link creation and restoration (`metadata: restore the short-name links'
metadata` 29.0 → 14.2 s, `restore security` 19.2 → 10.2 s, `restore times and
attributes` 19.3 → 15.6 s), skipped the redundant shadow-volume alias re-probe
under `--verify fast` (deferring to `resource-protected-verification` before
handoff; `walk shadow (closing)` 41.6 → 29.8 s), and coalesced sorted tail
reads (≤64 KiB gap, ≤1 MiB span) in routed payload supply:

| Run | Previous (`perf-deep`) | After (`perf-ultra`) | Change |
|---|---|---|---|
| The full Windows volume, converted and started from ReFS (`perf-ultra-full-system`, VM with 24 GB) | 611 s (10.19 min) | 547 s (9.11 min) | −10.6% vs `perf-deep`, −59.1% (2.45×) vs `r10-base-full`; `BOOTED-ON-REFS`, identical listing |
| 1-in-10 Windows fixture (`perf-ultra-fixture10`, VM with 24 GB) | 127.7 s | 120.6 s | −5.6% (−47.6% vs `g3a-fixture10`), identical listing |
| Lived-in data volume, 23,137 objects (`perf-ultra-lived-in`, `-Check -Acceptance`) | 56.2 s | 49.2 s | `check and run: agree`, all acceptance checks passed, identical listing |

A fifth round (`perf/final-waves`, Waves 22, 25a, 25b) parallelized per-row
metadata, security-view, stream-mapping and directory-case comparison in
`compare raw and Windows views` in spare-RAM batches of 256 objects
(`source-preparation` 97.3 → 92.6 s; `compare raw and Windows views` 17.9 →
16.6 s), skipped redundant `BackupRead` and `GetKernelObjectSecurity` calls
during the closing shadow layout walk under `--verify fast` (keeping full
security verification on the converted volume and under `--verify thorough`;
`walk shadow (closing)` 29.8 → 27.8 s, `protected-target-capture` 88.9 →
85.6 s), and parallelized `Object` JSON encoding and case-folded `NameRow`
generation in `derive source projection` (`expected-preparation` 22.1 →
21.3 s):

| Run | Previous (`perf-ultra`) | After (`perf-final`) | Change |
|---|---|---|---|
| The full Windows volume, converted and started from ReFS (`perf-final-clean-full`, VM with 24 GB) | 547 s (9.11 min) | 554 s (9.24 min; −11.8 s across the 4 targeted stages, +15 s ReFS `restore security` jitter) | `BOOTED-ON-REFS`, identical listing |
| 1-in-10 Windows fixture (`perf-final-clean-f10`, VM with 24 GB) | 120.6 s | 120.0 s | identical listing |
| Lived-in data volume, 23,137 objects (`perf-final-lived-in`, `-Check -Acceptance`) | 49.2 s | 47.1 s | −4.3%; `check and run: agree`, all acceptance checks passed, identical listing |

A sixth round (`perf/breakthrough-waves`, Waves 26–27) added an evictable 1 MiB
aligned `$MFT` page cache (64 MiB cap leased via `reserve_cache_ram`) for
stream opens under `--verify fast` plus a raw last-extent tail hint for
non-resident `< 4 KiB` tails (`plan and supply payloads` 30.9 → 20.0 s,
`shadow-placement` `device read`s 91,471 → 3,687 / −96%), and enabled
source-lane `AheadReader` for `DirectReadReceipt` reads alongside 4-lane
`RoutedPrefetch` with 64 KiB gap coalescing (`compare shadow with source`
49.2 → 44.3 s, `protected-target-capture` 85.6 → 81.8 s, `device read`s
108,298 → 34,761 / −68%; total run `device read`s 299,813 → 138,513 / −54%):

| Run | Previous (`perf-ultra`) | After (`perf-bt`) | Change |
|---|---|---|---|
| The full Windows volume, converted and started from ReFS (`perf-bt-clean-full`, VM with 24 GB) | 547 s (9.11 min) | 546 s (9.09 min) | −59.2% (2.45×) vs `r10-base-full`; −10.9 s in `plan and supply payloads`, −4.9 s in `compare shadow with source`; `BOOTED-ON-REFS`, identical listing |
| 1-in-10 Windows fixture (`perf-bt-f10`, VM with 24 GB) | 120.6 s | 118.3 s | −48.6% vs `g3a-fixture10`, identical listing |
| Lived-in data volume, 23,137 objects (`perf-bt-lived-in`, `-Check -Acceptance`) | 49.2 s | 47.0 s | −4.5%; `check and run: agree`, all acceptance checks passed, identical listing |

A seventh round (`perf/wave30-33`, Waves 30–33) read out-of-window `$MFT`
`ATTRIBUTE_LIST` extension records directly without evicting the sequential
scan's multi-MiB window (`NTFS: scan MFT records` 25.1 → 14.3 s,
`source-preparation` 93.9 → 85.6 s, `source-preparation` `device read`
15.39 → 1.59 GB / −90%, total run `device read` cut by 13.8 GB to 20.17 GB),
skipped `GetKernelObjectSecurity` pre-reads on freshly created shadow objects
(depth ≥ 2) and short-name links under `--verify fast` (`metadata: restore
security` 19.0 → 7.5 s), widened `GeneralFrozenPartition::ReadAhead` from 1 MiB
to 4 MiB (`MAX_IO`, zero extra RAM; `native-journal-preparation` 43.1 → 39.1 s,
`source-apply-before-handoff` 50.0 → 47.2 s), and deferred per-move
`FSCTL_GET_RETRIEVAL_POINTERS` queries on successful moves under `--verify
fast` to the end-of-placement complete mapping check:

| Run | Previous (`perf-bt`) | After (`perf-w30-33`) | Change |
|---|---|---|---|
| The full Windows volume, converted and started from ReFS (`perf-w30-33-full`, VM with 24 GB) | 546 s (9.09 min) | 541.5 s (9.02 min) | −59.5% (2.47×) vs `r10-base-full`; −13.8 GB total `device read`, −10.8 s in `NTFS: scan MFT records`, −11.5 s in `restore security`, −4.0 s in `native-journal-preparation`; `BOOTED-ON-REFS`, identical listing |
| 1-in-10 Windows fixture (`perf-w30-33-1in10`, VM with 24 GB) | 118.3 s | 124.9 s | identical listing (ReFS metadata variance) |
| Lived-in data volume, 23,137 objects (`perf-w30-33-lived-in`, `-Check -Acceptance`) | 47.0 s | 49.7 s | `check and run: agree`, all acceptance checks passed, identical listing |

An eighth round (`perf/wave34-39`, Waves 34–38) added a direct reparse-point
install and basic-info fast path for freshly created short-name links under
`--verify fast`, skipped `FSCTL_SET_INTEGRITY_INFORMATION` on 0-byte alias
files, cached parent `FileIdInfo` in alias creation, and widened `ALIAS_BATCH`
to 1,024 (`create short-name links` 23.6 → 17.2 s, `check recovered alias
links` 16.3 → 15.1 s); removed 64 KiB `storage.fill(0)` per object in
`extended_attributes_native::capture` (saving 27.6 GB of zeroing across the
three full walks), skipped `reparse_native::capture` when `FileAttributeTagInfo`
reports `FILE_ATTRIBUTE_REPARSE_POINT == 0`, and combined inline residual tail
reads with EOF probing into one `ReadFile` into a thread-local scratch buffer;
eliminated ~2.86 million redundant `SourceDirectoryHeader` JSON decodes and
`FileInventory` deep clones in namespace reconciliation and role classification
(`source-preparation` 85.6 → 79.7 s); widened `TAIL_BATCH` from 1,024 to 8,192
with overlapping span coalescing (`plan and supply payloads` 22.4 → 19.4 s);
and raised the evictable `$MFT` page cache cap from 64 MiB to 128 MiB while
enabling sparse-stream routed prefetch (`shadow-placement` 150.8 → 141.6 s):

| Run | Previous (`perf-w30-33`) | After (`perf-w34-38`) | Change |
|---|---|---|---|
| The full Windows volume, converted and started from ReFS (`perf-w34-38-clean-full`, VM with 24 GB) | 541.5 s (9.02 min) | 525.4 s (8.76 min) | −60.7% (2.54×) vs `r10-base-full`; −16.1 s vs `perf-w30-33-full` (`source-preparation` 85.6 → 79.7 s, `shadow-placement` 150.8 → 141.6 s); `BOOTED-ON-REFS`, identical listing |
| 1-in-10 Windows fixture (`perf-w34-38-1in10`, VM with 24 GB) | 124.9 s | 116.9 s | −49.2% vs `g3a-fixture10`, identical listing |
| Lived-in data volume, 23,137 objects (`perf-w34-38-lived-in`, `-Check -Acceptance`) | 49.7 s | 46.7 s | `check and run: agree`, all acceptance checks passed, identical listing |

A ninth round (`perf/waves-39-48`) took the profile of `perf-w34-38-clean-full`
apart stage by stage. Source inspection reads each MFT window's `$I30`,
small-stream and attribute-list ranges ahead on read lanes, opens the raw file
store from the rows it has just written, joins MFT names to index entries by
counting, hashes `$I30` evidence on a worker, validates the Windows rows on the
comparison's own decode and reads the source fingerprint beside short-name
planning (`NTFS: scan MFT records` 13.8 → 7.8 s, `observe source through
Windows` 16.5 → 11.5 s). The expected tree is projected on helper threads and
is not serialized again when this run opens what it has just written; its pages
are decoded back at creation instead (`derive source projection` 10.9 → 4.1 s).
Under `--verify fast` the payload verification takes its plan's observation
rather than looking at the shadow again, tail writes overlap the next batch's
reads, and placement's first mappings are queried on helpers (`plan and supply
payloads` 19.4 → 12.3 s, `verify payloads` 8.9 → 0.0 s). Fresh objects no
longer get a DACL protection write they already have; journal preparation
hashes staged batches as written and does not re-read OLD-zero source ranges.
The metadata sub-steps still trade time with one another from run to run.

| Run | Previous (`perf-w34-38`) | After (`w39`) | Change |
|---|---|---|---|
| The full Windows volume, converted and started from ReFS (`w39f`, `w39g`, `w39h-full-system`, VM with 24 GB, three clean runs of one build) | 525.4 s (8.76 min) | 440.2 s median (490.7, 437.5, 440.2 s; 7.34 min) | −85.2 s at the median, −34.7 s for the slowest run (`source-preparation` 79.7 → 52.9 s, `expected-preparation` 21.2 → 9.4 s, `shadow-placement` 141.6 → 121.0 s); `BOOTED-ON-REFS`, identical listing |
| 1-in-10 Windows fixture (`w39b-fixture10`, VM with 12 GB) | 116.9 s | 138.4 s | identical listing; run beside the data-volume set on a 12 GB VM, not comparable |

A tenth round (29 November 2026, the plan "fewer system calls, fewer page
faults, less waiting") counted what the run asks of Windows before it changed
anything (`perf.rs`: page faults and I/O per phase, `ops-steps:`, `threads:`,
`page-loads:`), then took out repeated reads and calls: one call per
positional read, kept metadata-page indexes, pooled read-lane buffers, checks
made once in fast mode, capture comparison and journal hashing on workers,
apply depth from measured throughput, parallel creation and placed-stream
checks, and Windows' SHA-256 on the lab CPU. The baseline is the build just
before (`8befffef`, the same counters); both builds were run three times on
the full volume, alternated or back to back with nothing else on the host.

| Measure, full Windows volume | Baseline (`speed-base-full-1..3`) | After (`speed-fin3-full-1..3`, `df9bcc46`) |
|---|---|---|
| `timing: TOTAL` | 452.7 s median (452.7, 432.7, 491.9) | 472.6 s median (569.9, 472.6, 459.4) |
| queries | 11.09 M | 8.96 M |
| read calls | 6.5 to 7.2 M | 5.4 to 6.0 M |
| seeks | 185,000 | 0 |
| page faults | 7.1 to 7.2 M | 6.8 to 6.9 M |
| 50,057 files, 512 MiB, 2 GiB guest (`lim3-*-50k`, baseline first) | 174.9 s | 172.3 s |
| 20,027 files, 512 MiB, 2 GiB guest (`lim2-*-20k`) | 46.8 s | 45.4 s |

The calls fell; the time did not. Runs of one build spread by 60 s on the
full volume and by 90 s on the 2 GiB guest (the same build took 208 s and
175 s for the 50,057 files: a guest that had run three conversions without a
restart left the ledger less memory), so no difference under about 30 s is
a result, and none was found. Three changes were measured slower and undone
or switched off: extent moves on several threads (placement 11 to 24 s
slower; `N2R_PARALLEL_MOVES=1`), opens relative to the parent
(`N2R_RELATIVE_OPENS=1`), and a descriptor-scan window sized from the mean
row (each of five passes read the whole 5.3 GB journal; now only below
4 KiB a row). The capture's comparing thread, which the read lanes wait on,
works 28.8 s of its 47 s step, and none of what it does is worth more than
6.3 s (1.4 % of the run): the plan's stop rule (the next item under 2 %) ends
the round there.

## A partition on the Windows disk, through a restart

A 6 GiB partition of 505 objects beside C: on Windows Server 2025, working
storage on an NTFS disk of its own (`wb3-converts`): 451 s of preparation in
Windows, most of it the minimal Windows made from the installation media,
then 54 s away (two restarts and the conversion) before Windows was back
with the partition as ReFS.

## Evaluating the 100,000-file workload

Three runs used the same 0.0.5 evaluation build on a four-vCPU Server
2025 build 26100 VM with 8 GiB of RAM. The 50 GiB source used 512-byte
sectors and 4 KiB NTFS clusters. The target was standard ReFS 3.14 with
4 KiB clusters. Each before listing contained 100,106 objects, and
each completed conversion or recovery compared with zero differences.

| Worker | Seconds | Peak sampled handles | Peak sampled private memory | Peak working storage |
|---|---:|---:|---:|---:|
| Conversion with the default budget | 769.1 | 200,298 | 2,189 MiB | 4.68 GiB |
| Conversion with `--memory-limit 1240` | 994.8 | 200,196 | 1,227 MiB | 4.74 GiB |
| Interrupted conversion with the same limit, through the last sample before the `apply-mid-ranges` cut | 783.2 | 199,368 | 1,230 MiB | 4.92 GiB |
| Resume with the same limit | 225.5 | 194 | 596 MiB | 4.92 GiB |

The closing shadow walk took 163.9 s with the default budget and 341.3 s
with the limit. The limited walk processed one object at a time, and most
stack samples in that step were Windows file opens. This step accounted for
177.4 s of the 225.7 s added by the limit. Protected volume observation took
206.7 s of the recovery.

The default closing walk observed 100,106 objects in 392 batches. The
limited walk made 100,106 individual observations. Its source walk and
final read-only verification still used helper threads. The retained trace
shows where batching stopped. A repeat also needs to count whether spare
reservations hit the total budget or the headroom kept for mandatory work.

The later Windows 11 development run
`constructor-stream-100000-1128-050838-fast` measured those refusal reasons
with 100,000 files in one directory and the 1,240 MiB limit. Protected target
capture recorded 1,080 refusals to retain mandatory headroom and zero
total-budget refusals. That phase still reported 100,006 parallel object
observations. Protected volume verification recorded 494 total-budget
refusals and zero headroom refusals. These are phase totals from a different
build and workload than the Server comparison above.

The default run set aside 4,228 MiB at startup and its adaptive reservations
peaked at 5,380 MiB. The limited conversion and recovery reserved at most
1,234 and 1,165 MiB respectively. The recorder captures whole-process I/O and
working-file lengths. The next size series will measure larger conversions
and recoveries for [#111](https://github.com/faratech/ntfs2refs/issues/111).

### Checking the displayed planning range

Among 79 retained, uninterrupted data conversions with an observed
preflight range, a matching independent listing and successful cleanup,
25 finished within the printed range and 54 finished sooner. This set
contains different builds and workloads. The 500,511-object Windows 11
case `completion-scale-client-500k-042355` printed 26 to 52 minutes and
finished in 1,809.6 seconds.

The 100,106-object Server pair did not run preflight. Applying the original
formula to its 236,418,908 logical bytes gives a displayed range of 6 to 11
minutes. Its default and limited conversions took 769.1 and 994.8 seconds.
The data harness records the displayed
range alongside a completed conversion's duration under `time_estimate`.

The original formula gave the same 17 to 34 seconds for a 50 GiB and a
10 TiB volume holding the same small fixture. To measure the cost of the
volume itself, the following runs used a 2 GiB Windows 11 guest, fast
verification and `-Content mixed -Check` on dynamic virtual disks. The
source and target columns give bytes per cluster. Each conversion passed
the independent listing comparison. The measurements include host load
and exclude stack sampling.

| Capacity | NTFS | ReFS | Seconds |
|---|---:|---:|---:|
| 50 GiB | 4,096 | 4,096 | 14.8 |
| 1 TiB | 4,096 | 4,096 | 25.8 |
| 1 TiB | 512 | 4,096 | 39.0 |
| 5 TiB | 4,096 | 4,096 | 69.0 |
| 5 TiB | 65,536 | 4,096 | 58.6 |
| 5 TiB | 4,096 | 65,536 | 24.3 |
| 5 TiB | 65,536 | 65,536 | 18.1 |
| 10 TiB | 4,096 | 4,096 | 159.9 |

The fixture contains 76 to 97 MiB of logical data depending on the source
cluster size. These runs measure the cost of large allocation maps and
metadata regions. They say little about throughput on a full disk.
For each 268,435,456 clusters (1 TiB at 4 KiB), the planning model allows
about two seconds for the source and nine for the target. It retains the
object and payload terms. Verification mode, memory pressure, the storage
device and the processor's hashing speed can all change the result.

### Measuring bitmap work on large disks

The stack profile of the 10 TiB fixture put most of the CPU time in
extent placement under the four SHA-256 calculations for each bitmap
reply. On x64 processors with AVX2 and without SHA instructions, a bitmap
of at least one full page now uses the Windows
[multi-hash API](https://learn.microsoft.com/en-us/windows/win32/api/bcrypt/nf-bcrypt-bcryptcreatemultihash)
when the provider supports it. The data, canonical bitmap, framed query
transcript and individual page digests remain independent. Both modes
check overlapping bytes and include the full reply in each page proof.

Four fresh disks were created with `-PartitionMB 10485760 -Content mixed
-Check` in the same 2 GiB guest, with 4 KiB clusters at both ends. The
order was batched, serial, serial, batched. The independent listings
matched in all four runs.

| Hashing | Conversion seconds | Seconds placing extents |
|---|---:|---:|
| Serial | 121.3 and 150.0 | 21.9 and 29.1 |
| Batched | 100.6 and 98.0 | 14.3 and 14.1 |

The two averages were 135.7 and 99.3 seconds. Host CPU load at the start
of each attempt ranged from 39% to 91%. These observations describe this
sparse fixture on one machine. The independent digest check on 128 one-MiB
replies took 1.19 and 1.23 seconds serially, 0.76 and 0.72 seconds batched.

The first reply of each of the two volume bitmap walks stays in the
source report. The two hex strings alone can exceed 4 MiB. The report
now accounts for their actual lengths separately from a file row, within
the same total evidence and memory limits. A 50 GiB 4Kn fixture that
previously stopped while writing the report converted under
`--memory-limit 256` with both fast and thorough verification. The peak
reservations were 167 and 250 MiB respectively.

### Planning file placement

The prealignment planner walks physical ownership in disk order. For
streams in logical order, one lookup counts both the collision and its
movable part. A comparison over 100,000 extents and 4,096 hints made
1,399,990 store reads, down from 2,799,980 for whole extents and from
2,424,986 with clipped tails. The move sequences were identical in each
comparison. These are lookup counts in a synthetic test.

### Checking NTFS transaction records

On a 2 GiB guest with 500,000 generated files and a 512 MiB converter
limit, the object ID and transaction step took 84.8 seconds. Stack
samples showed repeated reads and decoding of the raw inventory. That
profile came from a run that stopped later in extent placement.

For a modern NTFS volume, fast conversion now finds the transaction
directories and logs while it checks the markers. A second pass checks
both directories for children. It reads the six selected records
again by ordinal. In the 500,511-row regression test this reduced row
requests from 5,005,110 to 1,001,028 and produced the same transaction
report. The counts measure inventory lookups, not physical disk reads.

### Looking up a FILE number with little memory

On the same size fixture, a completed run under a 512 MiB limit sampled
about 645 seconds in `PagedRawFiles::ordinal`. The FILE directory loaded
585.59 GB of pages during placement and 426.13 GB during layout capture.
These totals include repeated reads of the same pages.

FILE number lookups now use the sorted store's sparse keys when available.
After both indexes are evicted, the reader tries its last two decoded chunks
before searching the full directory. It accepts only a matching key with
a checked record range. Entries split across chunks still go through the
ordinary reader. This uses the reader's existing memory reservation.

Opening a stream alternates between the user file and FILE 0, the MFT
itself. A search from the middle for FILE 0 displaced the user's entry
even with both chunks retained. The smallest possible key in a strictly
ordered directory can occur only at the start. The reader now checks
that entry directly.

The regression test looks up 4,099 consecutive records with gaps between
their keys, using 4 KiB pages and no optional caches. It counted 23,392
chunk decodes starting every search at the root and 256 reusing the
decoded chunks. Asking for each record, FILE 0, then that record again
took 454 decodes. These counts measure the work on those lookup sequences.

When the whole directory is resident, a lookup borrows it once and
checks each probed entry's range in the borrowed slice. A test with 511
records and 1,022 alternating hits and misses counted 8,696 cache borrows
with one borrow per probe and 1,022 with one per search. Both searches
reject an invalid intermediate record. The cold reader stays available
after eviction.

The payload route and NTFS allocation directories also support a search
for the first start beyond a physical position. During capture on the
earlier two-million-file fixture `dvq18two`, their readers decoded
307.69 GiB and 170.53 GiB respectively across 431,588 page loads. Those
figures include repeated decodes of the same pages. They cannot establish
how much data reached the disk.

These searches now use the resident directory, a recent page that covers
both sides of the answer, or the block indicated by the sparse keys. A
partial entry at the edge of a page cannot prove a boundary. If neither
the page nor an index is available, the reader searches the full directory.
The 4,099-record test removes both optional indexes and checks that
lookups bracketed by complete entries on one previously loaded page
require no new page decodes.

The interrupted two-million-file conversion described below recorded 133
route-directory loads (0.14 GiB decoded) and 2,090 allocation-directory
loads (2.41 GiB) during protected capture. The counters cover directory
pages only. Cache residency varies during a job, and these observations
provide no elapsed-time comparison.

The `WINAIDX1` data reader uses both of its paid chunk slots. A short-name
lookup usually alternates between a FILE record and its parent. With all
optional caches evicted, a test alternating between two such records 64
times decoded 128 chunks with one slot and two with both slots.

Two other changes reduce how much a lookup reads after eviction.
The expected tree (`N2REXP01`) targets 64 KiB pages when the validated
projection could pay for even one frame per record. A larger record
still fits up to the existing maximum. The tree's semantic digest is
independent of the grouping. The report (`N2RROW04`) can put each block's
file IDs and end record on separate pages from the much larger JSON rows.
Both readers still validate the file, its page index and every loaded page.
Use `page-loads:` to see the bytes processed by each reader. The count
includes data that Windows may have satisfied from its cache.

### The 10 TB Windows conversion

The [development notes](../CHANGELOG.md#008-development-notes) record a completed conversion of
a 10 TB Windows volume on its own disk. A console selection paused output
for 17 h 11 min of the 21 h 40 min elapsed time. That interruption makes
the elapsed time unsuitable as a release comparison.

In a separate [thin-clone rehearsal](https://github.com/faratech/ntfs2refs/pull/386),
the 10 TB Windows 11 layout had 383,341 objects. The before and after
listings matched. The clone retained the file system structures and
omitted large-file contents. The 10 TiB sparse fixtures below also test
large address ranges with little allocated data. For the controlled test
with a fully allocated 60 GiB file, see the next section.

### Data volume size and allocation

In `wrbench6dense` (#86), Windows 11 build 26300 converted a 100 GiB
virtual data partition from NTFS to Dev Drive ReFS 3.14 with 4 KiB
clusters. One file had 60 GiB allocated plus a 1 MiB named stream. A
second file had the same 60 GiB logical length but occupied only 2 MiB in
two ranges. The main payload stayed in place. Both listings covered 80
objects and 128,928,645,798 logical bytes with no unreadable objects or
differences. The subsequent use test passed.

The harness recorded 167.5 seconds for that converter process in fast
mode. The earlier phase total excluded part of the job. The process
reported peaks of 256 MiB of working set and 296 MiB of private memory.
The highest sampled working file total was 144 MiB. Two-second samples
can miss temporary files, so use `--check` to size working storage for a
new job. This run used a virtual disk and gives no physical-disk throughput
estimate.

The same layout also passed an interruption test with the x64 build
from `fcf1a7b8` (`dv27largeresume`). The lab stopped the worker at
`apply-mid-ranges` and resumed from the journal in a separate process.
The read-only check predicted that most file data could stay in place,
which the supply records confirmed. The independent listings matched
all 80 objects and 128,928,645,798 logical bytes, with no unreadable
entries. The volume stayed healthy through five remounts and the final
detach check reported no storage warnings. The external process samples
recorded up to 289.8 MiB of private memory during conversion and 19.6 MiB
during recovery.

### Memory use with millions of files

On a **2 GiB Windows 11 guest**, the x64 build from `d7b76bb1` converted
a 50 GiB virtual NTFS volume to Dev Drive ReFS 3.14 in fast mode. Both
filesystems used 4 KiB clusters. The fixture `dvq25two` contained two
million generated files in 2,000 directories. Both listings contained
2,002,026 objects and 4,724,987,376 logical bytes, all readable. Their
SHA-256 digests matched. A separate `compare --exact` check also found
zero differences with no allowances. The disk detached cleanly.

| Resource | Observed peak |
|---|---:|
| Process working set | 598.1 MiB |
| Process private memory | 741.7 MiB |
| Required RAM reservations | 616.3 MiB |
| RAM reservations including reclaimable caches | 1,311 MiB |
| Sampled working files, by logical length | 33.75 GiB |
| Open handles in the external worker samples | 60,274 |

The figures measure different resources and need not peak together.
The program sampled 8,084 handles at its own observation points. The
external trace caught a higher count during construction. Neither
sampler can bound a peak between observations. The capture and final
verification walks each moved 7,890 report blocks to working storage,
using 0.22 GiB and 0.33 GiB respectively. The working-file peak belongs
to this grouped, small-file layout. The planning estimate was 99.9 GiB
for 2,002,176 NTFS file records plus two copies of the data that had to
move. Use `--check` on the intended volume before sizing working storage.

A second **2 GiB** guest run (`dv27twocut`, x64 `fcf1a7b8`) exercised
recovery on a fresh copy of that layout. The lab stopped the fast-mode
converter at `apply-seal-recorded`, after the source writes and before
verification. A separate process resumed from the journal. It verified
2,002,026 file and directory mappings, completed the handoff and restored
the label and mount paths. Windows mounted the result as healthy ReFS
3.14 with 4 KiB clusters. Both independent listings were byte-identical.
An additional `compare --exact` passed with no allowances.

| Resource | Interrupted converter | Recovery process |
|---|---:|---:|
| Windows peak working set | 698.8 MiB | 438.5 MiB |
| Peak sampled private memory | 738.3 MiB | 471.5 MiB |
| Peak sampled handles | 63,420 | 200 |
| Peak sampled logical working files | 33.38 GiB | 33.38 GiB |

Recovery reused the existing working files, so the two storage figures
overlap. The external trace contained 5,932 conversion samples and 1,146
recovery samples. The interrupted worker never printed its final memory
summary. The recovery ledger reported 244 MiB of required reservations
and 1,033 MiB including reclaimable caches. Capture spilled 7,890 report
blocks (0.22 GiB) and the resumed verification spilled 7,890 (0.32 GiB).
Neither run establishes a memory ceiling for other directory layouts.

The wide-directory test `dv29widerollback` placed **500,000 files in one
directory** on the same 2 GiB profile. The harness stopped a fast
`--review` conversion halfway through the writes to the source. A new
process rolled the volume back, verified its original fingerprint and
returned healthy NTFS. The exact comparison covered 500,006 objects
and 1,181,362,268 logical bytes. There were no unreadable entries or
allowances. The Windows peak working sets were 595.6 MiB for conversion
and 55.1 MiB for rollback. The largest sampled working file total was
8.73 GiB. The two processes reached 17,995 and 151 sampled handles.

An earlier rollback on this layout stopped before replay. The writer
had used 1,138,713-byte pages and the recovery process chose a
1,087,983-byte page limit for new files. The reader now checks each
fingerprint store against the page width in the authenticated publication.
Larger original pages still have to fit the recovery process's current
memory budget. The ordinary readers keep their own limits.

The lab repeated that interruption on a fresh volume, this time passing
`--memory-limit 320` only to recovery (`dv29widecapped`). It verified the
original fingerprint and again restored all 500,006 objects exactly.
Recovery reported 85 MiB of required reservations, 94 MiB including caches
and a Windows peak working set of 54.3 MiB. These figures cover rollback
after the interruption. The initial conversion used the automatic budget.

The [earlier interrupted conversion](https://github.com/faratech/ntfs2refs/blob/archive/docs-0.1.0/docs/completion-plan.md#payload-and-resource-evidence)
on a 22 GiB guest reached the apply seal, then resumed in a new process.
The independent comparison covered all 2,002,026 objects and 4,724,987,376
logical bytes. There were no differences or unreadable entries. The
original worker peaked at 2,003,422 handles, 15,900 MiB of private memory
and 50.8 GiB of logical working files. These figures describe the older
constructor in `scale-compact-constructor-1128-1836-2m-resume`.

The fresh constructor now keeps ordinary file handles in a window. When
transferring them to metadata completion in object order, it chooses the
smaller RAM reservation for the identity index where working storage is
available. A presence bitmap with a count before each 64 objects locates
the corresponding record. Each record carries the object number, the full
volume serial and the 128-bit file ID. The run reserves the file before
transferring any handle and verifies each page against the digest held in
memory when it loads that page. Reopening a handle still verifies the ID
and volume. A parent-first metadata recovery keeps its sorted RAM index.

For 2,000,001 file handles among 2,002,026 objects on x64, the resident
index takes a 56,065,564-byte reservation. The paged alternative charges
1,314,304 bytes of RAM for the window, presence map, page digests and
overhead, plus 56,000,028 bytes of working file data. These figures cover
the identity index alone. Open handles, pinned reparse points and query
workspaces have separate leases. The constructor also grows its registry
of leases as it fills, so several files sharing one allocation no longer
require bookkeeping proportional to the projected file count.

The constructor empties its temporary record stores after their last
use. At the first check of a closed working file, the hash buffer follows
the length observed on the held handle, up to 4 MiB. An emptied file
needs no data buffer, even if it once held millions of records. Its
digest and identity still have to match, and a change in length during
verification still stops the run. If a file fails to close, a later
request to register a file in that group names the first unfinished file.

During shadow allocation, earlier jobs could retry a speculative batch
for nearly every file. One 2 GiB run cut 1,973,348 batches in this step
alone. The constructor now bases spare grants on the current allocation
pass. If even the first file cannot be prepared ahead, it creates one
round in order before trying again. The ordinary path still reads and
checks every object, including a row that speculative decoding refused.

The memory ledger reports reservations. These examples explain how to
interpret them on a large tree.

| Stage | What determines the reservation |
|---|---|
| Source observation | Both row directories are prepaid at full width. Where the record location, chunk count, row length and repeat flag fit together, each entry takes 8 bytes instead of 24. Two compact directories save about 61 MiB for two million objects. |
| Payload supply | The plan lives on checked working pages. The current batch and any prefetched batch hold their own leases. A serial write pays for its actual data, path, stream name and the source check. |
| Checking names | For short records a 32-way merge with 64 KiB pages reserves 10 MiB for readers. The output writer is paid separately. Long records or tighter page-count limits can require larger pages. If the preferred group does not fit, the merge takes fewer readers, down to two. |
| Capturing the layout | Each expected content digest occupies 17 bytes, including the presence flag. The report still encodes the same hexadecimal strings and nulls. |
| Verifying contents | Rows held in blocks stay immutable. Verification checks each known stream against its digest, and only mutable rows need storage for a retained copy. |

If the constructor cannot reserve the working file for closed placeholders,
it can hold records on separately paid memory pages. It retries working
storage at the next page boundary. A file write failure or a damaged
record still stops the run. Look for `placeholder records:` in the
diagnostic log to distinguish a temporary reservation refusal from a
persistent shortage.

For a ReFS walk whose row slots alone would exceed the admitted RAM, the
converter requests its working file before it gathers a query batch. It
writes completed blocks in order and retains the existing read window.
The first refusal to create the file is logged. A temporary shortage of RAM
or working space can be retried when a block closes or memory is reclaimed.
An error writing an admitted file still stops the job.

The read-only verification report can be larger than the earlier capture.
In a 2 GiB guest the report reached its file allowance after 1,445,866
objects. Keeping subsequent rows in RAM exhausted the available commit
before the handoff (#481). For walks whose row slots exceed the RAM budget,
the writer now requests a separate lease for a zlib encoder and one output
page. It can retry at a block boundary if the lease was unavailable. It
keeps a chunk raw whenever compression would not shrink it. A tight
reservation measures the encoded records, including the unchanged identity
records and page framing, before writing.

The reader uses the original lengths in the writer's in-memory index and
accepts only complete chunks with exactly those lengths. The file digest,
page checks and independent identity lookups still apply. Only this
process's temporary report uses the encoding. The journal and recovery
file formats, scratch allowance and commit reserve are unchanged.

The first object of each batch has a required reservation. Later objects in
a paged walk use spare RAM. When even a second object does not fit, the next
objects are taken individually for the remainder of one scheduling run
before another batch is tried. A failed speculative decode is always tried
again in order as a required decode. Look at `batches cut short for memory`
alongside the object count and the rows written to working storage.

In fast mode the closing walk can check the last partial cluster of each
allocated stream even when the complete list of expected tails exceeds
the cache budget. The current batch takes its records from the held
provider in the same order used by the counting pass. The checks still
cover stream names, offsets, lengths, identities, contents and EOF.
Thorough verification and `--recheck-everything` retain the separate pass.

### Cost of optional NTFS moves

For 4 KiB to 4 KiB fast data conversions, the online inspection counts
all eligible initialized bytes. Skipping a separate planning pass requires
space for four times that count above the ordinary working estimate and
reserves. The cost model allows 2 ms per move and four transfers at
64 MiB/s for a copy. It charges each extent large enough to benefit from a
move at its full copy cost, even when only part might collide with ReFS.
That total must be less than a quarter of the time just spent inspecting
file records. A tie or missing scan timing keeps the detailed plan if
there are any such extents. The decision is recorded with the estimates
in `ntfs-prealignment-estimate`. It has no role in frozen admission.

### Windows trust-label inspection

Windows preparation reserves 96 MiB of memory and 128 MiB of working
storage for trust-label repair. On a small machine the remaining memory
can fund fewer handle slots than the initial estimate. A fresh plan can
trim spare slots after paying for rows, pages and the index. It keeps
measured demand and reports any adjustment in `windows-budget:`. A
saved plan must still fit with exactly its recorded allowances.

The existing full Windows drive logs recorded 3.6 and 3.9 seconds in
`shadow-original-trust-label-repair` out of 1,186.1 and 3,097.4 seconds
of timed phases. A standalone Windows image recorded 2.3 of 1,439.5
seconds. These runs had different resource conditions. The entire repair
accounted for at most 0.31% in those records. Walking the security tree
twice is only part of that cost. Fast conversion reuses an identical
reference within one frozen checkpoint. It still checks both Object
Tables and each checkpoint independently.

### How much of a volume the capture compares

The `capture-selection:` line gives exact byte counts from the frozen
target. `allocated_bytes` covers clusters in the Windows allocation bitmap.
`anchor_bytes` covers the raw metadata anchors and `raw_read_coverage_bytes`
covers the ranges the raw inspection read. These can overlap. The converter
takes their union as `required_bytes`, then subtracts only the file data
proved to be in place. The result is `compare_bytes`.

For a drive conversion, the comparison examines both the original and
the composed candidate for those ranges. Equal bytes need no journal
entry. A standalone writer must also materialize the in-place bytes in
the independent output. Neither the size of the literal file nor the
number of bytes read by a worker describes the selection by itself.
The portion of the partition covered depends on the formatted volume,
its allocation and file placement. No fixed fraction is reserved for it.

Three fast standalone correctness cases illustrate the difference. Each
source held seven entries including a 48 MiB test file. In each case the
required union exactly matched the allocation bitmap. The anchors and
inspection reads added no ranges outside it. All three independent
listings matched with zero differences.

| Partition | ReFS cluster | Allocated and required (bytes) | In place (bytes) | Compared (bytes) | Compared share |
|---|---:|---:|---:|---:|---:|
| 2 GiB | 4 KiB | 857,608,192 | 51,380,224 | 806,227,968 | 37.54% |
| 2 GiB | 64 KiB | 861,536,256 | 0 | 861,536,256 | 40.12% |
| 10 TiB | 4 KiB | 58,705,448,960 | 51,343,360 | 58,654,105,600 | 0.53% |

The 10 TiB image was mostly empty. Even there, the Windows allocation
map requires coverage far beyond the files' contents. Skipping its
zero-filled ranges based on the size of the host file would lose that
coverage. The lab checks the union against the published partition size
and records these counts in `capture_selection` in the image verdict.

### Choosing a VHDX path

The direct writer must materialize and verify the entire required ReFS
layout. On a 10 TiB sparse partition in a 326 MiB dynamic image this meant
58,705,448,960 bytes, including zero-filled metadata ranges. The independent
listing matched. The two extra passes took 43.6 s to supply the bytes and
38.2 s to read them back on that attempt. For a dynamic container at most
1/1024 of its selected partition's size the converter prefers a private
copy if the working estimate and two container lengths fit beside the free
space reserve. This is a planning heuristic. The usual conversion on that
copy still needs an actual frozen admission, journal and protected checks.
On ReFS, an eligible block clone takes precedence.

## End-to-end optimization criteria

The [build and allocator comparison](https://github.com/faratech/ntfs2refs/issues/385)
still needs matched full-volume timings for the normal release,
`release-max`, profile-guided optimization and `mimalloc`. The
[capture measurements](#how-much-of-a-volume-the-capture-compares)
describe byte coverage. Use the criteria below for the separate
[whole-job comparison](https://github.com/faratech/ntfs2refs/issues/441).

The comparison reference is the release build of `541f55f7`. Keep the
architecture, toolchain, machine, storage arrangement, available memory,
fixture, verification settings and optional listing choices matched. For a
standalone VHDX, the reference covers copying the original to private
storage, attachment, the drive conversion, verification, detachment and
publication. Timing only the drive command would omit the cost of making
an independent image. The independent acceptance listing on each side is
outside the job clock.

Judge dedicated physical data disks, offline Windows, NTFS-hosted images
and ReFS-hosted images independently. For each scenario, take the median
of paired candidate/reference active-time ratios. Require three undisturbed
pairs, or five when the spread of the times or ratios exceeds 10% of their
median. The target in each route is a geometric mean ratio of at most
0.70, with at most 0.90 for each of the large-volume and many-file
families and no scenario over 1.05. These are targets. A missing family,
an unmatched reference, a failed conversion or a differing independent
listing cannot qualify a route. A sparse 10 TiB image exercises address
and bitmap scaling. It does not measure ten terabytes of populated data.

[The lab guide on GitHub](https://github.com/faratech/ntfs2refs/blob/main/lab/README.md#comparing-complete-jobs) describes how to
score saved trials. The calculator keeps virtual data disks in a separate
lab series. Always report recovery qualification, memory-limit failures and
restart overhead separately from the paired times.

## The cycle: checks and gates

`lab\Invoke-Checks.ps1` is what a commit has to pass as source code, and
`lab\Invoke-GateRound.ps1` what its build has to pass in the lab. On the lab
host, each from nothing:

| | Before the retired lab code was removed | After |
|---|---|---|
| Rust in the tree | 316,500 lines, 114 executables | 277,000 lines, 3 executables |
| Test executables built by a test run | 176, 111 of them without a test | 20 |
| All tests, built and run | 289 s | 116 s |
| of that, running the tests | 91 s | 11 s |
| Clippy | 78 s | 61 s |
| Executables in release mode | 73 s to compile all, 253 s to build the two that ship | 248 s to build all three |
| All checks | 11 min 45 s | 7 min 15 s |
| A gate round | 1 h 32 min, each set started by hand | 1 h 34 min, one command |

Most of what a check run still takes is one optimised build of the two
crates, about four minutes, and one unoptimised build for the tests. The
hashing crates are compiled with optimisation for the tests as well: without
that, one test took 28 of the 29 seconds the library's tests ran.

A gate round is as long as its three parts, which cannot share the host: the
fixtures beside the data-volume cases (41 min), the full Windows run by
itself (27 min), the Windows Server cases (26 min). The command saves the
attention, not the minutes; those come down as conversions get faster.
