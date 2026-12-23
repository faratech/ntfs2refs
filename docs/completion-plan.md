# Completion tracker

The functional priorities come from [#148](https://github.com/faratech/ntfs2refs/issues/148).
Publication, licensing and expansion of supported profiles are owner decisions.

## Build and release status

The [changes in 0.1.0](../CHANGELOG.md#010) since the
[0.0.9 prerelease](https://github.com/faratech/ntfs2refs/releases/tag/0.0.9)
fix the cleanup of the working disk on a fully busy PC. The
[changes in 0.0.9](../CHANGELOG.md#009) fixed the bugs found in a review
of the converter. The
[changes in 0.0.8](../CHANGELOG.md#008) added diagnostic safeguards,
standalone VHDX conversion, the updater and ARM64 packaging. Each
[0.1.0 archive](https://github.com/faratech/ntfs2refs/releases/tag/0.1.0)
contains the qualification report for its own signed binaries.
Identify a build by its commit and executable hashes when interpreting
the results below. A passing pull request does not qualify a signed release.

## Current Windows coverage

The [operating guide](cli-workflow.md#convert-an-installed-windows) covers
two ways to convert an installed system. Windows 11 build 26300 has passed
both. The single-disk case `runc-convert3` started from the running Windows
installation and completed in WinRE. The offline case `pp0441` converted
from a second installation and verified the desktop with Secure Boot on.
The later timeout in [#408](https://github.com/faratech/ntfs2refs/issues/408)
leaves that run's desktop unverified. Converting a data partition beside
Windows is a separate test.

See [remaining qualification](../README.md#remaining-qualification) for the
open hardware, platform, integrity and performance questions. Use the
linked issue and its evidence to interpret the older milestones below.

## What each check establishes

- A [release rehearsal](../.github/CI.md#the-release) qualifies the signed
  x64 and ARM64 packages separately. Each architecture runs its deterministic
  native cases and five seeded soak profiles. The workflow verifies both ZIPs
  and their provenance before publication. Leave `publish` off for a rehearsal.
- The hosted release reports contain no private Hyper-V cases, platform
  profiles or recovery matrices. Those require [separate lab evidence](../.github/CI.md#private-hyper-v-runner-setup).
  A lock screen alone cannot establish a Windows desktop boot. A skipped
  listing cannot establish file preservation.
- The [end-to-end speed target](performance.md#end-to-end-optimization-criteria)
  in [#441](https://github.com/faratech/ntfs2refs/issues/441) requires matched
  successful jobs for each route. A passing release or a reduction in page
  reads cannot establish the elapsed-time improvement.

## Historical baseline

`8249357cf492676204980bd82a95a25310fa9930` is the audited commit and the commit behind the existing `0.0.5` tag. The [main CI](https://github.com/faratech/ntfs2refs/actions/runs/45898738526) passed 16 jobs, including 13 deterministic native cases. That evidence applies to its own binaries.

[Hosted CI for the integration checkpoint](https://github.com/faratech/ntfs2refs/actions/runs/46152084695) passed all 17 jobs at `3184dcf602cab4f68655431927578590323c9dd1`, including 13 deterministic native cases and both x64 and ARM64 builds. The subsequent built-in listing change has its own development receipts below.

The [signed rehearsal](https://github.com/faratech/ntfs2refs/actions/runs/45937912198) passed signing, all deterministic native cases, and all five soak profiles. The public coordinator dispatched the [private job](https://github.com/faratech/ntfs2refs-qualification/actions/runs/45939700725) before failing on an unquoted JSON field list. The private job separately stopped because `reference-b` was running. These failures prevented packaging. Verify the new candidate's tag, commit and executable hashes throughout a fresh rehearsal.

The audited revision included the substantive work from #287, #288 and #291.
The integrity sampling proposal in [#301](https://github.com/faratech/ntfs2refs/pull/301)
closed without merging. The current [integrity window checks](../lab/IntegrityWindowProof.ps1)
verify that CPU load overlapped the operations under investigation.
Keep the deterministic thorough-resume regression for seed `934383016`.

The plumbing change passed the workflow and private-coordinator checks, the existing release-evidence validator tests, and all locked workspace tests. Standing runs `rpl0036-fixture10` and `rpl0036-admin-fixture40` used the unchanged signed executables from rehearsal `45929856792-1` and matched their listings.

The hosted-verdict change shares its pass policy across the runner and consumers. The archive checks the four-hour campaign receipt and all 111 ordinary Hyper-V gate cases. In disposable Server run `hosted-verdict-005012`, the clean signed-binary round matched its listing and passed with a completed event query. The deliberate event-query failure exited 1 after an identical listing, with before/after manifests and verified private failure material retained by the runner. The public release evidence tests exercise event and cleanup failures, missing gate cases, and incomplete or modified soak logs. Both standing fixtures in `hrv0100` matched their listings using the shared case inventory and signed executables from `45929856792-1`.

The unsigned [scheduled soak](https://github.com/faratech/ntfs2refs/actions/runs/46000668891)
on `e3a3207b9db0035fc2c9ecd96386d96ffa9fe97d` completed all five
four-hour profiles. The audit checked the binary hashes, campaign receipts,
seed order and round verdicts. It verified 776 rounds and 522 interruptions.
The next signed candidate requires its own soak evidence.

## Work and evidence

| Package | Evidence reviewed | Remaining acceptance |
| --- | --- | --- |
| Baseline and scope | [Main CI](https://github.com/faratech/ntfs2refs/actions/runs/46011065393) passed 17 jobs at `cff8dcc8`. Review notes below retain earlier conversion and release identities. | Reconcile any newer main or lab data before a promotion decision. |
| Release plumbing | The package pipeline verifies archive hashes and provenance for both architectures. | Verify each signed candidate through packaging before enabling publication. |
| Test verdicts and retention | The runner and verifier share integrity and cleanup checks. The audited unsigned soak covered 776 rounds from its own build. | Bind each report to its executable hashes. Keep private test results separate unless the binaries match. |
| Transformation recovery facts | Main pins immutable dispositions. Separate-process development attempts covered damaged optional reports, damaged authoritative facts, legacy ordinary resume, and legacy SVI rollback. | Complete exact-candidate native recovery across each claimed transformation. |
| Transformation acceptance | [PR #338](https://github.com/faratech/ntfs2refs/pull/338) closed without merging. The current [lab cases](../lab/GateRoundCases.ps1) cover recovery for WOF, EFS, Cloud Files, ProjFS, SVI and Deduplication. | Verify these cases on fresh fixtures, including genuine provider and legacy environments where required. |
| Lifecycle completion | Native Windows 11 development runs covered pre-handoff resume and rollback, torn handoff, durable-handoff recovery, and rollback after forced verification failure in both modes. The current WinRE runner completed a v1 conversion and resumed or rolled back interrupted v1 applies. The public shared-disk route requires WinRE. Direct live apply is refused before source writes. | Complete the exact-candidate native matrix, including an automated fast durable-handoff rerun. Complete late handoff and native tests before exposing direct live apply. |
| Integrity controls | The retained loaded native and converted controls each proved two load windows and reported zero scoped serious events. The [native remount crashes](https://github.com/faratech/ntfs2refs/issues/324) occurred before conversion on a Windows-formatted volume. | Keep the matching native controls and retain any crash dumps for [event 131](https://github.com/faratech/ntfs2refs/issues/253), which remains unexplained. |
| Bounded resources | [Grouped conversion and separate-process resume on 2 GiB](performance.md#memory-use-with-millions-of-files) each matched 2,002,026 objects exactly. A separate test with 500,000 files in one directory passed mid-write rollback and source fingerprint verification. | Track rollback at the larger grouped count and distinguish it from a single directory containing two million entries. |
| Platform and physical storage | The combined verifier checks the observed Windows revision, allocation units, sectors and file records for required profiles. The 100 GiB and 500 GiB virtual payload cases are prepared. | Run the profiles and payload cases on exact candidate bytes. Qualify a designated disposable physical disk after it is supplied. |
| Product and release | The guide describes preparation effects, consent, the verified handoff and resource admission. | Verify the two signed archives against their own reports. Claim private profiles only when their evidence is present. |

The local release-mode build receipt is under
`.lab/builds/completion-boundaries-1127-120629/`. Its source patch SHA-256 is
`7cd2bd012080540d2e8942c8f4c8b2528e30b52243a8dc7ecb48a62262c50185`.
The workspace test receipt in `workspace-tests-121704/` identifies its own
source patch. Its log records 1,220 passes, zero failures and 15 ignored tests.
Both receipts identify local development work. Native and signed-candidate
qualification are assessed separately.

### Transformation recovery evidence

Server 2025 attempts `rfacts-013304-v4-svi-resume` and `rfacts-013304-v4-svi-rollback`
matched their independent listings after new-process recovery with a malformed
optional report. The v4 resume recorded three SVI omissions. A separate
`rfacts-damage-014127` worker refused a truncated authoritative artifact and
resumed after the original bytes were restored. Legacy publication attempts
`rfacts-013304-v1-ordinary-resume` and `rfacts-013304-v1-svi-rollback` also matched
their independent listings. The development converter SHA-256 was
`ad386e88ec2c9f388dbed77b2304eb729aefc5d177ea48211e261e3368040305`.
The Server fixture refused to create WOF content through `compact.exe`.
Windows fixture round `arf0136` passed all five cases with the same converter.
It included separate workers at mid-apply, the recorded apply seal, and
the sealed handoff.

Windows 11 attempts `rfacts-wof-015451-resume` and
`rfacts-wof-015451-rollback` used the same build. They passed strict
listing comparison with a malformed optional report. The resume verified
all four WOF compression algorithms, and rollback restored exact NTFS.

On Windows 11 build 26300.9457, the build from main commit `c3e97b2f`
passed exact Cloud Files rollback and SVI resume in round `features-062914`.
Both recovery workers started after the apply hold with a malformed
optional report. The SVI worker verified three recorded omissions. The
converter SHA-256 was
`1233e986aac990aedc34a33328c1e0eaf5c0b80be55148cfdff69cdffcae0d00`.
The Cloud Files verdict used the listing taken after hydration. The prior
harness exported the before-hydration listing with the final listing, so
those two exported files alone cannot reproduce its exact comparison.
The release gate now requires the recorded after-hydration baseline, and
the harness exports it alongside the original listing.
That Windows 11 control OS refused to enable Client-ProjFS with DISM error
775. Those cases stopped during fixture creation. The historical Server
ProjFS verdicts retain their original platform and build identities.

The frozen development manifest tool with SHA-256
`853506bf4304228aa7663d18be3e8fbf23da2b37c838398848de132d5a492b27`
rechecked six retained manifest pairs. EFS and WOF resume and rollback,
SVI resume, and Server ProjFS provider-down omission showed zero differences.
The Cloud Files rollback pair exported by the old harness showed 15
differences when compared with the before-hydration listing. The original
verdict reported an exact match against the later listing. The recheck
records identify and hash each input pair and retain the historical
converter hash. New native runs with the frozen converter are still due.

The candidate gate includes separate-process provider recovery and exact
provider-down omission paths. The Windows Server deduplication fixtures
cover conversion, resume and rollback. They check the four fixture files'
hashes through the native filter after optimization and again on the
returned volume. These cases still need native runs on a signed candidate.

Windows 11 attempts `completion-efs-v4-042626-resume` and
`completion-efs-v4-042626-rollback` used converter SHA-256
`d0b2982dfdceb522d6907e725ead41086bc18bfa4373b7c1d5bfce978a7ab8fc`.
Both verified the ACLs on the retained plaintext copy and shadow under a
scratch parent with an inheritable Everyone grant. Fresh processes
recovered both runs with a malformed optional report and matching
independent listings. The missing-key case refused conversion and matched
the untouched source listing. The two standing `pefs0402` boot fixtures
also matched their listings with the same build.

### Integrity evidence

The development run `completion-integrity-020116-event-131` matched its
independent listing, ran the 4,000-entry workload, remounted five times
and verified post-reboot writes. Completed host hash batches fell inside
both the fill-and-delete and remount windows after applying measured clock
bounds. Windows reported no serious ReFS events or guest bugcheck in this
run. The disposable guest rebooted with its small-dump configuration and
a system-volume pagefile. Actual dump retention still needs a bugcheck
sample. Native idle control `completion-native-control-032528-idle`
also passed five remounts and the reboot checks. The historical event 131
and earlier native control failures remain open.

The first loaded native control completed its remounts and Windows logged a
reboot, but PowerShell Direct could not verify the post-reboot workload. Its
scratch container and guest event logs were retained. Loaded native control
`integrity-reconnect-061653-loaded` passed five remounts and verified
post-reboot data and writes after closing the old guest session before
connecting to the new boot. The control observed zero guest bugchecks and
zero serious ReFS events. The host completed 10 hash batches during fill
and delete and 11 during remount. The event record identifies the test
window and partition and preserves the original event XML.

The matched converted case `integrity-match-062247-converted` used the
same Windows 11 and 4 KiB Dev Drive profile. It matched the independent
listing and passed the load, remount, reboot, and post-reboot write checks.
Both runs recorded completed storage observations and cleanup. The
converter SHA-256 was
`68c28a9eab5e7ae3da27c1cd14e91dd95a88bcf83a181dbc1892603ab3e70d27`.

The private gate now records the mounted partition before verifying
detach of that partition's guest VHDX. Event collection closes after
detach and the raw XML is saved before the backing file is deleted.
Missing detach evidence, a target Disk event 51 during detach, or a
Disk event 51 in that phase with unresolved device identity fails
qualification. The release validator checks that evidence independently.
The synthetic regressions cover the raw event parser, incomplete
windows, and target, unrelated and unresolved disk identities.

The native 2 GiB control `detach-evidence-1128-060559-native` and the
50 GiB converted case `detach-evidence-1128-060559-converted` passed
post-reboot reads and writes, verified detach and cleanup. Both event
windows included detach and had zero Disk event 51 warnings in that
phase. The converted case matched all 25,006 listed objects at the
1,240 MiB converter limit using SHA-256
`46516d742e3fde7d7aa5f23f4abb33fcb0264d8ff7c21740be424fa69f734b29`.
Detach took under two seconds in both rebooted attempts. These samples
leave the earlier delayed detach and warnings under investigation.

## Scale fixture and Server availability

Server attempt `completion-scale-015637-2m-preflight` built 2,000,000 files
in 2,000 directories with 4,506 MiB of logical data. The guest's licensing
service shut down Windows after creation and before preflight produced a
verdict. The 50 GiB NTFS fixture was retained as a 7,319,060,480-byte VHDX.
The guest reported an expired Server evaluation. Server activation work
was deferred at the owner's direction.

Windows 11 attempt `completion-scale-client-preflight-033455` checked a
differencing child of that retained fixture. Converter SHA-256 was
`ad386e88ec2c9f388dbed77b2304eb729aefc5d177ea48211e261e3368040305`.
The check took 2,194 seconds and returned a resource admission refusal.
It estimated 19,804 MiB of memory and 99,582 MiB of working storage, with
6,941 MiB and 115,966 MiB respectively available at the final check.
The sampled preflight worker used up to 3,209 MiB of private memory and
338 handles. Conversion and recovery at this count remain unmeasured.

Readiness attempt `scale-split-ready-1128-000427` used a 104 GiB dynamic
scratch VHDX on C: and retained its records and baseline on D:. The guest
mounted ReFS scratch with 104,453 MiB free. With the host reserve applied,
the VM received 18 GiB and the guest reported 15,874 MiB available. This
sample had enough working-volume space for the previous 2m estimate and
3,930 MiB less available guest RAM than that estimate required.

The scale report validates host storage observations from fixture creation
and each separate worker. It records the lowest observed free space on each
host volume. The worker summary records the digest of the trace it measured.
Checks with live host observations and a retained 100k trace rejected missing
recovery samples, a failed volume query, and missing or changed trace bytes.

`-GuestRecordsOnScratch` puts the guest's worker files and both
independent manifests under `S:\datalab\records`. The host verdicts
and copied manifests stay in the normal attempts directory. The scale
matrix can select this with `-ScaleGuestRecordsOnScratch`. Its storage
receipt also reports the initial and peak allocation of each backing
file. On the retained 500k trace, the scratch VHDX peaked at 21,828 MiB
of host allocation and the control OS differencing disk at 5,668 MiB.

The current 12 GiB control guest reported 10,583 MiB of free physical
memory and 11,668 MiB of available Windows commit before the next scale
probe. The historical two-million-file default check sized its budget at
19,804 MiB. Available commit still falls short of that size even when
the default run can use the page file.

Attempt `scratch-records-resume-1128-062455` verified the scratch
records path with 25,000 files in one directory. It reached the
`apply-seal-recorded` hold and resumed in a separate process at
1,240 MiB. The independent comparison matched all 25,006 listed objects
and cleanup passed. Both worker paths and guest manifests were on S:.
An earlier probe had stopped before conversion when the host treated
the guest's S: path as a local drive. The harness now joins guest paths
without looking for that drive on the host.

### Payload and resource evidence

The independent manifest verifier now compares ordered, unique paths
directly. Unordered or duplicate paths use the existing map lookup.
It also borrows names for hard-link groups. The ordered scan preserves
the exact and declared comparison rules, including short names, missing
or new objects, and hard-link sets. Both decoded listings still live in
memory during comparison.

Three runs per mode used the retained 500,511-object listings from
`scratch-records-grouped-1128-062455`. The ordinary comparison used
the before and after listings. The exact comparison used the before
listing on both sides. The original and revised binaries produced
byte-identical reports in each mode. The median working-set peak went
from 700.8 MiB to 670.5 MiB in both modes. Median sampled private
memory went from 716.3 to 694.2 MiB for the ordinary comparison and
from 722.3 to 694.2 MiB for the exact comparison. The workspace suite
passed 1,227 tests with 15 ignored. The reports and binary hashes are
in `.lab/builds/manifest-ordered-scan-1128-0751/`.

The verifier now counts every difference and retains only the first
500 details in the original report order. The plain-conversion verdict
also checks failed paths outside the displayed details before counting
successful ledger rows. The workspace suite passed 1,229 tests with
15 ignored, including stable tie order and an undisplayed ledger failure.

A synthetic mismatch probe compared the retained 500,511-object source
listing with an empty listing. The ordinary and exact modes retained the
same totals of 500,509 and 500,511 differences, respectively. Three
runs per mode produced byte-identical reports before and after the
change. Each retained 500 details. The median peak working set went
from 433.3 MiB to 337.7 MiB in both modes. The clean archived comparison
reports also matched byte for byte. Raw samples and binary hashes are
in `.lab/builds/manifest-bounded-differences-1128-0804/`.

The manifest CLI streams ordered, unique listings through the same
ordinary and exact record checks. It retains hard-link membership
where present. Declared short-name aliases, unordered or duplicate
paths, and plain-ledger inputs use the full comparison. The workspace
suite passed 1,230 tests with 15 ignored, including rewind after a
short-name alias and matching the hard-link verdict.

On the retained 500,511-object data, three runs per mode produced
byte-identical reports. Median peak working set fell from 670.5 to
4.6 MiB for the ordinary clean pair and from 670.6 to 4.7 MiB for the
exact comparison. The synthetic mismatch against an empty listing
retained the original counts and reports. Its corresponding working
set fell from 337.7 to 4.8 MiB in both modes.

A separate exact comparison of two million synthetic records produced
identical reports before and after the change. In one run per build,
peak working set fell from 2,176.1 to 4.7 MiB. This is evidence for the
independent comparer at that count. The native conversion and recovery
baseline is still pending. Reports and binary hashes are in
`.lab/builds/manifest-stream-1128-0817/`. The generated 652 MB input
is in the comparison's temporary directory on C:.

The manifest CLI also emits capture records in path order from bounded
batches. Its worker buffers are reused throughout the capture. For
output on a separate volume, it stages the listing until capture
succeeds. An existing destination receives the completed bytes through
that file, preserving its permissions. Output on the volume being
observed uses the complete-capture path. The path enumeration still
scales with file count.

The workspace suite passed 1,232 tests with 15 ignored, covering
ordered emission, batch size, worker panic, writer failure, and
preservation of an existing listing on capture failure. The release
tool `3af5e5c58bacbb6da1e5245030f276452ce9814456ce31537f8d5eeb890abfc6`
captured 25,006 objects before and after the read-only check in
`ordered-capture-check-1128-084408` on the 8 GiB Windows guest. A staging
file on S: was observed while capture ran. The exact comparison
reported zero differences and cleanup passed. The VM's 12 GiB startup
setting was restored. Tool and test receipts are in
`.lab/builds/manifest-ordered-capture-1128-0835/`.

The converter's `--compare-listing` now uses the same capture and comparison
as `lab-volume-manifest`. It flushes both listing files to disk and records
the source root's case mark during capture. The ordinary path reads the two
listings incrementally. Short-name alias and plain-ledger comparisons still
load both listings. The workspace suite passed 1,233 tests with 15 ignored.

In `built-in-compare-1128-090429`, the 8 GiB Windows 11 guest converted
25,000 files in a single directory with `--memory-limit=1240`. Both the
converter's report and the independently captured listings matched all
25,006 objects with zero unexpected differences. The converter took 57.5 s,
peaked at 541 MiB of sampled working set and reported 535 MiB of required
reservations. The fixture returned healthy as ReFS 3.14 with 4 KiB clusters
and cleanup passed. The converter SHA-256 was
`99f24a0ecd4ea3f3b5e177b467132ef89cd2989814e05737e41d706d008db157`.
The manifest tool SHA-256 was
`83178d7d3db1e32ee8f887b40209d0ccfc8d246091a8afb2beb63a4d4b6acdaa`.
The same tool reproduced the retained exact two-million-record synthetic
report byte for byte with 4.9 MiB peak sampled working set. Build, test,
synthetic comparison and native receipts are in
`%LOCALAPPDATA%/ntfs2refs-built-in-listing-20261128-085441/`.

The separately run `built-in-plain-listing-1128-090931` used the same
binaries. The unattended run bound consent to the list printed by `--check`.
The built-in and standalone comparisons both verified the one agreed
`TEMPORARY` attribute removal with zero content failures. All six unaffected
objects matched, cleanup passed, and the lab VM restored its original 12 GiB
startup setting after both attempts.

Attempt `scratch-records-grouped-1128-062455` completed the grouped
500,000-file conversion with the current Rust 1.100.1 development
converter, SHA-256
`46516d742e3fde7d7aa5f23f4abb33fcb0264d8ff7c21740be424fa69f734b29`.
The 12 GiB Windows 11 control guest used the default memory policy.
The 4 KiB Dev Drive returned healthy and writable, the independent
listing matched all 500,511 objects, and cleanup removed the test disk.
Both manifests stayed on the guest scratch VHDX.

The converter took 1,112.1 seconds. Its 497 verified process samples
peaked at 501,893 handles, 4,690 MiB of private memory, and 4,015 MiB of
working set. It reported 2,620 MiB of required reservations and a
sampled 18,711 MiB of logical working files. The earlier completed
grouped case sampled 987,113 handles. The host conditions, guest sizing
and records placement differed between those runs.

In the 498 verified host samples, the scratch VHDX grew from 22,244 to
24,356 MiB of host allocation. The control OS differencing disk grew
from 7,694 to 8,110 MiB. The host samples of fixture creation and the
worker observed minimum free space of 32.90 GiB on C: and 3.99 GiB on D:.
The native evidence for this build now includes a complete default-memory
conversion at 500,000 files.

The matching default-memory attempt `scale-grouped-resume-1128-065801`
reached `apply-seal-recorded` and stopped the first process. The new
process recognized the sealed state, verified the volume before handoff
and returned healthy writable ReFS 3.14. All 500,511 listed objects
matched and cleanup passed. The recovery took 348.4 seconds and peaked
at 216 handles and 3,012 MiB of sampled private memory. It reported
1,379 MiB of required reservations with the default budget.

Attempt `grouped-500k-resume-2048-1128-091438` used the 8 GiB Windows 11
guest and the frozen converter and listing tool from
`built-in-compare-1128-090429`. The default-budget conversion reached
`apply-seal-recorded` after about 23 minutes. The harness ended it and
started a separate recovery process with `--memory-limit=2048`. Recovery
took 423.8 s and returned healthy, writable 4 KiB ReFS 3.14. The
independent listing matched all 500,511 objects with zero differences,
cleanup passed, and the VM was restored to its 12 GiB startup setting.

The verified recovery trace recorded 217 peak handles, 2,443.8 MiB peak
private bytes and 2,382.9 MiB peak working set. The reservation ledger
peaked at its effective 2,042 MiB cap and required 1,358 MiB. Native volume
observation took 337.4 s, and protected verification recorded 3,641 spare
reservation refusals against the budget. The observed process peaks
exceeded the requested 2,048 MiB. This result verifies recovery and its
reservation ledger at this count. It leaves the process-memory ceiling,
the constrained conversion, and the full two-million-file series open.
The run directory under `%LOCALAPPDATA%/ntfs2refs-built-in-listing-20261128-085441/native-1128-091438/`
contains `verified-capped-recovery.json`, both worker records and the raw
host storage trace.

The native verifier now checks 16-byte file IDs in one temporary array,
then releases it before it builds the namespace maps. The check still
rejects zero IDs, duplicate IDs across source objects and Windows aliases,
and collisions with the post-mount indexer cache. Namespace accounting
also reserves directory slots according to the number of directories.

Three optimized standalone runs per mode used generated, distinct IDs.
For 500,511 IDs, the median check took 21.6 ms and peaked at 11.4 MiB of
working set with the array, compared with 367.6 ms and 38.4 MiB for the
previous tree and per-ID heap allocation. At two million IDs the medians
were 98.3 ms and 34.3 MiB with the array, versus 1,800.6 ms and 140.8 MiB
with the tree. The source and samples are in
`%LOCALAPPDATA%/ntfs2refs-native-ids-20261128-100336/`. These measurements
cover the ID check in isolation. The workspace suite passed 1,234 tests
with 15 ignored. The release build succeeded.

Native attempts `identity-pass-1128-101742-baseline` and
`identity-pass-1128-101742-array` each ran on a 4 GiB Windows 11 guest with
a 1,240 MiB reservation limit. Each reached `apply-seal-recorded`, resumed
in a separate process, and matched all 25,020 objects. The fixtures
included a hard link and a named stream. Windows generated 15 short names
in the baseline and 13 in the revised fixture. Both cases reported the
correct removal count, a healthy writable ReFS volume and successful
cleanup. The differing short-name inventories rule out a matched timing
comparison. The revised converter SHA-256 was
`a488a6cd6b205449a097e9569f7df8320d976a3e9b360a8805efdea2a7e9c945`.
The `native-pair-1128-101742/verified-native-recoveries.json` receipt
binds both executable hashes to the worker traces and storage samples.
The shared-snapshot build repeated the 500,000-file recovery below.

Native object reports now share one metadata snapshot between the before
and after fields after the stability check. Both fields keep their existing
serialized form. The paged report reserves the actual row-vector capacity
before growing a block, and the block owns that reservation and its rows'
reservations until the last reader lets go. The spill reader still budgets
for both snapshots when decoding the two wire fields. Tests verify the wire
round trip and check that spilling a pinned block leaves its memory charged.
The workspace suite passed 1,235 tests with 15 ignored. The optimized
development build and logs are in
`%LOCALAPPDATA%/ntfs2refs-shared-observations-20261128-103309/`. The converter
SHA-256 is `42870fcbe1645b8d9573299b080dba7155d611bc6db05c014c17255cf0e8e334`.

`grouped-500k-shared-2048-1128-105049` repeated the grouped workload on the
8 GiB Windows 11 guest. The converter reached `apply-seal-recorded` and
was ended. A separate process resumed with `--memory-limit=2048`, then
returned healthy writable 4 KiB ReFS 3.14. The independent listing matched
all 500,511 objects with zero differences. Cleanup passed and the VM
returned to its original 12 GiB startup setting.

| 500,511-object resume | Prior build | Revised build |
| --- | ---: | ---: |
| Sampled peak private memory | 2,443.8 MiB | 1,586.1 MiB |
| Sampled peak working set | 2,382.9 MiB | 1,431.7 MiB |
| Peak reservations | 2,042 MiB | 2,042 MiB |
| Required reservations | 1,358 MiB | 1,021 MiB |
| Resume time | 423.8 s | 431.0 s |

The converter's independent Windows process-lifetime counters also placed
the revised worker below 2 GiB. This pair records one grouped resume at
each build. A hard process limit on other workloads, constrained conversion
and native qualification through two million files were still open at that point.
`native-1128-105049/grouped-500k-shared-2048-1128-105049/` in the build
records contains `verified-capped-recovery.json` and
`measured-recovery-comparison.json`.

The same build and guest ran `grouped-500k-rollback-2048-1128-112809`.
The converter again reached `apply-seal-recorded`. A separate process
rolled the volume back with `--memory-limit=2048` in 119.1 s. It verified
the required selected bytes and the frozen-source fingerprint, returned
healthy writable NTFS, and closed the journal as aborted. The exact
independent before/after comparison matched 500,511 objects with zero
differences and no allowances. Cleanup passed. The rollback process
reported lifetime peaks of 66 MiB private memory and 74 MiB working set.
Tracked reservations peaked at 106 MiB and required reservations at 97 MiB.
`native-1128-112809/grouped-500k-rollback-2048-1128-112809/` contains
`recovery-result.json` and `verified-capped-rollback.json` in the same build
records. This result covers rollback after the seal and before handoff.

The namespace verifier now borrows a directory's existing key on insert and
stores each exact UTF-16 name in a boxed slice. Canonical names and derived
aliases still use the same duplicate, coverage, identity, and attribute
checks. The lab runner archives the converter's result JSON for ordinary
interrupted rollbacks as well as review runs.

An isolated optimized benchmark ran each namespace representation three
times for each layout. The durations cover building and checking the
in-memory table with generated names.

| Names and layout | Prior median time | Revised median time | Prior peak working set median | Revised peak working set median |
| --- | ---: | ---: | ---: | ---: |
| 500,511 grouped | 455.0 ms | 369.3 ms | 73.0 MiB | 59.1 MiB |
| 2,000,000 grouped | 1,911.3 ms | 1,573.6 ms | 279.7 MiB | 223.7 MiB |
| 2,000,000 in one directory | 1,518.2 ms | 1,200.2 ms | 278.9 MiB | 222.8 MiB |

The workload, executable and raw samples are in
`%LOCALAPPDATA%/ntfs2refs-namespace-keys-20261128-120031/`. The full native
two-million-file conversion and recovery series remains open.

The workspace suite passed 1,236 tests with 15 ignored. The release build
and PowerShell qualification checks passed. Native attempts
`namespace-keys-1128-120902-resume` and `namespace-keys-1128-120902-rollback`
reached `apply-seal-recorded` on the 8 GiB Windows 11 guest with a
1,240 MiB reservation limit. Both separate recovery processes matched all
25,020 objects with zero differences and passed cleanup. The ReFS resume
accounted for the 15 short names it dropped. The NTFS rollback matched
exactly and the runner archived its successful source fingerprint receipt.
The converter SHA-256 was
`9ce04666b5721420cb7f151dab7022a0b99b763375c04081a4f3feed10dbd92a`.
`native-1128-120902/verified-namespace-recovery.json` binds these native
results to the converter, listing tool and worker traces.

After host resources improved, the dedicated scratch VHDX was expanded
from 104 to 128 GiB. Its physical file was still 24,804 MiB immediately
after expansion. The verified GPT scratch partition then grew to
131,008 MiB and reported 127,881 MiB free. With a 22 GiB startup
allocation, the guest reported 20,676 MiB of available physical
memory and 22,323 MiB of available commit. These readings exceed the
old two-million-file check's budget. A fresh run still needs to confirm
its own admission and physical backing space during execution.

`scale-2m-preflight-1128-121942` used the namespace-key build and a
20 GiB Windows 11 guest. Temporary copies of the four active differencing
disks kept guest writes on C:. The guest created 2,000,000 files in 2,000
directories, and the independent initial listing captured 2,002,026
objects with zero read errors. The read-only check stopped at resource
admission after 380.7 s. Its diagnostic requested 19,804 MiB of memory
and 94,358 MiB of scratch, with 17,389 MiB of physical memory and
110,742 MiB of scratch then available. The check worker reached a sampled
5,009.6 MiB of private memory. It kept the original mount state and
geometry, and cleanup passed. This attempt ended before the second
listing. All original VM attachments, checkpoint identities, and the
12 GiB startup setting were restored. The retained evidence is under
`%LOCALAPPDATA%/ntfs2refs-2m-native-1128-121942/`, including
`verified-2m-refusal.json` and the independent resource samples.

The follow-up `scale-2m-default-resume-1128-125252` uses the same frozen
build, a 22 GiB guest, and a 14 GiB page file on a dedicated disposable
NTFS guest disk backed by the host's D: volume. Windows confirmed the
page-file allocation and reported about 36 GiB of available commit at
startup. The host retained
about 9.9 GiB of free physical memory, and the C-backed ReFS scratch volume
reported about 119.6 GiB free. The fixture starts with the ordinary
read-only check and requests a separate default-budget resume at
`apply-seal-recorded`. The configuration and readiness records are under
`%LOCALAPPDATA%/ntfs2refs-2m-run-1128-125252/`.

The before listing captured 2,002,026 objects with zero read errors. The
admission check passed with zero refusals in 843 s, and the default-budget
converter started on that fixture at 13:20:07. The independent trace's
33 samples put preflight peak private memory at 5,019.6 MiB and peak
working set at 5,004.2 MiB. Host free physical memory briefly fell below
1 GiB during the check and recovered before the conversion started. The
`verified-admission-and-start.json` receipt pins the before listing, check
log, independent trace, and the first inspected conversion-worker sample.
The converter stopped during source observation, after 1,189,553 native
observations. The observation payload exhausted its allowance while guest
working storage still had roughly 101 GiB free. The converter restored the
original NTFS before journal apply. Cleanup passed and the lab VM's original
attachments and startup memory were restored. The converter peaked at
8,897 MiB of private memory and 10,692 MiB of sampled working storage.
The apply seal was never reached, so this attempt has no resume result.

On the same 22 GiB VM and grouped workload, `scale-2m-default-resume-1128-151720`
completed the read-only preflight in 430.5 seconds compared with 843 seconds
in the earlier run. The new reading kept the original source-inspection
budget and admitted the conversion with its larger planned budget. The retry
message disappeared. Both readings passed with zero refusals and agreed on
the file and stream counts and the amount of data to reuse or copy.
`verified-preflight-comparison.json` retains both check hashes and a live
conversion sample for converter SHA-256
`ec298094fdafdb2e7f88a1ffcd782afc372f608042bd1c03d8d251a583b1dfa8`.
That conversion completed source preparation in 925.0 seconds. Native
observation took 386.8 seconds and raw/native comparison took 253.6 seconds.
The next phase stopped in expected-tree construction when its streamed
legacy pretty JSON exceeded the allowance for a file it no longer writes.
NTFS was restored before apply, and both scratch cleanup and VM restoration
passed. The run recorded 5,509 MiB of required reservations and a 12,518 MiB
private-memory peak. Native conversion and recovery at this count remain
open.

New expected-tree publications digest the already-encoded object rows with
their own recorded encoding. The physical page budget still bounds the
stream, and reopening checks each typed object and the complete counts.
Older publications still use the original pretty-JSON digest and budget.
The format-sized candidate started a fresh grouped two-million-file attempt
on the same 22 GiB Windows 11 profile with the dedicated 14 GiB page file.
`scale-format-sized-1128-1744-2m-resume` pins the converter and listing tool
under `%LOCALAPPDATA%/ntfs2refs-2m-format-sized-1128-1744/`. This attempt
must reach the apply seal and complete separate-process recovery before it
counts as a pass.
Its read-only check passed in 490.8 seconds with zero refusals. The before
listing held 2,002,026 objects and zero unreadable entries. Conversion
started after preflight. The host also ran a build and a constrained
fixture during this check, so the duration is not a matched speed result.
Source preparation finished in 670.8 seconds and the compact expected tree
in 147.5 seconds. The run then stopped before apply while the constructor
counted its unused pretty-printed view against the legacy semantic limit.
NTFS was restored and both the harness and VM restoration reported clean
cleanup. The observed peaks were 12,151 MiB of working set and 23,338 MiB
of working files. The converter ledger peaked at 5,861 MiB of required
reservations. Compact-format constructor preflight now counts its streamed
compact view against the expected-tree allowance, while legacy trees and
allocation witnesses retain their existing limit.
`scale-compact-constructor-1128-1836-2m-resume` started a fresh grouped
fixture on the same 22 GiB lab profile to verify the constructor change.
It passed the constructor preflight and completed private creation of
all 2,002,026 objects. Creation pass 1 took 260.1 seconds and the complete
shadow-allocation phase took 339.6 seconds. It then entered extent placement.
One sample around that boundary recorded 2,003,150 handles and
16,645,918,720 bytes of private memory. The live handle count remains a
scaling cost. The run completed payload supply pass 2 for all 2,002,026
objects, with 1,038,587,288 logical bytes read and written on that pass.
The converter then reached the durable `apply-seal-recorded` hold after
about 105 minutes. It applied 592,290 changed ranges in 98,734 writes,
writing 9.21 GiB. The worker trace peaked at 2,003,422 handles, 15,900 MiB
of private bytes and 50.8 GiB of logical working files. The harness stopped
the converter at the hold and started a fresh recovery process.
Recovery finished in 1,419.2 seconds and returned healthy 4 KiB ReFS 3.14.
The independent listing matched all 2,002,026 objects and 4,724,987,376 bytes
with zero differences and zero unreadable entries. Cleanup passed. Of the
recovery wall time, 1,189.6 seconds were spent observing the converted volume
and 20.6 seconds comparing maps. Recovery reported 5,611 MiB of required
reservations. This is the default-memory baseline on the 22 GiB profile.
The converter SHA-256 was
`76424085b07b5e298874b84bf3fdcf3a4bfe5a4ee659e52e993ffd9b1d530b03`.

#### Low-memory and low-storage design

- Size batches and caches to the RAM lease. Charge each workspace for its own
  lifetime and page the remaining count-dependent indexes. When RAM and
  scratch are both scarce, re-read held metadata in bounded windows where
  re-reading preserves the same source and identity checks.
- Qualify a guest with 2 GiB of assigned physical RAM and record its available
  physical memory and commit separately. Use RAM for rebuildable temporary
  workspace when it costs less than spilling and fits the available memory.
  Persist the authenticated journal and everything a new process needs for
  recovery before the first source write.
- Charge native observation payloads according to their raw chunk encoding.
  The page writer must still account for keys, frames and indexes within the
  paid file allowance. Preserve the recorded allowance when reopening an
  existing run. Measure this before increasing any scratch allocation share.
- Evaluate the 4 GiB startup threshold against actual peaks and the bytes
  required by each run. Test a nearly full source independently of an
  almost-full working volume. Reuse aligned extents, release temporary copies
  after their last verified use, and require durable space on a separate
  volume for the authenticated recovery data before applying changes.
- Verify minimum-space conversion and separate-process resume and rollback
  with strict listings. Repeat below the measured limit to check that the
  source stays unchanged and that the refusal identifies the missing resource.

The matched `low-resource-1128-1441-prior` and `low-resource-1128-1441-revised`
boot fixtures used a 4 GiB Windows guest, a 768 MiB conversion limit, a 9 GiB
ReFS scratch disk, and byte-identical 8,079-object source listings. Ending
the NTFS scan workspace at the end of the scan lowered required reservations
in the subsequent stream-evidence rewrite from 349 to 249 MiB. The peak
for the entire run remained 491 MiB of required reservations. Both attempts
reached target capture and stopped before publication when their journals
exceeded the fixed 4.0 GB share. At the point of refusal the combined
projection was about 4.25 GB against a 5.0 GB allowance. The converter
reported restoring unchanged NTFS and cleanup passed.

The shared journal change permits new whole-disk runs to use the unused
part of the combined journal and capture allowance. Capture continues to
check the combined projection and available working space with its reserve.
The next journal optimization keeps verified all-zero old ranges separate
from nonzero data. Rollback uses the existing zero encoding to restore
their exact bytes without storing a zero-filled payload. The capacity check
charges the bytes the journal will store. Measure the change in journal
length, range count, and apply and rollback time on a matched fixture.
On the same 9 GiB profile, it advanced from about 3.73 GB to 4.47 GB of
observed changed ranges, then stopped at the 5.0 GB combined allowance.
The 12 GiB probe `shared-journal-1128-1457-resume` reached the durable apply
seal and resumed in a separate process with `--memory-limit=768` on both
workers. ReFS mounted healthy and the listing had zero differences under
the conversion comparator. Recovery peaked at 106 MiB of private memory,
and cleanup passed. The converter SHA-256 was
`ec298094fdafdb2e7f88a1ffcd782afc372f608042bd1c03d8d251a583b1dfa8`.
With the same build and limits, `shared-journal-1128-1457-rollback` stopped
mid-apply and rolled back in a separate process. Its exact comparison
matched all 8,079 original NTFS listing entries with zero allowances.
Both workers started with a 4 GiB guest, and both cases passed cleanup.
The same build in `ram2g-1128-1512-resume` ran on a 2 GiB guest and 12 GiB
scratch disk. Windows had about 0.6 GiB of free physical memory and the
converter's effective arena was 289 MiB. It observed all 8,047 selected
records and then refused an additional 64 MiB reservation while serializing
the native observation header. It restored NTFS before apply, and cleanup
passed. Cleanup hashed the 61.69 GiB source partition in about 175 seconds.
The timing counter labels that read as a working-file hash. This run has no
conversion or recovery pass.
`compact-zero-1128-1549-ram2g` cleared source observation and expected-tree
construction with the prepaid-header fix. Extent placement then requested
153 MiB for a move proof while the effective arena was 274 MiB. That proof
already streams the raw range map. Its new reservation accounts for the raw
map alongside the existing native query and bitmap proof buffers.
`compact-zero-1128-1549-scratch9` completed capture on the 9 GiB scratch
profile and stopped when the arena tried to reserve the separate journal.
Both cases restored NTFS before apply and passed cleanup. The capture
quota is now closed to further writes as soon as the capture and journal
layout index have been verified, allowing the journal to use the unused
quota while retaining the captured files.
`low-resource-1128-1629-scratch9` passed that reservation and created the
buffered journal. Preparation then demanded its full length in free space
after preallocation. The buffered path now validates that the same held
file has the required physical allocation within its admitted quota. The
2 GiB cases still encountered the placement proof budget. Fast placement
now charges native bitmap query buffers while reserving JSON bitmap copies
only when the recorded proof includes them.
The next 2 GiB run completed placement and payload supply, then exhausted
RAM at the old 256 MiB trust-repair reservation. Trust repair now pays for
its live parse workspace and the metadata it reads. The 4 GiB RAM and 9 GiB
scratch control prepared a 4,450,037,904-byte journal and stopped when
publication requested the map's entire upper allowance. Recovery maps now
reserve their projected encoded bytes before opening the output file.

`preallocated-1128-1651-sub4-data` passed the read-only check and resumed
from a durable apply seal on a 2 GiB guest with 2,859 MiB free on the
working volume at preflight. This small, five-entry data fixture consumed
a sampled peak of 139 MiB of working storage and 208 MiB of process
memory during conversion. A separate process resumed under the same
768 MiB reservation limit, the listings matched, and cleanup passed.
Converter SHA-256 was
`39a78d682fbe7bdd5c309e7820635690afad3c6334f88ba4b2c62c2e7b017cc4`.
The fixed 4 GiB startup cutoff has been replaced by the journal format's
minimum and the existing phase-specific live storage checks.
The same converter rolled the five-entry fixture back in a separate
process in `preallocated-1128-1708-sub2-rollback`, with 2 GiB of guest RAM
and 811 MiB free on the working volume at preflight. The NTFS comparison
matched with zero allowances. Working storage peaked at a sampled 139 MiB
and the conversion worker peaked at 207 MiB of process memory.
`preallocated-1128-1712-pressure-resume` attempted conversion with 252 MiB
free at preflight. The dynamic source VHDX shared the pressured working
volume. Windows disconnected the source during an apply write, and the
attempt has no recovery pass.
`preallocated-1128-1716-pressure4kn-resume` placed the 4Kn source VHDX on
independent host backing. With 2 GiB of guest RAM and 272 MiB free on the
working volume at preflight, it reached the apply seal and resumed in a
separate process. The five-entry listing matched with zero differences,
cleanup passed, and conversion sampled 139 MiB of working storage and
208 MiB of working set. The successful case uses a different sector and
backing configuration from the disconnected source.

On the Windows fixture, the trust and map sizing build reached capture on
2 GiB of guest RAM with 9 GiB of scratch disk capacity. Capture stopped
1,469,168 bytes short of a projection that included 16 MiB of fixed journal
metadata. Capture now derives this charge from the largest supported
descriptor and lifecycle record layout, with allocation rounding and the
existing working reserve. The 4 GiB RAM control prepared its journal and
exposed a mismatch between the map's serialized budget and its reader.
The map writer now keeps that authenticated budget and enforces its tighter
allocation ceiling separately. Both attempts restored NTFS before apply.
The format-sized build passed 1,249 workspace tests and produced release
binaries. Its 2 GiB RAM and 9 GiB scratch run still stopped before apply,
this time 1,521,167 bytes below the live storage check. The source
fingerprint matched on restore and cleanup passed. That run peaked at
211 MiB of private memory and 245 MiB of required reservations.
The 4 GiB RAM and 9 GiB scratch control on the same build reached
`apply-mid-ranges` and rolled back in a separate process. NTFS was healthy
and all 8,079 listing entries matched exactly with zero allowances.
Cleanup passed. Converter SHA-256 was
`8de923f498b56f4a966e1529ef4114783b592bca22011478538e9f31d017791d`.
The verified recovery map was 4,389,899 bytes. Its authenticated budget
still records the original 733,345,792-byte ceiling.

`format-sized-1128-1733-10g-combined-resume` reached the apply seal with
2 GiB of guest RAM and 9,310,224,384 bytes free on its 10 GiB scratch disk
at preparation. The separate recovery worker completed read-only
verification and mounted healthy ReFS 3.14, with zero listing differences
under the existing conversion comparator. Recovery peaked at 89 MiB of
private memory and cleanup passed. This fixture run did not boot disk0.
`format-sized-1128-1733-10g-combined-rollback` used the same build and
2 GiB RAM and 10 GiB scratch profile. It reached `apply-mid-ranges`, then
rolled back in a separate process. NTFS was healthy, all 8,079 entries
matched exactly with zero allowances, and cleanup passed.

Selected capture can now keep the start of its literal payload in spare
RAM. It pays for each allocation before growing the prefix and writes the
rest to the ordinary held file. Reads across that boundary preserve the
same offset domain. The prefix digest and file pin are both checked during
prewrite validation, and the durable journal includes all required data.
The prefix is temporary and absent from the recovery dependency set.
The workspace suite passed 1,251 tests, including native arena refusal and
read coverage across the split. Converter SHA-256 was
`f44ce44e14a20de8285751d664a8899190f8219c57e719122afb3279d463c5dc`.
This build passed separate-process resume at 2 GiB RAM and 9 GiB scratch
and exact rollback at 2 GiB RAM and 10 GiB scratch. Both used disk for
their whole literal payload because the RAM lease was unavailable. The
successful 9 GiB case's literal file was smaller than the earlier refusal's
captured total. The pass does not establish a stable 9 GiB threshold.
The 4 GiB RAM and 9 GiB scratch control kept 5,750,784 literal bytes in
RAM and 257,900,544 in the held file. It resumed after the apply seal,
matched the listing with zero differences, and passed cleanup.

`ram-prefix-1128-1757-pressure4kn-resume` used 2 GiB of guest RAM and
223 MiB of scratch free at preflight. The small five-entry source was an
independently backed 8 GiB 4Kn VHDX. All 1,347,584 literal bytes stayed in
RAM and the literal file allocated zero bytes. The durable journal was
1,790,720 bytes. The apply seal was reached and a fresh process resumed
to healthy ReFS with zero listing differences. Conversion sampled a peak
of 209 MiB of working set and 137 MiB of working files. The verified receipt
is `verified-native-data-pressure.json` beside the frozen binaries.

The separate `low-resource-1128-1447-minimize` boot probe stopped during
prealignment because its rediscovered source route differed. That probe
did not qualify reduced-scratch prealignment on the offline Windows route.
Prealignment now rediscovers the enrolled offline Windows profile and
still compares the complete source binding. The next 2 GiB and 9 GiB probe,
`prealignment-1128-1805-boot2-scratch9-rollback`, passed that rediscovery.
Its planning inventory then stopped on NTFS FILE 35258, whose header
reported 16 links alongside one recorded canonical name. It never reached
apply, and cleanup passed. Offline Windows prealignment still needs a
namespace proof that covers this shape before it can move files.
The offline Windows reduced-scratch route now goes straight to the existing
frozen allocation and VSS checks. It leaves live NTFS extent placement alone.
With 2 GiB of guest RAM and a 7 GiB scratch disk, `frozen-minimize-1128-1826`
passed separate-process resume from the apply seal and exact rollback from
mid-apply. The resume compared with zero listing differences and rollback
restored all 8,079 original entries with zero allowances. Both cleanups
passed. The resume journal was 1,078,925,112 bytes, including digests for
3,489,087,488 bytes proven free on frozen NTFS. A prior default-mode run of
the same fixture used a 4,549,998,016-byte journal. The reduced-scratch
converter SHA-256 was
`561590a96deca55727e4bc1a3114bf632c2546fdbe87296e19e00dfc27713b37`.
The subsequent compact-constructor build also passed separate-process
resume and rollback on the same Windows fixture with 2 GiB RAM and a
5 GiB scratch disk. The resume began with 3,941,548,032 bytes free on the
working volume and encoded a 1,123,043,496-byte journal. The mid-apply
rollback encoded 1,061,167,800 bytes and restored the complete original
NTFS listing exactly. Both cases passed cleanup. Converter SHA-256 was
`76424085b07b5e298874b84bf3fdcf3a4bfe5a4ee659e52e993ffd9b1d530b03`.
The same build stopped safely on the 4 GiB scratch trial with 2 GiB RAM.
During capture the working volume reported 1,372,536,832 free bytes against
the then-required 1,375,930,791 bytes, including its 759,818,240-byte
reserve. The converter restored unchanged NTFS before publication and
cleanup passed. This observed shortfall is for the batch it refused.

The expected-tree writer now sizes its workspace from the largest row in
the authenticated projection directory. It refuses an emitted row above
that bound before storing it. The separate decoded-row and page limits
remain in force. On the 2 GiB RAM and 5 GiB scratch rollback fixture, the
build step's required reservations fell from 192 MiB to 150 MiB. Both
runs reached mid-apply, restored all 8,079 original entries exactly, and
passed cleanup. The independent comparison binds the two measurements
to their converter hashes, stderr and source listing
in `verified-expected-workspace-comparison.json` beside the writer build.

Once projection joins and ordering finish, the compact source projection
shrinks its remaining lease to the typed decode bound for the largest
authenticated row. The held store and its checks remain active. On the
2 GiB RAM and 5 GiB scratch resume fixture, required reservations during
expected-tree construction fell from 196 MiB on the earlier build to
101 MiB with both workspace changes. The apply seal was reached, a fresh
process mounted healthy ReFS, and the listing had zero differences.
Cleanup passed. The release build and 1,255 workspace tests passed for
converter SHA-256
`a16d75831dccbc4a13ad744597a9c8dfc11fe2aa521fb7deee7df45e44da5864`.

The reduced-scratch route can pack zero-filled stripes in its temporary
literal file while retaining a bounded memory directory and read buffers.
It uses raw storage when packing would expand a batch or the directory
cannot grow. The wire file remains held and hashed. Each packed frame is
held to a digest of the original capture bytes when decoded for journal
preparation. The journal format and its full logical payload are unchanged.
On `packed-literals-1128-1933-2g-5g-resume`, 417,808,384 logical bytes used
136,988,792 bytes in the temporary file. Resume after the apply seal
finished in a fresh process with zero listing differences and passed
cleanup. `packed-literals-rollback-1128-1949-2g-5g-rollback` stored
403,009,536 logical bytes in 138,644,240 file bytes. Its fresh recovery
process restored all 8,079 NTFS entries exactly after interruption at
mid-apply. Cleanup passed. The same build restored unchanged NTFS before
apply on the 4 GiB test. At the refused batch it reported 1,658,867,712 free bytes and
required 1,659,143,167, including the existing 759,814,144-byte reserve.
This result is for the refused batch and leaves the 4 GiB profile open.
The build and 1,258 workspace tests passed for converter SHA-256
`ffee2e9fd3dd5ab7326d51bf007c2a62295d1c16baf6865754023b556d6b134a`.

The stream-evidence rewrite now returns its working lease before the closed
replacement store is validated. The file-store validator releases its
bitmap windows before row decoding and sizes that workspace from the
largest authenticated row. Cached rows retain their own accounting and an
oversized retained row pays for the excess while it is borrowed. The full
bitmap, row identity, ordering and allocation checks still run.
On the same 2 GiB RAM and 5 GiB scratch Windows resume fixture, required
reservations fell from 106 to 66 MiB when opening the raw file store and
from 146 to 111 MiB across the rewrite and readback sequence. The separate
new readback phase required 52 MiB. Both runs had the same source listing
hash and initial scratch free bytes. They reached the apply seal and
resumed with zero listing differences. The receipt is
`verified-source-row-workspace.json` beside the new binary, SHA-256
`d6356fafefca96b1c498804504fb8253a30ff406e3782b9d53feb4d2498eb8cd`.

The same binary also passed four data geometry cases on a 2 GiB Windows
guest with a 768 MiB configured conversion ceiling. Fixtures with 512-byte
NTFS clusters and fixtures on 4Kn disks each converted to 4 KiB and 64 KiB
ReFS. `--check` agreed with conversion, every listing matched, and cleanup
passed. The separate 23,137-object lived-in case initially stopped at the
online memory estimate, which reported 718 MiB against 601 MiB available at
conversion preflight. The source listing still matched exactly after refusal.
These results are in `native-data-results.json` beside the binary.

Data-volume preflight now reports the count-based memory estimate as advice
after actual resource admission passes. The memory cap and required
reservations still apply. The same 23,137-object lived-in workload cleared
`--check` with 635 MiB free against a 719 MiB planning estimate. It converted
in 73.3 seconds on the 2 GiB guest with `--memory-limit=768`, zero listing
differences, successful post-conversion use and successful cleanup. The
worker reported 217 MiB of required reservations, with a sampled peak of
241 MiB working set and 266 MiB private bytes. Its sampled peak working
file lengths totaled 2,245,668,213 bytes. This was one conversion timing,
with the separate scale VM active. The build and 1,260 workspace tests
passed for converter SHA-256
`90285092e9dd849ec0c4268c7bdee9da26b548d8eccc1300da24729a7c19cd59`.
The case is `memory-advisory-1128-2030-lived-in`.

Both standing Windows fixtures initially stopped before handoff because the
finalizer's current page target was smaller than a page in the authenticated
alias store. Recovery now reads those records through the publication's
held files. The original format ceiling bounds each page, and the current
ledger pays for the read buffers before opening either store. Ordinary
readers keep their local page ceiling. The 1-in-10 and administrator
1-in-40 fixtures passed with zero listing differences on converter SHA-256
`685a8d1a8c3e7ae2fe9d54264dc38da10207ae45774c158c3b6467c1d491101f`.
Separate processes also resumed at `apply-mid-ranges`, `apply-seal-recorded`
and `handoff-sealed` with zero listing differences and clean cleanup.
The five verdicts and their hashes are in `verified-native-windows-fixtures.json`
beside the frozen build.
The release build and 1,261 workspace tests passed. The regression covers
a smaller reader page target, misbound files and insufficient aggregate RAM.

A separate stack profile of the 2 GiB lived-in workload recorded 424 apply
reader samples in `NtReadFile` and 407 writer samples waiting for staged
bytes. The staged writer now uses an optional 64 KiB forward window over
the sealed journal, retaining direct reads for distant COPY payloads.
The code logs forward reads and window hits to compare the change under
the same memory ceiling. The release build and 1,262 workspace tests
passed for converter SHA-256
`17b683b0e735a9d9da6af064b5340dd06e7e9737a2060738c26abadc844db75d`.

On the 2 GiB lived-in case with the 768 MiB ceiling, the forward journal
window served 15,752 requests in RAM and issued 2,206 file reads of
401,528,648 bytes, excluding COPY reads. The conversion matched all 23,137
listed objects and passed cleanup. On the same host scratch drive the write
pass took 3.6 seconds with the window and 3.9 seconds on the previous build.
The full conversions took 61.4 and 58.5 seconds respectively, and the
native write counts differed (2,947 and 784). The observed reduction in
forward read calls and the single-run timings describe these fixtures.

The same build passed `journal-window-1128-2103-full-d` on the 8 GiB
Windows boot fixture. Conversion took 720.5 seconds. The independent
listing matched 28,514,609,218 bytes with zero differences, including
112,609 NTFS short names recreated as links. With only disk 0 attached and
Secure Boot enabled, Windows reached the desktop with C: on disk 0,
partition 3, healthy ReFS 3.14 with 4 KiB clusters. Microsoft signatures
were valid for `winload.efi` and `refs.sys`. Cleanup passed. The journal
window served 334,096 forward requests in memory, with 62,393 file reads
apart from the COPY path. This is a correctness run of the full boot route.

The native walk now spills its report rows as tagged raw chunks inside the
authenticated page store. It advances through unwritten blocks in order,
uses the measured wire size when a growth estimate is refused, and keeps
the unwritten suffix in RAM if scratch is exhausted. The page writer
checks the funded limit before it writes. The spill regression covered
both a quota that fits the whole report and one that fits a single block.
Its file shrank from 817,354 to 408,941 bytes. The complete report JSON
retains its existing encoding and fields.

Two native conversions of the 23,137-object lived-in fixture passed on the
same 2 GiB control guest, 7 GiB scratch disk and 384 MiB converter ceiling.
Sampled closing-walk row file lengths fell from 73,752,117 bytes on
`17b683b0e735a9d9da6af064b5340dd06e7e9737a2060738c26abadc844db75d` to
36,878,104 bytes on
`fac053ea778d1c33847a070c6b0859ce61f8b811b57a54680683b2a6ec4267c3`.
Both had zero listing differences and passed cleanup. Each recorded
209 MiB of required reservations. Conversion took 77.9 and 120.6 seconds
respectively. The baseline was stack-sampled, and builds were active
during the pair. The measured change here is the report's scratch use.

Legacy source placement evidence now allocates its own storage only on
rows that have it. The x64 row layout test measured 408 bytes removed per
empty candidate slot and 712 bytes for the resulting complete row slot.
The retained-byte check charges populated candidates for their allocation,
and the pinned report JSON still matches. The release build and 1,264
workspace tests passed for converter SHA-256
`6edd1da199f8fda2853309f52b2ccb30975a9d492d10b6358fa52ab8ed2487e5`.
That build reached the durable apply seal twice on the 2 GiB guest with a
5 GiB scratch disk. Each conversion and separate recovery process used a
320 MiB ceiling. The 23,137-object lived-in source had 3,211 MiB and
3,209 MiB of working-volume space free at preflight. Resume returned healthy
4 KiB ReFS with zero listing differences. Rollback verified the original
source fingerprint and matched every listed NTFS object with zero
allowances. Both cases passed cleanup. Recovery reported 131 MiB of
required reservations for resume and 47 MiB for rollback. The exact cases
are `native-compact-rows-1128-2225-resume` and
`native-compact-rows-1128-2225-rollback`.

Native verification now reserves one UTF-16 name buffer and a sorted array
of child entries. The directory walk still detects exact duplicate names,
checks native file identities and attributes, and verifies child counts.
Windows aliases share the same index. Both arrays are reserved before the
walk and their capacities are checked. The index uses RAM and creates no
working files.

Counting 2,002,025 child names and 32,010,120 UTF-16 name units in the
retained two-million-object source listing projects 146,037,217 bytes for
the new namespace reservation. The prior reservation calculation gives
728,798,778 bytes for those paths, consistent with the 695 MiB in the
recovery trace. This calculation covers the namespace reservation.

An isolated x64 benchmark built and searched both indexes using two million
synthetic names. Three alternating runs per input order gave median build
and lookup totals of 4.70 and 3.32 seconds for the per-name tree and packed
index on grouped input. Interleaved input measured 4.15 and 1.88 seconds,
respectively. These are index timings measured outside the converter's
Windows volume walk. The release build and 1,265 workspace tests passed on
converter SHA-256
`63a5ca0b1c64352eb673698bd9743f437ab1e490524c29d1476f773592d60c59`.
The same build resumed `packed-namespace-1128-2250-lived-in` on the 2 GiB
guest, 5 GiB scratch disk and 320 MiB converter ceiling, with zero listing
differences and successful cleanup. `packed-namespace-1128-2250-100k`
listed 100,107 objects on the same guest. Source inspection exhausted its
metadata quota during role classification, before apply. Conversion
reported restoration of unchanged NTFS. The online check spent 93.5 seconds
on four readings and reported a changing volume.

The check now preserves artifact quota exhaustion through the page writer
and exits after the first exhausted allocation. `packed-namespace-1128-2318-scratch-check`
reproduced the shortage in `raw/roles/classified-files.data.pages`, with
321,490,711 bytes held, a 321,646,592-byte limit and a 490,363-byte growth
request. It exited 1 after 12.3 seconds with zero retries, left NTFS online
and cleaned up its temporary check directories. This identifies the full
classified-file rewrite as the first observed scratch obstacle at this
count. All 1,266 workspace tests passed for converter SHA-256
`ef2fc3a94bbcf53448201b49067b423f6adde0109ec66bcecee971cf446c8d18`.
`packed-namespace-1128-2318-50k` listed 50,057 objects on the same 2 GiB guest
and 5 GiB scratch disk. The 384 MiB ceiling allowed the check and raw NTFS
collection to finish. During Windows source observation, the writer reached
276,518,400 admitted bytes and refused a page projection of 276,712,377
bytes. The converter reported restoration of unchanged NTFS before apply,
and fixture cleanup passed. The projected bytes describe the refused page.

Raw source collection now writes the file inventory once. Role evidence
uses one byte per file, and the deferred-stream store records offsets,
status bytes, and complete digests where required. The inspection pin
authenticates these stores with the inventory, and reopening reconstructs
the same typed rows. The ancestry traversal keeps its temporary states in
RAM when it can reserve them. Older pins still read their embedded roles
and stream evidence.

On the 2 GiB guest with a 5 GiB scratch disk, the same build resumed the
23,137-object fast case at a 320 MiB ceiling and the 76-object thorough
case at a 384 MiB ceiling. Both reached the durable apply seal, recovered
in separate processes, matched their listings and passed cleanup. The
release build and 1,268 workspace tests passed on converter SHA-256
`39bc292fdd81683e7c60dfe475ad74e3937759445d1ef77cd69c594b1e77dd4f`.

`source-evidence-1128-2343-100k` completed raw role and stream-evidence
collection. Its three compact files totaled 912,896
bytes. The online check reached resource admission and refused within
the memory it could obtain then. The conversion had a 500 MiB arena
ceiling and reached Windows source observation. At MFT record 55,563,
the native page writer needed 282,697,695 bytes against 282,694,144 admitted.
The converter reported restoration of original NTFS before journal apply,
and fixture cleanup passed.

Native observation now stores one copy of each exactly equal before/after
snapshot, stream observation or logical-hash list. The reader reserves
space for the expanded row before restoring its copies. The tests verify
exact reconstruction, distinct observations and malformed markers. The
release build and 1,269 workspace tests passed for converter SHA-256
`fe17d6611af08124c70eb6e64e42cd1c0d7834536a85853981374ebfdf9acfe6`.

On the 2 GiB guest and 5 GiB scratch disk,
`compact-observation-1129-0008-100k` passed the online check with 3,269 MiB
of scratch free and a 512 MiB converter ceiling. Conversion reached MFT
record 86,935 and stopped on the aggregate stream-evidence budget before
apply. The previous build stopped at record 55,563 on the native page-file
quota. `compact-observation-1129-0008-50k` completed Windows observation with
a 172,540,811-byte native report. It reached target capture before the
next batch needed 1,458,199,095 free bytes against 1,429,659,648 available.
The 805,451,776-byte reserve is included in the required figure. Both runs
reported restoration of original NTFS before apply and passed cleanup.
The 76-object thorough fixture resumed at the 384 MiB ceiling with zero
listing differences and successful cleanup on the same build.

`compact-observation-1129-0024-50k-minimize` reused the 2 GiB guest and
5 GiB scratch disk with `--minimize-scratch` and a 384 MiB converter ceiling.
Its check and 173,388,749-byte native observation completed. ReFS refused
`FSCTL_MOVE_FILE` for `file-0029229.dat` with Windows error 5 during private
shadow placement. The run stopped before publication, brought NTFS back
online and passed fixture cleanup.

The paged source collector now checks the writer's evidence totals during
collection and after adding the allocation header. A separate ceiling still
controls the encoded page file. The in-memory report continues to charge
the allocations it retains. The regression refused the same large-capacity
row in an in-memory report, accepted two spilled rows at the evidence limit,
and refused a third. All 1,270 workspace tests passed, with 15 ignored.

The converter with SHA-256
`8f0deaa3e0eecbb19907bced1a0a3ac9e3329291e373800f8a0b90e4862ab03b`
was tested on the 2 GiB guest and 5 GiB scratch disk. The 100,000-file
case (`paged-account-1129-0040-100k`, 512 MiB converter ceiling) passed
its check with 3,269 MiB free and reached MFT record 93,585. The page
writer stopped before apply at its 257,841,152-byte encoded allowance.
The 50,000-file case (384 MiB converter ceiling) passed its check and
completed source preparation in 27.5 s. Windows refused `FSCTL_MOVE_FILE`
with error 5 during private shadow placement after eight fresh allocation
plans. Both cases restored unchanged NTFS and passed cleanup. The mixed
76-object thorough case reached the apply seal, resumed in a separate
process at the 384 MiB ceiling, matched the independent listing with zero
differences and passed cleanup. It needed 79 MiB of reserved RAM in recovery.

The same executable passed conversion and independent listing comparison
on NTFS with 512-byte clusters and on 4Kn media, each to 4 KiB and 64 KiB
ReFS, and on a 7,137-object lived-in data fixture. All five ran on the
2 GiB guest with the same 5 GiB scratch disk and passed cleanup. The
512-byte-to-4-KiB and lived-in post-conversion use tests stopped when the
Windows Storage provider could no longer find the partition by drive
letter. For the lived-in fixture, ReFS event 134 recorded a metadata
write to `V:` failing with "A device which does not exist was specified"
at the end of the fill step, before the remount step. This fixture's 8 GiB
test VHDX was backed by the 5 GiB scratch volume. The harness now records
failed post-conversion use when invoking the guest test throws, as well as
when it returns a failed result.

Both post-use cases passed when repeated with a separate 16 GiB scratch
disk on the same 2 GiB guest. Each matched the independent listing,
filled and freed the converted volume, remounted it five times, and
reread the sampled files. The ReFS event check recorded only the expected
offline events, and both cases passed fixture cleanup.

The frozen build passed the 1-in-10 Windows fixture and the 1-in-40
fixture as administrator. The 1-in-40 fixture also resumed in separate
processes after mid-apply, apply seal and handoff, and rolled back from
mid-apply. Every comparison had zero listing differences.

The full Windows attempt `pa1129-full-system` passed on an 8 GiB guest.
The independent listing matched 28,514,609,218 bytes with zero differences,
including 112,609 short names recreated as links. With only disk 0 attached
and Secure Boot enabled, Windows 11 build 26300.9457 reached the desktop
from partition 3 on healthy ReFS 3.14 with 4 KiB clusters. Microsoft
signatures on `winload.efi` and `refs.sys` were valid. Cleanup passed.

The native observation writer now saves fixed file and query fields by
position, records only identity for namespace rows without queries, and
stores equal directory listings once. Reopening expands repeat records
under the corresponding RAM lease and still reads the previous named
rows. Single-chunk reads borrow authenticated raw bytes, and the writer
passes its tagged buffer directly to the page store.

On the 2 GiB guest with a 5 GiB scratch disk, the file-only change
advanced the 100,000-file fixture from MFT record 93,585 to 50,744
namespace rows. Compact identity rows advanced it to 60,095 namespace
rows. With equal directory listings compacted too, converter SHA-256
`2fef56a3e4e3a7186ff22d2540a0ea4bf567a9fd069c397d4e15f9f005eeeb0b`
completed all 100,134 file and namespace rows. The resulting native
page file was 253,739,509 bytes. The check passed with 3,267 MiB free
and a 512 MiB converter ceiling. The harness sampled peak process
memory at 346 MiB, and the converter reported 256 MiB of required
reservations. The source metadata group then reached its separate
258,241,536-byte scratch allowance while writing the comparison. The next
page allocation would have exceeded that allowance by 421,043 bytes. The
run restored unchanged NTFS before apply and passed cleanup. The amount
needed to finish source comparison remains unmeasured on this fixture.

The 50,000-file sample peaked at 913 MiB of sampled working storage,
compared with 1,055 MiB on `8eb0f802`. Both runs used the 384 MiB ceiling
and stopped on ReFS refusing deferred extent placement with error 5.
The 76-object thorough fixture on the compact build reached its apply
seal, resumed in a separate process, matched the independent listing
and passed cleanup. The 20,027-object fast fixture used a 320 MiB ceiling
for conversion and separate-process resume. It matched the independent
listing and passed cleanup, with 125 MiB of required reservations in
recovery. The workspace suite passed 1,272 tests with 15 ignored.

Matrix probe `scale-readiness-capped-1128-072858-resume` used the
expanded scratch volume and kept its host records on C: through
`-RecordsDirectory`. Default-memory conversion of 25,000 wide files
reached `apply-seal-recorded`. The separate recovery process received
`--memory-limit=2048` through `-RecoveryMemoryLimitMiB` and matched
all 25,006 listed objects. Cleanup removed the fixture and the usual
12 GiB VM startup setting was restored. This verifies the alternate
records path and the recovery-only ceiling on a small fixture.

The scale matrix supports `-ScaleFileCounts 2000000 -ScaleModes
default,default-resume` for an isolated default-memory baseline. Its
`requested_cases_complete` result covers the selected cases. Its
`complete` result still requires the full planned series. The matrix
checks each process identity and resource peak against the raw trace
and binds the host storage snapshots to the attempt directory.

The dispatch regression exercised the two selected cases with mocked
workers. A modified peak was rejected despite an unchanged trace
digest. The updated readers also verified the retained 500,000-file
conversion and resume traces and the capped 25,000-file probe.

The scale runner now offers `recovery-limited-resume` and
`recovery-limited-rollback`. Each mode leaves the initial conversion on its
default budget and passes `-ScaleMemoryLimitMiB` to the recovery process.
The report checks both worker argument lists and the recovery ledger's
effective ceiling. The PowerShell suite covers these modes, the original
two-worker ceiling, an over-budget ledger, and missing conversion arguments.

The new host readiness check found 16,994 MiB of free memory. The
22 GiB guest profile requires that allocation plus the lab's 8 GiB
host reserve, so the new two-million-file run remains pending.

Windows 11 build 26300 converted all 500,511 objects in
`completion-scale-client-500k-042355` to a 4 KiB Dev Drive with an identical
listing. The baseline converter SHA-256 was
`ad386e88ec2c9f388dbed77b2304eb729aefc5d177ea48211e261e3368040305`.
Conversion took 1,809.6 seconds. Its samples reached 986,651 handles,
4,024 MiB private bytes, 3,657 MiB working set and 17,871 MiB of logical
working files. The host ran other engineering work during the experiment.
The result confirms native correctness for this sample and records its
resource use. Matched timing and explicit-ceiling recovery are still due.

Windows 11 attempt `metadata-handles-500k-064053` matched the earlier
500,511-object source corpus and reached target capture after transferring
metadata handles. The development converter SHA-256 was
`a2d3ee593fe47d93f2bf250bb4d1aa5a0dd9b62f0fa7e491c067d99bfae47448`.
Across 607 samples, the worker reached 501,872 handles and 4,028 MiB of
private memory. The earlier completed attempt sampled 986,651 handles and
4,024 MiB. The host volume ran low on space. Hyper-V Worker records 25344
and 25345 show the fixture was paused and then powered off. PowerShell
Direct broke before the attempt could record a final listing. These samples cover
the interrupted run through metadata transfer. Completion, cleanup, and
the remaining full-volume gates still require a repeat.

The saved handle-transfer patch was recovered and applies to the integrated
checkout. It keeps each stream's deletion-excluding identity handle before
closing the original handle, one batch at a time. The pinned compiler is now
Rust 1.100.1. Frozen development measurements retain the compiler and binary
identities from their own builds.

The Windows x64 development build with Rust 1.100.1 is frozen in
`.lab/builds/completion-rust-1.100.1-1128-005902/`. Formatting, the locked
workspace all-targets check, and the locked release build passed. The
converter SHA-256 is
`46bcce85f1eb0c8f0fd8b3ac870612f086510dc2cab52ea28e78d97392ce81e6`.
The recovered handle-transfer patch is in this build. Its native
measurements are pending.

Under Rust 1.100.1, `cargo clippy --locked --workspace --all-targets --jobs 3`
and `cargo test --locked --workspace --all-targets` passed. The tests
completed with 1,220 passes, zero failures, and 14 ignored tests. The first run also
revealed that the shown Dedup feature row omitted its lab case names. The
feature matrix now names `dedup`, `dedup-report-resume`, and
`dedup-report-rollback`, and the test suite passes on the corrected document.
The exact command output is retained as
`.lab/builds/completion-rust-1.100.1-1128-005902/workspace-tests-final.log`.

Native attempt `scale-rust101-100k-1128-010751` used that frozen compiler
and converter. The 100,107-object source converted to Dev Drive ReFS 3.14
with 4 KiB clusters, a healthy mounted writable target, zero listing
differences, and successful cleanup. Its 1,240 MiB reservation was enough.
The sampled worker reached 1,154 MiB of private bytes and 1,027 MiB of
working set. This verifies one small-count native case for Rust 1.100.1.
The 500k and recovery resource matrices still need the updated build.

Rust 1.100.1 attempt `scale-rust101-100k-recovery-1128-014337-resume`
passed a separate-process resume after `apply-mid-ranges`. The source had
100,107 listed objects and no unreadable entries. Writable ReFS returned
with zero differences under the existing System Volume Information
allowance and cleanup passed. The verified process trace recorded 101,473
peak handles for conversion and 215 for the recovery worker, with 1,093 MiB
and 501 MiB of peak private memory respectively. Both process identities,
the trace digest and the candidate hashes are retained.

Attempt `scale-split-500k-1128-000609` repeated the grouped 500,511-object
fixture with development converter SHA-256
`1762bf3aef3b2e033e2b78ca2c03b1a9cbdcf3fed244e79cfe56a3709b6268ca`.
The converter took 1,610.8 seconds and returned a healthy writable 4 KiB
Dev Drive. The independent listing found zero differences with the existing
System Volume Information allowance. The process trace reached 987,113
handles, 6,865 MiB of private memory, and 3,974 MiB of working set. Peak
logical working storage was 17,026 MiB. The case passed cleanup and the
trace digest matched. The host receipt verified 636 samples and observed
minimum free space of 86.9 GiB on C: and 26.6 GiB on D:.

The case exposed a lab reader that treated the framed native-event ledger
as JSON lines. It left the optional payload totals unavailable for this
case. The reader now checks length, SHA-256, predecessor, and commit bytes
before decoding the payload receipt. Both PowerShell 7 and Windows
PowerShell 5.1 accepted an archived native ledger and rejected a copy
with a corrupted frame body.

Rust 1.100.1 wide-directory attempt
`scale-rust101-wide-default-100k-1128-020305` created 100,000 files in one
directory plus its ancestors. With the default memory budget, the source
converted to healthy writable Dev Drive ReFS 3.14 and the independent listing
found zero differences across 100,006 objects. The native process used
2,204 MiB of private memory and 5,411 MiB of reserved memory. Cleanup passed.
This is the first completed native test of the wide-directory layout on this
build.

The same fixture with a 1,240 MiB limit refused before publication because
the directory membership index exceeded admitted RAM. NTFS remained writable
and the before/after listings were identical. The refusal evidence names the
three nonqualifying source fields.

After the source comparison began spilling its wide-directory index,
`wide-100k-directory-spill-1128-023713` converted the same shape with a
1,240 MiB limit. The Rust 1.100.1 converter SHA-256 was
`d28a918e1a6b95a1875d3392b2942e82dbce0e9cff2710c67b1f4e221aa3cfcc`.
The comparison uses the full UTF-16 name and child identity to resolve each
Windows entry to its authenticated raw index ordinal, then sorts the ordinal
and pass on scratch. It verifies each expected type and both passes'
membership. The 100,006-object independent listing matched, writable
ReFS 3.14 mounted healthy, and cleanup passed. The converter took 277.9 s
and the sampled worker peaked at 1,088 MiB private memory, 1,045 MiB working
set and 101,337 handles. Peak logical working storage was 5,886 MiB.

The updated build, with converter SHA-256
`f883a2f5e42454489946234856fff0feb22329f5b1d427e134c6769ae1ce54bb`,
passed the two `wide-100k-directory-stream-1128-025314-*` cases at the same
1,240 MiB limit. Both reached `apply-mid-ranges` and started a distinct
recovery process. Resume returned writable ReFS with zero differences and
rollback returned writable NTFS with an exact zero-difference listing.
Both verified 100,006 objects and passed cleanup. The sampled recovery
workers peaked at 219 and 168 handles, respectively.

Native source capture now spills large directory responses to authenticated
pages and compares each pass without reassembling the row. The reader still
accepts the earlier buffered format. Local Windows verification captured a
real directory by file ID, round-tripped both passes through those pages, and
checked that the reader rejects a missing EOF and incorrect pass boundary.
Attempt `wide-100k-paged-capture-1128-033622-resume` used converter SHA-256
`19c5e6384b33e7fdeaab19077cc153db48595283317e7ad3500ca59a75896388` and
reached `apply-mid-ranges` at the 1,240 MiB ceiling. A distinct recovery
process returned healthy writable ReFS. Its independent listing matched
all 100,006 objects and cleanup passed. The trace verified 101,414 peak
handles and 1,090 MiB peak private memory for conversion, with 216 handles
and 493 MiB peak private memory for recovery. The hold took about 186 s
to reach and recovery took 147.3 s. The preceding spill-only build reached
the same hold in about 203 s and recovered in 132.2 s. These single runs
verify the route and record its cost. A controlled performance series and
rollback on the new capture build are still due.

The ReFS resource-backed walk keeps small listings inline and transfers wide
listings to a single authenticated scratch file per walk. The same open
directory handle supplies the complete restart-to-EOF pass, with metadata
readback on both sides. Namespace and formatter-cache validation replay the
stored entries in order. The complete report continues to serialize the
original name array. Validation indexes and constructor handles still grow
with object count. This build had yet to demonstrate two million files on 2 GiB.

The Rust 1.100.1 development build in
`.lab/builds/refs-directory-pages-1128-041435/` has converter SHA-256
`d7883b558baa03cc9c87863f1255b9f29b6d76ab7317c1491ebd9e4135926336`.
The locked workspace suite passed 1,224 tests with 15 ignored. The focused
namespace regression reopens spilled rows, preserves exact UTF-16 names
in the report, and rejects a listing span read for the wrong row.
Windows 11 build 26300.9457 attempt
`wide-100k-refs-directory-pages-1128-041540-resume` reached
`apply-mid-ranges` with the 1,240 MiB limit. A separate process at the
same limit returned healthy writable ReFS 3.14 with 4 KiB clusters. The
independent listing covered 100,006 objects with zero differences after
the existing System Volume Information allowance. Cleanup passed.
Sampled peak private memory was 1,094 MiB for conversion and 489 MiB
for recovery. The workers peaked at 101,419 and 222 handles, respectively.
The matching `wide-100k-refs-directory-pages-1128-041540-rollback` case
reached the same hold and returned healthy writable NTFS by a separate
process at the same limit. Its exact listing matched all 100,006 objects
with zero differences and no exceptions. Cleanup passed. Sampled peak
private memory was 1,091 MiB for conversion and 52 MiB for rollback, and
the workers peaked at 101,306 and 168 handles. Other host work overlapped
part of these runs, so their elapsed times do not establish a speedup.
The constructor in that build reserved 124 MiB at this width to collect a
separate directory listing before comparing it.

The constructor now compares wide listings one native response at a time.
Its query workspace is 768 KiB, and the comparison records each observed
name in the existing index. That index stores the parent path once per
directory. It still checks the exact child name, native identity, type,
duplicates, coverage and terminal EOF. Smaller directories keep their
parallel buffered path.

The Rust 1.100.1 build in
`.lab/builds/constructor-directory-stream-1128-050435/` has converter
SHA-256 `e68bd1f8bda220da4e8e9afaa4eb310ed2e5ab4f77de6ddfb262dc2889fe44b2`.
All 1,225 locked workspace tests passed, with 15 ignored. The two native
attempts ran on Windows 11 build 26300.9457 at 1,240 MiB, returned healthy
writable ReFS 3.14 with 4 KiB clusters, and matched the independent listings.

| Attempt | Listed objects | Streamed constructor passes | Peak private memory | Peak handles |
| --- | ---: | ---: | ---: | ---: |
| `constructor-stream-100000-1128-050838-fast` | 100,006 | 1 | 1,085 MiB | 101,409 |
| `constructor-stream-5000-1128-050838-thorough` | 5,015 | 2 | 354 MiB | 6,171 |

The fast case's directory-check step peaked at 357 MiB of required
reservations with the rest of the constructor still live. The prior
100,000-file sample recorded 380 MiB for that step. The thorough case
also exercised junctions and symbolic links through both metadata passes.
Both verdicts reported cleanup success. An independent check confirmed
that the test drive and both fixture files were gone.

The fast fixture's detach took about three minutes. The guest recorded
six Disk event 51 warnings naming its disk at the end of cleanup, after
the successful conversion and listing comparison. The raw XML is in
`constructor-stream-storage-events.json` in the fast attempt directory.
These attempts establish functional and resource evidence for the
constructor change. Clean storage qualification and the two-million-file
target still require their own gates.

The frozen ReFS namespace verifier now records each successful observation
in the expected-name entry it already holds. This removes the second set
of decoded names and the report pass used to size its reservation. Exact
name, identity, attributes, duplicate detection and complete membership
are still checked. The former reservation formula charged 7.63 MiB for
the 25,000 sixteen-unit names in the wide fixture alone.

Matched attempts `closing-membership-25000-1128-053730-baseline` and
`closing-membership-25000-1128-053730-revised` ran on Windows 11
26300.9457 with a 1,240 MiB converter limit. Both reached
`apply-seal-recorded`, resumed in a separate process at the same limit,
and returned healthy writable ReFS 3.14. Both independent listings
matched all 25,006 objects and both fixtures were removed. The baseline
converter SHA-256 was
`e68bd1f8bda220da4e8e9afaa4eb310ed2e5ab4f77de6ddfb262dc2889fe44b2`.
The revised converter SHA-256 was
`46516d742e3fde7d7aa5f23f4abb33fcb0264d8ff7c21740be424fa69f734b29`.
Its locked workspace suite passed 1,226 tests with 15 ignored.

| Build | Required reservations in closing walk | Required reservations in final observation | Conversion peak private memory | Resume peak private memory |
| --- | ---: | ---: | ---: | ---: |
| Baseline | 309 MiB | 159 MiB | 553 MiB | 165 MiB |
| Revised | 309 MiB | 159 MiB | 549 MiB | 162 MiB |

This pair verifies the changed path at the tested count and records
unchanged stage reservation peaks. The larger count-dependent indexes
and handles still need engineering and qualification. Both fixtures
logged six Disk event 51 warnings at detach, after the successful listing
comparisons.
The raw event XML and test window are retained in
`.lab/builds/closing-membership-1128-053638/guest-storage-events.json`.

Diagnostic control `native-refs-detach-control-1128-054545` used a
Windows-formatted 2 GiB Dev Drive with 4 KiB clusters and the same
25,000-file generator. The converter did not run. The native use
workload passed, including five offline/online cycles, and cleanup
removed the drive and its backing file. The separate event query,
which included detach, recorded zero storage warnings or errors.
`native-control-storage-events.json` retains that interval.

The follow-up 50 GiB pair used the same 25,000-file generator and 4 KiB
Dev Drive target. Native control
`native-refs-detach-matched-1128-054753` and fast conversion
`converted-refs-detach-matched-1128-055117` passed the same use workload,
including a 6 GiB fill and delete, a snapshot, and five offline/online
cycles. The revised converter matched all 25,006 objects before the use
workload. Both attempts removed the fixture and drive letter. Their
event windows included detach. The native control recorded zero storage
warnings or errors. The converted case recorded two ReFS event 135
warnings during the intentional offline/online cycles and zero Disk
event 51 warnings. Its final detach still took about three minutes.
The causes of that delay and the earlier Disk event 51 warnings remain
open.

Rust 1.100.1 also completed 100,107-object interrupted runs at the 1,240 MiB
memory ceiling. The separate-process resume returned writable ReFS with zero
listing differences and zero payload bytes replayed. The separate-process
rollback returned writable NTFS with an exact zero-difference comparison.
The sampled conversion workers reached 101,473 and 101,322 handles. The
resume and rollback recovery workers reached 215 and 168 handles. Each run
retained its listing, host storage trace, process trace and verdict under
`.lab/hyperv/attempts/scale-rust101-100k-recovery-1128-014337-*`.

The Rust 1.100.1 500k attempts `scale-rust101-handles-500k-1128-011520`
and `scale-rust101-handles-500k-12g-1128-013104` stopped before writes.
Their 1,240 MiB converter limit capped the memory used by the admission
estimate at 1,860 MiB of effective free memory against a 7,714 MiB
requirement. The first run verified an exact source listing and sampled
541 handles before refusal. The harness now forwards the same memory
limit to check, conversion and recovery, and preflight uses the configured
limit in the refusal message when it is the constraint. A successful
500k run is still needed to measure the new build's handle peak.

The single-file payload development build used SHA-256
`68c28a9eab5e7ae3da27c1cd14e91dd95a88bcf83a181dbc1892603ab3e70d27`.
Round `completion-payload-043148` passed WOF resume and rollback, Cloud
Files resume, provider-down refusal and resume with two approved omissions.
The recovered listings matched, including the cases with a malformed
optional report. This build removes the per-copy handle and repeated
disposition-map clones. Required namespace and constructor state still
grow with the object count.

Windows gate `pp0441` matched the listings for both baseline fixtures,
the lived-in data case, 512-byte NTFS clusters and 4Kn sources to both
target cluster sizes, and the full Windows volume. The original Windows
installation reached the desktop from disk 0 alone with Secure Boot on.
C: was partition 3 on ReFS 3.14 with 4 KiB clusters, and both the loader
and ReFS driver had valid Microsoft signatures.

### Windows 11 restart handoff evidence

The archived Windows 11 attempt `w11restart-1124-095639` used the v1
outer bundle and v1 core with converter SHA-256
`4b3bebb0b5260ca36753e40fb76ccecf9fd56c6dbe90220a867574bd8420aaa5`.
The bundle hash matches the recorded request and bootstrap pins. Its terminal
receipt records the original handoff-before-finalization protocol. A v1
cancellation archive from `goal-ntfs-restart-1123-233843` also retains matching
request and bootstrap pins.

Native cross-version attempt `wr-legacy-current-1127-224148` paired that
historical producer with current WinRE recovery executable SHA-256
`f6d58e59affc9002316a5dce1c98b4de3126c5c5fe2fc35b3b24962a6a42cefd`.
The producer prepared a fresh v1 outer bundle and core. The native boot
intent pinned the current recovery executable before restart. Both pins and
the archived records were verified. The current runner followed the v1
lifecycle and returned healthy writable ReFS with zero listing differences
across 505 objects and the existing System Volume Information allowance.
The same historical producer refused the controlled post-flush flag in
`wr-legacy-post-rb-1127-232205` before restarting. The harness found the
source writable as NTFS and retained its failure checkpoint. That attempt
exercised option admission. The v1 producer at `cff8dcc8` includes the
controlled post-flush path and can prepare the interrupted fixture while
pinning the current recovery executable.

Attempt `wr-legacy-post-rb-1127-233306` used that v1 producer, built from
`cff8dcc8b68a7aca8fdda2f77a87ba4f82863edb` with converter SHA-256
`83ab1ce550054c838967e024f216080eef75b1bb0bdf4423878493ad001a79e5`.
The current recovery executable retained the same hash. The VM powered off
after flushing and reading back 21,712,896 bytes, with the 4,096-byte
discovery write still pending. A fresh WinRE boot restored the bundle's
pinned old selected-range digest, verified the original boot selection,
and returned writable NTFS. The independent comparison matched all 505
objects exactly, with zero allowances. The archive digest and v1 bundle
and recovery executable pins all matched.

The paired forward attempt `wr-legacy-post-rs-1127-234835` used the same
producer and recovery executables. WinRE read back 22,544,384 bytes before
the VM power cut. The fresh runner wrote the pending 4,096-byte discovery
block and its terminal receipt matched the bundle's pinned new selected
digest. It verified the original boot selection and returned healthy
writable ReFS with zero differences across 505 objects under the existing
System Volume Information allowance.

Native attempt `wrev2-1127-133518` completed an ordinary fast version 2
restart conversion with development converter SHA-256
`ad300193f06272bfd859b5907b7b98ca22293fd82995beb039d4035f9b8f462a`.
The independent before/after listings covered 505 objects with zero
differences. WinRE recorded `actual-cold-verified-before-handoff-v2` and
505 retained-map bindings. The receipt records journal closure, partition
attribute restoration and readback of the original boot selection. Windows
returned with P: mounted writable as healthy ReFS. Interruption cases and
signed-candidate qualification still require their own runs.

Native attempt `wr-fast-rb-1127-141918` used the same build and powered off
after fast read-only verification at `winpe-before-verified-handoff`. A new
WinRE boot accepted rollback. Its closed ABT receipt matched the expected
restored-range digest, verified the original boot selection, and preserved
unrelated boot entries. Windows returned with healthy writable NTFS and
all 505 objects matched exactly with zero allowances or differences.

Native attempt `wr-fast-rs-1127-143245` used the same build and power-cut
point, then selected Resume in the new WinRE boot. The terminal receipt
recorded read-only verification before handoff, the same selected digest
and 505 retained-map bindings. Recovery replay wrote zero payload bytes.
Windows returned with healthy writable ReFS and the independent listing
comparison reported zero differences across 505 objects.

Native attempt `wr-thor-rs-1127-145252` repeated that power cut in thorough
mode. The separate WinRE worker verified the same selected digest and
hashed all 405 streams against their content baselines before handoff.
Recovery replay wrote zero payload bytes. The 507-object manifest showed
zero differences after Windows returned with healthy writable ReFS.

Native attempt `wr-thor-rb-1127-152953` used the same build in thorough
mode. It hashed all 403 streams before handoff and the harness observed
the VM powered off at that point. A fresh WinRE boot accepted rollback.
The terminal ABT receipt matched the restored-range digest calculated
before the cut and verified the original boot selection. Healthy writable
NTFS returned with an exact 505-object manifest and zero allowances.

Attempt `wr-fast-torn-1127-151454` reached the simulated torn-marker stop.
The fresh WinRE boot refused the journal because its index opener required
an exact lifecycle before the interrupted-handoff proof could run. The
failure checkpoint retains the source and working disk. The fix gives this
proof a separate opener that authenticates the journal body and requires
the recognized torn handoff beside exact apply intent; the native proof
still verifies the selected source bytes before marker settlement. The
release-mode build receipt is in `.lab/builds/completion-torn-fix-1127-152850/`.

The corrected fast run `wr-torn-v2-1127-154550` used converter SHA-256
`a6722ffd00e4afd4975ef5f51345eef53241a1a166d09348caf5e0860d1d1642`.
A fresh WinRE boot authenticated the selected ReFS bytes, recognized the
injected marker by its digest and settled the partial handoff to the
pre-handoff state. Resume wrote zero payload bytes and finished with 505
retained-map bindings. Healthy writable ReFS returned with zero listing
differences across 505 objects and one existing System Volume Information
allowance.

Fast attempt `wr-fast-hnd-1127-155920` used the corrected build and
stopped after writing a durable handoff. WinPE lacked `findstr`, so the
rollback probe was retried using the same pinned startup command and
`cmd` built-ins. The raw frames, failed command and retry are retained.
The probe exited 1 and the native refusal receipt records that no payload
writer was issued. After an observed VM power cut, WinRE recovered the
same selected-range digest and wrote zero payload bytes. Writable ReFS
returned with zero differences in the independent 505-object listing
under its existing System Volume Information allowance. The harness now
uses the built-in command and orders OCR lines by position. The automatic
thorough run below covers the corrected harness.

Thorough attempt `wr-thor-hnd-1127-162132` used a 4 GiB working disk.
The constructor charged a diagnostic snapshot for the native witness's full
budget and tried to grow a shrink-only reservation. The converter returned
the source as writable NTFS. The fix obtains a separate lease before opening
the witness and charges the snapshot for its retained fields. The harness
also handles missing archived records without masking the preparation error.
The locked release build is recorded in
`.lab/builds/completion-partition-witness-1127-162840/`.

Thorough retry `wr-witness-hnd-1127-163425` used converter SHA-256
`1762bf3aef3b2e033e2b78ca2c03b1a9cbdcf3fed244e79cfe56a3709b6268ca`.
It passed the earlier reservation step and reached payload materialization.
The 4 GiB working profile exhausted its 15,241,216-byte diagnostic ledger
before the restart, and the source returned as writable NTFS. The archived
ledger and failure checkpoints were retained. The ledger attributes 8.6 MB
to source/shadow checks and 5.3 MB to closing source-owner checks.

With more host storage, `wr-storage-hnd-1127-220409` passed the fully
automated thorough durable-handoff case using the same converter. The
rollback probe exited 1 and the refusal receipt shows that no payload
writer was issued. A new WinRE boot hashed all 403 streams against their
baselines and resumed with zero payload replay. Writable ReFS returned
with zero differences across 505 objects and the existing System Volume
Information allowance. The three executable hashes, archived records,
and boot chronology match the case evidence.

Thorough attempt `wr-thor-torn-1127-222841` used the same frozen build.
The fresh WinRE boot matched the partial marker by digest and authenticated
the selected payload before settling it. Resume hashed all 403 streams and
wrote zero payload bytes. Writable ReFS returned with zero listing differences
across 505 objects and the existing System Volume Information allowance.
The journal proof, boot chronology, archive digest, and all three executable
hashes passed the updated validator.

Fast attempt `wr-fast-vfail-1127-225431` used the same frozen build and
injected a failure after observing 504 native metadata objects. The stop
receipt confirms that the handoff write had not started. The harness
powered off the VM and selected rollback in a fresh WinRE boot. The
terminal receipt matches the expected restored-range digest and verifies
the original boot selection. Writable NTFS returned with an exact
505-object manifest and zero allowances.

Thorough attempt `wr-thor-vfail-1127-230808` repeated the same failure at
final verification with the full-content policy. A fresh WinRE boot
restored the expected selected-range bytes and verified the original boot
selection. The returned writable NTFS listing matched all 505 objects
exactly. The updated validator accepted the archived proof and boot order
with the original three executable hashes.

The post-flush restart harness now preserves both manifests and requires
an exact comparison for rollback, including the v1 test path. The release
gate rejects a post-flush rollback verdict without that exact comparison.

The release validator requires the observed VM power cut to fall between
the previous and returned Windows boots. Torn and durable handoff receipts
require integer journal offsets, payload replay and stream counts, and the
rollback exit code. The saved native receipts pass these stricter checks.

The standing 1-in-40 administrator fixture `wr-adm40-1127-133755` used
the same development converter. The source and target listings matched
with zero differences, including the expected short-name links. The
fixture mounted as healthy ReFS 3.14 and cleanup succeeded.
The 1-in-10 SYSTEM fixture `wr-fixt10-1127-141403` also matched with zero
differences and passed cleanup. Its source listing covered 26,591 objects,
and its ReFS listing included 15,620 short-name links.

Attempt `wrp-native-090918-fast` used converter SHA-256
`5aaabd5f1bd647a7e57b6833b96342094d4429cb857eeea5bffd89556eeb3d3b`.
The 2 GiB data partition contained 505 listed objects. Windows prepared
543 journal rows before the diagnostic ledger reached its admitted
65,449,984 bytes. Preparation stopped before reboot and the harness
observed the partition back online and writable as NTFS. The attempt did
not reach the revised read-only verification or produce a final listing.
The source-host records and working VHD are retained. The harness now
captures diagnostic ledgers separately from its small-file archive so
a subsequent attempt can preserve the complete trace.

The retained preparation ledger contains 270,201 events. Its repeated
object keys and reference metadata accounted for most of the space that
can be removed. The compact ledger records each event's six fields in
order, encodes buffers as hex and refers to earlier literals by ID.
Literal lengths and digests remain in the trace. The format applies to
diagnostics. Replay and source authorization use their existing records.
`python lab/Read-PartitionNativeEvents.py <ledger>` expands either ledger
format into named events and validates its literal digests and references.
Replaying all 32,539 retained records through the compact encoder reduced
the ledger from 65,443,118 to 39,637,545 bytes. The decoded records
matched, including all native input and output buffers. A native restart
attempt still needs to demonstrate that the complete run fits its budget.

## Adaptive RAM and working storage

New whole-disk runs sample available physical memory and Windows commit
during preparation. Required allocations can grow to the explicit converter
limit after releasing optional work. Metadata groups can borrow unused
admitted working storage. Temporary sort inputs, walk reports and capture
batches can use leased RAM to relieve disk pressure. The journal, its
recovery records and the provider's minimum free space require persistent
storage. Existing publications keep their recorded limits.

The 2 GiB guest with a 5 GiB scratch disk and a 320 MiB converter limit
completed `adaptive-1129-0516-pressure` on converter SHA-256
`1a2623c53903d23bdea3e63c7ce1a737bf812324b035dbab93ed25dca04758e5`.
The pressure helper took and returned 128 MiB during payload supply. Guest
free memory reached 153 MiB. Recovery started in another process at the
same limit from the durable apply seal. All 20,027 objects matched and
cleanup passed. The same binary's initial scratch-pressure attempt
stopped in target capture before publication and restored NTFS. Required
capture metadata reservations were subsequently given a bounded wait.

Converter `7a823b5da9a6b564ab7beda23f579e203c4eb4ea46720351cda54d0b890a0f89`
passed the corresponding `adaptive-1129-0536` trials for timed RAM
pressure and resume, transient scratch pressure on the 4Kn fixture,
mid-apply rollback, and thorough resume. The RAM trial spilled 79 report
blocks. The scratch trial waited for a source-tail file when 530,075,648
bytes were free and 1,068,819,228 were required. All four trials reported
zero listing differences and successful cleanup. The 100,107-object case
passed its check and stopped before publication at a 76,642,904-byte
private-move workspace request. NTFS was restored. The bitmap query and
its reservation can both use the bound from the actual partition geometry.

On converter `1aee654a283f2e2853e34c6deffb2c837d6bc5ea2a574d9af425ed85b3729263`,
the 8 GiB partition with 4 KiB clusters needed at most 262,160 bytes in
one destination bitmap reply including the native header. The
`adaptive-1129-0559-100k` precheck passed. The converter reached private
placement, where both fresh bitmap views reported the requested destination
occupied. Windows returned error 5 and all eight replans were exhausted.
The converter reported restoring unchanged NTFS before publication, and
the harness confirmed cleanup.
Across 45 samples it reached 101,266 handles, 512,159,744 bytes of private
memory and 1,852,346,232 bytes of working files. The apply hold was never
reached, so this run provides no 100k recovery result.

On that same binary, six native cases passed with zero reported listing
differences and successful cleanup on a 2 GiB VM with a 5 GiB scratch disk.

| Case | Verified result |
| --- | --- |
| 20,027 objects, 320 MiB cap, 128 MiB of pressure taken and released | 79 walk blocks spilled, then a new process resumed from the apply seal. |
| 20,027 objects, transient scratch pressure on 4Kn | The converter waited before a required metadata write. Worker samples fell to about 506 MiB free and recovered above 3 GiB. Conversion completed. |
| 20,027 objects, 320 MiB cap | Mid-apply rollback restored the exact NTFS listing. |
| Mixed workload, 4 KiB ReFS | Thorough verification and fresh-process resume passed on 76 objects. |
| 512-byte NTFS clusters to 64 KiB ReFS | Fresh-process resume passed on 79 objects. |
| 4Kn, 4 KiB NTFS clusters to 64 KiB ReFS | Thorough-mode mid-apply rollback restored the exact 76-object NTFS listing. |

The build used Rust 1.100.1. Formatting, Clippy, the release build and
1,284 workspace tests passed. Fifteen tests were ignored. Independent
listing-tool SHA-256 was
`c0584cc1346e9793a3e5481a8c36099a68a1e41c8f81996b8720fd316e30cae2`.

Per-file format ceilings and the aggregate scratch budget are fixed once
the run records them. Large source indexes and constructor handles still
grow with workload size. For two million ordinary single-stream files and
a root directory, current admission requires at least 6,000,009 handle
slots charged at 256 bytes each and 768,000,320 bytes for indexes. Together
they exceed 2 GiB before any workspace or OS memory. Qualifying this count
on a 2 GiB guest requires bounding those owners and indexes. The retained
two-million-object result belongs to the larger guest profile.

### Changes after the 2026-11-29 adaptive run (not yet run in the lab)

- A failed memory query keeps the ledger's last ceilings (#343). Walk rows
  kept in RAM after the walk can still be given up (#344).
- Placement scratch is taken from the top of the volume, away from where
  ReFS allocates its own metadata, and the re-plan limit counts plans in a
  row without progress, with a volume flush before each fresh view (#345).
  Each drift prints a `placement-drift:` line.
- Finalization, recovery, review, prealignment, partition preparation and
  partition recovery can grow required memory to `--memory-limit`.
- Every required writer waits for working storage on one allowance per
  ledger (thirty minutes in all, five per wait), and only for a real
  shortage. The capture draws from the shared pool, and every free-space
  check counts the journal the capture will need.
- Batches step down under pressure instead of falling to one object; an
  eighth of the limit stays free of caches.
- New timing: waits for working storage, rows spilled and read back, store
  chunk decodes, temporary-RAM refusals, batches cut short, the live
  ceiling and largest single request per phase, last-resort evictions.
- Gate cases: a recovery held to the conversion's limit, and 50,000 files
  on 8 GiB.

Per-file memory, toward two million files on a 2 GiB machine:

- The shadow constructor keeps its placeholders in a window. A closed
  placeholder's record is in a working file of the capture group, and the
  file is reopened by its 128-bit ID (a named stream by its base file's ID
  and its name) with its identity, path and length checked. The window
  follows the ledger and the admission's handle budget and gives memory
  back as a last resort. Metadata completion holds directories and system
  objects open as namespace anchors and windows the file objects' handles.
  The owner approved this window on 2026-11-29; it gives up holding every
  file open, and denying its deletion, from creation to capture.
- Retained coordinates and materialized tails are compact sorted indexes;
  placement derives its slots from the placeholders.
- Walk rows keep their identities with their blocks. The walk's identity
  and name checks, the expected tree's validation, the cached expected
  equality index and the recovery maps' indexes go through sorted runs in
  working storage when their memory is refused.
- The native observation keeps no identity map where each row's own check
  decides it.
- New admissions use schema 3: handles counted as held, and indexes as
  leased. Recorded schemas 1 and 2 keep their arithmetic.
- `--check` estimates 192 bytes an object and 64 a stream beside a fixed
  256 MiB: about 1.2 GiB of free memory for two million files.

The [later grouped runs](performance.md#memory-use-with-millions-of-files)
on 2 GiB completed capture and final verification using working storage.
One ran through to completion and the other resumed in a new process
after the apply seal. Both exact comparisons included all 2,002,026
objects. These results cover 2,000 directories of generated files. A
single directory with two million entries needs separate qualification.

The earlier per-object RAM estimate included the constructor's placeholder index (16
bytes a stream), compact coordinate and tail indexes, the metadata handle
window's 24 bytes a file, completion's restoration order (5 bytes an
object) and, on read-back runs, its mappings (about 48 bytes a file).
The fresh metadata handle index can now use checked pages and a presence
bitmap when they require a smaller reservation.
Recovered metadata completion checks its namespace through a sorted,
paged index, and partition finalization's walk spills to a small arena of
its own beside the run's output. Several spilled checks may now report a
different fault first where a volume has more than one; every condition
and message is unchanged.

## Execution and verification

- Preserve the Windows-built shadow, source ownership and read-only boundaries, prewrite checks, byte comparison, strict manifests, and journal flush and readback order. Use the authenticated marker bytes and recorded lifecycle to decide rollback eligibility.
- For transformation recovery, bind the canonical affected object and stream identities and their source, consent and frozen-list commitments through the authenticated publication. Use a versioned, reopenable artifact and verify it before it can affect coverage. The human report is separate. Legacy forward recovery needs independently proven coverage, and rollback retains its journal and source checks.
- Keep transformation-dependent target coverage in forward recovery and use the authenticated journal and source state for legacy rollback. Preserve the envelope, expected-store, source, locator and journal checks. Cover omitted objects as well as dropped streams in the interruption cases.
- For each case record the commit and executable hashes, route and platform, verification mode, requested and reached hold, recovered result, manifest and integrity outcomes, cleanup result and retained evidence. Keep pre-preparation state, authorized preparation changes and the frozen rollback baseline distinct.
- Run locked workspace tests and the standing fixture gates before commits, and CI on the PR head before merging. Exercise native interruption boundaries on affected paths. Keep failed workload and resource observations, including admission refusals.
- Protect the lab's shared disk chains and checkpoints. Get approval for removal under `.lab` and for destructive physical tests on a designated device. Keep credentials in the established environments.
- The release soak allows five minutes per profile to start rounds. The separate nightly soak allows four hours. Document remaining unqualified profiles and preserve historical evidence under its original build and mode.
