<#
.SYNOPSIS
Converts one NTFS data volume of a chosen geometry in a lab VM's control OS
and compares the volume's listing before and after.

.DESCRIPTION
The boot harness (Invoke-BootConversionAttempt.ps1) converts the lab's Windows
partition, which has one geometry. This script makes a data volume of the
geometry asked for, fills it with a fixed set of ordinary and awkward
objects, lists it, converts it with `ntfs2refs --drive`, lists it again and
compares the two listings with lab-volume-manifest. It takes seconds, so one
VM can run a whole matrix of geometries.

The control OS must already be up: run
`Invoke-BootConversionAttempt.ps1 -Name <n> -NoConvert -KeepScratch [-VmId ...]`
first. The volume is a VHDX on that attempt's scratch disk (S:), or, for
-SectorBytes 4096, a VHDX the host makes in this attempt's folder and attaches
to the VM for the length of the attempt. A clean attempt removes it unless
-KeepVolume is given. An ordinary use failure keeps the disk and working
files for inspection. See retained_fixture and cleanup_ok in the verdict.

Outcomes: converted (ReFS, listing identical), converted-but-listing-differs,
converted-but-target-differs (with -ExpectTarget: Windows reports another
kind of ReFS volume than the one expected),
refused-source-unchanged (the converter stopped and the NTFS volume lists
exactly as before), refused-as-expected (the same, and -ExpectRefusal matched),
refused-after-shrinking-the-partition (it lists as before, and is shorter),
and named failures. With -InterruptAt: resumed (recovered to ReFS, listing
identical) or rolled-back (recovered to NTFS, listing exactly as before).
With -StopDuringPreparation: preparation-cancelled (the command the run
printed for this case gave the NTFS volume back, listing exactly as before)
or, with -AfterStop restart, restart-refused-then-cancelled (a new run was
refused with that way back named, and it then worked). With
-PowerOffDuringPreparation as well, the VM is turned off in that phase and
started again instead of the converter's process being ended:
preparation-cancelled-after-power-off (the source's virtual disk was attached
again, the same command gave the NTFS volume back, listing exactly as before).
With -Review the run stops for review (--review): the volume has to be
mounted read-only as ReFS and list as before, and the command the stop
printed then commits it (resumed) or, with -RecoverMode rollback, puts NTFS
back (rolled-back). With -Tamper as well, a file is written to the volume
after the stop, and both commands have to be refused with the disk left
offline and read-only and no byte of the partition changed
(review-tampered-both-refused).
Records land in .lab\hyperv\attempts\<Name>\.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$Name,
    [string]$VmId = '8f7fc646-8c9f-41d0-b65a-ecfadccfc36a',
    # The guest account's saved credential. The reference VMs share one; a VM
    # made by New-ServerLabVm.ps1 has its own and prints where it is.
    [string]$CredentialPath,
    # NTFS allocation unit of the source, in bytes: 512 through 2097152.
    [int]$ClusterBytes = 4096,
    # Logical sector size of the source disk. 4096 is a 4Kn disk.
    [ValidateSet(512, 4096)][int]$SectorBytes = 512,
    # format /L: 4096-byte file records on a 512-byte-sector disk.
    [switch]$LargeRecords,
    # Size of the source partition. ReFS covers whole 64 MiB units.
    [int]$PartitionMB = 51200,
    # 'default' gives the converter no --target-format, as someone does who
    # does not know the option: what it then asks Windows for, and what
    # Windows says the volume is, are in the verdict (target.requested,
    # target.windows_reports). -ExpectTarget holds the run to one of them.
    [ValidateSet('dev-drive', 'standard', 'default')][string]$TargetFormat = 'dev-drive',
    # A pattern for what Windows has to report the converted volume as, for
    # example '^standard' or '^Dev Drive'; a volume it reports as anything
    # else makes the outcome converted-but-target-differs.
    [string]$ExpectTarget,
    [ValidateSet('', 'in-place', 'shadow-copy')][string]$ExpectMajorityPayload = '',
    # ReFS allocation unit of the target, passed as --target-cluster-bytes; 0 leaves the converter's default.
    [int]$TargetClusterBytes = 0,
    [ValidateSet('system', 'administrator')][string]$RunAs = 'system',
    # What to put on the volume: the fixed mixed set, nothing but one file, a
    # file of many streams and one of many islands, or the mixed set with what
    # a volume that has been in use has (see -Features).
    [ValidateSet('mixed', 'minimal', 'many', 'lived-in')][string]$Content = 'mixed',
    # NTFS features to add after the content, made by guest\Add-VolumeFeatures.ps1:
    # objectids, security, ea, links, longpath, deep, bigdir, bigfile, full,
    # copy, usn, casemark, manyfiles (all of which convert; -Content lived-in
    # adds them except bigfile, full, casemark and manyfiles), shortnames (dropped
    # by default; refused with -RefuseShortNames), temporary and offline (which
    # convert with -AcceptPlain; without it a run stops before it changes
    # anything), and efs, wof, casesensitive, snapshot, bitlocker (which are
    # refused). dirstream converts (named streams on directories). quota
    # converts: the quotas are recorded, not carried over. names, streamnames,
    # compressed-sparse and compressed-folder-list convert (the last two need
    # -ClusterBytes 4096 or less, on which NTFS compresses).
    # cloud and cloud-down: a sync root of lab-cloud-provider.exe with
    # placeholders fully present, partly present, not present and pinned;
    # with -AcceptPlain 'cloud' converts (its provider runs, and the run
    # downloads what is missing before the freeze: it lists the volume
    # itself after that, --compare-listing, and that listing is the one
    # compared), and 'cloud-down' is refused naming the two it cannot
    # download (its provider is stopped), with the source unchanged.
    # projfs and projfs-down: the same with a virtualization root of
    # lab-projfs-provider.exe (the harness enables Client-ProjFS first): two
    # placeholders hydrated and one not, which 'projfs' reads through its
    # running provider before the freeze, and 'projfs-down' (its provider
    # stopped) is refused for, or leaves out with -LeaveOutCloud.
    # Two are not made through Windows but on the disk itself,
    # by guest\Use-RawNtfs.ps1, with the disk offline just before the run:
    # lfs2 (the control OS's NtfsDisableLfsDowngrade is 1 from before the
    # volume is made until the attempt ends, so a clean dismount leaves the
    # $LogFile restart pages LFS 2.0; they are read and have to be 2.0 and
    # clean, else the outcome is lfs2-not-produced; lfs2.json), ntfs30
    # ($Volume's version written as 3.0 in the MFT and in $MFTMirr, on
    # records still in the 3.1 header form) and ntfs30-headers (as ntfs30,
    # and every in-use MFT record, and the $MFTMirr records that mirror them,
    # rewritten into the NTFS 3.0 header form first). For both the run has
    # to convert the volume as it is, with an identical listing and no
    # ntfs-version-intent.json (the converter reads NTFS 3.0 itself);
    # ntfs30.json.
    [string[]]$Features = @(),
    # With -Features lfs2: restart the control OS after NtfsDisableLfsDowngrade
    # is set (and again at the end, after it is put back), for an NTFS that
    # reads the value only when it starts.
    [switch]$RestartForLfs2,
    # With -Features ntfs30-headers: 'packed' lays each rewritten record out
    # as Windows 2000 does (attributes moved down to just after the 3.0
    # update sequence array, 0x30 for 1 KiB records); 'in-place' leaves them
    # at 0x38, where the 3.1 form put them.
    [ValidateSet('packed', 'in-place')][string]$Ntfs30HeaderLayout = 'packed',
    # With -Features ntfs30-headers: the first MFT record rewritten; 16
    # leaves the system files ($MFT to the reserved records) in the 3.1 form.
    [ValidateRange(0, 16)][int]$Ntfs30HeaderFrom = 0,
    # With -Features ntfs12: the NTFS 1.2 (Windows NT 4.0) volume image
    # written over the partition, made by tests/support/ntfs12.rs for this
    # partition's length (lab/README.md says how).
    [string]$Ntfs12Image,
    # With -Features ntfs12 or ntfs12-version: when Windows leaves the
    # mounted volume dirty or unhealthy, run `chkdsk V: /f /x` on it (output
    # in chkdsk.txt), read its version and health again, and go on to the
    # conversion if it is then healthy: what a user does when the
    # converter's refusal says to run chkdsk, and what chkdsk repairs names
    # what Windows found wrong.
    [switch]$Ntfs12Chkdsk,
    [int]$DirectoryEntries = 20000,
    [int]$BigFileGB = 6,
    [switch]$BigFileCompressed,
    [switch]$ExpectFragmentedNearFull,
    # Files of the 'manyfiles' feature: a volume for measuring how a run
    # grows with their number. The verdict's "resources" has what the run
    # took: the converter's peak memory and the working storage at its
    # largest, sampled every two seconds.
    [int]$FileCount = 500000,
    # Put guest manifests and worker records on the scratch VHDX. Host
    # verdicts stay in the normal attempts directory.
    [switch]$GuestRecordsOnScratch,
    # Further converter arguments, for example '--diagnose'.
    [string[]]$ConverterArgs = @(),
    # Both --verify modes (fast by default, or thorough) hand off after
    # verifying the converted volume. Recorded in the verdict as `verify`.
    [ValidateSet('fast', 'thorough')][string]$Verify,
    # A pattern the converter's error must match for a refusal to count as expected.
    [string]$ExpectRefusal,
    # A laboratory hold point (for example apply-mid-ranges or handoff-sealed):
    # the converter is ended when it reports that it is held there, and the
    # run is then recovered with the command it printed.
    [string]$InterruptAt,
    [ValidateSet('resume', 'rollback')][string]$RecoverMode = 'resume',
    # Limit just the recovery process of an interrupted conversion.
    # With no override, resource measurements keep the conversion's limit.
    [ValidateRange(1, 2147483647)][int]$RecoveryMemoryLimitMiB,
    # Damage the test's optional transformation report while the first
    # worker is stopped, then restore it for independent listing comparison.
    [switch]$CorruptPlainReportOnRecovery,
    # Use a different converter for the recovery process to check that it
    # can read a publication made by the original worker.
    [string]$RecoveryTestBinary,
    # Prove resume rejects damaged transformation facts, or rollback rejects
    # a damaged frozen fingerprint before changing any journal bytes. Restore
    # the file and perform the requested recovery of the same fixture.
    [switch]$RejectDamagedRecoveryFacts,
    # Test EFS with an inheritable Everyone grant on the scratch parent, and
    # inspect the retained plaintext and shadow before a fresh worker runs.
    [switch]$ExpectProtectedPlainScratch,
    # Run the converter with --review (#110): it stops before its handoff with
    # the volume mounted read-only as ReFS and exits 0. The harness holds the
    # stop to that (a write to V: has to fail, and V: has to list as it did
    # before the run), then runs the command the stop printed: the one that
    # keeps the conversion, or with -RecoverMode rollback the one that puts
    # NTFS back, and judges the result as it does a run that was interrupted
    # and recovered (resumed, rolled-back). With -InterruptAt as well the run
    # is ended at that hold before it stops (review-sealed and review-recorded
    # are holds of a review run alone) and recovered as any interrupted run.
    [switch]$Review,
    # With -Review: after the stop the disk's read-only attribute is cleared,
    # a file is written to V:, and the attribute is set again. Neither
    # command may then do anything: both are run (the one -RecoverMode names
    # first), each has to be refused with the words that say the volume is
    # not what it was at the stop, the disk has to be offline and read-only
    # after each, and the partition's bytes have to be what they were before
    # the first (review-tampered-both-refused).
    [switch]$Tamper,
    # A phase of preparation, as the converter's progress records name it (for
    # example payload_supply or recovery_journal): the converter's process is
    # ended as soon as it reports that phase, before it has printed a
    # recovery command or written to the volume. What that leaves is recorded.
    [string]$StopDuringPreparation,
    # What is done about a preparation that was stopped. 'cancel' runs the
    # command the run printed for this case at its start. 'restart' first
    # starts the same conversion again as if nothing had happened, which is
    # what someone does who did not see the run stop: it has to be refused
    # with words that name the way back, and the cancellation is run then.
    [ValidateSet('cancel', 'restart')][string]$AfterStop = 'cancel',
    # With -StopDuringPreparation: the converter's process is not ended in
    # the phase. The VM is turned off under it and started again, as a
    # machine that lost power while a run prepared (the lab cannot cut power
    # to the storage; it can turn the VM off). What the run had shown until
    # then is kept, as the user would still have it on the screen. The
    # control OS that comes up has lost the virtual disks it had attached:
    # the source's is attached again, and the cancellation the run printed at
    # its start is run then. For a source in the guest (not -SectorBytes
    # 4096, whose disk the host attaches), without -Siblings, and with
    # -AfterStop cancel.
    [switch]$PowerOffDuringPreparation,
    # Run the converter with --diagnose: nothing is written, and the volume
    # must list exactly as before whatever it reports.
    [switch]$Diagnose,
    # Sample the converter's stacks while it runs (needs ntfs2refs.pdb beside
    # the binary); the profile lands in stacks.txt.
    [switch]$SampleStacks,
    # Islands of the sparse file that -Content many makes.
    [ValidateRange(1, 2147483647)][int]$Islands = 70000,
    [ValidateRange(1, 2147483647)][int]$NamedStreams = 200,
    [string]$Binary,
    [string]$ManifestBinary,
    # Existing host directory under which the attempt's records are made.
    [string]$RecordsDirectory,
    [int]$TimeoutMinutes = 60,
    # After a conversion whose listing is identical, use the volume: write,
    # change, rename and delete files, fill it and free it, snapshot it, mount
    # it again (guest\Test-ConvertedVolumeUse.ps1). A step that fails makes
    # the outcome converted-but-use-failed.
    [switch]$Acceptance,
    # The control for -Acceptance: nothing is converted. Windows formats the
    # volume as ReFS itself, the content is put on it, and the same use test
    # runs. Use -Content minimal or mixed with features that ReFS can
    # hold (copy, security, ea, links, longpath, deep, bigdir). -Siblings
    # gives both cases the same GPT layout and independent comparisons.
    [switch]$NativeRefsControl,
    # Run the converter as a script would: `--yes --volume-serial <the volume's
    # serial number>`, with nothing typed at its prompt. A recovery gets --yes.
    [switch]$Unattended,
    # With -Unattended: give a serial number that is not the volume's. The run
    # has to refuse before it opens anything.
    [switch]$WrongSerial,
    # Run `ntfs2refs --check` on the volume first and record what it says
    # (check.txt, and `check` in the verdict). The attempt then goes on as
    # usual and the two are compared: a check that found nothing before a
    # conversion that was refused, or the other way round, adds
    # "-but-check-disagreed" to the outcome, and a check that named a
    # refusal other than the one the conversion gave adds
    # "-but-check-named-another-refusal".
    # Leave the control OS's scheduled drive optimisation on (see the note
    # where it is switched off, and issue 132).
    [switch]$WithDriveOptimization,
    [switch]$Check,
    # Only the check: nothing is converted, and the volume has to list
    # exactly as before and be as long, online and writable as before.
    # Outcomes: check-clean, check-found-refusals (check-refused-as-expected
    # when -ExpectRefusal matches one of them), check-inconclusive,
    # check-changed-the-source.
    [switch]$CheckOnly,
    # With -Check or -CheckOnly: a file is created on the volume a moment
    # before the check and nothing waits for Windows to write it out, as
    # when someone saves a file and starts the converter. The check has to
    # read it: on a volume with short names its refusal counts the file.
    [switch]$FreshFile,
    # With -Check or -CheckOnly: while the check reads, a program holds a
    # file open that it has deleted. NTFS keeps such a file in a directory
    # of its own until the handle closes, and a volume in use can have some
    # at any moment. The check must not refuse the volume for it and has to
    # say in a note that it saw one; the handle is closed before the run.
    [switch]$DeletedWhileOpen,
    # With -CheckOnly: files are written to and deleted from the volume all
    # the while it is read. The check may find the volume at rest or not; it
    # must never report a refusal that is not there.
    [switch]$WriteLoad,
    # Put the source on a disk it shares with four other partitions: an EFI
    # system partition (FAT32, no letter), W: (an ordinary NTFS volume), and
    # behind the source X: (NTFS, write-protected in the partition table)
    # and a partition of another operating system, with no file system
    # Windows knows. Before the run and after it W: is listed and compared
    # exactly, and the other three, which nothing writes to, are hashed
    # through the disk; W: and X: have to be back under their letters.
    # A mismatch adds "-but-siblings-changed". An observation that
    # cannot be completed adds "-but-siblings-unverified". Both fail.
    [switch]$Siblings,
    # The source disk is MBR instead of GPT: the volume is a primary
    # partition of type 07. With -MbrBeside a second primary partition (W:,
    # NTFS, one file) lies beside it, which makes the disk one the volume
    # shares.
    # Memory taken away from the converter while it runs: once it reports
    # the phase -TakeMemoryAt, another process in the control OS allocates
    # this many MiB, writes to all of it and holds it until the converter
    # has ended. A run that fits itself to the machine has to go on, slower,
    # and convert; it must not stop for memory.
    [int]$TakeMemoryMB = 0,
    [string]$TakeMemoryAt = 'payload_supply',
    # Return the helper's memory during this worker and require an observed return.
    [ValidateRange(0, 7200)][int]$ReleaseTakenMemoryAfterSeconds = 0,
    [switch]$SourceMbr,
    [switch]$MbrBeside,
    # The working directory is on an MBR disk of its own (M:\runs, a virtual
    # disk made for the attempt) instead of on S:.
    [switch]$WorkingMbr,
    # With -Siblings, something about W: for which a run has to refuse the
    # disk: 'busy' keeps a file on it open, 'snapshot' gives it a shadow
    # copy, 'dump' names it as the place Windows writes its crash dump to.
    # Each is undone when the attempt ends.
    [ValidateSet('', 'busy', 'snapshot', 'dump')][string]$SiblingState = '',
    # Run the converter (and the check before it) with --short-names drop,
    # which is also what a data volume gets without the option: a volume
    # with 8.3 short names (-Features shortnames) then converts. The
    # comparison is the one made for such a run: a short name that is gone
    # is counted, nothing else is let through, and the converted volume
    # must list no short name at all.
    [switch]$DropShortNames,
    # Run the converter (and the check before it) with --short-names
    # refuse: a volume with 8.3 short names is then refused, and the
    # listings are compared without counting a short name that is gone.
    [switch]$RefuseShortNames,
    # Agree to the list of objects the converter makes plain files of
    # (-Features temporary, offline). Unattended, it passes --accept-plain
    # with the checksum the check printed, so it needs -Check; otherwise the
    # worker answers the run's question about the list as well. After the
    # run the comparison is given the run's ledger (--plain-ledger), and the
    # ledger has to name exactly the (kind, path) pairs the features planted.
    [switch]$AcceptPlain,
    # Agree to leave out the cloud placeholders that cannot be brought onto
    # the volume (-Features cloud-down: its provider is stopped): with
    # -AcceptPlain -Unattended -Check, it passes --leave-out-cloud with the
    # checksum the check printed. Those placeholders are then absent after
    # the run, each declared cloud_left_out in the ledger.
    [switch]$LeaveOutCloud,
    # A shadow-copy (VSS) provider that the converter does not know.
    # 'answering' is one of Windows Server's own, the iSCSI target storage
    # provider (the Windows feature iSCSITarget-VSS-VDS, so the VM has to run
    # Windows Server): it answers when asked and holds no shadow copy, so the
    # volume converts, and the check and the run each have to say so in a
    # note that names it. The feature is installed if it is missing and
    # stays: Windows wants a restart to finish removing it, so it is removed
    # by hand when the cases are done. 'silent' registers a provider whose
    # class does not exist, for as long as the attempt lasts: it cannot
    # answer, and the volume has to be refused with words that name it
    # (-ExpectRefusal).
    [ValidateSet('', 'answering', 'silent')][string]$VssProvider = '',
    # Run the converter with --compare-listing: it lists the volume itself
    # before and after and compares. The harness's own listings are made as
    # always, and the two comparisons have to agree: a run whose own
    # comparison says other than the harness's ends
    # "...-but-own-listing-disagreed".
    [switch]$CompareListing,
    [switch]$KeepVolume,
    # Release an offline guest VHDX by restarting the isolated control
    # OS after the use test. Do not retry an unsuccessful direct detach.
    [switch]$RestartForDetach,
    # Private evidence root for an isolated 4 KiB acceptance experiment.
    [string]$IntegrityRecords
)
$ErrorActionPreference = 'Stop'; Set-StrictMode -Version Latest
$workspace = Split-Path -Parent $PSScriptRoot
if ($RestartForDetach -and ((!$Acceptance -and !$NativeRefsControl) -or $KeepVolume -or $IntegrityRecords -or
    $SectorBytes -ne 512 -or $ClusterBytes -lt 4096 -or $SourceMbr -or $WorkingMbr -or $Diagnose -or $CheckOnly)) {
    throw '-RestartForDetach requires an ordinary use test of a GPT VHDX in the isolated control OS'
}
if (-not $Binary) { $Binary = Join-Path $workspace 'target\release\ntfs2refs.exe' }
if (-not $ManifestBinary) { $ManifestBinary = Join-Path $workspace 'target\release\lab-volume-manifest.exe' }
# The lab's Cloud Files API provider, for -Features cloud and cloud-down.
$cloudFeatures = @($Features | Where-Object { $_ -in 'cloud', 'cloud-down' })
$CloudProviderBinary = Join-Path (Split-Path -Parent $ManifestBinary) 'lab-cloud-provider.exe'
if ($cloudFeatures -and -not (Test-Path -LiteralPath $CloudProviderBinary)) { throw "Not found: $CloudProviderBinary (cargo build --locked --release --bin lab-cloud-provider)" }
# The lab's ProjFS provider, for -Features projfs and projfs-down.
$projfsFeatures = @($Features | Where-Object { $_ -in 'projfs', 'projfs-down' })
$ProjfsProviderBinary = Join-Path (Split-Path -Parent $ManifestBinary) 'lab-projfs-provider.exe'
if ($projfsFeatures -and -not (Test-Path -LiteralPath $ProjfsProviderBinary)) { throw "Not found: $ProjfsProviderBinary (cargo build --locked --release --bin lab-projfs-provider)" }
foreach ($file in $Binary, $ManifestBinary) { if (-not (Test-Path -LiteralPath $file)) { throw "Not found: $file (cargo build --locked --release --bin ntfs2refs --bin lab-volume-manifest)" } }
if ($ClusterBytes -lt 512 -or $ClusterBytes -gt 2097152 -or ($ClusterBytes -band ($ClusterBytes - 1))) { throw "-ClusterBytes $ClusterBytes is not a power of two from 512 to 2097152" }
if ($ClusterBytes -lt $SectorBytes) { throw "-ClusterBytes $ClusterBytes is smaller than the $SectorBytes-byte sector" }
if ($StopDuringPreparation -and ($InterruptAt -or $Diagnose)) { throw '-StopDuringPreparation is a run of its own: not with -InterruptAt or -Diagnose' }
if ($RecoveryMemoryLimitMiB -and (-not $InterruptAt -or $Diagnose -or $CheckOnly -or $NativeRefsControl)) {
    throw '-RecoveryMemoryLimitMiB requires an interrupted conversion'
}
if ($CorruptPlainReportOnRecovery -and (-not $InterruptAt -or $Review -or $Diagnose)) { throw '-CorruptPlainReportOnRecovery requires an interrupted conversion' }
if ($RecoveryTestBinary -and (-not $InterruptAt -or $Review -or $Diagnose -or -not (Test-Path -LiteralPath $RecoveryTestBinary -PathType Leaf))) {
    throw '-RecoveryTestBinary requires an existing binary and an interrupted conversion'
}
if ($RejectDamagedRecoveryFacts -and (-not $InterruptAt -or $Review -or $Diagnose)) {
    throw '-RejectDamagedRecoveryFacts requires an interrupted conversion'
}
if ($Tamper -and -not $Review) { throw '-Tamper writes to a volume that stopped for review: with -Review' }
if ($Tamper -and ($InterruptAt -or $StopDuringPreparation)) { throw '-Tamper needs the run to reach its review stop: not with -InterruptAt or -StopDuringPreparation' }
if ($Review -and ($NativeRefsControl -or $CheckOnly)) { throw '-Review is a conversion that stops for review: not with -NativeRefsControl or -CheckOnly' }
if ($Verify -and @($ConverterArgs | Where-Object { $_ -like '--verify*' }).Count) { throw "-Verify $Verify and a --verify in -ConverterArgs: give the mode once" }
if ($PowerOffDuringPreparation) {
    if (-not $StopDuringPreparation) { throw '-PowerOffDuringPreparation turns the VM off in a phase of preparation: name the phase with -StopDuringPreparation' }
    if ($SectorBytes -eq 4096) { throw '-PowerOffDuringPreparation is for a source whose virtual disk the guest attaches: the 4Kn disk of -SectorBytes 4096 is attached by the host, and comes back another way' }
    if ($AfterStop -ne 'cancel') { throw '-PowerOffDuringPreparation is followed by the cancellation: not with -AfterStop restart' }
    if ($Siblings) { throw '-PowerOffDuringPreparation does not put the volumes of -Siblings back under their letters after the restart: not with -Siblings' }
}
# The features made on the disk itself rather than through Windows.
$rawFeatures = @('lfs2', 'ntfs30', 'ntfs30-headers', 'ntfs12', 'ntfs12-version')
$requestedFeatures = @($Features | ForEach-Object { $_ -split ',' } | Where-Object { $_ })
$markRoot = $requestedFeatures -contains 'casemark-root'
if ($markRoot -and $NativeRefsControl) { throw '-Features casemark-root needs a freshly formatted NTFS source' }
$lfs2 = $requestedFeatures -contains 'lfs2'
# ntfs30-headers is ntfs30 and more: what is said of ntfs30 holds for it.
$ntfs30Headers = $requestedFeatures -contains 'ntfs30-headers'
$ntfs30 = $ntfs30Headers -or $requestedFeatures -contains 'ntfs30'
# ntfs12 writes a whole NTFS 1.2 volume over the partition; ntfs12-version
# only states 1.2 in $Volume of the volume Windows formatted.
$ntfs12 = $requestedFeatures -contains 'ntfs12'
$ntfs12Version = $requestedFeatures -contains 'ntfs12-version'
$ntfs12Any = $ntfs12 -or $ntfs12Version
if (($lfs2 -or $ntfs30 -or $ntfs12Any) -and ($NativeRefsControl -or $CheckOnly)) { throw '-Features lfs2, ntfs30 and ntfs12 shape the NTFS volume a run converts: not with -NativeRefsControl or -CheckOnly' }
if (@($ntfs30, $ntfs12, $ntfs12Version | Where-Object { $_ }).Count -gt 1) { throw '-Features ntfs30, ntfs12 and ntfs12-version each make the volume a version: give one' }
if ($ntfs12) {
    if (-not $Ntfs12Image -or -not (Test-Path -LiteralPath $Ntfs12Image -PathType Leaf)) { throw "-Features ntfs12 needs -Ntfs12Image, the image tests/support/ntfs12.rs wrote for a partition of -PartitionMB: '$Ntfs12Image'" }
    $Ntfs12Image = (Resolve-Path -LiteralPath $Ntfs12Image).Path
} elseif ($Ntfs12Image) { throw '-Ntfs12Image is for -Features ntfs12' }
if ($Ntfs12Chkdsk -and -not $ntfs12Any) { throw '-Ntfs12Chkdsk is for -Features ntfs12 or ntfs12-version' }
if ($RestartForLfs2 -and -not $lfs2) { throw '-RestartForLfs2 is for -Features lfs2' }

$recordsParent = if ($RecordsDirectory) {
    $parent = Get-Item -LiteralPath $RecordsDirectory -ErrorAction Stop
    if (!$parent.PSIsContainer -or ($parent.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
        throw 'The alternate host records directory must be an existing ordinary directory'
    }
    $parent.FullName
} else { Join-Path $workspace '.lab\hyperv\attempts' }
$records = Join-Path $recordsParent $Name
if ($RecordsDirectory -and (Split-Path -Parent ([IO.Path]::GetFullPath($records))) -ine $recordsParent) {
    throw 'The attempt records must be directly under the alternate host records directory'
}
if (Test-Path -LiteralPath $records) { throw "Attempt '$Name' already has records at $records; choose another -Name" }
$null = New-Item -ItemType Directory -Path $records
$progress = Join-Path $records 'progress.log'
. "$PSScriptRoot\FixtureObservation.ps1"
function Say([string]$Text) { $line = '{0} {1}' -f (Get-Date -Format 'HH:mm:ss'), $Text; Add-FixtureLogLine $progress $line; Write-Host $line }
$verdict = [ordered]@{
    name = $Name; outcome = 'harness-error'; vm_id = $VmId; run_as = $RunAs
    source = [ordered]@{ cluster_bytes = $ClusterBytes; sector_bytes = $SectorBytes; large_records = [bool]$LargeRecords; partition_mb = $PartitionMB; content = $Content }
    target = [ordered]@{ format = $TargetFormat; cluster_bytes_requested = $TargetClusterBytes }
    # The mode the converter runs with: -Verify, else one in -ConverterArgs, else its default.
    verify = $(if ($Verify) { $Verify } elseif (@($ConverterArgs | Where-Object { $_ -in 'thorough', '--verify=thorough', '--verify-full-content' }).Count) { 'thorough' } else { 'fast' })
    converter_sha256 = (Get-FileHash -LiteralPath $Binary -Algorithm SHA256).Hash.ToLowerInvariant()
    listing_tool_sha256 = (Get-FileHash -LiteralPath $ManifestBinary -Algorithm SHA256).Hash.ToLowerInvariant()
}
if ($ExpectProtectedPlainScratch -and (-not $InterruptAt -or 'efs' -notin $Features -or $Review -or $WorkingMbr)) {
    throw '-ExpectProtectedPlainScratch needs an interrupted EFS conversion on the regular scratch disk'
}
$originalScratchDacl = $null
$privateScratch = $null
$workerState = @{ pending = $null }
function Save-Verdict { [IO.File]::WriteAllText((Join-Path $records 'verdict.json'), ($verdict | ConvertTo-Json -Depth 8), [Text.UTF8Encoding]::new($false)) }

function Get-MemoryLimitArguments([string[]]$Arguments) {
    if (!$Arguments) { return }
    for ($i = 0; $i -lt $Arguments.Count; $i++) {
        if ($Arguments[$i] -clike '--memory-limit=*') {
            $Arguments[$i]
        } elseif ($Arguments[$i] -ceq '--memory-limit') {
            if ($i + 1 -ge $Arguments.Count) { throw '--memory-limit needs a value' }
            $Arguments[$i]
            $i++
            $Arguments[$i]
        }
    }
}

$readPayloadSupply = {
    param([string]$Working, [string]$Conversion)
    $root = [IO.Path]::GetFullPath($Working).TrimEnd('\') + '\'
    $run = [IO.Path]::GetFullPath($Conversion)
    if (!$run.StartsWith($root, [StringComparison]::OrdinalIgnoreCase) -or (Split-Path -Leaf $run) -cne 'conversion') {
        throw 'The printed conversion folder is outside this fixture working directory'
    }
    $log = Join-Path (Split-Path -Parent $run) 'native-events.log'
    if (!(Test-Path -LiteralPath $log -PathType Leaf)) { return }
    $supply = $null
    $stream = [IO.File]::OpenRead($log)
    try {
        $reader = [IO.BinaryReader]::new($stream)
        $hash = [Security.Cryptography.SHA256]::Create()
        try {
            $header = $reader.ReadBytes(128)
            if ($header.Length -ne 128 -or [Text.Encoding]::ASCII.GetString($header, 0, 8) -cne 'N2REVLG1' -or
                [BitConverter]::ToUInt64($header, 8) -ne 1 -or [BitConverter]::ToUInt64($header, 16) -lt $stream.Length) {
                throw 'Unknown or invalid native event ledger header'
            }
            $chain = [byte[]]::new(32)
            $zeroFrame = [byte[]]::new(80)
            $utf8 = [Text.UTF8Encoding]::new($false, $true)
            while ($stream.Position -lt $stream.Length) {
                $offset = $stream.Position
                $frame = $reader.ReadBytes(80)
                if ([Convert]::ToBase64String($frame) -ceq [Convert]::ToBase64String($zeroFrame, 0, $frame.Length)) { break }
                if ($frame.Length -ne 80) { throw "Truncated native event frame at byte $offset" }
                $length = [BitConverter]::ToUInt64($frame, 0)
                if (!$length -or $length -gt [int]::MaxValue -or $length -gt ($stream.Length - $stream.Position - 40) -or
                    [BitConverter]::ToUInt64($frame, 72) -ne 0 -or
                    [Convert]::ToBase64String($frame, 40, 32) -cne [Convert]::ToBase64String($chain)) {
                    throw "Invalid native event frame at byte $offset"
                }
                $body = $reader.ReadBytes([int]$length)
                $commit = $reader.ReadBytes(40)
                $chain = $hash.ComputeHash([byte[]]($chain + $frame[0..39]))
                if ($body.Length -ne $length -or $commit.Length -ne 40 -or
                    [Convert]::ToBase64String($hash.ComputeHash($body)) -cne [Convert]::ToBase64String($frame, 8, 32) -or
                    [Text.Encoding]::ASCII.GetString($commit, 0, 8) -cne 'N2REVCMT' -or
                    [Convert]::ToBase64String($commit, 8, 32) -cne [Convert]::ToBase64String($chain)) {
                    throw "Native event digest or commit differs at byte $offset"
                }
                $json = $utf8.GetString($body)
                if ($json -notmatch '"kind"\s*:\s*"private-routed-prefix-verification"') { continue }
                $row = ConvertFrom-Json -InputObject $json -ErrorAction Stop
                if ($row.kind -cne 'private-routed-prefix-verification') { continue }
                if ($supply -or $row.success -isnot [bool] -or !$row.success -or $row.routed_plan_sha256 -cnotmatch '^[0-9a-f]{64}$') {
                    throw 'Ambiguous or failed routed payload verification receipt'
                }
                $counts = @($row.logical_bytes, $row.same_coordinate_reference_bytes, $row.relocated_prefix_routed_bytes,
                    $row.shadow_materialized_bytes, $row.hole_bytes)
                if (@($counts | Where-Object { ($_ -isnot [int] -and $_ -isnot [long]) -or $_ -lt 0 }).Count -or
                    [decimal]$row.logical_bytes -ne ([decimal]$row.same_coordinate_reference_bytes + $row.relocated_prefix_routed_bytes +
                        $row.shadow_materialized_bytes + $row.hole_bytes)) {
                    throw 'The routed payload counts do not account for the full logical byte total'
                }
                $supply = @{ logical_bytes = $row.logical_bytes; same_coordinate_reference_bytes = $row.same_coordinate_reference_bytes
                    relocated_prefix_routed_bytes = $row.relocated_prefix_routed_bytes; shadow_materialized_bytes = $row.shadow_materialized_bytes
                    hole_bytes = $row.hole_bytes; routed_plan_sha256 = $row.routed_plan_sha256 }
            }
        } finally {
            $hash.Dispose()
            $reader.Dispose()
        }
    } finally {
        $stream.Dispose()
    }
    $supply
}

function Get-MajorityPayloadPath($Supply) {
    if (!$Supply) { return 'unknown' }
    $inPlace = [decimal]$Supply.same_coordinate_reference_bytes
    $copied = [decimal]$Supply.shadow_materialized_bytes
    $routed = [decimal]$Supply.relocated_prefix_routed_bytes
    if ($inPlace -gt $copied + $routed) { return 'in-place' }
    if ($copied -gt $inPlace + $routed) { return 'shadow-copy' }
    'mixed'
}

function Add-WorkerLedgerEvidence([System.Collections.IDictionary]$Resources, [string[]]$Lines) {
    $steps = @($Lines | Where-Object { $_ -like 'memory-steps: *' })
    if ($steps.Count) {
        $Resources.memory_steps = $steps
        $Resources.ledger_complete = $false
    }

    $summary = $Lines | Where-Object { $_ -like 'memory: the run set aside *' } | Select-Object -Last 1
    if ($summary -match '^memory: the run set aside (\d+) MiB at its start .*?reservations peaked at (\d+) MiB, of which (\d+) MiB it could not do without') {
        $Resources.reserved_limit_mib = [int]$Matches[1]
        $Resources.reserved_peak_mib = [int]$Matches[2]
        $Resources.needed_peak_mib = [int]$Matches[3]
        $Resources.ledger_complete = $true
        return
    }

    # A worker stopped at a hold point may have printed only an interim summary.
    $interim = $Lines | Where-Object { $_ -like 'memory-so-far: *' } | Select-Object -Last 1
    if ($interim -match '^memory-so-far: reservations peaked at (\d+) MiB with (\d+) MiB set aside at the start; needed at most (\d+) MiB;') {
        $Resources.reserved_peak_mib = [int]$Matches[1]
        $Resources.reserved_limit_mib = [int]$Matches[2]
        $Resources.needed_peak_mib = [int]$Matches[3]
        $Resources.ledger_complete = $false
    }
}

function Measure-IntegrityGuestClock {
    $before = [datetime]::UtcNow
    $guest = Invoke-Command -Session $session -ScriptBlock { [datetime]::UtcNow.ToString('o') }
    @{
        host_before_utc = $before.ToString('o')
        guest_utc = $guest
        host_after_utc = [datetime]::UtcNow.ToString('o')
    }
}

# Runs guest\Test-ConvertedVolumeUse.ps1 on V:, records every step and answers its result.
function Invoke-UseTest([string]$Root) {
    $verdict.use_started = $true
    if ($RestartForDetach) { $verdict.pre_use_system_record = Get-FixtureLogAnchor $session }
    Copy-Item -ToSession $session -LiteralPath (Join-Path $PSScriptRoot 'guest\Test-ConvertedVolumeUse.ps1') -Destination "$Root\use.ps1" -Force
    $clockBefore = if ($IntegrityRecords) { Measure-IntegrityGuestClock }
    $peerGuid = if ($Siblings) { [string]$fixturePeers.w } else { '' }
    if ($Siblings -and !$peerGuid) { throw 'Missing writable sibling identity for the use test' }
    $image = if (!$hostDisk) { $captureBinding + @{ image="S:\datalab\$Name.$container" } }
    $locks = if ($image) { Get-Content -LiteralPath "$PSScriptRoot\guest\UseVolumeLock.ps1" -Raw -ErrorAction Stop }
    $useJson = Invoke-Command -Session $session -ArgumentList $Root, $peerGuid, $image, $locks -ScriptBlock {
        param($root, $peerGuid, $image, $locks)
        if ($image) { . ([scriptblock]::Create($locks)) }
        $block = [scriptblock]::Create((Get-Content -LiteralPath "$root\use.ps1" -Raw))
        & $block -Root 'V:\' -WorkDirectory "$root\use" -ProgressFile "$root\use-progress.log" -WritableSiblingGuid $peerGuid -FixtureImage $image
    }
    $use = ($useJson | Select-Object -Last 1) | ConvertFrom-Json
    if ($IntegrityRecords) {
        $verdict.integrity_clock = @{ before = $clockBefore; after = (Measure-IntegrityGuestClock) }
    }
    Set-Content -LiteralPath (Join-Path $records 'acceptance.json') -Value ($useJson | Select-Object -Last 1) -Encoding UTF8
    $verdict.acceptance = $use
    if ($use.passed -isnot [bool]) { throw "Missing use verdict for $Name" }
    if ($use.passed -and !(Test-FixtureMountObservation $use)) {
        throw "Missing or inconsistent ReFS remount evidence for V: in $Name. See acceptance.json."
    }
    if ($image -and $use.passed -and ($use.mounts.Count -ne 5 -or @($use.mounts | Where-Object {
        $_.locked_and_dismounted -isnot [bool] -or !$_.locked_and_dismounted
    }).Count)) {
        throw "Use test of $($image.image) did not verify five locked dismounts on disk $($image.disk)"
    }
    # Keep the actual mount sequence and failure codes alongside the
    # step verdicts before a reboot or cleanup can remove the evidence.
    # Only guest timestamps define the use window.
    if ($Siblings -or $IntegrityRecords -or !$use.passed) {
        $window = Invoke-Command -Session $session -ArgumentList $use.started_utc -ScriptBlock {
            param($since)
            $start = ([datetimeoffset]$since).LocalDateTime
            $end = Get-Date
            $logs = @('System')
            if (Get-WinEvent -ListLog 'Microsoft-Windows-ReFS/Operational' -ErrorAction SilentlyContinue |
                Where-Object IsEnabled) { $logs += 'Microsoft-Windows-ReFS/Operational' }
            $events = @(foreach ($log in $logs) {
                try {
                    Get-WinEvent -FilterHashtable @{LogName=$log; StartTime=$start; EndTime=$end} -ErrorAction Stop |
                        Where-Object { $_.ProviderName -match 'ReFS|Ntfs|volmgr|volsnap|disk|storport|VHD|FilterManager' } |
                        ForEach-Object { @{log=$log; provider=$_.ProviderName; id=$_.Id; level=$_.Level
                            record=$_.RecordId; time_utc=$_.TimeCreated.ToUniversalTime().ToString('o'); xml=$_.ToXml()} }
                } catch {
                    if ($_.FullyQualifiedErrorId -notlike 'NoMatchingEventsFound*') { throw }
                }
            })
            @{started_utc=$start.ToUniversalTime().ToString('o'); finished_utc=$end.ToUniversalTime().ToString('o')
                events=$events; logs=$logs} | ConvertTo-Json -Depth 5 -Compress
        } -ErrorAction Stop
        Set-Content -LiteralPath (Join-Path $records 'acceptance-events.json') -Value $window -Encoding utf8
    }
    foreach ($step in $use.steps) { Say ("use: {0}: {1} ({2} s): {3}" -f $step.step, $(if ($null -eq $step.ok) { 'skipped' } elseif ($step.ok) { 'ok' } else { 'FAILED' }), $step.seconds, $step.detail) }
    if ($IntegrityRecords -and $use.passed) {
        $verdict.reboot_use = $false
        $verdict.integrity_restart = [ordered]@{}
        try {
            $script:session = Invoke-IntegrityReboot -Session $session -VmId $VmId -Credential $credential -Name $Name -Observation $verdict.integrity_restart
        } catch {
            $verdict.outcome = 'integrity-reboot-incomplete'
            $verdict.integrity_restart.error = $_.Exception.Message
            $script:KeepVolume = $true
            throw
        }
        $verdict.reboot_use = $true
    }
    $use
}

if ($ReleaseTakenMemoryAfterSeconds -gt 0 -and $TakeMemoryMB -le 0) { throw 'A timed memory release requires -TakeMemoryMB' }
$vm = Get-VM -Id $VmId
if ($vm.State -ne 'Running') { throw "VM $($vm.Name) is $($vm.State). Start its control OS first: Invoke-BootConversionAttempt.ps1 -Name <n> -NoConvert -KeepScratch -VmId $VmId" }
if (-not $CredentialPath) { $CredentialPath = Join-Path $workspace '.lab\hyperv\win11\secrets\guest-credential.xml' }
$saved = Import-Clixml -LiteralPath $CredentialPath
$credential = [pscredential]::new('LabAdmin', $saved.Password)
$integrityBeforeVolumes = $null
$integrityDetached = $false
$sourceSnapshot = $null
$captureBinding = $null
if ($IntegrityRecords) {
    if ((-not $Acceptance -and -not $NativeRefsControl) -or $SectorBytes -ne 512 -or $ClusterBytes -ne 4096 -or $TargetClusterBytes -ne 4096 -or $Siblings -or $WorkingMbr) {
        throw 'Integrity qualification needs an isolated 4 KiB acceptance volume in a guest VHDX'
    }
    . "$PSScriptRoot\IntegrityEvidence.ps1"
    $integrityStarted = [datetime]::UtcNow
    $integrityStorage = Join-Path $IntegrityRecords $Name
    if (Test-Path -LiteralPath $integrityStorage) { throw "Integrity evidence already exists at $integrityStorage" }
    $null = New-Item -ItemType Directory -Path $integrityStorage
}
# Set only by the cloud feature; read on every run under strict mode.
$script:cloudServe = $null
$script:projfsServe = $null
$script:cloudStopOnDownloads = $null
$session = New-PSSession -VMId $VmId -Credential $credential
if ($RestartForDetach) {
    . "$PSScriptRoot\IntegrityEvidence.ps1"
    . "$PSScriptRoot\RestartFixtureDetach.ps1"
    try { Assert-FixtureRestartGuest $session $VmId }
    catch { Remove-PSSession $session -ErrorAction SilentlyContinue; throw }
}
# The control OS's scheduled drive optimisation holds up writes to its ReFS
# volumes for minutes when Windows' automatic maintenance starts it (issue
# 132); an attempt then measures that. It is switched off unless asked for.
$verdict.drive_optimization = if ($WithDriveOptimization) { 'left on' } else {
    try {
        Invoke-Command -Session $session -ErrorAction Stop -ScriptBlock {
            # -ErrorAction on the call, not the preference variable: a
            # variable set here stays set in the session, and a note the
            # converter writes to stderr would then end the command that
            # runs it.
            $null = Disable-ScheduledTask -TaskPath '\Microsoft\Windows\Defrag\' -TaskName 'ScheduledDefrag' -ErrorAction Stop
            Stop-ScheduledTask -TaskPath '\Microsoft\Windows\Defrag\' -TaskName 'ScheduledDefrag' -ErrorAction SilentlyContinue
        }
        'switched off for this attempt'
    } catch { "not switched off: $($_.Exception.Message)" }
}
Say "the control OS's scheduled drive optimisation: $($verdict.drive_optimization)"
$hostDisk = $null; $worker = $null; $container = $null
# Restarts the control OS from inside and waits until it answers again, has
# started since, and has its scratch volume S: back.
function Restart-ControlOs([string]$Why) {
    $booted = Invoke-Command -Session $script:session -ScriptBlock { (Get-CimInstance Win32_OperatingSystem).LastBootUpTime }
    Say "restarting the control OS: $Why"
    try { Invoke-Command -Session $script:session -ScriptBlock { Restart-Computer -Force } } catch { }
    Remove-PSSession $script:session -ErrorAction SilentlyContinue
    $clock = [Diagnostics.Stopwatch]::StartNew(); $deadline = (Get-Date).AddMinutes(15)
    while ((Get-Date) -lt $deadline) {
        Start-Sleep -Seconds 10
        $new = $null
        try {
            $new = New-PSSession -VMId $VmId -Credential $credential -ErrorAction Stop
            $now = Invoke-Command -Session $new -ErrorAction Stop -ScriptBlock { [pscustomobject]@{ booted = (Get-CimInstance Win32_OperatingSystem).LastBootUpTime; scratch = (Test-Path -LiteralPath 'S:\') } }
            if ($now.booted -gt $booted -and $now.scratch) {
                $script:session = $new
                Say "the control OS is back ($([Math]::Round($clock.Elapsed.TotalSeconds)) s)"
                return
            }
            Remove-PSSession $new -ErrorAction SilentlyContinue
        } catch { if ($new) { Remove-PSSession $new -ErrorAction SilentlyContinue } }
    }
    throw "the control OS did not come back within 15 minutes of its restart ($Why)"
}
$lfs2Restarted = $false
$attemptGuestRoot = if ($GuestRecordsOnScratch) { "S:\datalab\records\$Name" } else { "C:\n2r\datalab\$Name" }
$guestRoot = $attemptGuestRoot
$verdict.guest_records_directory = $attemptGuestRoot
# format.com spells an allocation unit as bytes up to 8192 and as K or M above.
$unit = if ($ClusterBytes -ge 1048576) { '{0}M' -f ($ClusterBytes / 1048576) } elseif ($ClusterBytes -ge 16384) { '{0}K' -f ($ClusterBytes / 1024) } else { "$ClusterBytes" }
try {
    $sourceDescription = if ($NativeRefsControl) { 'native ReFS control' }
        else { "NTFS $ClusterBytes-byte clusters$(if ($LargeRecords) { ', 4096-byte file records' })" }
    Say "attempt ${Name}: $sourceDescription on $SectorBytes-byte sectors, $PartitionMB MiB, content '$Content', as $RunAs"
    $ready = Invoke-Command -Session $session -ArgumentList $guestRoot, ([bool]$GuestRecordsOnScratch) -ScriptBlock {
        param($root, $recordsOnScratch)
        if (-not (Test-Path -LiteralPath 'S:\')) { throw 'The control OS has no scratch volume S:. Prepare it with Invoke-BootConversionAttempt.ps1 -NoConvert -KeepScratch.' }
        if ($recordsOnScratch) {
            $recordsParent = 'S:\datalab\records'
            $scratchParent = New-Item -ItemType Directory -Path 'S:\datalab' -Force -ErrorAction Stop
            if ($scratchParent.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'The guest scratch lab root is a reparse point' }
            $parent = New-Item -ItemType Directory -Path $recordsParent -Force -ErrorAction Stop
            if (($parent.Attributes -band [IO.FileAttributes]::ReparsePoint) -or
                (Split-Path -Parent ([IO.Path]::GetFullPath($root))) -ine $parent.FullName -or
                (Test-Path -LiteralPath $root)) {
                throw "Expected a fresh guest records directory directly under $recordsParent"
            }
        }
        $base = New-Item -ItemType Directory -Path 'S:\datalab' -Force -ErrorAction Stop
        if ($base.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'Redirected data fixture root' }
        if (Test-Path -LiteralPath $root) { throw "Existing guest records at $root" }
        $null = New-Item -ItemType Directory -Path $root -ErrorAction Stop
        $null = New-Item -ItemType Directory -Path 'S:\datalab\runs' -Force -ErrorAction Stop
        if ((Get-CimInstance Win32_Process -Filter "Name = 'ntfs2refs.exe'" -ErrorAction Stop) -or
            (Get-Partition -ErrorAction Stop | Where-Object DriveLetter -eq 'V')) {
            throw 'The control OS has a running converter or an existing V: fixture. Preserve it and use a fresh control checkpoint.'
        }
        (Get-Disk).Number
    }
    Copy-Item -ToSession $session -LiteralPath $Binary -Destination "$guestRoot\ntfs2refs.exe" -Force
    if ($SampleStacks) {
        $symbols = [IO.Path]::ChangeExtension($Binary, '.pdb')
        if (-not (Test-Path -LiteralPath $symbols)) { throw "-SampleStacks needs the symbols beside the binary: $symbols" }
        Copy-Item -ToSession $session -LiteralPath $symbols -Destination "$guestRoot\ntfs2refs.pdb" -Force
    }
    Copy-Item -ToSession $session -LiteralPath $ManifestBinary -Destination "$guestRoot\lab-volume-manifest.exe" -Force
    if ($cloudFeatures) { Copy-Item -ToSession $session -LiteralPath $CloudProviderBinary -Destination "$guestRoot\lab-cloud-provider.exe" -Force }
    if ($projfsFeatures) { Copy-Item -ToSession $session -LiteralPath $ProjfsProviderBinary -Destination "$guestRoot\lab-projfs-provider.exe" -Force }
    Copy-Item -ToSession $session -LiteralPath (Join-Path $PSScriptRoot 'guest\Invoke-ConverterRun.ps1') -Destination "$guestRoot\worker.ps1" -Force
    Copy-Item -ToSession $session -LiteralPath (Join-Path $PSScriptRoot 'guest\Add-VolumeFeatures.ps1') -Destination "$guestRoot\features.ps1" -Force
    Copy-Item -ToSession $session -LiteralPath (Join-Path $PSScriptRoot 'guest\Use-RawNtfs.ps1') -Destination "$guestRoot\rawntfs.ps1" -Force
    if ($ntfs12) { Copy-Item -ToSession $session -LiteralPath $Ntfs12Image -Destination "$guestRoot\ntfs12.img" -Force }
    if ($lfs2) {
        # NTFS on Windows 8 and later keeps $LogFile in the LFS 2.0 format
        # while a volume is mounted and turns it back to 1.1 at a clean
        # dismount unless NtfsDisableLfsDowngrade is 1. It is set before the
        # volume is made, so that every mount of it, and every dismount up
        # to the converter's freeze, has it; the attempt's end puts back what
        # was there.
        $was = Invoke-Command -Session $session -ArgumentList $guestRoot -ScriptBlock {
            param($root)
            $key = 'HKLM:\SYSTEM\CurrentControlSet\Control\FileSystem'
            $value = (Get-Item -LiteralPath $key).GetValue('NtfsDisableLfsDowngrade', $null)
            $text = if ($null -eq $value) { 'absent' } else { "$value" }
            # Noted first: whatever happens next, the attempt's end puts it back.
            Set-Content -LiteralPath "$root\lfs-downgrade-was.txt" -Value $text -Encoding ASCII
            Set-ItemProperty -LiteralPath $key -Name NtfsDisableLfsDowngrade -Value 1 -Type DWord
            $text
        }
        $verdict.lfs2 = [ordered]@{ ntfs_disable_lfs_downgrade_was = "$was"; restarted_for_it = [bool]$RestartForLfs2 }
        Say "lfs2: NtfsDisableLfsDowngrade set to 1 (it was $was)"
        if ($RestartForLfs2) {
            $lfs2Restarted = $true
            Restart-ControlOs 'for NtfsDisableLfsDowngrade to be read when NTFS starts'
            # (The disks the guest has, by which a new 4Kn disk is found, as they are numbered now.)
            $ready = Invoke-Command -Session $session -ScriptBlock { (Get-Disk).Number }
        }
    }

    if ($projfsFeatures) {
        # ProjFS: the Client-ProjFS optional feature and its filter, PrjFlt.
        # Asked of dism.exe, not of the DISM cmdlets, which over this remoting
        # session failed with "The implementation is not capable of
        # performing the request" (ERROR_NOT_CAPABLE; p320-projfs*). Enabled
        # where it is not, and the control OS restarted once where Windows
        # asks for it, before the volume is made. If it still cannot run, the
        # outcome is projfs-not-available, never a feature quietly skipped.
        $projfsState = {
            $text = (& dism.exe /English /Online /Get-FeatureInfo /FeatureName:Client-ProjFS 2>&1) -join "`n"
            $state = if ($LASTEXITCODE -eq 0 -and $text -match '(?m)^State : (.+)$') { $Matches[1].Trim() } else { "unknown (dism exit $LASTEXITCODE): $(($text -replace '\s+', ' ').Trim())" }
            $filter = [bool]((& fltmc.exe filters 2>&1) -match '^\s*PrjFlt\s')
            [pscustomobject]@{ state = $state; filter_loaded = $filter }
        }
        $before = Invoke-Command -Session $session -ScriptBlock $projfsState
        $verdict.projfs = [ordered]@{ state_before = $before.state; filter_loaded_before = $before.filter_loaded
            enable_attempted = $false; enable_exit = $null; enabled_now = $false; restarted_for_it = $false }
        Say "projfs: Client-ProjFS is $($before.state); PrjFlt $(if ($before.filter_loaded) { 'loaded' } else { 'not loaded' })"
        $state = $before.state
        if ($state -like 'unknown*') {
            $verdict.outcome = 'projfs-not-available'
            throw "Client-ProjFS state could not be read in the control OS before creating the fixture. $state"
        }
        if ($state -ne 'Enabled') {
            if ($state -ne 'Enable Pending') {
                $verdict.projfs.enable_attempted = $true
                $enabled = Invoke-Command -Session $session -ScriptBlock {
                    $text = (& dism.exe /English /Online /Enable-Feature /FeatureName:Client-ProjFS /All /NoRestart 2>&1) -join ' '
                    [pscustomobject]@{ exit = $LASTEXITCODE; text = ($text -replace '\s+', ' ').Trim() } }
                $verdict.projfs.enable_exit = $enabled.exit
                Say "projfs: dism /Enable-Feature exit $($enabled.exit)"
                # 3010: enabled, and Windows asks for a restart.
                if ($enabled.exit -notin 0, 3010) {
                    $verdict.outcome = 'projfs-not-available'
                    # A second query must not hide the original servicing error.
                    try {
                        $observed = Invoke-Command -Session $session -ScriptBlock $projfsState -ErrorAction Stop
                        $verdict.projfs.state = $observed.state
                        $verdict.projfs.filter_loaded = $observed.filter_loaded
                    } catch { $verdict.projfs.state_check_error = "$_" }
                    throw "ProjFS cannot run in the control OS: enabling Client-ProjFS failed (dism exit $($enabled.exit)): $($enabled.text)"
                }
                $state = (Invoke-Command -Session $session -ScriptBlock $projfsState).state
            }
            if ($state -eq 'Enable Pending' -or $verdict.projfs.enable_exit -eq 3010) {
                Restart-ControlOs "for Client-ProjFS ($state) to take effect"
                $verdict.projfs.restarted_for_it = $true
                $ready = Invoke-Command -Session $session -ScriptBlock { (Get-Disk).Number }
            }
        }
        $after = Invoke-Command -Session $session -ScriptBlock $projfsState
        if ($after.state -eq 'Enabled' -and -not $after.filter_loaded) {
            # Loaded once by hand where Windows has not loaded it yet.
            $loaded = Invoke-Command -Session $session -ScriptBlock { ((& fltmc.exe load PrjFlt 2>&1) -join ' ').Trim() }
            Say "projfs: fltmc load PrjFlt: $loaded"
            $after = Invoke-Command -Session $session -ScriptBlock $projfsState
        }
        $verdict.projfs.state = $after.state; $verdict.projfs.filter_loaded = $after.filter_loaded
        $verdict.projfs.enabled_now = $verdict.projfs.enable_attempted -and $verdict.projfs.enable_exit -in 0,3010 -and $after.state -eq 'Enabled'
        if ($after.state -ne 'Enabled' -or -not $after.filter_loaded) {
            $verdict.outcome = 'projfs-not-available'
            throw "ProjFS cannot run in the control OS: Client-ProjFS is $($after.state) and PrjFlt is $(if ($after.filter_loaded) { 'loaded' } else { 'not loaded' })$(if ($verdict.projfs.restarted_for_it) { ', after a restart for it' })"
        }
        Say "projfs: Client-ProjFS enabled, PrjFlt loaded"
    }

    # The source disk: a VHDX in the guest, or for 4Kn one the host attaches.
    if ($Siblings -and $SectorBytes -eq 4096) { throw '-Siblings needs a 512-byte-sector fixture in the guest' }
    if ($SourceMbr -and $Siblings) { throw '-Siblings makes a GPT disk; a partition beside an MBR source is -MbrBeside' }
    if ($MbrBeside -and -not $SourceMbr) { throw '-MbrBeside is something about the disk -SourceMbr makes' }
    if ($SiblingState -and -not $Siblings) { throw '-SiblingState is something about the volume W: that -Siblings makes' }
    $sizeMB = $PartitionMB + 2048 + $(if ($Siblings) { 3840 } else { 0 })
    $style = if ($SourceMbr) { 'mbr' } else { 'gpt' }
    $working = if ($WorkingMbr) { 'M:\runs' } else { 'S:\datalab\runs' }
    if ($ExpectProtectedPlainScratch) {
        $privateScratch = [IO.Path]::Combine($working, ('efs-acl-' + [guid]::NewGuid().ToString('N')))
        $working = $privateScratch
        $originalScratchDacl = Invoke-Command -Session $session -ArgumentList $working -ScriptBlock {
            param($path)
            # -ErrorAction on each, not $ErrorActionPreference: a script
            # block run in a session sets the session's preference, and
            # under Stop the converter's first line on stderr (the
            # disclaimer) ends every later step that runs it (#349).
            $null = New-Item -ItemType Directory -Path $path -ErrorAction Stop
            $acl = Get-Acl -LiteralPath $path -ErrorAction Stop
            $original = $acl.GetSecurityDescriptorSddlForm('Access')
            $everyone = [Security.Principal.SecurityIdentifier]::new('S-1-1-0')
            $acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new(
                $everyone, 'ReadAndExecute', 'ContainerInherit,ObjectInherit', 'None', 'Allow'))
            Set-Acl -LiteralPath $path -AclObject $acl -ErrorAction Stop
            $original
        }
    }
    if ($SectorBytes -eq 4096) {
        $hostDisk = Join-Path $records 'source-4kn.vhdx'
        $null = New-VHD -Path $hostDisk -SizeBytes ($sizeMB * 1MB) -Dynamic -LogicalSectorSizeBytes 4096 -PhysicalSectorSizeBytes 4096
        Add-VMHardDiskDrive -VM $vm -ControllerType SCSI -Path $hostDisk
        Say "attached a 4Kn disk to the VM: $hostDisk"
    }
    # A VHDX reports 4096-byte physical sectors, and NTFS will not format a
    # cluster smaller than the physical sector; a VHD reports 512.
    $container = if ($ClusterBytes -lt 4096) { 'vhd' } else { 'vhdx' }
    if ($NativeRefsControl -and $TargetFormat -eq 'default') { throw '-NativeRefsControl formats the volume itself: name -TargetFormat dev-drive or standard' }
    if ($NativeRefsControl -and $Content -notin 'minimal','mixed') { throw '-NativeRefsControl takes -Content minimal or mixed' }
    if ($WorkingMbr) {
        # Working storage on an MBR disk: a virtual disk of its own, so that
        # the disk a run keeps its shadow and its records on has a signature
        # and no GUIDs.
        $work = Invoke-Command -Session $session -ArgumentList $guestRoot, $Name, ($PartitionMB * 2 + 16384) -ScriptBlock {
            param($root, $name, $sizeMB)
            $file = "S:\datalab\$name-work.vhdx"
            if (Test-Path -LiteralPath $file) { throw "Existing working disk $file" }
            $script = "create vdisk file=`"$file`" maximum=$sizeMB type=expandable`r`nattach vdisk`r`nconvert mbr`r`ncreate partition primary`r`nformat fs=ntfs quick label=N2RWORK`r`nassign letter=M"
            Set-Content -LiteralPath "$root\make-work.txt" -Value $script -Encoding ASCII
            $diskpart = & diskpart.exe /s "$root\make-work.txt" 2>&1 | Out-String
            if (-not (Get-Partition -DriveLetter M -ErrorAction SilentlyContinue)) { throw "diskpart made no volume M:`n$diskpart" }
            $null = New-Item -ItemType Directory -Path 'M:\runs' -Force
            $disk = Get-Disk -Number (Get-Partition -DriveLetter M).DiskNumber
            [pscustomobject]@{ style = "$($disk.PartitionStyle)"; signature = ('{0:x8}' -f $disk.Signature); number = $disk.Number }
        }
        if ($work.style -ne 'MBR') { throw "the working disk is $($work.style), not MBR" }
        Say "working storage: M:\runs on MBR disk $($work.number), signature $($work.signature)"
        $verdict.working_disk = $work
    }
    if (!$privateScratch) {
        # The disk may hold retained evidence from another case. Give this
        # run an empty parent of its own, including cancellation and recovery.
        $fresh = [IO.Path]::Combine($working, ('job-' + [guid]::NewGuid().ToString('N')))
        Invoke-Command -Session $session -ArgumentList $working, $fresh -ErrorAction Stop -ScriptBlock {
            param($base, $dir)
            if ((Get-Item -LiteralPath $base -ErrorAction Stop).Attributes -band [IO.FileAttributes]::ReparsePoint) {
                throw "Redirected test scratch directory $base"
            }
            $null = New-Item -ItemType Directory -Path $dir -ErrorAction Stop
        }
        $privateScratch = $fresh
        $working = $fresh
    }
    $verdict.working_directory = $working
    $siblingLocks = if ($Siblings) { Get-Content -LiteralPath "$PSScriptRoot\guest\UseVolumeLock.ps1" -Raw -ErrorAction Stop }
    $made = Invoke-Command -Session $session -ArgumentList $guestRoot, $Name, $sizeMB, $PartitionMB, $SectorBytes, $unit, ([bool]$LargeRecords), @($ready), $container, ([bool]$NativeRefsControl), $TargetFormat, ([bool]$Siblings), $style, ([bool]$MbrBeside), $TargetClusterBytes, $markRoot, $siblingLocks -ScriptBlock {
        param($root, $name, $sizeMB, $partitionMB, $sectorBytes, $unit, $largeRecords, $known, $container, $native, $targetFormat, $siblings, $style, $mbrBeside, $targetClusters, $markRoot, $siblingLocks)
        if ($sectorBytes -eq 4096) {
            $deadline = (Get-Date).AddSeconds(60)
            do { Start-Sleep -Milliseconds 500; $new = @(Get-Disk | Where-Object { $_.Number -notin $known -and $_.LogicalSectorSize -eq 4096 }) } until ($new.Count -eq 1 -or (Get-Date) -gt $deadline)
            if ($new.Count -ne 1) { throw "expected one new 4Kn disk in the guest, found $($new.Count)" }
            $number = $new[0].Number
            if ($new[0].IsOffline) { Set-Disk -Number $number -IsOffline $false }
            if ($new[0].IsReadOnly) { Set-Disk -Number $number -IsReadOnly $false }
            $script = "select disk $number`r`nclean`r`nconvert $style`r`ncreate partition primary size=$partitionMB`r`nassign letter=V"
        } else {
            $file = "S:\datalab\$name.$container"
            if ($name -notmatch '^[a-z0-9_.-]+$' -or (Test-Path -LiteralPath $file)) {
                throw "Expected a new test image in S:\datalab ($name)"
            }
            $script = "create vdisk file=`"$file`" maximum=$sizeMB type=expandable`r`nattach vdisk`r`nconvert $style`r`ncreate partition primary size=$partitionMB`r`nassign letter=V"
            # A second primary partition beside an MBR source.
            if ($mbrBeside) { $script += "`r`ncreate partition primary size=1024`r`nformat fs=ntfs quick label=BESIDE`r`nassign letter=W" }
            if ($siblings) {
                # An EFI system partition (FAT32, no letter), W:, the source,
                # X:, and a partition of another operating system (no file
                # system Windows knows): what a disk that was once a
                # computer's own, or is shared with another system, holds.
                $script = "create vdisk file=`"$file`" maximum=$sizeMB type=expandable`r`nattach vdisk`r`nconvert gpt`r`ncreate partition efi size=100`r`nformat fs=fat32 quick label=SIBLING-E`r`ncreate partition primary size=2048`r`nformat fs=ntfs quick label=SIBLING-A`r`nassign letter=W`r`ncreate partition primary size=$partitionMB`r`nassign letter=V`r`ncreate partition primary size=1024`r`nformat fs=ntfs quick label=SIBLING-B`r`nassign letter=X`r`ncreate partition primary size=512 id=0fc63daf-8483-4772-8e79-3d69d8477de4"
            }
        }
        Set-Content -LiteralPath "$root\make.txt" -Value $script -Encoding ASCII
        $diskpart = & diskpart.exe /s "$root\make.txt" 2>&1 | Out-String
        if (-not (Get-Partition -DriveLetter V -ErrorAction SilentlyContinue)) { throw "diskpart made no volume V:`n$diskpart" }
        if ($mbrBeside) { Set-Content -LiteralPath 'W:\kept.txt' -Value 'beside an MBR source' -Encoding ASCII }
        $arguments = @('V:', '/FS:NTFS', "/A:$unit", '/Q', '/Y', '/V:DATALAB'); if ($largeRecords) { $arguments += '/L' }
        if ($native) {
            $arguments = @('V:', '/FS:ReFS', '/Q', '/Y', '/V:DATALAB')
            if ($targetClusters) { $arguments += $(if ($targetClusters -eq 65536) { '/A:64K' } else { "/A:$targetClusters" }) }
            if ($targetFormat -eq 'dev-drive') { $arguments += '/DevDrv' }
        }
        if ($markRoot) {
            $fresh = Get-Partition -DriveLetter V -ErrorAction Stop
            $imageDisk = if ($sectorBytes -eq 4096) { $new[0] } else { Get-DiskImage -ImagePath $file -ErrorAction Stop | Get-Disk -ErrorAction Stop }
            if ($imageDisk.IsBoot -or $imageDisk.IsSystem -or $imageDisk.Number -in $known -or
                $imageDisk.Number -ne $fresh.DiskNumber -or $fresh.Size -ne $partitionMB * 1MB) {
                throw "The new test disk does not own V: before formatting $name for the case-root test"
            }
        }
        $format = & "$env:SystemRoot\System32\format.com" $arguments 2>&1 | Out-String
        if ($markRoot) {
            # This is the only point before either the fixture or the
            # storage service normally adds the first directory entry.
            if ($LASTEXITCODE) { throw "NTFS format failed for V: before setting the root case mark. $format" }
            $set = & fsutil.exe file setCaseSensitiveInfo 'V:\' enable 2>&1 | Out-String
            $code = $LASTEXITCODE
            $query = & fsutil.exe file queryCaseSensitiveInfo 'V:\' 2>&1 | Out-String
            $format += $set + $query
            if ($set -match '0x00000091\b' -and $LASTEXITCODE -eq 0 -and $query -match 'is disabled' -and
                $sectorBytes -eq 512 -and $container -eq 'vhdx' -and $style -eq 'gpt' -and !$siblings -and !$largeRecords) {
                # Windows may create System Volume Information before
                # format returns. Only shape our own brand new test image.
                $vol = Get-Volume -DriveLetter V -ErrorAction Stop
                $part = Get-Partition -DriveLetter V -ErrorAction Stop
                $extra = @(Get-ChildItem -LiteralPath 'V:\' -Force -ErrorAction Stop | Where-Object Name -ne 'System Volume Information')
                if ($extra.Count -or $vol.FileSystemLabel -ne 'DATALAB' -or $vol.FileSystem -ne 'NTFS' -or
                    $vol.AllocationUnitSize -ne 4096 -or $imageDisk.BusType -ne 'File Backed Virtual' -or
                    !$imageDisk.UniqueId -or !$part.Guid -or $part.Guid -ne $fresh.Guid -or $part.Offset -ne $fresh.Offset -or
                    $part.DiskNumber -ne $imageDisk.Number -or (Get-Item -LiteralPath $file -ErrorAction Stop).Attributes -band [IO.FileAttributes]::ReparsePoint) {
                    throw "Unexpected new NTFS volume V: in $file before setting the case-root mark. $set $query"
                }
                $tool = [scriptblock]::Create((Get-Content -LiteralPath "$root\rawntfs.ps1" -Raw -ErrorAction Stop))
                Write-VolumeCache -DriveLetter V -ErrorAction Stop
                Set-Disk -InputObject $imageDisk -IsOffline $true -ErrorAction Stop
                try {
                    $format += (& $tool -Action case-root -Image $file -DiskNumber $part.DiskNumber -FixtureDiskId $imageDisk.UniqueId -PartitionOffset $part.Offset -PartitionBytes $part.Size)
                } finally {
                    Set-Disk -InputObject $imageDisk -IsOffline $false -ErrorAction Stop
                }
                $back = Get-Partition -DiskNumber $part.DiskNumber -PartitionNumber $part.PartitionNumber -ErrorAction Stop
                if ($back.Guid -ne $part.Guid -or $back.Offset -ne $part.Offset) { throw "Lost the case-root partition of $file on remount" }
                if (!$back.DriveLetter -or $back.DriveLetter -eq [char]0) { Set-Partition -InputObject $back -NewDriveLetter V -ErrorAction Stop }
                if ((Get-Partition -DriveLetter V).Guid -ne $part.Guid -or (Get-Volume -DriveLetter V).HealthStatus -ne 'Healthy') {
                    throw "Missing or unhealthy V: after setting the case-root mark in $file"
                }
                $dirty = & fsutil.exe dirty query V: 2>&1 | Out-String
                if ($LASTEXITCODE -or $dirty -notmatch 'is NOT Dirty') { throw "Case-root volume V: in $file did not remount cleanly. $dirty" }
                $query = & fsutil.exe file queryCaseSensitiveInfo 'V:\' 2>&1 | Out-String
                $code = $LASTEXITCODE
                $format += $dirty + $query
            }
            if ($code -ne 0 -or $LASTEXITCODE -ne 0 -or $query -notmatch 'is enabled') {
                throw "Initial root mark on V:\ failed before filling $name (fsutil exit $code). $set $query"
            }
        }
        if ($siblings) {
            $created = @(Get-DiskImage -ImagePath $file -ErrorAction Stop | Get-Disk -ErrorAction Stop)
            if ($created.Count -ne 1 -or $created[0].IsBoot -or $created[0].IsSystem -or
                $created[0].BusType -ne 'File Backed Virtual' -or $created[0].PartitionStyle -ne 'GPT' -or
                !$created[0].UniqueId -or (Get-Partition -DriveLetter V).DiskNumber -ne $created[0].Number) {
                throw "Cannot identify the new sibling fixture $file before writing its test files"
            }
            $content = New-Object byte[] 300000; (New-Object Random 7).NextBytes($content)
            foreach ($letter in 'W', 'X') {
                $peer = Get-Partition -DriveLetter $letter -ErrorAction Stop
                $expected = if ($letter -eq 'W') { 'SIBLING-A' } else { 'SIBLING-B' }
                if ($peer.DiskNumber -ne $created[0].Number -or $peer.IsBoot -or $peer.IsSystem -or $peer.IsReadOnly -or
                    !$peer.Guid -or ($peer | Get-Volume).FileSystemLabel -ne $expected) {
                    throw "Unexpected partition $letter before populating $file"
                }
                if ($letter -eq 'X') { $newSibling = $peer }
                $null = New-Item -ItemType Directory -Path "${letter}:\kept\inner" -Force
                [IO.File]::WriteAllBytes("${letter}:\kept\a.bin", $content); [IO.File]::WriteAllBytes("${letter}:\kept\inner\b.bin", $content[0..99999])
                Set-Content -LiteralPath "${letter}:\kept\note.txt" -Value "sibling $letter" -Encoding ASCII
            }
            Write-VolumeCache -DriveLetter W -ErrorAction Stop
            . ([scriptblock]::Create($siblingLocks))
            $protection = Protect-NewFixtureSibling $file $created[0] $newSibling
        }
        $volume = Get-Volume -DriveLetter V
        $wanted = if ($native) { 'ReFS' } else { 'NTFS' }
        if ($volume.FileSystem -ne $wanted) { throw "format.com $($arguments -join ' ') left V: as '$($volume.FileSystem)':`n$format" }
        $ntfs = (& fsutil.exe fsinfo $(if ($native) { 'refsinfo' } else { 'ntfsinfo' }) V: 2>&1 | Out-String)
        $partition = Get-Partition -DriveLetter V
        $os = Get-CimInstance Win32_OperatingSystem
        # A missing pipeline result can cross PowerShell Direct as a
        # non-null empty object. Only capture siblings the fixture made.
        $peers = $null
        if ($siblings) {
            $peers = @{ w=(Get-Partition -DriveLetter W).Guid; x=$protection.partition; protection=$protection
                image=$file; disk=$created[0].Number; unique_id=$created[0].UniqueId }
        }
        $source = Get-Disk -Number $partition.DiskNumber -ErrorAction Stop
        if ($source.PartitionStyle -ne $style -or $source.IsBoot -or $source.IsSystem -or !$source.UniqueId) {
            throw "Unexpected $style fixture disk $($partition.DiskNumber) before capturing V:\ partition $($partition.PartitionNumber)"
        }
        # An empty conditional pipeline becomes a truthy object across
        # PowerShell Direct. Send explicit nulls for the unused identity.
        $partitionGuid = $null
        $signature = $null
        $mbrIdentity = $null
        if ($style -eq 'gpt') {
            $parsed = [guid]::Empty
            if (![guid]::TryParse([string]$partition.Guid, [ref]$parsed) -or $parsed -eq [guid]::Empty) {
                throw "Missing GPT identity for V:\ disk $($source.Number) partition $($partition.PartitionNumber) before listing"
            }
            $partitionGuid = $partition.Guid
        } elseif ($style -eq 'mbr' -and $source.Signature) {
            $signature = $source.Signature
            $mbrIdentity = @{ volume=($partition | Get-Volume -ErrorAction Stop).UniqueId; beside=$null }
            if ($mbrBeside) {
                $other = Get-Partition -DriveLetter W -ErrorAction Stop
                if ($other.DiskNumber -ne $source.Number -or $other.PartitionNumber -eq $partition.PartitionNumber) {
                    throw "Cannot identify W: beside the MBR fixture $name on disk $($source.Number)"
                }
                $mbrIdentity.beside = @{ partition=$other.PartitionNumber; offset=$other.Offset; bytes=$other.Size
                    volume=($other | Get-Volume -ErrorAction Stop).UniqueId }
            }
        } else {
            throw "Missing MBR signature for V:\ disk $($source.Number) partition $($partition.PartitionNumber) before listing"
        }
        [pscustomobject]@{ diskpart = $diskpart; format = $format; ntfsinfo = $ntfs; disk = $partition.DiskNumber; partition = $partition.PartitionNumber
            disk_id = $source.UniqueId; disk_signature = $signature; mbr_identity = $mbrIdentity
            sibling_ids = $peers
            partition_guid = $partitionGuid
            bytes = $partition.Size; offset = $partition.Offset; logical_sector = $source.LogicalSectorSize
            windows_build = $os.BuildNumber; windows_edition = $os.OperatingSystemSKU
            windows_revision = Get-ItemPropertyValue -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion' -Name UBR }
    }
    Set-Content -LiteralPath (Join-Path $records 'volume.log') -Value ($made.diskpart, $made.format, $made.ntfsinfo) -Encoding UTF8
    $verdict.windows_build = $made.windows_build
    $verdict.windows_edition = $made.windows_edition
    $verdict.windows_revision = $made.windows_revision
    # Where the source is, for the steps that look at its disk while it has no letter.
    $sourceDisk = $made.disk; $sourceOffset = $made.offset
    $fixturePartition = $made.partition_guid
    $captureBinding = @{ disk=$made.disk; id=$made.disk_id; partition=$made.partition; style=$style; signature=$made.disk_signature
        guid=$made.partition_guid; offset=$made.offset; bytes=$made.bytes
        sibling=$(if ($Siblings) { [string]$made.sibling_ids.w } else { '' }) }
    if ($SourceMbr) {
        $captureBinding.volume = $made.mbr_identity.volume
        $captureBinding.beside = $made.mbr_identity.beside
    }
    $fixturePeers = $null
    if ($Siblings) {
        $fixturePeers = $made.sibling_ids
        $verdict.source.sibling_protection = $fixturePeers.protection
    }
    $field = { param($label) if ($made.ntfsinfo -match "(?m)^\s*$label\s*:\s*([0-9,]+)") { [int64]($Matches[1] -replace ',') } else { $null } }
    $verdict.source.observed = [ordered]@{ bytes_per_sector = & $field 'Bytes Per Sector'; bytes_per_cluster = & $field 'Bytes Per Cluster'
        ntfs_version = $(if ($made.ntfsinfo -match '(?m)^\s*NTFS Version\s*:\s*(\d+\.\d+)\b') { $Matches[1] })
        bytes_per_physical_sector = & $field 'Bytes Per Physical Sector'
        bytes_per_file_record = & $field 'Bytes Per FileRecord Segment'; partition_bytes = $made.bytes; partition_offset = $made.offset; disk_logical_sector = $made.logical_sector }
    $fileSystem = if ($NativeRefsControl) { 'ReFS' } else { 'NTFS' }
    $verdict.source.observed.file_system = $fileSystem
    Say "source V: disk $($made.disk) partition $($made.partition), $($made.bytes) bytes; $fileSystem reports $($verdict.source.observed.bytes_per_sector)-byte sectors, $($verdict.source.observed.bytes_per_cluster)-byte clusters$(if (!$NativeRefsControl) { ", $($verdict.source.observed.bytes_per_file_record)-byte file records" })"
    if ($NativeRefsControl -and $TargetClusterBytes -and $verdict.source.observed.bytes_per_cluster -ne $TargetClusterBytes) {
        throw "ReFS control V: on disk $($made.disk) partition $($made.partition) has $($verdict.source.observed.bytes_per_cluster)-byte clusters, expected $TargetClusterBytes. See volume.log."
    }
    if (-not $NativeRefsControl -and $verdict.source.observed.bytes_per_cluster -ne $ClusterBytes) { throw "the volume has $($verdict.source.observed.bytes_per_cluster)-byte clusters, not the $ClusterBytes asked for" }
    if ($LargeRecords -and -not $NativeRefsControl -and $verdict.source.observed.bytes_per_file_record -ne 4096) {
        throw "format /L on V: (disk $($made.disk), partition $($made.partition)) did not produce 4096-byte NTFS file records. Observed: $($verdict.source.observed.bytes_per_file_record). See volume.log for the native format and fsutil output."
    }

    $makeNamedStreams = {
        param([string]$Path, [int]$Count)
        if (-not ('N2RLabNamedStreams' -as [type])) {
            Add-Type -TypeDefinition @'
using System;
using System.ComponentModel;
using System.Globalization;
using System.IO;
using System.Runtime.InteropServices;
using System.Text;
using Microsoft.Win32.SafeHandles;

public static class N2RLabNamedStreams {
    const uint GenericWrite = 0x40000000;
    const uint CreateNew = 1;
    const uint FileAttributeNormal = 0x80;

    [DllImport("kernel32.dll", ExactSpelling = true, CharSet = CharSet.Unicode, SetLastError = true)]
    static extern SafeFileHandle CreateFileW(string path, uint access, uint share, IntPtr security, uint disposition, uint flags, IntPtr template);

    public static void Write(string path, int count) {
        for (int n = 0; n < count; n++) {
            string stream = path + ":stream" + n.ToString("d3", CultureInfo.InvariantCulture);
            string word = "stream " + n.ToString(CultureInfo.InvariantCulture) + " ";
            var content = new StringBuilder(word.Length * (1 + n % 7) + 2);
            for (int i = 0; i < 1 + n % 7; i++) content.Append(word);
            content.Append("\r\n");
            byte[] bytes = Encoding.ASCII.GetBytes(content.ToString());
            using (var handle = CreateFileW(stream, GenericWrite, 0, IntPtr.Zero, CreateNew, FileAttributeNormal, IntPtr.Zero)) {
                if (handle.IsInvalid)
                    throw new Win32Exception(Marshal.GetLastWin32Error(), "Creating named fixture stream " + stream);
                using (var output = new FileStream(handle, FileAccess.Write, 1)) output.Write(bytes, 0, bytes.Length);
            }
        }
    }
}
'@
        }
        [N2RLabNamedStreams]::Write($Path, $Count)
        $measured = (Get-Item -LiteralPath $Path -Stream '*' -ErrorAction Stop |
            Where-Object Stream -NE ':$DATA' | Measure-Object).Count
        if ($measured -ne $Count) { throw "Fixture $Path has $measured named streams, expected $Count" }
        $measured
    }
    $measureSparseIslands = {
        param([string]$Path, [int]$ExpectedCount)
        $info = Get-Item -LiteralPath $Path -ErrorAction Stop
        if (!($info.Attributes -band [IO.FileAttributes]::SparseFile)) { throw "Fixture file $Path is not sparse" }
        $ranges = [ordered]@{ range_count = 0; allocated_bytes = 0L; logical_bytes = $info.Length }
        $priorEnd = 0L
        & fsutil.exe sparse queryrange $Path 2>&1 | ForEach-Object {
            if (!"$_".Trim()) { return }
            if ("$_" -notmatch '^\s*Allocated range\[\d+\]:\s*Offset:\s*0x([a-f0-9]+)\s+Length:\s*0x([a-f0-9]+)\s*$') {
                throw "Unexpected allocated-range output for $Path`: $_"
            }
            $offset = [Convert]::ToInt64($Matches[1], 16)
            $length = [Convert]::ToInt64($Matches[2], 16)
            if ($offset -lt 0 -or $length -le 0 -or $offset -gt $info.Length - $length -or
                ($ranges.range_count -gt 0 -and $offset -le $priorEnd)) {
                throw "Fixture $Path has overlapping, adjacent or invalid sparse ranges"
            }
            $priorEnd = $offset + $length
            $ranges.range_count++
            $ranges.allocated_bytes += $length
        }
        if ($LASTEXITCODE -ne 0 -or $ranges.range_count -ne $ExpectedCount) {
            throw "Fixture $Path has $($ranges.range_count) observed allocated ranges, expected $ExpectedCount (fsutil exit $LASTEXITCODE)"
        }
        $ranges
    }
    $filled = Invoke-Command -Session $session -ArgumentList $Content, $ClusterBytes, $Islands, $NamedStreams, $makeNamedStreams.ToString(), $measureSparseIslands.ToString(), ([bool]$NativeRefsControl) -ScriptBlock {
        param($content, $cluster, $islands, $namedStreams, $makeNamedStreams, $measureSparseIslands, $native)
        $random = [Random]::new(20261112)
        $bytes = { param([int]$n) $b = New-Object byte[] $n; $random.NextBytes($b); , $b }
        if ($content -eq 'minimal') { [IO.File]::WriteAllBytes('V:\one.bin', (& $bytes 100000)); return 'one file' }
        if ($content -eq 'many') {
            # Counts past the numbers that used to be fixed: named streams on
            # one file (64), and separately allocated runs of one stream
            # (65,536), which a sparse file with that many islands has.
            [IO.File]::WriteAllBytes('V:\many-streams.bin', (& $bytes 5000))
            $observedStreams = & ([scriptblock]::Create($makeNamedStreams)) 'V:\many-streams.bin' $namedStreams
            $null = New-Item -ItemType File -Path 'V:\many-islands.bin' -Force
            $null = & fsutil.exe sparse setflag 'V:\many-islands.bin'
            if ($LASTEXITCODE -ne 0 -or !((Get-Item -LiteralPath 'V:\many-islands.bin').Attributes -band [IO.FileAttributes]::SparseFile)) {
                throw 'Windows could not make the many-island fixture sparse'
            }
            # One island in every second allocation granule of a sparse stream.
            $granule = if ($cluster -le 4096) { 16 * $cluster } else { [Math]::Max(65536, $cluster) }
            $one = & $bytes 512
            $file = [IO.File]::Open('V:\many-islands.bin', 'Open', 'Write')
            try {
                $file.SetLength([long]$islands * 2 * $granule)
                for ($i = 0; $i -lt $islands; $i++) { $file.Position = [long]$i * 2 * $granule; $file.Write($one, 0, $one.Length) }
                $file.Flush($true)
            } finally { $file.Dispose() }
            $observedIslands = & ([scriptblock]::Create($measureSparseIslands)) 'V:\many-islands.bin' $islands
            return [pscustomobject]@{ description = "a file with $observedStreams named streams; a sparse file with $islands islands"
                named_streams = $observedStreams; sparse_islands_requested = $islands; sparse_allocation = $observedIslands }
        }
        $made = New-Object System.Collections.Generic.List[string]
        # Files around every boundary that matters: resident, one cluster of
        # each side's size more or less a byte, several clusters, megabytes.
        $null = New-Item -ItemType Directory -Path 'V:\sizes' -Force
        # (The comma binds tighter than arithmetic: each sum is in brackets.)
        $sizes = @(0, 1, 600, 1500, 4095, 4096, 4097, 65535, 65536, 65537, 200001, 1048577, 5242883, ($cluster - 1), $cluster, ($cluster + 1), (3 * $cluster + 17)) | Sort-Object -Unique
        foreach ($size in $sizes) { [IO.File]::WriteAllBytes("V:\sizes\f$size.bin", (& $bytes $size)) }
        $made.Add("$($sizes.Count) files of boundary sizes")
        # A tree with nested and empty directories and names outside ASCII.
        foreach ($d in 0..3) {
            $dir = "V:\tree\d$d\inner\deeper"; $null = New-Item -ItemType Directory -Path $dir -Force
            foreach ($f in 0..4) { [IO.File]::WriteAllBytes("$dir\file$f.bin", (& $bytes (1 + $random.Next(1, 300000)))) }
            Set-Content -LiteralPath "V:\tree\d$d\note.txt" -Value ("note $d " * 40) -Encoding ASCII
        }
        $null = New-Item -ItemType Directory -Path 'V:\tree\empty directory' -Force
        $unicode = "V:\tree\" + [string][char]0x00DC + 'n' + [char]0x00EF + 'c' + [char]0x00F6 + 'd' + [char]0x00E9 + ' ' + [char]0x65E5 + [char]0x672C + [char]0x8A9E + ' ' + [char]0x0444 + [char]0x0430 + [char]0x0439 + [char]0x043B + '.txt'
        Set-Content -LiteralPath $unicode -Value 'names outside ASCII' -Encoding UTF8
        [IO.File]::WriteAllBytes(('V:\tree\' + ('long-name-' * 20) + '.bin'), (& $bytes 5000))
        $made.Add('a nested tree, an empty directory, a non-ASCII name, a 200-character name')
        # Named streams, small and large, on a file and beside an empty one.
        Set-Content -LiteralPath 'V:\tree\d0\note.txt' -Stream 'tag' -Value 'a named stream' -Encoding ASCII
        [IO.File]::WriteAllBytes('V:\streams.bin', (& $bytes 70000))
        # (.NET in Windows PowerShell 5.1 refuses a stream path; the provider takes it.)
        Set-Content -LiteralPath 'V:\streams.bin' -Stream 'large' -Value (& $bytes 300000) -Encoding Byte
        $null = New-Item -ItemType File -Path 'V:\empty.dat' -Force
        Set-Content -LiteralPath 'V:\empty.dat' -Stream 'only' -Value 'data only in a named stream' -Encoding ASCII
        $made.Add('named streams')
        # Hard links, in one directory and across two.
        [IO.File]::WriteAllBytes('V:\linked.bin', (& $bytes 150000))
        $null = & fsutil.exe hardlink create 'V:\linked-second-name.bin' 'V:\linked.bin'
        $null = & fsutil.exe hardlink create 'V:\tree\d1\linked-elsewhere.bin' 'V:\linked.bin'
        $made.Add('a file with three names')
        # A sparse file: two islands of data in 64 MiB.
        $null = New-Item -ItemType File -Path 'V:\sparse.bin' -Force
        $null = & fsutil.exe sparse setflag 'V:\sparse.bin'
        $sparse = [IO.File]::Open('V:\sparse.bin', 'Open', 'Write'); $sparse.SetLength(64MB)
        $island = & $bytes 1048576; $sparse.Write($island, 0, $island.Length); $sparse.Position = 32MB + 123; $sparse.Write($island, 0, 700000); $sparse.Dispose()
        $made.Add('a sparse file')
        # NTFS compresses only on clusters of 4 KiB and smaller.
        if ($cluster -le 4096) {
            $text = [Text.Encoding]::ASCII.GetBytes(('compressible text line ' * 30000))
            [IO.File]::WriteAllBytes('V:\compressed.txt', $text)
            $null = New-Item -ItemType Directory -Path 'V:\compressed directory' -Force
            # The ReFS control holds the same names and expanded bytes.
            if (!$native) {
                $null = & compact.exe /c 'V:\compressed.txt'
                $null = & compact.exe /c 'V:\compressed directory'
            }
            [IO.File]::WriteAllBytes('V:\compressed directory\inherits.txt', $text[0..199999])
            [IO.File]::WriteAllBytes('V:\compressed directory\random.bin', (& $bytes 250000))
            $made.Add($(if ($native) { 'expanded files' } else { 'compressed files' }))
        }
        # Two files grown in turns, so that each is in many separate runs.
        $a = [IO.File]::Open('V:\fragmented-a.bin', 'Create'); $b = [IO.File]::Open('V:\fragmented-b.bin', 'Create')
        foreach ($turn in 0..59) { $chunk = & $bytes (3 * [Math]::Max($cluster, 4096) + 1); $a.Write($chunk, 0, $chunk.Length); $a.Flush($true); $b.Write($chunk, 0, $chunk.Length); $b.Flush($true) }
        $a.Dispose(); $b.Dispose()
        $made.Add('two interleaved, fragmented files')
        # Attributes and times that are not the defaults.
        foreach ($case in @(@('readonly.txt', 'ReadOnly'), @('hidden.txt', 'Hidden'), @('system.txt', 'System'), @('plain.txt', 'Normal'), @('hidden-system-readonly.txt', 'Hidden,System,ReadOnly'))) {
            Set-Content -LiteralPath "V:\tree\$($case[0])" -Value $case[1] -Encoding ASCII
            (Get-Item -LiteralPath "V:\tree\$($case[0])" -Force).Attributes = $case[1]
        }
        $old = Get-Item -LiteralPath 'V:\tree\d2\note.txt'
        $old.CreationTimeUtc = [DateTime]::new(2001, 2, 3, 4, 5, 6, [DateTimeKind]::Utc); $old.LastWriteTimeUtc = [DateTime]::new(2010, 11, 12, 13, 14, 15, [DateTimeKind]::Utc)
        (Get-Item -LiteralPath 'V:\tree\d3').CreationTimeUtc = [DateTime]::new(1999, 12, 31, 23, 59, 59, [DateTimeKind]::Utc)
        $made.Add('attributes and old times')
        $made -join '; '
    }
    if ($Content -eq 'many') {
        $verdict.source.named_streams = $filled.named_streams
        $verdict.source.sparse_islands_requested = $filled.sparse_islands_requested
        $verdict.source.sparse_allocation = $filled.sparse_allocation
        Say "content: $($filled.description)"
    } else { Say "content: $filled" }

    $wanted = @($Features | ForEach-Object { $_ -split ',' } | Where-Object { $_ })
    if ($Content -eq 'lived-in') { $wanted = @(@('copy', 'objectids', 'security', 'ea', 'links', 'longpath', 'deep', 'bigdir', 'usn') + $wanted | Select-Object -Unique) }
    $manyFiles = 'manyfiles' -in $wanted -or 'manyfiles-wide' -in $wanted
    $measureResources = $manyFiles -or $Content -eq 'many' -or 'bigfile' -in $wanted -or 'large-sparse' -in $wanted -or 'full' -in $wanted -or [bool]$ExpectMajorityPayload
    if ($manyFiles) {
        $verdict.source.requested_fixture_files = $FileCount
        $verdict.source.fixture_layout = if ('manyfiles-wide' -notin $wanted) { 'grouped' }
            elseif ('manyfiles' -notin $wanted) { 'wide' }
            else { 'mixed' }
    }
    if ($measureResources) {
        . "$PSScriptRoot/ScaleHostStorage.ps1"
        $fixtureBacking = Get-ScaleHostStorageInputs $VmId $records
        $verdict.fixture_host_storage = [ordered]@{
            before = Get-ScaleHostStorageSample $guestRoot $fixtureBacking.backing_files $fixtureBacking.volumes
        }
    }
    $listingState = Get-Content -LiteralPath "$PSScriptRoot/guest/Get-FixtureListingState.ps1" -Raw
    $mbrSetup = $null
    if ($SourceMbr -and !$hostDisk) {
        $mbrSetup = @{ image="S:\datalab\$Name.$container"
            locks=(Get-Content -LiteralPath "$PSScriptRoot\guest\UseVolumeLock.ps1" -Raw -ErrorAction Stop) }
    }
    $captureBaseline = {
        param($root, $unlock, $junctions, $listingState, $previous, $output, $binding, $mbrSetup)
        if ($mbrSetup) {
            . ([scriptblock]::Create($mbrSetup.locks))
            $began = Get-Date
        }
        $state = $null
        $decide = [scriptblock]::Create($listingState)
        $unlock = [scriptblock]::Create($unlock)
        # Windows writes its own files into "System Volume Information" when a
        # volume arrives: the search indexer's IndexerVolumeGuid and, on a
        # volume with junctions, the mount manager's database. A volume in use
        # has them already; one made a moment ago gets them when it next
        # mounts, which would be after it was converted, and the directory's
        # changed times would show as a difference. So the volume is mounted
        # afresh first and again only while an expected file is missing.
        # Two consecutive captures must agree on the Windows files before
        # we report that the fixture has settled. A Windows
        # without the search service (Windows Server, unless the feature was
        # added) never writes the indexer's file, and is not waited for. What
        # every Windows writes is the storage service's WPSettings.dat, a
        # few seconds after the volume arrives: an attempt on Windows Server
        # that did not wait for it had it written under a check.
        $indexer = [bool](Get-Service -Name WSearch -ErrorAction SilentlyContinue | Where-Object { "$($_.StartType)" -ne 'Disabled' })
        $required = @('WPSettings.dat')
        if ($indexer) { $required += 'IndexerVolumeGuid' }
        if ($junctions) { $required += 'MountPointManagerRemoteDatabase' }
        $deadline = (Get-Date).AddSeconds(150); $captures = 0; $indexerStopped = ''
        function Get-BaselineDisk {
            $disk = Get-Disk -Number $binding.disk -ErrorAction Stop
            if (!$binding.id -or $disk.UniqueId -cne $binding.id -or $disk.Number -ne $binding.disk -or
                $binding.style -notin 'gpt','mbr' -or $disk.PartitionStyle -ne $binding.style -or
                $disk.IsBoot -or $disk.IsSystem) { throw "Unexpected baseline disk $($binding.disk) before listing V:\" }
            if ($binding.style -eq 'mbr' -and (!$binding.signature -or $disk.Signature -ne $binding.signature)) {
                throw "Changed MBR signature on disk $($binding.disk) partition $($binding.partition) before listing V:\"
            }
            $disk
        }
        function Assert-BaselinePartition($part) {
            if ($part.DiskNumber -ne $binding.disk -or $part.PartitionNumber -ne $binding.partition -or
                $part.IsBoot -or $part.IsSystem -or $part.Offset -ne $binding.offset -or $part.Size -ne $binding.bytes) {
                throw "V:\ no longer identifies baseline disk $($binding.disk) partition $($binding.partition)"
            }
            if ($binding.style -eq 'gpt') {
                $expected = [guid]::Empty
                $found = [guid]::Empty
                if (![guid]::TryParse([string]$binding.guid, [ref]$expected) -or $expected -eq [guid]::Empty -or
                    ![guid]::TryParse([string]$part.Guid, [ref]$found) -or $found -ne $expected) {
                    throw "Missing or changed GPT identity for V:\ disk $($binding.disk) partition $($binding.partition) before listing"
                }
            }
        }
        function Wait-BaselineRoot([scriptblock]$open) {
            # An online disk and a returned letter can both precede the
            # file system. Never retry a listing that has already started.
            $wait = [Diagnostics.Stopwatch]::StartNew()
            $last = 'V: is absent'
            do {
                $part = Get-Partition -DriveLetter V -ErrorAction SilentlyContinue -ErrorVariable absent
                if ($part) {
                    Assert-BaselinePartition $part
                    if ((Get-BaselineDisk).IsOffline) {
                        $last = 'disk still offline'
                    } else {
                        & $unlock
                        try { & $open; return }
                        catch {
                            $reason = $_.Exception.GetBaseException()
                            $code = $reason.HResult -band 65535
                            $last = "Windows error $code, $($reason.Message)"
                            if ($code -notin 2, 3, 21, 1167) { break }
                        }
                    }
                } else {
                    $last = if ('V:\' -in [IO.Directory]::GetLogicalDrives()) { 'V: is mapped but its partition is unavailable' }
                        else { 'V: is absent' }
                    if ($absent) { $last += " ($($absent[0].Exception.Message))" }
                }
                Start-Sleep -Milliseconds 250
            } while ($wait.Elapsed.TotalSeconds -lt 60)
            throw "Cannot read V:\ for the baseline of disk $($binding.disk) partition $($binding.partition) after remount. $last"
        }
        function Wait-BaselineDeparture([scriptblock]$letters) {
            $clock = [Diagnostics.Stopwatch]::StartNew()
            do {
                $present = @(& $letters)
                if ('V:\' -notin $present -and (!$binding['beside'] -or 'W:\' -notin $present) -and (!$binding.sibling -or
                    ('W:\' -notin $present -and 'X:\' -notin $present))) { return }
                Start-Sleep -Milliseconds 100
            } while ($clock.Elapsed.TotalSeconds -lt 60)
            throw "Old drive letters on baseline disk $($binding.disk) did not disappear before remount"
        }
        $mountAfresh = {
            $disk = Get-BaselineDisk
            $part = Get-Partition -DriveLetter V -ErrorAction Stop
            Assert-BaselinePartition $part
            if ($disk.IsOffline) { throw "Baseline disk $($binding.disk) was already offline" }
            if ($binding.sibling) {
                $w = Get-Partition -DriveLetter W -ErrorAction Stop
                if ($w.DiskNumber -ne $binding.disk -or [guid]$w.Guid -ne [guid]$binding.sibling -or
                    $w.IsReadOnly -or $w.IsBoot -or $w.IsSystem -or $w.PartitionNumber -eq $binding.partition) {
                    throw "Unexpected W: on baseline disk $($binding.disk) before remount"
                }
                Write-VolumeCache -InputObject ($w | Get-Volume -ErrorAction Stop) -ErrorAction Stop
                Write-VolumeCache -InputObject ($part | Get-Volume -ErrorAction Stop) -ErrorAction Stop
            }
            if ($mbrSetup) { Set-MbrBaselineOffline $binding $mbrSetup.image }
            else { Set-Disk -InputObject $disk -IsOffline $true -ErrorAction Stop }
            $held = Get-BaselineDisk
            if (!$held.IsOffline) { throw "Baseline disk $($binding.disk) did not go offline" }
            try { Wait-BaselineDeparture { [IO.Directory]::GetLogicalDrives() } }
            finally {
                $held = Get-BaselineDisk
                if (!$held.IsOffline) { throw "Baseline disk $($binding.disk) unexpectedly returned online" }
                Set-Disk -InputObject $held -IsOffline $false -ErrorAction Stop
            }
        }
        & $mountAfresh; $remount = (Get-Date).AddSeconds(20)
        $cycles = 1; $returns = 0
        do {
            Start-Sleep -Seconds 2
            Wait-BaselineRoot { $null = [IO.File]::GetAttributes('V:\') }
            if ($mbrSetup -and $returns -lt $cycles) {
                $null = Get-MbrBaselineVolumes $binding $mbrSetup.image
                $returns++
            }
            $text = & "$root\lab-volume-manifest.exe" capture --root 'V:\' --output "$root\$output" 2>&1
            $code = $LASTEXITCODE
            $captures++
            if ($code -ne 0) { break }
            $own = @(Select-String -LiteralPath "$root\$output" -Pattern 'System Volume Information' -SimpleMatch | ForEach-Object { $_.Line })
            $now = Get-Date
            $state = & $decide $own $required $previous ($now -ge $deadline) ($now -ge $remount) ($indexer -and !$indexerStopped)
            if ($state.action -eq 'finish') { break }
            $previous = $state.current
            if ($state.action -eq 'stop-indexer') {
                # Disabled as well, or Windows starts it again for the next
                # program that searches. The attempt puts it back at its end.
                $service = Get-Service -Name WSearch -ErrorAction Stop
                $indexerStopped = "$($service.StartType)"
                Set-Service -Name WSearch -StartupType Disabled -ErrorAction Stop
                Stop-Service -Name WSearch -Force -ErrorAction Stop
                $service.WaitForStatus('Stopped', [timespan]::FromSeconds(60))
                # It can have written its file as it stopped, so what is
                # there now has to be the same in two listings again.
                $required = @($required | Where-Object { $_ -ne 'IndexerVolumeGuid' })
                $previous = $null; $deadline = (Get-Date).AddSeconds(60)
            }
            if ($state.action -eq 'remount') {
                & $mountAfresh
                $cycles++
                $remount = (Get-Date).AddSeconds(20)
                $previous = $null
            }
            # A remount always has a new capture, even if it took us past
            # the deadline. Never use the listing taken before a remount.
        } while ($true)
        $observation = $null
        if ($mbrSetup) {
            $end = Get-Date
            try {
                $warnings = @(Get-WinEvent -FilterHashtable @{LogName='System'; Id=50,51,137,140; StartTime=$began; EndTime=$end} -ErrorAction Stop |
                    Where-Object { $_.ProviderName -match '^(Microsoft-Windows-)?(Ntfs|disk)$' } | ForEach-Object {
                        @{ id=$_.Id; provider=$_.ProviderName; record=$_.RecordId; xml=$_.ToXml()
                            time_utc=$_.TimeCreated.ToUniversalTime().ToString('o') }
                    })
            } catch {
                if ($_.FullyQualifiedErrorId -notlike 'NoMatchingEventsFound*') { throw }
                $warnings = @()
            }
            $observation = @{ started_utc=$began.ToUniversalTime().ToString('o'); finished_utc=$end.ToUniversalTime().ToString('o')
                cycles=$cycles; returns=$returns; events=$warnings; image=$mbrSetup.image }
        }
        [pscustomobject]@{ exit = $code; text = ($text -join ' '); settled = $state.settled; indexer = $indexer; indexer_stopped = $indexerStopped; storage=$observation
            captures = $captures; missing = $state.missing; current = $state.current }
    }
    function Read-FixtureBaseline($UnlockScript, [bool]$Junctions, $Previous, $OutputFile, $Phase) {
        try {
            $result = Invoke-Command -Session $session -ScriptBlock $captureBaseline -ArgumentList $guestRoot, $UnlockScript, $Junctions, $listingState, $Previous, $OutputFile, $captureBinding, $mbrSetup -ErrorAction Stop
            if ($mbrSetup) { Assert-MbrBaselineObservation $result.storage $mbrSetup.image $records $Phase }
            $result
        } catch {
            if ($mbrSetup) {
                $script:KeepVolume = $true
                $verdict.outcome = 'mbr-baseline-unverified'
            }
            throw
        }
    }
    # A whole listing of a large fixture may take longer than the entire
    # wait for Windows files. Initialize those on the small volume first.
    # Only the full capture after adding all features is used for comparison.
    $previousWindowsFiles = ''
    if ($manyFiles -or 'bigfile' -in $wanted -or 'large-sparse' -in $wanted -or 'full' -in $wanted) {
        $initial = Read-FixtureBaseline ' ' $false '' 'fixture-initial.jsonl' 'initial'
        if ($initial.exit -ne 0) { throw "listing the NTFS fixture before population failed (exit $($initial.exit)): $($initial.text)" }
        if ($initial.settled) { $previousWindowsFiles = $initial.current }
        if ($initial.indexer_stopped) { $verdict.source.search_indexer_stopped = $initial.indexer_stopped }
        $verdict.source.windows_files_initialized = $initial.settled
    }
    # (lfs2 and ntfs30 are made on the disk just before the run, below.)
    $guestFeatures = @($wanted | Where-Object { $_ -notin $rawFeatures })
    if ($guestFeatures) {
        try {
            # (As a script block: the guest's execution policy does not run files.)
            $featureJson = Invoke-Command -Session $session -ArgumentList $guestRoot, $guestFeatures, $DirectoryEntries, $BigFileGB, $FileCount, ([bool]$BigFileCompressed) -ScriptBlock {
                param($root, $features, $entries, $bigGB, $files, $bigCompressed)
                $block = [scriptblock]::Create((Get-Content -LiteralPath "$root\features.ps1" -Raw))
                & $block -Root 'V:\' -Features $features -DirectoryEntries $entries -BigFileGB $bigGB -BigFileCompressed:$bigCompressed -FileCount $files -CloudProvider "$root\lab-cloud-provider.exe" -ProjfsProvider "$root\lab-projfs-provider.exe"
            }
        } catch {
            # ProjFS's own outcome: the feature step names it so (Add-VolumeFeatures).
            $verdict.outcome = if ("$($_.Exception.Message)" -match 'ProjFS cannot run') { 'projfs-not-available' } else { 'feature-not-made' }
            throw "a feature could not be put on the volume: $($_.Exception.Message)"
        }
        $verdict.source.features = ($featureJson | Select-Object -Last 1) | ConvertFrom-Json
        if ($wanted -contains 'bigdir') { $verdict.source.directory_entries = $DirectoryEntries }
        Set-Content -LiteralPath (Join-Path $records 'features.json') -Value ($featureJson | Select-Object -Last 1) -Encoding UTF8
        Say "features: $($guestFeatures -join ', ')"
    }
    if ($measureResources) {
        $verdict.fixture_host_storage.after = Get-ScaleHostStorageSample $guestRoot $fixtureBacking.backing_files $fixtureBacking.volumes
    }
    if ($ExpectFragmentedNearFull) {
        $features = $verdict.source['features']
        $full = if ($features -and $features.PSObject.Properties['full']) { $features.full }
        if (!$full -or $null -eq $full.free_bytes -or $full.free_bytes -gt 96MB -or
            !$full.fragmented_file -or $full.fragmented_file.noncontiguous_boundaries -lt 1) {
            $verdict.outcome = 'near-full-fragmentation-unproven'
            throw 'The source fixture needs at most 96 MiB free and a verified fragmented file before conversion'
        }
    }
    if ($IntegrityRecords) { $integrityBeforeVolumes = Get-IntegrityVolumePaths $session }
    # A fresh mount is also needed on the control for X: to become
    # write-protected. Capture V: before the use test on the same layout.
    if (!$NativeRefsControl -or $Siblings) {
        if ($IntegrityRecords) {
            try {
                $sourceSnapshot = Save-IntegritySource -Session $session -Name $Name -Output $integrityStorage -Binding $captureBinding
            } catch {
                $verdict.snapshot_error = "$_"
                $verdict.outcome = 'integrity-source-snapshot-failed'
                $KeepVolume = $true
                throw
            }
        }

        # A volume the bitlocker feature encrypted locks whenever it is mounted
        # again (the converter's freeze and return are such a remount, and so is
        # the one below); a volume in use is unlocked, so the lab unlocks it.
        $unlock = 'if (Get-Command Get-BitLockerVolume -ErrorAction SilentlyContinue) { $b = Get-BitLockerVolume -MountPoint "V:" -ErrorAction SilentlyContinue; if ($b -and "$($b.LockStatus)" -eq "Locked") { $null = Unlock-BitLocker -MountPoint "V:" -Password (ConvertTo-SecureString "Lab-volume-password-2026" -AsPlainText -Force) } }'
        if ($NativeRefsControl) { $unlock = ' ' }
        $listed = Read-FixtureBaseline $unlock ($wanted -contains 'links') $previousWindowsFiles 'manifest-before.jsonl' 'before'
        if ($listed.exit -ne 0) { throw "listing before the run failed (exit $($listed.exit)): $($listed.text)" }
        Copy-Item -FromSession $session -LiteralPath "$guestRoot\manifest-before.jsonl" -Destination $records
        $sourceListingSummary = $listed.text
        if ($markRoot) {
            $rootEntry = Get-Content -LiteralPath (Join-Path $records 'manifest-before.jsonl') -Encoding UTF8 -TotalCount 1 | ConvertFrom-Json
            if (!$rootEntry -or $rootEntry.path -ne '\' -or !$rootEntry.PSObject.Properties['case_sensitive'] -or $rootEntry.case_sensitive -ne $true) {
                $verdict.outcome = 'feature-not-made'
                throw "The independent listing for $Name did not find the case-sensitive NTFS root on V:\"
            }
        }
        # Keep the independent WOF observations apart from the converter's ledger.
        if ('wof' -in $Features) {
            $wofListed = @(Get-Content -LiteralPath (Join-Path $records 'manifest-before.jsonl') -Encoding UTF8 |
                Where-Object { $_ -match '"path":"\\\\feature-wof\\\\' })
            [IO.File]::WriteAllLines((Join-Path $records 'wof-listed-before.jsonl'), [string[]]$wofListed, [Text.UTF8Encoding]::new($false))
            Say "WOF files as listed before: $($wofListed.Count), in wof-listed-before.jsonl"
        }
    }
    # The volumes beside the source, as they are before the run and after.
    # (Their listings are kept in the attempt's first folder: a recovery works in one of its own.)
    $siblingRoot = $guestRoot
    $observeSiblings = {
        param($root, $tag, $binding, $listingState)
        function Assert-SiblingIdentity($binding, $disk, $left, $right) {
            if (!$binding.unique_id -or $disk.UniqueId -cne $binding.unique_id -or $disk.Number -ne $binding.disk -or
                $disk.IsBoot -or $disk.IsSystem -or $disk.IsOffline -or $disk.BusType -ne 'File Backed Virtual' -or
                $disk.PartitionStyle -ne 'GPT' -or $left.DiskNumber -ne $disk.Number -or $right.DiskNumber -ne $disk.Number -or
                $left.IsSystem -or $left.IsBoot -or $right.IsSystem -or $right.IsBoot -or !$right.IsReadOnly -or
                !$left.Guid -or !$right.Guid -or $left.Guid -eq $right.Guid -or
                [guid]$left.Guid -ne [guid]$binding.w -or [guid]$right.Guid -ne [guid]$binding.x) {
                throw "Unexpected W: or X: during sibling capture on disk $($binding.disk) of $($binding.image)"
            }
        }
        function Confirm-SiblingDisk {
            $disk = @(Get-DiskImage -ImagePath $binding.image -ErrorAction Stop | Get-Disk -ErrorAction Stop)
            if ($disk.Count -ne 1) { throw "Cannot identify the sibling disk of $($binding.image)" }
            Assert-SiblingIdentity $binding $disk[0] (Get-Partition -DriveLetter W -ErrorAction Stop) (Get-Partition -DriveLetter X -ErrorAction Stop)
        }
        if (-not ('SiblingRaw' -as [type])) {
            Add-Type -TypeDefinition @'
using System; using System.IO; using System.Runtime.InteropServices; using System.Security.Cryptography; using Microsoft.Win32.SafeHandles;
public static class SiblingRaw {
    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    static extern SafeFileHandle CreateFileW(string name, uint access, uint share, IntPtr sa, uint disposition, uint flags, IntPtr template);
    public static string Sha256(string device, long offset, long bytes) {
        using (var handle = CreateFileW(device, 0x80000000, 7, IntPtr.Zero, 3, 0, IntPtr.Zero)) {
            if (handle.IsInvalid) throw new System.ComponentModel.Win32Exception(Marshal.GetLastWin32Error());
            using (var stream = new FileStream(handle, FileAccess.Read, 1 << 20))
            using (var sha = SHA256.Create()) {
                stream.Seek(offset, SeekOrigin.Begin);
                var buffer = new byte[1 << 20]; long left = bytes;
                while (left > 0) {
                    int read = stream.Read(buffer, 0, (int)Math.Min(buffer.Length, left));
                    if (read <= 0) throw new IOException("short read of " + device + " with " + left + " bytes left");
                    sha.TransformBlock(buffer, 0, read, null, 0); left -= read;
                }
                sha.TransformFinalBlock(buffer, 0, 0);
                return BitConverter.ToString(sha.Hash).Replace("-", "").ToLowerInvariant();
            }
        }
    }
    public static void Fill(string device, long offset, int bytes, int seed) {
        using (var handle = CreateFileW(device, 0xC0000000, 3, IntPtr.Zero, 3, 0, IntPtr.Zero)) {
            if (handle.IsInvalid) throw new System.ComponentModel.Win32Exception(Marshal.GetLastWin32Error());
            using (var stream = new FileStream(handle, FileAccess.ReadWrite, 1 << 20)) {
                var buffer = new byte[bytes]; new Random(seed).NextBytes(buffer);
                stream.Seek(offset, SeekOrigin.Begin); stream.Write(buffer, 0, bytes); stream.Flush();
            }
        }
    }
}
'@
        }
        # (Back under their letters a moment after the disk comes online.)
        $deadline = (Get-Date).AddSeconds(30)
        do { $w = Get-Volume -DriveLetter W -ErrorAction SilentlyContinue; $x = Get-Volume -DriveLetter X -ErrorAction SilentlyContinue; if (-not ($w -and $x)) { Start-Sleep -Milliseconds 500 } } until (($w -and $x) -or (Get-Date) -gt $deadline)
        # W: is an ordinary volume, and Windows writes its own files to it
        # when it arrives, as it does to the source: before the run it is
        # listed when they are there and two listings in a row agree.
        $indexer = [bool](Get-Service -Name WSearch -ErrorAction SilentlyContinue | Where-Object { "$($_.StartType)" -ne 'Disabled' })
        $listed = 'no W:'; $listedOk = $false; $settled = $tag -ne 'before'; $previous = $null; $deadline = (Get-Date).AddSeconds(90)
        $required = @('WPSettings.dat')
        if ($indexer) { $required += 'IndexerVolumeGuid' }
        $decide = [scriptblock]::Create($listingState)
        $captures = 0; $missing = @(); $unpopulated = @()
        if (!$w -or !$x) {
            # Neither the protection probe nor raw I/O is safe on an
            # incompletely identified fixture.
            return [pscustomobject]@{ a=[bool]$w; b=[bool]$x; a_listed=$false; a_settled=$false
                a_filesystem=$null; b_filesystem=$null; a_note=$null; b_note=$null; b_write_protected=$null
                raw_sha256=[pscustomobject]@{}; raw_errors=@("could not bind both W: and X: on disk $($binding.disk)") }
        }
        Confirm-SiblingDisk
        if ($w) {
            do {
                $listed = & "$root\lab-volume-manifest.exe" capture --root 'W:\' --output "$root\sibling-a-$tag.jsonl" 2>&1 | Out-String
                $listedOk = $LASTEXITCODE -eq 0
                $captures++
                if (-not $listedOk -or $settled) { break }
                $own = @(Select-String -LiteralPath "$root\sibling-a-$tag.jsonl" -Pattern 'System Volume Information' -SimpleMatch | ForEach-Object Line)
                $state = & $decide $own $required $previous ((Get-Date) -ge $deadline) -RequireFileData
                $settled = $state.settled; $missing = $state.missing; $unpopulated = $state.unpopulated
                if ($state.action -eq 'finish') { break }
                $previous = $state.current
                Start-Sleep -Seconds 2
            } while ($true)
        }
        # X: is write-protected in the partition table, the EFI system
        # partition has no letter, and the partition of another system has
        # no file system Windows knows: nothing writes to them, so their
        # bytes, read through the disk, stay as they are. (The last gets
        # content of its own first: a run of zeros would not show a part
        # that was zeroed.)
        $protected = $null
        if ($x) {
            Confirm-SiblingDisk
            $probe = Join-Path 'X:\kept' ([guid]::NewGuid().ToString('N'))
            try {
                $stream = [IO.FileStream]::new($probe, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write,
                    [IO.FileShare]::None, 4096, [IO.FileOptions]::DeleteOnClose)
            }
            catch {
                if (($_.Exception.GetBaseException().HResult -band 65535) -notin 5, 19) { throw }
                $protected = $true
            }
            if (!$protected) { $stream.Dispose(); $protected = $false }
        }
        $raw = [ordered]@{}; $rawErrors = @()
        $number = if ($w -and $x) { $binding.disk } else { $null }
        if ($null -ne $number) {
            $device = "\\.\PhysicalDrive$number"
            $parts = @(Get-Partition -DiskNumber $number)
            $named = [ordered]@{
                efi = @($parts | Where-Object { "$($_.GptType)" -eq '{c12a7328-f81f-11d2-ba4b-00a0c93ec93b}' })
                x = @($parts | Where-Object { "$($_.DriveLetter)" -eq 'X' })
                other = @($parts | Where-Object { "$($_.GptType)" -eq '{0fc63daf-8483-4772-8e79-3d69d8477de4}' })
            }
            foreach ($name in $named.Keys) {
                $part = $named[$name]
                if ($part.Count -ne 1) { $rawErrors += "${name}: $($part.Count) such partition(s) on disk $number"; continue }
                try {
                    if ($name -eq 'other' -and $tag -eq 'before') { [SiblingRaw]::Fill($device, $part[0].Offset, 4MB, 11); [SiblingRaw]::Fill($device, $part[0].Offset + $part[0].Size - 1MB, 1MB, 12) }
                    $raw[$name] = [SiblingRaw]::Sha256($device, $part[0].Offset, $part[0].Size)
                } catch { $rawErrors += "${name}: $($_.Exception.Message)" }
            }
        } else { $rawErrors += 'neither W: nor X: is there to find the disk by' }
        [pscustomobject]@{ a = [bool]$w; a_filesystem = "$($w.FileSystem)"; a_health = "$($w.HealthStatus)"; a_listed = [bool]$listedOk; a_settled = [bool]$settled; a_listing = "$listed".Trim()
            a_captures = $captures; a_missing = @($missing); a_unpopulated = @($unpopulated)
            b = [bool]$x; b_filesystem = "$($x.FileSystem)"; b_write_protected = $protected
            raw_sha256 = [pscustomobject]$raw; raw_errors = @($rawErrors)
            b_note = $(if (Test-Path -LiteralPath 'X:\kept\note.txt') { (Get-Content -LiteralPath 'X:\kept\note.txt' -Raw).Trim() } else { $null })
            a_note = $(if (Test-Path -LiteralPath 'W:\kept\note.txt') { (Get-Content -LiteralPath 'W:\kept\note.txt' -Raw).Trim() } else { $null }) }
    }
    # Whatever the run did, the volumes beside the source are what they
    # were, and are back under their letters.
    $holdSiblings = {
        param($saidOfThem, [switch]$AfterUse)
        # Preserve the result before the use workload separately. Losing a
        # guest session or failing to copy a receipt cannot leave a pass.
        $prior = $verdict.outcome
        $verdict.outcome = "$prior-but-siblings-unverified"
        if ($AfterUse -and !$verdict.siblings.kept) { throw 'Missing initial sibling comparison' }
        $verdict.siblings.kept = $false
        $stage = 'after'; $report = 'sibling-a-report.json'
        $receipt = $verdict.siblings
        if ($AfterUse) {
            $stage = 'after-use'; $report = 'sibling-a-use-report.json'
            $receipt = [ordered]@{}
            $verdict.siblings.after_use = $receipt
        }
        $siblingsAfter = Invoke-Command -Session $session -ArgumentList $siblingRoot, $stage, $fixturePeers, $listingState -ScriptBlock $observeSiblings -ErrorAction Stop
        $sameListing = $false; $listingSummary = ''; $comparisonExit = $null
        if ($siblingsAfter.a_listed) {
            $compared = Invoke-Command -Session $session -ArgumentList $siblingRoot, $stage, $report -ErrorAction Stop -ScriptBlock {
                param($root, $stage, $report)
                $summary = & "$root\lab-volume-manifest.exe" compare --exact --before "$root\sibling-a-before.jsonl" --after "$root\sibling-a-$stage.jsonl" --report "$root\$report" 2>&1
                [pscustomobject]@{ exit = $LASTEXITCODE; summary = ($summary -join ' ') }
            }
            $comparisonExit = $compared.exit
            $sameListing = $comparisonExit -eq 0; $listingSummary = $compared.summary
        }
        if ($SiblingState -eq 'snapshot') {
            # A shadow copy of W: keeps its storage in files on W: that
            # nothing else can read: they are listed as unreadable, before
            # and after alike, and everything else has to be identical. The
            # shadow copy itself has to be there still.
            $kinds = try { ($listingSummary | ConvertFrom-Json).kinds } catch { $null }
            $names = @(if ($kinds) { $kinds.PSObject.Properties.Name })
            $onlyStorage = $kinds -and $names.Count -eq 2 -and ($names -contains 'unreadable before') -and ($names -contains 'unreadable afterwards') -and $kinds.'unreadable before' -eq $kinds.'unreadable afterwards'
            $shadows = Invoke-Command -Session $session -ScriptBlock { $w = (Get-Volume -DriveLetter W -ErrorAction SilentlyContinue).Path; @(Get-CimInstance Win32_ShadowCopy | Where-Object { $w -and $_.VolumeName -eq $w }).Count }
            $receipt.shadow_copies_after = $shadows
            if ($onlyStorage -and $shadows -ge 1) { $sameListing = $true; $listingSummary = "identical apart from the shadow copy's storage, which cannot be read; the shadow copy is still there: $listingSummary" }
        }
        if ($siblingsAfter.a_listed) {
            foreach ($leaf in "sibling-a-$stage.jsonl", $report) {
                Copy-Item -FromSession $session -LiteralPath "$siblingRoot\$leaf" -Destination $records -ErrorAction Stop
            }
        }
        $observed = Get-FixtureSiblingComparison $verdict.siblings.before $siblingsAfter $sameListing $comparisonExit
        $receipt.after = $siblingsAfter
        $receipt.a_listing_identical = $observed.listing -eq 'identical'
        $receipt.a_comparison = $observed.listing
        $receipt.a_listing_summary = $listingSummary
        $receipt.raw_bytes_identical = $observed.raw_identical
        $receipt.raw_bytes_differ = $observed.different
        $receipt.raw_bytes_unavailable = $observed.missing
        $receipt.said = $saidOfThem
        $receipt.result = $observed.result
        $verdict.siblings.kept = $observed.result -eq 'kept'
        $raw = @(
            if ($observed.raw_identical) { 'identical' }
            if ($observed.different.Count) { "differ in $($observed.different -join ', ')" }
            if ($observed.missing.Count) { "unverified for $($observed.missing -join ', ')" }
            $siblingsAfter.raw_errors
        ) -join '; '
        $when = if ($AfterUse) { 'after use' } else { 'after the run' }
        Say "siblings $when on disk $sourceDisk, W: $(if ($siblingsAfter.a) { "$($siblingsAfter.a_filesystem), listing $($observed.listing)" } else { 'NOT BACK' }), X: $(if ($siblingsAfter.b) { "$($siblingsAfter.b_filesystem)" } else { 'NOT BACK' }). Raw partition checks $raw"
        if ($listingSummary -and !$sameListing) { Say "W: comparison: $listingSummary" }
        if ($saidOfThem) { Say "the converter said: $saidOfThem" }
        $verdict.outcome = if ($verdict.siblings.kept) { $prior } else { "$prior-but-siblings-$($observed.result)" }
    }
    if ($Siblings) {
        if ($SiblingState) {
            $made = Invoke-Command -Session $session -ArgumentList $siblingRoot, $SiblingState -ScriptBlock {
                param($root, $state)
                switch ($state) {
                    'busy' {
                        # A program that keeps a file on W: open, as an editor or a player does.
                        $holder = Start-Process -FilePath powershell.exe -WindowStyle Hidden -PassThru -ArgumentList '-NoProfile', '-Command', "`$f = [IO.File]::Open('W:\kept\a.bin', 'Open', 'Read', 'ReadWrite'); Start-Sleep -Seconds 3600"
                        Set-Content -LiteralPath "$root\sibling-holder.txt" -Value $holder.Id -Encoding ASCII
                        Start-Sleep -Seconds 4
                        if ($holder.HasExited) { throw 'the process that was to hold W:\kept\a.bin open has ended' }
                        "process $($holder.Id) holds W:\kept\a.bin open"
                    }
                    'snapshot' {
                        $result = ([wmiclass]'Win32_ShadowCopy').Create('W:\', 'ClientAccessible')
                        if ($result.ReturnValue -ne 0) { throw "Win32_ShadowCopy.Create for W: returned $($result.ReturnValue)" }
                        "a shadow copy of W: ($($result.ShadowID))"
                    }
                    'dump' {
                        $key = 'HKLM:\SYSTEM\CurrentControlSet\Control\CrashControl'
                        $was = (Get-Item -LiteralPath $key).GetValue('DumpFile', '', 'DoNotExpandEnvironmentNames')
                        Set-Content -LiteralPath "$root\sibling-dumpfile.txt" -Value "$was" -Encoding ASCII
                        Set-ItemProperty -LiteralPath $key -Name DumpFile -Value 'W:\MEMORY.DMP' -Type ExpandString
                        "the crash dump file is W:\MEMORY.DMP (it was '$was')"
                    }
                }
            }
            $verdict.sibling_state = [ordered]@{ kind = $SiblingState; made = "$made" }
            Say "sibling state '$SiblingState': $made"
        }
        $siblingsBefore = Invoke-Command -Session $session -ArgumentList $siblingRoot, 'before', $fixturePeers, $listingState -ScriptBlock $observeSiblings -ErrorAction Stop
        $verdict.siblings = [ordered]@{ before = $siblingsBefore }
        if ($siblingsBefore.a_listed) {
            Copy-Item -FromSession $session -LiteralPath "$siblingRoot\sibling-a-before.jsonl" -Destination $records -ErrorAction Stop
        }
        $warnings = @(Invoke-Command -Session $session -ArgumentList $siblingLocks, $fixturePeers.protection.started_utc -ErrorAction Stop -ScriptBlock {
            param($locks, $start)
            . ([scriptblock]::Create($locks))
            Read-SiblingSetupEvents $start
        })
        $verdict.source.sibling_protection.events = $warnings
        if ($warnings | Where-Object on_sibling) {
            $verdict.outcome = 'siblings-not-made'
            throw "NTFS reported a write failure on X: in $($fixturePeers.image) during setup. See source.sibling_protection.events in verdict.json."
        }
        if ($siblingsBefore.a_listed -and !$siblingsBefore.a_settled) {
            $verdict.outcome = 'siblings-not-made'
            throw "W: in $($fixturePeers.image) did not settle before conversion after $($siblingsBefore.a_captures) captures. Missing Windows files [$($siblingsBefore.a_missing -join ', ')]. Empty or invalid Windows files [$($siblingsBefore.a_unpopulated -join ', ')]. See sibling-a-before.jsonl."
        }
        if (-not ($siblingsBefore.a_listed -and $siblingsBefore.a_settled -and $siblingsBefore.b_write_protected -and $siblingsBefore.a_note -eq 'sibling W' -and $siblingsBefore.b_note -eq 'sibling X' -and $siblingsBefore.raw_sha256.efi -and $siblingsBefore.raw_sha256.x -and $siblingsBefore.raw_sha256.other)) {
            $verdict.outcome = 'siblings-not-made'; throw "the volumes beside the source could not be recorded: $($siblingsBefore | ConvertTo-Json -Compress -Depth 4)"
        }
        Say "siblings before the run: W: $($siblingsBefore.a_filesystem), listed; X: $($siblingsBefore.b_filesystem), write-protected; SHA-256 of the EFI system partition $($siblingsBefore.raw_sha256.efi.Substring(0, 12)), of X: $($siblingsBefore.raw_sha256.x.Substring(0, 12)), of the other system's partition $($siblingsBefore.raw_sha256.other.Substring(0, 12))"
    }
    if ($NativeRefsControl) {
        # Windows formatted this volume directly. Run the same use and
        # sibling checks as a conversion, without invoking the converter.
        $use = Invoke-UseTest $guestRoot
        $verdict.outcome = if ($use.passed) { 'control-passed' } else { 'control-use-failed' }
        if ($Siblings) { & $holdSiblings $null }
        return
    }
    if ($listed.indexer_stopped) { $verdict.source.search_indexer_stopped = $listed.indexer_stopped }
    $verdict.source.windows_files_settled = $listed.settled; $verdict.source.search_indexer = $listed.indexer -or [bool]$verdict.source['search_indexer_stopped']
    $verdict.source.baseline_captures = $listed.captures
    $verdict.source.windows_files_missing = @($listed.missing)
    if ($verdict.source['search_indexer_stopped']) {
        Say 'Windows Search had not written IndexerVolumeGuid in time: the service is stopped for this attempt, so that it does not write it during the run'
    }
    $note = if ($listed.missing.Count) { " (Windows files still missing: $($listed.missing -join ', '))" }
        elseif (!$listed.settled) { " (Windows files present, stability unconfirmed after $($listed.captures) capture(s))" }
    Say "listing before the run: $($listed.text)$note$(if (-not $listed.indexer -and -not $verdict.source['search_indexer_stopped']) { ' (this Windows has no search indexer)' })"

    # Starts the guest worker (the one the boot harness uses) in a guest
    # folder with these converter arguments: as SYSTEM from a scheduled task,
    # or as the elevated administrator in a session of its own.
    function Start-Worker([string]$Root, [string[]]$Arguments, [string]$Task, [string[]]$Replies = @()) {
        if ($workerState.pending) { throw "The previous worker at $($workerState.pending) has no confirmed exit" }
        $workerState.pending = $Root
        # A run that is asked about its plain conversions as well asks twice.
        # $Replies, where given, are typed instead, in order.
        $answers = if ($Unattended) { 0 } elseif ($AcceptPlain) { 2 } else { 1 }
        Invoke-Command -Session $session -ArgumentList $Root, ($Arguments -join "`t"), (-not $Unattended), $answers, ($Replies -join "`t") -ScriptBlock {
            param($root, $joined, $answer, $answers, $replies)
            if ((Test-Path -LiteralPath "$root\native-terminal.json") -or (Test-Path -LiteralPath "$root\worker-error.txt") -or
                (Test-Path -LiteralPath "$root\native-process.json")) { throw "Existing worker records at $root" }
            $run = @{ arguments = @([string[]]$joined.Split("`t")); answer = [bool]$answer; answers = [int]$answers }
            if ($replies) { $run.replies = @([string[]]$replies.Split("`t")) }
            [IO.File]::WriteAllText("$root\run.json", ($run | ConvertTo-Json), [Text.UTF8Encoding]::new($false)) }
        if ($RunAs -eq 'administrator') {
            if ($script:worker) { Remove-PSSession $script:worker -ErrorAction SilentlyContinue }
            $script:worker = New-PSSession -VMId $VmId -Credential $credential
            if ($script:cloudServe) {
                # The lab provider, in the converter's own session: started,
                # then proven to serve that session by downloading probe.bin
                # (a placeholder of its own, not present until now).
                $c = $script:cloudServe
                $script:cloudServe = $null
                $probe = Invoke-Command -Session $script:worker -ArgumentList $c.exe, $c.sync, $c.backing, $c.stop, $c.probe -ScriptBlock {
                    param($exe, $sync, $backing, $stop, $probe)
                    Remove-Item -LiteralPath $stop -Force -ErrorAction SilentlyContinue
                    $process = Start-Process -FilePath $exe -PassThru -WindowStyle Hidden -ArgumentList @(
                        'serve', '--root', "`"$sync`"", '--backing', "`"$backing`"", '--stop-file', "`"$stop`"")
                    Start-Sleep -Seconds 2
                    $hydrated = (& $exe hydrate --path $probe 2>&1) -join ' '
                    $exit = $LASTEXITCODE
                    [pscustomobject]@{ process = $process.Id; alive = -not $process.HasExited; exit = $exit; hydrated = $hydrated
                        report = ((& $exe report --root $sync 2>&1) -join ' | ') }
                }
                Say "cloud: the provider in the worker's session (process $($probe.process)): probe download exit $($probe.exit) $($probe.hydrated); $($probe.report)"
                if (-not $probe.alive -or $probe.exit -ne 0) {
                    $verdict.outcome = 'cloud-provider-not-serving'
                    throw "the lab cloud provider does not serve the converter's session: $($probe.hydrated)"
                }
                # Stopped as soon as the converter says its downloads are
                # done: a connected provider holds its sync root open, and the
                # volume cannot be locked until it is closed (Wait-Worker).
                $script:cloudStopOnDownloads = $c.stop
            }
            if ($script:projfsServe) {
                # The lab ProjFS provider likewise: a provider the feature
                # step started did not serve the converter's session (the
                # lab, s321-projfs: "The provider that supports file system
                # virtualization is unknown", os error 372). Started here,
                # then proven by reading probe.bin (not on the volume until
                # now) through it from this session.
                $p = $script:projfsServe
                $script:projfsServe = $null
                $probe = Invoke-Command -Session $script:worker -ArgumentList $p.exe, $p.root, $p.backing, $p.stop, $p.probe -ScriptBlock {
                    param($exe, $projected, $backing, $stop, $probe)
                    Remove-Item -LiteralPath $stop -Force -ErrorAction SilentlyContinue
                    $process = Start-Process -FilePath $exe -PassThru -WindowStyle Hidden -ArgumentList @(
                        'serve', '--root', "`"$projected`"", '--backing', "`"$backing`"", '--stop-file', "`"$stop`"")
                    Start-Sleep -Seconds 2
                    $read = try { "read $([IO.File]::ReadAllBytes($probe).Length) bytes" } catch { "error: $($_.Exception.Message)" }
                    [pscustomobject]@{ process = $process.Id; alive = -not $process.HasExited; read = $read
                        report = ((& $exe report --root $projected 2>&1) -join ' | ') }
                }
                Say "projfs: the provider in the worker's session (process $($probe.process)): probe $($probe.read); $($probe.report)"
                if (-not $probe.alive -or $probe.read -notlike 'read *') {
                    $verdict.outcome = 'projfs-provider-not-serving'
                    throw "the lab ProjFS provider does not serve the converter's session: $($probe.read)"
                }
                # Stopped once the converter's reads before the freeze are
                # done: it holds its virtualization root open (Wait-Worker).
                $script:cloudStopOnDownloads = $p.stop
            }
            $null = Invoke-Command -Session $script:worker -ArgumentList $Root -AsJob -ScriptBlock {
                param($root) $null = & "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "$root\worker.ps1" -Root $root 2>&1 }
        } else {
            Invoke-Command -Session $session -ArgumentList $Root, $Task -ScriptBlock {
                param($root, $task)
                Unregister-ScheduledTask -TaskName $task -Confirm:$false -ErrorAction SilentlyContinue
                $action = New-ScheduledTaskAction -Execute "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe" -Argument "-NoProfile -NonInteractive -ExecutionPolicy Bypass -File $root\worker.ps1 -Root $root"
                $principal = New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount -RunLevel Highest
                $settings = New-ScheduledTaskSettingsSet -ExecutionTimeLimit ([TimeSpan]::Zero) -MultipleInstances IgnoreNew
                $null = Register-ScheduledTask -TaskName $task -Action $action -Principal $principal -Settings $settings
                Start-ScheduledTask -TaskName $task
            }
        }
    }
    # Waits for the worker to end. With a hold point, the converter is ended
    # once it reports that it is held there; with a phase of preparation, as
    # soon as its progress names that phase. Answers whether the worker ended,
    # whether the hold was reached and whether it was stopped in the phase.
    # What the converter took, at its largest over the attempt: sampled each
    # time the wait below looks whether it has ended.
    $usage = @{ peak_working_set = 0L; private_bytes = 0L; working_bytes = 0L; samples = 0 }
    function Wait-Worker([string]$Root, [string]$HoldAt, [string]$StopInPhase) {
        $deadline = (Get-Date).AddMinutes($TimeoutMinutes); $held = $false; $stopped = $false; $poweredOff = $false; $backSeconds = $null
        if ($measureResources) {
            $backing = Get-ScaleHostStorageInputs $VmId $records
        }
        # With -PowerOffDuringPreparation the converter is not ended in the
        # phase: the VM is turned off under it.
        $turnOff = [bool]($StopInPhase -and $PowerOffDuringPreparation)
        do {
            if (-not $StopInPhase -or $stopped) { Start-Sleep -Seconds 2 }
            if ($measureResources) {
                $hostSample = Get-ScaleHostStorageSample $Root $backing.backing_files $backing.volumes | ConvertTo-Json -Depth 4 -Compress
                try {
                    Add-FixtureLogLine $hostStorageSamples $hostSample
                } catch {
                    $script:KeepVolume = $true
                    throw "Recording host storage for $Root in $hostStorageSamples failed: $($_.Exception.GetBaseException().Message)"
                }
            }
            if ($script:cloudStopOnDownloads) {
                # The converter's line once its downloads before the freeze
                # are done: the provider is closed then, as a user closes it.
                $closed = Invoke-Command -Session $session -ArgumentList $Root, $script:cloudStopOnDownloads -ScriptBlock {
                    param($root, $stop)
                    if ((Test-Path "$root\stdout.log") -and (Select-String -LiteralPath "$root\stdout.log" -SimpleMatch -Pattern '"kind":"cloud-downloads-done-v1"' -Quiet)) {
                        Set-Content -LiteralPath $stop -Value 'stop'; $true
                    } else { $false } }
                if ($closed) { Say 'the converter''s downloads are done; the lab provider is stopped, so that the volume can be taken offline'; $script:cloudStopOnDownloads = $null }
            }
            $state = Invoke-Command -Session $session -ArgumentList $Root, ([bool]$HoldAt -and -not $held), $(if ($stopped) { '' } else { $StopInPhase }), $turnOff, $TakeMemoryMB, $TakeMemoryAt, $measureResources, $ReleaseTakenMemoryAfterSeconds, $working -ScriptBlock {
                param($root, $watchHold, $phase, $turnOff, $takeMB, $takeAt, $measureResources, $releaseSeconds, $workingRoot)
                function Stop-FixtureConverter {
                    $launch = Get-Content -LiteralPath "$root\native-process.json" -Raw -ErrorAction Stop | ConvertFrom-Json -ErrorAction Stop
                    $process = Get-Process -Id $launch.pid -ErrorAction Stop
                    if ($process.ProcessName -ne 'ntfs2refs' -or $process.Path -ine (Join-Path $root 'ntfs2refs.exe')) {
                        throw "Cannot bind process $($launch.pid) to the converter in $root for interruption"
                    }
                    Stop-Process -InputObject $process -Force -ErrorAction Stop
                }
                $ended = (Test-Path "$root\native-terminal.json") -or (Test-Path "$root\worker-error.txt")
                $atHold = $false; $inPhase = $false; $shown = ''; $taken = $null
                if ($takeMB -gt 0 -and -not $ended -and -not (Test-Path "$root\memory-taken.txt") -and (Test-Path "$root\stdout.log") -and
                    (Select-String -LiteralPath "$root\stdout.log" -SimpleMatch -Pattern "`"phase`":`"$takeAt`"" -Quiet)) {
                    # Another process takes the memory and writes to all of
                    # it, in pieces of 64 MiB, then holds it until the
                    # converter has ended (or two hours have passed).
                    $free = (Get-CimInstance Win32_OperatingSystem).FreePhysicalMemory * 1KB
                    $hog = "`$held = New-Object System.Collections.ArrayList; for (`$i = 0; `$i -lt $takeMB; `$i += 64) { `$b = New-Object byte[] (64MB); for (`$j = 0; `$j -lt `$b.Length; `$j += 4096) { `$b[`$j] = 1 }; [void]`$held.Add(`$b) }; " +
                        "Set-Content -LiteralPath '$root\memory-held.txt' -Value (Get-Date -Format o); `$until = (Get-Date).AddHours(2); " +
                        "while ((Get-Date) -lt `$until -and -not (Test-Path '$root\native-terminal.json') -and -not (Test-Path '$root\worker-error.txt')) { Start-Sleep -Seconds 2; for (`$k = 0; `$k -lt `$held.Count; `$k++) { `$held[`$k][0] = 2 } }"
                    if ($releaseSeconds -gt 0) {
                        $observedWorker = @(Get-Process -Name ntfs2refs -ErrorAction Stop | Where-Object Path -EQ (Join-Path $root 'ntfs2refs.exe'))
                        if ($observedWorker.Count -ne 1) { throw 'Could not bind the memory-return observation to one converter' }
                        $hog = $hog.Replace('AddHours(2)', "AddSeconds($releaseSeconds)")
                        $hog = "`$worker = Get-Process -Id $($observedWorker[0].Id) -ErrorAction Stop; `$null = `$worker.Handle; " + $hog
                        $hog += "; `$held.Clear(); `$b = `$null; [GC]::Collect(); [GC]::WaitForPendingFinalizers(); [GC]::Collect(); if ((Get-Date) -ge `$until -and !`$worker.HasExited) { Set-Content -LiteralPath '$root\memory-returned.txt' -Value ([datetime]::UtcNow.ToString('o')) }"
                    }
                    $process = Start-Process -FilePath powershell.exe -WindowStyle Hidden -PassThru -ArgumentList '-NoProfile', '-Command', $hog
                    Set-Content -LiteralPath "$root\memory-taken.txt" -Value "$($process.Id)"
                    $taken = [pscustomobject]@{ mib = $takeMB; at = $takeAt; free_before_bytes = $free; process = $process.Id }
                }
                if ($phase -and -not $ended) {
                    # Looked for ten times a second, so that the stop lands in the phase and not after it.
                    $until = (Get-Date).AddSeconds(2)
                    do {
                        if ((Test-Path "$root\stdout.log") -and (Select-String -LiteralPath "$root\stdout.log" -SimpleMatch -Pattern "`"phase`":`"$phase`"" -Quiet)) {
                            if ($turnOff) {
                                # What the user would still have: the output on their screen.
                                # (Read, not copied: the worker holds the log open for writing.
                                # The converter runs on until the VM is off.)
                                $shown = [string](Get-Content -LiteralPath "$root\stdout.log" -Raw -Encoding UTF8)
                                $inPhase = $true; break
                            }
                            Stop-FixtureConverter
                            $inPhase = $true; break
                        }
                        Start-Sleep -Milliseconds 100
                        $ended = (Test-Path "$root\native-terminal.json") -or (Test-Path "$root\worker-error.txt")
                    } until ($ended -or (Get-Date) -ge $until)
                }
                if ($watchHold -and -not $ended -and (Test-Path "$root\stdout.log")) {
                    $atHold = [bool](Select-String -LiteralPath "$root\stdout.log" -SimpleMatch -Pattern '"kind":"lab-hold-v1"' -Quiet)
                    # The lab ends a process; it cannot cut power to the storage.
                    if ($atHold) { Stop-FixtureConverter }
                }
                # A sample that cannot be taken is left out: the process may end, and
                # the working files come and go, between the look and the reading.
                $sample = { param($take) try { [long](& $take) } catch { 0L } }
                $running = @(Get-Process -Name ntfs2refs -ErrorAction SilentlyContinue)
                # Count this attempt's working files only.
                $workingBytes = & $sample { (Get-ChildItem -LiteralPath $workingRoot -Recurse -File -Force -ErrorAction SilentlyContinue | Measure-Object Length -Sum).Sum }
                $sampleLines = if ($measureResources -and $running.Count) {
                    $exe = Join-Path $root 'ntfs2refs.exe'
                    $processes = Get-CimInstance Win32_Process -Filter "Name = 'ntfs2refs.exe'" -ErrorAction SilentlyContinue |
                        Where-Object { $_.ExecutablePath -ieq $exe -and $null -ne $_.CreationDate }
                    if ($processes) {
                        $memory = Get-CimInstance Win32_PerfRawData_PerfOS_Memory -ErrorAction SilentlyContinue
                        $committedBytes = if ($memory) { $memory.CommittedBytes }
                        $commitLimitBytes = if ($memory) { $memory.CommitLimit }
                        $workDrive = [IO.DriveInfo]::new([IO.Path]::GetPathRoot($workingRoot))
                        $workVolumeFree = try { $workDrive.TotalFreeSpace } catch { $null }
                        $workVolumeCapacity = try { $workDrive.TotalSize } catch { $null }
                        $utc = [DateTime]::UtcNow.ToString('o')
                        foreach ($process in $processes) {
                            [ordered]@{ sampled_utc = $utc; executable = $exe; process_id = $process.ProcessId
                                started_utc = $process.CreationDate.ToUniversalTime().ToString('o')
                                handles = $process.HandleCount; working_set_bytes = $process.WorkingSetSize
                                private_bytes = $process.PrivatePageCount; process_read_bytes = $process.ReadTransferCount
                                process_write_bytes = $process.WriteTransferCount
                                # Running totals, as the converter's own counters
                                # read them: what a stretch of the run asked of Windows.
                                page_faults = $process.PageFaults
                                read_operations = $process.ReadOperationCount
                                write_operations = $process.WriteOperationCount
                                other_operations = $process.OtherOperationCount
                                guest_committed_bytes = $committedBytes
                                guest_commit_limit_bytes = $commitLimitBytes
                                guest_work_volume_free_bytes = $workVolumeFree
                                guest_work_volume_capacity_bytes = $workVolumeCapacity
                                working_storage_bytes = $workingBytes } | ConvertTo-Json -Compress
                        }
                    }
                }
                $returned = ''
                if ($releaseSeconds -gt 0 -and !$ended -and $running.Count -and (Test-Path -LiteralPath "$root\memory-returned.txt")) {
                    $returned = [IO.File]::ReadAllText("$root\memory-returned.txt").Trim()
                }
                [pscustomobject]@{ ended = $ended; at_hold = $atHold; in_phase = $inPhase; shown = $shown; taken = $taken; returned = $returned
                    resource_jsonl = $sampleLines -join [Environment]::NewLine
                    free_memory_bytes = & $sample { (Get-CimInstance Win32_OperatingSystem).FreePhysicalMemory * 1KB }
                    peak_working_set = & $sample { ($running | Measure-Object PeakWorkingSet64 -Maximum).Maximum }
                    private_bytes = & $sample { ($running | Measure-Object PrivateMemorySize64 -Maximum).Maximum }
                    working_bytes = $workingBytes }
            }
            foreach ($measure in 'peak_working_set', 'private_bytes', 'working_bytes') { if ($state.$measure -gt $usage[$measure]) { $usage[$measure] = $state.$measure } }
            if ($state.resource_jsonl) {
                try {
                    Add-FixtureLogLine $resourceSamples $state.resource_jsonl
                } catch {
                    throw "Recording process resources for $Root in $resourceSamples failed: $($_.Exception.GetBaseException().Message)"
                }
            }
            $usage.samples++
            if ($state.taken) {
                $verdict.memory_taken = $state.taken
                Say ("the converter reported the phase '{0}': another process takes {1} MiB of memory ({2:N0} MiB were free)" -f $state.taken.at, $state.taken.mib, ($state.taken.free_before_bytes / 1MB))
            }
            if ($ReleaseTakenMemoryAfterSeconds -gt 0 -and $verdict.Contains('memory_taken') -and
                ![string]::IsNullOrWhiteSpace([string]$state.returned) -and !$verdict.Contains('memory_returned_utc')) {
                $verdict.memory_returned_utc = ([datetimeoffset]::Parse([string]$state.returned)).UtcDateTime.ToString('o')
                $verdict.free_after_memory_return_bytes = $state.free_memory_bytes
                Say "the memory helper released its allocation while the converter was running"
            }
            if ($TakeMemoryMB -gt 0 -and $verdict.Contains('memory_taken') -and $state.free_memory_bytes -gt 0 -and
                (-not $verdict.Contains('least_free_memory_bytes') -or $state.free_memory_bytes -lt $verdict.least_free_memory_bytes)) { $verdict.least_free_memory_bytes = $state.free_memory_bytes }
            if ($state.at_hold) { $held = $true; Say "the converter reported its hold at '$HoldAt' and was ended" }
            if ($state.in_phase -and $turnOff) {
                $stopped = $true
                [IO.File]::WriteAllText((Join-Path $records 'stdout-before-vm-off.log'), "$($state.shown)", [Text.UTF8Encoding]::new($false))
                Say "the converter reported the phase '$StopInPhase'; turning the VM off"
                $clock = [Diagnostics.Stopwatch]::StartNew()
                try {
                    Stop-VM -VM (Get-VM -Id $VmId) -TurnOff -Force
                    $poweredOff = $true
                    Start-VM -VM (Get-VM -Id $VmId)
                } catch { $verdict.outcome = 'control-os-did-not-return-after-power-off'; throw "the VM could not be turned off and started again: $($_.Exception.Message)" }
                # Every session into the guest ended with it: the one the
                # attempt works through is made anew, and an administrator
                # run's worker session is gone.
                if ($script:worker) { Remove-PSSession $script:worker -ErrorAction SilentlyContinue; $script:worker = $null }
                $again = Wait-ControlOs 15
                if (-not $again) { $verdict.outcome = 'control-os-did-not-return-after-power-off'; throw 'the control OS did not start again after the VM was turned off' }
                Remove-PSSession $session -ErrorAction SilentlyContinue
                $script:session = $again
                $backSeconds = [Math]::Round($clock.Elapsed.TotalSeconds, 1)
                Say "the control OS has started again ($backSeconds s after the VM was turned off)"
                break
            } elseif ($state.in_phase) { $stopped = $true; Say "the converter reported the phase '$StopInPhase' and was ended" }
        } until ($state.ended -or (Get-Date) -gt $deadline)
        if (!$poweredOff -and !$state.ended) {
            $verdict.outcome = 'converter-timed-out'
            throw "The converter at $Root did not stop within $TimeoutMinutes minutes"
        }
        $observedExit = Invoke-Command -Session $session -ArgumentList $Root, $poweredOff -ErrorAction Stop -ScriptBlock {
            param($dir, $restarted)
            $receipt = [bool]$restarted
            if (!$restarted -and (Test-Path -LiteralPath "$dir\native-terminal.json")) {
                $end = Get-Content -LiteralPath "$dir\native-terminal.json" -Raw -ErrorAction Stop | ConvertFrom-Json -ErrorAction Stop
                $receipt = ($end.native_exit -is [int] -or $end.native_exit -is [long]) -and
                    (Test-Path -LiteralPath "$dir\native-process.json") -and !(Test-Path -LiteralPath "$dir\worker-error.txt")
            }
            $live = @(Get-CimInstance Win32_Process -Filter "Name = 'ntfs2refs.exe'" -ErrorAction Stop)
            [pscustomobject]@{ stopped = ($live.Count -eq 0); receipt = [bool]$receipt }
        }
        Confirm-FixtureWorkerExit $workerState $Root $observedExit
        [pscustomobject]@{ ended = [bool]$state.ended; held = $held; stopped = $stopped; powered_off = $poweredOff; back_seconds = $backSeconds }
    }
    # Waits until the control OS answers PowerShell Direct again after the VM
    # was turned off and started, and answers a new session into it (nothing
    # if it does not within the minutes given).
    function Wait-ControlOs([int]$Minutes) {
        $deadline = (Get-Date).AddMinutes($Minutes)
        while ((Get-Date) -lt $deadline) {
            $new = $null
            try {
                $new = New-PSSession -VMId $VmId -Credential $credential -ErrorAction Stop
                $null = Invoke-Command -Session $new -ScriptBlock { $env:COMPUTERNAME } -ErrorAction Stop
                return $new
            } catch { if ($new) { Remove-PSSession $new -ErrorAction SilentlyContinue }; Start-Sleep -Seconds 10 }
        }
        return $null
    }
    if ($VssProvider) {
        $provider = Invoke-Command -Session $session -ArgumentList $guestRoot, $VssProvider -ScriptBlock {
            param($root, $kind)
            if ($kind -eq 'silent') {
                $name = 'N2R Lab Silent Provider'
                $key = 'HKLM:\SYSTEM\CurrentControlSet\Services\VSS\Providers\{4e325253-494c-454e-5450-524f56494452}'
                # Noted first: whatever happens next, the attempt's end removes it.
                Set-Content -LiteralPath "$root\vss-provider.txt" -Value "key $key" -Encoding ASCII
                $null = New-Item -Path $key -Force; Set-Item -Path $key -Value $name
                Set-ItemProperty -Path $key -Name Type -Value 2 -Type DWord
                Set-ItemProperty -Path $key -Name Version -Value '1.0' -Type String
                Set-ItemProperty -Path $key -Name VersionId -Value '{4e325253-494c-454e-5450-524f56494453}' -Type String
                $null = New-Item -Path "$key\CLSID" -Force; Set-Item -Path "$key\CLSID" -Value '{4e325253-494c-454e-5450-524f56494454}'
            } else {
                $name = 'Microsoft iSCSI Target VSS Hardware Provider'
                if (-not (Get-Command Get-WindowsFeature -ErrorAction SilentlyContinue)) { throw "-VssProvider answering installs a Windows Server feature, and this is $((Get-CimInstance Win32_OperatingSystem).Caption)" }
                if ((Get-WindowsFeature -Name iSCSITarget-VSS-VDS).InstallState -ne 'Installed') {
                    $installed = Install-WindowsFeature -Name iSCSITarget-VSS-VDS
                    if (-not $installed.Success -or "$($installed.RestartNeeded)" -ne 'No') { throw "the feature iSCSITarget-VSS-VDS wants a restart before it can be used ($($installed.ExitCode)): restart the VM and run the case again" }
                }
            }
            # The shadow-copy service reads its providers when it starts.
            Stop-Service -Name VSS -Force -ErrorAction SilentlyContinue
            $listed = @(& vssadmin.exe list providers 2>&1 | Where-Object { "$_" -like "*'$name'*" }).Count
            [pscustomobject]@{ name = $name; listed = [bool]$listed }
        }
        $verdict.vss_provider = [ordered]@{ kind = $VssProvider; name = $provider.name }
        if (-not $provider.listed) { $verdict.outcome = 'provider-not-made'; throw "Windows does not list the shadow-copy provider '$($provider.name)'" }
        Say "shadow-copy provider for this attempt, one the converter does not know: '$($provider.name)' ($VssProvider)"
    }
    $arguments = @('--drive', 'V', '--scratch-directory', $working)
    if ($TargetFormat -ne 'default') { $arguments += @('--target-format', $TargetFormat) }
    if ($TargetClusterBytes) { $arguments += @('--target-cluster-bytes', "$TargetClusterBytes") }
    if ($InterruptAt) { $arguments += @('--lab-hold-at', $InterruptAt, '--acknowledge-lab-hold-never-completes') }
    if ($SampleStacks) { $arguments += @('--sample-stacks', "$guestRoot\stacks.txt") }
    if ($Diagnose) { $arguments += '--diagnose' }
    if ($Review) { $arguments += '--review' }
    if ($Verify) { $arguments += @('--verify', $Verify) }
    if ($CompareListing -or $Features -contains 'cloud' -or $Features -contains 'projfs') { $arguments += '--compare-listing' }
    if ($DropShortNames -and $RefuseShortNames) { throw '-DropShortNames and -RefuseShortNames ask for opposite things' }
    # Short names are dropped unless the run is asked to refuse them.
    $shortNamesDropped = -not $RefuseShortNames
    if ($DropShortNames) { $arguments += @('--short-names', 'drop') }
    if ($RefuseShortNames) { $arguments += @('--short-names', 'refuse') }
    # What --list says of the volume, as an elevated user sees it: whether a
    # conversion would take it, its serial number, and BitLocker.
    $listed = Invoke-Command -Session $session -ArgumentList $guestRoot -ScriptBlock {
        param($root)
        $text = @(& "$root\ntfs2refs.exe" --list 2>&1 | ForEach-Object { "$_" })
        [IO.File]::WriteAllLines("$root\list.txt", [string[]]$text, [Text.UTF8Encoding]::new($false))
        $row = [string]($text | Where-Object { $_ -match '\sV:\\' } | Select-Object -First 1)
        [pscustomobject]@{ exit = $LASTEXITCODE; row = $row.Trim(); serial = if ($row -match 'serial ([0-9A-F]{4}-[0-9A-F]{4})') { $Matches[1] } else { $null } }
    }
    try { Copy-Item -FromSession $session -LiteralPath "$guestRoot\list.txt" -Destination $records } catch { }
    $verdict.list = [ordered]@{ exit = $listed.exit; row = $listed.row; serial = $listed.serial }
    Say "--list: $($listed.row)"
    if ($FreshFile) {
        if (-not ($Check -or $CheckOnly)) { throw '-FreshFile is a file made just before a check: with -Check or -CheckOnly' }
        $fresh = Invoke-Command -Session $session -ArgumentList $guestRoot -ScriptBlock {
            param($root)
            [IO.File]::WriteAllText('V:\a file made a moment before the check.txt', 'fresh')
            $text = & "$root\lab-volume-manifest.exe" capture --root 'V:\' --output "$root\manifest-before.jsonl" 2>&1
            [pscustomobject]@{ exit = $LASTEXITCODE; text = ($text -join ' ') }
        }
        if ($fresh.exit -ne 0) { throw "listing the volume with its fresh file failed (exit $($fresh.exit)): $($fresh.text)" }
        Copy-Item -FromSession $session -LiteralPath "$guestRoot\manifest-before.jsonl" -Destination $records -Force
        $sourceListingSummary = $fresh.text
        $verdict.source.fresh_file = 'V:\a file made a moment before the check.txt'
        Say "a file was created on the volume a moment before the check; listing with it: $($fresh.text)"
    }
    if ($DeletedWhileOpen) {
        if (-not ($Check -or $CheckOnly)) { throw '-DeletedWhileOpen is a file held open during a check: with -Check or -CheckOnly' }
        $holding = Invoke-Command -Session $session -ArgumentList $guestRoot -ScriptBlock {
            param($root)
            # A process of its own holds the handle: it outlives this call and
            # ends when it is told to, or by itself after three minutes.
            $holder = @"
`$path = 'V:\deleted while a program has it open.bin'
[IO.File]::WriteAllBytes(`$path, (New-Object byte[] 8192))
`$handle = [IO.File]::Open(`$path, 'Open', 'Read', 'ReadWrite, Delete')
[IO.File]::Delete(`$path)
Set-Content -LiteralPath '$root\deleted-held.txt' -Value `$PID
`$until = (Get-Date).AddMinutes(3)
while (-not (Test-Path -LiteralPath '$root\deleted-release.txt') -and (Get-Date) -lt `$until) { Start-Sleep -Milliseconds 200 }
`$handle.Dispose()
"@
            Set-Content -LiteralPath "$root\deleted-holder.ps1" -Value $holder -Encoding UTF8
            $null = Start-Process -FilePath powershell.exe -WindowStyle Hidden -ArgumentList '-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', "$root\deleted-holder.ps1"
            foreach ($try in 1..100) { if (Test-Path -LiteralPath "$root\deleted-held.txt") { break }; Start-Sleep -Milliseconds 100 }
            $held = Test-Path -LiteralPath "$root\deleted-held.txt"
            $text = & "$root\lab-volume-manifest.exe" capture --root 'V:\' --output "$root\manifest-before.jsonl" 2>&1
            [pscustomobject]@{ held = $held; exit = $LASTEXITCODE; text = ($text -join ' '); named = (Test-Path -LiteralPath 'V:\deleted while a program has it open.bin') }
        }
        if (-not $holding.held -or $holding.named) { $verdict.outcome = 'deleted-file-not-held'; throw "no program holds a deleted file open on the volume (held: $($holding.held), still under its name: $($holding.named))" }
        if ($holding.exit -ne 0) { throw "listing the volume failed (exit $($holding.exit)): $($holding.text)" }
        Copy-Item -FromSession $session -LiteralPath "$guestRoot\manifest-before.jsonl" -Destination $records -Force
        $sourceListingSummary = $holding.text
        Say "a program holds a file open that it has deleted; listing without it: $($holding.text)"
    }
    # The checksum of the list of objects to make plain files, as the check prints it.
    $plainSha = ''
    $leaveOutSha = ''
    if ($Check -or $CheckOnly) {
        $checkArguments = @('--drive', 'V', '--scratch-directory', $working, '--check')
        if ($TargetFormat -ne 'default') { $checkArguments += @('--target-format', $TargetFormat) }
        if ($TargetClusterBytes) { $checkArguments += @('--target-cluster-bytes', "$TargetClusterBytes") }
        if ($DropShortNames) { $checkArguments += @('--short-names', 'drop') }
        if ($RefuseShortNames) { $checkArguments += @('--short-names', 'refuse') }
        $checkArguments += @(Get-MemoryLimitArguments $ConverterArgs)
        $checked = Invoke-Command -Session $session -ArgumentList $guestRoot, $checkArguments, ([bool]$WriteLoad), $working -ScriptBlock {
            param($root, $arguments, $load, $working)
            $writer = $null
            if ($load) {
                $writer = Start-Job -ScriptBlock {
                    $i = 0
                    while ($true) {
                        $i++
                        [IO.File]::WriteAllBytes("V:\load-$($i % 300).bin", (New-Object byte[] (4096 * (1 + $i % 60))))
                        if ($i % 5 -eq 0) { Remove-Item "V:\load-$(($i * 7) % 300).bin" -Force -ErrorAction SilentlyContinue }
                    }
                }
                Start-Sleep -Seconds 3
            }
            $clock = [Diagnostics.Stopwatch]::StartNew()
            $text = @(& "$root\ntfs2refs.exe" @arguments 2>&1 | ForEach-Object { "$_" })
            $exit = $LASTEXITCODE
            $seconds = [Math]::Round($clock.Elapsed.TotalSeconds, 1)
            if ($writer) { Stop-Job $writer; Remove-Job $writer -Force; Remove-Item 'V:\load-*.bin' -Force -ErrorAction SilentlyContinue }
            [IO.File]::WriteAllLines("$root\check.txt", [string[]]$text, [Text.UTF8Encoding]::new($false))
            $left = @(Get-ChildItem -LiteralPath $working -Directory -Filter 'check-*' -ErrorAction Stop).Count
            $partition = Get-Partition -DriveLetter V; $disk = Get-Disk -Number $partition.DiskNumber
            [pscustomobject]@{ exit = $exit; seconds = $seconds; text = $text; left = $left
                bytes = $partition.Size; offline = [bool]$disk.IsOffline; read_only = [bool]$disk.IsReadOnly; filesystem = (Get-Volume -DriveLetter V).FileSystem }
        }
        try { Copy-Item -FromSession $session -LiteralPath "$guestRoot\check.txt" -Destination $records } catch { }
        $checkRefusals = @($checked.text | Where-Object { $_ -match '^\s+\d+\.\s' -or $_ -match '^A conversion would refuse this volume: ' } | ForEach-Object { ($_ -replace '^\s+\d+\.\s+', '') -replace '^A conversion would refuse this volume: ', '' })
        $verdict.check = [ordered]@{ exit = $checked.exit; seconds = $checked.seconds; refusals = $checkRefusals
            takes = @($checked.text | Where-Object { $_ -match '^  \S' -and $_ -notmatch '^\s+\d+\.\s' })
            working_directories_left = $checked.left; write_load = [bool]$WriteLoad
            source_as_before = ($checked.bytes -eq $verdict.source.observed.partition_bytes -and -not $checked.offline -and -not $checked.read_only -and $checked.filesystem -eq 'NTFS') }
        Say "check: exit $($checked.exit) after $($checked.seconds) s; $($checkRefusals.Count) refusal(s)$(if ($checked.left) { "; $($checked.left) working director(ies) left behind" })"
        foreach ($refusal in $checkRefusals) { Say ("check refusal: " + $refusal.Substring(0, [Math]::Min(400, $refusal.Length))) }
        foreach ($line in $verdict.check.takes) { Say "check: $($line.Trim())" }
        if ($checked.exit -notin 0, 3, 5, 7) { $verdict.outcome = 'check-failed'; throw "the check ended with exit $($checked.exit): $(($checked.text | Select-Object -Last 3) -join ' / ')" }
        if ($markRoot -and $checked.exit -eq 0 -and !($checked.text -match 'The converter does not set the mark on the new volume')) {
            $verdict.outcome = 'check-failed'
            throw "--check omitted the case mark warning for the marked NTFS root on V:\ in $Name"
        }
        # Exit 7: nothing refused, and a list of objects to make plain files, with its checksum.
        $plainSha = [string]($checked.text | ForEach-Object { if ($_ -match '--accept-plain ([0-9a-f]{64})') { $Matches[1] } } | Select-Object -Last 1)
        if ($plainSha) { $verdict.check.plain_list_sha256 = $plainSha; Say "check: a list of objects to make plain files, sha256 $plainSha" }
        # The list of cloud placeholders that cannot be brought onto the volume, which a run may leave out.
        $leaveOutSha = [string]($checked.text | ForEach-Object { if ($_ -match '--leave-out-cloud ([0-9a-f]{64})') { $Matches[1] } } | Select-Object -Last 1)
        if ($leaveOutSha) { $verdict.check.leave_out_list_sha256 = $leaveOutSha; Say "check: cloud placeholders that may be left out, sha256 $leaveOutSha" }
        if ($checked.exit -eq 7 -and -not $plainSha) { $verdict.outcome = 'check-plain-without-checksum'; throw 'the check exited 7 and printed no list checksum' }
        if ($FreshFile) {
            # The check's count of short names against Windows' own: the
            # listing made a moment before it, which has the fresh file.
            # A refusal (--short-names refuse) or the note of a run that drops them.
            $counted = @($checked.text | ForEach-Object { if ("$_" -match '^(?:A conversion would refuse this volume: |\s+\d+\.\s+|Note: )?(\d+) file\(s\) and directories (?:on this volume )?have an 8\.3 short name') { [int]$Matches[1] } } | Select-Object -Unique)
            $listedShort = @(Get-Content -LiteralPath (Join-Path $records 'manifest-before.jsonl') -Encoding UTF8 | Where-Object { $_ -match '"short_name":"' }).Count
            if ($counted.Count -ne 1) { $verdict.outcome = 'fresh-file-not-countable'; throw '-FreshFile needs a volume whose check counts its short names (-Features shortnames)' }
            $verdict.check.short_names_counted = $counted[0]; $verdict.check.short_names_listed = $listedShort
            Say "check counted $($counted[0]) short name(s); Windows lists $listedShort"
            if ($counted[0] -ne $listedShort) { $verdict.outcome = 'check-missed-what-was-just-written'; throw "the check counted $($counted[0]) short names where Windows lists $($listedShort): it did not read what was written a moment before" }
        }
        if ($DeletedWhileOpen) {
            # The handle is closed now: a run could not lock the volume otherwise.
            $closed = Invoke-Command -Session $session -ArgumentList $guestRoot -ScriptBlock {
                param($root)
                $id = [int]"$(Get-Content -LiteralPath "$root\deleted-held.txt" -Raw)".Trim()
                Set-Content -LiteralPath "$root\deleted-release.txt" -Value 'release'
                foreach ($try in 1..100) { if (-not (Get-Process -Id $id -ErrorAction SilentlyContinue)) { break }; Start-Sleep -Milliseconds 100 }
                -not (Get-Process -Id $id -ErrorAction SilentlyContinue)
            }
            $said = [bool]($checked.text | Where-Object { $_ -match '^Note: 1 file\(s\) or directories were deleted while a program still had them open' } | Select-Object -First 1)
            $verdict.check.deleted_while_open = [ordered]@{ said = $said; refusals = $checkRefusals.Count; handle_closed = [bool]$closed }
            Say "the file deleted while open: the check said so: $said; it refused for $($checkRefusals.Count) reason(s); the handle is closed: $closed"
            if (-not $said -or $checkRefusals.Count) { $verdict.outcome = 'check-refused-a-file-deleted-while-open'; throw "the check $(if ($checkRefusals.Count) { "refused the volume: $($checkRefusals -join ' | ')" } else { 'did not say that a file was deleted while open' })" }
            if (-not $closed) { $verdict.outcome = 'deleted-file-still-held'; throw 'the program holding the deleted file did not end' }
        }
        if ($checked.left) { $verdict.outcome = 'check-left-working-files'; throw 'the check left a working directory behind' }
        if ($CheckOnly) {
            $after = Invoke-Command -Session $session -ArgumentList $guestRoot -ScriptBlock {
                param($root)
                $listed = & "$root\lab-volume-manifest.exe" capture --root 'V:\' --output "$root\manifest-after.jsonl" 2>&1
                if ($LASTEXITCODE -ne 0) { return [pscustomobject]@{ identical = $false; summary = "listing failed ($LASTEXITCODE): $($listed -join ' ')" } }
                $summary = & "$root\lab-volume-manifest.exe" compare --exact --before "$root\manifest-before.jsonl" --after "$root\manifest-after.jsonl" --report "$root\manifest-report.json" 2>&1
                [pscustomobject]@{ identical = ($LASTEXITCODE -eq 0); summary = ($summary -join ' ') }
            }
            foreach ($leaf in 'manifest-after.jsonl', 'manifest-report.json') { try { Copy-Item -FromSession $session -LiteralPath "$guestRoot\$leaf" -Destination $records } catch { } }
            $verdict.manifest = [ordered]@{ result = $(if ($after.identical) { 'identical' } else { 'differs' }); exact = $true; summary = $after.summary }
            Say "before/after comparison, exact: $($verdict.manifest.result): $($after.summary)"
            $verdict.outcome = if (-not $verdict.check.source_as_before -or (-not $WriteLoad -and -not $after.identical)) { 'check-changed-the-source' }
                elseif ($checked.exit -eq 0) { 'check-clean' }
                elseif ($checked.exit -eq 5) { 'check-inconclusive' }
                elseif ($checked.exit -eq 7) { 'check-plain-to-agree' }
                elseif ($ExpectRefusal -and ($checkRefusals -join "`n") -match $ExpectRefusal) { 'check-refused-as-expected' }
                else { 'check-found-refusals' }
            if ($VssProvider -eq 'answering') {
                # The provider is passed over, and the check says so by its name.
                $named = '^Note: A shadow-copy \(VSS\) provider .*' + [regex]::Escape("`"$($verdict.vss_provider.name)`"") + '.*full backup'
                $verdict.vss_provider.note_in_check = [bool]($checked.text | Where-Object { $_ -match $named } | Select-Object -First 1)
                Say "provider note: in the check's output $($verdict.vss_provider.note_in_check)"
                if ($verdict.outcome -eq 'check-clean' -and -not $verdict.vss_provider.note_in_check) { $verdict.outcome = 'check-clean-without-the-provider-note' }
            }
            if ($Siblings) { & $holdSiblings ([string]($checked.text | Where-Object { $_ -match '^This volume shares disk ' } | Select-Object -Last 1)) }
            return
        }
        if (-not $verdict.check.source_as_before) { $verdict.outcome = 'check-changed-the-source'; throw 'the check left the volume other than it found it' }
    }
    if ('bitlocker' -in $wanted -and $listed.row -notmatch 'encrypted with BitLocker') {
        $verdict.outcome = 'list-did-not-show-bitlocker'; throw "--list does not say that V: is encrypted with BitLocker: $($listed.row)"
    }
    if ($Unattended) {
        if (-not $listed.serial) { $verdict.outcome = 'list-did-not-show-serial'; throw "--list shows no serial number for V:: $($listed.row)" }
        $arguments += @('--yes', '--volume-serial', $(if ($WrongSerial) { '0000-0000' } else { $listed.serial }))
        if ($AcceptPlain) {
            if (-not $plainSha) { $verdict.outcome = 'accept-plain-without-a-list'; throw '-AcceptPlain -Unattended needs -Check, whose list checksum it passes, and the check printed none' }
            $arguments += @('--accept-plain', $plainSha)
        }
        if ($LeaveOutCloud) {
            if (-not $leaveOutSha) { $verdict.outcome = 'leave-out-without-a-list'; throw '-LeaveOutCloud needs -Check -AcceptPlain -Unattended, and the check printed no --leave-out-cloud checksum' }
            $arguments += @('--leave-out-cloud', $leaveOutSha)
        }
    }
    if ($lfs2 -or $ntfs30 -or $ntfs12Any) {
        # Made on the disk itself, as late as can be: the disk is taken
        # offline, which dismounts the volume cleanly (and keeps any file
        # system off it while its bytes are read and written), the restart
        # pages of $LogFile are read (lfs2), every in-use MFT record is
        # rewritten into the NTFS 3.0 header form (ntfs30-headers) and
        # $Volume's version is written as 3.0 (ntfs30), and the disk is
        # brought back. The volume is then listed again: the listing before
        # the run is of the volume as the run gets it.
        try {
            $rawJson = Invoke-Command -Session $session -ArgumentList $guestRoot, $sourceDisk, $sourceOffset, $lfs2, $ntfs30, $unlock, $ntfs30Headers, $Ntfs30HeaderLayout, $Ntfs30HeaderFrom, $ntfs12, $ntfs12Version, ([bool]$Ntfs12Chkdsk) -ScriptBlock {
                param($root, $number, $offset, $lfs2, $ntfs30, $unlock, $ntfs30Headers, $layout, $fromRecord, $ntfs12, $ntfs12Version, $chkdsk)
                $tool = [scriptblock]::Create((Get-Content -LiteralPath "$root\rawntfs.ps1" -Raw))
                $last = { param($lines) (@($lines) | Select-Object -Last 1) | ConvertFrom-Json }
                $result = [ordered]@{}
                $offlineAt = Get-Date
                Set-Disk -Number $number -IsOffline $true
                try {
                    $disk = Get-Disk -Number $number
                    if (-not $disk.IsOffline) { throw "disk $number did not go offline" }
                    # (An error here is kept and the disk still brought back, so what was done is not lost.)
                    try {
                        if ($lfs2) { $result.lfs2 = & $last (& $tool -DiskNumber $number -PartitionOffset $offset -Action read-log) }
                        if ($ntfs30Headers) { $result.ntfs30 = & $last (& $tool -DiskNumber $number -PartitionOffset $offset -Action set-headers-30 -Layout $layout -FromRecord $fromRecord) }
                        elseif ($ntfs30) { $result.ntfs30 = & $last (& $tool -DiskNumber $number -PartitionOffset $offset -Action set-version -Major 3 -Minor 0) }
                        if ($ntfs12) {
                            $partitionBytes = (Get-Partition -DiskNumber $number | Where-Object Offset -EQ $offset).Size
                            $result.ntfs12 = & $last (& $tool -DiskNumber $number -PartitionOffset $offset -Action write-image -Image "$root\ntfs12.img" -PartitionBytes $partitionBytes)
                            # As it was written: every record in the 1.2 header form, $Volume 1.2.
                            $result.ntfs12_as_written = [ordered]@{ version = (& $last (& $tool -DiskNumber $number -PartitionOffset $offset -Action read-version)); headers = (& $last (& $tool -DiskNumber $number -PartitionOffset $offset -Action read-headers)) }
                        } elseif ($ntfs12Version) { $result.ntfs12 = & $last (& $tool -DiskNumber $number -PartitionOffset $offset -Action set-version -Major 1 -Minor 2) }
                    } catch { $result.made_error = "$($_.Exception.Message)" }
                } finally { Set-Disk -Number $number -IsOffline $false }
                $onlineAt = Get-Date
                $result.online_at = $onlineAt.ToString('o')
                $until = $onlineAt.AddSeconds(60)
                while (-not (Test-Path -LiteralPath 'V:\') -and (Get-Date) -lt $until) { Start-Sleep -Milliseconds 500 }
                try { & ([scriptblock]::Create($unlock)) } catch { }
                $result.v_back = [bool](Test-Path -LiteralPath 'V:\')
                $result.seconds_to_come_back = [Math]::Round(((Get-Date) - $onlineAt).TotalSeconds, 1)
                if ($result.v_back) {
                    $text = & "$root\lab-volume-manifest.exe" capture --root 'V:\' --output "$root\manifest-before.jsonl" 2>&1
                    $result.listed_exit = $LASTEXITCODE; $result.listed = ($text -join ' ')
                    # Windows goes on writing to an NTFS 1.2 volume it has just
                    # mounted ($Extend, $RmMetadata, the TxF log): the listing
                    # the run is held to is taken once two listings five
                    # seconds apart agree, for up to two minutes; then what
                    # Windows says of the volume is read.
                    $settle = {
                        $text = & "$root\lab-volume-manifest.exe" capture --root 'V:\' --output "$root\manifest-before.jsonl" 2>&1
                        $result.listed_exit = $LASTEXITCODE; $result.listed = ($text -join ' ')
                        $settleUntil = (Get-Date).AddSeconds(120)
                        $previous = (Get-FileHash -LiteralPath "$root\manifest-before.jsonl").Hash
                        $result.listings_taken = 1; $result.settled = $false
                        while ($result.listed_exit -eq 0 -and (Get-Date) -lt $settleUntil) {
                            Start-Sleep -Seconds 5
                            $text = & "$root\lab-volume-manifest.exe" capture --root 'V:\' --output "$root\manifest-before.jsonl" 2>&1
                            $result.listed_exit = $LASTEXITCODE; $result.listed = ($text -join ' ')
                            $result.listings_taken++
                            $now = (Get-FileHash -LiteralPath "$root\manifest-before.jsonl").Hash
                            if ($now -eq $previous) { $result.settled = $true; break }
                            $previous = $now
                        }
                        # What Windows says of the volume once it has settled.
                        $mounted = Get-Volume -DriveLetter V -ErrorAction SilentlyContinue
                        $result.health = if ($mounted) { "$($mounted.HealthStatus)" } else { $null }
                        $result.operational = if ($mounted) { "$(@($mounted.OperationalStatus) -join ',')" } else { $null }
                        $result.dirty_query = (& fsutil dirty query V: 2>&1) -join ' '
                        $result.dirty = $result.dirty_query -match 'is Dirty'
                    }
                    if ($ntfs12 -or $ntfs12Version) {
                        . $settle
                        if ($chkdsk -and ($result.dirty -or $result.health -ne 'Healthy')) {
                            # As a user would: chkdsk /f, the volume dismounted for it
                            # (/x), nothing scheduled. What it repaired is in its output.
                            $result.before_chkdsk = [ordered]@{ health = $result.health; operational = $result.operational; dirty_query = $result.dirty_query
                                settled = $result.settled; listings_taken = $result.listings_taken
                                version = $(try { & $last (& $tool -DiskNumber $number -PartitionOffset $offset -Action read-version) } catch { "unread: $($_.Exception.Message)" }) }
                            $chkdskStarted = Get-Date
                            $result.chkdsk_output = (& chkdsk.exe V: /f /x 2>&1 | Out-String)
                            $result.chkdsk_exit = $LASTEXITCODE
                            $result.chkdsk_seconds = [Math]::Round(((Get-Date) - $chkdskStarted).TotalSeconds, 1)
                            $until = (Get-Date).AddSeconds(60)
                            while (-not (Test-Path -LiteralPath 'V:\') -and (Get-Date) -lt $until) { Start-Sleep -Milliseconds 500 }
                            $result.v_back_after_chkdsk = [bool](Test-Path -LiteralPath 'V:\')
                            if ($result.v_back_after_chkdsk) { . $settle } else { $result.listed_exit = -1; $result.listed = 'V: did not come back after chkdsk' }
                        }
                    }
                }
                # What the disk says when the run starts, read raw (whether or
                # not Windows mounted the volume): Windows has had it for as
                # long as the listing took.
                if (($ntfs30 -or $ntfs12 -or $ntfs12Version) -and -not $result.Contains('made_error')) {
                    try { $result.version_when_the_run_starts = & $last (& $tool -DiskNumber $number -PartitionOffset $offset -Action read-version) } catch { $result.version_read_error = "$($_.Exception.Message)" }
                    # Every in-use record read again, each one rewritten held to
                    # the 3.0 form, and the headers of a few of them kept.
                    if ($ntfs30Headers) {
                        try { $result.headers_when_the_run_starts = & $last (& $tool -DiskNumber $number -PartitionOffset $offset -Action read-headers -Records ([long[]]@($result.ntfs30.rewritten_records))) } catch { $result.headers_read_error = "$($_.Exception.Message)" }
                    }
                    # Whether Windows rewrote the 1.2 volume's records when it mounted it,
                    # and (ntfs12-version) the records of a volume Windows made, whole,
                    # to set beside the synthetic volume's.
                    if ($ntfs12 -or $ntfs12Version) {
                        # (Record 9 whole too: $Quota as written, $Secure once chkdsk has made one.)
                        try { $result.headers_when_the_run_starts = & $last (& $tool -DiskNumber $number -PartitionOffset $offset -Action read-headers -Records ([long[]]@(9))) } catch { $result.headers_read_error = "$($_.Exception.Message)" }
                        # The $UpCase table and $Secure's $SDS as the disk holds them, as
                        # files, to set beside a volume Windows made (upcase.bin, sds.bin).
                        $result.dumped = [ordered]@{}
                        foreach ($dump in @(@(10, '', 'upcase.bin'), @(9, '$SDS', 'sds.bin'))) {
                            try { $result.dumped[$dump[2]] = & $last (& $tool -DiskNumber $number -PartitionOffset $offset -Action dump-stream -Records ([long[]]@($dump[0])) -StreamName $dump[1] -Output "$root\$($dump[2])") }
                            catch { $result.dumped[$dump[2]] = "not dumped: $($_.Exception.Message)" }
                        }
                    }
                }
                # What Windows made of the volume: its partition and volume,
                # NTFS's own account of it where it mounted, and the System
                # log's entries since the disk was taken offline.
                if ($ntfs30Headers -or $ntfs12 -or $ntfs12Version -or -not $result.v_back -or $result.Contains('made_error')) {
                    $d = [ordered]@{ offline_at = $offlineAt.ToString('o'); online_at = $onlineAt.ToString('o') }
                    $d.disk = Get-Disk -Number $number | ForEach-Object { [ordered]@{ is_offline = $_.IsOffline; is_read_only = $_.IsReadOnly; operational = "$($_.OperationalStatus)"; health = "$($_.HealthStatus)" } }
                    $d.partitions = @(Get-Partition -DiskNumber $number -ErrorAction SilentlyContinue | ForEach-Object {
                            [ordered]@{ number = $_.PartitionNumber; offset = $_.Offset; size = $_.Size; letter = "$($_.DriveLetter)"; type = "$($_.Type)"; access_paths = @($_.AccessPaths) } })
                    $volume = Get-Partition -DiskNumber $number -ErrorAction SilentlyContinue | Where-Object Offset -EQ $offset | Get-Volume -ErrorAction SilentlyContinue
                    $d.volume = if ($volume) { [ordered]@{ file_system = "$($volume.FileSystemType)"; file_system_name = "$($volume.FileSystem)"; label = "$($volume.FileSystemLabel)"; letter = "$($volume.DriveLetter)"
                            health = "$($volume.HealthStatus)"; operational = "$(@($volume.OperationalStatus) -join ',')"; size = $volume.Size; remaining = $volume.SizeRemaining; path = "$($volume.Path)" } } else { $null }
                    $target = if (Test-Path -LiteralPath 'V:\') { 'V:' } elseif ($volume -and $volume.Path) { "$($volume.Path)" } else { $null }
                    $d.fsutil_target = $target
                    if ($target) {
                        $d.fsutil_ntfsinfo = (& fsutil fsinfo ntfsinfo $target 2>&1) -join "`n"
                        $d.fsutil_dirty = (& fsutil dirty query $target 2>&1) -join "`n"
                    }
                    $events = { param($log) @(Get-WinEvent -FilterHashtable @{ LogName = $log; StartTime = $offlineAt } -ErrorAction SilentlyContinue |
                                Where-Object { $_.ProviderName -match 'Ntfs|Chkdsk|partmgr|volmgr|mountmgr|disk|VDS|volsnap' -or $_.Id -in 55, 98, 130, 137 } |
                                Select-Object -First 200 | ForEach-Object { [ordered]@{ time = $_.TimeCreated.ToString('o'); log = $log; provider = $_.ProviderName; id = $_.Id; level = "$($_.LevelDisplayName)"; message = "$($_.Message)" } }) }
                    $d.events = @(& $events 'System') + @(& $events 'Microsoft-Windows-Ntfs/Operational')
                    # Raw headers of the records NTFS reads to mount it, if read-headers was not reached.
                    if (-not $result.Contains('headers_when_the_run_starts') -and $ntfs30Headers -and -not $result.Contains('made_error')) {
                        try { $d.headers = & $last (& $tool -DiskNumber $number -PartitionOffset $offset -Action read-headers -Records ([long[]]@($result.ntfs30.rewritten_records))) } catch { $d.headers_error = "$($_.Exception.Message)" }
                    }
                    $d.v_back_after_diagnostics = [bool](Test-Path -LiteralPath 'V:\')
                    $result.diagnostics = $d
                }
                [pscustomobject]$result | ConvertTo-Json -Depth 10 -Compress
            }
        } catch { $verdict.outcome = 'feature-not-made'; throw "lfs2 or ntfs30 could not be made on the disk: $($_.Exception.Message)" }
        $onDisk = ($rawJson | Select-Object -Last 1) | ConvertFrom-Json
        # The guest sets only what applied; under strict mode a field it left
        # out would throw when read, so each is present, null when absent.
        foreach ($field in 'ntfs30', 'ntfs12', 'ntfs12_as_written', 'settled', 'listings_taken', 'health', 'operational', 'dirty', 'dirty_query', 'before_chkdsk', 'chkdsk_output', 'chkdsk_exit', 'chkdsk_seconds', 'v_back_after_chkdsk', 'lfs2', 'version_when_the_run_starts', 'headers_when_the_run_starts', 'diagnostics', 'made_error', 'v_back', 'listed_exit', 'listed') {
            if (-not $onDisk.PSObject.Properties[$field]) { $onDisk | Add-Member -NotePropertyName $field -NotePropertyValue $null }
        }
        # Kept before anything is decided: what was written, what the disk
        # said once Windows had it back, and what Windows made of it.
        $patch = $null
        if ($ntfs30 -and $onDisk.ntfs30) {
            $patch = $onDisk.ntfs30
            $patch | Add-Member -NotePropertyName version_when_the_run_starts -NotePropertyValue $onDisk.version_when_the_run_starts
            if ($ntfs30Headers) { $patch | Add-Member -NotePropertyName headers_when_the_run_starts -NotePropertyValue $onDisk.headers_when_the_run_starts }
            [IO.File]::WriteAllText((Join-Path $records 'ntfs30.json'), ($patch | ConvertTo-Json -Depth 10), [Text.UTF8Encoding]::new($false))
        }
        if ($ntfs12Any -and $onDisk.PSObject.Properties['dumped'] -and $onDisk.dumped) {
            foreach ($leaf in 'upcase.bin', 'sds.bin') {
                if ($onDisk.dumped.$leaf -isnot [string]) { Copy-Item -FromSession $session -LiteralPath "$guestRoot\$leaf" -Destination $records -Force }
            }
        }
        if ($ntfs12Any -and $onDisk.ntfs12) {
            $made = [ordered]@{ written = $onDisk.ntfs12; as_written = $onDisk.ntfs12_as_written; dumped = $(if ($onDisk.PSObject.Properties['dumped']) { $onDisk.dumped }); version_when_the_run_starts = $onDisk.version_when_the_run_starts; headers_when_the_run_starts = $onDisk.headers_when_the_run_starts }
            [IO.File]::WriteAllText((Join-Path $records 'ntfs12.json'), ($made | ConvertTo-Json -Depth 10), [Text.UTF8Encoding]::new($false))
        }
        if ($onDisk.diagnostics) {
            [IO.File]::WriteAllText((Join-Path $records 'raw-feature-diagnostics.json'), ($onDisk.diagnostics | ConvertTo-Json -Depth 10), [Text.UTF8Encoding]::new($false))
            $diag = $onDisk.diagnostics
            $ntfsEvents = @($diag.events | Where-Object { $_.provider -match 'Ntfs' -or $_.id -in 55, 98, 130, 137 })
            Say "after the disk came back: volume $(if ($diag.volume) { "file system '$($diag.volume.file_system)', letter '$($diag.volume.letter)', health $($diag.volume.health), $($diag.volume.operational)" } else { 'NOT FOUND' }); NTFS events $(if ($ntfsEvents.Count) { @($ntfsEvents | ForEach-Object { "$($_.id)" } | Select-Object -Unique) -join ', ' } else { 'none' }) (raw-feature-diagnostics.json)"
        }
        if ($onDisk.made_error) { $verdict.outcome = 'feature-not-made'; throw "lfs2 or ntfs30 could not be made on the disk: $($onDisk.made_error)" }
        if (-not $onDisk.v_back) {
            if ($ntfs30Headers) {
                # The rewrite was made and read back; Windows would not mount what it made.
                $verdict.outcome = 'ntfs30-headers-volume-not-mounted'
                $verdict.ntfs30 = [ordered]@{ layout = $patch.layout; from_record = $patch.from_record; rewritten = $patch.rewritten_count; mirror_rewritten = @($patch.mirror_rewritten).Count
                    file_system_after = $onDisk.diagnostics.volume.file_system; letter_after = $onDisk.diagnostics.volume.letter
                    ntfs_events = @($onDisk.diagnostics.events | Where-Object { $_.provider -match 'Ntfs' -or $_.id -in 55, 98, 130, 137 } | ForEach-Object { "$($_.id)" } | Select-Object -Unique) }
                throw "V: did not come back within 60 s after $($patch.rewritten_count) MFT records ($($patch.layout) layout, from record $($patch.from_record)) were rewritten into the NTFS 3.0 header form; records: ntfs30.json and raw-feature-diagnostics.json"
            }
            if ($ntfs12Any) {
                # What was written was read back; Windows would not mount it (or not within the minute).
                $verdict.outcome = 'ntfs12-volume-not-mounted'
                $verdict.ntfs12 = [ordered]@{ made = $(if ($ntfs12) { 'NTFS 1.2 volume image' } else { '$Volume stating 1.2 on the volume Windows formatted' })
                    version_on_disk = $(if ($onDisk.version_when_the_run_starts) { $onDisk.version_when_the_run_starts.mft.version })
                    file_system_after = $(if ($onDisk.diagnostics -and $onDisk.diagnostics.volume) { $onDisk.diagnostics.volume.file_system }); letter_after = $(if ($onDisk.diagnostics -and $onDisk.diagnostics.volume) { $onDisk.diagnostics.volume.letter })
                    ntfs_events = @($onDisk.diagnostics.events | Where-Object { $_.provider -match 'Ntfs' -or $_.id -in 55, 98, 130, 137 } | ForEach-Object { "$($_.id)" } | Select-Object -Unique) }
                throw "V: did not come back within 60 s after $($verdict.ntfs12.made) was written; records: ntfs12.json and raw-feature-diagnostics.json"
            }
            $verdict.outcome = 'feature-not-made'; throw 'V: did not come back after its disk was taken offline for lfs2 or ntfs30'
        }
        if ($onDisk.before_chkdsk) {
            # chkdsk ran on the fixture: its whole output, and what it left.
            [IO.File]::WriteAllText((Join-Path $records 'chkdsk.txt'), "$($onDisk.chkdsk_output)", [Text.UTF8Encoding]::new($false))
            Say "ntfs12: Windows left the volume $(if ($onDisk.before_chkdsk.dirty_query -match 'is Dirty') { 'dirty' } else { 'unhealthy' }) (health $($onDisk.before_chkdsk.health), $($onDisk.before_chkdsk.operational)); chkdsk V: /f /x exited $($onDisk.chkdsk_exit) after $($onDisk.chkdsk_seconds) s (chkdsk.txt)$(if ($onDisk.v_back_after_chkdsk) { "; afterwards health $($onDisk.health) ($($onDisk.operational)), $($onDisk.dirty_query)" } else { '; V: did NOT come back' })"
            if (-not $onDisk.v_back_after_chkdsk) {
                $verdict.outcome = 'ntfs12-volume-not-mounted-after-chkdsk'
                throw "V: did not come back within 60 s after chkdsk V: /f /x; records: chkdsk.txt, ntfs12.json"
            }
        }
        if ($onDisk.listed_exit -ne 0) { throw "listing the volume again after lfs2 or ntfs30 failed (exit $($onDisk.listed_exit)): $($onDisk.listed)" }
        Copy-Item -FromSession $session -LiteralPath "$guestRoot\manifest-before.jsonl" -Destination $records -Force
        $sourceListingSummary = $onDisk.listed
        Say "listing again, of the volume as the run gets it: $($onDisk.listed)"
        if ($ntfs12Any) {
            # Windows mounted it: in what version, and with which header forms.
            $startsAt = $onDisk.version_when_the_run_starts
            $verdict.ntfs12 = [ordered]@{ made = $(if ($ntfs12) { 'NTFS 1.2 volume image' } else { '$Volume stating 1.2 on the volume Windows formatted' })
                mounted = $true; seconds_to_come_back = $onDisk.seconds_to_come_back
                version_when_the_run_starts = $(if ($startsAt) { [ordered]@{ mft = $startsAt.mft.version; mirror = $startsAt.mirror.version } })
                file_system = $(if ($onDisk.diagnostics -and $onDisk.diagnostics.volume) { $onDisk.diagnostics.volume.file_system })
                in_use_by_array_offset = $(if ($onDisk.headers_when_the_run_starts) { $onDisk.headers_when_the_run_starts.in_use_by_array_offset } else { $null })
                ntfs_events = @($onDisk.diagnostics.events | Where-Object { $_.provider -match 'Ntfs' -or $_.id -in 55, 98, 130, 137 } | ForEach-Object { "$($_.id)" } | Select-Object -Unique) }
            $verdict.ntfs12.settled = $onDisk.settled; $verdict.ntfs12.listings_taken = $onDisk.listings_taken
            $verdict.ntfs12.health = $onDisk.health; $verdict.ntfs12.operational = $onDisk.operational; $verdict.ntfs12.dirty = $onDisk.dirty
            if ($onDisk.before_chkdsk) {
                # Before chkdsk, and what chkdsk did; the version after it is version_when_the_run_starts.
                $verdict.ntfs12.before_chkdsk = [ordered]@{ health = $onDisk.before_chkdsk.health; operational = $onDisk.before_chkdsk.operational
                    dirty = [bool]($onDisk.before_chkdsk.dirty_query -match 'is Dirty')
                    version = $(if ($onDisk.before_chkdsk.version -is [string]) { $onDisk.before_chkdsk.version } else { $onDisk.before_chkdsk.version.mft.version }) }
                $verdict.ntfs12.chkdsk = [ordered]@{ exit = $onDisk.chkdsk_exit; seconds = $onDisk.chkdsk_seconds; output = 'chkdsk.txt'
                    version_after = $(if ($startsAt) { $startsAt.mft.version } else { $null }) }
            }
            Say "ntfs12: Windows mounted the volume ($($verdict.ntfs12.made)); `$Volume reads $(if ($startsAt) { "NTFS $($startsAt.mft.version) when the run starts (mirror $($startsAt.mirror.version))" } else { 'unread' })$(if ($ntfs12) { "; in-use records by update sequence array offset: $(($verdict.ntfs12.in_use_by_array_offset | ConvertTo-Json -Compress))" }); listing $(if ($onDisk.settled) { 'settled' } else { 'NOT settled' }) after $($onDisk.listings_taken) listing(s); health $($onDisk.health) ($($onDisk.operational)), $($onDisk.dirty_query)"
            # A volume Windows leaves dirty or unhealthy, or still changing, is
            # the fixture's failure, not the converter's: the run is not made.
            if ($onDisk.dirty -or ($onDisk.health -and $onDisk.health -ne 'Healthy')) {
                $verdict.outcome = 'ntfs12-fixture-unhealthy-after-mount'
                throw "Windows left the NTFS 1.2 volume $(if ($onDisk.dirty) { 'dirty' } else { 'unhealthy' }) $(if ($onDisk.before_chkdsk) { 'even after chkdsk V: /f' } else { 'when it mounted it' }) (health $($onDisk.health), $($onDisk.operational)): the fixture, not the converter, is at fault$(if (-not $Ntfs12Chkdsk) { ' (-Ntfs12Chkdsk has chkdsk repair it and say what it repaired)' }); records: ntfs12.json and raw-feature-diagnostics.json$(if ($onDisk.before_chkdsk) { ', chkdsk.txt' })"
            }
            if (-not $onDisk.settled) {
                $verdict.outcome = 'ntfs12-volume-did-not-settle'
                throw "the NTFS 1.2 volume's listing kept changing for two minutes after Windows mounted it ($($onDisk.listings_taken) listings): there is no listing to hold the run to"
            }
        }
        if ($lfs2) {
            $log = $onDisk.lfs2
            [IO.File]::WriteAllText((Join-Path $records 'lfs2.json'), ($log | ConvertTo-Json -Depth 8), [Text.UTF8Encoding]::new($false))
            $verdict.lfs2.at_dismount = [ordered]@{ lfs_version = $log.lfs_version; clean_dismount = $log.clean_dismount
                system_page_bytes = $log.pages[0].system_page_bytes; log_page_bytes = $log.pages[0].log_page_bytes; flags = @($log.pages | ForEach-Object { $_.flags }) }
            Say "lfs2: after a clean dismount the `$LogFile restart pages are LFS $($log.lfs_version), $($log.pages[0].system_page_bytes)-byte pages, flags $(@($log.pages | ForEach-Object { '0x{0:x}' -f $_.flags }) -join ' and ')$(if ($log.clean_dismount) { ', clean' } else { ', NOT marked clean' })"
            if ($log.lfs_version -ne '2.0' -or -not $log.clean_dismount) {
                $verdict.outcome = 'lfs2-not-produced'
                throw "could not produce LFS 2.0: after a clean dismount with NtfsDisableLfsDowngrade=1 (set before the volume was made$(if ($lfs2Restarted) { ', and the control OS restarted since' })) the restart pages read LFS $($log.lfs_version)$(if (-not $log.clean_dismount) { ', not marked clean' })$(if (-not $lfs2Restarted) { '. NTFS may read the value only when it starts: run again with -RestartForLfs2' })"
            }
        }
        if ($ntfs30) {
            $startsAt = $onDisk.version_when_the_run_starts
            $verdict.ntfs30 = [ordered]@{ version_before = $patch.mft.version_before; mft = $patch.mft.version_after; mirror = $patch.mirror.version_after
                mirror_matched_before = $patch.mirror_matched_before; when_the_run_starts = [ordered]@{ mft = $startsAt.mft.version; mirror = $startsAt.mirror.version } }
            Say "ntfs30: `$Volume written as NTFS $($patch.mft.version_after) (was $($patch.mft.version_before); mirror $($patch.mirror.version_before) -> $($patch.mirror.version_after)); once V: was mounted again and listed it reads $($startsAt.mft.version) (mirror $($startsAt.mirror.version))"
            if ($startsAt.mft.version -ne '3.0') {
                $verdict.outcome = 'ntfs30-upgraded-by-windows-before-the-run'
                throw "Windows wrote NTFS $($startsAt.mft.version) to `$Volume when it mounted the volume again after the patch, before the run started: the run cannot be shown an NTFS 3.0 volume this way"
            }
            if ($ntfs30Headers) {
                $headers = $onDisk.headers_when_the_run_starts
                $toCurrent = @($headers.rewritten_now_3_1_form); $toOther = @($headers.rewritten_now_other_form); $gone = @($headers.rewritten_no_longer_in_use)
                $verdict.ntfs30.headers = [ordered]@{ layout = $patch.layout; from_record = $patch.from_record; records = $patch.headers.records; in_use = $patch.headers.in_use; rewritten = $patch.rewritten_count
                    already_3_0_form = $patch.headers.already_3_0_form; mirror_rewritten = @($patch.mirror_rewritten).Count; mirror_left_as_templates = @($patch.mirror_left_as_templates).Count
                    mft_runs = [int](@($patch.mft_runs).Count / 3)
                    when_the_run_starts = [ordered]@{ in_use_by_array_offset = $headers.in_use_by_array_offset; in_use_in_3_1_form = @($headers.in_use_in_3_1_form).Count
                        rewritten_now_3_1_form = $toCurrent; rewritten_now_other_form = $toOther; rewritten_no_longer_in_use = $gone.Count; mirror = $headers.mirror } }
                Say "ntfs30-headers: $($patch.rewritten_count) of $($patch.headers.in_use) in-use MFT records (in $($verdict.ntfs30.headers.mft_runs) run(s)) and $(@($patch.mirror_rewritten).Count) `$MFTMirr record(s) rewritten into the NTFS 3.0 header form; once V: was mounted again and listed, $($toCurrent.Count) of them read the 3.1 form again and $(@($headers.in_use_in_3_1_form).Count) in-use record(s) in all are in it"
                if ($toCurrent.Count -or $toOther.Count) {
                    $verdict.outcome = 'ntfs30-headers-rewritten-by-windows-before-the-run'
                    throw "Windows rewrote MFT record(s) $(@($toCurrent + $toOther | Select-Object -First 20) -join ', ')$(if ($toCurrent.Count + $toOther.Count -gt 20) { ', ...' }) out of the NTFS 3.0 header form when it mounted the volume again, before the run started: the run would not be shown the 3.0 form there"
                }
            }
        }
    }
    $arguments += $ConverterArgs
    $verdict.converter_arguments = $arguments
    $task = "N2R-DataLab-$Name"
    if ($measureResources) {
        $conversionExecutable = [IO.Path]::Combine($guestRoot, 'ntfs2refs.exe')
        $summary = ConvertFrom-Json -InputObject $sourceListingSummary -ErrorAction Stop
        $integerFields = @($summary.objects, $summary.bytes, $summary.unreadable)
        if (@($integerFields | Where-Object { ($_ -isnot [int] -and $_ -isnot [long]) -or $_ -lt 0 }).Count -or
            ($manyFiles -and $summary.objects -lt $FileCount) -or $summary.unreadable -gt $summary.objects) {
            throw "The source listing for $Name has invalid counts: $sourceListingSummary"
        }
        $verdict.source.listing_before = [ordered]@{
            objects = $summary.objects; logical_bytes = $summary.bytes
            unreadable_objects = $summary.unreadable; capture_seconds = $summary.seconds
        }
        $verdict.resource_samples = 'worker-resources.jsonl'
        $resourceSamples = Join-Path $records $verdict.resource_samples
        [IO.File]::WriteAllText($resourceSamples, '', [Text.UTF8Encoding]::new($false))
        $verdict.host_storage_samples = 'host-storage.jsonl'
        $hostStorageSamples = Join-Path $records $verdict.host_storage_samples
    }
    # Without -AcceptPlain, a run with objects to make plain (the check printed
    # their list) is asked about them and declines: it has to stop there.
    $declinePlain = -not $Unattended -and -not $AcceptPlain -and [bool]$plainSha
    if ($Features -contains 'cloud') {
        # The lab provider has to serve the converter's own logon session: a
        # Cloud Files provider connected in one (the feature step's remoting
        # session) does not serve a process of another (the lab, cl6-plain:
        # "The cloud file provider is not running", os error 362). With
        # -RunAs administrator the feature step's provider is stopped here,
        # and Start-Worker starts one in the worker's own session before the
        # converter, and proves it serves by downloading probe.bin.
        $served = $verdict.source.features.cloud.provider_process
        $alive = Invoke-Command -Session $session -ArgumentList $served -ScriptBlock { param($id) [bool](Get-Process -Id $id -ErrorAction SilentlyContinue) }
        if (-not $alive) { $verdict.outcome = 'cloud-provider-not-running'; throw "the lab cloud provider (process $served) is no longer running before the conversion" }
        if ($RunAs -eq 'administrator') {
            $stopped = Invoke-Command -Session $session -ArgumentList $served, $verdict.source.features.cloud.stop_file -ScriptBlock {
                param($id, $stop)
                Set-Content -LiteralPath $stop -Value 'stop'
                $process = Get-Process -Id $id -ErrorAction SilentlyContinue
                if ($process) { $null = $process.WaitForExit(15000) }
                Remove-Item -LiteralPath $stop -Force -ErrorAction SilentlyContinue
                -not (Get-Process -Id $id -ErrorAction SilentlyContinue)
            }
            if (-not $stopped) { $verdict.outcome = 'cloud-provider-not-stopped'; throw "the feature step's lab cloud provider (process $served) did not stop" }
            $script:cloudServe = @{ exe = "$guestRoot\lab-cloud-provider.exe"; sync = $verdict.source.features.cloud.sync_root
                backing = $verdict.source.features.cloud.backing; stop = $verdict.source.features.cloud.stop_file
                probe = "$($verdict.source.features.cloud.sync_root)\probe.bin" }
            Say "cloud: the feature step's provider (process $served) stopped; the worker's session starts its own"
        } else {
            Say 'cloud: the converter runs as SYSTEM, which the provider (the harness account''s, in another session) does not serve; with -RunAs administrator it does'
            Say "cloud: the lab provider (process $served) is serving"
        }
        # What the Cloud Files API reports of the sync root to this account:
        # the provider's status (1, idle, once it is connected) and what of
        # each placeholder is on the volume.
        $reported = Invoke-Command -Session $session -ArgumentList $guestRoot, $verdict.source.features.cloud.sync_root -ScriptBlock {
            param($root, $sync) (& "$root\lab-cloud-provider.exe" report --root $sync 2>&1) -join ' | ' }
        Say "cloud: $reported"
    }
    if ($Features -contains 'projfs') {
        # The lab's ProjFS provider has to serve the converter's own session,
        # as the cloud one does: the feature step's is stopped here, and
        # Start-Worker starts one in the worker's session before the
        # converter, proves it by reading probe.bin through it, and stops it
        # once the converter's reads before the freeze are done (it holds its
        # virtualization root open). Only -RunAs administrator runs the
        # converter in a session the harness can start it in.
        if ($RunAs -ne 'administrator') { $verdict.outcome = 'projfs-needs-administrator'; throw "-Features projfs needs -RunAs administrator: its provider has to run in the converter's own session" }
        $p = $verdict.source.features.projfs
        $served = $p.provider_process
        $stopped = Invoke-Command -Session $session -ArgumentList $served, $p.stop_file -ScriptBlock {
            param($id, $stop)
            Set-Content -LiteralPath $stop -Value 'stop'
            $process = Get-Process -Id $id -ErrorAction SilentlyContinue
            if ($process) { $null = $process.WaitForExit(15000) }
            Remove-Item -LiteralPath $stop -Force -ErrorAction SilentlyContinue
            -not (Get-Process -Id $id -ErrorAction SilentlyContinue)
        }
        if (-not $stopped) { $verdict.outcome = 'projfs-provider-not-stopped'; throw "the feature step's lab ProjFS provider (process $served) did not stop" }
        $script:projfsServe = @{ exe = "$guestRoot\lab-projfs-provider.exe"; root = $p.root; backing = $p.backing; stop = $p.stop_file
            probe = "$($p.root)\probe.bin" }
        Say "projfs: the feature step's provider (process $served) stopped; the worker's session starts its own"
    }
    Start-Worker $guestRoot $arguments $task $(if ($declinePlain) { @('n') } else { @() })
    Say "converter started: ntfs2refs $($arguments -join ' ')$(if ($declinePlain) { ' (its question about plain conversions answered no)' })"
    $waited = Wait-Worker $guestRoot $InterruptAt $StopDuringPreparation
    $verdict.resources = [ordered]@{ peak_working_set_bytes = $usage.peak_working_set; peak_private_bytes = $usage.private_bytes
        peak_working_storage_bytes = $usage.working_bytes; samples = $usage.samples; sampled_every_seconds = 2 }
    # Read the conversion's stderr before the harness switches to a recovery worker.
    $ledgerLines = Invoke-Command -Session $session -ArgumentList $guestRoot -ScriptBlock {
        param($root)
        if (Test-Path -LiteralPath "$root\stderr.log") {
            Get-Content -LiteralPath "$root\stderr.log" -Encoding UTF8 | Where-Object { $_ -match '^memory(?:-steps|-so-far)?: ' }
        }
    }
    Add-WorkerLedgerEvidence $verdict.resources $ledgerLines
    if ($verdict.resources.Contains('reserved_peak_mib')) {
        $period = if ($verdict.resources.ledger_complete) { 'at exit' } else { 'before interruption' }
        Say "its reservations $period peaked at $($verdict.resources.reserved_peak_mib) MiB, with $($verdict.resources.reserved_limit_mib) MiB set aside at its start and $($verdict.resources.needed_peak_mib) MiB needed"
    }
    Say "the converter took at most $([Math]::Round($usage.peak_working_set / 1MB)) MiB of memory and $([Math]::Round($usage.working_bytes / 1MB)) MiB of working storage ($($usage.samples) samples)"
    $ended = $waited.ended
    if ($StopDuringPreparation) {
        # The converter was ended while it prepared: it had not printed a
        # recovery command and had not written to the volume. What is the
        # volume now, and does what the run offers for this case work?
        if ($waited.powered_off) {
            # The VM was turned off under the converter (the lab cannot cut
            # power to the storage; it can turn the VM off). What it had
            # shown was read a moment before that, and is what the user
            # still has; what of its output reached the disk is kept beside
            # it, and may be shorter.
            $verdict.interruption = 'vm turned off'; $verdict.control_os_back_after_seconds = $waited.back_seconds
            Copy-Item -LiteralPath (Join-Path $records 'stdout-before-vm-off.log') -Destination (Join-Path $records 'interrupted-stdout.log')
            foreach ($leaf in 'stdout.log', 'stderr.log') {
                try { Copy-Item -FromSession $session -LiteralPath "$guestRoot\$leaf" -Destination (Join-Path $records "on-disk-after-vm-off-$leaf") } catch { }
            }
        } else {
            foreach ($leaf in 'stdout.log', 'stderr.log') {
                try { Copy-Item -FromSession $session -LiteralPath "$guestRoot\$leaf" -Destination (Join-Path $records "interrupted-$leaf") } catch { }
            }
        }
        if (-not $waited.stopped) { $verdict.outcome = 'preparation-phase-not-reached'; throw "the converter ended without reporting the phase '$StopDuringPreparation'" }
        $shown = Join-Path $records 'interrupted-stdout.log'
        if (Select-String -LiteralPath $shown -Pattern '^To recover: ' -Quiet) {
            $verdict.outcome = 'stopped-after-preparation'; throw "the converter had printed its recovery command before it was ended in '$StopDuringPreparation': not a stop during preparation"
        }
        if ($waited.powered_off) {
            # The converter ran on between the look at its output and the
            # VM going off: a recovery command it printed in that time may
            # have reached the disk.
            $onDisk = Join-Path $records 'on-disk-after-vm-off-stdout.log'
            if ((Test-Path -LiteralPath $onDisk) -and (Select-String -LiteralPath $onDisk -Pattern '^To recover: ' -Quiet)) {
                $verdict.outcome = 'stopped-after-preparation'; throw "the converter printed its recovery command before the VM was off: not a turn-off during preparation (phase '$StopDuringPreparation')"
            }
            # The control OS that started again has none of the virtual disks
            # it had attached: the source's (and the working disk of
            # -WorkingMbr) are attached again, as someone plugs a disk back
            # in. A disk the preparation left offline stays so: bringing it
            # back is the cancellation's work. One that is online has to be
            # at its letter again.
            $again = Invoke-Command -Session $session -ArgumentList $attemptGuestRoot, "S:\datalab\$Name.$container", $verdict.source.observed.partition_offset, $(if ($WorkingMbr) { "S:\datalab\$Name-work.vhdx" } else { '' }) -ScriptBlock {
                param($root, $file, $offset, $work)
                # (S: is a disk of the VM's own and comes back by itself, a little after the guest answers.)
                $deadline = (Get-Date).AddSeconds(180)
                while (-not (Test-Path -LiteralPath $file) -and (Get-Date) -lt $deadline) { Start-Sleep -Seconds 2 }
                if (-not (Test-Path -LiteralPath $file)) { return [pscustomobject]@{ ok = $false; said = "the source's virtual disk file $file is not there after the restart" } }
                $null = New-Item -ItemType Directory -Path $root -Force
                $attach = {
                    param($path)
                    $text = ''
                    if (-not (Get-Disk | Where-Object { $_.Location -eq $path })) {
                        Set-Content -LiteralPath "$root\attach-again.txt" -Value ("select vdisk file=`"$path`"`r`nattach vdisk") -Encoding ASCII
                        $text = & diskpart.exe /s "$root\attach-again.txt" 2>&1 | Out-String
                    }
                    $until = (Get-Date).AddSeconds(30); $disk = $null
                    do { $disk = Get-Disk | Where-Object { $_.Location -eq $path } | Select-Object -First 1; if (-not $disk) { Start-Sleep -Milliseconds 500 } } until ($disk -or (Get-Date) -gt $until)
                    [pscustomobject]@{ disk = $disk; diskpart = $text }
                }
                # Puts a partition of an online disk at its letter if Windows did not.
                $letter = {
                    param($number, $partitionNumber, $wanted)
                    $until = (Get-Date).AddSeconds(10)
                    do { $now = "$((Get-Partition -DiskNumber $number -PartitionNumber $partitionNumber).DriveLetter)"; if ($now -ne $wanted) { Start-Sleep -Milliseconds 500 } } until ($now -eq $wanted -or (Get-Date) -gt $until)
                    if ($now -eq $wanted) { return 'Windows gave it back' }
                    try { Set-Partition -DiskNumber $number -PartitionNumber $partitionNumber -NewDriveLetter $wanted -ErrorAction Stop; 'assigned again' } catch { "could not be assigned: $($_.Exception.Message)" }
                }
                $source = & $attach $file
                if (-not $source.disk) { return [pscustomobject]@{ ok = $false; said = "the source's virtual disk could not be attached again: $($source.diskpart)" } }
                $number = $source.disk.Number
                $partition = Get-Partition -DiskNumber $number -ErrorAction SilentlyContinue | Where-Object { $_.Offset -eq $offset } | Select-Object -First 1
                $sourceLetter = 'not looked for: the disk is offline'
                if (-not $partition) { $sourceLetter = "no partition at offset $offset" }
                elseif (-not $source.disk.IsOffline) { $sourceLetter = & $letter $number $partition.PartitionNumber 'V' }
                $workLetter = $null; $workOk = $true
                if ($work) {
                    $workOk = $false
                    if (Test-Path -LiteralPath $work) {
                        $working = & $attach $work
                        if ($working.disk) {
                            if ($working.disk.IsOffline) { Set-Disk -Number $working.disk.Number -IsOffline $false }
                            $first = Get-Partition -DiskNumber $working.disk.Number | Sort-Object Offset | Select-Object -First 1
                            if ($first) { $workLetter = & $letter $working.disk.Number $first.PartitionNumber 'M' } else { $workLetter = 'no partition' }
                            $workOk = [bool](Test-Path -LiteralPath 'M:\runs')
                        } else { $workLetter = "could not be attached again: $($working.diskpart)" }
                    } else { $workLetter = "$work is not there after the restart" }
                }
                $disk = Get-Disk -Number $number
                $mounted = [bool](Get-Partition -DriveLetter V -ErrorAction SilentlyContinue)
                [pscustomobject]@{ ok = [bool]($partition -and ($mounted -or $disk.IsOffline) -and $workOk); said = ''
                    source_disk = $number; source_offline = [bool]$disk.IsOffline; source_read_only = [bool]$disk.IsReadOnly; v_mounted = $mounted; v_letter = $sourceLetter
                    working_letter = $workLetter }
            }
            if ($again.said) { $verdict.after_power_off = [ordered]@{ reattached = $false; said = $again.said } }
            else {
                $verdict.after_power_off = [ordered]@{ reattached = [bool]$again.ok; source_disk = $again.source_disk; source_disk_offline = $again.source_offline; source_disk_read_only = $again.source_read_only
                    v_mounted = $again.v_mounted; v_letter = $again.v_letter; working_letter = $again.working_letter }
                Say "the source's virtual disk is attached again: disk $($again.source_disk), $(if ($again.source_offline) { 'offline' } else { 'online' })$(if ($again.source_read_only) { ', read-only' }); V: $(if ($again.v_mounted) { 'mounted' } else { 'not mounted' }) ($($again.v_letter))$(if ($WorkingMbr) { "; the working disk's M: $($again.working_letter)" })"
            }
            if (-not $again.ok) { $verdict.outcome = 'source-not-reattached-after-power-off'; throw "after the restart the source$(if ($WorkingMbr) { ' or the working disk' }) could not be put back as it was attached: $(if ($again.said) { $again.said } else { "V: $($again.v_letter); M: $($again.working_letter)" })" }
        }
        $left = Invoke-Command -Session $session -ScriptBlock {
            [pscustomobject]@{ mounted = [bool](Get-Partition -DriveLetter V -ErrorAction SilentlyContinue)
                offline = @(Get-Disk | Where-Object IsOffline | ForEach-Object Number); read_only = @(Get-Disk | Where-Object IsReadOnly | ForEach-Object Number) } }
        $verdict.stopped_in_phase = $StopDuringPreparation; $verdict.after_stop = $AfterStop
        $verdict.left_by_the_stop = [ordered]@{ v_mounted = [bool]$left.mounted; offline_disks = @($left.offline); read_only_disks = @($left.read_only) }
        Say "the stop left V: $(if ($left.mounted) { 'mounted' } else { 'not mounted' }); offline disks: $(@($left.offline) -join ', '); read-only disks: $(@($left.read_only) -join ', ')"
        # The command the run printed for this case, exactly as it printed it.
        $printed = Select-String -LiteralPath $shown -Pattern 'To get it back as NTFS: ntfs2refs --recover "(.+)" --recovery-sha256 ([0-9a-f]{64}) --rollback' | Select-Object -First 1
        if (-not $printed) { $verdict.outcome = 'stopped-without-cancel-command'; throw 'the stopped run had not printed the command that cancels its preparation' }
        $cancel = @('--recover', $printed.Matches[0].Groups[1].Value, '--recovery-sha256', $printed.Matches[0].Groups[2].Value, '--rollback')
        if ($Unattended) { $cancel += '--yes' }
        $verdict.cancel_arguments = $cancel
        $stoppedRoot = $guestRoot
        $stage = {
            param($leaf)
            $root = "$stoppedRoot\$leaf"
            Invoke-Command -Session $session -ArgumentList $root, $stoppedRoot -ScriptBlock {
                param($root, $from)
                $null = New-Item -ItemType Directory -Path $root -Force
                foreach ($file in 'ntfs2refs.exe', 'lab-volume-manifest.exe', 'worker.ps1', 'manifest-before.jsonl') { Copy-Item -LiteralPath (Join-Path $from $file) -Destination $root }
            }
            $root
        }
        if ($AfterStop -eq 'restart') {
            # Someone who did not see the run stop starts it again.
            $restartRoot = & $stage 'restart'
            Start-Worker $restartRoot $arguments $task
            Say "started again: ntfs2refs $($arguments -join ' ')"
            $null = Wait-Worker $restartRoot '' ''
            $again = Invoke-Command -Session $session -ArgumentList $restartRoot -ScriptBlock {
                param($root)
                $terminal = if (Test-Path "$root\native-terminal.json") { Get-Content "$root\native-terminal.json" -Raw | ConvertFrom-Json } else { $null }
                $said = if (Test-Path "$root\stderr.log") { [string](Get-Content -LiteralPath "$root\stderr.log" -Encoding UTF8 | Where-Object { $_ -match '^error:' } | Select-Object -Last 1) } else { '' }
                [pscustomobject]@{ exit = if ($terminal) { [int]$terminal.native_exit } else { $null }; error = $said }
            }
            foreach ($leaf in 'stdout.log', 'stderr.log') {
                try { Copy-Item -FromSession $session -LiteralPath "$restartRoot\$leaf" -Destination (Join-Path $records "restart-$leaf") } catch { }
            }
            # The refusal has to lead to the command above: it names the offline disk and --recover.
            $verdict.restart = [ordered]@{ exit = $again.exit; error = $again.error
                names_the_way_back = ($again.exit -ne 0 -and $again.error -match 'offline' -and $again.error -match '--recover') }
            Say "the new run ended with exit $($again.exit): $($again.error)"
        }
        $guestRoot = & $stage 'recover'
        Start-Worker $guestRoot $cancel $task
        Say "cancelling the preparation: ntfs2refs $($cancel -join ' ')"
        $ended = (Wait-Worker $guestRoot '' '').ended
    }
    if ($InterruptAt) {
        # The interrupted run's own output, then the recovery it printed.
        $interruptedLogs = @('stdout.log', 'stderr.log')
        if ($SampleStacks) { $interruptedLogs += 'stacks.txt' }
        foreach ($leaf in $interruptedLogs) {
            try { Copy-Item -FromSession $session -LiteralPath "$guestRoot\$leaf" -Destination (Join-Path $records "interrupted-$leaf") } catch { }
        }
        if (-not $waited.held) { $verdict.outcome = 'hold-not-reached'; throw "the converter ended without reporting its hold at '$InterruptAt'" }
        $printed = Select-String -LiteralPath (Join-Path $records 'interrupted-stdout.log') -Pattern '^To recover: ntfs2refs --recover "(.+)" --recovery-sha256 ([0-9a-f]{64})' | Select-Object -Last 1
        if (-not $printed) { $verdict.outcome = 'interrupted-without-recovery-command'; throw 'the interrupted run printed no "To recover:" line' }
        $recover = @('--recover', $printed.Matches[0].Groups[1].Value, '--recovery-sha256', $printed.Matches[0].Groups[2].Value)
        if ($ExpectProtectedPlainScratch) {
            $verdict.protected_plain_scratch = Invoke-Command -Session $session -ArgumentList $recover[1], $working -ScriptBlock {
                param($conversion, $scratch)
                $run = Split-Path -Parent $conversion
                $allowed = 'S-1-3-4', 'S-1-5-18', 'S-1-5-32-544'
                $scratchRules = (Get-Acl -LiteralPath $scratch).GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier])
                if (-not ($scratchRules | Where-Object { $_.IdentityReference.Value -eq 'S-1-1-0' -and $_.AccessControlType -eq 'Allow' -and $_.InheritanceFlags -eq 3 })) {
                    throw 'The scratch parent lacks the test grant to Everyone'
                }
                if (-not (Get-Acl -LiteralPath $run).AreAccessRulesProtected) { throw 'Conversion directory allows inheritance from the scratch parent' }
                $copyDirectory = Join-Path $run 'plain-copies'
                $copies = @(Get-ChildItem -LiteralPath $copyDirectory -File -Filter '*.plain')
                $copyBytes = [long](($copies | Measure-Object Length -Sum).Sum)
                if (!$copies.Count -or $copyBytes -le 0) { throw 'The interrupted EFS conversion retained no plaintext copies' }
                $paths = @($run, $copyDirectory) + @($copies.FullName)
                # The converter retires its working disk before it writes to
                # the source, and records that first. A disk that is gone
                # without the record is an error, one that stays is checked.
                $shadow = Join-Path $run 'shadow.vhdx'
                $released = -not (Test-Path -LiteralPath $shadow)
                $record = Join-Path $conversion 'shadow-released.json'
                if (!$released) { $paths += $shadow }
                elseif (!(Test-Path -LiteralPath $record -PathType Leaf)) { throw "$shadow is gone, and $record does not say that the run released it" }
                else { $paths += $record }
                foreach ($path in $paths) {
                    $rules = (Get-Acl -LiteralPath $path).GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier])
                    if (!$rules.Count -or ($rules | Where-Object { $_.AccessControlType -eq 'Allow' -and $_.IdentityReference.Value -notin $allowed })) {
                        throw "Unrestricted working artifact $path"
                    }
                }
                @{ protected = $true; permissive_parent_verified = $true; copies = $copies.Count; copy_bytes = $copyBytes
                    copy_directory_checked = $true; shadow_checked = $true; shadow_released = $released }
            }
        }
        if ($RecoveryMemoryLimitMiB) {
            $recover += "--memory-limit=$RecoveryMemoryLimitMiB"
        } elseif ($measureResources) {
            # Keep the two measurements under the same requested ceiling.
            $recover += @(Get-MemoryLimitArguments $arguments)
        }
        if ($RecoverMode -eq 'rollback') { $recover += '--rollback' }
        if ($Unattended) { $recover += '--yes' }
        # A folder of its own, so the interrupted run's records stay as they are.
        $guestRoot = "$guestRoot\recover"
        if ($SampleStacks) { $recover += @('--sample-stacks', "$guestRoot\stacks.txt") }
        $verdict.interrupted_at = $InterruptAt; $verdict.recover_mode = $RecoverMode; $verdict.recovery_arguments = $recover
        Invoke-Command -Session $session -ArgumentList $guestRoot, ([bool]$SampleStacks) -ScriptBlock {
            param($root, $includeSymbols)
            $null = New-Item -ItemType Directory -Path $root -Force
            $files = @('ntfs2refs.exe', 'lab-volume-manifest.exe', 'worker.ps1', 'manifest-before.jsonl')
            if ($includeSymbols) { $files += 'ntfs2refs.pdb' }
            foreach ($leaf in $files) { Copy-Item -LiteralPath (Join-Path (Split-Path $root) $leaf) -Destination $root }
        }
        if ($RecoveryTestBinary) {
            Copy-Item -ToSession $session -LiteralPath (Resolve-Path -LiteralPath $RecoveryTestBinary).Path -Destination "$guestRoot\ntfs2refs.exe" -Force
            $verdict.recovery_test_converter_sha256 = (Get-FileHash -LiteralPath $RecoveryTestBinary).Hash.ToLowerInvariant()
        }
        if ($RejectDamagedRecoveryFacts) {
            $faultRoot = "$guestRoot\fact-fault"
            $rollbackProbe = $RecoverMode -eq 'rollback'
            $facts = Invoke-Command -Session $session -ArgumentList $recover[1], $guestRoot, $faultRoot, $rollbackProbe, $privateScratch -ScriptBlock {
                param($conversion, $root, $faultRoot, $rollback, $work)
                $ErrorActionPreference = 'Stop'
                $journal = $journalHash = $null
                if ($rollback) {
                    $dir = Get-Item -LiteralPath $conversion
                    if (!$work -or $dir.Name -ne 'conversion' -or $dir.Parent.Name -notmatch '^[0-9a-f]{32}$' -or
                        $dir.Parent.Parent.FullName -ine $work -or ($dir.Attributes -bor $dir.Parent.Attributes) -band [IO.FileAttributes]::ReparsePoint) {
                        throw "Unexpected rollback probe directory $conversion under $work"
                    }
                    $pins = @(foreach ($leaf in 'source\source-frozen.json','source\source\source-frozen.json') {
                        $pin = Join-Path $conversion $leaf
                        if (Test-Path -LiteralPath $pin -PathType Leaf) { Get-Item -LiteralPath $pin }
                    })
                    if ($pins.Count -ne 1 -or ($pins[0].Attributes -bor $pins[0].Directory.Attributes -bor
                        $pins[0].Directory.Parent.Attributes) -band [IO.FileAttributes]::ReparsePoint) {
                        throw "Expected one ordinary frozen source record in $conversion"
                    }
                    $path = $pins[0].FullName
                    $journal = Join-Path $conversion 'selected.journal'
                    $journalHash = (Get-FileHash -LiteralPath $journal).Hash
                } else {
                    $path = Join-Path $conversion 'recovery-transformations.json'
                    if (-not (Test-Path -LiteralPath $path -PathType Leaf)) { throw 'Expected publication-pinned transformation facts' }
                }
                $null = New-Item -ItemType Directory -Path $faultRoot
                foreach ($file in 'ntfs2refs.exe', 'worker.ps1') { Copy-Item -LiteralPath (Join-Path $root $file) -Destination $faultRoot }
                $workerSha = (Get-FileHash -LiteralPath (Join-Path $faultRoot 'ntfs2refs.exe')).Hash.ToLowerInvariant()
                $backup = Join-Path $faultRoot 'original-facts.json'
                Copy-Item -LiteralPath $path -Destination $backup
                $original = (Get-FileHash -LiteralPath $path).Hash
                if ((Get-FileHash -LiteralPath $backup).Hash -cne $original) { throw "Recovery facts backup differs from $path" }
                try {
                    [IO.File]::WriteAllText($path, '{')
                    [pscustomobject]@{ path = $path; backup = $backup; original_sha256 = $original; damaged_sha256 = (Get-FileHash -LiteralPath $path).Hash
                        worker_sha256 = $workerSha; journal = $journal; journal_sha256 = $journalHash }
                } catch {
                    [IO.File]::WriteAllBytes($path, [IO.File]::ReadAllBytes($backup))
                    throw
                }
            }
            try {
                Start-Worker $faultRoot $recover $task
                $null = Wait-Worker $faultRoot '' ''
                foreach ($leaf in 'stdout.log', 'stderr.log', 'native-terminal.json') {
                    Copy-Item -FromSession $session -LiteralPath "$faultRoot\$leaf" -Destination (Join-Path $records "fact-fault-$leaf")
                }
                $terminal = Get-Content -LiteralPath (Join-Path $records 'fact-fault-native-terminal.json') -Raw | ConvertFrom-Json
                $reason = if ($rollbackProbe) { 'rollback before replay: could not verify the frozen NTFS fingerprint' }
                    else { 'reopening authenticated recovery transformation facts' }
                if ($null -eq $terminal.native_exit -or $terminal.native_exit -eq 0 -or
                    !(Select-String -LiteralPath (Join-Path $records 'fact-fault-stderr.log') -SimpleMatch $reason -Quiet)) {
                    throw "Recovery did not refuse the damaged artifact $($facts.path) as expected"
                }
            } finally {
                $restored = Invoke-Command -Session $session -ArgumentList $facts -ScriptBlock {
                    param($facts)
                    # Truncate the existing file in place to keep its pinned identity.
                    [IO.File]::WriteAllBytes($facts.path, [IO.File]::ReadAllBytes($facts.backup))
                    $actual = (Get-FileHash -LiteralPath $facts.path).Hash
                    if ($actual -cne $facts.original_sha256) { throw "Restored recovery facts differ at $($facts.path)" }
                    if ($facts.journal -and (Get-FileHash -LiteralPath $facts.journal -ErrorAction Stop).Hash -cne $facts.journal_sha256) {
                        throw "The damaged-fingerprint refusal changed $($facts.journal)"
                    }
                    $actual
                }
            }
            $fault = @{ original_sha256 = $facts.original_sha256; damaged_sha256 = $facts.damaged_sha256
                restored_sha256 = $restored; worker_sha256 = $facts.worker_sha256; native_exit = $terminal.native_exit; refused = $true }
            if ($rollbackProbe) {
                $fault.journal_unchanged_sha256 = $facts.journal_sha256
                $verdict.frozen_fingerprint_fault = $fault
            } else { $verdict.transformation_facts_fault = $fault }
        }
        $damagedReport = $null
        if ($CorruptPlainReportOnRecovery) {
            $damagedReport = Invoke-Command -Session $session -ArgumentList $recover[1], $guestRoot -ScriptBlock {
                param($conversion, $workerRoot)
                $report = Join-Path (Split-Path -Parent $conversion) 'plain-conversions.json'
                $backup = "$report.lab-original"
                if (-not (Test-Path -LiteralPath $report -PathType Leaf) -or (Test-Path -LiteralPath $backup)) {
                    throw 'Expected the interrupted fixture to have one original transformation report'
                }
                $before = (Get-FileHash -LiteralPath $report).Hash
                $workerSha = (Get-FileHash -LiteralPath (Join-Path $workerRoot 'ntfs2refs.exe')).Hash.ToLowerInvariant()
                Copy-Item -LiteralPath $report -Destination $backup
                Set-Content -LiteralPath $report -Value '{' -Encoding ASCII
                [pscustomobject]@{ path = $report; backup = $backup; original_sha256 = $before
                    damaged_sha256 = (Get-FileHash -LiteralPath $report).Hash
                    worker_sha256 = $workerSha }
            }
            $verdict.plain_report_fault = $damagedReport
        }
        try {
            Start-Worker $guestRoot $recover $task
            Say "recovery started: ntfs2refs $($recover -join ' ')"
            $ended = (Wait-Worker $guestRoot '' '').ended
        } finally {
            if ($damagedReport) {
                Invoke-Command -Session $session -ArgumentList $damagedReport -ScriptBlock {
                    param($report)
                    Copy-Item -LiteralPath $report.backup -Destination $report.path -Force
                    if ((Get-FileHash -LiteralPath $report.path).Hash -cne $report.original_sha256) {
                        throw 'Restored comparison report differs from its original'
                    }
                }
            }
        }
    }
    $reviewStopped = $false; $stop = $null
    if ($Review -and -not $InterruptAt -and -not $StopDuringPreparation -and $ended) {
        # A review run ends by itself: with exit 0 and the volume mounted
        # read-only as ReFS, or refused as any run is (judged below).
        $stopRoot = $guestRoot
        $stop = Invoke-Command -Session $session -ArgumentList $stopRoot -ScriptBlock {
            param($root)
            $terminal = if (Test-Path "$root\native-terminal.json") { Get-Content "$root\native-terminal.json" -Raw | ConvertFrom-Json } else { $null }
            $text = if (Test-Path "$root\stdout.log") { [string](Get-Content -LiteralPath "$root\stdout.log" -Raw -Encoding UTF8) } else { '' }
            [pscustomobject]@{ exit = if ($terminal) { [int]$terminal.native_exit } else { $null }; seconds = if ($terminal) { [Math]::Round([double]$terminal.wall_seconds, 1) } else { $null }
                said = [bool]($text -match '(?m)^Stopped for review: ') }
        }
        if ($stop.exit -eq 0 -and -not $stop.said) { $verdict.outcome = 'review-run-did-not-stop'; throw 'the run with --review ended with exit 0 and did not say "Stopped for review"' }
    }
    if ($stop -and $stop.exit -eq 0) {
        foreach ($leaf in 'stdout.log', 'stderr.log') {
            try { Copy-Item -FromSession $session -LiteralPath "$stopRoot\$leaf" -Destination (Join-Path $records "review-$leaf") } catch { }
        }
        # The two commands the stop printed, exactly as it printed them.
        $shown = Join-Path $records 'review-stdout.log'
        $keep = Select-String -LiteralPath $shown -Pattern 'keep the conversion: ntfs2refs --recover "(.+)" --recovery-sha256 ([0-9a-f]{64})\s*$' | Select-Object -Last 1
        $undo = Select-String -LiteralPath $shown -Pattern 'or put NTFS back:\s+ntfs2refs --recover "(.+)" --recovery-sha256 ([0-9a-f]{64}) --rollback\s*$' | Select-Object -Last 1
        if (-not $keep -or -not $undo -or $keep.Matches[0].Groups[1].Value -ne $undo.Matches[0].Groups[1].Value -or $keep.Matches[0].Groups[2].Value -ne $undo.Matches[0].Groups[2].Value) {
            $verdict.outcome = 'review-stop-without-its-commands'; throw 'the review stop did not print one command that keeps the conversion and one that puts NTFS back, for the same run'
        }
        $commands = @{ commit = @('--recover', $keep.Matches[0].Groups[1].Value, '--recovery-sha256', $keep.Matches[0].Groups[2].Value) }
        $commands.rollback = @($commands.commit) + '--rollback'
        if ($Unattended) { foreach ($direction in 'commit', 'rollback') { $commands[$direction] = @($commands[$direction]) + '--yes' } }
        # What the stop left: the disk online and read-only, V: mounted as
        # ReFS, a write to it refused, and everything on it listed as before.
        $state = Invoke-Command -Session $session -ArgumentList $stopRoot, $sourceDisk, $sourceOffset, $shortNamesDropped -ScriptBlock {
            param($root, $number, $offset, $dropped)
            $disk = Get-Disk -Number $number
            $partition = Get-Partition -DiskNumber $number -ErrorAction SilentlyContinue | Where-Object { $_.Offset -eq $offset } | Select-Object -First 1
            $letter = if ($partition) { "$($partition.DriveLetter)".Trim([char]0) } else { '' }
            $volume = if ($letter) { Get-Volume -DriveLetter $letter -ErrorAction SilentlyContinue } else { $null }
            $writeRefused = $null; $writeError = ''
            $listing = 'not-listed'; $listed = ''; $summary = ''; $differences = $null
            if ($letter -eq 'V') {
                try { [IO.File]::WriteAllText('V:\written at the review stop.txt', 'x'); $writeRefused = $false; Remove-Item -LiteralPath 'V:\written at the review stop.txt' -Force -ErrorAction SilentlyContinue }
                catch { $writeRefused = $true; $writeError = "$($_.Exception.Message)" }
                $listed = (& "$root\lab-volume-manifest.exe" capture --root 'V:\' --output "$root\manifest-review.jsonl" 2>&1) -join ' '
                if ($LASTEXITCODE -eq 0) {
                    $arguments = @('compare'); if ($dropped) { $arguments += '--short-names-dropped' }
                    $arguments += @('--before', "$root\manifest-before.jsonl", '--after', "$root\manifest-review.jsonl", '--report', "$root\manifest-review-report.json")
                    $summary = (& "$root\lab-volume-manifest.exe" $arguments 2>&1) -join ' '
                    $exit = $LASTEXITCODE
                    try { $differences = [int](Get-Content -Raw -LiteralPath "$root\manifest-review-report.json" | ConvertFrom-Json).difference_count } catch { $differences = $null }
                    $listing = if ($exit -eq 0 -and $differences -eq 0) { 'identical' } elseif ($exit -eq 2 -and $differences -gt 0) { 'differs' } else { 'tool-failed' }
                } else { $listing = 'tool-failed' }
            }
            [pscustomobject]@{ disk_offline = [bool]$disk.IsOffline; disk_read_only = [bool]$disk.IsReadOnly; letter = $letter
                filesystem = if ($volume) { "$($volume.FileSystem)" } else { '' }; label = if ($volume) { "$($volume.FileSystemLabel)" } else { '' }
                partition_bytes = if ($partition) { $partition.Size } else { $null }
                write_refused = $writeRefused; write_error = $writeError; listing = $listing; listed = $listed; summary = $summary; differences = $differences }
        }
        foreach ($leaf in 'manifest-review.jsonl', 'manifest-review-report.json') { try { Copy-Item -FromSession $session -LiteralPath "$stopRoot\$leaf" -Destination $records } catch { } }
        $verdict.review = [ordered]@{ exit = $stop.exit; seconds = $stop.seconds; disk_offline = $state.disk_offline; disk_read_only = $state.disk_read_only; mounted_at = $state.letter
            filesystem = $state.filesystem; label = $state.label; partition_bytes = $state.partition_bytes; write_refused = $state.write_refused; write_error = $state.write_error
            listing = $state.listing; listing_differences = $state.differences; listing_summary = $state.summary }
        Say "stopped for review after $($stop.seconds) s: the disk is $(if ($state.disk_offline) { 'offline' } else { 'online' })$(if ($state.disk_read_only) { ', read-only' } else { ', WRITABLE' }); V: is $(if ($state.letter -eq 'V') { "$($state.filesystem) '$($state.label)'" } else { 'not mounted' }); a write to it $(if ($state.write_refused) { "was refused ($($state.write_error))" } elseif ($null -eq $state.write_refused) { 'was not tried' } else { 'WENT THROUGH' })"
        Say "listing at the review stop: $($state.listed)"
        Say "before/stop comparison: $($state.listing): $($state.summary)"
        if ($state.disk_offline -or -not $state.disk_read_only -or $state.letter -ne 'V' -or $state.filesystem -ne 'ReFS' -or -not $state.write_refused) {
            $verdict.outcome = 'review-stop-not-mounted-read-only-as-refs'; throw 'the review stop did not leave V: mounted read-only as ReFS on an online, read-only disk'
        }
        if ($state.listing -ne 'identical') { $verdict.outcome = "review-stop-listing-$($state.listing)"; throw "the volume at the review stop does not list as it did before the run: $($state.summary)" }
        # A folder of its own for each command, so the review run's records stay as they are.
        $stageRecovery = {
            param($leaf)
            $root = "$stopRoot\$leaf"
            Invoke-Command -Session $session -ArgumentList $root, $stopRoot -ScriptBlock {
                param($root, $from)
                $null = New-Item -ItemType Directory -Path $root -Force
                foreach ($file in 'ntfs2refs.exe', 'lab-volume-manifest.exe', 'worker.ps1', 'manifest-before.jsonl') { Copy-Item -LiteralPath (Join-Path $from $file) -Destination $root }
            }
            $root
        }
        if ($Tamper) {
            # The volume is written to after the stop, as by someone who made
            # it writable to change one thing. A volume that was mounted
            # write-protected stays so until it is mounted again: the disk is
            # then taken offline and brought back, writable.
            # (The partition's bytes read through the disk, as the volumes
            # beside a source are read: a type of its own, because that one
            # exists only in an attempt with -Siblings.)
            $hashPartition = {
                param($number, $offset, $bytes)
                if (-not ('PartitionRaw' -as [type])) {
                    Add-Type -TypeDefinition 'using System; using System.IO; using System.Runtime.InteropServices; using System.Security.Cryptography; using Microsoft.Win32.SafeHandles; public static class PartitionRaw { [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)] static extern SafeFileHandle CreateFileW(string name, uint access, uint share, IntPtr sa, uint disposition, uint flags, IntPtr template); public static string Sha256(string device, long offset, long bytes) { using (var handle = CreateFileW(device, 0x80000000, 7, IntPtr.Zero, 3, 0, IntPtr.Zero)) { if (handle.IsInvalid) throw new System.ComponentModel.Win32Exception(Marshal.GetLastWin32Error()); using (var stream = new FileStream(handle, FileAccess.Read, 1 << 20)) using (var sha = SHA256.Create()) { stream.Seek(offset, SeekOrigin.Begin); var buffer = new byte[1 << 20]; long left = bytes; while (left > 0) { int read = stream.Read(buffer, 0, (int)Math.Min(buffer.Length, left)); if (read <= 0) throw new IOException("short read of " + device + " with " + left + " bytes left"); sha.TransformBlock(buffer, 0, read, null, 0); left -= read; } sha.TransformFinalBlock(buffer, 0, 0); return BitConverter.ToString(sha.Hash).Replace("-", "").ToLowerInvariant(); } } } }'
                }
                $clock = [Diagnostics.Stopwatch]::StartNew()
                try { [pscustomobject]@{ sha256 = [PartitionRaw]::Sha256("\\.\PhysicalDrive$number", $offset, $bytes); error = ''; seconds = [Math]::Round($clock.Elapsed.TotalSeconds, 1) } }
                catch { [pscustomobject]@{ sha256 = $null; error = "$($_.Exception.Message)"; seconds = [Math]::Round($clock.Elapsed.TotalSeconds, 1) } }
            }
            $tampered = Invoke-Command -Session $session -ArgumentList $sourceDisk -ScriptBlock {
                param($number)
                $file = 'V:\written after the review stop.txt'; $wrote = $false; $said = ''; $remounts = 0
                Set-Disk -Number $number -IsReadOnly $false
                foreach ($try in 1..3) {
                    try { [IO.File]::WriteAllText($file, 'written after the review stop'); $wrote = $true; break } catch { $said = "$($_.Exception.Message)" }
                    Set-Disk -Number $number -IsOffline $true; Set-Disk -Number $number -IsOffline $false; $remounts++
                    $until = (Get-Date).AddSeconds(30)
                    while (-not (Test-Path -LiteralPath 'V:\') -and (Get-Date) -lt $until) { Start-Sleep -Milliseconds 500 }
                }
                # (Written out first: what is still in the cache when the disk becomes read-only never reaches it.)
                if ($wrote) { Write-VolumeCache -DriveLetter V }
                Set-Disk -Number $number -IsReadOnly $true
                $disk = Get-Disk -Number $number
                [pscustomobject]@{ wrote = $wrote; said = $said; remounts = $remounts; there = [bool](Test-Path -LiteralPath $file)
                    disk_offline = [bool]$disk.IsOffline; disk_read_only = [bool]$disk.IsReadOnly }
            }
            $verdict.tamper = [ordered]@{ wrote = [bool]$tampered.wrote; remounts = $tampered.remounts; file_there = [bool]$tampered.there
                disk_offline = [bool]$tampered.disk_offline; disk_read_only = [bool]$tampered.disk_read_only; commands = @() }
            Say "tampered: the disk was made writable, a file was written to V: $(if ($tampered.wrote) { "(after $($tampered.remounts) remount(s))" } else { "COULD NOT BE WRITTEN: $($tampered.said)" }), and the disk is $(if ($tampered.disk_offline) { 'offline' } else { 'online' })$(if ($tampered.disk_read_only) { ', read-only' } else { ', WRITABLE' }) again"
            if (-not $tampered.wrote -or -not $tampered.there -or $tampered.disk_offline -or -not $tampered.disk_read_only) {
                $verdict.outcome = 'review-tamper-not-made'; throw 'the volume could not be written to after the review stop and its disk set read-only again'
            }
            $before = Invoke-Command -Session $session -ArgumentList $sourceDisk, $sourceOffset, $state.partition_bytes -ScriptBlock $hashPartition
            $verdict.tamper.partition_sha256_before = $before.sha256
            Say "the partition's bytes before the commands: SHA-256 $("$($before.sha256)".PadRight(12).Substring(0, 12)) ($($before.seconds) s)$(if ($before.error) { ": $($before.error)" })"
            if (-not $before.sha256) { $verdict.outcome = 'review-tamper-partition-not-read'; throw "the tampered partition could not be read through its disk: $($before.error)" }
            $failed = ''
            $order = if ($RecoverMode -eq 'rollback') { 'rollback', 'commit' } else { 'commit', 'rollback' }
            foreach ($direction in $order) {
                $root = & $stageRecovery "recover-$direction"
                Start-Worker $root $commands[$direction] $task
                Say "the command that would $(if ($direction -eq 'commit') { 'keep the conversion' } else { 'put NTFS back' }): ntfs2refs $($commands[$direction] -join ' ')"
                $over = (Wait-Worker $root '' '').ended
                $after = Invoke-Command -Session $session -ArgumentList $root, $sourceDisk -ScriptBlock {
                    param($root, $number)
                    $terminal = if (Test-Path "$root\native-terminal.json") { Get-Content "$root\native-terminal.json" -Raw | ConvertFrom-Json } else { $null }
                    $said = if (Test-Path "$root\stderr.log") { [string](Get-Content -LiteralPath "$root\stderr.log" -Encoding UTF8 | Where-Object { $_ -match '^error:' } | Select-Object -Last 1) } else { '' }
                    $disk = Get-Disk -Number $number
                    [pscustomobject]@{ exit = if ($terminal) { [int]$terminal.native_exit } else { $null }; error = $said
                        worker_error = if (Test-Path "$root\worker-error.txt") { Get-Content "$root\worker-error.txt" -Raw } else { $null }
                        disk_offline = [bool]$disk.IsOffline; disk_read_only = [bool]$disk.IsReadOnly; v_mounted = [bool](Get-Partition -DriveLetter V -ErrorAction SilentlyContinue) }
                }
                foreach ($leaf in 'stdout.log', 'stderr.log') {
                    try { Copy-Item -FromSession $session -LiteralPath "$root\$leaf" -Destination (Join-Path $records "tamper-$direction-$leaf") } catch { }
                }
                $named = "$($after.error)" -match 'not what it was when the run stopped for review'
                $verdict.tamper.commands += [ordered]@{ direction = $direction; arguments = $commands[$direction]; ended = [bool]$over; exit = $after.exit; error = "$($after.error)"
                    said_it_changed = [bool]$named; disk_offline = [bool]$after.disk_offline; disk_read_only = [bool]$after.disk_read_only; v_mounted = [bool]$after.v_mounted }
                Say "it ended with exit $($after.exit); the disk is $(if ($after.disk_offline) { 'offline' } else { 'ONLINE' })$(if ($after.disk_read_only) { ', read-only' } else { ', WRITABLE' }): $($after.error)"
                # Both are run whatever the first did; the first thing that was not as it has to be names the outcome.
                if ($failed) { continue }
                if (-not $over) { $failed = 'converter-timed-out' }
                elseif ($after.worker_error) { $verdict.error = "guest worker failed: $($after.worker_error)"; $failed = 'harness-error' }
                elseif ($after.exit -eq 0) { $failed = "review-tampered-$direction-was-not-refused" }
                elseif (-not $named) { $failed = "review-tampered-$direction-refused-otherwise" }
                elseif (-not $after.disk_offline -or -not $after.disk_read_only -or $after.v_mounted) { $failed = "review-tampered-$direction-left-the-disk-unsealed" }
            }
            Invoke-Command -Session $session -ArgumentList $task -ScriptBlock { param($task) Unregister-ScheduledTask -TaskName $task -Confirm:$false -ErrorAction SilentlyContinue }
            # Neither command wrote to the partition: its bytes are what they were.
            $afterBoth = Invoke-Command -Session $session -ArgumentList $sourceDisk, $sourceOffset, $state.partition_bytes -ScriptBlock $hashPartition
            $verdict.tamper.partition_sha256_after = $afterBoth.sha256
            $verdict.tamper.partition_unchanged = [bool]($afterBoth.sha256 -and $afterBoth.sha256 -eq $before.sha256)
            Say "the partition's bytes after both: $(if ($verdict.tamper.partition_unchanged) { 'identical' } elseif ($afterBoth.sha256) { 'DIFFERENT' } else { "not read: $($afterBoth.error)" }) ($($afterBoth.seconds) s)"
            $verdict.converter = [ordered]@{ exit = $stop.exit; seconds = $stop.seconds; error = '' }
            $verdict.outcome = if ($failed) { $failed }
                elseif (-not $afterBoth.sha256) { 'review-tamper-partition-not-read' }
                elseif (-not $verdict.tamper.partition_unchanged) { 'review-tampered-refused-but-partition-changed' }
                else { 'review-tampered-both-refused' }
            return
        }
        $direction = if ($RecoverMode -eq 'rollback') { 'rollback' } else { 'commit' }
        $verdict.recover_mode = $RecoverMode; $verdict.recovery_arguments = $commands[$direction]
        $guestRoot = & $stageRecovery 'recover'
        Start-Worker $guestRoot $commands[$direction] $task
        Say "$(if ($direction -eq 'commit') { 'keeping the conversion' } else { 'putting NTFS back' }): ntfs2refs $($commands[$direction] -join ' ')"
        $ended = (Wait-Worker $guestRoot '' '').ended
        $reviewStopped = $true
    }
    $run = Invoke-Command -Session $session -ArgumentList $guestRoot, $task, $unlock, $measureResources -ScriptBlock {
        param($root, $task, $unlock, $measureResources)
        Unregister-ScheduledTask -TaskName $task -Confirm:$false -ErrorAction SilentlyContinue
        try { & ([scriptblock]::Create($unlock)) } catch { }
        $terminal = if (Test-Path "$root\native-terminal.json") { Get-Content "$root\native-terminal.json" -Raw | ConvertFrom-Json } else { $null }
        $volume = Get-Volume -DriveLetter V -ErrorAction SilentlyContinue
        $partition = Get-Partition -DriveLetter V -ErrorAction SilentlyContinue
        $disk = if ($partition) { Get-Disk -Number $partition.DiskNumber } else { $null }
        $refs = if ($volume -and $volume.FileSystem -eq 'ReFS') { & fsutil.exe fsinfo refsinfo V: 2>&1 | Out-String } else { '' }
        $observedFormat = if ($measureResources -and $volume -and $volume.FileSystem -eq 'ReFS') {
            $policy = & fsutil.exe devdrv query V: 2>&1 | Out-String
            if ($LASTEXITCODE -eq 0) {
                if ($policy -match '(?m)^The volume is formatted as a developer volume\b') { 'dev-drive' }
                elseif ($policy -match '(?m)^This is not a developer volume\.\s*$') { 'standard' }
            }
        }
        [pscustomobject]@{ exit = if ($terminal) { [int]$terminal.native_exit } else { $null }; seconds = if ($terminal) { [Math]::Round([double]$terminal.wall_seconds, 1) } else { $null }
            worker_error = if (Test-Path "$root\worker-error.txt") { Get-Content "$root\worker-error.txt" -Raw } else { $null }
            filesystem = if ($volume) { $volume.FileSystem } else { $null }; label = if ($volume) { $volume.FileSystemLabel } else { $null }
            health = if ($volume) { "$($volume.HealthStatus)" } else { $null }; mounted = [bool]$partition
            offline = if ($disk) { $disk.IsOffline } else { $null }; read_only = if ($disk) { $disk.IsReadOnly } else { $null }; refsinfo = $refs
            partition_bytes = if ($partition) { $partition.Size } else { $null }; observed_format = $observedFormat }
    }
    foreach ($leaf in 'stdout.log', 'stderr.log') {
        try { Copy-Item -FromSession $session -LiteralPath "$guestRoot\$leaf" -Destination $records } catch { Say "could not collect ${leaf}: $($_.Exception.Message)" }
    }
    $stderr = Join-Path $records 'stderr.log'
    if ($measureResources) {
        $recoveryExecutable = if ($verdict.Contains('recovery_arguments')) { [IO.Path]::Combine($guestRoot, 'ntfs2refs.exe') }
        $traceHash = (Get-FileHash -LiteralPath $resourceSamples -Algorithm SHA256).Hash.ToLowerInvariant()
        $observed = Read-ScaleWorkerSamples $resourceSamples $conversionExecutable $recoveryExecutable
        if ((Get-FileHash -LiteralPath $resourceSamples -Algorithm SHA256).Hash -ine $traceHash) {
            throw "The worker resource trace changed while summarizing $Name"
        }
        $conversionSamples = @($observed['conversion'] | Where-Object { $_ })
        $recoverySamples = @($observed['recovery'] | Where-Object { $_ })
        $distinctRecovery = $conversionSamples.Count -eq 1 -and $recoverySamples.Count -eq 1 -and
            ($conversionSamples[0].process_id -ne $recoverySamples[0].process_id -or
                $conversionSamples[0].started_utc -ne $recoverySamples[0].started_utc)
        $verdict.sampled_workers = @{ trace_sha256 = $traceHash; conversion = $conversionSamples; recovery = $recoverySamples
            separate_recovery_observed = if ($recoveryExecutable) { $distinctRecovery } }
        $originalOutput = if ($verdict.Contains('interrupted_at')) { 'interrupted-stdout.log' } else { 'stdout.log' }
        $originalLog = Join-Path $records $originalOutput
        if (Test-Path -LiteralPath $originalLog -PathType Leaf) {
            $printedConversion = Select-String -LiteralPath $originalLog -Pattern '^To recover: ntfs2refs --recover "(.+)" --recovery-sha256 [0-9a-f]{64}$' | Select-Object -Last 1
            if ($printedConversion) {
                try {
                    $verdict.payload_supply = Invoke-Command -Session $session -ScriptBlock $readPayloadSupply `
                        -ArgumentList $working, $printedConversion.Matches[0].Groups[1].Value -ErrorAction Stop
                } catch {
                    $verdict.payload_supply_error = $_.Exception.Message
                    Say "Could not read routed payload measurements: $($verdict.payload_supply_error)"
                }
            }
        }
    }
    if ($verdict.Contains('recovery_arguments') -and (Test-Path -LiteralPath $stderr)) {
        $recoveryResources = [ordered]@{}
        Add-WorkerLedgerEvidence $recoveryResources (Get-Content -LiteralPath $stderr -Encoding UTF8)
        if ($recoveryResources.Count) { $verdict.recovery_resources = $recoveryResources }
    }
    if ($SampleStacks) {
        try { Copy-Item -FromSession $session -LiteralPath "$guestRoot\stacks.txt" -Destination $records } catch { Say "could not collect stacks.txt: $($_.Exception.Message)" }
    }
    if (-not $ended) { $verdict.outcome = 'converter-timed-out'; throw "the converter did not end within $TimeoutMinutes minutes" }
    if ($run.worker_error) { throw "guest worker failed: $($run.worker_error)" }
    $errorLine = ''
    if (Test-Path -LiteralPath $stderr) { $errorLine = [string](Get-Content -LiteralPath $stderr -Encoding UTF8 | Where-Object { $_ -match '^error:' } | Select-Object -Last 1) }
    $refsField = { param($label) if ($run.refsinfo -match "(?m)^\s*$label\s*:\s*(\S+)") { $Matches[1] } else { $null } }
    $verdict.converter = [ordered]@{ exit = $run.exit; seconds = $run.seconds; error = $errorLine }
    # What the run said it would ask Windows for, and what Windows then calls the volume.
    $stdout = Join-Path $records 'stdout.log'
    $said = { param($pattern) if (Test-Path -LiteralPath $stdout) { $line = [string](Get-Content -LiteralPath $stdout -Encoding UTF8 | Where-Object { $_ -match $pattern } | Select-Object -Last 1); if ($line -match $pattern) { $Matches[1].Trim() } } }
    $verdict.target.requested = & $said '^Requested target: (.+?)\s*\(ReFS,'
    $verdict.target.windows_reports = & $said '^Windows reports the converted source: (.+?);'
    $verdict.volume_after = [ordered]@{ filesystem = $run.filesystem; label = $run.label; health = $run.health; mounted = $run.mounted; disk_offline = $run.offline; disk_read_only = $run.read_only
        partition_bytes = $run.partition_bytes
        refs_version = & $refsField 'REFS Volume Version'; refs_bytes_per_cluster = & $refsField 'Bytes Per Cluster'; refs_bytes_per_sector = & $refsField 'Bytes Per Sector' }
    if ($measureResources) { $verdict.volume_after.observed_format = $run.observed_format }
    Say "converter exit $($run.exit) after $($run.seconds) s; V: is $($run.filesystem) '$($run.label)' $($run.health)$(if ($run.filesystem -eq 'ReFS') { ", ReFS $($verdict.volume_after.refs_version), $($verdict.volume_after.refs_bytes_per_cluster)-byte clusters" })"
    if ($errorLine) { Say $errorLine }

    # A converted volume is compared with the listing's allowances; a source
    # that the converter refused must list exactly as it did.
    # (Exit 6: converted, and the run's own listings differ.)
    $converted = $run.exit -in $(if ($CompareListing) { 0, 6 } else { 0 }) -and $run.filesystem -eq 'ReFS'
    $returned = $run.filesystem -eq 'NTFS' -and $run.mounted -and -not $run.offline -and -not $run.read_only
    $listing = 'not-compared'
    if ($converted -or $returned) {
        # A run says before it begins whether it sets the directories' case-sensitive marks on the new volume. One that
        # said it does not is held to exactly that: a mark that is gone is counted, not a difference. One that carries
        # the mark over gets the plain comparison, where a directory that lost its mark differs. (A run that was stopped
        # said it before it was stopped.)
        $marksLeft = [bool](@($stdout, (Join-Path $records 'interrupted-stdout.log')) | Where-Object { Test-Path -LiteralPath $_ } |
            Where-Object { Select-String -LiteralPath $_ -SimpleMatch -Pattern 'The converter does not set the mark on the new volume' -Quiet } | Select-Object -First 1)
        $publication = if ($CorruptPlainReportOnRecovery) { $verdict.recovery_arguments[1] }
        $compared = Invoke-Command -Session $session -ArgumentList $guestRoot, (-not $converted), $shortNamesDropped, $marksLeft, $working, $publication -ScriptBlock {
            param($root, $exact, $dropped, $marksLeft, $working, $publication)
            $listed = & "$root\lab-volume-manifest.exe" capture --root 'V:\' --output "$root\manifest-after.jsonl" 2>&1
            if ($LASTEXITCODE -ne 0) { return [pscustomobject]@{ stage = 'capture-after'; exit = $LASTEXITCODE; differences = $null; baseline = $null; listed = ($listed -join ' '); summary = '' } }
            # The run's record of what it made plain files, if it made any:
            # those objects are held by the content verdict, apart.
            if ($publication) {
                $publication = [IO.Path]::GetFullPath($publication)
                $runFolder = Split-Path -Parent $publication
                if ((Split-Path -Leaf $publication) -cne 'conversion' -or
                    (Split-Path -Parent $runFolder) -ine [IO.Path]::GetFullPath($working).TrimEnd('\')) {
                    throw 'Recovery publication is outside the conversion runs of the fixture'
                }
                $runFolders = @($runFolder)
            } else {
                $runFolders = @(Get-ChildItem -LiteralPath $working -Directory -ErrorAction SilentlyContinue |
                    Sort-Object LastWriteTime -Descending | ForEach-Object FullName)
            }
            $ledger = if (-not $exact) {
                $runFolders | ForEach-Object { Join-Path $_ 'plain-conversions.json' } | Where-Object { Test-Path -LiteralPath $_ } | Select-Object -First 1
            }
            if ($ledger) { Copy-Item -LiteralPath $ledger -Destination "$root\plain-conversions.json" -Force }
            # A run that downloaded cloud placeholders before the freeze
            # changed the volume then, and listed it itself afterwards
            # (--compare-listing): that listing is the one the new volume is
            # held to, and a rolled-back one too (the downloads are not undone);
            # the harness's own, from before the downloads, is kept.
            $before = "$root\manifest-before.jsonl"
            $run = $runFolders | Where-Object { Test-Path -LiteralPath (Join-Path $_ 'plain-prefreeze-after.json') } | Select-Object -First 1
            if ($run -and (Test-Path -LiteralPath "$run\plain-prefreeze-after.json") -and (Test-Path -LiteralPath "$run\listing-before.jsonl")) {
                Copy-Item -LiteralPath "$run\listing-before.jsonl" -Destination "$root\manifest-before-downloaded.jsonl" -Force
                $before = "$root\manifest-before-downloaded.jsonl"
            }
            $arguments = @('compare'); if ($exact) { $arguments += '--exact' } else { if ($dropped) { $arguments += '--short-names-dropped' }; if ($marksLeft) { $arguments += '--case-marks-not-carried' } }
            if ($ledger) { $arguments += @('--plain-ledger', "$root\plain-conversions.json") }
            $arguments += @('--before', $before, '--after', "$root\manifest-after.jsonl", '--report', "$root\manifest-report.json")
            $summary = & "$root\lab-volume-manifest.exe" $arguments 2>&1
            $exit = $LASTEXITCODE; $differences = $null; $kinds = @{}; $plain = $null; $plainRows = @()
            if (Test-Path -LiteralPath "$root\manifest-report.json") {
                try {
                    $whole = Get-Content -Raw -LiteralPath "$root\manifest-report.json" | ConvertFrom-Json
                    # With a ledger the report has the listing and the content verdict apart.
                    $report = if ($whole.PSObject.Properties['listing']) { $whole.listing } else { $whole }
                    $differences = [int]$report.difference_count
                    foreach ($kind in $report.difference_kinds.PSObject.Properties) { $kinds[$kind.Name] = [int]$kind.Value }
                    if ($whole.PSObject.Properties['plain']) { $plain = $whole.plain }
                } catch { $differences = $null }
            }
            if ($ledger) {
                $plainRows = @((Get-Content -Raw -LiteralPath "$root\plain-conversions.json" | ConvertFrom-Json).rows | ForEach-Object { $kind = $_.kind; $_.paths | ForEach-Object { "$kind`t$_" } })
            }
            $shortBefore = @(Select-String -LiteralPath "$root\manifest-before.jsonl" -Pattern '"short_name":"' -SimpleMatch).Count
            $shortAfter = @(Select-String -LiteralPath "$root\manifest-after.jsonl" -Pattern '"short_name":"' -SimpleMatch).Count
            [pscustomobject]@{ stage = 'compare'; exit = $exit; differences = $differences; kinds = $kinds; listed = ($listed -join ' '); summary = ($summary -join ' ')
                baseline = (Split-Path -Leaf $before)
                short_before = $shortBefore; short_after = $shortAfter; short_dropped = $(if ($report -and $report.PSObject.Properties['short_names_dropped']) { [int]$report.short_names_dropped } else { 0 })
                marks_before = @(Select-String -LiteralPath "$root\manifest-before.jsonl" -Pattern '"case_sensitive":true' -SimpleMatch).Count
                marks_after = @(Select-String -LiteralPath "$root\manifest-after.jsonl" -Pattern '"case_sensitive":true' -SimpleMatch).Count
                marks_left = $(if ($report -and $report.PSObject.Properties['case_marks_not_carried']) { [int]$report.case_marks_not_carried } else { 0 })
                plain_ledger = [bool]$ledger; plain = $plain; plain_rows = $plainRows }
        }
        foreach ($leaf in 'manifest-after.jsonl', 'manifest-report.json', 'plain-conversions.json') {
            try { Copy-Item -FromSession $session -LiteralPath "$guestRoot\$leaf" -Destination $records -ErrorAction Stop }
            catch {
                if ($compared.stage -eq 'compare' -and ($CorruptPlainReportOnRecovery -or $compared.baseline -ceq 'manifest-before-downloaded.jsonl') -and
                    $leaf -in 'manifest-after.jsonl', 'manifest-report.json') { throw }
            }
        }
        if ($compared.baseline -ceq 'manifest-before-downloaded.jsonl') {
            Copy-Item -FromSession $session -LiteralPath "$guestRoot\manifest-before-downloaded.jsonl" -Destination $records -ErrorAction Stop
        }
        # Exit 0 with nothing counted is identical; exit 2 with a count is a
        # real difference; anything else is the listing tool failing.
        $listing = if ($compared.stage -eq 'compare' -and $compared.exit -eq 0 -and $compared.differences -eq 0) { 'identical' }
            elseif ($compared.stage -eq 'compare' -and $compared.exit -eq 2 -and $compared.differences -gt 0) { 'differs' } else { 'tool-failed' }
        # A volume with shadow copies or BitLocker holds files of Windows' own
        # that nothing may open. They count as differences because they could
        # not be read; when that is all there is, and as many before as after,
        # a refused volume is as unchanged as a listing can show. Only for a
        # refusal: on a converted volume every file has to be readable.
        if ($listing -eq 'differs' -and -not $converted -and @($compared.kinds.Keys).Count -eq 2 -and
            $compared.kinds['unreadable before'] -gt 0 -and $compared.kinds['unreadable before'] -eq $compared.kinds['unreadable afterwards']) {
            $listing = 'unreadable-both-times'
        }
        if ($shortNamesDropped -and $converted) {
            # A run that drops short names leaves none, and the comparison counted every one that was listed.
            $verdict.short_names = [ordered]@{ listed_before = $compared.short_before; listed_after = $compared.short_after; counted_as_dropped = $compared.short_dropped }
            Say "short names: $($compared.short_before) listed before, $($compared.short_after) after; $($compared.short_dropped) counted as dropped"
            if ($listing -eq 'identical' -and ($compared.short_after -ne 0 -or $compared.short_dropped -ne $compared.short_before)) { $listing = 'differs' }
        }
        if ($converted -and $compared.stage -eq 'compare' -and ($compared.marks_before -gt 0 -or $compared.marks_after -gt 0)) {
            # Directories marked case-sensitive: all of them afterwards where the run carries the mark over, none where it said it does not.
            $verdict.case_marks = [ordered]@{ run_said_not_set = $marksLeft; listed_before = $compared.marks_before; listed_after = $compared.marks_after; counted_as_not_carried = $compared.marks_left }
            Say "case-sensitive marks: $($compared.marks_before) listed before, $($compared.marks_after) after; $(if ($marksLeft) { "the run said it does not set them; $($compared.marks_left) counted as not carried" } else { 'the run carries them over' })"
            if ($listing -eq 'identical' -and $marksLeft -and ($compared.marks_after -ne 0 -or $compared.marks_left -ne $compared.marks_before)) { $listing = 'differs' }
            if ($listing -eq 'identical' -and -not $marksLeft -and $compared.marks_after -ne $compared.marks_before) { $listing = 'differs' }
            if ($markRoot -and !$marksLeft) { $listing = 'differs'; Say 'Missing conversion warning for the marked NTFS root on V:\' }
        }
        if ($converted -and $compared.stage -eq 'compare') {
            # Objects made plain files: the content verdict has to pass for
            # each, and the ledger has to name exactly what the features
            # planted, no more and no fewer (kind and path).
            $made = if ($verdict.source.Contains('features')) { $verdict.source.features } else { $null }
            $planted = @($made | Where-Object { $_ } | ForEach-Object { $_.PSObject.Properties } | ForEach-Object { $_.Value } |
                Where-Object { $_ -is [psobject] -and $_.PSObject.Properties['plain'] } | ForEach-Object { $_.plain } | ForEach-Object { "$($_.kind)`t$($_.path)" } | Sort-Object)
            # System Volume Information below its own folders is not carried
            # over, whatever planted it (Windows itself, mostly): its rows are
            # held apart, and have to record what the features put there.
            $notCarriedKind = "system_volume_information_not_carried`t"
            $ledgered = @($compared.plain_rows | Where-Object { -not $_.StartsWith($notCarriedKind) } | Sort-Object)
            $systemRows = @($compared.plain_rows | Where-Object { $_.StartsWith($notCarriedKind) } | ForEach-Object { $_.Substring($notCarriedKind.Length) } | Sort-Object)
            $featureValues = @($made | Where-Object { $_ } | ForEach-Object { $_.PSObject.Properties } | ForEach-Object { $_.Value } | Where-Object { $_ -is [psobject] })
            $notCarried = @($featureValues | Where-Object { $_.PSObject.Properties['not_carried'] } | ForEach-Object { $_.not_carried })
            $notCarriedUnder = @($featureValues | Where-Object { $_.PSObject.Properties['not_carried_under'] } | ForEach-Object { $_.not_carried_under })
            $unrecorded = @($notCarried | Where-Object { $_ -notin $systemRows }) + @($notCarriedUnder | Where-Object {
                    $under = "$_\"; -not @($systemRows | Where-Object { $_.StartsWith($under, [StringComparison]::OrdinalIgnoreCase) }).Count })
            $failures = if ($compared.plain) { [int]$compared.plain.failure_count } else { 0 }
            $verdict.plain = [ordered]@{ ledger = $compared.plain_ledger; planted = $planted; ledger_rows = $ledgered
                conversions = $(if ($compared.plain) { $compared.plain.conversions } else { $null }); failures = $failures
                ledger_is_what_was_planted = ((@($planted) -join "`n") -eq (@($ledgered) -join "`n"))
                system_not_carried = [ordered]@{ rows = $systemRows.Count; planted = $notCarried; planted_under = $notCarriedUnder; unrecorded = $unrecorded } }
            if ($planted.Count -or $ledgered.Count -or $compared.plain_ledger) {
                Say "plain conversions: $($ledgered.Count) in the ledger, $($planted.Count) planted; content verdict failures: $failures"
            }
            if ($systemRows.Count -or $notCarried.Count -or $notCarriedUnder.Count) {
                Say "System Volume Information not carried over: $($systemRows.Count) in the ledger; planted and not recorded: $(if ($unrecorded.Count) { $unrecorded -join ', ' } else { 'none' })"
            }
            if ($listing -eq 'identical' -and ($failures -ne 0 -or -not $verdict.plain.ledger_is_what_was_planted -or $unrecorded.Count)) { $listing = 'differs' }
        }
        if ($listing -eq 'identical' -and 'dedup' -in $Features) {
            $seed = @($verdict.source.features.dedup.seed_content)
            if ($seed.Count -ne 4) { throw 'Deduplication fixture did not report all four optimized seed files' }
            $seedAfter = @(Invoke-Command -Session $session -ArgumentList (,$seed) -ErrorAction Stop -ScriptBlock {
                param($seed)
                foreach ($file in $seed) {
                    if ($file.path -cnotmatch '^\\feature-dedup\\dedup-[1-4]\.bin$') {
                        throw "Unexpected deduplication seed path $($file.path)"
                    }
                    $actual = Get-FileHash -LiteralPath ('V:' + $file.path) -ErrorAction Stop
                    [pscustomobject]@{ path = $file.path; sha256 = $actual.Hash.ToLowerInvariant() }
                }
            })
            $verdict.dedup_content = @{ optimized_source = $seed; returned_volume = $seedAfter }
            foreach ($file in $seed) {
                $actual = @($seedAfter | Where-Object path -CEQ $file.path)
                if ($actual.Count -ne 1 -or $actual[0].sha256 -cne $file.sha256) {
                    $listing = 'differs'
                    Say "Independent data hash of $($file.path) differs after conversion or recovery"
                }
            }
        }
        if ($listing -eq 'identical' -and 'wof' -in $Features) {
            $wofReturned = @(Get-Content -LiteralPath (Join-Path $records 'manifest-after.jsonl') -Encoding UTF8 |
                Where-Object { $_ -match '"path":"\\\\feature-wof\\\\' })
            $verdict.wof_content = @{
                source = @($wofListed | ConvertFrom-Json | Where-Object { !$_.directory } | Select-Object path, wof_algorithm, bytes, sha256, streams)
                returned_volume = @($wofReturned | ConvertFrom-Json | Where-Object { !$_.directory } | Select-Object path, wof_algorithm, bytes, sha256, streams)
            }
        }
        $verdict.manifest = [ordered]@{ result = $listing; exact = (-not $converted); baseline = $compared.baseline; stage = $compared.stage; exit = $compared.exit; differences = $compared.differences; listed = $compared.listed; summary = $compared.summary }
        Say "listing after the run: $($compared.listed)"
        Say "before/after comparison$(if (-not $converted) { ', exact' }): $listing ($($compared.stage) exit $($compared.exit)): $($compared.summary)"
    }
    # The run stopped at the question about its plain conversions, declined.
    $plainDeclined = (Test-Path -LiteralPath $stdout) -and [bool](Select-String -LiteralPath $stdout -SimpleMatch -Pattern 'Cancelled: nothing is made plain without your agreement' -Quiet)
    $verdict.outcome = if ($StopDuringPreparation -and $PowerOffDuringPreparation) {
        # The same after the VM was turned off and started again: the NTFS volume must be back and list exactly as before.
        if ($run.exit -eq 0 -and $returned -and $listing -eq 'identical') { 'preparation-cancelled-after-power-off' }
        elseif ($run.exit -eq 0 -and $returned) { "preparation-cancelled-after-power-off-but-listing-$listing" }
        else { 'preparation-cancel-failed-after-power-off' }
    } elseif ($StopDuringPreparation -and $AfterStop -eq 'cancel') {
        # Nothing had been written: the NTFS volume must be back and list exactly as before.
        if ($run.exit -eq 0 -and $returned -and $listing -eq 'identical') { 'preparation-cancelled' }
        elseif ($run.exit -eq 0 -and $returned) { "preparation-cancelled-but-listing-$listing" }
        else { 'preparation-cancel-failed' }
    } elseif ($StopDuringPreparation) {
        # The new run must have been refused with the way back named, and that way must then have worked.
        if ($verdict.restart.exit -eq 0) { 'restart-was-not-refused' }
        elseif (-not $verdict.restart.names_the_way_back) { 'restart-refused-without-the-way-back' }
        elseif ($run.exit -eq 0 -and $returned -and $listing -eq 'identical') { 'restart-refused-then-cancelled' }
        elseif ($run.exit -eq 0 -and $returned) { "restart-refused-then-cancelled-but-listing-$listing" }
        else { 'restart-refused-then-cancel-failed' }
    } elseif (($InterruptAt -or $reviewStopped) -and $RecoverMode -eq 'rollback') {
        # A rollback returns the NTFS volume, which must list exactly as before.
        if ($run.exit -eq 0 -and $returned -and $listing -eq 'identical') { 'rolled-back' }
        elseif ($run.exit -eq 0 -and $returned) { "rolled-back-but-listing-$listing" }
        else { 'rollback-failed' }
    } elseif ($InterruptAt -or $reviewStopped) {
        if ($converted -and $listing -eq 'identical') { 'resumed' }
        elseif ($converted) { "resumed-but-listing-$listing" }
        else { 'resume-failed' }
    } elseif ($Diagnose -and $run.exit -in 0, 3) {
        # 0: every object examined, none failed. 3: failures were reported.
        if (-not $returned -or $listing -ne 'identical') { 'diagnose-changed-the-source' }
        elseif ($run.exit -eq 0) { 'diagnose-clean' } else { 'diagnose-found-failures' }
    } elseif ($converted) {
        switch ($listing) { 'identical' { 'converted' } 'differs' { 'converted-but-listing-differs' } default { 'converted-listing-tool-failed' } }
    } elseif ($run.exit -eq 0 -and $plainDeclined -and $returned -and $listing -eq 'identical') { 'plain-declined' }
    elseif ($run.exit -eq 0) { 'exit-0-but-not-refs' }
    elseif ($returned -and $listing -in 'identical', 'unreadable-both-times') { if ($ExpectRefusal -and $errorLine -match $ExpectRefusal) { 'refused-as-expected' } else { 'refused-source-unchanged' } }
    elseif ($returned) { "refused-source-listing-$listing" }
    elseif ($run.filesystem -eq 'ReFS') { 'failed-after-conversion' }
    else { 'failed-source-not-returned' }
    # A run that refuses or only diagnoses has to leave the partition as long
    # as it was. (A conversion of a partition that is not a multiple of
    # 64 MiB shortens it, and a run recovered to NTFS after that keeps the
    # shorter length; both say so.)
    if ($StopDuringPreparation) {
        # The cancellation has to say what the run that was cut off left in
        # the working directory, and how large it is.
        $left = [string](Get-Content -LiteralPath $stdout -Encoding UTF8 -ErrorAction SilentlyContinue | Where-Object { $_ -match '^The run that was cut off left its working files' } | Select-Object -Last 1)
        $verdict.cancellation_said_of_what_is_left = $left
        if ($left) { Say "the cancellation said: $left" }
        elseif ($verdict.outcome -in 'preparation-cancelled', 'preparation-cancelled-after-power-off', 'restart-refused-then-cancelled') { $verdict.outcome = "$($verdict.outcome)-without-naming-what-is-left" }
    }
    $reviewRecovery = $Review -and ($InterruptAt -or $reviewStopped)
    if ($reviewRecovery -or ($InterruptAt -and $verdict.outcome -in 'rolled-back', 'resumed')) {
        # Keep the recovery's own result as well as the independent listing.
        # A rollback after apply intent must report the frozen-source check.
        # Redirected input does not echo the answer or its newline. Require
        # the exact optional prompt and the output shape drive_resource uses.
        $recordsLine = & $said '^(?:Proceed with this resource-profile recovery\? \[y/N\] )?Recovery completed\. Records: ([a-z]:\\ntfs2refs-recovery-[0-9a-f]{32})\s*$'
        $result = $null
        if ($recordsLine) {
            # (A record that cannot be read is one that does not say it: the outcome set above must not stand on an error here.)
            try {
                $result = Invoke-Command -Session $session -ArgumentList "$recordsLine" -ErrorAction Stop -ScriptBlock { param($directory) $file = Join-Path $directory 'result.json'; if (Test-Path -LiteralPath $file) { [string](Get-Content -LiteralPath $file -Raw -Encoding UTF8) } }
                if ($result) { [IO.File]::WriteAllText((Join-Path $records 'recovery-result.json'), "$result", [Text.UTF8Encoding]::new($false)) }
            } catch { $result = $null; Say "the recovery's record could not be read: $($_.Exception.Message)" }
        }
        $parsed = try { "$result" | ConvertFrom-Json } catch { $null }
        $verified = if ($parsed -and $parsed.PSObject.Properties['source_fingerprint_verified'] -and
            $parsed.source_fingerprint_verified -is [bool]) { $parsed.source_fingerprint_verified } else { $null }
        $verdict.recovery_result = [ordered]@{ records = "$recordsLine"; direction = $(if ($parsed -and $parsed.PSObject.Properties['direction']) { "$($parsed.direction)" } else { $null }); source_fingerprint_verified = $verified }
        if ($parsed -and $parsed.PSObject.Properties['verified_source_free_bytes']) {
            $verdict.recovery_result.verified_source_free_bytes = $parsed.verified_source_free_bytes
        }
        $direction = $verdict.recovery_result.direction
        if ($direction) {
            Say "the recovery's own record gives direction $direction"
            if ($null -ne $verified) { Say "the recovery reports source_fingerprint_verified=$verified" }
            if (($verdict.outcome -eq 'resumed' -and $direction -ne 'resume') -or
                ($verdict.outcome -eq 'rolled-back' -and $direction -ne 'rollback')) {
                $verdict.outcome = 'recovery-direction-disagrees'
            }
        } else {
            Say "no recovery direction was available from the recovery record"
        }
        if (($reviewRecovery -or $InterruptAt -match '^(apply-|verify-)') -and
            $verdict.outcome -eq 'rolled-back' -and $verified -ne $true) {
            $verdict.outcome = 'rolled-back-without-the-fingerprint-check'
        }
    }
    $lengthBefore = $verdict.source.observed.partition_bytes; $lengthAfter = $verdict.volume_after.partition_bytes
    if ($lengthBefore -and $lengthAfter -and $lengthAfter -ne $lengthBefore) {
        $verdict.source.partition_bytes_changed_by = $lengthAfter - $lengthBefore
        Say "the partition's length changed by $($lengthAfter - $lengthBefore) bytes ($lengthBefore -> $lengthAfter)"
        if ($verdict.outcome -in 'refused-source-unchanged', 'refused-as-expected') { $verdict.outcome = 'refused-after-shrinking-the-partition' }
        elseif ($verdict.outcome -in 'diagnose-clean', 'diagnose-found-failures') { $verdict.outcome = 'diagnose-changed-the-source' }
    }
    if ($ntfs12Any -and "$($verdict.outcome)" -notmatch '^(converted|resumed)') {
        # Windows makes the TxF resource manager's files on an NTFS 1.2
        # volume while the run reads it: every record from 16 on, whole, as
        # the disk holds them once the run is over (where it is still NTFS:
        # not after a conversion, whose volume is ReFS).
        try {
            $afterRun = Invoke-Command -Session $session -ArgumentList $guestRoot, $sourceDisk, $sourceOffset -ScriptBlock {
                param($root, $number, $offset)
                $tool = [scriptblock]::Create((Get-Content -LiteralPath "$root\rawntfs.ps1" -Raw))
                (@(& $tool -DiskNumber $number -PartitionOffset $offset -Action read-headers -Records ([long[]](16..255)) -SampleAll) | Select-Object -Last 1)
            }
            [IO.File]::WriteAllText((Join-Path $records 'ntfs12-after-run.json'), "$afterRun", [Text.UTF8Encoding]::new($false))
            Say "ntfs12: the records after the run are in ntfs12-after-run.json"
        } catch { Say "ntfs12: the records after the run could not be read: $($_.Exception.Message)" }
    }
    if ($lfs2 -or $ntfs30) {
        # What the run recorded of the volume it was given, from its working
        # directory (removed when the attempt ends): any NTFS upgrade it had
        # Windows make (ntfs-version-intent.json, ntfs-version-after.json),
        # and the LFS version of the restart pages it read at its freeze,
        # wherever a record of its own names one.
        $recorded = Invoke-Command -Session $session -ArgumentList $working -ScriptBlock {
            param($working)
            $files = @(Get-ChildItem -LiteralPath $working -Recurse -File -Filter '*.json' -ErrorAction SilentlyContinue)
            $newest = { param($leaf) $files | Where-Object Name -EQ $leaf | Sort-Object LastWriteTimeUtc | Select-Object -Last 1 }
            $intent = & $newest 'ntfs-version-intent.json'; $after = & $newest 'ntfs-version-after.json'
            $lfs = @($files | Where-Object Length -LT 64MB | Select-String -Pattern '"lfs_version"\s*:\s*"(\d+\.\d+)"' -ErrorAction SilentlyContinue |
                ForEach-Object { $_.Matches[0].Groups[1].Value } | Select-Object -Unique)
            [pscustomobject]@{ intent = if ($intent) { [IO.File]::ReadAllText($intent.FullName) } else { $null }; intent_path = if ($intent) { $intent.FullName } else { $null }
                after = if ($after) { [IO.File]::ReadAllText($after.FullName) } else { $null }; after_path = if ($after) { $after.FullName } else { $null }
                lfs_versions = $lfs }
        }
        $passed = $verdict.outcome -in 'converted', 'resumed'
        if ($ntfs30) {
            foreach ($leaf in 'intent', 'after') {
                if ($recorded.$leaf) { [IO.File]::WriteAllText((Join-Path $records "ntfs-version-$leaf.json"), "$($recorded.$leaf)", [Text.UTF8Encoding]::new($false)) }
            }
            $from = try { ("$($recorded.intent)" | ConvertFrom-Json).ntfs_version_before } catch { $null }
            $to = try { ("$($recorded.after)" | ConvertFrom-Json).ntfs_version_after } catch { $null }
            $verdict.ntfs30.run_recorded = [ordered]@{ intent = $recorded.intent_path; from = $from; after = $recorded.after_path; to = $to }
            Say "ntfs30: the run $(if ($recorded.intent) { "recorded an upgrade from NTFS $from$(if ($recorded.after) { " and NTFS $to afterwards" })" } else { 'read the NTFS 3.0 volume as it was (no ntfs-version-intent.json)' })"
            # The converter reads NTFS 3.0 itself: a converted run with an
            # identical listing that never had Windows mount the volume for
            # an upgrade.
            if ($passed -and ($recorded.intent -or $recorded.after)) { $verdict.outcome = "$($verdict.outcome)-but-ntfs-upgrade-attempted" }
        }
        if ($lfs2) {
            $verdict.lfs2.run_read = @($recorded.lfs_versions)
            Say "lfs2: the run's records name LFS $(if (@($recorded.lfs_versions).Count) { @($recorded.lfs_versions) -join ' and ' } else { '(none of them names a version)' })"
            # (Only a version named, and not 2.0, is held against the run: a record of it may be kept where this does not look.)
            if ($passed -and @($recorded.lfs_versions).Count -and @($recorded.lfs_versions) -notcontains '2.0') { $verdict.outcome = "$($verdict.outcome)-but-run-read-lfs-$(@($recorded.lfs_versions) -join '-')" }
        }
    }
    if ($Siblings) { & $holdSiblings (& $said '^(This volume shares disk .*)$') }
    if ($Check) {
        # The check and the conversion have to agree: on whether the volume
        # is refused, and, when it is, on why.
        $refusedNow = $verdict.outcome -match '^refused'
        $wholeError = if (Test-Path -LiteralPath $stderr) { (Get-Content -LiteralPath $stderr -Encoding UTF8) -join "`n" } else { '' }
        $same = @($verdict.check.refusals | Where-Object { $_ -and $wholeError.Contains($_.Substring(0, [Math]::Min(60, $_.Length))) }).Count -gt 0
        # Exit 7: nothing refused, once the list of objects made plain is agreed.
        # Exit 7 with a list of cloud placeholders to leave out: an
        # unattended run that does not agree to leave them out
        # (-LeaveOutCloud) is refused for exactly that, which the check
        # said it would be.
        $leaveOutRefused = $refusedNow -and [bool]$leaveOutSha -and -not $LeaveOutCloud -and $verdict.outcome -eq 'refused-as-expected' -and ("$errorLine" -match 'leave-out-cloud')
        $verdict.check.agrees = switch ($verdict.check.exit) { 0 { -not $refusedNow } 3 { $refusedNow } 7 { $(if ($AcceptPlain) { (-not $refusedNow) -or $leaveOutRefused } else { $null }) } default { $null } }
        $verdict.check.named_the_same_refusal = if ($verdict.check.exit -eq 3 -and $refusedNow) { $same } else { $null }
        Say "check and run: $(if ($null -eq $verdict.check.agrees) { 'the check was inconclusive' } elseif ($verdict.check.agrees) { 'agree' } else { 'DISAGREE' })$(if ($null -ne $verdict.check.named_the_same_refusal) { "; the same refusal: $($verdict.check.named_the_same_refusal)" })"
        if ($verdict.check.agrees -eq $false) { $verdict.outcome = "$($verdict.outcome)-but-check-disagreed" }
        elseif ($verdict.check.named_the_same_refusal -eq $false) { $verdict.outcome = "$($verdict.outcome)-but-check-named-another-refusal" }
        if ($verdict.outcome -ceq 'converted' -and !$InterruptAt -and !$Review) {
            $timeLines = @($verdict.check.takes | Where-Object { $_ -match '^\s*Time:' })
            if ($timeLines.Count -eq 1 -and $timeLines[0] -match '^\s*Time:\s+(?:roughly|planning estimate) (\d+) (s|min) to (\d+) (s|min)\b') {
                $low = [int64]$Matches[1] * $(if ($Matches[2] -eq 'min') { 60 } else { 1 })
                $high = [int64]$Matches[3] * $(if ($Matches[4] -eq 'min') { 60 } else { 1 })
                $verdict.time_estimate = [ordered]@{ displayed_low_seconds = $low; displayed_high_seconds = $high
                    conversion_seconds = $run.seconds; estimate_text = $timeLines[0].Trim() }
            }
        }
    }
    if ($CompareListing) {
        $own = & $said '^(The volume (?:lists as it did before the conversion|does NOT list as it did before the conversion).*)$'
        $ownSame = "$own" -match '^The volume lists as it did'
        $verdict.own_listing = [ordered]@{ exit = $run.exit; identical = $ownSame; said = "$own" }
        Say "the run's own comparison: $(if ($own) { $own.Substring(0, [Math]::Min(260, $own.Length)) } else { 'not printed' })"

        if ($converted -and ($ownSame -ne ($listing -eq 'identical') -or ($run.exit -eq 0) -ne $ownSame)) { $verdict.outcome = "$($verdict.outcome)-but-own-listing-disagreed" }
    }
    if ($verdict.target.requested) { Say "target: the run asked for '$($verdict.target.requested)'; Windows reports '$($verdict.target.windows_reports)'" }
    if ($ExpectTarget -and $verdict.outcome -eq 'converted' -and "$($verdict.target.windows_reports)" -notmatch $ExpectTarget) { $verdict.outcome = 'converted-but-target-differs' }
    if ($ExpectMajorityPayload) {
        $measuredPayloadPath = Get-MajorityPayloadPath $verdict['payload_supply']
        $matched = $measuredPayloadPath -ceq $ExpectMajorityPayload
        $verdict.payload_path = @{ expected = $ExpectMajorityPayload; observed = $measuredPayloadPath; matches = $matched }
        if (!$matched -and $verdict.outcome -in 'converted', 'resumed', 'rolled-back') {
            Say "Expected a $ExpectMajorityPayload payload majority; verified supply reports $measuredPayloadPath"
            $verdict.outcome = "$($verdict.outcome)-but-payload-path-unproven"
        }
    }
    if ($VssProvider -eq 'answering') {
        # The provider is passed over, and the check and the run each say so by its name.
        $named = '^Note: A shadow-copy \(VSS\) provider .*' + [regex]::Escape("`"$($verdict.vss_provider.name)`"") + '.*full backup'
        # A run that was stopped said it before it was stopped; its recovery asks nothing of the kind.
        $spoken = @($stdout, (Join-Path $records 'interrupted-stdout.log'), (Join-Path $records 'review-stdout.log')) | Where-Object { Test-Path -LiteralPath $_ }
        $verdict.vss_provider.note_in_run = [bool]($spoken | ForEach-Object { Get-Content -LiteralPath $_ -Encoding UTF8 } | Where-Object { $_ -match $named } | Select-Object -First 1)
        if ($Check) { $verdict.vss_provider.note_in_check = [bool]($checked.text | Where-Object { $_ -match $named } | Select-Object -First 1) }
        Say "provider note: in the run's output $($verdict.vss_provider.note_in_run)$(if ($Check) { ", in the check's $($verdict.vss_provider.note_in_check)" })"
        if ($verdict.outcome -in 'converted', 'resumed', 'rolled-back', 'diagnose-clean' -and (-not $verdict.vss_provider.note_in_run -or ($Check -and -not $verdict.vss_provider.note_in_check))) {
            $verdict.outcome = "$($verdict.outcome)-without-the-provider-note"
        }
    }
    if ($Acceptance -and $verdict.outcome -in 'converted', 'resumed') {
        # The listing shows what was carried over; this shows that the result
        # is a volume one can go on working with.
        $conversionOutcome = $verdict.outcome
        $verdict.outcome = "$conversionOutcome-but-use-failed"
        $use = Invoke-UseTest $guestRoot
        if ($use.passed) { $verdict.outcome = $conversionOutcome }
        if ($Siblings) { & $holdSiblings $null -AfterUse }
    }
    if ($ReleaseTakenMemoryAfterSeconds -gt 0 -and $verdict.outcome -in 'converted','resumed','rolled-back' -and
        (!$verdict.Contains('memory_taken') -or !$verdict.Contains('memory_returned_utc'))) {
        $verdict.outcome = "$($verdict.outcome)-without-memory-transition"
    }
} catch {
    $verdict.error = "$($_.Exception.Message)"
    if ($verdict.outcome -eq 'harness-error') { $KeepVolume = $true }
    Say "error: $($_.Exception.Message)"
} finally {
    if ($workerState.pending) {
        $verdict.cleanup_ok = $false
        $verdict.cleanup_deferred_for_worker = $workerState.pending
        Save-Verdict
        if ($session) { Remove-PSSession $session -ErrorAction SilentlyContinue }
        throw "Unconfirmed worker at $($workerState.pending). Leaving its disk, working files and providers alone. $($verdict['error'])"
    }
    if ($worker) { Remove-PSSession $worker -ErrorAction SilentlyContinue }
    if ($originalScratchDacl) {
        try {
            Invoke-Command -Session $session -ArgumentList $working, $originalScratchDacl -ErrorAction Stop -ScriptBlock {
                param($path, $sddl)
                $ErrorActionPreference = 'Stop'
                $acl = Get-Acl -LiteralPath $path
                $acl.SetSecurityDescriptorSddlForm($sddl, 'Access')
                Set-Acl -LiteralPath $path -AclObject $acl
                # Windows marks a DACL it has written as auto-inherited (AI).
                # The entries and the protection (P) have to be the same (#591).
                $entries = { $args[0] -replace '^D:(P?)(?:AR|AI)*', 'D:$1' }
                $now = (Get-Acl -LiteralPath $path).GetSecurityDescriptorSddlForm('Access')
                if ((& $entries $now) -cne (& $entries $sddl)) {
                    throw 'The EFS fixture scratch DACL differs from the original'
                }
            }
            $verdict.scratch_dacl_restored = $true
        } catch {
            $verdict.scratch_dacl_restore_error = "$_"
        }
    }
    if ($IntegrityRecords) {
        $verdict.outcome_before_integrity = $verdict.outcome
        try {
            if ($verdict.outcome -in 'converted', 'control-passed' -and -not $verdict['reboot_use']) {
                $verdict.outcome = 'integrity-reboot-incomplete'
            }
            $crashes = @(Save-IntegrityHostCrashes -VmId $VmId -Started $integrityStarted -Output $integrityStorage)
            $verdict.guest_bugchecks = $crashes.Count
            if ($crashes.Count) {
                $verdict.outcome = 'integrity-guest-bugcheck'
            }
            if (!$session -or $session.State -ne 'Opened') {
                if ($session) { Remove-PSSession -Session $session -ErrorAction SilentlyContinue }
                $session = $null
                $verdict.retention_connection = [ordered]@{}
                $session = Wait-IntegrityGuestSession $VmId $credential 2 -Observation $verdict.retention_connection
                $verdict.integrity_reconnected_for_retention = $true
            }
            if ($crashes.Count) {
                $verdict.guest_dumps_saved = Save-IntegrityGuestDumps -Session $session -Started $integrityStarted -Output $integrityStorage
            }
            $mounted = Get-IntegrityMountedVolume $session
            $detach = $null
            if ($verdict.outcome -in 'converted', 'control-passed' -and !$KeepVolume) {
                try {
                    if (!$mounted.partition -or !$integrityBeforeVolumes -or $mounted.partition.Guid -ne $integrityBeforeVolumes.partition) {
                        throw 'The mounted fixture partition differs from the original'
                    }
                    . "$PSScriptRoot\AcceptanceDetach.ps1"
                    $detach = Invoke-AcceptanceDetach -Session $session -Name $Name -Partition $mounted.partition.Guid -DiskNumber $mounted.partition.DiskNumber -AfterUse
                    $integrityDetached = $detach.verified_detached -eq $true
                    if (!$integrityDetached -or $detach.failure -or $detach.event_error -or $detach.event_reads -ne 2 -or
                        $detach.locked_and_dismounted -isnot [bool] -or !$detach.locked_and_dismounted) {
                        throw "Unverified fixture removal for $Name on disk $($mounted.partition.DiskNumber). $($detach.failure) $($detach.event_error)"
                    }
                } catch {
                    $verdict.integrity_detach_error = "$_"
                    $verdict.outcome = 'integrity-detach-incomplete'
                    $KeepVolume = $true
                }
            }
            $evidence = Save-IntegrityEvents -Session $session -Started $integrityStarted -GuestRoot $guestRoot -Output $integrityStorage -Acceptance $verdict['acceptance'] -BeforeVolumes $integrityBeforeVolumes -Mounted $mounted -Detach $detach -Snapshot $sourceSnapshot
            $verdict.integrity = $evidence
            if ($evidence.serious_count -and !$crashes.Count) { $verdict.outcome = 'integrity-event' }
            if (!$evidence.event_scope.completed -and $verdict.outcome -in 'converted', 'control-passed') { $verdict.outcome = 'integrity-observation-incomplete' }
            if ($verdict.outcome -in 'converted', 'control-passed' -and !$KeepVolume) {
                $detachFailures = @(Get-IntegrityDetachFailures $evidence.event_scope $evidence.events -RequireSnapshot:(!$NativeRefsControl))
                if ($detachFailures.Count) {
                    $verdict.integrity_detach_failures = $detachFailures
                    $verdict.outcome = 'integrity-detach-event'
                }
            }
            if ($verdict.outcome -notin 'converted', 'control-passed') {
                Save-IntegrityFailure -Session $session -Name $Name -GuestRoot $attemptGuestRoot -Output $integrityStorage -WorkingDirectory $privateScratch -Binding $captureBinding -Mounted $mounted -SkipDetach:($KeepVolume -or $null -ne $detach)
            }
        } catch {
            $verdict.integrity_error = "$_"
            $verdict.outcome_before_capture_failure = $verdict.outcome
            $verdict.outcome = 'integrity-capture-failed'
            # Keep the backing files when observation or evidence copying fails.
            $KeepVolume = $true
        }
    }
    try {
        if ($SiblingState) {
            # What -SiblingState set up outside the disk (a shadow copy goes
            # with it), noted in the attempt's first folder.
            Invoke-Command -Session $session -ArgumentList $attemptGuestRoot -ErrorAction Stop -ScriptBlock {
                param($root)
                if (Test-Path -LiteralPath "$root\sibling-holder.txt") {
                    Stop-Process -Id ([int](Get-Content -LiteralPath "$root\sibling-holder.txt" -Raw)) -Force -ErrorAction SilentlyContinue
                    Remove-Item -LiteralPath "$root\sibling-holder.txt" -Force
                }
                if (Test-Path -LiteralPath "$root\sibling-dumpfile.txt") {
                    $key = 'HKLM:\SYSTEM\CurrentControlSet\Control\CrashControl'; $was = "$(Get-Content -LiteralPath "$root\sibling-dumpfile.txt" -Raw)".Trim()
                    if ($was) { Set-ItemProperty -LiteralPath $key -Name DumpFile -Value $was -Type ExpandString } else { Remove-ItemProperty -LiteralPath $key -Name DumpFile -ErrorAction SilentlyContinue }
                    Remove-Item -LiteralPath "$root\sibling-dumpfile.txt" -Force
                }
            }
        }
        if ($DeletedWhileOpen) {
            # Whatever happened, nothing holds the volume when it is taken away.
            Invoke-Command -Session $session -ArgumentList $guestRoot -ErrorAction Stop -ScriptBlock {
                param($root)
                if (-not (Test-Path -LiteralPath "$root\deleted-held.txt")) { return }
                Set-Content -LiteralPath "$root\deleted-release.txt" -Value 'release'
                $id = [int]"$(Get-Content -LiteralPath "$root\deleted-held.txt" -Raw)".Trim()
                foreach ($try in 1..50) { if (-not (Get-Process -Id $id -ErrorAction SilentlyContinue)) { break }; Start-Sleep -Milliseconds 100 }
                Stop-Process -Id $id -Force -ErrorAction SilentlyContinue
            }
        }
        if ($VssProvider) {
            # The provider this attempt brought, as it noted it.
            $removed = Invoke-Command -Session $session -ArgumentList $guestRoot -ErrorAction Stop -ScriptBlock {
                param($root)
                $note = "$root\vss-provider.txt"
                if (-not (Test-Path -LiteralPath $note)) { return 'nothing of this attempt to remove' }
                $kind, $what = "$(Get-Content -LiteralPath $note -Raw)".Trim() -split ' ', 2
                Remove-Item -Path $what -Recurse -Force -ErrorAction SilentlyContinue
                $said = "registration removed: $(-not (Test-Path -Path $what))"
                Stop-Service -Name VSS -Force -ErrorAction SilentlyContinue
                Remove-Item -LiteralPath $note -Force
                "$said; providers now: $(@(& vssadmin.exe list providers 2>&1 | Where-Object { "$_" -match 'Provider name' }).Count)"
            }
            Say "shadow-copy provider: $removed"
        }
        if ($cloudFeatures) {
            # The lab provider: stopped, and its sync roots unregistered.
            # (The provider was copied to the attempt's own folder; a recovery
            # stages its converter in a folder below it.)
            $stopped = Invoke-Command -Session $session -ArgumentList $attemptGuestRoot, $cloudFeatures -ScriptBlock {
                param($root, $features)
                foreach ($feature in $features) {
                    Set-Content -LiteralPath "C:\n2r-cloud-backing\$feature.stop" -Value 'stop' -ErrorAction SilentlyContinue
                    $null = & "$root\lab-cloud-provider.exe" unregister --root "V:\feature-$feature\synced" 2>&1
                    "$feature unregistered: $LASTEXITCODE"
                }
            }
            Say "cloud provider: $($stopped -join '; ')"
        }
        if ($projfsFeatures) {
            # The lab ProjFS provider: stopped. Its virtualization root goes
            # with the volume.
            $stopped = Invoke-Command -Session $session -ArgumentList (, $projfsFeatures) -ScriptBlock {
                param($features)
                foreach ($feature in $features) {
                    Set-Content -LiteralPath "C:\n2r-projfs-backing\$feature.stop" -Value 'stop' -ErrorAction SilentlyContinue
                    "$feature asked to stop"
                }
            }
            Say "projfs provider: $($stopped -join '; ')"
        }
        # An ordinary use failure used to fall through to unconditional
        # image deletion. Keep the failed volume and its working directory
        # even if the guest disappeared before it could return a verdict.
        $ordinaryUse = !$IntegrityRecords -and $verdict['use_started']
        if ($ordinaryUse -and !(Test-CompletedFixtureUse $verdict)) {
            $KeepVolume = $true
            if ($verdict.outcome -in 'converted','resumed','control-passed') {
                $verdict.result = $verdict.outcome
                $verdict.outcome = 'use-observation-incomplete'
            }
        }
        # A successful conversion or recovery ends with the disk attached.
        # On a guest image close the tested partition and keep the
        # detach evidence before allowing deletion. The integrity gate
        # already verified its own detach after reboot.
        $restartRelease = $null
        $afterUse = ($Acceptance -or $NativeRefsControl) -and $verdict.outcome -in 'converted', 'resumed', 'control-passed' -and
            $verdict['acceptance'].passed
        $afterConversion = $verdict.outcome -eq 'converted' -and $verdict['manifest'].result -eq 'identical'
        $afterRecovery = ($verdict['interrupted_at'] -or $Review) -and $verdict.outcome -in 'resumed', 'rolled-back' -and
            $verdict['manifest'].result -eq 'identical'
        # A VM power cut has a separate proof that needs the NTFS source
        # mounted while Windows checks the abandoned shadow.
        $afterCancellation = $StopDuringPreparation -and !$PowerOffDuringPreparation -and
            $verdict.outcome -in 'preparation-cancelled','restart-refused-then-cancelled'
        $afterSiblings = $Siblings -and ($afterCancellation -or $verdict.outcome -in 'converted','resumed','rolled-back','control-passed') -and
            $verdict['siblings'].kept -and ($NativeRefsControl -or $verdict['manifest'].result -eq 'identical')
        if (!$KeepVolume -and !$IntegrityRecords -and !$hostDisk -and (!$WorkingMbr -or $SourceMbr) -and
            ($afterConversion -or $afterUse -or $afterRecovery -or $afterCancellation -or $afterSiblings)) {
            try {
                . "$PSScriptRoot\AcceptanceDetach.ps1"
                $fs = if ($afterCancellation -or $verdict.outcome -eq 'rolled-back') { 'NTFS' } else { 'ReFS' }
                if ($Siblings -and (!$fixturePeers -or !$afterSiblings)) { throw 'Unverified siblings before detach' }
                $guard = @{}
                $detachPartition = $fixturePartition
                if ($SourceMbr) {
                    if (!$captureBinding -or !$captureBinding.volume -or [bool]$captureBinding.beside -ne [bool]$MbrBeside) {
                        throw "Missing MBR volume identity before removing $Name on disk $sourceDisk"
                    }
                    # The control is formatted as ReFS and never converted.
                    $guard.MbrBinding = if ($NativeRefsControl) { $captureBinding } else { Get-MbrBindingAfterRun $captureBinding }
                    $detachPartition = [guid]::Empty
                }
                if ($afterCancellation) {
                    Assert-CancelledFixtureReturn $verdict
                    if (!$Siblings -and !$SourceMbr -and $container -eq 'vhdx') {
                        # Use the same bound NTFS lock as before an image copy.
                        if (!$captureBinding -or !$captureBinding.id) { throw "Missing NTFS binding for $Name" }
                        $guard.NtfsSnapshot = $captureBinding
                    }
                }
                $restart = $RestartForDetach -and $afterUse
                $record = Invoke-AcceptanceDetach $session $Name $detachPartition $sourceDisk $fs $fixturePeers $container -AfterUse:$afterUse -LeaveOffline:$restart @guard
                try {
                    if ($restart) {
                        $record | ConvertTo-Json -Depth 6 | Set-Content -LiteralPath (Join-Path $records 'acceptance-offline.json') -Encoding utf8
                        Assert-AcceptanceOffline $record $Name $fixturePartition $sourceDisk $fs $fixturePeers $container -AfterUse
                        if ($record.awaiting_restart -isnot [bool] -or !$record.awaiting_restart -or !$record.disk_id -or
                            $record.device_absent -or $record.verified_detached -or !$verdict.pre_use_system_record.record) {
                            throw "Missing offline or pre-use evidence for $Name"
                        }
                        Assert-FixtureRestartGuest $session $VmId
                        $before = Get-FixtureRestartState $session $record
                        $record.restart = @{ before=$before; anchor=$verdict.pre_use_system_record }
                        Say "Restarting the isolated control OS to release offline image $($record.image) on disk $sourceDisk."
                        $timer = [Diagnostics.Stopwatch]::StartNew()
                        $session = Restart-IntegrityGuest $session $VmId $credential $before.boot
                        $record.restart.elapsed_ms = $timer.ElapsedMilliseconds
                        Assert-FixtureRestartGuest $session $VmId
                        $record.restart.log = Read-FixtureRestartLog $session $verdict.pre_use_system_record
                        $record.restart.after = Get-FixtureRestartState $session $record -After
                        Confirm-FixtureRestart $record $verdict.acceptance
                    }
                } finally {
                    $record | ConvertTo-Json -Depth 8 | Set-Content -LiteralPath (Join-Path $records 'acceptance-detach.json') -Encoding utf8
                }
                Assert-AcceptanceDetach $record $Name $detachPartition $sourceDisk $fs $fixturePeers $container -AfterUse:$afterUse -MbrBinding $guard['MbrBinding']
                if ($guard['NtfsSnapshot'] -and ($record.locked_and_dismounted -isnot [bool] -or
                    !$record.locked_and_dismounted -or !$record.snapshot_file_id -or $record.disk_id -cne $captureBinding.id)) {
                    throw "Missing NTFS lock or disk identity while detaching $Name on disk $sourceDisk"
                }
                $integrityDetached = $true
                $verdict.acceptance_detach = @{ verified = $true; disk = $record.disk; partition = $record.partition
                    filesystem = $record.filesystem; detach_ms = $record.detach_ms; events = $record.events.Count }
                if ($restart) {
                    $restartRelease = @{ image=$record.image; disk=$record.disk; id=$record.disk_id
                        file_id=$before.file_id; scratch=$before.scratch
                        check=(Get-Content -Raw -LiteralPath "$PSScriptRoot\guest\Confirm-RestartImage.ps1" -ErrorAction Stop) }
                    $verdict.acceptance_detach.guest_restart_ms = $record.restart.elapsed_ms
                    if ($record.restart.after.release.query_error) {
                        Say "Verified the held image and empty provider list after $($record.restart.after.release.query_error)"
                    }
                    Say "Verified removal of $Name after guest restart. Storage events saved in acceptance-detach.json."
                } else { Say "verified detach of $Name in $($record.detach_ms) ms. Storage events saved in acceptance-detach.json." }
            } catch {
                $verdict.acceptance_detach = @{ verified = $false; error = "$_" }
                $verdict.outcome = 'acceptance-detach-failed'
                $KeepVolume = $true
                Say "fixture detach failed, keeping the backing file: $_"
            }
        }
        # A second problem during detach must not suppress a delayed
        # 50, 131 or 134. Preserve the original failure alongside this window.
        if ($ordinaryUse -and $verdict['acceptance']) {
            $useSucceeded = $verdict.outcome -in 'converted','resumed','control-passed'
            try {
                $window = Read-FixtureIntegrityWindow $session $verdict.acceptance.started_utc
                $verdict.use_integrity_window = $window
                if ($window.events.Count) {
                    if ($useSucceeded) {
                        $verdict.result = $verdict.outcome
                        $verdict.outcome = 'use-integrity-event'
                    }
                    $KeepVolume = $true
                    Say "ReFS event $($window.events[0].id) after use of V: in $Name. See use_integrity_window in verdict.json."
                }
            } catch {
                $KeepVolume = $true
                if ($useSucceeded) {
                    $verdict.result = $verdict.outcome
                    $verdict.outcome = 'use-observation-incomplete'
                }
                $verdict.use_integrity_error = "Checking ReFS integrity events after use of V: in $Name failed. $($_.Exception.Message)"
                Say $verdict.use_integrity_error
            }
        }
        if ($KeepVolume) {
            $verdict.retained_fixture = [ordered]@{
                image = $(if ($hostDisk) { $hostDisk } elseif ($container) { "S:\datalab\$Name.$container" })
                working_files = $privateScratch
                guest_records = $attemptGuestRoot
            }
            Say "Leaving the fixture and working files for $Name on VM $VmId. See retained_fixture in verdict.json."
        }
        if (-not $KeepVolume) {
            $guestContainer = if (!$hostDisk) { $container }
            $cancelled = if ($PowerOffDuringPreparation -and $guestContainer -eq 'vhdx' -and !$WorkingMbr -and !$SourceMbr) {
                Get-CancelledFixtureShadow $verdict $privateScratch $fixturePartition
            }
            $cleanupEvidence = Invoke-Command -Session $session -ArgumentList $Name, $privateScratch, $integrityDetached, $guestContainer, ([bool]$WorkingMbr), $cancelled, $afterCancellation, $restartRelease -ErrorAction Stop -ScriptBlock {
                param($name, $privateScratch, $integrityDetached, $container, $workingMbr, $cancelled, $afterCancellation, $restartRelease)
                if (Get-CimInstance Win32_Process -Filter "Name = 'ntfs2refs.exe'" -ErrorAction Stop) {
                    throw "A converter is running. Refusing to clean up $name."
                }
                function Confirm-CancelledShadow([string]$file, $proof, [string]$queryError) {
                    # A power cut can leave a shadow that Windows will not
                    # open as a disk. Require an exclusive file handle and
                    # prove that the only attached image is the NTFS source.
                    $hold = [IO.File]::Open($file, 'Open', 'Read', 'None')
                    try {
                        $disks = @(Get-Disk -ErrorAction Stop | Where-Object BusType -eq 'File Backed Virtual')
                        $source = @(Get-DiskImage -ImagePath $proof.source -ErrorAction Stop | Get-Disk -ErrorAction Stop)
                        $part = Get-Partition -DriveLetter V -ErrorAction Stop
                        if ($disks.Count -ne 1 -or $source.Count -ne 1 -or $source[0].IsSystem -or $source[0].IsBoot -or
                            !$source[0].UniqueId -or $source[0].Number -ne $proof.disk -or $disks[0].Number -ne $proof.disk -or
                            $source[0].UniqueId -cne $disks[0].UniqueId -or $disks[0].Location -ine $proof.source -or
                            $part.DiskNumber -ne $proof.disk -or [guid]$part.Guid -ne [guid]$proof.partition -or
                            ($part | Get-Volume -ErrorAction Stop).FileSystem -ne 'NTFS') {
                            throw 'Cannot establish the unique attached NTFS fixture'
                        }
                        [pscustomobject]@{ image = $file; query_error = $queryError; exclusive_read = $true
                            only_attached_image = $proof.source; disk = $proof.disk; partition = $proof.partition }
                    } finally { $hold.Dispose() }
                }
                function Close-DataFixtureFile([string]$file, [bool]$alreadyDetached) {
                    if ((Get-Item -LiteralPath $file -ErrorAction Stop).Attributes -band [IO.FileAttributes]::ReparsePoint) {
                        throw "Redirected fixture image $file"
                    }
                    if ($alreadyDetached -and $restartRelease) {
                        if ($file -ine $restartRelease.image) { throw "Unexpected restart fixture $file" }
                        # No detach retry. Recheck the original file, provider
                        # and disk inventory immediately before removal.
                        $final = & ([scriptblock]::Create($restartRelease.check)) $file $restartRelease.file_id $restartRelease.scratch $restartRelease.disk $restartRelease.id
                        if (!$final -or !$final.exclusive_read -or !$final.provider_empty -or $final.attached -or
                            $final.file_id -ine $restartRelease.file_id) { throw "Incomplete final restart check for $file" }
                        return $final
                    }
                    $phase = 'querying the attachment'
                    try {
                        if ((Get-DiskImage -ImagePath $file -ErrorAction Stop).Attached) {
                            if ($alreadyDetached) { throw "Previously detached fixture was mounted again at $file" }
                            $phase = 'detaching'
                            Dismount-DiskImage -ImagePath $file -ErrorAction Stop | Out-Null
                        }
                        $phase = 'verifying detach'
                        if ((Get-DiskImage -ImagePath $file -ErrorAction Stop).Attached) { throw "Still attached at $file" }
                    } catch {
                        $detail = "Windows reported an error while $phase for $file during cleanup of $name. $($_.Exception.Message.Trim()) ($($_.FullyQualifiedErrorId))"
                        if ($phase -eq 'querying the attachment' -and !$alreadyDetached -and $cancelled -and
                            $file -ieq $cancelled.shadow -and $_.FullyQualifiedErrorId -eq 'HRESULT 0x80070005,Get-DiskImage') {
                            try { Confirm-CancelledShadow $file $cancelled $detail; return }
                            catch { throw "$detail Independent detach check failed. $($_.Exception.GetBaseException().Message)" }
                        }
                        throw $detail
                    }
                }
                function Remove-DataFixtureFile([string]$leaf, [bool]$alreadyDetached) {
                    $file = Join-Path 'S:\datalab' $leaf
                    if ((Split-Path -Parent ([IO.Path]::GetFullPath($file))) -ine 'S:\datalab' -or
                        (Get-Item -LiteralPath 'S:\datalab' -ErrorAction Stop).Attributes -band [IO.FileAttributes]::ReparsePoint) {
                        throw "Unexpected fixture image path $file"
                    }
                    if ($restartRelease -and $alreadyDetached -and !(Test-Path -LiteralPath $file -PathType Leaf -ErrorAction Stop)) {
                        throw "Missing restart fixture $file before cleanup"
                    }
                    if (Test-Path -LiteralPath $file) {
                        Close-DataFixtureFile $file $alreadyDetached
                        Remove-Item -LiteralPath $file -Force -ErrorAction Stop
                        if (Test-Path -LiteralPath $file) { throw "Detached fixture backing file remains at $file" }
                    }
                }
                if ($privateScratch) {
                    $parent = if ($workingMbr) { 'M:\runs' } else { 'S:\datalab\runs' }
                    $directory = Get-Item -LiteralPath $privateScratch -ErrorAction Stop
                    $base = Get-Item -LiteralPath $parent -ErrorAction Stop
                    if ($directory.Parent.FullName -ine $base.FullName -or $directory.Name -notmatch '^(job|efs-acl)-[0-9a-f]{32}$' -or
                        (($directory.Attributes -bor $base.Attributes) -band [IO.FileAttributes]::ReparsePoint) -or
                        @(Get-ChildItem -LiteralPath $directory.FullName -Recurse -Force -Attributes ReparsePoint -ErrorAction Stop).Count) {
                        throw "Unexpected private scratch cleanup directory $privateScratch"
                    }
                    foreach ($image in @(Get-ChildItem -LiteralPath $directory.FullName -File -Recurse -Filter '*.vhdx' -ErrorAction Stop)) {
                        # Cancellation itself must have detached its shadow.
                        # Never conceal a failed guarded detach by forcing it here.
                        Close-DataFixtureFile $image.FullName $afterCancellation
                    }
                    Remove-Item -LiteralPath $directory.FullName -Recurse -Force -ErrorAction Stop
                    if (Test-Path -LiteralPath $privateScratch) { throw "Working files remain in $privateScratch" }
                }
                if ($container -in 'vhdx','vhd') { Remove-DataFixtureFile "$name.$container" $integrityDetached }
                if ($workingMbr) { Remove-DataFixtureFile "$name-work.vhdx" $false }
            }
            if ($restartRelease) {
                if (!$cleanupEvidence -or !$cleanupEvidence.exclusive_read -or !$cleanupEvidence.provider_empty) {
                    throw "No final attachment check recorded for $($restartRelease.image)"
                }
                $verdict.acceptance_detach.final_release = $cleanupEvidence
            } elseif ($cleanupEvidence) {
                $verdict.cancelled_shadow_detach = $cleanupEvidence | Select-Object image,query_error,exclusive_read,only_attached_image,disk,partition
                Say "$($cleanupEvidence.query_error) Verified the cancelled working image by exclusive read and disk inventory."
            }
            if ($hostDisk) {
                Get-VMHardDiskDrive -VM $vm | Where-Object Path -EQ $hostDisk | Remove-VMHardDiskDrive
                Remove-Item -LiteralPath $hostDisk -Force
            }
        } elseif ($hostDisk) { Say "kept: the 4Kn disk stays attached to the VM ($hostDisk)" }
        $verdict.cleanup_ok = -not $KeepVolume -and -not $verdict['scratch_dacl_restore_error']
    } catch {
        $verdict.cleanup_ok = $false
        $verdict.cleanup_error = $_.Exception.Message
        Say "cleanup failed: $($verdict.cleanup_error)"
    }
    if ($lfs2) {
        # NtfsDisableLfsDowngrade as it was before the attempt, as the attempt noted it.
        if (-not $verdict.Contains('lfs2')) { $verdict.lfs2 = [ordered]@{} }
        try {
            $restored = Invoke-Command -Session $session -ArgumentList $attemptGuestRoot -ErrorAction Stop -ScriptBlock {
                param($root)
                $note = "$root\lfs-downgrade-was.txt"
                if (-not (Test-Path -LiteralPath $note)) { return 'nothing of this attempt to put back' }
                $was = "$(Get-Content -LiteralPath $note -Raw)".Trim()
                $key = 'HKLM:\SYSTEM\CurrentControlSet\Control\FileSystem'
                if ($was -eq 'absent') { Remove-ItemProperty -LiteralPath $key -Name NtfsDisableLfsDowngrade -ErrorAction SilentlyContinue }
                else { Set-ItemProperty -LiteralPath $key -Name NtfsDisableLfsDowngrade -Value ([int]$was) -Type DWord }
                Remove-Item -LiteralPath $note -Force
                "put back ($was)"
            }
            $verdict.lfs2.restored = "$restored"
            Say "lfs2: NtfsDisableLfsDowngrade $restored"
            if ($lfs2Restarted) { Restart-ControlOs 'for NTFS to start again with NtfsDisableLfsDowngrade as it was' }
        } catch { $verdict.lfs2.restored = "FAILED: $($_.Exception.Message)"; Say "lfs2: NtfsDisableLfsDowngrade could not be put back: $($_.Exception.Message)" }
    }
    if ($IntegrityRecords -and $verdict['cleanup_ok'] -eq $true -and $verdict.outcome -in 'converted', 'control-passed') {
        try {
            $snapshot = Join-Path $integrityStorage 'before.vhdx'
            if (Test-Path -LiteralPath $snapshot) { Remove-Item -LiteralPath $snapshot -Force -ErrorAction Stop }
        } catch {
            $verdict.cleanup_ok = $false
            Say "cleanup failed: $($_.Exception.Message)"
        }
    }
    if ($verdict['source'] -and $verdict.source['search_indexer_stopped']) {
        # (A control OS that has been restored or replaced has its own setting.)
        try {
            Invoke-Command -Session $session -ArgumentList $verdict.source.search_indexer_stopped -ErrorAction Stop -ScriptBlock {
                param($startType)
                Set-Service -Name WSearch -StartupType $startType -ErrorAction Stop
                Start-Service -Name WSearch -ErrorAction Stop
            }
            $verdict.source.search_indexer_restored = $true
        } catch {
            $verdict.source.search_indexer_restored = $false
            Say "Windows Search could not be started again in the control OS: $($_.Exception.Message)"
        }
    }
    # A failed connection can leave no session. Save the original failure
    # and retained fixture paths even when closing the transport would fail.
    try { Save-Verdict }
    finally { if ($session) { Remove-PSSession -Session $session -ErrorAction SilentlyContinue } }
    Say "outcome: $($verdict.outcome). Records: $records"
}
$verdict.outcome
