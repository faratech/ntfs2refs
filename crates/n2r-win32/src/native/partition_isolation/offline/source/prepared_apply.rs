//! Cold Windows-prepared AP activation. Actual opaque boot/J/source owners,
//! no PE-fresh NTFS witness, JSON certificate, GPT repin or replay shortcut.
use super::paged::{
    self, OfflineAppliedJournalObservation, OfflineClosedJournalObservation, OfflinePagedWriter,
    OfflineSourceApplyGate, OfflineTerminalKind,
};
use super::prepared::{OfflinePreparedJournalQualification, OfflinePreparedSource};
use super::*;
use crate::native::{
    HeldPagedWritePolicy, paged_recovery::PagedRecoveryPins, recovery_boot::RecoveryBootGuard,
};
use crate::reference_file::ReferenceFileSnapshot;
use std::os::windows::io::AsRawHandle;

pub(super) struct PreparedPublicationPin {
    snapshot: ReferenceFileSnapshot,
    sha256: [u8; 32],
    file_handle: usize,
}
impl PreparedPublicationPin {
    pub(super) fn from_closed(
        qualification: &super::prepared_closed::OfflinePreparedClosedQualification,
        file: &File,
    ) -> Self {
        let facts = qualification.boot_guard_requirements();
        Self {
            snapshot: facts.sealed_publication_file.clone(),
            sha256: facts.sealed_publication_sha256,
            file_handle: file.as_raw_handle() as usize,
        }
    }
    pub(super) fn from_replay(
        qualification: &super::prepared_replay::OfflinePreparedReplayQualification,
        file: &File,
    ) -> Self {
        let facts = qualification.boot_guard_requirements();
        Self {
            snapshot: facts.sealed_publication_file.clone(),
            sha256: facts.sealed_publication_sha256,
            file_handle: file.as_raw_handle() as usize,
        }
    }
    fn from_actual(qualification: &OfflinePreparedJournalQualification, file: &File) -> Self {
        let facts = qualification.boot_guard_requirements();
        Self {
            snapshot: facts.sealed_publication_file.clone(),
            sha256: facts.sealed_publication_sha256,
            file_handle: file.as_raw_handle() as usize,
        }
    }
    pub(super) fn revalidate(
        &self,
        file: &mut File,
        pins: &PagedRecoveryPins<'_>,
        maximum: u64,
    ) -> io::Result<()> {
        crate::file_storage::require_readonly_access(file)?;
        require(
            file.as_raw_handle() as usize == self.file_handle,
            "prepared writer requires SAME actual held sealed outer file",
        )?;
        let before =
            crate::reference_file::observe_reference_file_handle_with_limit(file, maximum)?;
        let prefix = format!(
            "{}\\",
            pins.journal_binding
                .disk
                .volume_path()?
                .trim_end_matches('\\')
        );
        require(
            before == self.snapshot
                && before.file_bytes > 0
                && before.number_of_links == 1
                && before.volume_serial_number == pins.journal_identity.volume_serial_number
                && before
                    .final_path
                    .get(..prefix.len())
                    .is_some_and(|s| s.eq_ignore_ascii_case(&prefix)),
            "prepared same-held outer identity/native J volume changed",
        )?;
        require(
            crate::sha256_native::hash_range(file, 0, before.file_bytes)? == self.sha256
                && crate::reference_file::observe_reference_file_handle_with_limit(file, maximum)?
                    == before,
            "prepared same-held outer content changed",
        )
    }

    fn require_verify_before_handoff(
        &self,
        outer: &mut File,
        pins: &PagedRecoveryPins<'_>,
        maximum: u64,
    ) -> io::Result<()> {
        #[derive(serde::Deserialize)]
        struct CoreVersion {
            schema_version: u32,
            kind: String,
        }
        #[derive(serde::Deserialize)]
        struct BundleVersion {
            schema_version: u32,
            kind: String,
            core: CoreVersion,
        }
        self.revalidate(outer, pins, maximum)?;
        outer.seek(SeekFrom::Start(0))?;
        let bundle: BundleVersion =
            serde_json::from_reader(std::io::Read::by_ref(outer).take(self.snapshot.file_bytes))
                .map_err(io::Error::other)?;
        require(
            bundle.schema_version == 2
                && bundle.kind == crate::journal_file::PREPARED_VERIFY_FIRST_BUNDLE_KIND
                && bundle.core.schema_version == 2
                && bundle.core.kind == crate::journal_file::PREPARED_VERIFY_FIRST_CORE_KIND,
            "pending offline verification requires the authenticated v2 bundle protocol",
        )
    }
}
pub(super) struct PreparedWriteProtection<'a> {
    boot: &'a mut RecoveryBootGuard,
    outer: &'a mut File,
}
impl<'a> PreparedWriteProtection<'a> {
    pub(super) fn new(boot: &'a mut RecoveryBootGuard, outer: &'a mut File) -> Self {
        Self { boot, outer }
    }

    pub(super) fn revalidate(
        &mut self,
        token: &OfflineSourceOwnerToken,
        pin: &PreparedPublicationPin,
        pins: &PagedRecoveryPins<'_>,
        maximum: u64,
        events: &mut Vec<NativeEvent>,
    ) -> io::Result<()> {
        // After AP this deliberately checks boot/artifact/current source epoch,
        // never the stale all-OLD requirement used before activation.
        self.boot.require_current_boot(token, events)?;
        pin.revalidate(self.outer, pins, maximum)
    }
}
impl OfflinePreparedSource {
    pub fn verify_interrupted_handoff(
        &mut self,
        policy: &HeldPagedWritePolicy,
        journal: &mut File,
        pins: &PagedRecoveryPins<'_>,
        events: &mut Vec<NativeEvent>,
    ) -> io::Result<()> {
        paged::authenticate(
            &mut self.core,
            policy,
            journal,
            pins,
            crate::native::paged_recovery::PartitionJournalPhase::InterruptedHandoff,
            events,
        )
        .map(|_| ())
    }

    /// Root must first authenticate the held Windows READY bundle semantics and
    /// current metadata/extent fingerprint. SDK separately proves actual cold
    /// exclusion, same J/index/all-OLD and actual persistent recovery boot.
    #[allow(clippy::too_many_arguments)]
    pub fn qualify_guarded_paged_apply(
        &mut self,
        qualification: &OfflinePreparedJournalQualification,
        boot: &mut RecoveryBootGuard,
        policy: &HeldPagedWritePolicy,
        journal: &mut File,
        pins: &PagedRecoveryPins<'_>,
        outer: &mut File,
        events: &mut Vec<NativeEvent>,
    ) -> io::Result<OfflineSourceApplyGate> {
        require(
            !self.core.fresh
                && self.core.fresh_witness.is_none()
                && !self.core.gate_ever_issued
                && !self.core.writer_ever_issued
                && !self.core.poisoned,
            "prepared apply cannot reuse fresh/native or spent source ownership",
        )?;
        checkpoint(
            &self.core.sink,
            "offline-PREPARED-actual-boot-OLD-gate-opening",
            events,
        )?;
        let result = (|| {
            boot.require_before_writer(self, qualification, policy, journal, pins, outer, events)?;
            let publication = PreparedPublicationPin::from_actual(qualification, outer);
            publication.revalidate(outer, pins, self.core.env.budget.ram_bytes / 8)?;
            paged::qualify_prepared(&mut self.core, policy, journal, pins, publication, events)
        })();
        let drained = checkpoint(
            &self.core.sink,
            "offline-PREPARED-actual-boot-OLD-gate-closed",
            events,
        );
        match (result, drained) {
            (Ok(gate), Ok(())) => Ok(gate),
            (Err(a), Err(b)) => {
                self.core.poisoned = true;
                Err(invalid(&format!(
                    "prepared qualification failed:{a}; durable checkpoint also failed:{b}"
                )))
            }
            (Err(e), _) | (_, Err(e)) => {
                self.core.poisoned = true;
                Err(e)
            }
        }
    }
    /// One-shot AP: source remains whole-disk OFFLINE, GPT BASIC+READONLY stays
    /// byte-exact. Only physical-disk READ_ONLY is cleared after AP flush/readback.
    /// Failure preserves current exclusion and poisons this live owner; no retry.
    #[allow(clippy::too_many_arguments)]
    pub fn begin_guarded_paged_apply<'a, 'p>(
        &'a mut self,
        gate: &'a mut OfflineSourceApplyGate,
        qualification: &OfflinePreparedJournalQualification,
        boot: &'a mut RecoveryBootGuard,
        policy: HeldPagedWritePolicy,
        journal: &'a mut File,
        pins: &'a PagedRecoveryPins<'p>,
        outer: &'a mut File,
        events: &mut Vec<NativeEvent>,
    ) -> io::Result<OfflinePagedWriter<'a, 'p>> {
        paged::require_prepared_gate(gate)?;
        checkpoint(
            &self.core.sink,
            "offline-PREPARED-before-one-shot-AP-opening",
            events,
        )?;
        let checked =
            boot.require_before_writer(self, qualification, &policy, journal, pins, outer, events);
        let drained = checkpoint(
            &self.core.sink,
            "offline-PREPARED-before-one-shot-AP-closed",
            events,
        );
        if let Err(e) = match (checked, drained) {
            (Ok(()), Ok(())) => Ok(()),
            (Err(a), Err(b)) => Err(invalid(&format!(
                "prepared pre-AP proof failed:{a}; durable checkpoint also failed:{b}"
            ))),
            (Err(e), _) | (_, Err(e)) => Err(e),
        } {
            self.core.poisoned = true;
            return Err(e);
        }
        paged::begin(
            &mut self.core,
            gate,
            policy,
            journal,
            pins,
            None,
            Some(PreparedWriteProtection { boot, outer }),
            events,
        )
    }
    pub fn authenticate_closed(
        &mut self,
        policy: &HeldPagedWritePolicy,
        journal: &mut File,
        pins: &PagedRecoveryPins<'_>,
        kind: OfflineTerminalKind,
        events: &mut Vec<NativeEvent>,
    ) -> io::Result<OfflineClosedJournalObservation> {
        // HND validates all selected NEW/COPY/zero; ABT validates restored OLD
        // and admitted source-free semantics using the unchanged generic checker.
        paged::closed(&mut self.core, policy, journal, pins, kind, events)
    }
    /// Consume all source write/replay entry points. Closed witness + current
    /// boot/full native source bookends precede replacing the RW data object
    /// with an actual READONLY handle. Returned owner has no Write/activation.
    #[allow(clippy::too_many_arguments)]
    pub fn into_terminal_metadata(
        mut self,
        closed: OfflineClosedJournalObservation,
        policy: &HeldPagedWritePolicy,
        journal: &mut File,
        pins: &PagedRecoveryPins<'_>,
        boot: &mut RecoveryBootGuard,
        outer: &mut File,
        qualification: &OfflinePreparedJournalQualification,
        events: &mut Vec<NativeEvent>,
    ) -> io::Result<OfflinePreparedTerminalSource> {
        qualification.require_terminal_binding(&self, pins)?;
        let publication = PreparedPublicationPin::from_actual(qualification, outer);
        self.into_closed_terminal_with_publication(
            closed,
            policy,
            journal,
            pins,
            boot,
            outer,
            publication,
            events,
        )
    }

    pub fn into_applied_terminal_metadata(
        self,
        policy: &HeldPagedWritePolicy,
        journal: &mut File,
        pins: &PagedRecoveryPins<'_>,
        boot: &mut RecoveryBootGuard,
        outer: &mut File,
        qualification: &OfflinePreparedJournalQualification,
        events: &mut Vec<NativeEvent>,
    ) -> io::Result<OfflinePreparedTerminalSource> {
        qualification.require_terminal_binding(&self, pins)?;
        let publication = PreparedPublicationPin::from_actual(qualification, outer);
        self.into_applied_terminal_with_publication(
            policy,
            journal,
            pins,
            boot,
            outer,
            publication,
            events,
        )
    }

    pub fn into_applied_terminal_metadata_after_replay(
        self,
        policy: &HeldPagedWritePolicy,
        journal: &mut File,
        pins: &PagedRecoveryPins<'_>,
        boot: &mut RecoveryBootGuard,
        outer: &mut File,
        qualification: &super::prepared_replay::OfflinePreparedReplayQualification,
        events: &mut Vec<NativeEvent>,
    ) -> io::Result<OfflinePreparedTerminalSource> {
        qualification.require_terminal_binding(&self, pins)?;
        let publication = PreparedPublicationPin::from_replay(qualification, outer);
        self.into_applied_terminal_with_publication(
            policy,
            journal,
            pins,
            boot,
            outer,
            publication,
            events,
        )
    }

    fn into_applied_terminal_with_publication(
        mut self,
        policy: &HeldPagedWritePolicy,
        journal: &mut File,
        pins: &PagedRecoveryPins<'_>,
        boot: &mut RecoveryBootGuard,
        outer: &mut File,
        publication: PreparedPublicationPin,
        events: &mut Vec<NativeEvent>,
    ) -> io::Result<OfflinePreparedTerminalSource> {
        publication.require_verify_before_handoff(
            outer,
            pins,
            self.core.env.budget.ram_bytes / 8,
        )?;
        let applied = OfflineAppliedJournalObservation::authenticate(
            &mut self.core,
            policy,
            journal,
            pins,
            events,
        )?;
        self.into_terminal_with_publication(
            OfflinePreparedTerminalJournal::Applied(applied),
            policy,
            journal,
            pins,
            boot,
            outer,
            publication,
            events,
        )
    }
    // Shared ONLY by the actual fresh/replay qualification wrappers. This
    // consumes source write entrypoints after current closed-J authentication.
    pub(super) fn into_closed_terminal_with_publication(
        self,
        closed: OfflineClosedJournalObservation,
        policy: &HeldPagedWritePolicy,
        journal: &mut File,
        pins: &PagedRecoveryPins<'_>,
        boot: &mut RecoveryBootGuard,
        outer: &mut File,
        publication: PreparedPublicationPin,
        events: &mut Vec<NativeEvent>,
    ) -> io::Result<OfflinePreparedTerminalSource> {
        self.into_terminal_with_publication(
            OfflinePreparedTerminalJournal::Closed(closed),
            policy,
            journal,
            pins,
            boot,
            outer,
            publication,
            events,
        )
    }

    fn into_terminal_with_publication(
        mut self,
        terminal_journal: OfflinePreparedTerminalJournal,
        policy: &HeldPagedWritePolicy,
        journal: &mut File,
        pins: &PagedRecoveryPins<'_>,
        boot: &mut RecoveryBootGuard,
        outer: &mut File,
        publication: PreparedPublicationPin,
        events: &mut Vec<NativeEvent>,
    ) -> io::Result<OfflinePreparedTerminalSource> {
        checkpoint(
            &self.core.sink,
            "offline-PREPARED-closed-terminal-transfer-opening",
            events,
        )?;
        boot.require_current_boot(&self.owner_token(), events)?;
        publication.revalidate(outer, pins, self.core.env.budget.ram_bytes / 8)?;
        match &terminal_journal {
            OfflinePreparedTerminalJournal::Closed(closed) => {
                closed.revalidate_prepared(&mut self, policy, journal, pins, events)?
            }
            OfflinePreparedTerminalJournal::Applied(applied) => {
                applied.revalidate(&mut self.core, policy, journal, pins, events)?
            }
        }
        self.state(events)?;
        let file = OpenOptions::new()
            .read(true)
            .share_mode(3)
            .custom_flags(0xa000_0000)
            .open(format!(
                "\\\\.\\PhysicalDrive{}",
                self.binding().storage.disk_number
            ))?;
        paged::gate_file_state(&file, &self.core, self.core.expected_attributes, events)?;
        let old = std::mem::replace(&mut self.core.file, file);
        close_file(
            old,
            "offline-PREPARED-source-RW-file-close-before-terminal-capability",
            events,
        )?;
        self.core.state(events)?;
        boot.require_current_boot(&self.owner_token(), events)?;
        publication.revalidate(outer, pins, self.core.env.budget.ram_bytes / 8)?;
        checkpoint(
            &self.core.sink,
            "offline-PREPARED-closed-terminal-transfer-complete",
            events,
        )?;
        Ok(OfflinePreparedTerminalSource {
            source: self,
            terminal_journal,
        })
    }
}
impl OfflineClosedJournalObservation {
    pub fn revalidate_prepared(
        &self,
        source: &mut OfflinePreparedSource,
        policy: &HeldPagedWritePolicy,
        journal: &mut File,
        pins: &PagedRecoveryPins<'_>,
        events: &mut Vec<NativeEvent>,
    ) -> io::Result<()> {
        self.revalidate(&mut source.core, policy, journal, pins, events)
    }
}
enum OfflinePreparedTerminalJournal {
    Closed(OfflineClosedJournalObservation),
    Applied(OfflineAppliedJournalObservation),
}

impl OfflinePreparedTerminalJournal {
    fn kind(&self) -> OfflineTerminalKind {
        match self {
            Self::Closed(closed) => closed.kind(),
            Self::Applied(_) => OfflineTerminalKind::Handoff,
        }
    }

    fn revalidate(
        &self,
        source: &mut OfflinePreparedSource,
        policy: &HeldPagedWritePolicy,
        journal: &mut File,
        pins: &PagedRecoveryPins<'_>,
        events: &mut Vec<NativeEvent>,
    ) -> io::Result<()> {
        match self {
            Self::Closed(closed) => {
                closed.revalidate_prepared(source, policy, journal, pins, events)
            }
            Self::Applied(applied) => {
                applied.revalidate(&mut source.core, policy, journal, pins, events)
            }
        }
    }
}

/// Actual journal and source proof for the metadata/availability restoration
/// protocol. Exposes no writer, replay, raw file, or live NTFS proof.
pub struct OfflinePreparedTerminalSource {
    source: OfflinePreparedSource,
    terminal_journal: OfflinePreparedTerminalJournal,
}
impl OfflinePreparedTerminalSource {
    pub fn binding(&self) -> &PartitionSourceBinding {
        self.source.binding()
    }
    pub fn byte_len(&self) -> u64 {
        self.source.byte_len()
    }
    pub fn owner_token(&self) -> OfflineSourceOwnerToken {
        self.source.owner_token()
    }
    pub fn terminal_kind(&self) -> OfflineTerminalKind {
        self.terminal_journal.kind()
    }
    pub fn verification_pending(&self) -> bool {
        matches!(
            self.terminal_journal,
            OfflinePreparedTerminalJournal::Applied(_)
        )
    }
    pub fn offline_environment_facts(&self) -> &OfflineOwningFacts {
        self.source.offline_environment_facts()
    }
    pub fn basic_readonly_partition_info(&self) -> &[u8] {
        self.source.basic_readonly_partition_info()
    }
    pub fn state(&mut self, events: &mut Vec<NativeEvent>) -> io::Result<OfflineSourceState> {
        self.source.state(events)
    }
    /// Explicit availability transition ONLY after current closed HND/ABT proof.
    /// Selected source GPT BASIC+RO and every sibling remain unchanged; this is
    /// not selected-source writable restoration, replay or boot selection.
    #[allow(clippy::too_many_arguments)]
    pub fn make_available_for_boot_restoration(
        self,
        policy: &HeldPagedWritePolicy,
        journal: &mut File,
        pins: &PagedRecoveryPins<'_>,
        boot: &mut RecoveryBootGuard,
        events: &mut Vec<NativeEvent>,
    ) -> io::Result<OfflinePreparedAvailableSource> {
        require(
            !self.verification_pending(),
            "boot restoration requires actual HND or ABT",
        )?;
        self.make_available(policy, journal, pins, boot, events)
    }

    pub fn make_available_for_verification(
        self,
        policy: &HeldPagedWritePolicy,
        journal: &mut File,
        pins: &PagedRecoveryPins<'_>,
        boot: &mut RecoveryBootGuard,
        events: &mut Vec<NativeEvent>,
    ) -> io::Result<OfflinePreparedAvailableSource> {
        require(
            self.verification_pending(),
            "pending verification requires actual AP and all NEW data",
        )?;
        self.make_available(policy, journal, pins, boot, events)
    }

    fn make_available(
        mut self,
        policy: &HeldPagedWritePolicy,
        journal: &mut File,
        pins: &PagedRecoveryPins<'_>,
        boot: &mut RecoveryBootGuard,
        events: &mut Vec<NativeEvent>,
    ) -> io::Result<OfflinePreparedAvailableSource> {
        boot.require_current_boot(&self.owner_token(), events)?;
        self.terminal_journal
            .revalidate(&mut self.source, policy, journal, pins, events)?;
        let pending = self.verification_pending();
        // WinRE can clear the disk read-only bit as it comes online. The
        // authenticated BASICRO GPT entry protects the selected partition,
        // and the terminal guard checks that its mounted volume enforces it.
        let destination = 0;
        let before = self.source.core.state(events)?;
        require(
            matches!(before.actual.disk_attributes, 1 | 3)
                && before.actual.gpt.target_attributes == 0x1000_0000_0000_0000,
            "terminal availability requires actual excluded disk and unchanged source BASICRO",
        )?;
        checkpoint(
            &self.source.core.sink,
            if pending {
                "offline-prepared-before-readonly-verification"
            } else {
                "offline-PREPARED-closed-before-availability-SET0"
            },
            events,
        )?;
        let retained = self
            .source
            .core
            .prepared_exclusion
            .as_mut()
            .and_then(|v| v.management.take());
        let management = match retained {
            Some(file) => file,
            None => device_file(
                &format!("\\\\.\\PhysicalDrive{}", self.binding().storage.disk_number),
                true,
                false,
            )?,
        };
        paged::gate_file_state(
            &management,
            &self.source.core,
            self.source.core.expected_attributes,
            events,
        )?;
        // No raw data method is exposed or invoked on this management handle.
        // Failure does not run a restore/setter fallback.
        set_attributes(&management, destination, events)?;
        paged::gate_file_state(&management, &self.source.core, destination, events)?;
        self.source.core.expected_attributes = destination;
        if let Some(lease) = self.source.core.prepared_exclusion.take() {
            require(
                lease.management.is_none(),
                "closed availability retained another management owner",
            )?;
            for volume in lease.locked_volumes {
                close_file(
                    volume,
                    "offline-PREPARED-real-volume-lock-close-after-authenticated-SET0",
                    events,
                )?;
            }
        }
        close_file(
            management,
            "offline-PREPARED-terminal-availability-management-close",
            events,
        )?;
        let after = self.source.core.state(events)?;
        require(
            after.actual.disk_attributes == destination && after.actual.gpt == before.actual.gpt,
            "terminal availability changed source/sibling GPT or protection unexpectedly",
        )?;
        self.terminal_journal
            .revalidate(&mut self.source, policy, journal, pins, events)?;
        let mut available = OfflinePreparedAvailableSource {
            source: self.source,
            terminal_journal: self.terminal_journal,
        };
        if pending {
            boot.accept_readonly_verification_source(
                &mut available,
                policy,
                journal,
                pins,
                events,
            )?;
        } else {
            boot.accept_closed_available_source(&mut available, policy, journal, pins, events)?;
        }
        checkpoint(
            &available.source.core.sink,
            if pending {
                "offline-prepared-readonly-verification-available"
            } else {
                "offline-PREPARED-closed-availability-SET0-complete"
            },
            events,
        )?;
        Ok(available)
    }
    pub fn revalidate_closed(
        &mut self,
        policy: &HeldPagedWritePolicy,
        journal: &mut File,
        pins: &PagedRecoveryPins<'_>,
        boot: &mut RecoveryBootGuard,
        events: &mut Vec<NativeEvent>,
    ) -> io::Result<()> {
        boot.require_current_boot(&self.source.owner_token(), events)?;
        let OfflinePreparedTerminalJournal::Closed(closed) = &self.terminal_journal else {
            return Err(invalid(
                "closed-journal restoration requires actual HND or ABT",
            ));
        };
        closed.revalidate_prepared(&mut self.source, policy, journal, pins, events)?;
        boot.require_current_boot(&self.source.owner_token(), events)
    }
}
impl Read for OfflinePreparedTerminalSource {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        self.source.read(out)
    }
}
impl Seek for OfflinePreparedTerminalSource {
    fn seek(&mut self, from: SeekFrom) -> io::Result<u64> {
        self.source.seek(from)
    }
}

/// Closed-J, actual source-disk ONLINE/RW metadata availability owner. The
/// selected D partition remains GPT BASIC+RO. No Write/activate/replay/File API.
/// Boot restoration must accept this opaque owner, never its serialized facts.
pub struct OfflinePreparedAvailableSource {
    source: OfflinePreparedSource,
    terminal_journal: OfflinePreparedTerminalJournal,
}
impl OfflinePreparedAvailableSource {
    pub fn binding(&self) -> &PartitionSourceBinding {
        self.source.binding()
    }
    pub fn owner_token(&self) -> OfflineSourceOwnerToken {
        self.source.owner_token()
    }
    pub fn terminal_kind(&self) -> OfflineTerminalKind {
        self.terminal_journal.kind()
    }

    pub fn verification_pending(&self) -> bool {
        matches!(
            self.terminal_journal,
            OfflinePreparedTerminalJournal::Applied(_)
        )
    }
    pub fn offline_environment_facts(&self) -> &OfflineOwningFacts {
        self.source.offline_environment_facts()
    }
    pub fn state(&mut self, events: &mut Vec<NativeEvent>) -> io::Result<OfflineSourceState> {
        let state = self.source.core.state(events)?;
        require(
            state.actual.disk_attributes == 0
                && state.actual.gpt.target_attributes == 0x1000_0000_0000_0000,
            "terminal available source lost exact BASICRO source/full native baseline",
        )?;
        Ok(state)
    }
    pub fn revalidate_closed(
        &mut self,
        policy: &HeldPagedWritePolicy,
        journal: &mut File,
        pins: &PagedRecoveryPins<'_>,
        events: &mut Vec<NativeEvent>,
    ) -> io::Result<()> {
        require(
            !self.verification_pending(),
            "boot restoration requires actual closed HND/ABT",
        )?;
        self.revalidate_for_verification(policy, journal, pins, events)
    }

    pub(crate) fn revalidate_for_verification(
        &mut self,
        policy: &HeldPagedWritePolicy,
        journal: &mut File,
        pins: &PagedRecoveryPins<'_>,
        events: &mut Vec<NativeEvent>,
    ) -> io::Result<()> {
        self.state(events)?;
        self.terminal_journal
            .revalidate(&mut self.source, policy, journal, pins, events)?;
        self.state(events).map(|_| ())
    }

    pub(super) fn close_verified_handoff(
        mut self,
        boot: &mut RecoveryBootGuard,
        policy: &HeldPagedWritePolicy,
        journal: &mut File,
        pins: &PagedRecoveryPins<'_>,
        torn_receipt: Option<&Path>,
        events: &mut Vec<NativeEvent>,
    ) -> io::Result<Self> {
        let before = self.state(events)?;
        boot.require_current_boot(&self.owner_token(), events)?;
        let OfflinePreparedTerminalJournal::Applied(applied) = self.terminal_journal else {
            return Err(invalid("offline HND requires an applied journal"));
        };
        let closed = applied.close_verified_handoff(
            &mut self.source.core,
            policy,
            journal,
            pins,
            torn_receipt,
            events,
        )?;
        self.terminal_journal = OfflinePreparedTerminalJournal::Closed(closed);
        // The selected partition remains BasicRO across the handoff. The
        // closed journal proof can now authorize its normal restoration.
        let after = self.state(events)?;
        require(
            after.actual.gpt == before.actual.gpt,
            "verified handoff availability changed the source or sibling GPT",
        )?;
        self.revalidate_closed(policy, journal, pins, events)?;
        boot.accept_closed_available_source(&mut self, policy, journal, pins, events)?;
        Ok(self)
    }
}
