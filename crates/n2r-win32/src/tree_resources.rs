//! Versioned count admission within the existing owning-tree resource envelope.
//! These facts do not supply native evidence, a source certificate or write authority.
use serde::{Deserialize, Serialize};
use std::io;

pub const OBJECT_SLOTS: usize = 1280;
pub const RAW_IDENTITIES: usize = 2048;
pub const DATA_STREAMS: usize = 16_384;
pub const EXPECTED_TREE_BYTES: usize = 16 * 1024 * 1024;
pub const INSPECTION_BYTES: usize = 64 * 1024 * 1024;
pub const NATIVE_REPORT_BYTES: usize = 64 * 1024 * 1024;
// metadata_targets: <=objects; native sparse/ADS target and optional carrier:
// <=two per DATA stream; eight slots cover volume/root/carrier/temporary opens.
pub const OWNED_HANDLE_SLOTS: usize = OBJECT_SLOTS + 2 * DATA_STREAMS + 8;

/// Page/chunk sizes bound transient storage; they are not filesystem count caps.
pub const METADATA_PAGE_BYTES: u32 = 4 * 1024 * 1024;
pub const METADATA_RECORDS_PER_PAGE: u32 = 128;
pub const EXPECTED_CHUNK_BYTES: u32 = 768 * 1024;

#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct MetadataPageBudget {
    pub max_page_bytes: u32,
    pub max_records_per_page: u32,
    pub max_records: u64,
    pub max_pages: u64,
    pub max_file_bytes: u64,
}

impl MetadataPageBudget {
    #[cfg(windows)]
    pub fn native(self) -> io::Result<crate::metadata_pages::PageBudget> {
        let budget = crate::metadata_pages::PageBudget {
            max_page_bytes: self.max_page_bytes,
            max_records_per_page: self.max_records_per_page,
            max_records: self.max_records,
            max_pages: self.max_pages,
            max_file_bytes: self.max_file_bytes,
        };
        budget.validate()?;
        Ok(budget)
    }
}

/// A caller-selected share of observed available hardware and ordinary scratch
/// space. This is a resource contract, not a filesystem count/size allowance or
/// live source authority. Fresh callers must bind it to their actual observation.
#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ResourceBudget {
    pub schema_version: u32,
    pub ram_bytes: u64,
    pub scratch_bytes: u64,
    pub page_bytes: u32,
    pub max_row_bytes: u64,
    pub retained_index_bytes: u64,
    pub handle_slots: u64,
}
impl ResourceBudget {
    const HANDLE_BYTES: u64 = 256;

    fn metadata_ram(self) -> Option<u64> {
        self.max_row_bytes
            .checked_mul(8)
            .and_then(|n| {
                u64::from(self.page_bytes.max(crate::logical_hash::CHUNK as u32))
                    .checked_mul(8)
                    .and_then(|p| n.checked_add(p))
            })
            .and_then(|n| n.checked_add(self.retained_index_bytes))
    }

    /// Maximum slots that could be funded after paying for the hash chunks,
    /// pages, rows and index. This does not admit a budget or raise a quota.
    pub fn affordable_handles(self) -> Option<u64> {
        Some(self.ram_bytes.checked_sub(self.metadata_ram()?)? / Self::HANDLE_BYTES)
    }

    pub fn validate(self) -> io::Result<()> {
        let working = self.metadata_ram().and_then(|n| {
            self.handle_slots
                .checked_mul(Self::HANDLE_BYTES)
                .and_then(|h| n.checked_add(h))
        });
        if self.schema_version != 1
            || !(256..=METADATA_PAGE_BYTES).contains(&self.page_bytes)
            || self.max_row_bytes == 0
            || self.retained_index_bytes == 0
            || !working.is_some_and(|n| n <= self.ram_bytes)
            || self.ram_bytes > isize::MAX as u64
            || self.scratch_bytes > i64::MAX as u64
            || self.scratch_bytes / 8 <= u64::from(self.page_bytes) + 192
            || self.max_row_bytes > self.scratch_bytes / 16
            || self.handle_slots < 8
            || self.handle_slots > self.ram_bytes / Self::HANDLE_BYTES
        {
            let reason = match working {
                Some(needed) if needed > self.ram_bytes => format!(
                    "the rows, pages, index and handle slots need {needed} bytes of RAM but only {} bytes are budgeted",
                    self.ram_bytes
                ),
                None => "the metadata and handle RAM calculation overflowed".to_owned(),
                _ => "invalid metadata, handle or working space limits".to_owned(),
            };
            return Err(io::Error::other(format!(
                "the memory and working storage available do not make a workable budget: {reason}. {} MiB of memory, {} MiB of working storage, {}-byte pages, {} file handles, rows of up to {} bytes",
                self.ram_bytes >> 20,
                self.scratch_bytes >> 20,
                self.page_bytes,
                self.handle_slots,
                self.max_row_bytes
            )));
        }
        Ok(())
    }
    /// Each primary source/observation/expected/map artifact group has an
    /// eighth of scratch. Legacy semantic JSON has a separate sixteenth;
    /// auxiliary/copy capacity is held by the live aggregate arena. These
    /// ceilings alone do not prove aggregate reservation or current free space.
    pub fn page_budget(self) -> io::Result<MetadataPageBudget> {
        self.validate()?;
        let bytes = self.scratch_bytes / 8;
        Ok(MetadataPageBudget {
            max_page_bytes: self.page_bytes,
            max_records_per_page: (self.page_bytes - 64) / 9,
            max_records: (bytes - 192) / 9,
            max_pages: (bytes - 192) / 137,
            max_file_bytes: bytes,
        })
    }
    /// Explicit Windows native-evidence share. The owning arena must debit
    /// LegacyExpectation and retain the same aggregate scratch/free-space
    /// checks; this budget alone grants neither allocation nor source access.
    pub fn windows_native_page_budget(self) -> io::Result<MetadataPageBudget> {
        self.validate()?;
        let bytes = 3 * (self.scratch_bytes / 16);
        Ok(MetadataPageBudget {
            max_page_bytes: self.page_bytes,
            max_records_per_page: (self.page_bytes - 64) / 9,
            max_records: (bytes - 192) / 9,
            max_pages: (bytes - 192) / 137,
            max_file_bytes: bytes,
        })
    }
}

/// How native row payloads consume the separately enforced wire budget.
#[derive(Clone, Copy, Debug, Default, Deserialize, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
enum NativeRowAccounting {
    #[default]
    LegacyHex,
    RawChunks,
}

impl NativeRowAccounting {
    fn is_legacy(&self) -> bool {
        matches!(self, Self::LegacyHex)
    }
}

#[derive(Clone, Copy, Debug, Default, Deserialize, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
enum ExpectedDigestEncoding {
    #[default]
    LegacyPrettyJson,
    CompactJsonV1,
}

impl ExpectedDigestEncoding {
    fn is_legacy(&self) -> bool {
        matches!(self, Self::LegacyPrettyJson)
    }
}

/// Complete actual source counts, authenticated by the caller's frozen raw
/// inspection pin. Saved JSON preserves these facts for recovery; it cannot
/// recreate the frozen owner, native observation or fresh Apply certificate.
#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SourceResourceAdmission {
    pub schema_version: u32,
    pub source_inspection_sha256: [u8; 32],
    pub mft_records: u64,
    pub raw_identities: u64,
    pub files: u64,
    pub directories: u64,
    pub data_streams: u64,
    pub budget: ResourceBudget,
    pub source_pages: MetadataPageBudget,
    pub native_pages: MetadataPageBudget,
    pub expected_pages: MetadataPageBudget,
    pub map_pages: MetadataPageBudget,
    #[serde(default, skip_serializing_if = "NativeRowAccounting::is_legacy")]
    native_row_accounting: NativeRowAccounting,
    #[serde(default, skip_serializing_if = "ExpectedDigestEncoding::is_legacy")]
    expected_digest_encoding: ExpectedDigestEncoding,
}
impl SourceResourceAdmission {
    pub fn new(
        source_inspection_sha256: [u8; 32],
        mft_records: u64,
        raw_identities: u64,
        files: u64,
        directories: u64,
        data_streams: u64,
        budget: ResourceBudget,
    ) -> io::Result<Self> {
        let pages = budget.page_budget()?;
        let value = Self {
            schema_version: 1,
            source_inspection_sha256,
            mft_records,
            raw_identities,
            files,
            directories,
            data_streams,
            budget,
            source_pages: pages,
            native_pages: pages,
            expected_pages: pages,
            map_pages: pages,
            native_row_accounting: NativeRowAccounting::RawChunks,
            expected_digest_encoding: ExpectedDigestEncoding::CompactJsonV1,
        };
        value.validate()?;
        Ok(value)
    }
    /// Schema2 pins the Legacy-funded Windows native allocation. Source,
    /// expected and map pages retain schema1's exact resource shares.
    pub fn new_windows(
        source_inspection_sha256: [u8; 32],
        mft_records: u64,
        raw_identities: u64,
        files: u64,
        directories: u64,
        data_streams: u64,
        budget: ResourceBudget,
    ) -> io::Result<Self> {
        let mut value = Self::new(
            source_inspection_sha256,
            mft_records,
            raw_identities,
            files,
            directories,
            data_streams,
            budget,
        )?;
        value.schema_version = 2;
        value.native_pages = budget.windows_native_page_budget()?;
        value.validate()?;
        Ok(value)
    }
    /// Schema 3: the admission of a new run, which counts the handles a
    /// run actually holds and the per-object indexes it actually leases
    /// ([`Self::held_handles`], [`Self::leased_index_bytes`]) rather than a
    /// handle for every object and stream and 384 bytes an object
    /// (schemas 1 and 2, whose arithmetic recorded publications keep).
    /// `windows` pins the Windows native allocation as schema 2 does; its
    /// pages tell a schema-3 admission's purpose
    /// ([`Self::windows_native_allocation`]).
    #[allow(clippy::too_many_arguments)]
    pub fn new_held(
        source_inspection_sha256: [u8; 32],
        mft_records: u64,
        raw_identities: u64,
        files: u64,
        directories: u64,
        data_streams: u64,
        budget: ResourceBudget,
        windows: bool,
    ) -> io::Result<Self> {
        let pages = budget.page_budget()?;
        let value = Self {
            schema_version: 3,
            source_inspection_sha256,
            mft_records,
            raw_identities,
            files,
            directories,
            data_streams,
            budget,
            source_pages: pages,
            native_pages: if windows {
                budget.windows_native_page_budget()?
            } else {
                pages
            },
            expected_pages: pages,
            map_pages: pages,
            native_row_accounting: NativeRowAccounting::RawChunks,
            expected_digest_encoding: ExpectedDigestEncoding::CompactJsonV1,
        };
        value.validate()?;
        Ok(value)
    }
    /// Whether this admission pins the Windows native allocation: schema 2,
    /// or schema 3 with the Windows native pages. (The two native page
    /// budgets never coincide: a workable budget's scratch is at least
    /// 3,584 bytes, and an eighth of it equals three sixteenths only below
    /// 32.)
    pub fn windows_native_allocation(self) -> bool {
        match self.schema_version {
            2 => true,
            3 => self
                .budget
                .windows_native_page_budget()
                .is_ok_and(|windows| self.native_pages == windows),
            _ => false,
        }
    }
    /// Whether `other` admits the very same resources as this one: the same
    /// source pin, counts, budget, page shares (the Windows native
    /// allocation among them) and artifact formats, whichever of the
    /// Windows schemas (2, or 3 with the Windows pages) each was recorded
    /// with. A cache made under schema 2 is the same contract as a
    /// schema-3 admission of the same facts; any fact that differs is not.
    pub fn same_windows_resources_as(self, other: Self) -> bool {
        let mut neutral = self;
        neutral.schema_version = other.schema_version;
        matches!(self.schema_version, 2 | 3)
            && matches!(other.schema_version, 2 | 3)
            && self.windows_native_allocation()
            && other.windows_native_allocation()
            && neutral == other
    }
    /// The data-stream handles a schema-3 run is projected to hold at once:
    /// a window of the handle slots, a quarter of them, never more than
    /// there are files. The constructor holds a file's handles while it
    /// writes it, not for the whole run.
    pub fn data_stream_handle_window(self) -> u64 {
        self.files.min(self.budget.handle_slots / 4)
    }
    /// The handles a schema-3 run is projected to hold at once: every
    /// directory and named-stream carrier, which stay open, the window of
    /// data-stream handles, and the eight the volume's fences count. The
    /// carriers are counted as the named streams (`data_streams - files`),
    /// one each at most; a sparse stream's target is not counted here (the
    /// admission has no count of them): the tree holds every handle it
    /// opens to the same slots as it opens it.
    pub fn held_handles(self) -> io::Result<u64> {
        let overflow = || io::Error::other("source owned handle count overflow");
        let named = self
            .data_streams
            .checked_sub(self.files)
            .ok_or_else(overflow)?;
        self.directories
            .checked_add(named)
            .and_then(|n| n.checked_add(self.data_stream_handle_window()))
            .and_then(|n| n.checked_add(8))
            .ok_or_else(overflow)
    }
    /// The per-object indexes a schema-3 run leases: the native
    /// observation's two row directories (24 bytes a row each, a row a raw
    /// identity) and the expected tree's object directory (24 bytes an
    /// object). What else a run holds of an object it holds in working
    /// storage, through a window of the ledger.
    pub fn leased_index_bytes(self) -> io::Result<u64> {
        self.raw_identities
            .checked_mul(48)
            .and_then(|n| {
                self.objects()
                    .ok()
                    .and_then(|o| o.checked_mul(24))
                    .and_then(|o| n.checked_add(o))
            })
            .and_then(|n| n.checked_add(4096))
            .ok_or_else(|| io::Error::other("source index byte count overflow"))
    }
    pub fn objects(self) -> io::Result<u64> {
        self.files
            .checked_add(self.directories)
            .ok_or_else(|| io::Error::other("source object count overflow"))
    }
    pub fn projected_handles(self) -> io::Result<u64> {
        Self::handles_for(self.files, self.directories, self.data_streams)
    }
    /// Count every projected object/stream owner before a new budget is pinned.
    pub fn handles_for(files: u64, directories: u64, streams: u64) -> io::Result<u64> {
        streams
            .checked_mul(2)
            .and_then(|n| n.checked_add(files))
            .and_then(|n| n.checked_add(directories))
            .and_then(|n| n.checked_add(8))
            .ok_or_else(|| io::Error::other("source owned handle count overflow"))
    }
    pub fn validate(self) -> io::Result<()> {
        self.budget.validate()?;
        let pages = self.budget.page_budget()?;
        let native_pages = match self.schema_version {
            1 => pages,
            2 => self.budget.windows_native_page_budget()?,
            // Either share; which one says the run's purpose.
            3 if self.windows_native_allocation() => self.budget.windows_native_page_budget()?,
            3 => pages,
            _ => return Err(io::Error::other("unknown source resource admission schema")),
        };
        // Schemas 1 and 2: per-entry state covers scalar source/native
        // identity indexes and target/map ordinal indexes, and a handle is
        // projected for every object and two for every stream. Schema 3:
        // what the run leases per object and the handles it holds at once.
        let (indexes, handles) = if self.schema_version == 3 {
            // More files than streams is refused below with the rest.
            (
                self.leased_index_bytes().ok(),
                self.held_handles().unwrap_or(u64::MAX),
            )
        } else {
            (
                self.raw_identities.checked_mul(256).and_then(|n| {
                    self.objects()
                        .ok()
                        .and_then(|o| o.checked_add(self.data_streams))
                        .and_then(|o| o.checked_mul(64))
                        .and_then(|o| n.checked_add(o))
                }),
                self.projected_handles()?,
            )
        };
        if self.source_inspection_sha256 == [0; 32]
            || self.directories == 0
            || self.raw_identities == 0
            || self.raw_identities > self.mft_records
            || self.mft_records > 1 << 48
            || self.objects()? > self.raw_identities
            || self.files > self.data_streams
            || !indexes.is_some_and(|n| n <= self.budget.retained_index_bytes)
            || handles > self.budget.handle_slots
            || self.source_pages != pages
            || self.native_pages != native_pages
            || self.expected_pages != pages
            || self.map_pages != pages
        {
            return Err(io::Error::other(
                "complete source domain exceeds its pinned resource budget",
            ));
        }
        Ok(())
    }
    pub fn validate_tree(self, files: u64, directories: u64, streams: u64) -> io::Result<()> {
        self.validate()?;
        if (files, directories, streams) != (self.files, self.directories, self.data_streams) {
            return Err(io::Error::other(
                "actual tree differs from complete resource admission",
            ));
        }
        Ok(())
    }
    /// [`Self::validate_tree`] of the new tree, which holds the admitted
    /// source less exactly what this process's plain-conversions ledger
    /// declares (`plain_ledger::declared`): the streams it drops and the
    /// objects it leaves out, each with its streams.
    pub fn validate_new_tree(self, files: u64, directories: u64, streams: u64) -> io::Result<()> {
        let (files, directories, streams) = crate::plain_ledger::declared()
            .admitted_from_new(files, directories, streams)
            .map_err(io::Error::other)?;
        self.validate_tree(files, directories, streams)
    }
    /// The admitted objects less those the ledger declares left out: the
    /// objects of the new tree.
    pub fn new_tree_objects(self) -> io::Result<u64> {
        crate::plain_ledger::declared()
            .expected_objects(self.objects()?)
            .map_err(io::Error::other)
    }
    pub fn semantic_byte_budget(self) -> u64 {
        self.budget.scratch_bytes / 16
    }
    /// Keep the recorded artifact formats when rebuilding a selector for a
    /// held observation. The new selector still derives its live counts,
    /// identity and resource budget independently.
    pub fn with_artifact_formats_of(mut self, observed: Self) -> Self {
        self.native_row_accounting = observed.native_row_accounting;
        self.expected_digest_encoding = observed.expected_digest_encoding;
        self
    }

    pub fn uses_compact_expected_digest(self) -> bool {
        !self.expected_digest_encoding.is_legacy()
    }

    /// New expected-tree digests consume the encoded compact rows. The
    /// physical expected-page limit already bounds that complete stream.
    pub fn expected_semantic_byte_budget(self) -> u64 {
        if self.uses_compact_expected_digest() {
            self.expected_pages.max_file_bytes
        } else {
            self.semantic_byte_budget()
        }
    }

    /// Native row bytes occupy the same, separately bounded page file.
    /// Existing admissions keep the recorded allowance for hex chunks. New
    /// admissions count raw payload bytes against the full wire allowance;
    /// the page writer still charges framing, keys and page indexes to it.
    pub fn native_semantic_byte_budget(self) -> u64 {
        match self.native_row_accounting {
            NativeRowAccounting::LegacyHex => self.native_pages.max_file_bytes / 2,
            NativeRowAccounting::RawChunks => self.native_pages.max_file_bytes,
        }
    }
    /// How many streams, runs, extents and planned steps the placement of
    /// the new volume's data may index.
    ///
    /// A slot was counted at 8,192 bytes, the figure every one of them was
    /// once prepaid at. What is prepaid now is what the structures are, by
    /// their actual number, a kilobyte for the largest of them. At 8,192 a
    /// run with 1.7 GiB had 54,000 slots, and the full Windows volume
    /// (143,552 objects) was refused in allocation with "resource
    /// deferred-step index exhausted before native IO", with memory to
    /// spare for every one of its steps.
    pub fn placement_slots(self) -> io::Result<usize> {
        usize::try_from(self.budget.retained_index_bytes / 1024).map_err(io::Error::other)
    }
    pub fn maximum_namespace_names(self) -> io::Result<usize> {
        self.validate()?;
        usize::try_from(self.budget.retained_index_bytes / 128).map_err(io::Error::other)
    }
    pub fn validate_constructor_metadata(self, value: &impl Serialize) -> io::Result<u64> {
        // Constructor inputs stream from the authenticated expected tree one
        // row at a time. New trees charge the compact view against that tree's
        // admitted wire allowance. The pretty representation was only counted,
        // but its whitespace could exhaust the legacy share after the actual
        // objects had already fit and been validated.
        self.count_metadata(
            value,
            self.expected_semantic_byte_budget(),
            self.uses_compact_expected_digest(),
            "constructor metadata",
        )
    }

    #[cfg(windows)]
    pub(crate) fn validate_allocation_witness_metadata(
        self,
        value: &impl Serialize,
    ) -> io::Result<u64> {
        self.count_metadata(
            value,
            self.semantic_byte_budget(),
            false,
            "allocation witness",
        )
    }

    fn count_metadata(
        self,
        value: &impl Serialize,
        maximum: u64,
        compact: bool,
        kind: &str,
    ) -> io::Result<u64> {
        self.validate()?;
        struct Counter {
            used: u64,
            maximum: u64,
        }
        impl io::Write for Counter {
            fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
                self.used = self
                    .used
                    .checked_add(bytes.len() as u64)
                    .filter(|n| *n <= self.maximum)
                    .ok_or_else(|| io::Error::other("serialized byte limit exceeded"))?;
                Ok(bytes.len())
            }
            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }
        let mut counter = Counter { used: 0, maximum };
        let result = if compact {
            serde_json::to_writer(&mut counter, value)
        } else {
            serde_json::to_writer_pretty(&mut counter, value)
        };
        result.map_err(|error| {
            io::Error::other(format!(
                "{kind} serialization failed after {} bytes (admitted {maximum}): {error}",
                counter.used
            ))
        })?;
        Ok(counter.used)
    }
    #[cfg(windows)]
    pub fn expected_page_budget(self) -> io::Result<crate::metadata_pages::PageBudget> {
        self.validate()?;
        self.expected_pages.native()
    }
    #[cfg(windows)]
    pub fn map_page_budget(self) -> io::Result<crate::metadata_pages::PageBudget> {
        self.validate()?;
        self.map_pages.native()
    }
    #[cfg(windows)]
    pub fn source_page_budget(self) -> io::Result<crate::metadata_pages::PageBudget> {
        self.validate()?;
        self.source_pages.native()
    }
    #[cfg(windows)]
    pub fn native_page_budget(self) -> io::Result<crate::metadata_pages::PageBudget> {
        self.validate()?;
        self.native_pages.native()
    }
    #[cfg(windows)]
    pub fn native_observation_budget(
        self,
    ) -> io::Result<crate::observation_pages::NativeObservationBudget> {
        self.validate()?;
        let result = crate::observation_pages::NativeObservationBudget {
            pages: self.native_pages.native()?,
            max_row_bytes: self.budget.max_row_bytes,
            max_total_row_bytes: self.native_semantic_byte_budget(),
            max_index_bytes: self.budget.retained_index_bytes,
        };
        result.validate()?;
        Ok(result)
    }
}

/// Pinned wire budgets for the active paged constructor/expected-tree and
/// recovery-map domains. These facts do not prove that a caller uses those
/// domains; the actual owning APIs must require paged inputs for schema two.
#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct PagedResourceBudget {
    pub schema_version: u32,
    pub expected_chunk_bytes: u32,
    pub expected_tree_pages: MetadataPageBudget,
    pub recovery_map_pages: MetadataPageBudget,
}

impl PagedResourceBudget {
    fn for_counts(objects: u64, dirs: u64, streams: u64, semantic_bytes: u64) -> io::Result<Self> {
        let overflow = || io::Error::other("paged resource budget overflow");
        // Sum ceil(object_bytes/chunk) is bounded by object count plus the
        // complete semantic byte budget divided by chunk size. One global
        // header and one conservative final-chunk slot are included.
        let records = objects
            .checked_add(semantic_bytes / u64::from(EXPECTED_CHUNK_BYTES))
            .and_then(|n| n.checked_add(2))
            .ok_or_else(overflow)?;
        // Exact public chunk-wire bound: base64 + per-record key/frame overhead,
        // at most one page/index frame per record, one page of slack, footer.
        // This wire capacity is separate from the unchanged semantic 16MiB cap.
        let wire_bytes = semantic_bytes
            .checked_mul(4)
            .and_then(|n| n.checked_add(2))
            .map(|n| n / 3)
            .and_then(|n| records.checked_mul(32).and_then(|r| n.checked_add(r)))
            .and_then(|n| records.checked_mul(128).and_then(|r| n.checked_add(r)))
            .and_then(|n| n.checked_add(u64::from(METADATA_PAGE_BYTES)))
            .and_then(|n| n.checked_add(192))
            .ok_or_else(overflow)?;
        let map_records = dirs
            .checked_add(streams)
            .and_then(|n| n.checked_add(1))
            .ok_or_else(overflow)?;
        let file_budget = |records, bytes| MetadataPageBudget {
            max_page_bytes: METADATA_PAGE_BYTES,
            max_records_per_page: METADATA_RECORDS_PER_PAGE,
            max_records: records,
            max_pages: records,
            max_file_bytes: bytes,
        };
        Ok(Self {
            schema_version: 1,
            expected_chunk_bytes: EXPECTED_CHUNK_BYTES,
            expected_tree_pages: file_budget(records, wire_bytes),
            // Same 64MiB complete recovery-map artifact ceiling as the legacy
            // reader; no count-derived payload or journal space is granted.
            recovery_map_pages: file_budget(map_records, NATIVE_REPORT_BYTES as u64),
        })
    }
}

#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CountAdmission {
    pub schema_version: u32,
    pub source_inspection_sha256: [u8; 32],
    pub raw_identities: u32,
    pub files: u32,
    pub directories: u32,
    pub data_streams: u32,
    pub object_slots: u32,
    pub raw_identity_slots: u32,
    pub data_stream_slots: u32,
    pub maximum_expected_tree_bytes: u32,
    pub maximum_inspection_bytes: u32,
    pub maximum_native_report_bytes: u32,
    pub projected_owned_handle_slots: u32,
    pub maximum_owned_handle_slots: u32,
    pub maximum_constructor_input_metadata_bytes: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub paged_resources: Option<PagedResourceBudget>,
}

impl CountAdmission {
    pub fn new(
        source_inspection_sha256: [u8; 32],
        raw: usize,
        files: usize,
        dirs: usize,
        streams: usize,
    ) -> io::Result<Self> {
        let narrow = |n| u32::try_from(n).map_err(io::Error::other);
        let value = Self {
            schema_version: 1,
            source_inspection_sha256,
            raw_identities: narrow(raw)?,
            files: narrow(files)?,
            directories: narrow(dirs)?,
            data_streams: narrow(streams)?,
            object_slots: OBJECT_SLOTS as u32,
            raw_identity_slots: RAW_IDENTITIES as u32,
            data_stream_slots: DATA_STREAMS as u32,
            maximum_expected_tree_bytes: EXPECTED_TREE_BYTES as u32,
            maximum_inspection_bytes: INSPECTION_BYTES as u32,
            maximum_native_report_bytes: NATIVE_REPORT_BYTES as u32,
            projected_owned_handle_slots: narrow(
                files
                    .checked_add(dirs)
                    .and_then(|n| streams.checked_mul(2).and_then(|s| n.checked_add(s)))
                    .and_then(|n| n.checked_add(8))
                    .ok_or_else(|| io::Error::other("owning handle projection overflow"))?,
            )?,
            maximum_owned_handle_slots: OWNED_HANDLE_SLOTS as u32,
            maximum_constructor_input_metadata_bytes: EXPECTED_TREE_BYTES as u32,
            paged_resources: None,
        };
        value.validate()?;
        Ok(value)
    }

    /// Select schema two only from complete actual source counts. The caller
    /// still needs the live frozen source and active paged owning consumers.
    pub fn new_paged(
        source_inspection_sha256: [u8; 32],
        raw: usize,
        files: usize,
        dirs: usize,
        streams: usize,
    ) -> io::Result<Self> {
        let narrow = |n| u32::try_from(n).map_err(io::Error::other);
        let stream_handles = streams
            .checked_mul(2)
            .and_then(|n| n.checked_add(8))
            .ok_or_else(|| io::Error::other("owning handle projection overflow"))?;
        let object_slots = raw.min(
            OWNED_HANDLE_SLOTS
                .checked_sub(stream_handles)
                .ok_or_else(|| {
                    io::Error::other("streams exhaust the existing owned-handle budget")
                })?,
        );
        let objects = files
            .checked_add(dirs)
            .ok_or_else(|| io::Error::other("complete object count overflow"))?;
        let value = Self {
            schema_version: 2,
            source_inspection_sha256,
            raw_identities: narrow(raw)?,
            files: narrow(files)?,
            directories: narrow(dirs)?,
            data_streams: narrow(streams)?,
            object_slots: narrow(object_slots)?,
            raw_identity_slots: RAW_IDENTITIES as u32,
            data_stream_slots: DATA_STREAMS as u32,
            maximum_expected_tree_bytes: EXPECTED_TREE_BYTES as u32,
            maximum_inspection_bytes: INSPECTION_BYTES as u32,
            maximum_native_report_bytes: NATIVE_REPORT_BYTES as u32,
            projected_owned_handle_slots: narrow(
                objects
                    .checked_add(stream_handles)
                    .ok_or_else(|| io::Error::other("owning handle projection overflow"))?,
            )?,
            maximum_owned_handle_slots: OWNED_HANDLE_SLOTS as u32,
            maximum_constructor_input_metadata_bytes: EXPECTED_TREE_BYTES as u32,
            paged_resources: Some(PagedResourceBudget::for_counts(
                objects as u64,
                dirs as u64,
                streams as u64,
                EXPECTED_TREE_BYTES as u64,
            )?),
        };
        value.validate()?;
        Ok(value)
    }

    pub const fn requires_paged_metadata(&self) -> bool {
        self.schema_version == 2
    }

    #[cfg(windows)]
    pub fn expected_page_budget(&self) -> io::Result<crate::metadata_pages::PageBudget> {
        self.validate()?;
        self.paged_resources
            .ok_or_else(|| io::Error::other("legacy admission has no paged budget"))?
            .expected_tree_pages
            .native()
    }

    #[cfg(windows)]
    pub fn map_page_budget(&self) -> io::Result<crate::metadata_pages::PageBudget> {
        self.validate()?;
        self.paged_resources
            .ok_or_else(|| io::Error::other("legacy admission has no paged budget"))?
            .recovery_map_pages
            .native()
    }

    pub fn validate(&self) -> io::Result<()> {
        let objects = u64::from(self.files) + u64::from(self.directories);
        if !matches!(self.schema_version, 1 | 2)
            || self.source_inspection_sha256 == [0; 32]
            || self.directories == 0
            || self.raw_identities == 0
            || objects > u64::from(self.raw_identities)
            || objects > u64::from(self.object_slots)
            || self.files > self.data_streams
            || self.data_streams > self.data_stream_slots
            || self.raw_identities > self.raw_identity_slots
            || self.object_slots == 0
            || self.object_slots as usize
                > if self.schema_version == 1 {
                    OBJECT_SLOTS
                } else {
                    RAW_IDENTITIES
                }
            || self.raw_identity_slots == 0
            || self.raw_identity_slots as usize > RAW_IDENTITIES
            || self.data_stream_slots == 0
            || self.data_stream_slots as usize > DATA_STREAMS
            || self.maximum_expected_tree_bytes == 0
            || self.maximum_expected_tree_bytes as usize > EXPECTED_TREE_BYTES
            || self.maximum_inspection_bytes == 0
            || self.maximum_inspection_bytes as usize > INSPECTION_BYTES
            || self.maximum_native_report_bytes == 0
            || self.maximum_native_report_bytes as usize > NATIVE_REPORT_BYTES
            || u64::from(self.projected_owned_handle_slots)
                != objects + 2 * u64::from(self.data_streams) + 8
            || self.projected_owned_handle_slots > self.maximum_owned_handle_slots
            || self.maximum_owned_handle_slots as usize > OWNED_HANDLE_SLOTS
            || self.maximum_constructor_input_metadata_bytes == 0
            || self.maximum_constructor_input_metadata_bytes as usize > EXPECTED_TREE_BYTES
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid bounded tree count admission",
            ));
        }
        if self.schema_version == 1 {
            if self.paged_resources.is_some() {
                return Err(io::Error::other(
                    "legacy count admission cannot claim paged resources",
                ));
            }
        } else {
            let remaining = u64::from(self.maximum_owned_handle_slots)
                .checked_sub(2 * u64::from(self.data_streams) + 8)
                .ok_or_else(|| io::Error::other("paged stream handles exhaust the owned budget"))?;
            let expected = PagedResourceBudget::for_counts(
                objects,
                u64::from(self.directories),
                u64::from(self.data_streams),
                u64::from(self.maximum_expected_tree_bytes),
            )?;
            if u64::from(self.object_slots) != u64::from(self.raw_identities).min(remaining)
                || self.paged_resources != Some(expected)
            {
                return Err(io::Error::other(
                    "paged count/resource budget differs from the complete domain",
                ));
            }
        }
        Ok(())
    }

    /// [`Self::validate_tree`] of the new tree, as
    /// [`SourceResourceAdmission::validate_new_tree`].
    pub fn validate_new_tree(&self, files: usize, dirs: usize, streams: usize) -> io::Result<()> {
        let (files, dirs, streams) = crate::plain_ledger::declared()
            .admitted_from_new(files as u64, dirs as u64, streams as u64)
            .map_err(io::Error::other)?;
        self.validate_tree(
            usize::try_from(files).map_err(io::Error::other)?,
            usize::try_from(dirs).map_err(io::Error::other)?,
            usize::try_from(streams).map_err(io::Error::other)?,
        )
    }

    pub fn validate_tree(&self, files: usize, dirs: usize, streams: usize) -> io::Result<()> {
        self.validate()?;
        if files != self.files as usize
            || dirs != self.directories as usize
            || streams != self.data_streams as usize
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "complete tree counts differ from source admission",
            ));
        }
        Ok(())
    }

    pub fn validate_expected_bytes(&self, value: &impl Serialize) -> io::Result<usize> {
        self.validate_serialized_bytes(value, self.maximum_expected_tree_bytes as usize)
    }
    pub fn validate_constructor_metadata(&self, value: &impl Serialize) -> io::Result<usize> {
        self.validate_serialized_bytes(
            value,
            self.maximum_constructor_input_metadata_bytes as usize,
        )
    }
    pub fn validate_inspection_bytes(&self, value: &impl Serialize) -> io::Result<usize> {
        self.validate_serialized_bytes(value, self.maximum_inspection_bytes as usize)
    }
    fn validate_serialized_bytes(&self, value: &impl Serialize, limit: usize) -> io::Result<usize> {
        struct Count {
            used: usize,
            limit: usize,
        }
        impl io::Write for Count {
            fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
                self.used = self
                    .used
                    .checked_add(bytes.len())
                    .filter(|n| *n <= self.limit)
                    .ok_or_else(|| {
                        io::Error::other("metadata exceeds pinned tree resource byte ceiling")
                    })?;
                Ok(bytes.len())
            }
            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }
        self.validate()?;
        let mut count = Count { used: 0, limit };
        serde_json::to_writer_pretty(&mut count, value).map_err(io::Error::other)?;
        Ok(count.used)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::plain_ledger::{
        DeclaredDrops, LEDGER_KIND, LedgerRow, LedgerState, PlainKind, PlainLedger, declare,
    };

    #[test]
    fn native_row_accounting_preserves_legacy_admissions_and_wire_caps() {
        let resource = ResourceBudget {
            schema_version: 1,
            ram_bytes: 1 << 30,
            scratch_bytes: 8 << 30,
            page_bytes: METADATA_PAGE_BYTES,
            max_row_bytes: 4 << 20,
            retained_index_bytes: 256 << 20,
            handle_slots: 10_000,
        };
        for new in [
            SourceResourceAdmission::new,
            SourceResourceAdmission::new_windows,
        ] {
            let current = new([7; 32], 100, 30, 10, 5, 10, resource).unwrap();
            let mut legacy_json = serde_json::to_value(current).unwrap();
            assert_eq!(
                legacy_json
                    .as_object_mut()
                    .unwrap()
                    .remove("native_row_accounting"),
                Some(serde_json::json!("raw-chunks"))
            );
            assert_eq!(
                legacy_json
                    .as_object_mut()
                    .unwrap()
                    .remove("expected_digest_encoding"),
                Some(serde_json::json!("compact-json-v1"))
            );
            let legacy: SourceResourceAdmission =
                serde_json::from_value(legacy_json.clone()).unwrap();
            legacy.validate().unwrap();
            assert_eq!(serde_json::to_value(legacy).unwrap(), legacy_json);
            assert_eq!(legacy.native_pages, current.native_pages);
            assert_eq!(legacy.budget, current.budget);
            assert_eq!(
                legacy.native_semantic_byte_budget(),
                legacy.native_pages.max_file_bytes / 2
            );
            assert_eq!(
                current.native_semantic_byte_budget(),
                current.native_pages.max_file_bytes
            );
            assert_eq!(
                legacy.expected_semantic_byte_budget(),
                legacy.semantic_byte_budget()
            );
            assert_eq!(
                current.expected_semantic_byte_budget(),
                current.expected_pages.max_file_bytes
            );
        }
    }

    #[test]
    fn constructor_stream_uses_its_recorded_encoding_and_budget() {
        let budget = ResourceBudget {
            schema_version: 1,
            ram_bytes: 64 << 20,
            scratch_bytes: 8 << 20,
            page_bytes: 4096,
            max_row_bytes: 4096,
            retained_index_bytes: 1 << 20,
            handle_slots: 1024,
        };
        let current = SourceResourceAdmission::new([7; 32], 100, 30, 10, 5, 10, budget).unwrap();
        let legacy = SourceResourceAdmission {
            expected_digest_encoding: ExpectedDigestEncoding::LegacyPrettyJson,
            ..current
        };
        let rows = vec![0u8; (current.semantic_byte_budget() / 2) as usize];
        assert_eq!(
            current.validate_constructor_metadata(&rows).unwrap(),
            current.semantic_byte_budget() + 1,
        );
        assert!(legacy.validate_constructor_metadata(&rows).is_err());
        #[cfg(windows)]
        assert!(current.validate_allocation_witness_metadata(&rows).is_err());

        let too_large = vec![0u8; (current.expected_semantic_byte_budget() / 2) as usize];
        assert!(current.validate_constructor_metadata(&too_large).is_err());
    }

    #[test]
    fn the_new_tree_is_counted_with_exactly_its_declared_drops() {
        // A source of 3 files and 2 directories with 4 data streams, one of
        // them a WOF file's WofCompressedData, which the new tree drops.
        let admission = CountAdmission::new([7; 32], 10, 3, 2, 4).unwrap();
        assert!(admission.validate_new_tree(3, 2, 3).is_err());
        declare(
            DeclaredDrops::from_ledger(&PlainLedger {
                kind: LEDGER_KIND.into(),
                agreed_list_sha256: String::new(),
                frozen_list_sha256: String::new(),
                source_inspection_sha256: String::new(),
                rows: vec![LedgerRow {
                    kind: PlainKind::WofExpanded,
                    paths: vec!["\\wof.bin".into()],
                    record_number: 40,
                    sequence_number: 1,
                    before: LedgerState::default(),
                    after: LedgerState::default(),
                    witness: "raw".into(),
                    plain_copy: None,
                    efs: None,
                    cloud: None,
                    left_out: None,
                    sis: None,
                    dropped_streams: Vec::new(),
                    recorded_streams: Vec::new(),
                }],
            })
            .unwrap(),
        );
        let held = admission.validate_new_tree(3, 2, 3);
        // The raw volume's own count is not the new tree's.
        let raw = admission.validate_tree(3, 2, 3);
        // A tree that kept the stream, or lost another, is not this one.
        let kept = admission.validate_new_tree(3, 2, 4);
        let lost = admission.validate_new_tree(3, 2, 2);
        declare(DeclaredDrops::default());
        assert!(held.is_ok() && raw.is_err() && kept.is_err() && lost.is_err());
    }
}
