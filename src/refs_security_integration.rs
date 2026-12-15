//! Paid, constructor-only trust-label repair. Source expectations remain exact.
use crate::{
    artifact_arena::{ArenaRamLease, ArtifactArena, ArtifactGroup},
    general_source_admission::resource::ResourceSourceContext,
    ntfs_inspect::{SourceMetadataBudget, paged_storage::SourceScratch},
    refs_security_descriptor::{self, TrustLabelPlaceholder},
    refs_security_repair::{CompletedSecurityRepair, SecurityRepairBudget},
};
use anyhow::{Context, Result, ensure};
use n2r_win32::{
    GeneralFrozenPartition, NativeEvent,
    journal_file::GeneralJournalStorageBinding,
    shadow_native::input_domain::{InputDomain, ObjectInput},
    tree_resources::ResourceBudget,
};
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeSet,
    io::{Read, Seek, SeekFrom},
    path::Path,
};

const REPAIR_SCRATCH: u64 = 128 << 20;
const REPAIR_RAM: u64 = 96 << 20;
const GRAPH_PAGES: u32 = 4096;
const CHANGED_CLUSTERS: u32 = 4096;
const JOURNAL_BYTES: u64 = 64 << 20;

/// Two real arenas receive disjoint parts of the caller's observed envelope.
/// The main arena never borrows the repair share, or vice versa.
#[derive(Clone, Copy, Serialize)]
pub(crate) struct TrustRepairAllocation {
    pub(crate) original: ResourceBudget,
    pub(crate) main: ResourceBudget,
    pub(crate) repair: ResourceBudget,
}
impl TrustRepairAllocation {
    fn parts(original: ResourceBudget) -> Result<(ResourceBudget, ResourceBudget)> {
        original.validate()?;
        let mut main = original;
        main.ram_bytes = main
            .ram_bytes
            .checked_sub(REPAIR_RAM)
            .context("Windows trust repair cannot fit its reserved RAM")?;
        main.scratch_bytes = main
            .scratch_bytes
            .checked_sub(REPAIR_SCRATCH)
            .context("Windows trust repair cannot fit its reserved scratch")?;
        main.retained_index_bytes = main
            .retained_index_bytes
            .checked_sub(1 << 20)
            .context("Windows trust repair cannot fit its reserved index state")?;
        main.handle_slots = main
            .handle_slots
            .checked_sub(64)
            .context("Windows trust repair cannot fit its reserved handles")?;
        let repair = ResourceBudget {
            schema_version: 1,
            ram_bytes: REPAIR_RAM,
            scratch_bytes: REPAIR_SCRATCH,
            page_bytes: 64 << 10,
            max_row_bytes: 64 << 10,
            retained_index_bytes: 1 << 20,
            handle_slots: 64,
        };
        Ok((main, repair))
    }

    /// Before writing the parent plan, trim only unneeded handle capacity
    /// that was derived from the whole RAM share. The main arena now has
    /// less RAM. Recovery must always split the recorded plan exactly.
    pub(crate) fn fit_fresh(
        original: ResourceBudget,
        observed_handles: Option<u64>,
    ) -> Result<ResourceBudget> {
        let (main, repair) = Self::parts(original)?;
        let mut fitted = original;
        if let Some(affordable) = main.affordable_handles()
            && affordable < main.handle_slots
        {
            if let Some(demand) = observed_handles {
                ensure!(
                    demand <= affordable,
                    "after reserving Windows trust repair the main arena can fund {affordable} handle slots but the source needs {demand}"
                );
            }
            fitted.handle_slots = affordable
                .checked_add(repair.handle_slots)
                .context("Windows trust repair handle budget overflow")?;
        }
        Self::split(fitted)?;
        Ok(fitted)
    }

    pub(crate) fn split(original: ResourceBudget) -> Result<Self> {
        let (main, repair) = Self::parts(original)?;
        main.validate().with_context(|| format!(
            "validating the Windows conversion budget after reserving {} MiB of RAM and {} MiB of working storage for trust repair",
            repair.ram_bytes >> 20, repair.scratch_bytes >> 20
        ))?;
        repair.validate()?;
        ensure!(
            main.ram_bytes.checked_add(repair.ram_bytes) == Some(original.ram_bytes)
                && main.scratch_bytes.checked_add(repair.scratch_bytes)
                    == Some(original.scratch_bytes)
                && main
                    .retained_index_bytes
                    .checked_add(repair.retained_index_bytes)
                    == Some(original.retained_index_bytes)
                && main.handle_slots.checked_add(repair.handle_slots)
                    == Some(original.handle_slots)
                && repair.page_bytes <= original.page_bytes
                && repair.max_row_bytes <= original.max_row_bytes,
            "trust repair resource shares do not exactly preserve the caller envelope"
        );
        Ok(Self {
            original,
            main,
            repair,
        })
    }
}

pub(crate) struct TrustLabelRecipes {
    values: Vec<TrustLabelPlaceholder>,
    // What the new volume's Object Table and Security Table hold rows for:
    // a table for each directory, and each distinct security descriptor.
    directories: u64,
    descriptors: u64,
    _payments: Vec<ArenaRamLease>,
}
impl TrustLabelRecipes {
    pub(crate) fn is_empty(&self) -> bool {
        self.values.is_empty()
    }
    pub(crate) fn len(&self) -> usize {
        self.values.len()
    }

    /// The most pages the repair's plan may read of the new volume
    /// (`refs_security_patch`): for each of its two checkpoints, both Object
    /// Table roots, each with the Security Table below it. The Object Table
    /// has a row for each directory's table and for some dozens of the file
    /// system's own, at least sixteen to a leaf (each well under a
    /// kilobyte); the Security Table one for each distinct descriptor, at
    /// least one to a leaf (none is larger than a page). The levels above
    /// the leaves add a sixteenth, and each tree its depth. Never fewer than
    /// the 4,096 pages that were the bound before: 1,024 a walk, which the
    /// thin clone of a 10 TB Windows volume (84,648 directories) exhausted
    /// ("trust-label graph page budget exhausted").
    pub(crate) fn graph_pages(&self) -> u32 {
        const SYSTEM_TABLES: u64 = 64;
        const LEVELS: u64 = 9;
        let leaves = self
            .directories
            .saturating_add(SYSTEM_TABLES)
            .div_ceil(16)
            .saturating_add(self.descriptors);
        let walk = leaves
            .saturating_add(leaves / 16)
            .saturating_add(2 * LEVELS);
        let pages = walk.saturating_mul(4).saturating_add(2);
        u32::try_from(pages).unwrap_or(u32::MAX).max(GRAPH_PAGES)
    }
}

pub(crate) fn collect_recipes(
    inputs: &impl InputDomain,
    arena: &ArtifactArena,
) -> Result<TrustLabelRecipes> {
    let maximum = arena
        .budget()
        .max_row_bytes
        .min(refs_security_descriptor::MAX_DESCRIPTOR_BYTES as u64);
    let _working = arena.reserve_ram(refs_security_descriptor::constructor_working_bytes(
        maximum,
    )?)?;
    let mut seen = BTreeSet::<[u8; 32]>::new();
    let mut values = Vec::new();
    let mut payments = Vec::new();
    let mut directories = 0u64;
    for index in 0..inputs.len() {
        let object = inputs.object(index)?;
        let input = object.input();
        if input.directory {
            directories += 1;
        }
        ensure!(
            input.security.len() as u64 <= maximum,
            "trust-repair source SD exceeds its admitted row"
        );
        let key: [u8; 32] = Sha256::digest(input.security).into();
        if seen.contains(&key) {
            continue;
        }
        let bytes = (input.security.len() as u64)
            .checked_mul(4)
            .and_then(|n| n.checked_add(1024))
            .context("trust-recipe RAM overflow")?;
        let payment = arena.reserve_ram(bytes)?;
        let prepared =
            refs_security_descriptor::prepare_trust_label_placeholder(input.security, maximum)?;
        seen.insert(key);
        if let Some(prepared) = prepared {
            ensure!(
                values.len() < 16_384,
                "trust-repair descriptor domain exceeds the implemented graph profile"
            );
            values.push(prepared);
        }
        payments.push(payment);
    }
    Ok(TrustLabelRecipes {
        values,
        directories,
        descriptors: seen.len() as u64,
        _payments: payments,
    })
}

pub(crate) fn repair_constructor_shadow(
    context: &mut ResourceSourceContext,
    mut shadow: GeneralFrozenPartition,
    recipes: &TrustLabelRecipes,
    allocation: TrustRepairAllocation,
    main_arena: &ArtifactArena,
    journal: &GeneralJournalStorageBinding,
    output: &Path,
    events: &mut Vec<NativeEvent>,
) -> Result<(GeneralFrozenPartition, CompletedSecurityRepair)> {
    ensure!(
        !recipes.is_empty() && main_arena.budget() == allocation.main,
        "actual Windows trust-repair owner or allocation is absent"
    );
    let mut graph_memory = Vec::new();
    let mut vbr = [0u8; 512];
    shadow.seek(SeekFrom::Start(0))?;
    shadow.read_exact(&mut vbr)?;
    let image_bytes = shadow.byte_len();
    let geometry = crate::refs_inspect::inspect_boot_sector(&vbr, image_bytes)?;
    let plan = crate::refs_security_patch::plan_native_canonical_trust_label_restoration_accounted(
        &mut shadow,
        image_bytes,
        &hex::encode(Sha256::digest(vbr)),
        geometry.volume_serial,
        &recipes.values,
        recipes.graph_pages(),
        CHANGED_CLUSTERS,
        &mut |bytes| {
            graph_memory.push(main_arena.reserve_ram(bytes)?);
            Ok(())
        },
    )?;
    ensure!(
        !output.exists(),
        "fresh constructor security-repair arena required"
    );
    std::fs::create_dir(output)?;
    let source_binding = {
        let (source, _) = context.source_and_inspection()?;
        source.binding().clone()
    };
    let repair_arena = ArtifactArena::new_fixed(
        output,
        allocation.repair,
        &[source_binding, shadow.binding().clone()],
    )?;
    let metadata = repair_arena.reserve_group(ArtifactGroup::Capture, REPAIR_SCRATCH / 2)?;
    let scratch = SourceScratch::new_bounded_auxiliary_in_arena(
        SourceMetadataBudget::from_resource_budget(allocation.repair)?,
        metadata.clone(),
    )?;
    let (source, _) = context.source_and_inspection()?;
    let result = crate::refs_security_repair::repair_shadow(
        source,
        shadow,
        &plan,
        &repair_arena,
        &metadata,
        &scratch,
        output,
        SecurityRepairBudget {
            maximum_changed_clusters: CHANGED_CLUSTERS,
            maximum_journal_bytes: JOURNAL_BYTES,
        },
        journal,
        events,
    )?;
    drop(plan);
    drop(graph_memory);
    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn recipes(directories: u64, descriptors: u64) -> TrustLabelRecipes {
        TrustLabelRecipes {
            values: Vec::new(),
            directories,
            descriptors,
            _payments: Vec::new(),
        }
    }

    /// The plan may read what the new volume's tables can hold, four walks
    /// of them; a volume with few directories keeps the bound it had.
    #[test]
    fn the_plan_reads_as_many_pages_as_the_volume_s_tables_can_hold() {
        assert_eq!(recipes(1_000, 200).graph_pages(), GRAPH_PAGES);
        // The thin clone of the 10 TB Windows volume, which 4,096 pages did
        // not hold.
        let pages = recipes(84_648, 10_000).graph_pages();
        assert!(pages > 4 * (84_648 / 16 + 10_000), "{pages}");
        assert!(recipes(200_000, 10_000).graph_pages() > pages);
        assert!(recipes(84_648, 20_000).graph_pages() > pages);
        assert_eq!(recipes(u64::MAX, u64::MAX).graph_pages(), u32::MAX);
    }
}
