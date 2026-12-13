//! Explicit resource accounting for selected capture. This policy never grants
//! source admission, raw writes, journal replay or permission to skip bytes.
#[cfg(windows)]
use n2r_win32::general_layout::GeneralDiskLayoutProfile;
use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SelectedCapacityPolicy {
    /// Historical admission charges every selected old byte to journal space.
    #[default]
    ConservativeV1,
    /// Charge only stored old bytes after actual whole-range zero observation.
    /// The caller must bind this intent to CapacityPinnedV3 and the actual
    /// admitted source; preparation still checks every declared old-zero byte.
    OldZeroActualBytesV1,
    /// Preserve every selected NTFS allocation and COPY source, but leave
    /// proven-free destinations unrestored on rollback. Their actual old
    /// 4 KiB hashes remain in the journal for foreign-write detection.
    /// This requires fresh frozen allocation evidence and VSS admission.
    SourceFreeActualBytesV1,
}

impl SelectedCapacityPolicy {
    pub fn is_conservative(&self) -> bool {
        matches!(self, Self::ConservativeV1)
    }

    pub fn allows_source_free(&self) -> bool {
        matches!(self, Self::SourceFreeActualBytesV1)
    }

    /// Whole-disk data conversion can move files through NTFS to avoid target
    /// collisions. Offline Windows uses its fresh frozen allocation proof
    /// directly and leaves extent placement untouched before the freeze,
    /// except where its working storage is on its own disk: there the files
    /// in the new file system's way are moved by NTFS (in the recovery
    /// environment, where nothing else uses the volume), so that their old
    /// bytes need no journal and their data no copy.
    #[cfg(windows)]
    pub(crate) fn uses_live_prealignment(
        &self,
        layout: GeneralDiskLayoutProfile,
        mode: crate::execution_mode::ExecutionMode,
    ) -> bool {
        mode == crate::execution_mode::ExecutionMode::Convert
            && self.allows_source_free()
            && (layout != GeneralDiskLayoutProfile::OfflineWindows
                || n2r_win32::same_disk::active().is_some())
    }

    /// Preserve exact zero runs so the journal can recreate them without
    /// storing their old payload. Historical admission keeps its grouping.
    pub(crate) fn can_coalesce_old(
        self,
        previous_zero: Option<bool>,
        old_zero: bool,
        previous_free: bool,
        source_free: bool,
    ) -> bool {
        self.is_conservative()
            || (previous_free == source_free && previous_zero.is_none_or(|zero| zero == old_zero))
    }
}

#[cfg(test)]
mod tests {
    use super::SelectedCapacityPolicy::*;

    #[cfg(windows)]
    #[test]
    fn offline_windows_uses_free_space_encoding_without_live_moves() {
        use super::GeneralDiskLayoutProfile::{DedicatedData, OfflineWindows, SharedData};
        use crate::execution_mode::ExecutionMode::{Convert, Diagnose};

        assert!(SourceFreeActualBytesV1.allows_source_free());
        assert!(!SourceFreeActualBytesV1.uses_live_prealignment(OfflineWindows, Convert));
        assert!(SourceFreeActualBytesV1.uses_live_prealignment(DedicatedData, Convert));
        assert!(SourceFreeActualBytesV1.uses_live_prealignment(SharedData, Convert));
        assert!(!OldZeroActualBytesV1.uses_live_prealignment(DedicatedData, Convert));
        assert!(!ConservativeV1.uses_live_prealignment(DedicatedData, Convert));
        for layout in [DedicatedData, SharedData, OfflineWindows] {
            for policy in [
                SourceFreeActualBytesV1,
                OldZeroActualBytesV1,
                ConservativeV1,
            ] {
                assert!(!policy.uses_live_prealignment(layout, Diagnose));
            }
        }
    }

    #[test]
    fn exact_zero_runs_stay_separate_from_nonzero_rollback_payload() {
        assert!(ConservativeV1.can_coalesce_old(Some(false), true, false, false));
        assert!(!OldZeroActualBytesV1.can_coalesce_old(Some(false), true, false, false));
        assert!(!OldZeroActualBytesV1.can_coalesce_old(Some(true), false, false, false));
        assert!(OldZeroActualBytesV1.can_coalesce_old(Some(true), true, false, false));
        assert!(!SourceFreeActualBytesV1.can_coalesce_old(Some(false), false, true, false));
    }
}
