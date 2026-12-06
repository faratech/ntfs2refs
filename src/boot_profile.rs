//! The Windows installations whose boot volume this executable converts.
//!
//! `drive_boot::validate` admits a source only when it matches a row here,
//! and `capabilities` reports the same rows, so what is enforced and what is
//! announced cannot drift apart. A row is added together with the lab
//! evidence that qualified it. Nothing here relaxes a check.
use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
pub struct BootProfile {
    pub id: &'static str,
    /// SHA-256 of the source's `Windows\System32\winload.efi`.
    pub winload_efi_sha256: &'static str,
    /// SHA-256 of the source's `Windows\System32\drivers\refs.sys`.
    pub refs_sys_sha256: &'static str,
    /// The Windows build (major, minor, build) the profile was qualified on,
    /// as the installed Windows reports it (RtlGetVersion, `CurrentBuild`).
    pub windows_build: (u16, u16, u16),
    /// The build number stamped in the file versions of that Windows'
    /// loader and ReFS driver. It is not the Windows build: build 26300
    /// stamps its system files 26100, as 24H2 and Server 2025 do, so the
    /// files alone cannot tell those Windows apart. Only the build number is
    /// compared: the major.minor read back is 10.0 or, to a process without
    /// a Windows 10 compatibility manifest (this one), 6.2. A monthly update
    /// changes both files' revisions and hashes but not this stamp: such a
    /// source matches too where its Windows build is known
    /// ([`matching_build`]).
    pub file_build: u16,
    /// How the source's kernel must relate to the Windows running the converter.
    pub kernel_rule: &'static str,
    pub target_format: &'static str,
    pub refs_major_version: u8,
    pub refs_minor_version: u8,
    pub cluster_bytes: u32,
    pub logical_sector_bytes: u32,
    /// The partition length must be a multiple of this. The converter has
    /// the Windows NTFS driver shrink a partition that is not.
    pub geometry_unit_bytes: u64,
    /// The record of the run that qualified conversion and boot.
    pub qualified_by: &'static str,
}

pub const QUALIFIED: &[BootProfile] = &[BootProfile {
    id: "windows-11-build-26300-dev-drive",
    winload_efi_sha256: "1c1a978448b8e0fc2284c13d6e55fde8bf9827dca432cdc8a9be66c2e729adda",
    refs_sys_sha256: "3aa5d90958fc582c5f6567d2b970a3a37b3d4d80a4b58b5a8676943b7860d3c4",
    windows_build: (10, 0, 26300),
    file_build: 26100,
    kernel_rule: "The source and converting Windows have identical ntoskrnl.exe files or ReFS drivers of the same Windows build.",
    target_format: "dev-drive",
    refs_major_version: 3,
    refs_minor_version: 14,
    cluster_bytes: 4096,
    logical_sector_bytes: 512,
    geometry_unit_bytes: 64 << 20,
    qualified_by: "docs/history/release-0.0.1-alpha.md (full-16)",
}];

/// The qualified profile whose loader and ReFS driver are exactly these.
pub fn matching(winload_efi_sha256: &str, refs_sys_sha256: &str) -> Option<&'static BootProfile> {
    QUALIFIED.iter().find(|profile| {
        profile.winload_efi_sha256 == winload_efi_sha256
            && profile.refs_sys_sha256 == refs_sys_sha256
    })
}

/// The qualified profile of this Windows build whose stamped build number
/// both the loader and the ReFS driver carry, whatever their revisions: the
/// same Windows after its monthly updates. `windows` is the installed
/// Windows' own build (major, minor, build), which the file stamps do not
/// say. The stamps' major.minor is not compared: Windows reports 6.2 for it
/// to a process without a Windows 10 manifest, as it does to this one. The
/// ReFS version, the format and the converting Windows' own driver are
/// checked as for an exact match.
pub fn matching_build(
    windows: [u32; 3],
    winload: (u16, u16, u16),
    refs: (u16, u16, u16),
) -> Option<&'static BootProfile> {
    QUALIFIED.iter().find(|profile| {
        let (major, minor, build) = profile.windows_build;
        windows == [u32::from(major), u32::from(minor), u32::from(build)]
            && profile.file_build == winload.2
            && profile.file_build == refs.2
    })
}

/// The build the running Windows reported for itself (RtlGetVersion) before
/// the restart into its recovery environment, bound to the checksums of the
/// loader and ReFS driver it had then. In the environment the same Windows
/// is offline: nothing there says its build (its files are stamped 26100,
/// whatever it is), so the converter takes this build for it, and only
/// where both files are still exactly these ([`Self::build_of`]).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RunningWindowsBuild {
    pub windows_build: [u32; 3],
    pub winload_efi_sha256: String,
    pub refs_sys_sha256: String,
}

impl RunningWindowsBuild {
    /// `10.0.26300:<winload.efi SHA-256>:<refs.sys SHA-256>`, as
    /// [`Self::argument`] writes it.
    pub fn parse(text: &str) -> Result<Self, String> {
        let malformed = || format!("{text:?} is not BUILD:WINLOAD-SHA256:REFS-SHA256");
        let mut parts = text.split(':');
        let (Some(build), Some(winload), Some(refs), None) =
            (parts.next(), parts.next(), parts.next(), parts.next())
        else {
            return Err(malformed());
        };
        let numbers = build
            .split('.')
            .map(str::parse::<u32>)
            .collect::<Result<Vec<_>, _>>()
            .map_err(|_| malformed())?;
        let windows_build: [u32; 3] = numbers.try_into().map_err(|_| malformed())?;
        let sha256 = |value: &str| {
            (value.len() == 64
                && value
                    .bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)))
            .then(|| value.to_owned())
            .ok_or_else(malformed)
        };
        Ok(Self {
            windows_build,
            winload_efi_sha256: sha256(winload)?,
            refs_sys_sha256: sha256(refs)?,
        })
    }

    pub fn argument(&self) -> String {
        let [major, minor, build] = self.windows_build;
        format!(
            "{major}.{minor}.{build}:{}:{}",
            self.winload_efi_sha256, self.refs_sys_sha256
        )
    }

    /// The recorded build, where the loader and the ReFS driver are the ones
    /// the running Windows had; otherwise nothing is known of it.
    pub fn build_of(&self, winload_efi_sha256: &str, refs_sys_sha256: &str) -> Option<[u32; 3]> {
        (self.winload_efi_sha256 == winload_efi_sha256 && self.refs_sys_sha256 == refs_sys_sha256)
            .then_some(self.windows_build)
    }
}

/// The identifiers of every qualified profile, for a refusal to name.
pub fn qualified_ids() -> String {
    QUALIFIED
        .iter()
        .map(|profile| profile.id)
        .collect::<Vec<_>>()
        .join(", ")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sha256_hex(value: &str) -> bool {
        value.len() == 64
            && value
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    }

    #[test]
    fn every_profile_is_well_formed_and_uniquely_identified() {
        assert!(!QUALIFIED.is_empty());
        for (index, profile) in QUALIFIED.iter().enumerate() {
            assert!(
                sha256_hex(profile.winload_efi_sha256) && sha256_hex(profile.refs_sys_sha256),
                "{}",
                profile.id
            );
            assert!(!profile.qualified_by.is_empty(), "{}", profile.id);
            assert!(
                QUALIFIED[..index].iter().all(|earlier| {
                    earlier.id != profile.id
                        && (earlier.winload_efi_sha256, earlier.refs_sys_sha256)
                            != (profile.winload_efi_sha256, profile.refs_sys_sha256)
                }),
                "{} repeats an earlier profile",
                profile.id
            );
        }
    }

    #[test]
    fn a_source_matches_only_with_both_exact_identities() {
        let profile = &QUALIFIED[0];
        assert_eq!(
            matching(profile.winload_efi_sha256, profile.refs_sys_sha256),
            Some(profile)
        );
        let other = "0".repeat(64);
        assert_eq!(matching(&other, profile.refs_sys_sha256), None);
        assert_eq!(matching(profile.winload_efi_sha256, &other), None);
        assert!(qualified_ids().contains(profile.id));
    }

    fn windows_of(profile: &BootProfile) -> [u32; 3] {
        let (major, minor, build) = profile.windows_build;
        [u32::from(major), u32::from(minor), u32::from(build)]
    }

    #[test]
    fn a_later_revision_of_the_same_build_matches_and_another_build_does_not() {
        let profile = &QUALIFIED[0];
        let windows = windows_of(profile);
        let stamp = (10, 0, profile.file_build);
        assert_eq!(matching_build(windows, stamp, stamp), Some(profile));
        let (major, minor, build) = stamp;
        assert_eq!(
            matching_build(windows, (major, minor, build + 1), stamp),
            None
        );
        assert_eq!(
            matching_build(windows, stamp, (major, minor, build - 200)),
            None
        );
    }

    /// Windows 11 build 26300.9974: every system file is stamped
    /// 10.0.26100.9974 while the Windows reports build 26300. The fallback
    /// compared the stamps with 26300 and so could match no 26300 machine.
    #[test]
    fn build_26300_matches_by_its_26100_file_stamp() {
        let profile = QUALIFIED
            .iter()
            .find(|profile| profile.id == "windows-11-build-26300-dev-drive")
            .unwrap();
        assert_eq!(
            matching_build([10, 0, 26300], (10, 0, 26100), (10, 0, 26100)),
            Some(profile)
        );
        // The Windows build is what the stamp leaves open.
        assert_eq!(
            matching_build([10, 0, 26300], (10, 0, 26300), (10, 0, 26300)),
            None
        );
    }

    /// The same files read by this executable, which has no Windows 10
    /// compatibility manifest: Windows reports their versions as 6.2.26100
    /// (6.2.26100.9974 for winload.efi on 26300.9974, where a manifested
    /// reader gets 10.0.26100.9974). The build number is what is compared.
    #[test]
    fn the_stamps_major_minor_as_reported_without_a_manifest_is_not_compared() {
        let profile = &QUALIFIED[0];
        assert_eq!(
            matching_build([10, 0, 26300], (6, 2, 26100), (6, 2, 26100)),
            Some(profile)
        );
        assert_eq!(
            matching_build([10, 0, 26300], (6, 2, 26100), (10, 0, 26100)),
            Some(profile)
        );
        assert_eq!(
            matching_build([10, 0, 26100], (6, 2, 26100), (6, 2, 26100)),
            None
        );
    }

    const WINLOAD: &str = "cd736797b74b87714cd53d78e5724de3bc7263c3db91e4f9eeb66969ad795443";
    const REFS: &str = "73f090134532221059f8587033b5508f8998e3b70d801df412d511ea83000048";

    /// The record the running Windows on 26300.9974 hands to its recovery
    /// environment, where the run of 2026-12-05 was refused for lack of it.
    #[test]
    fn the_running_windows_build_round_trips_and_binds_to_both_files() {
        let record = RunningWindowsBuild {
            windows_build: [10, 0, 26300],
            winload_efi_sha256: WINLOAD.to_owned(),
            refs_sys_sha256: REFS.to_owned(),
        };
        assert_eq!(
            RunningWindowsBuild::parse(&record.argument()).unwrap(),
            record
        );
        assert_eq!(record.build_of(WINLOAD, REFS), Some([10, 0, 26300]));
        let other = "0".repeat(64);
        assert_eq!(record.build_of(&other, REFS), None);
        assert_eq!(record.build_of(WINLOAD, &other), None);
    }

    #[test]
    fn a_malformed_running_windows_build_is_refused() {
        for text in [
            "",
            "10.0.26300",
            &format!("10.0:{WINLOAD}:{REFS}"),
            &format!("10.0.x:{WINLOAD}:{REFS}"),
            &format!("10.0.26300:{WINLOAD}"),
            &format!("10.0.26300:{WINLOAD}:{REFS}:extra"),
            &format!("10.0.26300:{}:{REFS}", WINLOAD.to_uppercase()),
            &format!("10.0.26300:{}:{REFS}", &WINLOAD[1..]),
        ] {
            assert!(RunningWindowsBuild::parse(text).is_err(), "{text:?}");
        }
    }

    /// Windows 11 24H2 and Server 2025 carry the same 26100 stamps; they
    /// are other Windows, not qualified by this profile.
    #[test]
    fn a_26100_windows_with_the_same_stamps_is_not_admitted() {
        assert_eq!(
            matching_build([10, 0, 26100], (10, 0, 26100), (10, 0, 26100)),
            None
        );
    }
}
