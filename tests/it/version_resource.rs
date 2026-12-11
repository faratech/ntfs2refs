//! Each executable a release carries has a version resource naming
//! ntfs2refs, itself and this version, read as `ntfs2refs update` reads a
//! downloaded one (build.rs makes it; `n2r_win32::update_trust` checks it).
use n2r_win32::update_trust::{RELEASE_EXECUTABLES, VersionRule, check_update_identity};
use std::path::Path;

#[test]
fn every_executable_of_a_release_names_itself_and_this_version() {
    let version = env!("CARGO_PKG_VERSION");
    let built = [
        ("ntfs2refs.exe", env!("CARGO_BIN_EXE_ntfs2refs")),
        (
            "ntfs2refs-recovery.exe",
            env!("CARGO_BIN_EXE_ntfs2refs-recovery"),
        ),
        (
            "lab-volume-manifest.exe",
            env!("CARGO_BIN_EXE_lab-volume-manifest"),
        ),
    ];
    assert_eq!(
        built.iter().map(|(name, _)| *name).collect::<Vec<_>>(),
        RELEASE_EXECUTABLES,
        "the executables built here are the ones a release carries"
    );
    for (name, path) in built {
        let strings = n2r_win32::update_native::version_strings(Path::new(path))
            .unwrap_or_else(|error| panic!("{name}: {error}"));
        assert_eq!(strings.product_name.as_deref(), Some("ntfs2refs"), "{name}");
        assert_eq!(strings.original_filename.as_deref(), Some(name), "{name}");
        assert_eq!(strings.file_version.as_deref(), Some(version), "{name}");
        // What an update to this version would be held to: a reinstall of
        // the same version is the one rule the running version passes.
        check_update_identity(
            &strings,
            name,
            VersionRule::Reinstall(version),
            version,
            n2r_win32::update_trust::is_newer_version,
        )
        .unwrap_or_else(|error| panic!("{name}: {error}"));
    }
}
