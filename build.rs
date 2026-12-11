//! A version resource (VERSIONINFO) in each executable a release carries.
//!
//! `ntfs2refs update` installs an executable only if its version resource
//! names ntfs2refs, that executable, and exactly the release's version
//! (`n2r_win32::update_trust`), as htop-win's updater does; htop-win's
//! build.rs generates the resource the same way, from Cargo.toml, so it can
//! never go stale. Windows' file properties show it too.

/// The executables of a release: `n2r_win32::update_trust::RELEASE_EXECUTABLES`
/// without `.exe`, with what Windows shows as each one's description.
const EXECUTABLES: &[(&str, &str)] = &[
    ("ntfs2refs", "Converts an NTFS volume to ReFS in place"),
    (
        "ntfs2refs-recovery",
        "ntfs2refs in the recovery environment: converts or recovers there",
    ),
    (
        "lab-volume-manifest",
        "Lists a volume in full and compares two listings (ntfs2refs)",
    ),
];

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    // A version bump alone must make the resource again.
    println!("cargo:rerun-if-env-changed=CARGO_PKG_VERSION");
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("windows") {
        return;
    }
    let version = std::env::var("CARGO_PKG_VERSION").expect("Cargo sets CARGO_PKG_VERSION");
    let numeric = numeric_version(&version);
    let out = std::path::PathBuf::from(std::env::var("OUT_DIR").expect("Cargo sets OUT_DIR"));
    for (name, description) in EXECUTABLES {
        let path = out.join(format!("{name}.rc"));
        std::fs::write(&path, resource(name, description, &version, &numeric))
            .expect("write the version resource");
        embed_resource::compile_for(&path, [name], embed_resource::NONE)
            .manifest_optional()
            .unwrap_or_else(|error| {
                panic!("cannot compile the version resource of {name}: {error}")
            });
    }
}

/// `major,minor,patch,0` from a SemVer version, for FILEVERSION.
fn numeric_version(version: &str) -> String {
    let core = version.split(['-', '+']).next().unwrap_or(version);
    let parts: Vec<u16> = core
        .split('.')
        .map(|part| {
            part.parse()
                .unwrap_or_else(|_| panic!("version {version} is not major.minor.patch"))
        })
        .collect();
    assert_eq!(parts.len(), 3, "version {version} is not major.minor.patch");
    format!("{},{},{},0", parts[0], parts[1], parts[2])
}

fn resource(name: &str, description: &str, version: &str, numeric: &str) -> String {
    format!(
        r#"1 VERSIONINFO
FILEVERSION {numeric}
PRODUCTVERSION {numeric}
FILEFLAGSMASK 0x3F
FILEFLAGS 0x0
FILEOS 0x40004
FILETYPE 0x1
FILESUBTYPE 0x0
BEGIN
    BLOCK "StringFileInfo"
    BEGIN
        BLOCK "040904B0"
        BEGIN
            VALUE "CompanyName", "Fara Technologies LLC"
            VALUE "FileDescription", "{description}"
            VALUE "FileVersion", "{version}"
            VALUE "InternalName", "{name}"
            VALUE "LegalCopyright", "Copyright (c) 2026 Fara Technologies LLC. Temporary evaluation licence."
            VALUE "OriginalFilename", "{name}.exe"
            VALUE "ProductName", "ntfs2refs"
            VALUE "ProductVersion", "{version}"
        END
    END
    BLOCK "VarFileInfo"
    BEGIN
        VALUE "Translation", 0x409, 1200
    END
END
"#
    )
}
