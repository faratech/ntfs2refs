//! The DLLs the executables need before `main`. The recovery environment
//! (WinRE) and WinPE run the converter for the running Windows and the restart
//! route; a static import of a DLL they lack stops the executable before it
//! prints a line (#351: cldapi.dll). Each DLL here was in the executables of
//! 0.0.4, which started there. One that is not goes through
//! `n2r_win32::system_dll`, loaded when first used.

/// What the executables may import statically.
const STARTS_IN_WINRE: &[&str] = &[
    "advapi32.dll",
    "api-ms-win-core-synch-l1-2-0.dll",
    "bcrypt.dll",
    "bcryptprimitives.dll",
    "dbghelp.dll",
    "kernel32.dll",
    "kernelbase.dll",
    "ntdll.dll",
    "ole32.dll",
    "oleaut32.dll",
    "psapi.dll",
    "version.dll",
    "virtdisk.dll",
];

fn u16_at(bytes: &[u8], at: usize) -> usize {
    u16::from_le_bytes([bytes[at], bytes[at + 1]]) as usize
}

fn u32_at(bytes: &[u8], at: usize) -> usize {
    u32::from_le_bytes(bytes[at..at + 4].try_into().unwrap()) as usize
}

/// The names of the DLLs in a PE file's import directory (not its delayed
/// imports), in lower case.
fn static_imports(bytes: &[u8]) -> Vec<String> {
    let pe = u32_at(bytes, 0x3c);
    assert_eq!(&bytes[pe..pe + 4], b"PE\0\0");
    let sections = u16_at(bytes, pe + 6);
    let optional = pe + 24;
    let optional_size = u16_at(bytes, pe + 20);
    let directories = optional
        + if u16_at(bytes, optional) == 0x20b {
            112
        } else {
            96
        };
    let table: Vec<(usize, usize, usize)> = (0..sections)
        .map(|n| {
            let at = optional + optional_size + n * 40;
            let virtual_size = u32_at(bytes, at + 8);
            let raw_size = u32_at(bytes, at + 16);
            (
                u32_at(bytes, at + 12),
                virtual_size.max(raw_size),
                u32_at(bytes, at + 20),
            )
        })
        .collect();
    let offset = |rva: usize| {
        table
            .iter()
            .find(|(start, size, _)| (*start..start + size).contains(&rva))
            .map(|(start, _, raw)| rva - start + raw)
            .expect("an address inside a section")
    };
    let mut names = Vec::new();
    let mut at = offset(u32_at(bytes, directories + 8));
    loop {
        let name = u32_at(bytes, at + 12);
        if name == 0 && u32_at(bytes, at) == 0 && u32_at(bytes, at + 16) == 0 {
            return names;
        }
        let start = offset(name);
        let end = start + bytes[start..].iter().position(|&b| b == 0).unwrap();
        names.push(String::from_utf8_lossy(&bytes[start..end]).to_ascii_lowercase());
        at += 20;
    }
}

#[test]
fn the_executables_import_only_what_the_recovery_environment_has() {
    for executable in [
        env!("CARGO_BIN_EXE_ntfs2refs"),
        env!("CARGO_BIN_EXE_ntfs2refs-recovery"),
    ] {
        let bytes = std::fs::read(executable).unwrap();
        let missing: Vec<_> = static_imports(&bytes)
            .into_iter()
            .filter(|name| !STARTS_IN_WINRE.contains(&name.as_str()))
            .collect();
        assert!(
            missing.is_empty(),
            "{executable} imports {missing:?} before main; the recovery environment may not have them: load them with n2r_win32::system_dll"
        );
    }
}
