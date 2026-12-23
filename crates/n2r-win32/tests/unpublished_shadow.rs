//! Explicit, elevated lab test. Only the fresh shadow returned by the
//! provider can be frozen or retired. The test takes no source device.
#![cfg(windows)]

use n2r_win32::{GeneralFrozenPartition, managed_shadow};
use std::path::PathBuf;

#[test]
#[ignore = "requires an elevated disposable VM with N2R_SHADOW_TEST_DIRECTORY on scratch storage"]
fn retires_a_new_unpublished_shadow_online_held_open_and_frozen() {
    let root = PathBuf::from(
        std::env::var_os("N2R_SHADOW_TEST_DIRECTORY").expect("provide a lab scratch directory"),
    );
    assert!(root.is_absolute() && root.is_dir());
    // Retiring a disk must preserve its format and policy records. Keep
    // the receipts next to those records, including on a failed attempt.
    let run = tempfile::Builder::new()
        .prefix("unpublished-")
        .tempdir_in(&root)
        .unwrap()
        .keep();
    for case in ["online", "held", "frozen"] {
        let path = run.join(format!("{case}.vhdx"));
        let shadow = managed_shadow::create(&path, 2 << 30, 512, 4096)
            .unwrap_or_else(|error| panic!("creating {}: {error}", path.display()));
        let id = shadow.virtual_disk_id.clone();
        let binding = shadow.binding.clone();
        // A handle that stays open refuses the volume's lock (#592).
        let open = (case == "held").then(|| {
            let volume = binding.volume_path().unwrap();
            let file = PathBuf::from(format!("{}\\held.bin", volume.trim_end_matches('\\')));
            std::fs::File::create_new(&file)
                .unwrap_or_else(|error| panic!("creating {}: {error}", file.display()))
        });
        if case == "frozen" {
            let held = GeneralFrozenPartition::isolate(binding.clone(), &mut Vec::new())
                .unwrap_or_else(|error| panic!("freezing {}: {error}", path.display()));
            drop(held);
        }
        let result = shadow.retire_unpublished();
        drop(open);
        let evidence = std::fs::File::create_new(path.with_extension("retirement.json")).unwrap();
        serde_json::to_writer_pretty(evidence, &result).unwrap();
        assert!(result.success, "{result:?}");
        assert_eq!(result.path, path);
        assert_eq!(result.virtual_disk_id, id);
        assert_eq!(result.shadow, binding);
        assert_eq!(result.shadow_disk_attributes_before_detach, Some(3));
        assert_eq!(result.provider_loaded_before_detach, Some(true));
        assert_eq!(result.provider_loaded_after_detach, Some(false));
        assert!(result.detached_observed);
        assert!(result.backing_retirement_requested && result.backing_retired_observed);
        assert!(!result.payload_io_issued && !result.source_device_access_issued);
        assert!(!result.recovery_files_retired);
        assert!(!path.try_exists().unwrap());
        assert!(path.with_extension("format.stdout.log").is_file());
        assert!(path.with_extension("volume-policy.json").is_file());
    }
    for entry in std::fs::read_dir(&run).unwrap() {
        let name = entry.unwrap().file_name().to_string_lossy().to_lowercase();
        assert!(!name.ends_with(".vhdx"), "unexpected image {name}");
    }
    println!("Verified retirement records in {}", run.display());
}
