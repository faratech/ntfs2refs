use super::*;
use serde_json::json;

// The backing inventory normally supplies a checked role. Use its name as
// the role here so each invocation of the row loader can be counted.
fn file(record: u64, name: &str, directory: bool) -> ntfs::FileInventory {
    let mut row: ntfs::FileInventory = serde_json::from_value(json!({
        "record_number": record, "sequence_number": 1, "hard_link_count": 1,
        "base_file_reference": 0, "is_directory": directory, "is_metadata": true,
        "names": [{"name": name, "name_utf16": name.encode_utf16().collect::<Vec<_>>(),
            "namespace": 1, "parent_record_number": 11, "parent_sequence_number": 1}],
        "attributes": [], "streams": []
    }))
    .unwrap();
    if record == 5 || name == DEFERRED[0] {
        row.attributes.push(
            serde_json::from_value(json!({
                "type_code": 256, "name_utf16": "$TXF_DATA".encode_utf16().collect::<Vec<_>>(),
                "instance": 1, "flags": 0, "resident": true, "logical_size": 56,
                "initialized_size": 56, "allocated_size": 56, "lowest_vcn": 0, "extents": [],
                "resident_sha256": "a".repeat(n2r_win32::content_digest::HEX_LEN)
            }))
            .unwrap(),
        );
    }
    if !directory {
        for stream in if name == TOPS {
            &["", "$T"][..]
        } else {
            &[""][..]
        } {
            row.streams.push(ntfs::StreamInventory {
                name: stream.to_string(),
                name_utf16: stream.encode_utf16().collect(),
                resident: true,
                flags: 0,
                logical_size: 1,
                initialized_size: 1,
                allocated_size: 1,
                extents: Vec::new(),
                resident_sha256: None,
                logical_sha256: Some(format!("{record}:{stream}")),
                logical_hash_status: ntfs::LogicalHashStatus::Complete,
            });
        }
    }
    row
}

fn rows() -> Vec<ntfs::FileInventory> {
    let container = |id| format!("{}{id:020}", ntfs_admission::TXF_LOG_CONTAINER);
    vec![
        file(5, ".", true),
        file(40, "", false),
        file(19, DEFERRED[0], true),
        file(20, DEFERRED[1], true),
        file(21, TOPS, false),
        file(22, BLF, false),
        file(23, &container(9), false),
        file(24, &container(4), false),
    ]
}

fn inspect(rows: &[ntfs::FileInventory], count: u64, fast: bool) -> (Result<Scope>, u64) {
    let mut reads = 0;
    let result = inspect_scope_with(
        count,
        |i| {
            reads += 1;
            Ok(rows.get(i as usize).unwrap_or(&rows[1]))
        },
        |row| {
            let name = &row.names[0].name;
            Ok((!name.is_empty()).then(|| name.clone()))
        },
        |_| Ok(false),
        false,
        fast,
    );
    (result, reads)
}

#[test]
fn two_frozen_walks_and_six_bound_lookups_prove_the_same_transaction_scope() {
    let rows = rows();
    let count = 500_511;
    let (expected, old_reads) = inspect(&rows, count, false);
    let (actual, reads) = inspect(&rows, count, true);
    let actual = actual.unwrap();
    assert_eq!(actual.default_log_records, [21, 22, 24, 23]);
    assert_eq!(actual.deferred_directories, [19, 20]);
    assert_eq!(
        serde_json::to_value(actual).unwrap(),
        serde_json::to_value(expected.unwrap()).unwrap()
    );
    assert_eq!(old_reads, count * 10);
    assert_eq!(reads, count * 2 + 6);
}

#[test]
fn combined_walk_refuses_the_same_bad_names_children_and_streams() {
    let refuses = |rows: &[ntfs::FileInventory]| {
        for fast in [false, true] {
            assert!(
                inspect(rows, rows.len() as u64, fast).0.is_err(),
                "fast={fast}"
            );
        }
    };
    let valid = rows();
    for role in 2..valid.len() {
        let mut missing = valid.clone();
        missing.remove(role);
        refuses(&missing);
        let mut duplicate = valid.clone();
        duplicate.push(duplicate[role].clone());
        refuses(&duplicate);
    }
    for parent in [19, 20] {
        let mut child_first = valid.clone();
        let mut alias = child_first[1].names[0].clone();
        alias.parent_record_number = parent;
        child_first[1].names.push(alias);
        refuses(&child_first);
    }
    let mut duplicate_container = valid.clone();
    duplicate_container[6].names = valid[7].names.clone();
    refuses(&duplicate_container);
    let mut partial = valid.clone();
    partial[4].streams[1].initialized_size = 0;
    refuses(&partial);
    let mut unmarked = valid.clone();
    unmarked[2].attributes.clear();
    refuses(&unmarked);
}

#[test]
fn windows_markers_still_need_their_witness_and_legacy_volumes_may_have_no_roles() {
    let mut rows = rows();
    rows[1].attributes = rows[0].attributes.clone();
    for fast in [false, true] {
        assert!(inspect(&rows, rows.len() as u64, fast).0.is_err());
        let mut checked = Vec::new();
        let scope = inspect_scope_with(
            rows.len() as u64,
            |i| Ok(&rows[i as usize]),
            |row| Ok(Some(row.names[0].name.clone())),
            |row| {
                checked.push(row.record_number);
                Ok(row.record_number == 40)
            },
            false,
            fast,
        )
        .unwrap();
        assert_eq!(checked, [5, 40, 19]);
        assert_eq!(scope.windows_user_marker_records, 1);
        assert_eq!(scope.transactional_records, [5, 19]);
        let mut plain = file(5, ".", true);
        plain.attributes.clear();
        let untouched =
            inspect_scope_with(1, |_| Ok(&plain), |_| Ok(None), |_| Ok(false), true, fast).unwrap();
        assert!(untouched.transactional_records.is_empty());
        assert!(untouched.default_log_records.is_empty());
    }
}

#[test]
fn a_selected_role_is_checked_again_at_its_frozen_ordinal() {
    let rows = rows();
    let mut index = ScopeRoles::default();
    index.observe(3, TOPS.to_owned()).unwrap();
    let error = scope_role_file(
        rows.len() as u64,
        &mut |i| Ok(&rows[i as usize]),
        &mut |row| Ok(Some(row.names[0].name.clone())),
        TOPS,
        Some(&index),
    )
    .unwrap_err();
    assert!(error.to_string().contains("namespace changed at row 3"));
}
