//! Files whose attributes NTFS keeps in more than one MFT record, read by
//! the paged inspection a conversion makes. What a file is does not depend
//! on where its attributes lie: each is compared with the same file in one
//! record.
use super::{
    FileInventory, PagedInspection, RootFileDomain,
    ntfs_records::{self as records, Disk, Parts, Segment},
    ntfs12_volume as ntfs12,
};
use crate::verification_policy::VerificationPolicy;
use n2r_win32::tree_resources::ResourceBudget;
use std::io::Cursor;

/// BIG.BIN and SUB of the synthetic volume, and records it leaves free.
const BIG: u64 = 17;
const SUB: u64 = 18;
const FIRST_FREE: u64 = 20;

fn volume() -> Disk {
    Disk::new(ntfs12::volume(16 * 1024 * 1024, 2048, (1, 2)).image())
}

struct Inspected {
    source: PagedInspection,
    // After the source, whose files lie in it.
    _directory: tempfile::TempDir,
}
impl Inspected {
    fn file(&self, record: u64) -> FileInventory {
        self.source.find_record(record, None).unwrap().unwrap()
    }
    /// What the inspection holds against record `record`.
    fn blockers(&self, record: u64) -> Vec<String> {
        (0..self.source.blocker_count())
            .map(|ordinal| self.source.blocker(ordinal).unwrap())
            .filter(|blocker| blocker.file_record_number == Some(record))
            .map(|blocker| blocker.code)
            .collect()
    }
}

fn inspect(disk: &Disk) -> anyhow::Result<Inspected> {
    let directory = tempfile::tempdir()?;
    let ram = 256u64 << 20;
    let source = super::inspect_paged_with_policy(
        &mut Cursor::new(&disk.image),
        disk.image.len() as u64,
        ResourceBudget {
            schema_version: 1,
            ram_bytes: ram,
            scratch_bytes: 1 << 30,
            page_bytes: 65536,
            max_row_bytes: ram / 64,
            retained_index_bytes: ram / 4,
            handle_slots: ram / 1024,
        },
        VerificationPolicy::FullContent,
        &directory.path().join("source"),
    )?;
    Ok(Inspected {
        source,
        _directory: directory,
    })
}

/// Sets the file attributes in a record's standard information.
fn set_file_attributes(parts: &mut Parts, attributes: u32) {
    let standard = &mut parts.attributes[0];
    assert_eq!(records::type_of(standard), 0x10);
    let mut value = records::value_of(standard);
    value[32..36].copy_from_slice(&attributes.to_le_bytes());
    *standard = records::resident(0x10, "", 0, &value, 0);
}

/// Takes the attributes of a type out of a record's.
fn take(parts: &mut Parts, type_code: u32) -> Vec<Vec<u8>> {
    let (taken, kept) = std::mem::take(&mut parts.attributes)
        .into_iter()
        .partition(|a| records::type_of(a) == type_code);
    parts.attributes = kept;
    taken
}

/// The whole of a file's inventory, and what is held against it.
fn seen(disk: &Disk, record: u64) -> (serde_json::Value, Vec<String>) {
    let inspected = inspect(disk).unwrap_or_else(|error| panic!("FILE {record}: {error:#}"));
    (
        serde_json::to_value(inspected.file(record)).unwrap(),
        inspected.blockers(record),
    )
}

/// A compressed folder's $I30 index root carries the compression flag. With
/// five named streams of long names on the folder, Windows moved the root to
/// another record; with fewer it stayed and other attributes moved.
#[test]
fn a_compressed_folder_with_an_attribute_list_is_the_folder_it_is_with_one_record() {
    let folder = |disk: &Disk, attributes: u32| {
        let mut sub = disk.record(SUB);
        set_file_attributes(&mut sub, attributes);
        let root = take(&mut sub, 0x90).pop().unwrap();
        sub.attributes.push(records::resident(
            0x90,
            "$I30",
            1,
            &records::value_of(&root),
            3,
        ));
        sub
    };
    let mut disk = volume();
    let sub = folder(&disk, 0x800);
    disk.write(SUB, &sub);
    let one_record = seen(&disk, SUB);
    assert!(
        !one_record.1.iter().any(|code| code.contains("compress")),
        "{:?}",
        one_record.1
    );
    // The index root in the other record, then the root in the base record
    // and the security descriptor in the other.
    for moved in [0x90, 0x50] {
        let mut disk = volume();
        let mut sub = folder(&disk, 0x800);
        let elsewhere = take(&mut sub, moved);
        disk.write_split(SUB, &sub, &[(FIRST_FREE, elsewhere)]);
        assert_eq!(seen(&disk, SUB), one_record, "{moved:#x}");
    }
    // The mark without the folder's own compression attribute is not
    // understood, in one record or in two.
    let mut disk = volume();
    let sub = folder(&disk, 0);
    disk.write(SUB, &sub);
    assert!(inspect(&disk).is_err());
    let mut disk = volume();
    let mut sub = folder(&disk, 0);
    let elsewhere = take(&mut sub, 0x90);
    disk.write_split(SUB, &sub, &[(FIRST_FREE, elsewhere)]);
    assert!(inspect(&disk).is_err());
}

/// A file EFS encrypted, whose DATA is in more runs than one record holds:
/// read, and left to the admission with the marks it goes by. (The form is
/// NTFS's for any fragmented stream, with the encryption flag on each
/// segment; not read back from a volume, unlike the folder above.)
#[test]
fn an_encrypted_file_with_an_attribute_list_is_the_file_it_is_with_one_record() {
    let bytes = ntfs12::BIG_BYTES as u64;
    let whole = [3 * 4096, bytes, bytes];
    let segment = |flags, lowest_vcn, runs: &[(Option<u64>, u64)], instance| {
        Segment {
            flags,
            unit: 0,
            lowest_vcn,
            runs,
            sizes: whole,
            instance,
        }
        .build()
    };
    // Two runs, neither next to the other, in place of the file's one.
    let runs = [(Some(2000), 1), (Some(2010), 2)];
    let encrypted = |disk: &mut Disk| {
        for (lcn, clusters) in runs {
            disk.put(lcn.unwrap(), clusters, &[0x5a; 4096]);
        }
        let mut big = disk.record(BIG);
        disk.release(&take(&mut big, 0x80)[0]);
        set_file_attributes(&mut big, 0x4020);
        big
    };
    let efs = || records::resident(0x100, "$EFS", 0, &[7; 64], 9);
    let mut disk = volume();
    let mut big = encrypted(&mut disk);
    big.attributes.push(segment(0x4000, 0, &runs, 3));
    big.attributes.push(efs());
    disk.write(BIG, &big);
    let one_record = seen(&disk, BIG);
    assert!(
        one_record.1.iter().any(|code| code == "ntfs_encryption"),
        "{:?}",
        one_record.1
    );
    // The stream's first segment in a record of its own, then in the base.
    for first_in_base in [false, true] {
        let mut disk = volume();
        let mut big = encrypted(&mut disk);
        let first = segment(0x4000, 0, &runs[..1], 3);
        let mut extensions = vec![(FIRST_FREE, vec![segment(0x4000, 1, &runs[1..], 0)])];
        if first_in_base {
            big.attributes.push(first);
        } else {
            extensions.push((FIRST_FREE + 1, vec![first]));
        }
        big.attributes.push(efs());
        disk.write_split(BIG, &big, &extensions);
        assert_eq!(seen(&disk, BIG), one_record, "{first_in_base}");
    }
    // A segment that is not encrypted as the first one is belongs to
    // another form of the stream.
    let mut disk = volume();
    let mut big = encrypted(&mut disk);
    big.attributes.push(segment(0x4000, 0, &runs[..1], 3));
    big.attributes.push(efs());
    disk.write_split(
        BIG,
        &big,
        &[(FIRST_FREE, vec![segment(0, 1, &runs[1..], 0)])],
    );
    let Err(error) = inspect(&disk) else {
        panic!("a stream half encrypted was assembled");
    };
    assert!(format!("{error:#}").contains("BIG.BIN"), "{error:#}");
}
