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

/// A file that is compressed and marked sparse (0x8001), as Windows 11 26300
/// writes one: a unit encoded into its first cluster, an empty unit, a unit
/// stored as it is, another empty one, and the file's end in an encoded one.
#[test]
fn a_compressed_and_sparse_file_is_read_and_planned_with_its_holes() {
    const UNIT: u64 = 16 * 4096;
    let length = 4 * UNIT + 100;
    // Each 4 KiB chunk: a literal and a match of 4095 bytes one byte back.
    let encoded = |letter: u8| -> Vec<u8> {
        [0x03, 0xb0, 0b10, letter, 0xfc, 0x0f].repeat(UNIT as usize / 4096)
    };
    let stored: Vec<u8> = (0..UNIT).map(|n| (n % 251) as u8).collect();
    let expected = [
        vec![b'a'; UNIT as usize],
        vec![0; UNIT as usize],
        stored.clone(),
        vec![0; UNIT as usize],
        vec![b'z'; 100],
    ]
    .concat();
    let runs = [
        (Some(2000), 1),
        (None, 31),
        (Some(2010), 16),
        (None, 16),
        (Some(2040), 1),
        (None, 15),
    ];
    let segment = |flags, lowest_vcn, runs: &[(Option<u64>, u64)], instance| {
        Segment {
            flags,
            unit: if lowest_vcn == 0 { 4 } else { 0 },
            lowest_vcn,
            runs,
            sizes: [5 * UNIT, length, length],
            instance,
        }
        .holding(18 * 4096)
    };
    let with_data = |place: &dyn Fn(&mut Disk, Parts)| {
        let mut disk = volume();
        disk.put(2000, 1, &encoded(b'a'));
        disk.put(2010, 16, &stored);
        disk.put(2040, 1, &encoded(b'z'));
        let mut big = disk.record(BIG);
        disk.release(&take(&mut big, 0x80)[0]);
        set_file_attributes(&mut big, 0xa20);
        place(&mut disk, big);
        disk
    };
    let disk = with_data(&|disk, mut big| {
        big.attributes.push(segment(0x8001, 0, &runs, 3));
        disk.write(BIG, &big);
    });
    let one_record = seen(&disk, BIG);
    assert_eq!(one_record.1, Vec::<String>::new());
    let file: FileInventory = serde_json::from_value(one_record.0.clone()).unwrap();
    assert_eq!(
        (file.streams[0].flags, file.streams[0].logical_size),
        (0x8001, length)
    );
    assert_eq!(
        file.streams[0].logical_sha256.as_deref(),
        Some(n2r_win32::content_digest::of(&expected).as_str())
    );
    // In three records, as Windows leaves a longer one: the first segment
    // has both marks, each of the others those the file had when it was
    // written; and a segment may begin inside a unit.
    let split = |second, third| {
        with_data(&|disk, big| {
            disk.write_split(
                BIG,
                &big,
                &[
                    (FIRST_FREE, vec![segment(0x8001, 0, &runs[..1], 0)]),
                    (FIRST_FREE + 1, vec![segment(second, 1, &runs[1..3], 0)]),
                    (FIRST_FREE + 2, vec![segment(third, 48, &runs[3..], 0)]),
                ],
            );
        })
    };
    for (second, third) in [
        (0x8001, 0x8001),
        (0x1, 0x1),
        (0x8000, 0x8000),
        (0x1, 0x8001),
    ] {
        assert_eq!(
            seen(&split(second, third), BIG),
            one_record,
            "{second:#x} {third:#x}"
        );
    }
    // Marks Windows did not write there, and an encrypted stream's, are not.
    for other in [0, 0x4000, 0xc000] {
        assert!(inspect(&split(0x8001, other)).is_err(), "{other:#x}");
    }

    // The other reader, and the plan for the new stream.
    let disk = with_data(&|disk, mut big| {
        big.attributes.push(segment(0x8001, 0, &runs, 3));
        disk.write(BIG, &big);
    });
    let raw = super::inspect(&mut Cursor::new(&disk.image), disk.image.len() as u64).unwrap();
    let mut content = Vec::new();
    super::copy_plain_stream(
        &mut Cursor::new(&disk.image),
        &raw,
        BIG,
        length,
        &mut content,
    )
    .unwrap();
    assert!(content == expected);
    let plan = crate::ntfs_stream_plan::classify(&raw);
    let stream = plan
        .streams
        .iter()
        .find(|s| s.record_number == BIG)
        .unwrap();
    assert_eq!(
        stream.disposition,
        crate::ntfs_stream_plan::Disposition::MaterializeCandidate,
        "{}",
        stream.reason
    );
    assert!(stream.source_offset.is_none() && stream.source_extents.is_empty());
    let holes: Vec<_> = stream
        .sparse
        .as_ref()
        .unwrap()
        .holes
        .iter()
        .map(|hole| (hole.offset, hole.length))
        .collect();
    assert_eq!(holes, [(UNIT, UNIT), (3 * UNIT, UNIT)]);
}
