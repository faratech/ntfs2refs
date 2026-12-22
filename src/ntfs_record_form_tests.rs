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
    seen_in(&inspected, record)
}

fn seen_in(inspected: &Inspected, record: u64) -> (serde_json::Value, Vec<String>) {
    (
        serde_json::to_value(inspected.file(record)).unwrap(),
        inspected.blockers(record),
    )
}

/// What a conversion does with a file's contents.
fn planned(inspected: &Inspected, record: u64) -> crate::ntfs_stream_plan::StreamDecision {
    planned_stream(inspected, record, &[])
}

fn planned_stream(
    inspected: &Inspected,
    record: u64,
    name: &[u16],
) -> crate::ntfs_stream_plan::StreamDecision {
    let source = &inspected.source;
    let file = inspected.file(record);
    let ram = 256u64 << 20;
    let admission = n2r_win32::tree_resources::SourceResourceAdmission::new(
        [1; 32],
        source.header().mft_record_count,
        source.file_count(),
        source.file_count() - 2,
        2,
        source.file_count(),
        ResourceBudget {
            schema_version: 1,
            ram_bytes: ram,
            scratch_bytes: 1 << 30,
            page_bytes: 65536,
            max_row_bytes: ram / 64,
            retained_index_bytes: ram / 4,
            handle_slots: ram / 1024,
        },
    )
    .unwrap();
    let stream = file.streams.iter().find(|s| s.name_utf16 == name).unwrap();
    crate::ntfs_stream_plan::classify_stream_domain(source, &file, stream, admission)
        .unwrap_or_else(|error| panic!("FILE {record}: {error:#}"))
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
        (0x0, 0x0),
        (0x1, 0x8001),
        (0x1, 0x0),
    ] {
        assert_eq!(
            seen(&split(second, third), BIG),
            one_record,
            "{second:#x} {third:#x}"
        );
    }
    // An encrypted stream's marks are another matter.
    for other in [0x4000, 0xc000] {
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

/// NTFS changes the marks of a stream's first segment only, so the others say
/// what the file was. A file is what its first segment says: compressed
/// again, expanded, marked sparse or no longer (#574). Each is the file it is
/// with one record; one that is plain or sparse now may stay where it is, and
/// one that is compressed is decoded.
#[test]
fn a_file_is_what_the_first_segment_of_its_data_says() {
    use crate::ntfs_stream_plan::Disposition::{MaterializeCandidate, RetainCandidate};
    const UNIT: u64 = 16 * 4096;
    let bytes: Vec<u8> = (0..3 * UNIT).map(|n| (n % 251) as u8).collect();
    let encoded = [0x03, 0xb0, 0b10, b'a', 0xfc, 0x0f].repeat(UNIT as usize / 4096);
    // Runs that begin and end inside units, all allocated; the same with the
    // unit in the middle a hole; and with that unit encoded in one cluster.
    let full = [(Some(2000), 20), (Some(2030), 10), (Some(2050), 18)];
    let hole = [(Some(2000), 16), (None, 16), (Some(2052), 16)];
    let packed = [
        (Some(2000), 16),
        (Some(2100), 1),
        (None, 15),
        (Some(2052), 16),
    ];
    let volume_with = |mark: u16, runs: &[(Option<u64>, u64)], later: Option<[u16; 2]>| {
        let mut disk = volume();
        let mut big = disk.record(BIG);
        disk.release(&take(&mut big, 0x80)[0]);
        let mut vcn = 0;
        for &(lcn, clusters) in runs {
            if let Some(lcn) = lcn {
                let from = vcn as usize * 4096;
                let content = if clusters == 1 {
                    &encoded[..]
                } else {
                    &bytes[from..from + clusters as usize * 4096]
                };
                disk.put(lcn, clusters, content);
            }
            vcn += clusters;
        }
        let attributes = [(1, 0x800), (0x8000, 0x200)]
            .iter()
            .filter(|(bit, _)| mark & bit != 0)
            .fold(0x20, |sum, (_, attribute)| sum | attribute);
        set_file_attributes(&mut big, attributes);
        let held = 4096
            * runs
                .iter()
                .filter(|r| r.0.is_some())
                .map(|r| r.1)
                .sum::<u64>();
        let segment = |flags, lowest_vcn, runs: &[(Option<u64>, u64)], instance| {
            let segment = Segment {
                flags,
                unit: if lowest_vcn == 0 && flags != 0 { 4 } else { 0 },
                lowest_vcn,
                runs,
                sizes: [3 * UNIT; 3],
                instance,
            };
            if lowest_vcn == 0 && flags != 0 {
                segment.holding(held)
            } else {
                segment.build()
            }
        };
        if let Some([second, third]) = later {
            let vcn = |n: usize| runs[..n].iter().map(|r| r.1).sum::<u64>();
            disk.write_split(
                BIG,
                &big,
                &[
                    (FIRST_FREE, vec![segment(mark, 0, &runs[..1], 0)]),
                    (
                        FIRST_FREE + 1,
                        vec![segment(second, vcn(1), &runs[1..2], 0)],
                    ),
                    (FIRST_FREE + 2, vec![segment(third, vcn(2), &runs[2..], 0)]),
                ],
            );
        } else {
            big.attributes.push(segment(mark, 0, runs, 3));
            disk.write(BIG, &big);
        }
        disk
    };
    let with_hole =
        |unit: &[u8]| [&bytes[..UNIT as usize], unit, &bytes[2 * UNIT as usize..]].concat();
    let decoded = with_hole(&vec![b'a'; UNIT as usize]);
    let empty = with_hole(&vec![0; UNIT as usize]);
    // The first segment's mark, the runs, the contents, and what becomes of them.
    let cases = [
        (0u16, &full[..], &bytes, RetainCandidate),
        (0x8000, &full[..], &bytes, RetainCandidate),
        (
            0x8000,
            &hole[..],
            &empty,
            crate::ntfs_stream_plan::Disposition::MixedCandidate,
        ),
        (0x1, &full[..], &bytes, MaterializeCandidate),
        (0x1, &packed[..], &decoded, MaterializeCandidate),
        (0x8001, &packed[..], &decoded, MaterializeCandidate),
    ];
    for (mark, runs, expected, disposition) in cases {
        let one = inspect(&volume_with(mark, runs, None)).unwrap();
        let one_record = seen_in(&one, BIG);
        assert_eq!(one_record.1, Vec::<String>::new(), "{mark:#x}");
        let plan = planned(&one, BIG);
        assert_eq!(plan.disposition, disposition, "{mark:#x}: {}", plan.reason);
        assert_eq!(
            plan.logical_sha256.as_deref(),
            Some(n2r_win32::content_digest::of(expected).as_str()),
            "{mark:#x}"
        );
        for later in [[0, 0x1], [0x8000, 0x8001]] {
            let what = format!("{mark:#x}, then {later:x?}");
            let split = inspect(&volume_with(mark, runs, Some(later)))
                .unwrap_or_else(|error| panic!("{what}: {error:#}"));
            assert_eq!(seen_in(&split, BIG), one_record, "{what}");
            assert_eq!(
                serde_json::to_value(planned(&split, BIG)).unwrap(),
                serde_json::to_value(&plan).unwrap(),
                "{what}"
            );
        }
    }
    // No form of plain data, so never taken for it: an encoded unit behind a
    // first segment that says plain, or sparse; and an encrypted segment.
    for (mark, runs, later, why) in [
        (0, &packed[..], [1, 1], "neither sparse nor compressed"),
        (0x8000, &packed[..], [1, 1], "partly allocated"),
        (0x8000, &packed[..], [0, 0], "partly allocated"),
        (0, &full[..], [0x4000, 0], "form differs"),
    ] {
        let Err(error) = inspect(&volume_with(mark, runs, Some(later))) else {
            panic!("{mark:#x} was assembled with {later:x?}");
        };
        let error = format!("{error:#}");
        assert!(error.contains(why) && error.contains("BIG.BIN"), "{error}");
    }
}

/// A small file that is marked sparse and nothing else has its bytes in its
/// MFT record under that mark (0x8000), as Windows 11 26300 writes it; so has
/// a small named stream, and an empty file (#575). There is nothing to leave
/// out: the bytes are read and written anew like any small file's, and the
/// new stream is marked sparse. With more attributes than a record holds the
/// data may lie in another one.
#[test]
fn small_data_marked_sparse_is_read_from_its_record_and_written_anew() {
    use super::{PlainStreamRangeSession, StreamTransferBudget};
    const NAME: &str = "marked";
    for content in [&b"small"[..], b"", &[0xa5; 400]] {
        let volume_with = |split: bool, mark: u16| {
            let mut disk = volume();
            let mut big = disk.record(BIG);
            disk.release(&take(&mut big, 0x80)[0]);
            set_file_attributes(&mut big, 0x220);
            let data = |instance| records::resident(0x80, "", mark, content, instance);
            let named = |instance| records::resident(0x80, NAME, mark, b"named", instance);
            if split {
                disk.write_split(
                    BIG,
                    &big,
                    &[
                        (FIRST_FREE, vec![data(0)]),
                        (FIRST_FREE + 1, vec![named(0)]),
                    ],
                );
            } else {
                big.attributes.extend([data(3), named(4)]);
                disk.write(BIG, &big);
            }
            disk
        };
        let disk = volume_with(false, 0x8000);
        let one = inspect(&disk).unwrap();
        let one_record = seen_in(&one, BIG);
        assert_eq!(one_record.1, Vec::<String>::new());
        assert_eq!(seen(&volume_with(true, 0x8000), BIG), one_record);

        for (stream, content) in one.file(BIG).streams.iter().zip([content, b"named"]) {
            assert!(stream.resident && stream.flags == 0x8000);
            assert_eq!(
                stream.logical_sha256.as_deref(),
                Some(n2r_win32::content_digest::of(content).as_str())
            );
            // Read as the conversion reads a stream it writes anew.
            let mut source = Cursor::new(&disk.image);
            let mut budget = StreamTransferBudget::new(4096, 8192).unwrap();
            let name = &stream.name_utf16;
            let mut read = vec![0; content.len()];
            let mut session = PlainStreamRangeSession::open_sparse_named_domain(
                &mut source,
                &one.source,
                BIG,
                name,
                4096,
            )
            .unwrap();
            session
                .read_domain(&mut source, &one.source, 0, &mut read, &mut budget)
                .unwrap();
            session.finish_domain(&mut source, &one.source).unwrap();
            assert_eq!(read, content);
            // And with the other reader.
            let raw = super::inspect(&mut source, disk.image.len() as u64).unwrap();
            let mut session =
                PlainStreamRangeSession::open_sparse_named(&mut source, &raw, BIG, name, 4096)
                    .unwrap();
            read.fill(0);
            session
                .read(&mut source, &raw, 0, &mut read, &mut budget)
                .unwrap();
            assert_eq!(read, content);

            let plan = planned_stream(&one, BIG, name);
            assert_eq!(
                plan.disposition,
                crate::ntfs_stream_plan::Disposition::MaterializeCandidate,
                "{}",
                plan.reason
            );
            assert!(plan.source_offset.is_none() && plan.source_extents.is_empty());
            let layout = plan.sparse.expect("the new stream is marked sparse");
            layout.validate(content.len() as u64).unwrap();
            assert_eq!(layout.holes, []);
        }
        // No other mark on it is read as this one is.
        for mark in [0x4000, 0xc000, 0x8002] {
            let other = inspect(&volume_with(false, mark)).unwrap();
            assert_ne!(other.blockers(BIG), Vec::<String>::new(), "{mark:#x}");
        }
    }
}
