//! FILE records of a synthetic NTFS volume, taken apart and written again,
//! for the forms NTFS stores a file in that `ntfs12.rs` does not lay out:
//! encoded DATA, and an attribute list with the records it names. The forms
//! are those Windows 11 (build 26300) wrote on an NTFS volume with 4 KiB
//! clusters, read back with `FSCTL_GET_NTFS_FILE_RECORD` (2026-12-21); what
//! was not seen there says so where it is used.

const SECTOR: usize = 512;
const RECORD: usize = 1024;

fn get16(b: &[u8], at: usize) -> u16 {
    u16::from_le_bytes(b[at..at + 2].try_into().unwrap())
}
fn get32(b: &[u8], at: usize) -> u32 {
    u32::from_le_bytes(b[at..at + 4].try_into().unwrap())
}
fn get64(b: &[u8], at: usize) -> u64 {
    u64::from_le_bytes(b[at..at + 8].try_into().unwrap())
}
fn put16(b: &mut [u8], at: usize, n: u16) {
    b[at..at + 2].copy_from_slice(&n.to_le_bytes());
}
fn put32(b: &mut [u8], at: usize, n: u32) {
    b[at..at + 4].copy_from_slice(&n.to_le_bytes());
}
fn put64(b: &mut [u8], at: usize, n: u64) {
    b[at..at + 8].copy_from_slice(&n.to_le_bytes());
}

/// One FILE record: its header's fields and its attributes as raw bytes, in
/// their order.
#[derive(Clone, Debug)]
pub struct Parts {
    pub sequence: u16,
    pub links: u16,
    pub flags: u16,
    /// The base record's file reference; 0 for a base record.
    pub base: u64,
    pub attributes: Vec<Vec<u8>>,
}

pub fn type_of(attribute: &[u8]) -> u32 {
    get32(attribute, 0)
}

/// The value of a resident attribute.
pub fn value_of(attribute: &[u8]) -> Vec<u8> {
    assert_eq!(attribute[8], 0, "a resident attribute");
    let at = usize::from(get16(attribute, 20));
    attribute[at..at + get32(attribute, 16) as usize].to_vec()
}

/// A resident attribute with the attribute flags `flags`.
pub fn resident(type_code: u32, name: &str, flags: u16, value: &[u8], instance: u16) -> Vec<u8> {
    let name: Vec<u16> = name.encode_utf16().collect();
    let value_at = (24 + name.len() * 2).next_multiple_of(8);
    let mut a = vec![0u8; (value_at + value.len()).next_multiple_of(8)];
    let size = a.len() as u32;
    put32(&mut a, 0, type_code);
    put32(&mut a, 4, size);
    a[9] = name.len() as u8;
    put16(&mut a, 10, 24);
    put16(&mut a, 12, flags);
    put16(&mut a, 14, instance);
    put32(&mut a, 16, value.len() as u32);
    put16(&mut a, 20, value_at as u16);
    for (i, unit) in name.iter().enumerate() {
        put16(&mut a, 24 + i * 2, *unit);
    }
    a[value_at..value_at + value.len()].copy_from_slice(value);
    a
}

/// A nonresident unnamed DATA attribute, or one segment of it.
pub struct Segment<'a> {
    pub flags: u16,
    /// The compression unit, as a power of two of clusters.
    pub unit: u16,
    pub lowest_vcn: u64,
    /// Runs of (first cluster, or none for a hole; clusters).
    pub runs: &'a [(Option<u64>, u64)],
    /// The allocated, logical and initialized sizes, in the segment that
    /// starts the stream.
    pub sizes: [u64; 3],
    pub instance: u16,
}
impl Segment<'_> {
    /// The segment, stating that the stream holds `bytes` of clusters where
    /// it starts an encoded or sparse one.
    pub fn holding(&self, bytes: u64) -> Vec<u8> {
        let mut a = self.build();
        if self.lowest_vcn == 0 {
            put64(&mut a, 64, bytes);
        }
        a
    }
    pub fn build(&self) -> Vec<u8> {
        let mut pairs = Vec::new();
        let mut previous = 0i64;
        for &(lcn, clusters) in self.runs {
            let length = signed(clusters as i64);
            let offset = lcn.map_or_else(Vec::new, |lcn| {
                let delta = signed(lcn as i64 - previous);
                previous = lcn as i64;
                delta
            });
            pairs.push(length.len() as u8 | (offset.len() as u8) << 4);
            pairs.extend(length);
            pairs.extend(offset);
        }
        pairs.push(0);
        // An encoded or sparse stream states the clusters it really holds
        // in eight bytes more.
        let starts = self.lowest_vcn == 0;
        let header = if starts && self.flags & 0x80ff != 0 {
            72
        } else {
            64
        };
        let mut a = vec![0u8; (header + pairs.len()).next_multiple_of(8)];
        let size = a.len() as u32;
        let clusters: u64 = self.runs.iter().map(|run| run.1).sum();
        put32(&mut a, 0, 0x80);
        put32(&mut a, 4, size);
        a[8] = 1;
        put16(&mut a, 10, header as u16);
        put16(&mut a, 12, self.flags);
        put16(&mut a, 14, self.instance);
        put64(&mut a, 16, self.lowest_vcn);
        put64(&mut a, 24, self.lowest_vcn + clusters - 1);
        put16(&mut a, 32, header as u16);
        put16(&mut a, 34, self.unit);
        if starts {
            for (i, bytes) in self.sizes.iter().enumerate() {
                put64(&mut a, 40 + i * 8, *bytes);
            }
        }
        a[header..header + pairs.len()].copy_from_slice(&pairs);
        a
    }
}

/// The shortest signed little-endian form of a mapping pair's number.
fn signed(n: i64) -> Vec<u8> {
    let mut out = Vec::new();
    let mut rest = n;
    loop {
        out.push(rest as u8);
        let done = rest >> 7 == 0 || rest >> 7 == -1;
        rest >>= 8;
        if done {
            return out;
        }
    }
}

/// The volume's bytes, and its records by number.
pub struct Disk {
    pub image: Vec<u8>,
}
impl Disk {
    pub fn new(image: Vec<u8>) -> Self {
        assert_eq!(get16(&image, 11), SECTOR as u16);
        assert_eq!(image[0x40] as i8, -10, "FILE records of 1 KiB");
        Self { image }
    }
    pub fn cluster(&self) -> usize {
        SECTOR * usize::from(self.image[13])
    }
    pub fn mft_lcn(&self) -> u64 {
        get64(&self.image, 0x30)
    }
    /// Where record `number` lies, with $MFT in one run from its first
    /// cluster on, as `ntfs12.rs` lays it out.
    fn place(&self, number: u64) -> usize {
        get64(&self.image, 0x30) as usize * self.cluster() + number as usize * RECORD
    }
    pub fn record(&self, number: u64) -> Parts {
        let at = self.place(number);
        let mut b = self.image[at..at + RECORD].to_vec();
        let (array, words) = (usize::from(get16(&b, 4)), usize::from(get16(&b, 6)));
        for i in 1..words {
            let saved = get16(&b, array + i * 2);
            put16(&mut b, i * SECTOR - 2, saved);
        }
        let mut attributes = Vec::new();
        let mut at = usize::from(get16(&b, 20));
        while get32(&b, at) != u32::MAX {
            let size = get32(&b, at + 4) as usize;
            attributes.push(b[at..at + size].to_vec());
            at += size;
        }
        Parts {
            sequence: get16(&b, 16),
            links: get16(&b, 18),
            flags: get16(&b, 22),
            base: get64(&b, 32),
            attributes,
        }
    }
    /// Writes a record, in use, into $MFT, its bitmap and the mirror.
    pub fn write(&mut self, number: u64, parts: &Parts) {
        let mut b = vec![0u8; RECORD];
        let (array, words) = (0x2a, RECORD / SECTOR + 1);
        let first = (array + words * 2).next_multiple_of(8);
        b[..4].copy_from_slice(b"FILE");
        put16(&mut b, 4, array as u16);
        put16(&mut b, 6, words as u16);
        put16(&mut b, 16, parts.sequence);
        put16(&mut b, 18, parts.links);
        put16(&mut b, 20, first as u16);
        put16(&mut b, 22, parts.flags);
        put32(&mut b, 28, RECORD as u32);
        put64(&mut b, 32, parts.base);
        put16(&mut b, 40, 0x100);
        let mut at = first;
        for attribute in &parts.attributes {
            b[at..at + attribute.len()].copy_from_slice(attribute);
            at += attribute.len();
        }
        put32(&mut b, at, u32::MAX);
        put32(&mut b, 24, (at + 8) as u32);
        put16(&mut b, array, 1);
        for i in 1..words {
            let saved = get16(&b, i * SECTOR - 2);
            put16(&mut b, array + i * 2, saved);
            put16(&mut b, i * SECTOR - 2, 1);
        }
        let at = self.place(number);
        self.image[at..at + RECORD].copy_from_slice(&b);
        if number < 4 {
            let mirror = get64(&self.image, 0x38) as usize * self.cluster();
            let at = mirror + number as usize * RECORD;
            self.image[at..at + RECORD].copy_from_slice(&b);
        }
        let bits = self.first_byte(0, 0xb0);
        self.image[bits + number as usize / 8] |= 1 << (number % 8);
    }
    /// Writes a file whose attributes lie in more than one record: `base`
    /// with the attribute list that names every attribute, and each of
    /// `extensions` with what it holds.
    pub fn write_split(&mut self, number: u64, base: &Parts, extensions: &[(u64, Vec<Vec<u8>>)]) {
        let reference = number | u64::from(base.sequence) << 48;
        let records: Vec<(u64, Parts)> = extensions
            .iter()
            .map(|(number, attributes)| {
                let parts = Parts {
                    // Records 1 to 15 have their number as their first
                    // sequence number, the others 1.
                    sequence: if *number < 16 { *number as u16 } else { 1 },
                    links: 0,
                    flags: 1,
                    base: reference,
                    attributes: attributes.clone(),
                };
                (*number, parts)
            })
            .collect();
        let mut entries = Vec::new();
        for (number, parts) in
            std::iter::once((number, base)).chain(records.iter().map(|(n, p)| (*n, p)))
        {
            for a in &parts.attributes {
                let name_at = usize::from(get16(a, 10));
                let name = a[name_at..name_at + usize::from(a[9]) * 2].to_vec();
                let vcn = if a[8] == 1 { get64(a, 16) } else { 0 };
                let mut entry = vec![0u8; (26 + name.len()).next_multiple_of(8)];
                let size = entry.len() as u16;
                put32(&mut entry, 0, type_of(a));
                put16(&mut entry, 4, size);
                entry[6] = a[9];
                entry[7] = 26;
                put64(&mut entry, 8, vcn);
                put64(&mut entry, 16, number | u64::from(parts.sequence) << 48);
                put16(&mut entry, 24, get16(a, 14));
                entry[26..26 + name.len()].copy_from_slice(&name);
                entries.push(((type_of(a), name, vcn, number), entry));
            }
        }
        entries.sort();
        let value: Vec<u8> = entries.into_iter().flat_map(|(_, entry)| entry).collect();
        let mut base = base.clone();
        let at = base.attributes.partition_point(|a| type_of(a) < 0x20);
        base.attributes
            .insert(at, resident(0x20, "", 0, &value, 0x80));
        self.write(number, &base);
        for (number, parts) in &records {
            self.write(*number, parts);
        }
    }
    /// The first cluster of a nonresident attribute.
    fn first_run(&self, a: &[u8]) -> u64 {
        let at = usize::from(get16(a, 32));
        let (length, offset) = (usize::from(a[at] & 15), usize::from(a[at] >> 4));
        (0..offset).fold(0, |n, i| n | u64::from(a[at + 1 + length + i]) << (8 * i))
    }
    /// Where a record's unnamed nonresident attribute lies.
    fn first_byte(&self, number: u64, type_code: u32) -> usize {
        let parts = self.record(number);
        let a = parts
            .attributes
            .iter()
            .find(|a| type_of(a) == type_code && a[8] == 1 && a[9] == 0)
            .expect("a nonresident attribute");
        self.first_run(a) as usize * self.cluster()
    }
    /// Marks clusters in the volume's $Bitmap.
    pub fn mark(&mut self, lcn: u64, clusters: u64, used: bool) {
        let bits = self.first_byte(6, 0x80);
        for cluster in lcn..lcn + clusters {
            let (byte, bit) = (bits + cluster as usize / 8, 1u8 << (cluster % 8));
            assert_eq!(self.image[byte] & bit == 0, used, "cluster {cluster}");
            self.image[byte] ^= bit;
        }
    }
    /// Gives back the clusters of a nonresident attribute in one run.
    pub fn release(&mut self, attribute: &[u8]) {
        let lcn = self.first_run(attribute);
        self.mark(lcn, get64(attribute, 24) + 1, false);
    }
    /// Takes free clusters and writes `bytes` from the first of them on.
    pub fn put(&mut self, lcn: u64, clusters: u64, bytes: &[u8]) {
        assert!(bytes.len() <= clusters as usize * self.cluster());
        self.mark(lcn, clusters, true);
        let at = lcn as usize * self.cluster();
        self.image[at..at + bytes.len()].copy_from_slice(bytes);
    }
}
