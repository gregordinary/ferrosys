//! A GUID Partition Table, read as the UEFI specification (2.10, chapter 5) lays it out.
//!
//! # Headers
//!
//! A header is valid when each of these holds (section 5.3.2, documented):
//! - its `Signature` is `EFI PART`;
//! - its `HeaderSize` is from 92 bytes to the block's size;
//! - its `HeaderCRC32` is the CRC of `HeaderSize` bytes with that field as zero;
//! - its `MyLBA` is the block it is read from;
//! - its `PartitionEntryArrayCRC32` is the CRC of `NumberOfPartitionEntries` times
//!   `SizeOfPartitionEntry` bytes from `PartitionEntryLBA`.
//!
//! Beside those, a header's array has the size and the place the specification gives it
//! (documented): `SizeOfPartitionEntry` is 128 times a power of two (section 5.3.3), the primary's
//! array lies after its header and before `FirstUsableLBA`, and the backup's lies after
//! `LastUsableLBA` and before the backup header (section 5.3.2). A header whose array breaks one of
//! those is invalid, since no array can be read through it.
//!
//! The primary header is at LBA 1, and its `AlternateLBA` names the backup, which belongs in the
//! last block. A valid primary is the table, and what is wrong with its backup is an anomaly.
//! Where the primary is missing or invalid, a valid backup in the last block is the table
//! (documented). Where neither is valid, there is no table to read, and something was there.
//!
//! # Entries
//!
//! An entry whose `PartitionTypeGUID` is all zero is unused (section 5.3.3, documented), and its
//! number goes unused with it. `EndingLBA` is inclusive (documented, and observed: the pinned
//! `sfdisk`'s 8 MiB partition from LBA 2048 ends at 18431), and every partition lies within
//! `FirstUsableLBA` and `LastUsableLBA` and overlaps no other (documented). Its
//! `UniquePartitionGUID` is "unique for every partition entry" (Table 5.6), so a second entry
//! holding one is an anomaly.
//!
//! The specification does not say what the rest of an unused entry holds. One that is not all zero
//! is listed as no partition and is an anomaly, naming the region it still gives.
//!
//! # Two copies
//!
//! Where both headers are valid and differ, the primary is the table. Each partition the backup
//! lists that the primary does not list the same is in the anomaly, and so is each unused entry
//! of the backup's that is not empty and differs from the primary's. The two arrays are compared
//! by their bytes as well as by their CRCs, since bytes can be chosen to keep a CRC.
//!
//! # Reserved bytes
//!
//! A header's block is zero from byte 92 to its end, and in the four bytes at 20 (Table 5.5,
//! documented). `HeaderSize` may take in some of the first run, which are reserved all the same. A
//! valid header with anything there is an anomaly.
//!
//! An entry's name is `PartitionName`, a `CHAR16[36]` at byte 56 of the entry (Table 5.6),
//! holding a NUL-terminated name. `CHAR16` is a 2-byte character in UCS-2 (section 2.3.1, Table
//! 2.3), and the units are little-endian, as the pinned `sfdisk` writes a name (observed). A
//! name is kept as its units: UCS-2 has no surrogates, and a field holding one, paired or not,
//! is kept as stored, so what a disk records reaches a caller unchanged and rendering it is
//! the caller's.

use std::collections::{BTreeMap, HashMap};
use std::io::{Read, Seek};

use super::{
    Anomaly, AnomalyKind, Disk, DiskId, Entry, Guid, Listed, LocateError, MAX_ARRAY_BYTES,
    Partition, Scheme, Table,
};
use crate::bytes::{get_u16, get_u32, get_u64};
use crate::crc32::crc32;

/// A header's `Signature` (Table 5.5).
const SIGNATURE: &[u8; 8] = b"EFI PART";

/// The smallest `HeaderSize`: the bytes Table 5.5 defines.
const MIN_HEADER_SIZE: u32 = 92;

/// The bytes of an entry Table 5.6 defines. An entry larger than this holds reserved bytes
/// after them.
const ENTRY_DEFINED: u32 = 128;

/// The byte offset of `PartitionName` in a partition entry (Table 5.6).
pub(crate) const NAME_OFFSET: usize = 56;

/// The length of `PartitionName` in bytes: 36 units of 2.
pub(crate) const NAME_BYTES: usize = 72;

/// The units of the name in a `PartitionName` field of [`NAME_BYTES`], up to the first NUL
/// unit, or every unit where the field holds none.
pub(crate) fn name_units(field: &[u8]) -> Vec<u16> {
    (0..field.len() / 2)
        .map(|i| get_u16(field, 2 * i))
        .take_while(|&unit| unit != 0)
        .collect()
}

/// The fields of a header this reader uses (Table 5.5).
#[derive(Clone, Copy)]
struct Header {
    my_lba: u64,
    alternate_lba: u64,
    first_usable: u64,
    last_usable: u64,
    disk_guid: Guid,
    entry_lba: u64,
    entries: u32,
    entry_size: u32,
    array_crc: u32,
    /// Where in the source the first byte of the block that is reserved and not zero is, and how
    /// many there are.
    stray: Option<(u64, usize)>,
}

impl Header {
    /// The anomaly this header's reserved bytes are, where one is not zero.
    fn reserved(&self) -> Option<Anomaly> {
        let (at, count) = self.stray?;
        Some(Anomaly::new(
            AnomalyKind::ReservedBytes,
            at,
            format!(
                "the block of the header at LBA {} holds {count} {} other than zero where the \
                 specification reserves it, the first at byte {at}",
                self.my_lba,
                if count == 1 { "byte" } else { "bytes" }
            ),
        ))
    }

    /// The fields of `other` that differ from this header's, by the specification's names,
    /// where `other` is this one's alternate.
    fn differences(&self, other: &Header) -> Vec<&'static str> {
        let pairs = [
            ("AlternateLBA", other.alternate_lba == self.my_lba),
            ("FirstUsableLBA", other.first_usable == self.first_usable),
            ("LastUsableLBA", other.last_usable == self.last_usable),
            ("DiskGUID", other.disk_guid == self.disk_guid),
            ("NumberOfPartitionEntries", other.entries == self.entries),
            ("SizeOfPartitionEntry", other.entry_size == self.entry_size),
            (
                "PartitionEntryArrayCRC32",
                other.array_crc == self.array_crc,
            ),
        ];
        pairs
            .into_iter()
            .filter(|&(_, same)| !same)
            .map(|(field, _)| field)
            .collect()
    }
}

/// Which of the two headers a block is read as, which decides where its array may lie.
#[derive(Clone, Copy)]
enum Which {
    Primary,
    Backup,
}

/// What a block read as a header holds.
enum Reading {
    /// No header: the block is not there, or does not begin with the signature.
    Absent,
    /// A header that fails a check, and which.
    Invalid(String),
    /// A valid header, and its entry array.
    Valid(Header, Vec<u8>),
}

/// A GPT, and where the header it was read through is.
pub(crate) struct Found {
    pub(crate) table: Table,
    /// The header's byte offset in the source.
    pub(crate) header_at: u64,
}

/// The GPT in `disk` at `block` bytes a block, where there is one.
///
/// # Errors
///
/// [`LocateError::Io`] where the source fails, [`LocateError::Malformed`] where a header's
/// signature is there and no header is valid, and [`LocateError::LimitExceeded`] where the
/// header read counts an array past [`MAX_ARRAY_BYTES`].
pub(crate) fn find<R: Read + Seek>(
    disk: &mut Disk<R>,
    block: u32,
) -> Result<Option<Found>, LocateError> {
    // Sector 0, the primary header and the backup, each in a block of its own.
    let blocks = disk.blocks(block);
    if blocks < 3 {
        return Ok(None);
    }
    let last = blocks - 1;
    let mut anomalies = Vec::new();
    let (header, array, lba) = match read_header(disk, block, 1, Which::Primary)? {
        Reading::Valid(header, array) => {
            anomalies.extend(header.reserved());
            check_backup(disk, block, (&header, &array), last, &mut anomalies)?;
            (header, array, 1)
        }
        primary => {
            let signed = matches!(primary, Reading::Invalid(_));
            let why = match primary {
                Reading::Invalid(why) => format!("the header at LBA 1 is invalid: {why}"),
                _ => "no header is at LBA 1".to_string(),
            };
            match read_header(disk, block, last, Which::Backup)? {
                Reading::Valid(header, array) => {
                    anomalies.push(Anomaly::new(
                        AnomalyKind::PrimaryHeader,
                        disk.at(1, block).unwrap_or(disk.base),
                        format!(
                            "{why}, and the backup at LBA {last}, the last block, is the table"
                        ),
                    ));
                    anomalies.extend(header.reserved());
                    (header, array, last)
                }
                Reading::Invalid(backup) => {
                    return Err(malformed(
                        block,
                        format!("{why}, and the backup at LBA {last} is invalid: {backup}"),
                    ));
                }
                Reading::Absent if signed => {
                    return Err(malformed(
                        block,
                        format!("{why}, and no backup header is in the last block, LBA {last}"),
                    ));
                }
                Reading::Absent => return Ok(None),
            }
        }
    };
    let header_at = disk.at(lba, block).unwrap_or(disk.base);
    let table = table(disk, block, &header, &array, anomalies);
    Ok(Some(Found { table, header_at }))
}

/// A GPT's refusal at `block` bytes a block.
fn malformed(block: u32, detail: String) -> LocateError {
    LocateError::Malformed {
        scheme: Scheme::Gpt,
        detail: format!("at {block} bytes a block, {detail}"),
    }
}

/// The anomaly a valid GPT is behind an MBR with no `0xEE` record: its partitions, as another
/// reading of the disk names them.
pub(crate) fn stale(found: Found) -> Anomaly {
    let Found { table, header_at } = found;
    let mut anomaly = Anomaly::new(
        AnomalyKind::StaleGpt,
        header_at,
        format!(
            "a valid GPT at {} bytes a block, its header at byte {header_at}, lists {} \
             partitions behind an MBR with no 0xEE record; the MBR is the table and the GPT \
             is stale",
            table.block_size,
            table.partitions.len()
        ),
    );
    anomaly.partitions = table.partitions;
    anomaly
}

/// Hold the backup header a valid primary names to the primary, given with its array, recording
/// what is wrong with it in `anomalies`.
fn check_backup<R: Read + Seek>(
    disk: &mut Disk<R>,
    block: u32,
    (primary, primary_array): (&Header, &[u8]),
    last: u64,
    anomalies: &mut Vec<Anomaly>,
) -> Result<(), LocateError> {
    let alternate = primary.alternate_lba;
    let at = disk.at(alternate, block).unwrap_or(u64::MAX);
    let fault = |detail: String| Anomaly::new(AnomalyKind::BackupHeader, at, detail);
    if alternate <= 1 || alternate > last {
        anomalies.push(Anomaly::new(
            AnomalyKind::BackupHeader,
            disk.at(last, block).unwrap_or(disk.base),
            format!(
                "the primary's AlternateLBA is {alternate}, outside the disk's blocks 2 to \
                 {last}, so no backup header is read"
            ),
        ));
        return Ok(());
    }
    let reading = match read_header(disk, block, alternate, Which::Backup) {
        Ok(reading) => reading,
        Err(err @ LocateError::Io { .. }) => return Err(err),
        Err(refusal) => Reading::Invalid(refusal.to_string()),
    };
    match reading {
        Reading::Valid(backup, array) => {
            anomalies.extend(backup.reserved());
            if alternate != last {
                anomalies.push(Anomaly::new(
                    AnomalyKind::BackupPlacement,
                    at,
                    format!(
                        "the backup header is at LBA {alternate}, and the last block is {last}"
                    ),
                ));
            }
            let mut differences = primary.differences(&backup);
            if primary.array_crc == backup.array_crc && primary_array != array {
                differences.push("the bytes of an entry array of the same CRC32");
            }
            if !differences.is_empty() {
                let mut disagree = Anomaly::new(
                    AnomalyKind::HeadersDisagree,
                    at,
                    format!(
                        "the backup header at LBA {alternate} differs from the primary in {}",
                        differences.join(", ")
                    ),
                );
                let (others, residual) =
                    only_in_backup(disk, block, (primary, primary_array), (&backup, &array));
                if !others.is_empty() {
                    disagree.detail.push_str(&format!(
                        ", and lists {} the primary does not",
                        match others.len() {
                            1 => "a partition".to_string(),
                            n => format!("{n} partitions"),
                        }
                    ));
                }
                disagree.partitions = others;
                anomalies.push(disagree);
                anomalies.extend(residual);
            }
        }
        Reading::Invalid(why) => {
            anomalies.push(fault(format!(
                "the backup header at LBA {alternate} is invalid: {why}"
            )));
        }
        Reading::Absent => {
            anomalies.push(fault(format!(
                "no header is at the primary's AlternateLBA, {alternate}"
            )));
        }
    }
    Ok(())
}

/// What a valid backup's entries hold that a valid primary's do not, each header given with its
/// array: the partitions the primary does not list the same, and an anomaly for each unused entry
/// that is not empty and is other than the primary's.
fn only_in_backup<R>(
    disk: &Disk<R>,
    block: u32,
    (primary, primary_array): (&Header, &[u8]),
    (backup, backup_array): (&Header, &[u8]),
) -> (Vec<Partition>, Vec<Anomaly>) {
    // What is irregular about the primary's partitions is said where the table is read. The
    // backup's are another reading's, so of them only what they leave behind is.
    let read = |header: &Header, array: &[u8]| {
        let mut met = Vec::new();
        let listed = listing(disk, block, header, array, &mut met);
        (super::clipped(disk, listed, &mut Vec::new()), met)
    };
    let (ours, _) = read(primary, primary_array);
    let ours: BTreeMap<u32, Partition> = ours.into_iter().map(|p| (p.number, p)).collect();
    let (mut others, mut residual) = read(backup, backup_array);
    others.retain(|p| ours.get(&p.number) != Some(p));

    let array_at = disk.at(backup.entry_lba, block).unwrap_or(u64::MAX);
    let size = u64::from(backup.entry_size);
    residual.retain(|a| {
        let index = usize::try_from(a.offset.saturating_sub(array_at) / size).unwrap_or(usize::MAX);
        let entry = |array: &[u8], size: u32| {
            let mut entries = array.chunks_exact(size as usize);
            entries.nth(index).map(<[u8]>::to_vec)
        };
        a.kind == AnomalyKind::ResidualEntry
            && entry(primary_array, primary.entry_size) != entry(backup_array, backup.entry_size)
    });
    (others, residual)
}

/// Read block `lba` of `block` bytes as the header `which` says, with its entry array.
fn read_header<R: Read + Seek>(
    disk: &mut Disk<R>,
    block: u32,
    lba: u64,
    which: Which,
) -> Result<Reading, LocateError> {
    let unit = u64::from(block);
    let Some(at) = crate::io::offset_of(0, lba, unit) else {
        return Ok(Reading::Absent);
    };
    let Some(bytes) = disk.read(at, block as usize)? else {
        return Ok(Reading::Absent);
    };
    if bytes[..SIGNATURE.len()] != SIGNATURE[..] {
        return Ok(Reading::Absent);
    }
    let invalid = |why: String| Ok(Reading::Invalid(why));

    let size = get_u32(&bytes, 12);
    if !(MIN_HEADER_SIZE..=block).contains(&size) {
        return invalid(format!(
            "its HeaderSize is {size}, outside {MIN_HEADER_SIZE} to the block's {block}"
        ));
    }
    let recorded = get_u32(&bytes, 16);
    // `HeaderCRC32` covers the header with itself as zero, which the state carries across.
    let held = crc32(crc32(!0, &bytes[..16]), &[0; 4]);
    let computed = !crc32(held, &bytes[20..size as usize]);
    if computed != recorded {
        return invalid(format!(
            "its HeaderCRC32 is {recorded:#010x}, and its bytes give {computed:#010x}"
        ));
    }
    // The reserved bytes of the block (Table 5.5): the four at 20, and everything past the
    // fields it defines.
    let reserved = (20..24).chain(MIN_HEADER_SIZE as usize..bytes.len());
    let mut stray = reserved.filter(|&i| bytes[i] != 0);
    let stray = stray.next().map(|first| {
        let first = disk.base.saturating_add(at).saturating_add(first as u64);
        (first, 1 + stray.count())
    });
    let header = Header {
        my_lba: get_u64(&bytes, 24),
        alternate_lba: get_u64(&bytes, 32),
        first_usable: get_u64(&bytes, 40),
        last_usable: get_u64(&bytes, 48),
        disk_guid: Guid::at(&bytes, 56),
        entry_lba: get_u64(&bytes, 72),
        entries: get_u32(&bytes, 80),
        entry_size: get_u32(&bytes, 84),
        array_crc: get_u32(&bytes, 88),
        stray,
    };
    if header.my_lba != lba {
        return invalid(format!("its MyLBA is {}", header.my_lba));
    }
    if header.entry_size < ENTRY_DEFINED || !header.entry_size.is_power_of_two() {
        return invalid(format!(
            "its SizeOfPartitionEntry is {}, where an entry is 128 bytes times a power of two",
            header.entry_size
        ));
    }
    let array_bytes = u64::from(header.entries) * u64::from(header.entry_size);
    if array_bytes > MAX_ARRAY_BYTES {
        return Err(LocateError::LimitExceeded {
            scheme: Scheme::Gpt,
            detail: format!(
                "the header at LBA {lba} counts {} entries of {} bytes, {array_bytes} bytes \
                 where an entry array is read at {MAX_ARRAY_BYTES} bytes at most",
                header.entries, header.entry_size
            ),
        });
    }
    let array_blocks = array_bytes.div_ceil(unit);
    let (room_start, room_end, room) = match which {
        Which::Primary => (
            lba + 1,
            header.first_usable,
            "after the header and before FirstUsableLBA",
        ),
        Which::Backup => (
            header.last_usable.saturating_add(1),
            lba,
            "after LastUsableLBA and before the header",
        ),
    };
    let fits = header.entry_lba >= room_start
        && header
            .entry_lba
            .checked_add(array_blocks)
            .is_some_and(|end| end <= room_end);
    if !fits {
        return invalid(format!(
            "its entry array, {array_blocks} blocks from LBA {}, does not lie {room}, in blocks \
             {room_start} to {room_end}",
            header.entry_lba
        ));
    }
    let array = match crate::io::offset_of(0, header.entry_lba, unit) {
        // At most `MAX_ARRAY_BYTES`, which every target addresses.
        Some(at) => disk.read(at, array_bytes as usize)?,
        None => None,
    };
    let Some(array) = array else {
        return invalid("its entry array runs past the source's end".to_string());
    };
    let computed = !crc32(!0, &array);
    if computed != header.array_crc {
        return invalid(format!(
            "its PartitionEntryArrayCRC32 is {:#010x}, and its entry array gives {computed:#010x}",
            header.array_crc
        ));
    }
    Ok(Reading::Valid(header, array))
}

/// The table `header` and its `array` describe, with `anomalies` met reading them.
fn table<R>(
    disk: &Disk<R>,
    block: u32,
    header: &Header,
    array: &[u8],
    mut anomalies: Vec<Anomaly>,
) -> Table {
    let listed = listing(disk, block, header, array, &mut anomalies);
    duplicates(&listed, &mut anomalies);
    super::overlaps(&listed, &mut anomalies);
    let partitions = super::clipped(disk, listed, &mut anomalies);
    Table {
        scheme: Scheme::Gpt,
        block_size: block,
        disk: DiskId::Gpt(header.disk_guid),
        partitions,
        anomalies,
    }
}

/// Report each of `listed` that holds the `UniquePartitionGUID` of one before it, at its entry.
fn duplicates(listed: &[Listed], anomalies: &mut Vec<Anomaly>) {
    let mut held: HashMap<Guid, u32> = HashMap::new();
    for l in listed {
        let Entry::Gpt { unique_guid, .. } = &l.partition.entry else {
            continue;
        };
        let number = l.partition.number;
        let first = *held.entry(*unique_guid).or_insert(number);
        if first != number {
            anomalies.push(Anomaly::new(
                AnomalyKind::DuplicateGuid,
                l.entry_at,
                format!(
                    "partition {number} has the UniquePartitionGUID of partition {first}, \
                     {unique_guid}"
                ),
            ));
        }
    }
}

/// The partition the entry `e` names, at the offset and length given.
fn partition(number: u32, (offset, len): (u64, u64), e: &[u8]) -> Partition {
    Partition {
        number,
        offset,
        len,
        entry: Entry::Gpt {
            type_guid: Guid::at(e, 0),
            unique_guid: Guid::at(e, 16),
            attributes: get_u64(e, 48),
            name: name_units(&e[NAME_OFFSET..NAME_OFFSET + NAME_BYTES]),
        },
    }
}

/// The anomaly an unused entry `e`, numbered `number` and at `entry_at`, is, where it is not empty.
fn residual<R>(
    disk: &Disk<R>,
    block: u32,
    number: u32,
    entry_at: u64,
    e: &[u8],
) -> Option<Anomaly> {
    let held = |field: std::ops::Range<usize>| e[field].iter().any(|&b| b != 0);
    let (first, last) = (get_u64(e, 32), get_u64(e, 40));
    let mut left = Vec::new();
    if held(16..32) {
        left.push(format!("the UniquePartitionGUID {}", Guid::at(e, 16)));
    }
    if held(32..48) {
        left.push(format!("LBA {first} to {last}"));
    }
    if held(48..NAME_OFFSET) {
        left.push("attributes".to_string());
    }
    if held(NAME_OFFSET..NAME_OFFSET + NAME_BYTES) {
        left.push("a name".to_string());
    }
    if held(ENTRY_DEFINED as usize..e.len()) {
        left.push("reserved bytes".to_string());
    }
    if left.is_empty() {
        return None;
    }
    let mut anomaly = Anomaly::new(
        AnomalyKind::ResidualEntry,
        entry_at,
        format!(
            "entry {number} is of type zero, which marks it unused, and still holds {}",
            left.join(", ")
        ),
    );
    // Block 0 is the MBR's, so an entry from there names no region.
    let extent = last.checked_sub(first).filter(|_| first != 0);
    let region = extent
        .and_then(|span| span.checked_add(1))
        .and_then(|count| super::region(disk, first, count, block));
    if let Some(region) = region {
        let named = Listed {
            partition: partition(number, region, e),
            entry_at,
        };
        anomaly.partitions = super::clipped(disk, vec![named], &mut Vec::new());
    }
    Some(anomaly)
}

/// Each partition `header`'s `array` lists, in entry order, with what is irregular about one
/// entry alone added to `anomalies`.
fn listing<R>(
    disk: &Disk<R>,
    block: u32,
    header: &Header,
    array: &[u8],
    anomalies: &mut Vec<Anomaly>,
) -> Vec<Listed> {
    let array_at = disk.at(header.entry_lba, block).unwrap_or(u64::MAX);
    let size = header.entry_size as usize;
    let mut listed = Vec::new();
    for (index, e) in array.chunks_exact(size).enumerate() {
        // At most 65,536 entries of the smallest size fit the bound on the array.
        let number = index as u32 + 1;
        let entry_at = array_at.saturating_add((index * size) as u64);
        if e[..16].iter().all(|&b| b == 0) {
            anomalies.extend(residual(disk, block, number, entry_at, e));
            continue;
        }
        let first = get_u64(e, 32);
        let last = get_u64(e, 40);
        let out_of_range = |detail: String| Anomaly::new(AnomalyKind::OutOfRange, entry_at, detail);
        let Some(extent) = (last.checked_sub(first)).and_then(|span| span.checked_add(1)) else {
            anomalies.push(out_of_range(format!(
                "entry {number} ends at LBA {last}, before it begins at LBA {first}, and is not listed"
            )));
            continue;
        };
        let Some(region) = super::region(disk, first, extent, block) else {
            anomalies.push(out_of_range(format!(
                "entry {number}, LBA {first} to {last}, leaves the 64-bit range and is not listed"
            )));
            continue;
        };
        if first < header.first_usable || last > header.last_usable {
            anomalies.push(out_of_range(format!(
                "entry {number}, LBA {first} to {last}, lies outside the usable blocks {} to {}",
                header.first_usable, header.last_usable
            )));
        }
        listed.push(Listed {
            partition: partition(number, region, e),
            entry_at,
        });
    }
    listed
}

#[cfg(test)]
mod tests {
    use std::io::Cursor;

    use super::*;
    use crate::DetectOptions;
    use crate::finding::Severity;
    use crate::partition::tests::{Gpt, kinds, numbers, put, put_record, seal};
    use crate::partition::{LogicalBlock, locate, locate_with};

    /// `hex` as bytes.
    fn bytes(hex: &str) -> Vec<u8> {
        (0..hex.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).expect("hex"))
            .collect()
    }

    /// One GPT disk the pinned `sfdisk` 2.42.4 wrote (observed), and what its `--json` printed
    /// for it.
    struct Disk {
        /// The primary header's `HeaderSize` bytes.
        primary: &'static str,
        /// The backup header's.
        backup: &'static str,
        /// The one used entry, through the first four units of its name; the rest of the
        /// entry, and every later entry of the 128, is zero.
        entry: &'static str,
        /// The disk GUID, `id`.
        disk: &'static str,
        /// The entry's `uuid`.
        unique: &'static str,
    }

    /// Two disks, at 512 and at 4096 bytes a block, each written from this script with the
    /// numbers in its own blocks:
    ///
    /// ```text
    /// label: gpt
    /// label-id: 5054A000-0000-4000-8000-000000000002     (…0010 at 4096)
    /// first-lba: 2048                                     (256 at 4096)
    /// disk1 : start=2048, size=8192,                      (256 and 1024 at 4096)
    ///         type=0FC63DAF-8483-4772-8E79-3D69D8477DE4,
    ///         uuid=5054A001-0000-4000-8000-000000000002,  (…0010 at 4096)
    ///         name="café"
    /// ```
    const DISKS: [Disk; 2] = [
        Disk {
            primary: "4546492050415254000001005c000000\
                      45396fd9000000000100000000000000\
                      ff3f0000000000000008000000000000\
                      de3f00000000000000a0545000000040\
                      80000000000000020200000000000000\
                      8000000080000000fb0ab2a3",
            backup: "4546492050415254000001005c000000\
                     702c5a6d00000000ff3f000000000000\
                     01000000000000000008000000000000\
                     de3f00000000000000a0545000000040\
                     8000000000000002df3f000000000000\
                     8000000080000000fb0ab2a3",
            entry: "af3dc60f838472478e793d69d8477de4\
                    01a05450000000408000000000000002\
                    0008000000000000ff27000000000000\
                    0000000000000000630061006600e900",
            disk: "5054A000-0000-4000-8000-000000000002",
            unique: "5054A001-0000-4000-8000-000000000002",
        },
        Disk {
            primary: "4546492050415254000001005c000000\
                      a4c2b9ae000000000100000000000000\
                      ff070000000000000001000000000000\
                      fa0700000000000000a0545000000040\
                      80000000000000100200000000000000\
                      800000008000000052c45728",
            backup: "4546492050415254000001005c000000\
                     fd57da4900000000ff07000000000000\
                     01000000000000000001000000000000\
                     fa0700000000000000a0545000000040\
                     8000000000000010fb07000000000000\
                     800000008000000052c45728",
            entry: "af3dc60f838472478e793d69d8477de4\
                    01a05450000000408000000000000010\
                    0001000000000000ff04000000000000\
                    0000000000000000630061006600e900",
            disk: "5054A000-0000-4000-8000-000000000010",
            unique: "5054A001-0000-4000-8000-000000000010",
        },
    ];

    /// The type GUID `sfdisk` printed for both entries.
    const LINUX_FILESYSTEM: &str = "0FC63DAF-8483-4772-8E79-3D69D8477DE4";

    fn guid_at(buf: &[u8], at: usize) -> Guid {
        Guid::from_bytes(buf[at..at + 16].try_into().expect("sixteen bytes"))
    }

    fn entry(disk: &Disk) -> [u8; 128] {
        let mut entry = [0u8; 128];
        let used = bytes(disk.entry);
        entry[..used.len()].copy_from_slice(&used);
        entry
    }

    #[test]
    fn every_header_and_entry_array_sfdisk_writes_verifies() {
        for disk in &DISKS {
            let mut array = entry(disk).to_vec();
            array.resize(128 * 128, 0);
            let array_crc = !crc32(!0, &array);
            for header in [bytes(disk.primary), bytes(disk.backup)] {
                assert_eq!(header.len(), get_u32(&header, 12) as usize, "HeaderSize");
                // HeaderCRC32, at 16, is over the header with that field as zero, which the
                // state carries across.
                let held = crc32(crc32(!0, &header[..16]), &[0; 4]);
                assert_eq!(!crc32(held, &header[20..]), get_u32(&header, 16));
                // PartitionEntryArrayCRC32, at 88, is over every entry of the array.
                assert_eq!(array_crc, get_u32(&header, 88));
            }
        }
    }

    #[test]
    fn every_guid_reads_as_sfdisk_prints_it() {
        for disk in &DISKS {
            for header in [bytes(disk.primary), bytes(disk.backup)] {
                // DiskGUID, at 56 of the header (Table 5.5).
                assert_eq!(guid_at(&header, 56).to_string(), disk.disk);
            }
            let entry = entry(disk);
            // PartitionTypeGUID at 0 and UniquePartitionGUID at 16 (Table 5.6).
            assert_eq!(guid_at(&entry, 0).to_string(), LINUX_FILESYSTEM);
            assert_eq!(guid_at(&entry, 16).to_string(), disk.unique);
        }
    }

    #[test]
    fn a_name_reads_as_its_units_up_to_the_first_nul() {
        for disk in &DISKS {
            let entry = entry(disk);
            let field = &entry[NAME_OFFSET..NAME_OFFSET + NAME_BYTES];
            assert_eq!(name_units(field), "café".encode_utf16().collect::<Vec<_>>());
        }
        // What follows the first NUL is not the name's.
        let mut field = [0u8; NAME_BYTES];
        field[0] = b'a';
        field[4] = b'b';
        assert_eq!(name_units(&field), [u16::from(b'a')]);
    }

    /// `disk`, written whole: a protective MBR, the headers, and the array where each header
    /// puts it.
    fn assembled(disk: &Disk, block: usize) -> Vec<u8> {
        let primary = bytes(disk.primary);
        let backup = bytes(disk.backup);
        let blocks = get_u64(&primary, 32) + 1;
        let mut out = vec![0u8; blocks as usize * block];
        put_record(&mut out[..512], 1, 0, 0xEE, 1, (blocks - 1) as u32);
        out[510..512].copy_from_slice(&[0x55, 0xAA]);
        let mut array = entry(disk).to_vec();
        array.resize(128 * 128, 0);
        let block = block as u64;
        put(&mut out, block, 1, &primary);
        put(&mut out, block, get_u64(&primary, 72), &array);
        put(&mut out, block, get_u64(&backup, 72), &array);
        put(&mut out, block, blocks - 1, &backup);
        out
    }

    #[test]
    fn the_disks_sfdisk_writes_locate_as_its_json_reads_them() {
        // The scripts' starts and sizes, in each disk's own blocks.
        for (disk, block, start, size) in
            [(&DISKS[0], 512, 2048, 8192), (&DISKS[1], 4096, 256, 1024)]
        {
            let table = locate(Cursor::new(assembled(disk, block))).expect("a GPT");
            assert_eq!(table.scheme, Scheme::Gpt);
            assert_eq!(table.block_size, block as u32);
            let DiskId::Gpt(id) = table.disk else {
                panic!("a GPT's disk GUID")
            };
            assert_eq!(id.to_string(), disk.disk);
            assert!(table.anomalies.is_empty(), "{:?}", table.anomalies);
            let [p] = &table.partitions[..] else {
                panic!("one partition")
            };
            assert_eq!(
                (p.number, p.offset, p.len),
                (1, start * block as u64, size * block as u64)
            );
            let Entry::Gpt {
                type_guid,
                unique_guid,
                attributes,
                name,
            } = &p.entry
            else {
                panic!("a GPT entry")
            };
            assert_eq!(type_guid.to_string(), LINUX_FILESYSTEM);
            assert_eq!(unique_guid.to_string(), disk.unique);
            assert_eq!(*attributes, 0);
            assert_eq!(String::from_utf16(name).expect("UTF-16"), "café");
        }
    }

    /// A 1 MiB disk at 512 bytes a block with entries 1 and 3, and the usable blocks 34 to 2013.
    fn two_entries() -> Vec<u8> {
        Gpt::new(
            512,
            1 << 20,
            &[(1, 100, 199, "one"), (3, 200, 2013, "three")],
        )
        .build()
    }

    #[test]
    fn an_unused_entry_leaves_its_number_unused() {
        let table = locate(Cursor::new(two_entries())).expect("a GPT");
        assert_eq!(numbers(&table), [(1, 100, 100), (3, 200, 1814)]);
        assert_eq!(table.disk, DiskId::Gpt(Guid::from_bytes([0xD1; 16])));
        assert!(table.anomalies.is_empty(), "{:?}", table.anomalies);
    }

    #[test]
    fn a_primary_that_fails_a_check_is_answered_by_the_backup() {
        let clean = numbers(&locate(Cursor::new(two_entries())).expect("a GPT"));
        type Damage = fn(&mut Vec<u8>);
        let damage: [(&str, Damage); 5] = [
            ("HeaderCRC32", |d| d[512 + 60] ^= 1),
            ("PartitionEntryArrayCRC32", |d| d[1024 + 300] ^= 1),
            ("MyLBA", |d| {
                d[512 + 24] = 5;
                seal(&mut d[512..1024]);
            }),
            ("HeaderSize", |d| {
                d[512 + 12] = 91;
                seal(&mut d[512..1024]);
            }),
            ("no header", |d| d[512..1024].fill(0)),
        ];
        for (field, damage) in damage {
            let mut disk = two_entries();
            damage(&mut disk);
            let table = locate(Cursor::new(&disk)).expect("the backup's GPT");
            assert_eq!(kinds(&table), [AnomalyKind::PrimaryHeader], "{field}");
            let anomaly = &table.anomalies[0];
            assert_eq!(anomaly.severity, Severity::Integrity);
            assert_eq!(anomaly.offset, 512);
            assert!(
                anomaly.detail.contains(field),
                "{field}: {}",
                anomaly.detail
            );
            assert_eq!(numbers(&table), clean, "{field}");
        }
    }

    #[test]
    fn an_entry_array_outside_its_room_makes_its_header_invalid() {
        // The primary's array moved to FirstUsableLBA, where partitions are, its bytes with it.
        let mut disk = two_entries();
        let array = disk[1024..1024 + 128 * 128].to_vec();
        disk[34 * 512..34 * 512 + array.len()].copy_from_slice(&array);
        disk[512 + 72..512 + 80].copy_from_slice(&34u64.to_le_bytes());
        seal(&mut disk[512..1024]);
        let table = locate(Cursor::new(&disk)).expect("the backup's GPT");
        assert_eq!(kinds(&table), [AnomalyKind::PrimaryHeader]);
        let detail = &table.anomalies[0].detail;
        assert!(
            detail.contains("before FirstUsableLBA, in blocks 2 to 34"),
            "{detail}"
        );
    }

    #[test]
    fn two_invalid_headers_are_a_malformed_table() {
        let mut disk = two_entries();
        disk[512 + 60] ^= 1;
        let last = disk.len() - 512;
        disk[last + 60] ^= 1;
        let Err(LocateError::Malformed { scheme, detail }) = locate(Cursor::new(&disk)) else {
            panic!("a malformed GPT")
        };
        assert_eq!(scheme, Scheme::Gpt);
        assert!(
            detail.starts_with("at 512 bytes a block, the header at LBA 1 is invalid"),
            "{detail}"
        );
        assert!(
            detail.contains("the backup at LBA 2047 is invalid"),
            "{detail}"
        );

        // An invalid primary and no backup at all is malformed too.
        disk[last..].fill(0);
        assert!(matches!(
            locate(Cursor::new(&disk)),
            Err(LocateError::Malformed { .. })
        ));
    }

    #[test]
    fn a_size_of_partition_entry_that_is_not_128_times_a_power_of_two_is_invalid() {
        let mut disk = two_entries();
        let last = disk.len() - 512;
        for at in [512, last] {
            disk[at + 84..at + 88].copy_from_slice(&192u32.to_le_bytes());
            seal(&mut disk[at..at + 512]);
        }
        let Err(LocateError::Malformed { detail, .. }) = locate(Cursor::new(&disk)) else {
            panic!("a malformed GPT")
        };
        assert!(detail.contains("SizeOfPartitionEntry is 192"), "{detail}");
    }

    #[test]
    fn a_backup_that_fails_its_checks_or_disagrees_is_an_anomaly() {
        let mut disk = two_entries();
        let last = disk.len() - 512;
        disk[last + 60] ^= 1;
        let table = locate(Cursor::new(&disk)).expect("the primary's GPT");
        assert_eq!(kinds(&table), [AnomalyKind::BackupHeader]);
        assert_eq!(table.anomalies[0].offset, last as u64);

        let mut disk = two_entries();
        disk[last + 56..last + 72].fill(0xD2);
        seal(&mut disk[last..]);
        let table = locate(Cursor::new(&disk)).expect("the primary's GPT");
        assert_eq!(kinds(&table), [AnomalyKind::HeadersDisagree]);
        assert_eq!(table.anomalies[0].severity, Severity::Integrity);
        assert!(
            table.anomalies[0]
                .detail
                .ends_with("differs from the primary in DiskGUID")
        );
        assert_eq!(table.disk, DiskId::Gpt(Guid::from_bytes([0xD1; 16])));
    }

    /// Seal the array and the header of each copy of a disk [`two_entries`] lays out, whose arrays
    /// are at LBA 2 and 2015.
    fn reseal(disk: &mut [u8]) {
        let last = disk.len() - 512;
        for (header, array) in [(512, 1024), (last, 2015 * 512)] {
            let crc = !crc32(!0, &disk[array..array + 128 * 128]);
            disk[header + 88..header + 92].copy_from_slice(&crc.to_le_bytes());
            seal(&mut disk[header..header + 512]);
        }
    }

    /// Where entry `number` is in each of [`two_entries`]' arrays.
    fn entries(number: usize) -> [usize; 2] {
        [1024, 2015 * 512].map(|array| array + 128 * (number - 1))
    }

    #[test]
    fn an_entry_whose_type_alone_is_gone_is_named_with_its_region() {
        let mut disk = two_entries();
        let clean = locate(Cursor::new(&disk)).expect("a GPT");
        for at in entries(3) {
            disk[at..at + 16].fill(0);
        }
        reseal(&mut disk);
        let table = locate(Cursor::new(&disk)).expect("a GPT");
        assert_eq!(numbers(&table), [(1, 100, 100)]);
        // Once, though both arrays hold it.
        assert_eq!(kinds(&table), [AnomalyKind::ResidualEntry]);
        let residual = &table.anomalies[0];
        assert_eq!(residual.offset, entries(3)[0] as u64);
        let mut gone = clean.partitions[1].clone();
        let Entry::Gpt { type_guid, .. } = &mut gone.entry else {
            panic!("a GPT entry")
        };
        *type_guid = Guid::from_bytes([0; 16]);
        assert_eq!(residual.partitions, [gone]);
        assert_eq!(
            residual.to_string(),
            "residual entry (conformance) at byte 1280: entry 3 is of type zero, which marks it \
             unused, and still holds the UniquePartitionGUID 03030303-0303-0303-0303-030303030303, \
             LBA 200 to 2013, a name: 3 at 102400 for 928768 bytes"
        );

        // With its region gone as well, what is left names none, and an extent that runs backwards
        // names none either.
        for (first, last) in [(0u64, 0u64), (0, 300), (300, 200)] {
            for at in entries(3) {
                disk[at + 32..at + 40].copy_from_slice(&first.to_le_bytes());
                disk[at + 40..at + 48].copy_from_slice(&last.to_le_bytes());
            }
            reseal(&mut disk);
            let table = locate(Cursor::new(&disk)).expect("a GPT");
            assert_eq!(kinds(&table), [AnomalyKind::ResidualEntry]);
            assert!(table.anomalies[0].partitions.is_empty(), "{first} {last}");
        }
    }

    #[test]
    fn what_only_the_backup_holds_is_listed() {
        // Entry 3 zeroed in the primary's array alone, which is sealed again.
        let clean = locate(Cursor::new(two_entries())).expect("a GPT");
        let mut disk = two_entries();
        let [ours, theirs] = entries(3);
        disk[ours..ours + 128].fill(0);
        reseal(&mut disk);
        let table = locate(Cursor::new(&disk)).expect("the primary's GPT");
        assert_eq!(numbers(&table), [(1, 100, 100)]);
        assert_eq!(kinds(&table), [AnomalyKind::HeadersDisagree]);
        assert_eq!(table.anomalies[0].partitions, clean.partitions[1..]);
        assert!(
            table.anomalies[0].detail.ends_with(
                "differs from the primary in PartitionEntryArrayCRC32, and lists a partition the \
                 primary does not"
            ),
            "{}",
            table.anomalies[0].detail
        );

        // A partition both list, in another place in the backup, is the backup's to list.
        let mut disk = two_entries();
        disk[theirs + 32..theirs + 40].copy_from_slice(&300u64.to_le_bytes());
        reseal(&mut disk);
        let table = locate(Cursor::new(&disk)).expect("the primary's GPT");
        assert_eq!(numbers(&table), [(1, 100, 100), (3, 200, 1814)]);
        let others = &table.anomalies[0].partitions;
        assert_eq!((others.len(), others[0].offset), (1, 300 * 512));

        // An unused entry only the backup keeps the rest of.
        let mut disk = two_entries();
        disk[ours..ours + 128].fill(0);
        disk[theirs..theirs + 16].fill(0);
        reseal(&mut disk);
        let table = locate(Cursor::new(&disk)).expect("the primary's GPT");
        assert_eq!(
            kinds(&table),
            [AnomalyKind::HeadersDisagree, AnomalyKind::ResidualEntry]
        );
        assert!(table.anomalies[0].partitions.is_empty());
        assert_eq!(table.anomalies[1].offset, theirs as u64);
        assert_eq!(table.anomalies[1].partitions[0].offset, 200 * 512);
    }

    #[test]
    fn two_arrays_of_one_crc_are_told_apart_by_their_bytes() {
        let mut disk = two_entries();
        // Changing a byte, and the four after it by that byte's own remainder, leaves the CRC as it
        // was. These are in the backup's third entry, at the start of its first LBA.
        let multiple = 1 | (u64::from(crc32(0, &[1])) << 8);
        let at = entries(3)[1] + 32;
        let first = get_u64(&disk, at) ^ multiple;
        disk[at..at + 8].copy_from_slice(&first.to_le_bytes());
        let sealed = disk.clone();
        reseal(&mut disk);
        assert!(disk == sealed, "the array's CRC moved");
        let table = locate(Cursor::new(&disk)).expect("the primary's GPT");
        assert_eq!(kinds(&table), [AnomalyKind::HeadersDisagree]);
        let detail = &table.anomalies[0].detail;
        assert!(
            detail.ends_with("in the bytes of an entry array of the same CRC32"),
            "{detail}"
        );
    }

    #[test]
    fn partitions_of_one_unique_guid_are_each_named_after_the_first() {
        let used = [(1, 100, 199, "a"), (2, 200, 299, "b"), (5, 300, 399, "c")];
        let mut disk = Gpt::new(512, 1 << 20, &used).build();
        for at in entries(1) {
            let first = disk[at + 16..at + 32].to_vec();
            for number in [2, 5] {
                let at = at + 128 * (number - 1);
                disk[at + 16..at + 32].copy_from_slice(&first);
            }
        }
        reseal(&mut disk);
        let table = locate(Cursor::new(&disk)).expect("a GPT");
        assert_eq!(table.partitions.len(), 3);
        assert_eq!(kinds(&table), [AnomalyKind::DuplicateGuid; 2]);
        let at: Vec<u64> = table.anomalies.iter().map(|a| a.offset).collect();
        assert_eq!(at, [2, 5].map(|n| entries(n)[0] as u64));
        assert_eq!(
            table.anomalies[1].detail,
            "partition 5 has the UniquePartitionGUID of partition 1, \
             01010101-0101-0101-0101-010101010101"
        );
    }

    #[test]
    fn bytes_where_a_headers_block_is_reserved_are_an_anomaly() {
        let last = two_entries().len() - 512;
        // In the primary's block and in the backup's, at each end of the two reserved runs.
        for header in [512, last] {
            for at in [92, 511] {
                let mut disk = two_entries();
                disk[header + at] = 1;
                let table = locate(Cursor::new(&disk)).expect("a GPT");
                assert_eq!(kinds(&table), [AnomalyKind::ReservedBytes]);
                assert_eq!(table.anomalies[0].offset, (header + at) as u64);
            }
            // Under the header's CRC: the four at 20, and past 92 where HeaderSize takes them in.
            let mut disk = two_entries();
            disk[header + 23] = 1;
            disk[header + 12..header + 16].copy_from_slice(&512u32.to_le_bytes());
            disk[header + 200..header + 210].fill(b'x');
            seal(&mut disk[header..header + 512]);
            let table = locate(Cursor::new(&disk)).expect("a GPT");
            assert_eq!(kinds(&table), [AnomalyKind::ReservedBytes]);
            assert_eq!(table.anomalies[0].offset, (header + 23) as u64);
            let detail = &table.anomalies[0].detail;
            assert!(detail.contains("holds 11 bytes"), "{detail}");
        }

        // A backup that answers for its primary is held to it too.
        let mut disk = two_entries();
        disk[512..1024].fill(0);
        disk[last + 300] = 1;
        let table = locate(Cursor::new(&disk)).expect("the backup's GPT");
        assert_eq!(
            kinds(&table),
            [AnomalyKind::PrimaryHeader, AnomalyKind::ReservedBytes]
        );
    }

    #[test]
    fn an_unused_record_in_front_of_a_gpt_that_is_not_zero_is_an_anomaly() {
        let mut disk = two_entries();
        put_record(&mut disk[..512], 2, 0, 0, 100, 0);
        put_record(&mut disk[..512], 4, 0, 0, 200, 50);
        let table = locate(Cursor::new(&disk)).expect("the GPT");
        assert_eq!(kinds(&table), [AnomalyKind::ResidualEntry; 2]);
        let regions: Vec<_> = table
            .anomalies
            .iter()
            .map(|a| {
                let p = &a.partitions[0];
                (a.offset, p.number, p.offset / 512, p.len / 512)
            })
            .collect();
        assert_eq!(regions, [(462, 2, 100, 0), (494, 4, 200, 50)]);
    }

    #[test]
    fn a_truncated_disk_has_no_backup_and_its_last_partition_is_clipped() {
        let mut disk = two_entries();
        disk.truncate(1000 * 512);
        let table = locate(Cursor::new(&disk)).expect("the primary's GPT");
        assert_eq!(
            kinds(&table),
            [
                AnomalyKind::ProtectiveMbr,
                AnomalyKind::BackupHeader,
                AnomalyKind::PastEnd
            ]
        );
        assert_eq!(numbers(&table), [(1, 100, 100), (3, 200, 800)]);
        // The entry naming partition 3, the third of the array at LBA 2.
        assert_eq!(table.anomalies[2].offset, 1024 + 2 * 128);
    }

    #[test]
    fn a_grown_disk_has_its_backup_before_the_last_block() {
        let mut disk = two_entries();
        disk.resize(disk.len() + (1 << 20), 0);
        let table = locate(Cursor::new(&disk)).expect("a GPT");
        assert_eq!(
            kinds(&table),
            [AnomalyKind::ProtectiveMbr, AnomalyKind::BackupPlacement]
        );
        assert!(
            table
                .anomalies
                .iter()
                .all(|a| a.severity == Severity::Conformance)
        );
        assert_eq!(table.anomalies[1].offset, 2047 * 512);
    }

    #[test]
    fn an_entry_outside_the_usable_blocks_or_over_another_is_reported() {
        let used = [
            (1, 20, 99, "under first usable"),
            (2, 100, 300, "a"),
            (3, 250, 400, "over 2"),
            (4, 500, 499, "backwards"),
            (5, 1900, 2040, "past last usable"),
        ];
        let table = locate(Cursor::new(Gpt::new(512, 1 << 20, &used).build())).expect("a GPT");
        assert_eq!(
            kinds(&table),
            [
                AnomalyKind::OutOfRange,
                AnomalyKind::OutOfRange,
                AnomalyKind::OutOfRange,
                AnomalyKind::Overlap,
            ]
        );
        // The backwards entry is not listed; the others are, as the table states them.
        let listed: Vec<u32> = table.partitions.iter().map(|p| p.number).collect();
        assert_eq!(listed, [1, 2, 3, 5]);
        assert_eq!(table.anomalies[3].offset, 1024 + 2 * 128);
    }

    #[test]
    fn a_gpt_at_4096_bytes_a_block_counts_in_them() {
        let used = [(1, 6, 105, "one")];
        let table = locate(Cursor::new(Gpt::new(4096, 4 << 20, &used).build())).expect("a GPT");
        assert_eq!(table.block_size, 4096);
        assert_eq!(table.partitions[0].offset, 6 * 4096);
        assert_eq!(table.partitions[0].len, 100 * 4096);
        assert!(table.anomalies.is_empty(), "{:?}", table.anomalies);
    }

    #[test]
    fn a_gpt_at_each_block_size_is_two_claims() {
        let mut small = Gpt::new(512, 1 << 20, &[]);
        small.entries = 16;
        let mut large = Gpt::new(4096, 1 << 20, &[]);
        large.entries = 16;
        let small = small.build();
        let mut disk = large.build();
        // The 512-byte GPT's headers and arrays, placed where the 4096-byte one leaves room.
        disk[512..3072].copy_from_slice(&small[512..3072]);
        let tail = disk.len() - 2560;
        disk[tail..].copy_from_slice(&small[tail..]);
        let Err(LocateError::Ambiguous { tables }) = locate(Cursor::new(&disk)) else {
            panic!("two claims")
        };
        let blocks: Vec<u32> = tables.iter().map(|t| t.block_size).collect();
        assert_eq!(blocks, [512, 4096]);
    }

    #[test]
    fn a_gpt_at_1024_or_2048_bytes_a_block_is_read_in_them() {
        for block in [1024, 2048] {
            let disk = Gpt::new(block, 1 << 20, &[(1, 40, 99, "one")]).build();
            let table = locate(Cursor::new(&disk)).expect("a GPT");
            assert_eq!(table.block_size as usize, block);
            let p = table.partition(1).expect("partition 1");
            assert_eq!((p.offset, p.len), (40 * block as u64, 60 * block as u64));
            assert!(table.anomalies.is_empty(), "{:?}", table.anomalies);
        }
    }

    #[test]
    fn a_named_block_is_the_only_one_a_gpt_is_looked_for_under() {
        let named = |block| DetectOptions::new().block_size(block);
        let disk = two_entries();
        let table = locate_with(Cursor::new(&disk), &named(LogicalBlock::B512)).expect("a GPT");
        assert_eq!(numbers(&table), [(1, 100, 100), (3, 200, 1814)]);
        // The disk's protective MBR, with no GPT behind it in 4096-byte blocks.
        assert!(matches!(
            locate_with(Cursor::new(&disk), &named(LogicalBlock::B4096)),
            Err(LocateError::Malformed {
                scheme: Scheme::Gpt,
                ..
            })
        ));
        let disk = Gpt::new(2048, 1 << 20, &[(1, 40, 99, "one")]).build();
        let table = locate_with(Cursor::new(&disk), &named(LogicalBlock::B2048)).expect("a GPT");
        assert_eq!(table.block_size, 2048);
    }

    #[test]
    fn a_gpt_with_no_mbr_in_front_is_read_with_an_anomaly() {
        let mut disk = two_entries();
        disk[..512].fill(0);
        let table = locate(Cursor::new(&disk)).expect("a GPT");
        assert_eq!(kinds(&table), [AnomalyKind::SectorZero]);
        assert_eq!(table.anomalies[0].offset, 0);
    }

    #[test]
    fn a_protective_mbr_with_no_gpt_behind_it_is_malformed() {
        let mut disk = two_entries();
        disk[512..].fill(0);
        let Err(LocateError::Malformed { scheme, detail }) = locate(Cursor::new(&disk)) else {
            panic!("a malformed GPT")
        };
        assert_eq!(scheme, Scheme::Gpt);
        assert!(
            detail.starts_with("sector 0 holds a protective MBR"),
            "{detail}"
        );
    }

    #[test]
    fn an_entry_array_past_its_bound_is_a_limit() {
        let mut disk = two_entries();
        disk[512 + 80..512 + 84].copy_from_slice(&65_537u32.to_le_bytes());
        seal(&mut disk[512..1024]);
        let Err(LocateError::LimitExceeded { scheme, detail }) = locate(Cursor::new(&disk)) else {
            panic!("a limit")
        };
        assert_eq!(scheme, Scheme::Gpt);
        assert!(detail.contains("65537 entries of 128 bytes"), "{detail}");
    }

    #[test]
    fn a_hybrid_mbr_lists_its_other_records_in_the_gpts_blocks() {
        let mut disk = two_entries();
        // The 0xEE record in slot 4 covering the array, and two records over the partitions in
        // another order.
        disk[446..510].fill(0);
        put_record(&mut disk[..512], 1, 0x80, 0x0C, 200, 1814);
        put_record(&mut disk[..512], 2, 0, 0x83, 100, 100);
        put_record(&mut disk[..512], 4, 0, 0xEE, 1, 99);
        let table = locate(Cursor::new(&disk)).expect("the GPT");
        assert_eq!(table.scheme, Scheme::Gpt);
        assert_eq!(numbers(&table), [(1, 100, 100), (3, 200, 1814)]);
        assert_eq!(
            kinds(&table),
            [AnomalyKind::ProtectiveMbr, AnomalyKind::HybridMbr]
        );
        let hybrid = &table.anomalies[1];
        let records: Vec<_> = hybrid
            .partitions
            .iter()
            .map(|p| (p.number, p.offset / 512))
            .collect();
        assert_eq!(records, [(1, 200), (2, 100)]);
        assert!(matches!(
            hybrid.partitions[0].entry,
            Entry::Mbr {
                system_id: 0x0C,
                bootable: true,
                ..
            }
        ));
    }

    #[test]
    fn an_mbr_with_no_protective_record_over_a_gpt_is_the_table() {
        let mut disk = two_entries();
        disk[446..510].fill(0);
        put_record(&mut disk[..512], 1, 0, 0x83, 200, 1814);
        put_record(&mut disk[..512], 2, 0, 0x0C, 100, 100);
        let table = locate(Cursor::new(&disk)).expect("the MBR");
        assert_eq!(table.scheme, Scheme::Mbr);
        assert_eq!(numbers(&table), [(1, 200, 1814), (2, 100, 100)]);
        assert_eq!(kinds(&table), [AnomalyKind::StaleGpt]);
        let stale = &table.anomalies[0];
        assert_eq!(stale.offset, 512);
        let gpt: Vec<_> = stale
            .partitions
            .iter()
            .map(|p| (p.number, p.offset / 512))
            .collect();
        assert_eq!(gpt, [(1, 100), (3, 200)]);
    }

    #[test]
    fn a_name_with_no_nul_is_the_whole_field_and_a_lone_surrogate_is_kept() {
        let mut field = [0u8; NAME_BYTES];
        for (i, unit) in field.chunks_mut(2).enumerate() {
            unit.copy_from_slice(&(0x41 + i as u16).to_le_bytes());
        }
        field[2..4].copy_from_slice(&0xD800u16.to_le_bytes());
        let units = name_units(&field);
        assert_eq!(units.len(), 36);
        assert_eq!(units[0], 0x41);
        assert_eq!(units[1], 0xD800);
        assert_eq!(units[35], 0x41 + 35);
    }
}
