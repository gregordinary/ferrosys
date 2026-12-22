//! An Apple partition map, read as *Inside Macintosh: Devices* (chapter 3, "The Structure of Block
//! Devices", "Driver Descriptor Record" and "Partition Map Entry Record") and Apple's Technical
//! Note TN1189 describe it.
//!
//! # Block 0
//!
//! Block 0 is the driver descriptor record: `sbSig` at byte 0, `$4552` (`ER`) on a formatted
//! disk, then `sbBlkSize`, the device's block in bytes, at 2, `sbBlkCount` at 4, `sbDevType` at
//! 8 and `sbDevId` at 10 (documented, by field and type, with the offsets following from a packed
//! record of them). Every field here is big-endian, which the book does not state (observed: the
//! pinned `parted` writes every field most significant byte first, and the Linux kernel reads its
//! maps that way).
//!
//! # The map
//!
//! The map begins at block 1 and is contiguous. Each entry is a block, and its first holds
//! `pmMapBlkCnt`, the map's size in blocks, which every entry repeats (documented). An entry is
//! `pmSig` at 0, `$504D` (`PM`), then `pmMapBlkCnt` at 4, `pmPyPartStart` at 8, `pmPartBlkCnt`
//! at 12, `pmPartName` at 16 and `pmParType` at 48, 32 bytes each, and `pmPartStatus` at 88
//! (documented). A name or a type shorter than 32 bytes ends at a NUL (documented), and one of 32
//! bytes is the whole field. The map holds an entry for itself, and one for each run of free
//! space, typed `Apple_Free` (observed: the pinned `parted` writes them), and each is listed.
//!
//! An entry is numbered by its index in the map from 1 (observed: the kernel's numbers, the map's
//! own entry and every free one included).
//!
//! # Blocks
//!
//! The book has the map read in `sbBlkSize` blocks and does not say what `pmPyPartStart` and
//! `pmPartBlkCnt` count. What the maps macOS's own tools write show, and macOS's reading of each
//! on devices of 512, 1024, 2048 and 4096 bytes a block (observed):
//! - Made on a device of 1024, 2048 or 4096 bytes a block, a map records that block in block 0,
//!   each entry opens a block of it, and starts and counts are in it. macOS reads such a map the
//!   same way on a device of any of the four.
//! - A map laid out for a CD records 2048-byte blocks in block 0. One kind holds only a map of
//!   2048-byte entries, at byte 2048. Another holds a map of 512-byte entries at byte 512 as well,
//!   counting in 512-byte blocks, and macOS reads that one.
//!
//! So a map is read in 512-byte blocks where an entry begins at byte 512, and otherwise in the
//! block block 0 records, where an entry begins at that block. The pinned `parted` writes maps of
//! 512-byte blocks, and the Linux kernel reads those in 512-byte blocks (observed). A map in a
//! recorded block that is not a power of two from 512, and one in the earlier format whose
//! entries begin `$5453` (`TS`), are refused as ones this reader does not read.

use std::io::{Read, Seek};

use super::{
    Anomaly, AnomalyKind, Disk, DiskId, Entry, Listed, LocateError, MAX_ENTRIES, Partition, Scheme,
    Table,
};
use crate::bytes::{get_u16_be, get_u32_be};

/// The block a map is read in where an entry begins at byte 512, and the bytes of an entry
/// whatever block it opens.
const BLOCK: u32 = 512;

/// `sbSig`: `ER`.
const DESCRIPTOR: u16 = 0x4552;

/// `pmSig`: `PM`.
const ENTRY: u16 = 0x504D;

/// The signature of the earlier format's entries: `TS`.
const EARLIER: u16 = 0x5453;

/// The APM in `disk`, where there is one.
///
/// # Errors
///
/// [`LocateError::Io`] where the source fails, [`LocateError::Unsupported`] where the map is in
/// a form this reader does not read, [`LocateError::Malformed`] where the first entry counts no
/// blocks, and [`LocateError::LimitExceeded`] where it counts more than [`MAX_ENTRIES`].
pub(crate) fn find<R: Read + Seek>(disk: &mut Disk<R>) -> Result<Option<Table>, LocateError> {
    read_map(disk, MAX_ENTRIES)
}

/// [`find`], reading at most `cap` entries.
fn read_map<R: Read + Seek>(disk: &mut Disk<R>, cap: u32) -> Result<Option<Table>, LocateError> {
    let Some(zero) = disk.read(0, BLOCK as usize)? else {
        return Ok(None);
    };
    if get_u16_be(&zero, 0) != DESCRIPTOR {
        return Ok(None);
    }
    let recorded = get_u16_be(&zero, 2);
    let id = DiskId::Apm {
        block_size: recorded,
        block_count: get_u32_be(&zero, 4),
        device_type: get_u16_be(&zero, 8),
        device_id: get_u16_be(&zero, 10),
    };
    let unsupported = |detail: String| {
        Err(LocateError::Unsupported {
            scheme: Scheme::Apm,
            detail,
        })
    };
    // The map is at block 1: in 512-byte blocks where an entry begins at byte 512, and otherwise
    // in the block block 0 records. A signature at neither is no map.
    let block = if opens_entry(disk, u64::from(BLOCK))? {
        BLOCK
    } else if u32::from(recorded) != BLOCK && opens_entry(disk, u64::from(recorded))? {
        if !recorded.is_power_of_two() || u32::from(recorded) < BLOCK {
            return unsupported(format!(
                "block 0 records {recorded}-byte blocks, and a map is read in blocks of a power \
                 of two from 512 bytes"
            ));
        }
        u32::from(recorded)
    } else {
        return Ok(None);
    };
    let Some(first) = disk.read(u64::from(block), BLOCK as usize)? else {
        return Ok(None);
    };
    match get_u16_be(&first, 0) {
        ENTRY => {}
        EARLIER => {
            return unsupported(
                "the map at block 1 is in the earlier format, whose entries begin `TS`".to_string(),
            );
        }
        _ => return Ok(None),
    }
    let count = get_u32_be(&first, 4);
    if count == 0 {
        return Err(LocateError::Malformed {
            scheme: Scheme::Apm,
            detail: "the first entry's pmMapBlkCnt is 0, where the map holds that entry"
                .to_string(),
        });
    }
    if count > cap {
        return Err(LocateError::LimitExceeded {
            scheme: Scheme::Apm,
            detail: format!(
                "the first entry's pmMapBlkCnt is {count}, where a map is read to {cap} entries"
            ),
        });
    }

    let mut anomalies = Vec::new();
    let mut listed = Vec::new();
    for number in 1..=count {
        let entry_at = disk.at(u64::from(number), block).unwrap_or(u64::MAX);
        let end = |detail: String| {
            Anomaly::new(
                AnomalyKind::MapEnd,
                entry_at,
                format!("{detail}, before the {count} entries the first counts"),
            )
        };
        let bytes = if number == 1 {
            Some(first.clone())
        } else {
            disk.read(u64::from(number) * u64::from(block), BLOCK as usize)?
        };
        let Some(e) = bytes else {
            anomalies.push(end(format!(
                "the map's entry {number} lies past the source's end"
            )));
            break;
        };
        if get_u16_be(&e, 0) != ENTRY {
            anomalies.push(end(format!("the map's entry {number} does not begin `PM`")));
            break;
        }
        let counted = get_u32_be(&e, 4);
        if counted != count {
            anomalies.push(Anomaly::new(
                AnomalyKind::MapCount,
                entry_at,
                format!(
                    "entry {number}'s pmMapBlkCnt is {counted}, and the first entry's is {count}"
                ),
            ));
        }
        let start = get_u32_be(&e, 8);
        let blocks = get_u32_be(&e, 12);
        let Some((offset, len)) = super::region(disk, u64::from(start), u64::from(blocks), block)
        else {
            anomalies.push(Anomaly::new(
                AnomalyKind::OutOfRange,
                entry_at,
                format!(
                    "entry {number}, from block {start}, leaves the 64-bit range and is not listed"
                ),
            ));
            continue;
        };
        listed.push(Listed {
            partition: Partition {
                number,
                offset,
                len,
                entry: Entry::Apm {
                    type_name: text(&e[48..80]),
                    name: text(&e[16..48]),
                    status: get_u32_be(&e, 88),
                },
            },
            entry_at,
        });
    }
    super::overlaps(&listed, &mut anomalies);
    let partitions = super::clipped(disk, listed, &mut anomalies);
    Ok(Some(Table {
        scheme: Scheme::Apm,
        block_size: block,
        disk: id,
        partitions,
        anomalies,
    }))
}

/// Whether the region's bytes at `at` begin a map entry, in either format.
fn opens_entry<R: Read + Seek>(disk: &mut Disk<R>, at: u64) -> Result<bool, LocateError> {
    Ok(disk
        .read(at, 2)?
        .is_some_and(|e| matches!(get_u16_be(&e, 0), ENTRY | EARLIER)))
}

/// A 32-byte name or type: the bytes before the first NUL, or all of them.
fn text(field: &[u8]) -> Vec<u8> {
    let len = field.iter().position(|&b| b == 0).unwrap_or(field.len());
    field[..len].to_vec()
}

#[cfg(test)]
mod tests {
    use std::io::Cursor;

    use super::*;
    use crate::DetectOptions;
    use crate::finding::Severity;
    use crate::partition::tests::{apm_disk, apm_disk_at, kinds, numbers};
    use crate::partition::{LogicalBlock, locate, locate_with};

    /// The map the pinned `parted` writes for two partitions with a gap between them (observed):
    /// its own entry, the two partitions, and an `Apple_Free` entry for each gap, after them.
    fn parted() -> Vec<u8> {
        apm_disk(
            64 << 20,
            &[
                (b"Apple_HFS", b"alpha", 2048, 32768),
                (b"Apple_UNIX_SVR2", b"beta", 51200, 32768),
                (b"Apple_Free", b"Extra", 64, 1984),
                (b"Apple_Free", b"Extra", 34816, 16384),
                (b"Apple_Free", b"Extra", 83968, 47104),
            ],
        )
    }

    #[test]
    fn every_entry_is_numbered_by_its_index_in_the_map() {
        let table = locate(Cursor::new(parted())).expect("an APM");
        assert_eq!(table.scheme, Scheme::Apm);
        assert_eq!(table.block_size, 512);
        assert_eq!(
            table.disk,
            DiskId::Apm {
                block_size: 512,
                block_count: 131_072,
                device_type: 0,
                device_id: 0,
            }
        );
        assert_eq!(
            numbers(&table),
            [
                (1, 1, 63),
                (2, 2048, 32768),
                (3, 51200, 32768),
                (4, 64, 1984),
                (5, 34816, 16384),
                (6, 83968, 47104),
            ]
        );
        assert!(table.anomalies.is_empty(), "{:?}", table.anomalies);
        let Entry::Apm {
            type_name,
            name,
            status,
        } = &table.partitions[2].entry
        else {
            panic!("an APM entry")
        };
        assert_eq!(type_name, b"Apple_UNIX_SVR2");
        assert_eq!(name, b"beta");
        assert_eq!(*status, 0x33);
    }

    #[test]
    fn a_map_is_read_the_same_whatever_block_is_named() {
        // A map records its block in block 0 (observed: macOS reads a map so on a device of each
        // of these blocks).
        let plain = locate(Cursor::new(parted())).expect("an APM");
        for block in LogicalBlock::ALL {
            let named = DetectOptions::new().block_size(block);
            assert_eq!(
                locate_with(Cursor::new(parted()), &named),
                Ok(plain.clone())
            );
        }
    }

    #[test]
    fn a_name_of_32_bytes_is_the_whole_field() {
        let mut disk = parted();
        disk[2 * 512 + 16..2 * 512 + 48].fill(b'n');
        let table = locate(Cursor::new(&disk)).expect("an APM");
        let Entry::Apm { name, .. } = &table.partitions[1].entry else {
            panic!("an APM entry")
        };
        assert_eq!(name, &[b'n'; 32]);
    }

    #[test]
    fn an_entry_whose_count_differs_from_the_first_is_an_anomaly() {
        let mut disk = parted();
        disk[3 * 512 + 4..3 * 512 + 8].copy_from_slice(&7u32.to_be_bytes());
        let table = locate(Cursor::new(&disk)).expect("an APM");
        assert_eq!(kinds(&table), [AnomalyKind::MapCount]);
        assert_eq!(table.anomalies[0].severity, Severity::Integrity);
        assert_eq!(table.anomalies[0].offset, 3 * 512);
        assert_eq!(table.partitions.len(), 6);
    }

    #[test]
    fn entries_that_overlap_are_an_anomaly() {
        let mut disk = parted();
        // The third entry begins inside the second.
        disk[3 * 512 + 8..3 * 512 + 12].copy_from_slice(&4096u32.to_be_bytes());
        let table = locate(Cursor::new(&disk)).expect("an APM");
        assert!(kinds(&table).contains(&AnomalyKind::Overlap));
        assert_eq!(table.anomalies[0].severity, Severity::Structural);
        assert_eq!(table.anomalies[0].offset, 3 * 512);
        assert_eq!(table.partitions.len(), 6);
    }

    #[test]
    fn a_map_that_ends_before_its_count_stops_with_an_anomaly() {
        let mut disk = parted();
        disk[4 * 512..5 * 512].fill(0);
        let table = locate(Cursor::new(&disk)).expect("an APM");
        assert_eq!(kinds(&table), [AnomalyKind::MapEnd]);
        assert_eq!(table.partitions.len(), 3);
        assert!(
            table.anomalies[0]
                .detail
                .contains("entry 4 does not begin `PM`")
        );
    }

    #[test]
    fn an_entry_past_the_sources_end_is_clipped() {
        let mut disk = parted();
        disk.truncate(60_000 * 512);
        let table = locate(Cursor::new(&disk)).expect("an APM");
        assert_eq!(kinds(&table), [AnomalyKind::PastEnd, AnomalyKind::PastEnd]);
        assert_eq!(table.partitions[2].len, (60_000 - 51200) * 512);
        assert_eq!(table.partitions[5].len, 0);
        assert_eq!(table.anomalies[0].offset, 3 * 512);
    }

    /// The map macOS's `diskutil partitionDisk` writes for three partitions with a gap after the
    /// first, on a 64 MiB device of `block` bytes a block (observed, at 2048): its own entry, the
    /// three, and an `Apple_Free` entry for the gap and one for the room left at the end, each
    /// counted in the device's blocks. The map's own entry holds 63 blocks and the first partition
    /// begins after them, at block 64, whatever the block (observed).
    fn diskutil(block: u32) -> Vec<u8> {
        // The entries' starts and lengths at 2048, in 512-byte sectors.
        let blocks = |sectors: u32| sectors / (block / 512);
        apm_disk_at(
            block as usize,
            64 << 20,
            &[
                (b"noformat", b"", 64, blocks(31520) - 64),
                (b"Apple_Free", b"", blocks(31520), blocks(15392)),
                (b"noformat", b"", blocks(46912), blocks(31264)),
                (b"noformat", b"", blocks(78176), blocks(52864)),
                (b"Apple_Free", b"", blocks(131_040), blocks(32)),
            ],
        )
    }

    #[test]
    fn a_map_of_larger_blocks_is_read_and_counts_in_them() {
        for block in [1024, 2048, 4096] {
            let table = locate(Cursor::new(diskutil(block))).expect("an APM");
            assert_eq!(table.block_size, block, "at {block}");
            let Some(&p) = table.partition(2).as_ref() else {
                panic!("partition 2")
            };
            let start = 64 * u64::from(block);
            assert_eq!(
                (p.offset, p.len),
                (start, 31520 * 512 - start),
                "at {block}"
            );
            assert_eq!(
                numbers(&table),
                [
                    (1, u64::from(block / 512), u64::from(63 * block / 512)),
                    (2, start / 512, 31520 - start / 512),
                    (3, 31520, 15392),
                    (4, 46912, 31264),
                    (5, 78176, 52864),
                    (6, 131_040, 32),
                ],
                "at {block}"
            );
            assert!(table.anomalies.is_empty(), "{:?}", table.anomalies);
        }
    }

    #[test]
    fn a_map_at_byte_512_is_read_in_512_byte_blocks_whatever_block_0_records() {
        // Laid out for a CD, as macOS's tools write one (observed): block 0 records 2048-byte
        // blocks, a map of 512-byte entries begins at byte 512, and a map of one 2048-byte
        // entry, its own, begins at 2048. macOS reads the 512-byte map.
        let mut disk = apm_disk(64 << 20, &[(b"Apple_HFS", b"disk image", 64, 131_008)]);
        disk[2..4].copy_from_slice(&2048u16.to_be_bytes());
        let cd = apm_disk_at(2048, 64 << 20, &[]);
        disk[2048..2048 + 512].copy_from_slice(&cd[2048..2048 + 512]);
        let table = locate(Cursor::new(&disk)).expect("an APM");
        assert_eq!(table.block_size, 512);
        assert_eq!(numbers(&table), [(1, 1, 63), (2, 64, 131_008)]);
        assert!(matches!(
            table.disk,
            DiskId::Apm {
                block_size: 2048,
                ..
            }
        ));
    }

    #[test]
    fn a_map_in_a_form_this_reader_does_not_read_is_unsupported() {
        let mut earlier = parted();
        earlier[512..514].copy_from_slice(b"TS");
        // Block 0 records 1536-byte blocks, and the map begins there.
        let mut odd = parted();
        odd[2..4].copy_from_slice(&1536u16.to_be_bytes());
        odd.copy_within(512..1024, 1536);
        odd[512..1024].fill(0);
        for disk in [earlier, odd] {
            assert!(matches!(
                locate(Cursor::new(&disk)),
                Err(LocateError::Unsupported {
                    scheme: Scheme::Apm,
                    ..
                })
            ));
        }
    }

    #[test]
    fn a_descriptor_with_no_map_is_no_table() {
        let mut disk = parted();
        disk[512..].fill(0);
        assert_eq!(locate(Cursor::new(&disk)), Err(LocateError::NoTable));
        // Nor is one recording another block size, with no map at either place.
        disk[2..4].copy_from_slice(&2048u16.to_be_bytes());
        assert_eq!(locate(Cursor::new(&disk)), Err(LocateError::NoTable));
    }

    #[test]
    fn a_count_of_none_or_past_the_bound_is_refused() {
        let mut none = parted();
        none[512 + 4..512 + 8].fill(0);
        assert!(matches!(
            locate(Cursor::new(&none)),
            Err(LocateError::Malformed {
                scheme: Scheme::Apm,
                ..
            })
        ));
        let mut many = parted();
        many[512 + 4..512 + 8].copy_from_slice(&65_537u32.to_be_bytes());
        let Err(LocateError::LimitExceeded { detail, .. }) = locate(Cursor::new(&many)) else {
            panic!("a limit")
        };
        assert_eq!(
            detail,
            "the first entry's pmMapBlkCnt is 65537, where a map is read to 65536 entries"
        );
    }
}
