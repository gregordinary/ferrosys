//! A master boot record, and the chain of logical partitions an extended partition holds.
//!
//! # Sector 0
//!
//! Sector 0 holds a 32-bit disk signature at byte 440, four 16-byte records at 446, and
//! `0x55 0xAA` at 510 (documented: UEFI 2.10, Table 5.1, and Microsoft, "How Basic Disks and
//! Volumes Work"). A record is a boot indicator, a CHS start, a type, a CHS end, a 32-bit first
//! sector and a 32-bit count of sectors, little-endian (Table 5.2). The CHS fields are not read,
//! since the specification has firmware use neither. A record whose type or count is zero is
//! unused (section 5.2.1).
//!
//! A filesystem's boot sector ends in the same two bytes, and holds code or zeros where the
//! records are. So sector 0 is an MBR where each of these holds:
//! - it ends in `0x55 0xAA` (documented);
//! - a record is in use;
//! - no record in use begins at sector 0, which is the table's own;
//! - every record in use has the boot indicator `0x00` or `0x80`, the two values a record holds
//!   (documented, Microsoft's "Partition Table Fields").
//!
//! # Numbers
//!
//! A record is numbered by its slot, from 1 to 4, and an unused slot's number goes unused. An
//! extended partition's record is numbered by its slot too, and its region is the record's whole
//! extent. Logical partitions are numbered from 5 in chain order, whichever slot the extended
//! record is in, and on through each further extended record's chain in slot order. (Observed:
//! these are the numbers the Linux kernel gives the devices it makes of such a disk.)
//!
//! # The chain
//!
//! A record of type `0x05` or `0x0F` is an extended partition (documented, Microsoft's "System ID
//! Values"), and so is one of type `0x85` (observed: the pinned `sfdisk` writes a chain into one,
//! and the kernel reads it as it reads the other two).
//!
//! An extended partition's first sector is an EBR, shaped as sector 0 is. Its first record is a
//! logical partition and its second links to the next EBR, and the chain ends at an EBR whose
//! second record is unused (documented, Microsoft's "Extended Boot Record on Basic Disks"). An
//! EBR whose records are all unused ends the chain with no logical partition in it, which is what
//! the pinned `sfdisk` writes into an empty extended partition (observed).
//!
//! What a record's first sector counts from is observed, in the pinned `sfdisk`'s chains and in
//! the kernel's reading of them: a logical partition's counts from its own EBR, and a link's from
//! the extended partition's start.
//!
//! The chain stops, with an anomaly, at an EBR with no signature, at a link outside the extended
//! partition, and at a link to an EBR it has read.
//!
//! Where sector 0 holds more than one extended record, each one's chain is read, in slot order,
//! and every record after the first is an anomaly. The kernel reads every chain so (observed),
//! and the pinned `sfdisk` refuses to write a second extended partition (observed). The chains
//! share one set of EBRs read and one bound on how many are, so a chain that links into another's
//! stops as one that links back into its own does.
//!
//! # In front of a GPT
//!
//! A record of type `0xEE` marks a GPT (UEFI 2.10, section 5.2.2). A protective MBR holds one, from
//! LBA 1 for the disk's blocks less one, or `0xFFFF_FFFF` past 32 bits, and its other three records
//! are zero (section 5.2.3, documented). It counts in the GPT's block (observed: the pinned
//! `sfdisk`'s protective record counts 4096-byte blocks on a disk of them). The `0xEE` record names
//! no partition (observed: the kernel makes no device of it), and a hybrid MBR's other records are
//! listed in an anomaly, in the same block.

use std::collections::HashSet;
use std::io::{Read, Seek};

use super::{
    Anomaly, AnomalyKind, Disk, DiskId, Entry, Listed, LocateError, MAX_ENTRIES, Partition, Role,
    Scheme, Table,
};
use crate::bytes::get_u32;

/// The bytes of an MBR or an EBR, which opens its block whatever the block's size, and the block
/// an MBR counts in where none is named (observed: macOS's own tools write an MBR on a device of
/// 4096 bytes a block into the first 512 bytes of block 0, its records counting in 4096-byte
/// blocks).
pub(crate) const SECTOR: u32 = 512;

/// Where the 32-bit disk signature is.
const DISK_SIGNATURE: usize = 440;

/// Where the first of the four records is, and how long each is.
const RECORDS: usize = 446;
const RECORD_BYTES: usize = 16;

/// The two bytes sector 0 and every EBR end in, at 510.
const BOOT_SIGNATURE: [u8; 2] = [0x55, 0xAA];

/// The boot indicator of a bootable record. The other value a record holds is zero.
const BOOTABLE: u8 = 0x80;

/// The type of the record that marks a GPT.
const PROTECTIVE: u8 = 0xEE;

/// The types of an extended partition.
const EXTENDED: [u8; 3] = [0x05, 0x0F, 0x85];

/// One record of sector 0 or an EBR.
#[derive(Clone, Copy)]
struct Record {
    boot: u8,
    system_id: u8,
    start: u32,
    sectors: u32,
}

impl Record {
    /// The record in `slot`, from 0, of `sector`.
    fn read(sector: &[u8], slot: usize) -> Record {
        let at = RECORDS + RECORD_BYTES * slot;
        Record {
            boot: sector[at],
            system_id: sector[at + 4],
            start: get_u32(sector, at + 8),
            sectors: get_u32(sector, at + 12),
        }
    }

    fn in_use(self) -> bool {
        self.system_id != 0 && self.sectors != 0
    }

    fn is_extended(self) -> bool {
        EXTENDED.contains(&self.system_id)
    }

    fn entry(self, role: Role) -> Entry {
        Entry::Mbr {
            system_id: self.system_id,
            bootable: self.boot == BOOTABLE,
            role,
        }
    }
}

/// Whether `sector` ends in the boot signature.
fn signed(sector: &[u8]) -> bool {
    sector.get(510..512) == Some(&BOOT_SIGNATURE[..])
}

/// Sector 0, read as an MBR.
pub(crate) struct Sector {
    signature: u32,
    records: [Record; 4],
}

impl Sector {
    /// `sector` as an MBR, or `None` where it is none, as the module documentation sets out.
    pub(crate) fn parse(sector: &[u8]) -> Option<Sector> {
        if sector.len() < SECTOR as usize || !signed(sector) {
            return None;
        }
        let parsed = Sector {
            signature: get_u32(sector, DISK_SIGNATURE),
            records: std::array::from_fn(|slot| Record::read(sector, slot)),
        };
        let mut used = parsed.used().peekable();
        let ok = used.peek().is_some()
            && used.all(|(_, r)| r.start != 0 && matches!(r.boot, 0 | BOOTABLE));
        drop(used);
        ok.then_some(parsed)
    }

    /// Whether a record in use marks a GPT.
    pub(crate) fn is_protective(&self) -> bool {
        self.used().any(|(_, r)| r.system_id == PROTECTIVE)
    }

    /// Each record in use, with its slot's number from 1.
    fn used(&self) -> impl Iterator<Item = (u32, Record)> + '_ {
        (1..).zip(self.records).filter(|(_, r)| r.in_use())
    }
}

/// Where the record numbered `number` in sector 0 is, in bytes from the source's start.
fn record_at<R>(disk: &Disk<R>, number: u32) -> u64 {
    let within = RECORDS + RECORD_BYTES * (number as usize - 1);
    disk.base.saturating_add(within as u64)
}

/// The table `sector` heads, counting in `block`-byte blocks, its extended partition's chain
/// read.
///
/// # Errors
///
/// [`LocateError::Io`] where the source fails, and [`LocateError::LimitExceeded`] where the
/// chain holds more than [`MAX_ENTRIES`] EBRs.
pub(crate) fn table<R: Read + Seek>(
    disk: &mut Disk<R>,
    sector: &Sector,
    block: u32,
) -> Result<Table, LocateError> {
    read_table(disk, sector, block, MAX_ENTRIES)
}

/// [`table`], reading at most `cap` EBRs.
fn read_table<R: Read + Seek>(
    disk: &mut Disk<R>,
    sector: &Sector,
    block: u32,
    cap: u32,
) -> Result<Table, LocateError> {
    let mut anomalies = Vec::new();
    let mut primaries = Vec::new();
    let mut extended: Vec<(u32, Record)> = Vec::new();
    for (number, record) in sector.used() {
        let entry_at = record_at(disk, number);
        let start = u64::from(record.start);
        let Some((offset, len)) = super::region(disk, start, u64::from(record.sectors), block)
        else {
            anomalies.push(Anomaly::new(
                AnomalyKind::OutOfRange,
                entry_at,
                format!("record {number}, from sector {start}, leaves the 64-bit range and is not listed"),
            ));
            continue;
        };
        let role = if record.is_extended() {
            if let Some(&(first, _)) = extended.first() {
                anomalies.push(Anomaly::new(
                    AnomalyKind::SecondExtended,
                    entry_at,
                    format!(
                        "record {number} is an extended partition beside record {first}, and \
                         its chain is read after the one before it"
                    ),
                ));
            }
            extended.push((number, record));
            Role::Extended
        } else {
            Role::Primary
        };
        primaries.push(Listed {
            partition: Partition {
                number,
                offset,
                len,
                entry: record.entry(role),
            },
            entry_at,
        });
    }
    let mut chains = Chains {
        number: 5,
        read: HashSet::new(),
        reads: 0,
        cap,
    };
    let mut logicals = Vec::new();
    for (number, record) in extended {
        logicals.extend(chain(
            disk,
            number,
            record,
            block,
            &mut chains,
            &mut anomalies,
        )?);
    }
    super::overlaps(&primaries, &mut anomalies);
    super::overlaps(&logicals, &mut anomalies);
    let mut listed = primaries;
    listed.extend(logicals);
    let partitions = super::clipped(disk, listed, &mut anomalies);
    Ok(Table {
        scheme: Scheme::Mbr,
        block_size: block,
        disk: DiskId::Mbr(sector.signature),
        partitions,
        anomalies,
    })
}

/// What one MBR's chains share as each is read in turn: the number the next logical partition
/// takes, the EBRs read, and the bound on how many are.
struct Chains {
    number: u32,
    read: HashSet<u64>,
    reads: u32,
    cap: u32,
}

/// The logical partitions the chain of the extended partition `record`, numbered `slot`,
/// holds, counting in `block`-byte blocks, read after the chains `chains` has read.
fn chain<R: Read + Seek>(
    disk: &mut Disk<R>,
    slot: u32,
    record: Record,
    block: u32,
    chains: &mut Chains,
    anomalies: &mut Vec<Anomaly>,
) -> Result<Vec<Listed>, LocateError> {
    let first = u64::from(record.start);
    // One past the extended partition's last sector. Two 32-bit numbers, so no wrap.
    let end = first + u64::from(record.sectors);
    let mut logicals = Vec::new();
    let mut ebr = first;
    loop {
        let ebr_at = disk.at(ebr, block).unwrap_or(u64::MAX);
        let stop = |detail: String| {
            Anomaly::new(
                AnomalyKind::Chain,
                ebr_at,
                format!("{detail}, and the chain stops there"),
            )
        };
        if !chains.read.insert(ebr) {
            anomalies.push(stop(format!(
                "a link names the EBR at sector {ebr}, which has been read"
            )));
            break;
        }
        chains.reads += 1;
        if chains.reads > chains.cap {
            return Err(LocateError::LimitExceeded {
                scheme: Scheme::Mbr,
                detail: format!(
                    "the chains hold more than {} EBRs, the last read in the extended partition \
                     in slot {slot}",
                    chains.cap
                ),
            });
        }
        let bytes = match crate::io::offset_of(0, ebr, u64::from(block)) {
            Some(at) => disk.read(at, SECTOR as usize)?,
            None => None,
        };
        let Some(bytes) = bytes else {
            anomalies.push(stop(format!(
                "the EBR at sector {ebr} lies past the source's end"
            )));
            break;
        };
        if !signed(&bytes) {
            anomalies.push(stop(format!(
                "the EBR at sector {ebr} does not end in 0x55 0xAA"
            )));
            break;
        }
        let logical = Record::read(&bytes, 0);
        let link = Record::read(&bytes, 1);
        if logical.in_use() {
            let number = chains.number;
            let entry_at = ebr_at.saturating_add(RECORDS as u64);
            let start = ebr + u64::from(logical.start);
            let sectors = u64::from(logical.sectors);
            match super::region(disk, start, sectors, block) {
                Some((offset, len)) => {
                    if logical.start == 0 || start + sectors > end {
                        anomalies.push(Anomaly::new(
                            AnomalyKind::OutOfRange,
                            entry_at,
                            format!(
                                "logical partition {number}, {sectors} sectors from sector \
                                 {start}, lies outside its extended partition, sectors {first} \
                                 to {}",
                                end - 1
                            ),
                        ));
                    }
                    logicals.push(Listed {
                        partition: Partition {
                            number,
                            offset,
                            len,
                            entry: logical.entry(Role::Logical),
                        },
                        entry_at,
                    });
                }
                None => anomalies.push(Anomaly::new(
                    AnomalyKind::OutOfRange,
                    entry_at,
                    format!(
                        "logical partition {number}, from sector {start}, leaves the 64-bit \
                         range and is not listed"
                    ),
                )),
            }
            chains.number += 1;
        }
        if !link.in_use() {
            break;
        }
        let next = first + u64::from(link.start);
        if next >= end {
            anomalies.push(stop(format!(
                "the EBR at sector {ebr} links to sector {next}, outside its extended \
                 partition, sectors {first} to {}",
                end - 1
            )));
            break;
        }
        ebr = next;
    }
    Ok(logicals)
}

/// `table`, a GPT, read with `sector` as the MBR in front of it: what is irregular about the
/// protective record, and a hybrid's other records.
pub(crate) fn stand_in_front<R>(sector: &Sector, mut table: Table, disk: &Disk<R>) -> Table {
    let block = table.block_size;
    let expected = u32::try_from(disk.blocks(block).saturating_sub(1)).unwrap_or(u32::MAX);
    let mut met = Vec::new();
    let mut others = Vec::new();
    let mut protective = 0;
    for (number, record) in sector.used() {
        if record.system_id == PROTECTIVE {
            protective += 1;
            if record.start != 1 || record.sectors != expected {
                met.push(Anomaly::new(
                    AnomalyKind::ProtectiveMbr,
                    record_at(disk, number),
                    format!(
                        "the 0xEE record in slot {number} covers {} blocks from LBA {}, where a \
                         protective MBR's covers {expected} from LBA 1",
                        record.sectors, record.start
                    ),
                ));
            }
            continue;
        }
        let role = if record.is_extended() {
            Role::Extended
        } else {
            Role::Primary
        };
        let start = u64::from(record.start);
        if let Some((offset, len)) = super::region(disk, start, u64::from(record.sectors), block) {
            others.push(Partition {
                number,
                offset,
                len,
                entry: record.entry(role),
            });
        }
    }
    if protective > 1 {
        met.push(Anomaly::new(
            AnomalyKind::ProtectiveMbr,
            disk.base,
            format!("sector 0 holds {protective} 0xEE records, where a protective MBR holds one"),
        ));
    }
    if !others.is_empty() {
        let mut hybrid = Anomaly::new(
            AnomalyKind::HybridMbr,
            disk.base,
            format!(
                "the MBR in front of the GPT is a hybrid: beside its 0xEE record it holds {} \
                 naming partitions of their own, in the GPT's {block}-byte blocks",
                match others.len() {
                    1 => "a record".to_string(),
                    n => format!("{n} records"),
                }
            ),
        );
        hybrid.partitions = others;
        met.push(hybrid);
    }
    table.anomalies.splice(0..0, met);
    table
}

#[cfg(test)]
mod tests {
    use std::io::Cursor;

    use super::*;
    use crate::DetectOptions;
    use crate::finding::Severity;
    use crate::partition::tests::{kinds, mbr_disk, put_record};
    use crate::partition::{LogicalBlock, locate, locate_with};

    /// Write an EBR at `sector` of `disk` holding the logical partition `logical` and the link
    /// `link`, each `(type, start, sectors)` as the EBR records it.
    fn ebr(disk: &mut [u8], sector: u32, logical: (u8, u32, u32), link: (u8, u32, u32)) {
        ebr_in(disk, 512, sector, logical, link);
    }

    /// [`ebr`] at block `at` of `block` bytes, which opens with it.
    fn ebr_in(
        disk: &mut [u8],
        block: usize,
        at: u32,
        logical: (u8, u32, u32),
        link: (u8, u32, u32),
    ) {
        let at = at as usize * block;
        let ebr = &mut disk[at..at + 512];
        put_record(ebr, 1, 0, logical.0, logical.1, logical.2);
        put_record(ebr, 2, 0, link.0, link.1, link.2);
        ebr[510..512].copy_from_slice(&BOOT_SIGNATURE);
    }

    /// The chain the pinned `sfdisk` writes for three logical partitions (observed): an extended
    /// partition in `slot` from sector 18432 to the disk's end, EBRs at 18432, 36864 and 55296,
    /// each logical 2048 sectors past its EBR, and each link counted from 18432.
    fn chained(kind: u8, slot: usize) -> Vec<u8> {
        let mut disk = mbr_disk(
            64 << 20,
            &[(1, 0x83, 2048, 16384), (slot, kind, 18432, 112_640)],
        );
        ebr(&mut disk, 18432, (0x83, 2048, 16384), (0x05, 18432, 18432));
        ebr(&mut disk, 36864, (0x83, 2048, 16384), (0x05, 36864, 18432));
        ebr(&mut disk, 55296, (0x83, 2048, 16384), (0, 0, 0));
        disk
    }

    #[test]
    fn a_named_block_counts_every_record_ebr_and_link_in_it() {
        // An MBR laid out in 4096-byte blocks, as macOS's tools write one on such a device
        // (observed): a primary partition, and an extended one whose chain holds two logical
        // partitions, each EBR opening its block.
        let mut disk = mbr_disk(96 * 4096, &[(1, 0x0B, 8, 16), (2, 0x05, 32, 64)]);
        ebr_in(&mut disk, 4096, 32, (0xAF, 2, 10), (0x05, 20, 20));
        ebr_in(&mut disk, 4096, 52, (0x0B, 2, 5), (0, 0, 0));
        let named = DetectOptions::new().block_size(LogicalBlock::B4096);
        let table = locate_with(Cursor::new(&disk), &named).expect("an MBR");
        assert_eq!(table.block_size, 4096);
        let regions: Vec<(u32, u64, u64)> = table
            .partitions
            .iter()
            .map(|p| (p.number, p.offset / 4096, p.len / 4096))
            .collect();
        assert_eq!(regions, [(1, 8, 16), (2, 32, 64), (5, 34, 10), (6, 54, 5)]);
        assert!(table.anomalies.is_empty(), "{:?}", table.anomalies);

        // Unnamed, the records count in 512-byte sectors, and the first EBR is not where they
        // put it.
        let table = locate(Cursor::new(&disk)).expect("an MBR");
        assert_eq!(table.block_size, 512);
        assert_eq!(starts(&table)[..2], [(1, 8), (2, 32)]);
        assert_eq!(kinds(&table), [AnomalyKind::Chain]);
    }

    /// Each partition's number and its first sector.
    fn starts(table: &Table) -> Vec<(u32, u64)> {
        table
            .partitions
            .iter()
            .map(|p| (p.number, p.offset / 512))
            .collect()
    }

    #[test]
    fn a_chain_reads_as_the_kernel_numbers_it_whatever_the_extended_type() {
        // The three types written out, rather than read from the reader's own list.
        for kind in [0x05, 0x0F, 0x85] {
            let table = locate(Cursor::new(chained(kind, 2))).expect("an MBR");
            assert_eq!(table.scheme, Scheme::Mbr);
            assert_eq!(table.disk, DiskId::Mbr(0x5054_A0EE));
            assert_eq!(
                starts(&table),
                [(1, 2048), (2, 18432), (5, 20480), (6, 38912), (7, 57344)],
                "{kind:#04x}"
            );
            assert!(table.anomalies.is_empty(), "{:?}", table.anomalies);
            let roles: Vec<_> = table
                .partitions
                .iter()
                .map(|p| match p.entry {
                    Entry::Mbr { role, .. } => role,
                    _ => panic!("an MBR entry"),
                })
                .collect();
            assert_eq!(
                roles,
                [
                    Role::Primary,
                    Role::Extended,
                    Role::Logical,
                    Role::Logical,
                    Role::Logical
                ]
            );
            // The extended record's region is its whole extent.
            assert_eq!(table.partitions[1].len, 112_640 * 512);
        }
    }

    #[test]
    fn logical_partitions_are_numbered_from_5_under_an_extended_record_in_slot_4() {
        let table = locate(Cursor::new(chained(0x05, 4))).expect("an MBR");
        assert_eq!(
            starts(&table),
            [(1, 2048), (4, 18432), (5, 20480), (6, 38912), (7, 57344)]
        );
    }

    #[test]
    fn a_primary_is_numbered_by_its_slot() {
        let mut disk = mbr_disk(4 << 20, &[(1, 0x83, 2048, 2048), (4, 0x0C, 6144, 2048)]);
        disk[446 + 48] = BOOTABLE;
        let table = locate(Cursor::new(&disk)).expect("an MBR");
        assert_eq!(starts(&table), [(1, 2048), (4, 6144)]);
        assert!(matches!(
            table.partitions[1].entry,
            Entry::Mbr {
                system_id: 0x0C,
                bootable: true,
                role: Role::Primary,
                ..
            }
        ));
    }

    #[test]
    fn an_empty_extended_partition_holds_no_logical_one() {
        // What the pinned `sfdisk` writes into an extended partition with nothing in it: an EBR
        // whose records are all unused (observed).
        let mut disk = mbr_disk(32 << 20, &[(1, 0x83, 2048, 16384), (2, 0x05, 18432, 40960)]);
        ebr(&mut disk, 18432, (0, 0, 0), (0, 0, 0));
        let table = locate(Cursor::new(&disk)).expect("an MBR");
        assert_eq!(starts(&table), [(1, 2048), (2, 18432)]);
        assert!(table.anomalies.is_empty(), "{:?}", table.anomalies);
    }

    #[test]
    fn a_sector_that_is_no_mbr_is_no_table() {
        let unsigned = {
            let mut d = mbr_disk(1 << 20, &[(1, 0x83, 2048, 16)]);
            d[510] = 0;
            d
        };
        let empty = mbr_disk(1 << 20, &[]);
        let at_zero = mbr_disk(1 << 20, &[(1, 0x83, 0, 16)]);
        let boot_byte = {
            let mut d = mbr_disk(1 << 20, &[(1, 0x83, 2048, 16)]);
            d[446] = 0x6F;
            d
        };
        for disk in [unsigned, empty, at_zero, boot_byte] {
            assert_eq!(locate(Cursor::new(&disk)), Err(LocateError::NoTable));
        }
        // A boot sector whose code fills the record area is no table either, where its bytes
        // name a record that begins at sector 0 or carries a boot indicator a record does not.
        let mut code = vec![0u8; 1 << 20];
        for (i, b) in code[..510].iter_mut().enumerate() {
            *b = (i * 7) as u8;
        }
        code[510..512].copy_from_slice(&BOOT_SIGNATURE);
        assert_eq!(locate(Cursor::new(&code)), Err(LocateError::NoTable));
    }

    #[test]
    fn a_chain_that_links_back_stops_with_an_anomaly() {
        let mut disk = chained(0x05, 2);
        // The second EBR links to the first.
        ebr(&mut disk, 36864, (0x83, 2048, 16384), (0x05, 0, 18432));
        let table = locate(Cursor::new(&disk)).expect("an MBR");
        assert_eq!(
            starts(&table),
            [(1, 2048), (2, 18432), (5, 20480), (6, 38912)]
        );
        assert_eq!(kinds(&table), [AnomalyKind::Chain]);
        assert_eq!(table.anomalies[0].severity, Severity::Structural);
        assert_eq!(table.anomalies[0].offset, 18432 * 512);
    }

    #[test]
    fn a_chain_that_leaves_its_extended_partition_or_meets_an_unsigned_ebr_stops() {
        let mut leaves = chained(0x05, 2);
        ebr(
            &mut leaves,
            36864,
            (0x83, 2048, 16384),
            (0x05, 112_640, 18432),
        );
        let mut unsigned = chained(0x05, 2);
        unsigned[55296 * 512 + 510] = 0;
        for (disk, detail) in [
            (
                leaves,
                "links to sector 131072, outside its extended partition",
            ),
            (
                unsigned,
                "the EBR at sector 55296 does not end in 0x55 0xAA",
            ),
        ] {
            let table = locate(Cursor::new(&disk)).expect("an MBR");
            assert_eq!(
                starts(&table),
                [(1, 2048), (2, 18432), (5, 20480), (6, 38912)]
            );
            assert_eq!(kinds(&table), [AnomalyKind::Chain]);
            assert!(
                table.anomalies[0].detail.contains(detail),
                "{}",
                table.anomalies[0].detail
            );
        }
    }

    #[test]
    fn a_logical_partition_outside_its_extended_partition_is_out_of_range() {
        let mut disk = chained(0x05, 2);
        // The last logical partition runs a sector past the extended partition's end.
        ebr(&mut disk, 55296, (0x83, 2048, 73729), (0, 0, 0));
        let table = locate(Cursor::new(&disk)).expect("an MBR");
        assert_eq!(
            kinds(&table),
            [AnomalyKind::OutOfRange, AnomalyKind::PastEnd]
        );
        assert_eq!(table.anomalies[0].offset, 55296 * 512 + 446);
        assert_eq!(table.partitions[4].len, (131_072 - 57344) * 512);
    }

    #[test]
    fn an_extended_partition_past_the_sources_end_has_no_chain_to_read() {
        let disk = mbr_disk(4 << 20, &[(1, 0x83, 2048, 2048), (2, 0x05, 16384, 2048)]);
        let table = locate(Cursor::new(&disk)).expect("an MBR");
        assert_eq!(starts(&table), [(1, 2048), (2, 16384)]);
        assert_eq!(kinds(&table), [AnomalyKind::Chain, AnomalyKind::PastEnd]);
        assert_eq!(table.partitions[1].len, 0);
    }

    /// Two extended partitions, in slots 2 and 3, each with a chain of one logical partition 2048
    /// sectors past its EBR: the disk the kernel was seen read both chains of.
    fn two_extended() -> Vec<u8> {
        let mut disk = mbr_disk(
            64 << 20,
            &[
                (1, 0x83, 2048, 16384),
                (2, 0x05, 18432, 36864),
                (3, 0x05, 55296, 36864),
            ],
        );
        ebr(&mut disk, 18432, (0x83, 2048, 16384), (0, 0, 0));
        ebr(&mut disk, 55296, (0x83, 2048, 16384), (0, 0, 0));
        disk
    }

    #[test]
    fn every_extended_records_chain_is_read_and_numbered_on_from_the_last() {
        let table = locate(Cursor::new(two_extended())).expect("an MBR");
        // The kernel's reading of the same disk: the second chain's logical partition is 6.
        assert_eq!(
            starts(&table),
            [(1, 2048), (2, 18432), (3, 55296), (5, 20480), (6, 57344)]
        );
        assert_eq!(kinds(&table), [AnomalyKind::SecondExtended]);
        assert_eq!(table.anomalies[0].severity, Severity::Conformance);
        assert_eq!(table.anomalies[0].offset, 446 + 32);
        // One bound serves both chains: two EBRs are read in all.
        let disk = two_extended();
        let sector = Sector::parse(&disk[..512]).expect("an MBR");
        let mut region =
            Disk::open(Cursor::new(&disk), &crate::DetectOptions::new()).expect("open");
        assert!(read_table(&mut region, &sector, SECTOR, 2).is_ok());
        let Err(LocateError::LimitExceeded { detail, .. }) =
            read_table(&mut region, &sector, SECTOR, 1)
        else {
            panic!("a limit")
        };
        assert_eq!(
            detail,
            "the chains hold more than 1 EBRs, the last read in the extended partition in slot 3"
        );
    }

    #[test]
    fn a_chain_that_names_an_ebr_another_chain_read_stops_there() {
        // A second extended record over the first's sectors: its chain's first EBR is the first
        // chain's, so its logical partition is not listed again under another number.
        let mut disk = mbr_disk(
            64 << 20,
            &[
                (1, 0x83, 2048, 16384),
                (2, 0x05, 18432, 36864),
                (3, 0x05, 18432, 36864),
            ],
        );
        ebr(&mut disk, 18432, (0x83, 2048, 16384), (0, 0, 0));
        let table = locate(Cursor::new(&disk)).expect("an MBR");
        assert_eq!(
            starts(&table),
            [(1, 2048), (2, 18432), (3, 18432), (5, 20480)]
        );
        assert!(
            kinds(&table).contains(&AnomalyKind::Chain),
            "{:?}",
            table.anomalies
        );
    }

    #[test]
    fn a_chain_past_its_bound_is_a_limit() {
        let disk = chained(0x05, 2);
        let sector = Sector::parse(&disk[..512]).expect("an MBR");
        let mut region =
            Disk::open(Cursor::new(&disk), &crate::DetectOptions::new()).expect("open");
        assert!(read_table(&mut region, &sector, SECTOR, 3).is_ok());
        let Err(LocateError::LimitExceeded { scheme, detail }) =
            read_table(&mut region, &sector, SECTOR, 2)
        else {
            panic!("a limit")
        };
        assert_eq!(scheme, Scheme::Mbr);
        assert_eq!(
            detail,
            "the chains hold more than 2 EBRs, the last read in the extended partition in slot 2"
        );
    }
}
