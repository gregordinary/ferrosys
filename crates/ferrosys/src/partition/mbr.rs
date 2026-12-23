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
//! - the one record in use, where there is one, does not begin at sector 0, which is the table's
//!   own;
//! - every record in use has the boot indicator `0x00` or `0x80`, the two values a record holds
//!   (documented, Microsoft's "Partition Table Fields"). The kernel holds the other records to
//!   those values too, and reads no partition of a sector where one has another (observed).
//!
//! One record that begins at sector 0 names the region the sector heads, which is a volume whose
//! boot sector holds the record: the pinned `mkfs.exfat -P mbr` writes one so (observed). Beside
//! others it is a partition as they are, with an anomaly. A hybrid installer image holds one over
//! its ISO 9660 volume and another for the EFI system partition appended to it, and the kernel
//! makes a device of each (observed, with images the `xorriso` 1.5.6 release writes).
//!
//! A record of type zero that counts sectors is listed where the sector is an MBR, with an anomaly,
//! since the kernel and the pinned `sfdisk` number it (observed). It is not what makes the sector
//! one.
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
//! An EBR holding anything but a logical partition, then a link, is read as the kernel reads it
//! (observed, with a disk for each arrangement), with an anomaly:
//! - The link is the first record of an extended type that counts sectors, in whichever slot, and
//!   any after it is passed over.
//! - Every other record that counts sectors is a logical partition, in slot order, one of type zero
//!   among them.
//! - One in the third or the fourth slot is read only where it ends within both the extended
//!   partition and the sectors the link to its EBR counts. Outside either it takes no number. One
//!   in the first two slots is listed wherever it lies.
//!
//! The chain stops, with an anomaly, at an EBR with no signature, at one past the source's end, at
//! a link to an EBR it has read, and at the hundredth EBR in a row that lists no partition, where
//! the kernel stops (observed). A link that leaves the extended partition is followed, with an
//! anomaly, as the kernel follows it (observed). At a link back, the kernel lists the loop's
//! partitions again on each pass, until it has numbered 255 (observed), so the numbers up to the
//! link are its own. It makes no device of a partition past the 255th, and those are listed here
//! with the numbers that follow.
//!
//! Where sector 0 holds more than one extended record, each one's chain is read, in slot order,
//! and every record after the first is an anomaly. The kernel reads every chain so (observed),
//! and the pinned `sfdisk` refuses to write a second extended partition (observed). A chain that
//! links into another's reads its EBRs again, and its logical partitions take numbers of their own
//! there, as the kernel's do (observed). One bound on how many EBRs are read serves every chain.
//! After a chain that links back into a loop listing a partition, the chains that follow are not
//! read, with an anomaly: the kernel gives their partitions no number (observed). A loop that lists
//! none is a hundred such EBRs to the kernel, and the chains after it are read (observed).
//!
//! # What an unused record holds
//!
//! The kernel makes no device of a record that counts no sectors (observed), and it is listed as no
//! partition. Where any of its 16 bytes is not zero it is an anomaly, in sector 0 and in every EBR
//! read, naming where the record still begins. Its count is gone, so the region it names has a
//! length of zero. In an EBR, what the start counts from is told by the record's type, or by its
//! slot where the type is gone as well: the second is a link's.
//!
//! # In front of a GPT
//!
//! A record of type `0xEE` marks a GPT (UEFI 2.10, section 5.2.2). A protective MBR holds one, from
//! LBA 1 for the disk's blocks less one, or `0xFFFF_FFFF` past 32 bits, and its other three records
//! are zero (section 5.2.3, documented). It counts in the GPT's block (observed: the pinned
//! `sfdisk`'s protective record counts 4096-byte blocks on a disk of them). The `0xEE` record names
//! no partition (observed: the kernel makes no device of it), and a hybrid MBR's other records are
//! listed in an anomaly, in the same block. An unused record that is not zero is one as well, and
//! there it is one of type zero that counts sectors too.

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

/// The number the first logical partition takes.
const FIRST_LOGICAL: u32 = 5;

/// How many EBRs in a row may list no partition before a chain stops.
const EMPTY_EBRS: u32 = 100;

/// The types of an extended partition.
const EXTENDED: [u8; 3] = [0x05, 0x0F, 0x85];

/// One record of sector 0 or an EBR.
#[derive(Clone, Copy)]
struct Record {
    boot: u8,
    system_id: u8,
    start: u32,
    sectors: u32,
    /// Whether either CHS field holds anything. Neither is read for a place.
    chs: bool,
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
            chs: [1, 2, 3, 5, 6, 7].iter().any(|&i| sector[at + i] != 0),
        }
    }

    /// What the record holds, in words, or `None` where its 16 bytes are zero.
    fn held(self) -> Option<String> {
        let mut held = Vec::new();
        if self.boot != 0 {
            held.push(format!("the boot indicator {:#04x}", self.boot));
        }
        if self.system_id != 0 {
            held.push(format!("the type {:#04x}", self.system_id));
        }
        if self.chs {
            held.push("a CHS address".to_string());
        }
        if self.start != 0 {
            held.push(format!("the start {}", self.start));
        }
        if self.sectors != 0 {
            held.push(format!("a count of {} sectors", self.sectors));
        }
        (!held.is_empty()).then(|| held.join(", "))
    }

    fn in_use(self) -> bool {
        self.system_id != 0 && self.sectors != 0
    }

    /// Whether the record names a region, whatever its type.
    fn is_sized(self) -> bool {
        self.sectors != 0
    }

    fn is_extended(self) -> bool {
        EXTENDED.contains(&self.system_id)
    }

    /// The part the record plays in sector 0.
    fn role(self) -> Role {
        if self.is_extended() {
            Role::Extended
        } else {
            Role::Primary
        }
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
        let used: Vec<Record> = parsed.used().map(|(_, record)| record).collect();
        let heads_a_volume = matches!(used[..], [only] if only.start == 0);
        let ok = !used.is_empty()
            && !heads_a_volume
            && used.iter().all(|r| matches!(r.boot, 0 | BOOTABLE));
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
/// chains hold more than [`MAX_ENTRIES`] EBRs or logical partitions.
pub(crate) fn table<R: Read + Seek>(
    disk: &mut Disk<R>,
    sector: &Sector,
    block: u32,
) -> Result<Table, LocateError> {
    read_table(disk, sector, block, MAX_ENTRIES)
}

/// [`table`], reading at most `cap` EBRs and `cap` logical partitions.
fn read_table<R: Read + Seek>(
    disk: &mut Disk<R>,
    sector: &Sector,
    block: u32,
    cap: u32,
) -> Result<Table, LocateError> {
    let mut anomalies = Vec::new();
    let mut primaries = Vec::new();
    let mut extended: Vec<(u32, Record)> = Vec::new();
    for (number, record) in (1..).zip(sector.records) {
        let entry_at = record_at(disk, number);
        let start = u64::from(record.start);
        if !record.is_sized() {
            let place = Place {
                number,
                role: record.role(),
                from: 0,
                entry_at,
            };
            let why = format!("record {number} counts no sectors");
            anomalies.extend(residual(disk, block, record, &place, &why));
            continue;
        }
        if record.system_id == 0 {
            anomalies.push(untyped(entry_at, format_args!("record {number}")));
        }
        if start == 0 {
            anomalies.push(Anomaly::new(
                AnomalyKind::OverTable,
                entry_at,
                format!("record {number} begins at sector 0, which holds the table"),
            ));
        }
        let Some((offset, len)) = super::region(disk, start, u64::from(record.sectors), block)
        else {
            anomalies.push(Anomaly::new(
                AnomalyKind::OutOfRange,
                entry_at,
                format!("record {number}, from sector {start}, leaves the 64-bit range and is not listed"),
            ));
            continue;
        };
        if record.is_extended() {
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
        }
        primaries.push(Listed {
            partition: Partition {
                number,
                offset,
                len,
                entry: record.entry(record.role()),
            },
            entry_at,
        });
    }
    let mut chains = Chains {
        number: FIRST_LOGICAL,
        reads: 0,
        looped: None,
        cap,
    };
    let mut logicals = Vec::new();
    for (number, record) in extended {
        if let Some(looped) = chains.looped {
            anomalies.push(Anomaly::new(
                AnomalyKind::Chain,
                record_at(disk, number),
                format!(
                    "the chain of the extended partition in slot {number} is not read, since the \
                     one in slot {looped} links back into itself"
                ),
            ));
            continue;
        }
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

/// Where an unused record is, and what its fields are read against.
struct Place {
    /// Its slot in its own sector, from 1.
    number: u32,
    role: Role,
    /// The block its start counts from.
    from: u64,
    /// Where it is, in bytes from the source's start.
    entry_at: u64,
}

/// The anomaly an unused record at `place` is, where any of it is not zero: `why` says which record
/// it is and what makes it unused.
fn residual<R>(
    disk: &Disk<R>,
    block: u32,
    record: Record,
    place: &Place,
    why: &str,
) -> Option<Anomaly> {
    let mut anomaly = Anomaly::new(
        AnomalyKind::ResidualEntry,
        place.entry_at,
        format!(
            "{why}, which marks it unused, and still holds {}",
            record.held()?
        ),
    );
    // A start of zero is the sector the record is in, or none, and either way no place of its own.
    let start = place.from + u64::from(record.start);
    let region = super::region(disk, start, u64::from(record.sectors), block);
    if let (Some((offset, len)), true) = (region, record.start != 0) {
        let named = Listed {
            partition: Partition {
                number: place.number,
                offset,
                len,
                entry: record.entry(place.role),
            },
            entry_at: place.entry_at,
        };
        anomaly.partitions = super::clipped(disk, vec![named], &mut Vec::new());
    }
    Some(anomaly)
}

/// A record of type zero that counts sectors, `named` as a message names it.
fn untyped(entry_at: u64, named: std::fmt::Arguments<'_>) -> Anomaly {
    Anomaly::new(
        AnomalyKind::Untyped,
        entry_at,
        format!("{named} counts sectors and is of type 0x00, which marks a record unused"),
    )
}

/// What one MBR's chains share as each is read in turn: the number the next logical partition
/// takes, how many EBRs have been read, the slot of the extended partition whose chain links back
/// into a loop that lists a partition, and the bound on the EBRs and the logical partitions.
struct Chains {
    number: u32,
    reads: u32,
    looped: Option<u32>,
    cap: u32,
}

impl Chains {
    /// The limit reached at more than `cap` of `what`, in the extended partition in `slot`.
    fn past(&self, what: &str, slot: u32) -> LocateError {
        LocateError::LimitExceeded {
            scheme: Scheme::Mbr,
            detail: format!(
                "the chains hold more than {} {what}, the last read in the extended partition in \
                 slot {slot}",
                self.cap
            ),
        }
    }
}

/// An EBR's four records, read as the module documentation sets out.
struct Ebr {
    records: [Record; 4],
    /// The slot, from 0, of the record that links to the next EBR.
    link: Option<usize>,
}

impl Ebr {
    fn read(sector: &[u8]) -> Ebr {
        let records: [Record; 4] = std::array::from_fn(|slot| Record::read(sector, slot));
        Ebr {
            records,
            link: records.iter().position(|r| r.is_sized() && r.is_extended()),
        }
    }

    /// Whether each record is where the format puts it: a logical partition in the first, a link in
    /// the second, and nothing in the other two. Either of the first two may be unused.
    fn is_regular(&self) -> bool {
        let [logical, link, third, fourth] = self.records;
        !(logical.is_sized() && logical.is_extended())
            && (!link.is_sized() || link.is_extended())
            && !third.is_sized()
            && !fourth.is_sized()
    }

    /// The records that are logical partitions, each with its slot from 0 and whether it is
    /// listed, where this is the EBR at sector `ebr` of an extended partition ending at `end`, and
    /// the record naming it counts `extent` sectors.
    fn logicals(
        &self,
        ebr: u64,
        extent: u64,
        end: u64,
    ) -> impl Iterator<Item = (usize, Record, bool)> {
        let records = self.records.into_iter().enumerate();
        records
            .filter(|(_, record)| record.is_sized() && !record.is_extended())
            .map(move |(at, record)| {
                let past = u64::from(record.start) + u64::from(record.sectors);
                (at, record, at < 2 || (ebr + past <= end && past <= extent))
            })
    }

    /// Each record in slot order, in words.
    fn words(&self) -> String {
        let words = self.records.map(|r| match (r.is_sized(), r.is_extended()) {
            (false, _) => "nothing",
            (true, true) => "a link",
            (true, false) => "a partition",
        });
        words.join(", ")
    }
}

/// The logical partitions the chain of the extended partition `record`, numbered `slot`,
/// holds, counting in `block`-byte blocks, numbered on from the chains `chains` has read.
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
    let room = format!(
        "its extended partition, sectors {first} to {}",
        end.saturating_sub(1)
    );
    let mut logicals = Vec::new();
    let mut read = HashSet::new();
    let mut ebr = first;
    // The sectors the record naming this EBR counts, from the EBR.
    let mut extent = u64::from(record.sectors);
    // How many EBRs in a row, this one's before it, list no partition.
    let mut empty = 0;
    // Whether the chain has linked back, and is followed to see whether the loop lists one.
    let mut again = false;
    loop {
        let ebr_at = disk.at(ebr, block).unwrap_or(u64::MAX);
        let stop = |detail: String| {
            Anomaly::new(
                AnomalyKind::Chain,
                ebr_at,
                format!("{detail}, and the chain stops there"),
            )
        };
        if !again && !read.insert(ebr) {
            anomalies.push(stop(format!(
                "a link names the EBR at sector {ebr}, which has been read"
            )));
            again = true;
        }
        chains.reads += u32::from(!again);
        if chains.reads > chains.cap {
            return Err(chains.past("EBRs", slot));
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
        let held = Ebr::read(&bytes);
        let lists = held.logicals(ebr, extent, end).any(|(_, _, listed)| listed);
        if again && lists {
            chains.looped = Some(slot);
            break;
        }
        if !again && !held.is_regular() {
            anomalies.push(Anomaly::new(
                AnomalyKind::ChainLayout,
                ebr_at,
                format!(
                    "the EBR at sector {ebr} holds, in slot order, {}, where one holds a partition, \
                     a link, nothing, nothing",
                    held.words()
                ),
            ));
        }
        for (at, logical, listed) in held.logicals(ebr, extent, end).filter(|_| !again) {
            let entry_at = ebr_at.saturating_add((RECORDS + RECORD_BYTES * at) as u64);
            let within = u64::from(logical.start);
            let start = ebr + within;
            let sectors = u64::from(logical.sectors);
            let outside = start + sectors > end;
            if !listed {
                anomalies.push(Anomaly::new(
                    AnomalyKind::OutOfRange,
                    entry_at,
                    format!(
                        "record {} of the EBR at sector {ebr}, {sectors} sectors from sector \
                         {start}, lies outside {}, and is not listed",
                        at + 1,
                        if outside {
                            room.clone()
                        } else {
                            format!("the {extent} sectors its EBR's link counts")
                        }
                    ),
                ));
                continue;
            }
            let number = chains.number;
            if number - FIRST_LOGICAL >= chains.cap {
                return Err(chains.past("logical partitions", slot));
            }
            chains.number += 1;
            if logical.system_id == 0 {
                anomalies.push(untyped(
                    entry_at,
                    format_args!("logical partition {number}"),
                ));
            }
            let Some((offset, len)) = super::region(disk, start, sectors, block) else {
                anomalies.push(Anomaly::new(
                    AnomalyKind::OutOfRange,
                    entry_at,
                    format!(
                        "logical partition {number}, from sector {start}, leaves the 64-bit \
                         range and is not listed"
                    ),
                ));
                continue;
            };
            if within == 0 || outside {
                anomalies.push(Anomaly::new(
                    AnomalyKind::OutOfRange,
                    entry_at,
                    format!(
                        "logical partition {number}, {sectors} sectors from sector {start}, lies \
                         {}",
                        if outside {
                            format!("outside {room}")
                        } else {
                            "over its own EBR".to_string()
                        }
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
        for (at, record) in held.records.into_iter().enumerate() {
            if again || record.is_sized() {
                continue;
            }
            let links = record.is_extended() || (record.system_id == 0 && at == 1);
            let place = Place {
                number: at as u32 + 1,
                role: Role::Logical,
                from: if links { first } else { ebr },
                entry_at: ebr_at.saturating_add((RECORDS + RECORD_BYTES * at) as u64),
            };
            let why = format!(
                "record {} of the EBR at sector {ebr} counts no sectors",
                at + 1
            );
            anomalies.extend(residual(disk, block, record, &place, &why));
        }
        let Some(link) = held.link else {
            break;
        };
        empty = if lists { 0 } else { empty + 1 };
        if empty == EMPTY_EBRS {
            if !again {
                anomalies.push(stop(format!(
                    "the EBR at sector {ebr} is the last of {EMPTY_EBRS} in a row that list no \
                     partition"
                )));
            }
            break;
        }
        let next = first + u64::from(held.records[link].start);
        if next >= end && !again {
            anomalies.push(Anomaly::new(
                AnomalyKind::OutOfRange,
                ebr_at.saturating_add((RECORDS + RECORD_BYTES * link) as u64),
                format!("the EBR at sector {ebr} links to sector {next}, outside {room}"),
            ));
        }
        ebr = next;
        extent = u64::from(held.records[link].sectors);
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
    for (number, record) in (1..).zip(sector.records) {
        if !record.in_use() {
            let place = Place {
                number,
                role: record.role(),
                from: 0,
                entry_at: record_at(disk, number),
            };
            let why = if record.is_sized() {
                "is of type 0x00"
            } else {
                "counts no sectors"
            };
            let why = format!("record {number}, in front of a GPT, {why}");
            met.extend(residual(disk, block, record, &place, &why));
            continue;
        }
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
        let start = u64::from(record.start);
        if let Some((offset, len)) = super::region(disk, start, u64::from(record.sectors), block) {
            others.push(Partition {
                number,
                offset,
                len,
                entry: record.entry(record.role()),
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
        let untyped = mbr_disk(1 << 20, &[(1, 0, 2048, 16)]);
        // A record for the whole region is the one a volume's own boot sector holds.
        let at_zero = mbr_disk(1 << 20, &[(1, 0x83, 0, 16)]);
        let boot_byte = {
            let mut d = mbr_disk(1 << 20, &[(1, 0x83, 2048, 16)]);
            d[446] = 0x6F;
            d
        };
        for disk in [unsigned, empty, untyped, at_zero, boot_byte] {
            assert_eq!(locate(Cursor::new(&disk)), Err(LocateError::NoTable));
        }
        // A boot sector whose code fills the record area is no table either, where its bytes
        // name a record that carries a boot indicator a record does not.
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
        for (disk, met, detail) in [
            // The link leads to the source's end too, where no EBR is.
            (
                leaves,
                &[AnomalyKind::OutOfRange, AnomalyKind::Chain][..],
                "links to sector 131072, outside its extended partition",
            ),
            (
                unsigned,
                &[AnomalyKind::Chain],
                "the EBR at sector 55296 does not end in 0x55 0xAA",
            ),
        ] {
            let table = locate(Cursor::new(&disk)).expect("an MBR");
            assert_eq!(
                starts(&table),
                [(1, 2048), (2, 18432), (5, 20480), (6, 38912)]
            );
            assert_eq!(kinds(&table), met);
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
    fn an_ebr_in_two_chains_is_read_in_each() {
        // A second extended record over the first's sectors: the kernel numbers its chain's
        // logical partition again (observed).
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
            [(1, 2048), (2, 18432), (3, 18432), (5, 20480), (6, 20480)]
        );
        assert_eq!(
            kinds(&table),
            [
                AnomalyKind::SecondExtended,
                AnomalyKind::Overlap,
                AnomalyKind::Overlap
            ]
        );
    }

    #[test]
    fn a_chain_after_a_loop_that_lists_no_partition_is_read() {
        // Each first chain here gives the kernel no partition on a pass of its loop, and it goes
        // on to the second chain's, numbered on (observed).
        let second = |disk: &mut [u8]| {
            ebr(disk, 55296, (0x83, 2048, 8000), (0, 0, 0));
        };
        let mut one = two_extended();
        ebr(&mut one, 18432, (0, 0, 0), (0x05, 0, 18432));
        second(&mut one);
        let mut two = two_extended();
        ebr(&mut two, 18432, (0, 0, 0), (0x05, 18432, 18432));
        ebr(&mut two, 36864, (0, 0, 0), (0x05, 0, 18432));
        second(&mut two);
        for disk in [&one, &two] {
            let table = locate(Cursor::new(disk)).expect("an MBR");
            assert_eq!(starts(&table)[3..], [(5, 57344)]);
            assert_eq!(
                kinds(&table),
                [AnomalyKind::SecondExtended, AnomalyKind::Chain]
            );
        }

        // One that lists a partition on the way into its loop, and none in it.
        let mut on_the_way = two_extended();
        ebr(
            &mut on_the_way,
            18432,
            (0x83, 2048, 8000),
            (0x05, 18432, 18432),
        );
        ebr(&mut on_the_way, 36864, (0, 0, 0), (0x05, 18432, 18432));
        second(&mut on_the_way);
        let table = locate(Cursor::new(&on_the_way)).expect("an MBR");
        assert_eq!(starts(&table)[3..], [(5, 20480), (6, 57344)]);
    }

    #[test]
    fn a_chain_stops_at_the_hundredth_ebr_in_a_row_that_lists_no_partition() {
        // The kernel lists the partition past 99 of them and not the one past 100, and one
        // listed between two runs of them starts the count again (observed).
        let chain = |runs: &[u32]| {
            let mut disk = two_extended();
            let mut at = 0;
            for (nth, &run) in runs.iter().enumerate() {
                for _ in 0..run {
                    ebr(&mut disk, 18432 + at, (0, 0, 0), (0x05, at + 8, 8));
                    at += 8;
                }
                let on = if nth + 1 == runs.len() {
                    (0, 0, 0)
                } else {
                    (0x05, at + 8, 8)
                };
                ebr(&mut disk, 18432 + at, (0x83, 1, 7), on);
                at += 8;
            }
            ebr(&mut disk, 55296, (0x83, 2048, 8000), (0, 0, 0));
            let table = locate(Cursor::new(&disk)).expect("an MBR");
            (starts(&table)[3..].to_vec(), kinds(&table))
        };
        let whole = vec![AnomalyKind::SecondExtended];
        let stopped = vec![AnomalyKind::SecondExtended, AnomalyKind::Chain];
        assert_eq!(
            chain(&[99]),
            (vec![(5, 18432 + 99 * 8 + 1), (6, 57344)], whole.clone())
        );
        for run in [100, 101, 120] {
            assert_eq!(chain(&[run]), (vec![(5, 57344)], stopped.clone()), "{run}");
        }
        assert_eq!(
            chain(&[90, 90]),
            (
                vec![
                    (5, 18432 + 90 * 8 + 1),
                    (6, 18432 + 181 * 8 + 1),
                    (7, 57344)
                ],
                whole
            )
        );
    }

    #[test]
    fn a_chain_after_one_that_links_back_is_not_read() {
        // The kernel numbers the loop's partitions to 255 and the second chain's not at all
        // (observed), so no number here names a region other than its own.
        let mut disk = two_extended();
        ebr(&mut disk, 18432, (0x83, 2048, 8000), (0x05, 18432, 18432));
        ebr(&mut disk, 36864, (0x83, 2048, 8000), (0x05, 0, 18432));
        let table = locate(Cursor::new(&disk)).expect("an MBR");
        assert_eq!(
            starts(&table),
            [(1, 2048), (2, 18432), (3, 55296), (5, 20480), (6, 38912)]
        );
        assert_eq!(
            kinds(&table),
            [
                AnomalyKind::SecondExtended,
                AnomalyKind::Chain,
                AnomalyKind::Chain
            ]
        );
        assert_eq!(table.anomalies[2].offset, 446 + 32);
        assert_eq!(
            table.anomalies[2].detail,
            "the chain of the extended partition in slot 3 is not read, since the one in slot 2 \
             links back into itself"
        );
    }

    /// One EBR record in a slot from 1: `(slot, type, start, sectors)`.
    type InSlot = (usize, u8, u32, u32);

    /// An MBR of 131,072 sectors: a primary partition from 2048, and an extended one of `room`
    /// sectors from 18432 whose chain is `ebrs`, each an EBR's sector and its records.
    fn arranged(room: u32, ebrs: &[(u32, &[InSlot])]) -> Vec<u8> {
        let mut disk = mbr_disk(64 << 20, &[(1, 0x83, 2048, 16384), (2, 0x05, 18432, room)]);
        for &(sector, records) in ebrs {
            let at = sector as usize * 512;
            let ebr = &mut disk[at..at + 512];
            for &(slot, system_id, start, sectors) in records {
                put_record(ebr, slot, 0, system_id, start, sectors);
            }
            ebr[510..512].copy_from_slice(&BOOT_SIGNATURE);
        }
        disk
    }

    /// The logical partitions of [`arranged`]'s disk, each its number and its first sector, and
    /// the kinds of anomaly it is read with.
    fn arrangement(room: u32, ebrs: &[(u32, &[InSlot])]) -> (Vec<(u32, u64)>, Vec<AnomalyKind>) {
        let table = locate(Cursor::new(arranged(room, ebrs))).expect("an MBR");
        let (outer, logical) = starts(&table).into_iter().partition(|p| p.0 < 5);
        let outer: Vec<(u32, u64)> = outer;
        assert_eq!(outer, [(1, 2048), (2, 18432)]);
        (logical, kinds(&table))
    }

    /// The extended partition's room on the disks the kernel was given.
    const ROOM: u32 = 110_000;

    #[test]
    fn an_ebrs_records_are_told_apart_by_type_in_whichever_slots_they_are() {
        // The kernel gives each of these arrangements the same two logical partitions (observed,
        // and the pinned `sfdisk` lists them so).
        for link in 1..=4 {
            for logical in (1..=4).filter(|&slot| slot != link) {
                let (found, met) = arrangement(
                    ROOM,
                    &[
                        (
                            18432,
                            &[(link, 0x05, 18432, 18432), (logical, 0x83, 2048, 8000)],
                        ),
                        (36864, &[(1, 0x83, 2048, 8000)]),
                    ],
                );
                assert_eq!(found, [(5, 20480), (6, 38912)], "{link} {logical}");
                let documented = (logical, link) == (1, 2);
                let expected: &[AnomalyKind] = if documented {
                    &[]
                } else {
                    &[AnomalyKind::ChainLayout]
                };
                assert_eq!(met, expected, "{link} {logical}");
            }
        }
    }

    #[test]
    fn every_arrangement_of_an_ebr_takes_the_kernels_numbers() {
        use AnomalyKind::{Chain, ChainLayout, OutOfRange, ResidualEntry, Untyped};
        const LAST: &[InSlot] = &[(1, 0x83, 2048, 8000)];
        /// What an EBR arrangement is, its extended partition's room, its EBRs, the logical
        /// partitions the kernel gives it (observed, each on a virtual disk), and the anomalies
        /// it is read with.
        type Row = (
            &'static str,
            u32,
            &'static [(u32, &'static [InSlot])],
            &'static [(u32, u64)],
            &'static [AnomalyKind],
        );
        let rows: &[Row] = &[
            (
                "a middle logical of type 0 that counts sectors",
                ROOM,
                &[
                    (18432, &[(1, 0x83, 2048, 8000), (2, 5, 18432, 18432)]),
                    (36864, &[(1, 0, 2048, 8000), (2, 5, 36864, 18432)]),
                    (55296, LAST),
                ],
                &[(5, 20480), (6, 38912), (7, 57344)],
                &[Untyped],
            ),
            (
                "a middle EBR with a link alone",
                ROOM,
                &[
                    (18432, &[(1, 0x83, 2048, 8000), (2, 5, 18432, 18432)]),
                    (36864, &[(2, 5, 36864, 18432)]),
                    (55296, LAST),
                ],
                &[(5, 20480), (6, 57344)],
                &[],
            ),
            (
                "a second record of a type that is not extended",
                ROOM,
                &[
                    (18432, &[(1, 0x83, 2048, 8000), (2, 0x83, 18432, 18432)]),
                    (36864, LAST),
                ],
                &[(5, 20480), (6, 36864)],
                &[ChainLayout],
            ),
            (
                "a logical partition in the third record",
                ROOM,
                &[
                    (
                        18432,
                        &[
                            (1, 0x83, 2048, 1000),
                            (2, 5, 18432, 18432),
                            (3, 0x83, 4096, 1000),
                        ],
                    ),
                    (36864, LAST),
                ],
                &[(5, 20480), (6, 22528), (7, 38912)],
                &[ChainLayout],
            ),
            (
                "a type 0 record in the third slot",
                ROOM,
                &[
                    (
                        18432,
                        &[
                            (1, 0x83, 2048, 1000),
                            (2, 5, 18432, 18432),
                            (3, 0, 6000, 1000),
                        ],
                    ),
                    (36864, LAST),
                ],
                &[(5, 20480), (6, 24432), (7, 38912)],
                &[ChainLayout, Untyped],
            ),
            (
                "four logical partitions and no link",
                ROOM,
                &[(
                    18432,
                    &[
                        (1, 0x83, 2048, 100),
                        (2, 0x83, 3000, 100),
                        (3, 0x83, 4000, 100),
                        (4, 0x83, 5000, 100),
                    ],
                )],
                &[(5, 20480), (6, 21432), (7, 22432), (8, 23432)],
                &[ChainLayout],
            ),
            (
                "two links, the first one followed",
                ROOM,
                &[
                    (
                        18432,
                        &[
                            (1, 0x83, 2048, 8000),
                            (2, 5, 36864, 18432),
                            (3, 5, 18432, 18432),
                        ],
                    ),
                    (36864, LAST),
                    (55296, LAST),
                ],
                &[(5, 20480), (6, 57344)],
                &[ChainLayout],
            ),
            (
                "a link that counts no sectors before one that does",
                ROOM,
                &[
                    (
                        18432,
                        &[
                            (1, 0x83, 2048, 8000),
                            (2, 5, 18432, 0),
                            (3, 5, 36864, 18432),
                        ],
                    ),
                    (36864, LAST),
                    (55296, LAST),
                ],
                &[(5, 20480), (6, 57344)],
                &[ChainLayout, ResidualEntry],
            ),
            (
                "a third record that ends where its extended partition does",
                ROOM,
                &[(18432, &[(1, 0x83, 2048, 8000), (3, 0x83, 109_000, 1000)])],
                &[(5, 20480), (6, 127_432)],
                &[ChainLayout],
            ),
            (
                "a third record a sector past its extended partition's end",
                ROOM,
                &[(18432, &[(1, 0x83, 2048, 8000), (3, 0x83, 109_001, 1000)])],
                &[(5, 20480)],
                &[ChainLayout, OutOfRange],
            ),
            (
                "a third record that ends where the sectors its EBR's link counts do",
                ROOM,
                &[
                    (18432, &[(1, 0x83, 2048, 8000), (2, 5, 18432, 18432)]),
                    (36864, &[(1, 0x83, 2048, 8000), (3, 0x83, 17432, 1000)]),
                ],
                &[(5, 20480), (6, 38912), (7, 54296)],
                &[ChainLayout],
            ),
            (
                "a third record a sector past what its EBR's link counts",
                ROOM,
                &[
                    (18432, &[(1, 0x83, 2048, 8000), (2, 5, 18432, 18432)]),
                    (36864, &[(1, 0x83, 2048, 8000), (3, 0x83, 17433, 1000)]),
                ],
                &[(5, 20480), (6, 38912)],
                &[ChainLayout, OutOfRange],
            ),
            (
                "a third record within what its link counts, past the extended partition's end",
                39000,
                &[
                    (18432, &[(1, 0x83, 2048, 8000), (2, 5, 18432, 50000)]),
                    (36864, &[(1, 0x83, 2048, 8000), (3, 0x83, 20000, 1000)]),
                ],
                &[(5, 20480), (6, 38912)],
                &[ChainLayout, OutOfRange],
            ),
            (
                "a second record past the extended partition's end",
                30000,
                &[
                    (18432, &[(1, 0x83, 2048, 8000), (2, 5, 18432, 18432)]),
                    (36864, &[(1, 0x83, 2048, 8000), (2, 0x83, 30000, 1000)]),
                ],
                &[(5, 20480), (6, 38912), (7, 66864)],
                &[ChainLayout, OutOfRange],
            ),
            (
                "a link that leaves the extended partition",
                18432,
                &[
                    (18432, &[(1, 0x83, 2048, 8000), (2, 5, 18432, 18432)]),
                    (36864, LAST),
                ],
                &[(5, 20480), (6, 38912)],
                &[OutOfRange, OutOfRange],
            ),
            (
                "a link to its own EBR",
                ROOM,
                &[(18432, &[(1, 0x83, 2048, 8000), (2, 5, 0, 18432)])],
                &[(5, 20480)],
                &[Chain],
            ),
            (
                "a logical partition over its own EBR",
                ROOM,
                &[
                    (
                        18432,
                        &[
                            (1, 0x83, 2048, 8000),
                            (2, 5, 18432, 18432),
                            (3, 0x83, 0, 1000),
                        ],
                    ),
                    (36864, LAST),
                ],
                &[(5, 20480), (6, 18432), (7, 38912)],
                &[ChainLayout, OutOfRange],
            ),
        ];
        for &(what, room, ebrs, logicals, met) in rows {
            let (found, kinds) = arrangement(room, ebrs);
            assert_eq!(found, logicals, "{what}");
            assert_eq!(kinds, met, "{what}");
        }
        // The whole message for one, which names each record in words.
        let table = locate(Cursor::new(arranged(rows[3].1, rows[3].2))).expect("an MBR");
        assert_eq!(
            table.anomalies[0].to_string(),
            "chain layout (conformance) at byte 9437184: the EBR at sector 18432 holds, in slot \
             order, a partition, a link, a partition, nothing, where one holds a partition, a link, \
             nothing, nothing"
        );
    }

    /// A region's number, and its start and length in sectors.
    type Region = (u32, u64, u64);

    /// Each residual entry of `table`: where its record is, and the region it names.
    fn residue(table: &Table) -> Vec<(u64, Vec<Region>)> {
        let residual = table.anomalies.iter();
        residual
            .filter(|a| a.kind == AnomalyKind::ResidualEntry)
            .map(|a| {
                let named = a.partitions.iter();
                let named = named.map(|p| (p.number, p.offset / 512, p.len / 512));
                (a.offset, named.collect())
            })
            .collect()
    }

    #[test]
    fn a_record_whose_type_and_count_are_gone_is_named_with_the_start_it_keeps() {
        let mut disk = mbr_disk(4 << 20, &[(1, 0x83, 2048, 2048), (3, 0, 4096, 0)]);
        let table = locate(Cursor::new(&disk)).expect("an MBR");
        assert_eq!(starts(&table), [(1, 2048)]);
        assert_eq!(kinds(&table), [AnomalyKind::ResidualEntry]);
        assert_eq!(residue(&table), [(446 + 32, vec![(3, 4096, 0)])]);
        assert_eq!(
            table.anomalies[0].to_string(),
            "residual entry (conformance) at byte 478: record 3 counts no sectors, which marks it \
             unused, and still holds the start 4096: 3 at 2097152 for 0 bytes"
        );

        // Each other field of a record on its own is something left, and names no region.
        put_record(&mut disk[..512], 3, 0, 0, 0, 0);
        for (at, held) in [(0, "boot"), (4, "type 0x80"), (2, "CHS"), (7, "CHS")] {
            let mut disk = disk.clone();
            disk[446 + 32 + at] = 0x80;
            let table = locate(Cursor::new(&disk)).expect("an MBR");
            assert_eq!(residue(&table), [(446 + 32, vec![])], "{held}");
            assert!(table.anomalies[0].detail.contains(held), "{held}");
        }
        let table = locate(Cursor::new(&disk)).expect("an MBR");
        assert!(table.anomalies.is_empty(), "{:?}", table.anomalies);
    }

    #[test]
    fn what_an_ebr_keeps_of_a_removed_partition_or_link_is_named() {
        // The chain's last logical partition, its type and count zeroed: it counted from its own
        // EBR, at 55296.
        let clean = chained(0x05, 2);
        let mut disk = clean.clone();
        ebr(&mut disk, 55296, (0, 2048, 0), (0, 0, 0));
        let table = locate(Cursor::new(&disk)).expect("an MBR");
        assert_eq!(
            starts(&table),
            [(1, 2048), (2, 18432), (5, 20480), (6, 38912)]
        );
        assert_eq!(residue(&table), [(55296 * 512 + 446, vec![(1, 57344, 0)])]);

        // The first EBR's link, so the rest of the chain is out of reach. A link counts from the
        // extended partition's start, with its type or, by its slot, without.
        for kind in [0x05, 0] {
            let mut disk = clean.clone();
            ebr(&mut disk, 18432, (0x83, 2048, 16384), (kind, 18432, 0));
            let table = locate(Cursor::new(&disk)).expect("an MBR");
            assert_eq!(starts(&table), [(1, 2048), (2, 18432), (5, 20480)]);
            assert_eq!(kinds(&table), [AnomalyKind::ResidualEntry]);
            assert_eq!(
                residue(&table),
                [(18432 * 512 + 462, vec![(2, 36864, 0)])],
                "{kind}"
            );
        }
    }

    #[test]
    fn a_primary_record_of_type_zero_that_counts_sectors_is_listed_with_an_anomaly() {
        // The kernel and the pinned `sfdisk` both number it (observed).
        let disk = mbr_disk(
            32 << 20,
            &[
                (1, 0x83, 2048, 16384),
                (2, 0, 20000, 1000),
                (3, 0x83, 40000, 1000),
            ],
        );
        let table = locate(Cursor::new(&disk)).expect("an MBR");
        assert_eq!(starts(&table), [(1, 2048), (2, 20000), (3, 40000)]);
        assert_eq!(kinds(&table), [AnomalyKind::Untyped]);
        assert_eq!(table.anomalies[0].severity, Severity::Conformance);
        assert_eq!(table.anomalies[0].offset, 446 + 16);
    }

    #[test]
    fn a_record_from_sector_0_beside_others_is_a_partition_with_an_anomaly() {
        // The table `xorriso` writes for an ISO 9660 image with an EFI system partition appended
        // (observed): the volume from sector 0, then the partition after it.
        let disk = mbr_disk(4 << 20, &[(1, 0x83, 0, 724), (2, 0xEF, 724, 4096)]);
        let table = locate(Cursor::new(&disk)).expect("an MBR");
        assert_eq!(starts(&table), [(1, 0), (2, 724)]);
        assert_eq!(kinds(&table), [AnomalyKind::OverTable]);
        assert_eq!(table.anomalies[0].severity, Severity::Conformance);
        assert_eq!(table.anomalies[0].offset, 446);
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

        // An EBR may hold four logical partitions, and they are bounded as the EBRs are.
        let disk = arranged(
            ROOM,
            &[(18432, &[(1, 0x83, 2048, 100), (2, 0x83, 3000, 100)])],
        );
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
            "the chains hold more than 1 logical partitions, the last read in the extended \
             partition in slot 2"
        );
    }
}
