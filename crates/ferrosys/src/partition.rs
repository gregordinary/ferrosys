//! Partition tables: where the regions of a whole disk begin and end.
//!
//! [`locate`] reads the table at the start of a source and lists every partition it holds, each
//! as a byte offset and a length. Those are the region [`DetectOptions`] and
//! [`OpenOptions`](crate::OpenOptions) take, so the filesystem in a partition is opened as
//!
//! ```no_run
//! # fn main() -> Result<(), Box<dyn std::error::Error>> {
//! use ferrosys::partition;
//!
//! let disk = std::fs::File::open("disk.img")?;
//! let table = partition::locate(&disk)?;
//! for p in &table.partitions {
//!     let options = ferrosys::DetectOptions::new().base(p.offset).len(p.len);
//!     println!("{} at {}: {:?}", p.number, p.offset, ferrosys::detect_with(&disk, &options));
//! }
//! # Ok(())
//! # }
//! ```
//!
//! Three schemes are read:
//!
//! - **GPT**, the GUID Partition Table, as the UEFI specification (2.10, chapter 5) lays it out:
//!   a header at LBA 1 and its backup in the last block, each with an array of entries, under a
//!   protective MBR.
//! - **MBR**, four records in sector 0 (UEFI 2.10, section 5.2.1), and the chain of logical
//!   partitions an extended partition holds (Microsoft, "How Basic Disks and Volumes Work").
//! - **APM**, the Apple partition map: a driver descriptor record in block 0 and a map of
//!   entries from block 1 (Apple, *Inside Macintosh: Devices*, and Technical Note TN1189).
//!
//! # Numbers
//!
//! A partition's [`number`](Partition::number) is its table's own slot: a GPT entry's index from
//! 1, an MBR record's slot from 1 to 4, a logical partition's place in the chains from 5, and an
//! APM entry's index in the map from 1. An empty slot's number goes unused. These are the numbers
//! the Linux kernel names a disk's partitions by (observed, with every scheme here), so `N` names
//! the region the kernel's partition `N` is. An APM lists every entry, the map's own and each
//! one marking free space included, since the kernel numbers those too (observed).
//!
//! # Blocks
//!
//! A table counts in logical blocks, and an image file records none.
//! - A GPT header is looked for at LBA 1 under blocks of 512, 1024, 2048 and 4096 bytes: the two
//!   sizes the specification names, and the two more macOS's own tools write a GPT in (observed).
//!   Only a header whose `MyLBA` reads 1 answers, and a disk that answers under two is two claims.
//! - An MBR counts in 512-byte sectors. An MBR in front of a GPT counts in the GPT's block, as
//!   its protective record does (observed).
//! - An APM counts in 512-byte blocks where an entry begins at byte 512, and otherwise in the
//!   block its block 0 records (observed: macOS reads every map its own tools write so, on a device
//!   of any block).
//!
//! # More than one table
//!
//! - A GPT under a protective MBR is one table, the GPT. Under a hybrid MBR, whose other records
//!   name partitions of their own, it is the GPT as well, with those records an
//!   [`Anomaly`] (observed: the kernel reads such a disk's GPT, with the `0xEE` record in the
//!   first slot or the last).
//! - An MBR with no `0xEE` record over a valid GPT is one table, the MBR, and the GPT is stale
//!   (UEFI 2.10, section 5.3.2). The GPT is an [`Anomaly`] listing its partitions, so its regions
//!   are still named (observed: the kernel reads the MBR).
//! - Any other pair is two claims, which [`LocateError::Ambiguous`] refuses with every table
//!   listed: an APM beside an MBR, as a hybrid installer image carries, or a GPT at two block
//!   sizes.
//!
//! A GPT behind a sector 0 that holds no MBR is read, with an [`Anomaly`] of kind
//! [`SectorZero`](AnomalyKind::SectorZero), so a disk whose first sectors were zeroed still has
//! its regions named. Such a GPT is what a filesystem formatted over a whole partitioned disk
//! leaves, its boot sector where the MBR was and the backup header in the last block (observed),
//! and the Linux kernel reads no partition from one (observed). So detection reads it as a
//! claim only where no filesystem claims the region.
//!
//! # What a table leaves behind
//!
//! A table can hold more than the partitions it lists, and each of these is an [`Anomaly`]:
//! - an entry marked unused that is not empty, as removing a partition may leave one, with the
//!   region it still names ([`ResidualEntry`](AnomalyKind::ResidualEntry));
//! - a partition only a GPT's backup lists
//!   ([`HeadersDisagree`](AnomalyKind::HeadersDisagree));
//! - bytes in a GPT header's block where the specification has zeros
//!   ([`ReservedBytes`](AnomalyKind::ReservedBytes)).
//!
//! # Bounds
//!
//! Every count a table holds is the image's own claim, and each is read within a bound:
//! - a GPT's entry array lies between its header and the partitions, as the specification
//!   places it, and holds at most eight mebibytes of entries;
//! - an MBR's chain stops where it names an EBR it has read, and its chains are read to 65,536
//!   EBRs and 65,536 logical partitions at most between them;
//! - an APM's map holds the entries its first entry counts, and at most 65,536.
//!
//! A count past its bound is [`LocateError::LimitExceeded`]. A partition that runs past the
//! source's end is clipped there, with an [`Anomaly`] saying so, so reading the filesystem in it
//! reports a truncated filesystem.

use std::io::{Read, Seek, SeekFrom};

use crate::DetectOptions;
use crate::finding::Severity;
use crate::io::{Bounded, ReadSeek};

mod apm;
mod gpt;
mod guid;
mod mbr;

pub use guid::Guid;

/// The most entries one table is read with: an MBR's chain of logical partitions, or an APM's
/// map.
const MAX_ENTRIES: u32 = 65_536;

/// The most bytes a GPT's entry array is read at: 65,536 entries of the 128 bytes the
/// specification defines.
const MAX_ARRAY_BYTES: u64 = 8 << 20;

/// Which partitioning scheme a table is.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
#[non_exhaustive]
pub enum Scheme {
    /// A GUID Partition Table.
    Gpt,
    /// A master boot record, with the logical partitions of its extended partition.
    Mbr,
    /// An Apple partition map.
    Apm,
}

impl Scheme {
    /// The scheme's word: `gpt`, `mbr` or `apm`.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Scheme::Gpt => "gpt",
            Scheme::Mbr => "mbr",
            Scheme::Apm => "apm",
        }
    }
}

/// A logical block a disk's GPT or MBR counts in, as a caller names it.
///
/// A GPT and an MBR count in the logical block of the device they were written for, and an image
/// file records none. Unless one is named through [`DetectOptions::block_size`], a GPT is looked
/// for under each size here and an MBR counts in 512-byte sectors. Named, both are read in it
/// alone, as an operating system reads a device of that block (observed: macOS reads a GPT and an
/// MBR in its device's block and in no other, and the Linux kernel a GPT). An Apple partition map
/// records its own block in block 0 and is read the same whatever is named (observed: macOS reads
/// one so on a device of each size here).
///
/// ```
/// # use ferrosys::partition::LogicalBlock;
/// assert_eq!(LogicalBlock::new(4096), Some(LogicalBlock::B4096));
/// assert_eq!(LogicalBlock::new(1000), None);
/// ```
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
#[non_exhaustive]
pub enum LogicalBlock {
    /// 512 bytes.
    B512,
    /// 1024 bytes.
    B1024,
    /// 2048 bytes.
    B2048,
    /// 4096 bytes.
    B4096,
}

impl LogicalBlock {
    /// Every size, smallest first: the two the UEFI specification names, 512 and 4096 bytes, and
    /// 1024 and 2048, which macOS's own tools write a GPT and an MBR in on a device of that block
    /// (observed).
    pub const ALL: [Self; 4] = [Self::B512, Self::B1024, Self::B2048, Self::B4096];

    /// The block of `bytes` bytes, or `None` where it is none of these.
    #[must_use]
    pub const fn new(bytes: u32) -> Option<Self> {
        let mut at = 0;
        while at < Self::ALL.len() {
            if Self::ALL[at].bytes() == bytes {
                return Some(Self::ALL[at]);
            }
            at += 1;
        }
        None
    }

    /// The size in bytes.
    #[must_use]
    pub const fn bytes(self) -> u32 {
        match self {
            Self::B512 => 512,
            Self::B1024 => 1024,
            Self::B2048 => 2048,
            Self::B4096 => 4096,
        }
    }
}

/// What a table records about the disk as a whole.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
#[non_exhaustive]
pub enum DiskId {
    /// A GPT's `DiskGUID`.
    Gpt(Guid),
    /// The 32-bit disk signature at byte 440 of an MBR.
    Mbr(u32),
    /// The device an APM's block 0 describes.
    #[non_exhaustive]
    Apm {
        /// `sbBlkSize`: the device's block, in bytes.
        block_size: u16,
        /// `sbBlkCount`: how many of those blocks the device holds.
        block_count: u32,
        /// `sbDevType`.
        device_type: u16,
        /// `sbDevId`.
        device_id: u16,
    },
}

/// The part an MBR record plays in its table.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
#[non_exhaustive]
pub enum Role {
    /// A record in sector 0 naming a partition.
    Primary,
    /// A record in sector 0 naming an extended partition: the container a chain of logical
    /// partitions is in. Its region is the record's whole extent.
    Extended,
    /// A logical partition, named by a record of an EBR in an extended partition's chain.
    Logical,
}

impl Role {
    /// The role's word: `primary`, `extended` or `logical`.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Role::Primary => "primary",
            Role::Extended => "extended",
            Role::Logical => "logical",
        }
    }
}

/// A partition in its table's own words.
#[derive(Clone, PartialEq, Eq, Debug)]
#[non_exhaustive]
pub enum Entry {
    /// A GPT partition entry (UEFI 2.10, Table 5.6).
    #[non_exhaustive]
    Gpt {
        /// `PartitionTypeGUID`.
        type_guid: Guid,
        /// `UniquePartitionGUID`.
        unique_guid: Guid,
        /// `Attributes`: bits 0 to 2 are the specification's, and 48 to 63 the type's.
        attributes: u64,
        /// `PartitionName`, as its `CHAR16` units to the first NUL, every unit kept as stored.
        name: Vec<u16>,
    },
    /// An MBR record (UEFI 2.10, Table 5.2).
    #[non_exhaustive]
    Mbr {
        /// `OSType`, the partition's type byte.
        system_id: u8,
        /// Whether `BootIndicator` is `0x80`.
        bootable: bool,
        /// The record's place in its table.
        role: Role,
    },
    /// An APM map entry (*Inside Macintosh: Devices*, "Partition Map Entry Record").
    #[non_exhaustive]
    Apm {
        /// `pmParType`, the bytes before the first NUL, or all 32.
        type_name: Vec<u8>,
        /// `pmPartName`, the bytes before the first NUL, or all 32.
        name: Vec<u8>,
        /// `pmPartStatus`.
        status: u32,
    },
}

/// One partition a table lists.
#[derive(Clone, PartialEq, Eq, Debug)]
#[non_exhaustive]
pub struct Partition {
    /// The table's own slot for it, as the module documentation sets out.
    pub number: u32,
    /// Where it begins, in bytes from the source's start: what
    /// [`DetectOptions::base`] takes.
    pub offset: u64,
    /// How many bytes it holds, to the source's end where it runs past it: what
    /// [`DetectOptions::len`] takes.
    pub len: u64,
    /// The table's own words for it.
    pub entry: Entry,
}

/// What kind of irregularity an [`Anomaly`] is.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
#[non_exhaustive]
pub enum AnomalyKind {
    /// A GPT's primary header, at LBA 1, is missing or fails its checks, and the backup is the
    /// table.
    PrimaryHeader,
    /// A GPT's backup header is missing or fails its checks.
    BackupHeader,
    /// A GPT's backup header is valid and is not in the last block, as a disk grown after it
    /// was partitioned leaves it.
    BackupPlacement,
    /// A GPT's two headers are each valid and describe different tables. The primary is the
    /// table, and the anomaly lists each partition the backup lists and the primary does not.
    HeadersDisagree,
    /// A GPT's sector 0 holds no MBR: zeros, a filesystem's boot sector, or other bytes where
    /// the specification places the protective MBR. Detection reads such a GPT as a claim only
    /// where no filesystem claims the region, as the module documentation sets out.
    SectorZero,
    /// A GPT's protective MBR is not the one the specification describes: its `0xEE` record
    /// does not cover the disk from LBA 1, or sector 0 holds more than one.
    ProtectiveMbr,
    /// A GPT's MBR holds records beside its `0xEE` one. The anomaly lists them, in the GPT's
    /// block.
    HybridMbr,
    /// A valid GPT lies behind an MBR with no `0xEE` record. The anomaly lists its partitions.
    StaleGpt,
    /// A partition lies outside the room its table gives partitions: a GPT's usable blocks, or
    /// the extended partition a logical one is in, which a link of its chain may leave too. An
    /// entry that ends before it begins, or whose extent leaves the 64-bit range, is not listed,
    /// and neither is a third or fourth record of an EBR that lies outside the sectors the EBR has.
    OutOfRange,
    /// Two partitions overlap.
    Overlap,
    /// A partition runs past the source's end, and its region ends there.
    PastEnd,
    /// An MBR's chain of logical partitions stops early: at an EBR with no signature, at one past
    /// the source's end, at a link to an EBR already read, or at the hundredth EBR in a row that
    /// lists no partition. A chain after one that links back to list a partition again is not read.
    Chain,
    /// An EBR holds something other than a logical partition in its first record and a link to the
    /// next EBR in its second. It is read as the Linux kernel reads one (observed), so each
    /// logical partition keeps the kernel's number.
    ChainLayout,
    /// An MBR record that counts sectors has the type `0x00`, which marks a record unused. It is
    /// listed, since the Linux kernel makes a partition of it (observed).
    Untyped,
    /// A record of an MBR begins at sector 0, which holds the table, beside others. It is listed,
    /// as a hybrid installer image's record for its whole ISO 9660 volume is.
    OverTable,
    /// An MBR holds more than one extended partition. Each one's chain is read, in slot order,
    /// and the anomaly is at each record after the first.
    SecondExtended,
    /// An APM entry counts the map in a different number of blocks than the first entry does.
    /// The first entry's count is the map's.
    MapCount,
    /// An APM's map ends before the count its first entry gives: an entry with no signature,
    /// or one past the source's end.
    MapEnd,
    /// The structures of another scheme are present and refuse to read, beside this table.
    UnreadTable,
    /// An entry marked unused still holds something, as one a partition was removed from may: a
    /// GPT entry whose type is zero, an MBR record that counts no sectors, or a record of type zero
    /// in front of a GPT. The anomaly lists the region it names, where it still names one.
    ResidualEntry,
    /// Two of a GPT's partitions have one `UniquePartitionGUID`. The anomaly is at each entry after
    /// the first to hold it.
    DuplicateGuid,
    /// A GPT header's block holds something where the specification reserves it as zero: after the
    /// header's 92 defined bytes, or in the four at byte 20.
    ReservedBytes,
}

impl AnomalyKind {
    /// The lowercase name of this kind, for a rendered report.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            AnomalyKind::PrimaryHeader => "primary header",
            AnomalyKind::BackupHeader => "backup header",
            AnomalyKind::BackupPlacement => "backup placement",
            AnomalyKind::HeadersDisagree => "headers disagree",
            AnomalyKind::SectorZero => "sector zero",
            AnomalyKind::ProtectiveMbr => "protective mbr",
            AnomalyKind::HybridMbr => "hybrid mbr",
            AnomalyKind::StaleGpt => "stale gpt",
            AnomalyKind::OutOfRange => "out of range",
            AnomalyKind::Overlap => "overlap",
            AnomalyKind::PastEnd => "past end",
            AnomalyKind::Chain => "chain",
            AnomalyKind::ChainLayout => "chain layout",
            AnomalyKind::Untyped => "untyped",
            AnomalyKind::OverTable => "over table",
            AnomalyKind::SecondExtended => "second extended",
            AnomalyKind::MapCount => "map count",
            AnomalyKind::MapEnd => "map end",
            AnomalyKind::UnreadTable => "unread table",
            AnomalyKind::ResidualEntry => "residual entry",
            AnomalyKind::DuplicateGuid => "duplicate guid",
            AnomalyKind::ReservedBytes => "reserved bytes",
        }
    }

    /// How serious an anomaly of this kind is.
    #[must_use]
    pub const fn severity(self) -> Severity {
        match self {
            AnomalyKind::BackupPlacement
            | AnomalyKind::SectorZero
            | AnomalyKind::ProtectiveMbr
            | AnomalyKind::HybridMbr
            | AnomalyKind::StaleGpt
            | AnomalyKind::ChainLayout
            | AnomalyKind::Untyped
            | AnomalyKind::OverTable
            | AnomalyKind::SecondExtended
            | AnomalyKind::ResidualEntry
            | AnomalyKind::DuplicateGuid
            | AnomalyKind::ReservedBytes => Severity::Conformance,
            AnomalyKind::PrimaryHeader
            | AnomalyKind::BackupHeader
            | AnomalyKind::HeadersDisagree
            | AnomalyKind::MapCount => Severity::Integrity,
            AnomalyKind::OutOfRange
            | AnomalyKind::Overlap
            | AnomalyKind::PastEnd
            | AnomalyKind::Chain
            | AnomalyKind::MapEnd
            | AnomalyKind::UnreadTable => Severity::Structural,
        }
    }
}

/// Something irregular about a table that its reading went on past.
///
/// A table belongs to no filesystem family, so this is not a [`Finding`](crate::Finding): it
/// carries what one does but the family.
#[derive(Clone, PartialEq, Eq, Debug)]
#[non_exhaustive]
pub struct Anomaly {
    /// What kind of irregularity it is.
    pub kind: AnomalyKind,
    /// How serious it is: [`AnomalyKind::severity`] of its kind.
    pub severity: Severity,
    /// Where it is, in bytes from the source's start: the structure it is about, or for a
    /// partition, the entry that names it.
    pub offset: u64,
    /// A description, naming the fields and values involved.
    pub detail: String,
    /// The partitions another reading of the disk names, where the anomaly is one, each in that
    /// reading's own words. Empty otherwise.
    ///
    /// - A hybrid MBR's other records, and a stale GPT's partitions.
    /// - Each partition a GPT's backup lists that its primary does not list the same, by number,
    ///   region, type, GUID, attributes and name.
    /// - The region a residual entry still names. An MBR record whose count of sectors is gone has
    ///   a [`len`](Partition::len) of zero, and one in an EBR has its slot there for a number.
    pub partitions: Vec<Partition>,
}

impl Anomaly {
    /// An anomaly of `kind` at `offset`, described by `detail`, naming no partitions.
    fn new(kind: AnomalyKind, offset: u64, detail: String) -> Self {
        Self {
            kind,
            severity: kind.severity(),
            offset,
            detail,
            partitions: Vec::new(),
        }
    }
}

/// An anomaly as a message names it, in the form a [`Finding`](crate::Finding) takes: its kind,
/// its severity, where it is and what it is, as `stale gpt (conformance) at byte 512: …`. The
/// partitions it lists follow, as a [`Table`] writes its own.
impl std::fmt::Display for Anomaly {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{} ({}) at byte {}: {}",
            self.kind.as_str(),
            self.severity.as_str(),
            self.offset,
            self.detail
        )?;
        if !self.partitions.is_empty() {
            write!(f, ":{}", Regions(&self.partitions))?;
        }
        Ok(())
    }
}

/// A partition table, and every partition it lists.
#[derive(Clone, PartialEq, Eq, Debug)]
#[non_exhaustive]
pub struct Table {
    /// Which scheme it is.
    pub scheme: Scheme,
    /// The logical block it counts in, in bytes.
    pub block_size: u32,
    /// What it records about the disk as a whole.
    pub disk: DiskId,
    /// Every partition it lists, in its own order: a GPT's and an APM's by entry, an MBR's by
    /// slot and then by chain.
    pub partitions: Vec<Partition>,
    /// What its reading went on past, in the order it met them.
    pub anomalies: Vec<Anomaly>,
}

impl Table {
    /// The partition numbered `number`, where the table lists one.
    #[must_use]
    pub fn partition(&self, number: u32) -> Option<&Partition> {
        self.partitions.iter().find(|p| p.number == number)
    }
}

/// A failure locating a partition table.
#[derive(Clone, PartialEq, Eq, Debug, thiserror::Error)]
#[non_exhaustive]
pub enum LocateError {
    /// The source could not be read or sought.
    /// Carried as [`TreeError::Io`](crate::TreeError::Io) describes, which is where the rule
    /// this crate records an i/o failure by is written out: the kind beside the message, so a
    /// caller tells a truncated image from an environment failure without matching on text.
    #[error("i/o error: {message}")]
    #[non_exhaustive]
    Io {
        /// How the underlying [`std::io::Error`] classified itself.
        kind: std::io::ErrorKind,
        /// The error rendered as text, for a message a person reads.
        message: String,
    },
    /// The region holds none of the three schemes' tables.
    #[error("no partition table: the region holds no GPT, MBR or APM")]
    NoTable,
    /// A table's structures are there, and they do not describe a table: both of a GPT's
    /// headers fail their checks, say.
    #[error("malformed {} partition table: {detail}", .scheme.as_str())]
    #[non_exhaustive]
    Malformed {
        /// The scheme whose structures they are.
        scheme: Scheme,
        /// What fails.
        detail: String,
    },
    /// A table's structures are there, in a form this reader does not read: an APM in the
    /// earlier `TS` format, or one in blocks that are no power of two from 512 bytes.
    #[error("unsupported {} partition table: {detail}", .scheme.as_str())]
    #[non_exhaustive]
    Unsupported {
        /// The scheme whose structures they are.
        scheme: Scheme,
        /// What this reader does not read.
        detail: String,
    },
    /// More than one table claims the region, and none of the rules in the module
    /// documentation says which is the disk's. Each is listed with its partitions, so a caller
    /// names the region to read by its offset and length.
    #[error("{}", Claims(.tables))]
    #[non_exhaustive]
    Ambiguous {
        /// Every table that claims the region.
        tables: Vec<Table>,
    },
    /// A count the table holds is past the bound this reader reads it within, as the module
    /// documentation sets out.
    #[error("{} partition table limit reached: {detail}", .scheme.as_str())]
    #[non_exhaustive]
    LimitExceeded {
        /// The scheme whose count it is.
        scheme: Scheme,
        /// The count, and the bound it passed.
        detail: String,
    },
}

crate::io::io_error!(LocateError);

/// The tables of an ambiguous claim, each as its [`Display`](std::fmt::Display) writes it.
/// [`LocateError::Ambiguous`] holds every one.
struct Claims<'a>(&'a [Table]);

impl std::fmt::Display for Claims<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let schemes: Vec<&str> = self.0.iter().map(|t| t.scheme.as_str()).collect();
        write!(f, "{} each claim this disk", crate::detect::Words(&schemes))?;
        for table in self.0 {
            write!(f, "; {table}")?;
        }
        Ok(())
    }
}

/// The most partitions of one table a message names.
const LISTED: usize = 16;

/// Partitions as a message names them: a space, the number and region of each of the first
/// [`LISTED`], and a count of the rest.
struct Regions<'a>(&'a [Partition]);

impl std::fmt::Display for Regions<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        for (at, p) in self.0.iter().take(LISTED).enumerate() {
            let sep = if at == 0 { " " } else { ", " };
            write!(f, "{sep}{} at {} for {} bytes", p.number, p.offset, p.len)?;
        }
        if let Some(more) = self.0.len().checked_sub(LISTED).filter(|&n| n > 0) {
            write!(f, ", and {more} more")?;
        }
        Ok(())
    }
}

/// A table as a message names it: its scheme and its block, then the number and region of each
/// of its first sixteen partitions, as `gpt at 512 bytes a block: 1 at 1048576 for 8388608
/// bytes`, and a count of the rest.
///
/// Every message this crate writes naming a table's partitions writes them so, the errors of
/// [`LocateError::Ambiguous`] and [`DetectError`](crate::DetectError) among them.
impl std::fmt::Display for Table {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{} at {} bytes a block:",
            self.scheme.as_str(),
            self.block_size
        )?;
        if self.partitions.is_empty() {
            f.write_str(" no partitions")?;
        }
        write!(f, "{}", Regions(&self.partitions))
    }
}

/// Locate the partition table at the start of a source.
///
/// Sugar for [`locate_with`] under the default [`DetectOptions`].
///
/// # Errors
///
/// As [`locate_with`].
pub fn locate<R: Read + Seek>(src: R) -> Result<Table, LocateError> {
    locate_with(src, &DetectOptions::new())
}

/// Locate the partition table at the start of the region `options` names.
///
/// The table counts from the region's start, and the region ends where `options` says or at
/// the source's end, which is where a GPT's backup header is looked for. Every partition's
/// [`offset`](Partition::offset) is still the source's, so it goes to
/// [`DetectOptions::base`] as it is.
///
/// # Errors
///
/// - [`LocateError::Io`] when the source cannot be read.
/// - [`LocateError::NoTable`] when no scheme's structures are there.
/// - [`LocateError::Malformed`] or [`LocateError::Unsupported`] when one scheme's are, and it
///   refuses them.
/// - [`LocateError::Ambiguous`] when two tables claim the region.
/// - [`LocateError::LimitExceeded`] when a count passes its bound.
pub fn locate_with<R: Read + Seek>(
    mut src: R,
    options: &DetectOptions,
) -> Result<Table, LocateError> {
    locate_in(&mut src, options)
}

/// [`locate_with`], over a source by what is asked of it.
pub(crate) fn locate_in(
    src: &mut dyn ReadSeek,
    options: &DetectOptions,
) -> Result<Table, LocateError> {
    let mut disk = Disk::open(src, options)?;
    let mut claims = Vec::new();
    let mut refusals = Vec::new();

    let named = options.block_size.map(LogicalBlock::bytes);
    let mut gpts = Vec::new();
    for block in LogicalBlock::ALL.map(LogicalBlock::bytes) {
        if named.is_some_and(|named| named != block) {
            continue;
        }
        match refused(gpt::find(&mut disk, block), &mut refusals)? {
            Some(found) => gpts.push(found),
            None => continue,
        }
    }

    let sector = disk.read(0, mbr::SECTOR as usize)?;
    match sector.as_deref().and_then(mbr::Sector::parse) {
        // An MBR with no `0xEE` record is the table, and a GPT behind it is stale.
        Some(sector) if !sector.is_protective() => {
            let block = named.unwrap_or(mbr::SECTOR);
            let reading = mbr::table(&mut disk, &sector, block).map(Some);
            if let Some(mut table) = refused(reading, &mut refusals)? {
                for found in gpts.drain(..) {
                    table.anomalies.push(gpt::stale(found));
                }
                claims.push(table);
            }
        }
        // A protective or hybrid MBR stands in front of a GPT.
        Some(sector) => {
            if gpts.is_empty() && refusals.is_empty() {
                refusals.push(LocateError::Malformed {
                    scheme: Scheme::Gpt,
                    detail: match named {
                        Some(block) => format!(
                            "sector 0 holds a protective MBR, and no GPT header is at LBA 1 or \
                             in the last block, at {block} bytes a block"
                        ),
                        None => "sector 0 holds a protective MBR, and no GPT header is at LBA 1 \
                                 or in the last block, at 512, 1024, 2048 or 4096 bytes a block"
                            .to_string(),
                    },
                });
            }
            for found in gpts.drain(..) {
                claims.push(mbr::stand_in_front(&sector, found.table, &disk));
            }
        }
        None => {
            for found in gpts.drain(..) {
                let mut table = found.table;
                table.anomalies.insert(
                    0,
                    Anomaly::new(
                        AnomalyKind::SectorZero,
                        disk.base,
                        "sector 0 holds no MBR, where a GPT has a protective one".to_string(),
                    ),
                );
                claims.push(table);
            }
        }
    }

    if let Some(table) = refused(apm::find(&mut disk), &mut refusals)? {
        claims.push(table);
    }

    match claims.len() {
        0 => Err(refusals.into_iter().next().unwrap_or(LocateError::NoTable)),
        1 => {
            let mut table = claims.remove(0);
            for refusal in refusals {
                table.anomalies.push(Anomaly::new(
                    AnomalyKind::UnreadTable,
                    disk.base,
                    refusal.to_string(),
                ));
            }
            Ok(table)
        }
        _ => Err(LocateError::Ambiguous { tables: claims }),
    }
}

/// `reading`'s table, where there is one; its refusal of the region, kept in `refusals`; or the
/// source's failure, handed on.
fn refused<T>(
    reading: Result<Option<T>, LocateError>,
    refusals: &mut Vec<LocateError>,
) -> Result<Option<T>, LocateError> {
    match reading {
        Ok(found) => Ok(found),
        Err(err @ LocateError::Io { .. }) => Err(err),
        Err(refusal) => {
            refusals.push(refusal);
            Ok(None)
        }
    }
}

/// The region a table is read in: the source, held to the region's end, and where the region
/// begins and how long it is.
struct Disk<R> {
    src: Bounded<R>,
    /// Where the region begins in the source.
    base: u64,
    /// How many bytes it holds: to the end `options` names, or the source's where that comes
    /// first.
    len: u64,
}

impl<R: Read + Seek> Disk<R> {
    fn open(src: R, options: &DetectOptions) -> Result<Self, LocateError> {
        let mut src = Bounded::new(src, options.base, options.len);
        let end = src.seek(SeekFrom::End(0))?;
        Ok(Self {
            src,
            base: options.base,
            len: end.saturating_sub(options.base),
        })
    }

    /// The `len` bytes `at` bytes into the region, or `None` where the region ends first.
    fn read(&mut self, at: u64, len: usize) -> Result<Option<Vec<u8>>, LocateError> {
        if at.checked_add(len as u64).is_none_or(|end| end > self.len) {
            return Ok(None);
        }
        let from = self.base.saturating_add(at);
        match crate::io::read_exact_at(&mut self.src, from, len) {
            Ok(bytes) => Ok(Some(bytes)),
            Err(err) if err.kind() == std::io::ErrorKind::UnexpectedEof => Ok(None),
            Err(err) => Err(err.into()),
        }
    }
}

impl<R> Disk<R> {
    /// The source offset of block `index` of `unit` bytes in the region, or `None` where it
    /// leaves the 64-bit range.
    fn at(&self, index: u64, unit: u32) -> Option<u64> {
        crate::io::offset_of(self.base, index, u64::from(unit))
    }

    /// One past the region's last byte, in the source.
    fn end(&self) -> u64 {
        self.base.saturating_add(self.len)
    }

    /// How many whole blocks of `unit` bytes the region holds.
    fn blocks(&self, unit: u32) -> u64 {
        self.len / u64::from(unit)
    }
}

/// A partition as a table's reading lists it, with the byte offset of the entry that names it.
struct Listed {
    partition: Partition,
    /// Where the entry naming it is, in bytes from the source's start.
    entry_at: u64,
}

/// The region `count` blocks of `unit` bytes from block `start` of the region, as a partition's
/// offset and length, or `None` where either leaves the 64-bit range.
fn region<R>(disk: &Disk<R>, start: u64, count: u64, unit: u32) -> Option<(u64, u64)> {
    let offset = disk.at(start, unit)?;
    let len = count.checked_mul(u64::from(unit))?;
    offset.checked_add(len)?;
    Some((offset, len))
}

/// Report every pair of `listed` that overlap, at the later one's entry.
///
/// A partition overlapping several is reported once, against the one reaching furthest before
/// it.
fn overlaps(listed: &[Listed], anomalies: &mut Vec<Anomaly>) {
    let mut order: Vec<&Listed> = listed.iter().filter(|l| l.partition.len > 0).collect();
    order.sort_by_key(|l| (l.partition.offset, l.partition.number));
    let mut reach: Option<&Listed> = None;
    for l in order {
        let p = &l.partition;
        if let Some(r) = reach {
            let r_end = r.partition.offset + r.partition.len;
            if p.offset < r_end {
                anomalies.push(Anomaly::new(
                    AnomalyKind::Overlap,
                    l.entry_at,
                    format!(
                        "partition {} at byte {} overlaps partition {}, which runs to byte {}",
                        p.number, p.offset, r.partition.number, r_end
                    ),
                ));
            }
            if p.offset + p.len <= r_end {
                continue;
            }
        }
        reach = Some(l);
    }
}

/// Hand back each of `listed`'s partitions, every one that runs past the region's end clipped
/// there, with an anomaly saying so.
fn clipped<R>(disk: &Disk<R>, listed: Vec<Listed>, anomalies: &mut Vec<Anomaly>) -> Vec<Partition> {
    let end = disk.end();
    listed
        .into_iter()
        .map(
            |Listed {
                 mut partition,
                 entry_at,
             }| {
                let p_end = partition.offset + partition.len;
                if p_end > end {
                    anomalies.push(Anomaly::new(
                        AnomalyKind::PastEnd,
                        entry_at,
                        format!(
                            "partition {} runs to byte {}, past the source's end at byte {}",
                            partition.number, p_end, end
                        ),
                    ));
                    partition.len = end.saturating_sub(partition.offset);
                }
                partition
            },
        )
        .collect()
}

// Reached from detection's tests too, which locate the disks these build.
#[cfg(test)]
pub(crate) mod tests {
    use std::io::Cursor;

    use super::*;
    use crate::bytes::get_u32;
    use crate::crc32::crc32;

    /// Each anomaly's kind, in the order the table met them.
    pub(crate) fn kinds(table: &Table) -> Vec<AnomalyKind> {
        table.anomalies.iter().map(|a| a.kind).collect()
    }

    /// Each partition's number, and its offset and length in 512-byte sectors.
    pub(crate) fn numbers(table: &Table) -> Vec<(u32, u64, u64)> {
        table
            .partitions
            .iter()
            .map(|p| (p.number, p.offset / 512, p.len / 512))
            .collect()
    }

    // Disks for the tests, laid out from the documented structures.

    #[test]
    fn a_source_with_no_table_is_none() {
        assert_eq!(
            locate(Cursor::new(vec![0u8; 1 << 20])),
            Err(LocateError::NoTable)
        );
        assert_eq!(locate(Cursor::new(Vec::new())), Err(LocateError::NoTable));
        assert_eq!(
            locate(Cursor::new(vec![0u8; 100])),
            Err(LocateError::NoTable)
        );
    }

    #[test]
    fn a_table_in_a_region_counts_from_the_region_and_offsets_are_the_sources() {
        let inner = mbr_disk(4 << 20, &[(1, 0x83, 2048, 4096)]);
        let base = 3 << 20;
        let mut outer = vec![0xA5u8; base as usize];
        outer.extend_from_slice(&inner);
        outer.extend_from_slice(&[0x5A; 1 << 20]);
        let options = DetectOptions::new().base(base).len(inner.len() as u64);
        let table = locate_with(Cursor::new(&outer), &options).expect("an MBR");
        assert_eq!(table.scheme, Scheme::Mbr);
        assert_eq!(table.partitions[0].offset, base + 2048 * 512);
        assert_eq!(table.partitions[0].len, 4096 * 512);
        assert!(table.anomalies.is_empty(), "{:?}", table.anomalies);
    }

    #[test]
    fn a_region_ends_where_it_is_named_to() {
        // The record reaches past the 2 MiB region the caller names, into bytes the source has.
        let disk = mbr_disk(4 << 20, &[(1, 0x83, 2048, 4096)]);
        let options = DetectOptions::new().len(2 << 20);
        let table = locate_with(Cursor::new(&disk), &options).expect("an MBR");
        assert_eq!(table.partitions[0].len, (2 << 20) - 2048 * 512);
        assert_eq!(table.anomalies.len(), 1);
        assert_eq!(table.anomalies[0].kind, AnomalyKind::PastEnd);
        assert_eq!(table.anomalies[0].offset, 446);
    }

    /// A source of a mebibyte whose every read fails.
    pub(crate) struct Failing;

    impl Read for Failing {
        fn read(&mut self, _: &mut [u8]) -> std::io::Result<usize> {
            Err(std::io::Error::other("the disk went away"))
        }
    }

    impl Seek for Failing {
        fn seek(&mut self, _: SeekFrom) -> std::io::Result<u64> {
            Ok(1 << 20)
        }
    }

    #[test]
    fn a_source_that_fails_is_an_io_error() {
        assert!(matches!(
            locate(Failing),
            Err(LocateError::Io {
                kind: std::io::ErrorKind::Other,
                ..
            })
        ));
    }

    /// A hybrid installer image's two tables: an APM, with an MBR's records at 446 in its block
    /// 0.
    pub(crate) fn apm_beside_mbr() -> Vec<u8> {
        let mut disk = apm_disk(4 << 20, &[(b"Apple_HFS", b"disk", 2048, 2048)]);
        let mbr = mbr_disk(512, &[(1, 0x83, 2048, 2048)]);
        disk[440..512].copy_from_slice(&mbr[440..512]);
        disk
    }

    #[test]
    fn an_apm_beside_an_mbr_is_two_claims() {
        let disk = apm_beside_mbr();
        let Err(LocateError::Ambiguous { tables }) = locate(Cursor::new(&disk)) else {
            panic!("two claims")
        };
        let schemes: Vec<_> = tables.iter().map(|t| t.scheme).collect();
        assert_eq!(schemes, [Scheme::Mbr, Scheme::Apm]);
        let message = LocateError::Ambiguous { tables }.to_string();
        assert!(
            message.starts_with(
                "mbr and apm each claim this disk; mbr at 512 bytes a block: \
                                 1 at 1048576 for 1048576 bytes; apm"
            ),
            "{message}"
        );
    }

    #[test]
    fn a_refusal_beside_a_table_is_an_anomaly_of_the_table() {
        // A map in the earlier format behind an MBR's block 0.
        let mut disk = mbr_disk(4 << 20, &[(1, 0x83, 2048, 2048)]);
        disk[0..2].copy_from_slice(b"ER");
        disk[2..4].copy_from_slice(&512u16.to_be_bytes());
        disk[512..514].copy_from_slice(b"TS");
        let table = locate(Cursor::new(&disk)).expect("the MBR");
        assert_eq!(table.scheme, Scheme::Mbr);
        assert_eq!(table.anomalies.len(), 1);
        assert_eq!(table.anomalies[0].kind, AnomalyKind::UnreadTable);
        assert_eq!(table.anomalies[0].severity, Severity::Structural);
        assert!(table.anomalies[0].detail.starts_with("unsupported apm"));
    }

    #[test]
    fn a_partition_is_found_by_its_number() {
        let disk = mbr_disk(4 << 20, &[(1, 0x83, 2048, 2048), (3, 0x0C, 4096, 2048)]);
        let table = locate(Cursor::new(&disk)).expect("an MBR");
        assert_eq!(table.partition(3).map(|p| p.offset), Some(4096 * 512));
        assert_eq!(table.partition(2), None);
    }

    #[test]
    fn a_table_renders_its_first_sixteen_partitions_and_counts_the_rest() {
        let table = |count: u32| Table {
            scheme: Scheme::Gpt,
            block_size: 4096,
            disk: DiskId::Mbr(0),
            partitions: (1..=count)
                .map(|number| Partition {
                    number,
                    offset: u64::from(number) << 20,
                    len: 4096,
                    entry: Entry::Mbr {
                        system_id: 0x83,
                        bootable: false,
                        role: Role::Primary,
                    },
                })
                .collect(),
            anomalies: Vec::new(),
        };
        assert_eq!(
            table(0).to_string(),
            "gpt at 4096 bytes a block: no partitions"
        );
        assert_eq!(
            table(2).to_string(),
            "gpt at 4096 bytes a block: 1 at 1048576 for 4096 bytes, 2 at 2097152 for 4096 bytes"
        );
        let sixteen = table(16).to_string();
        assert!(
            sixteen.ends_with(", 16 at 16777216 for 4096 bytes"),
            "{sixteen}"
        );
        let eighteen = table(18).to_string();
        assert_eq!(eighteen, format!("{sixteen}, and 2 more"));
    }

    #[test]
    fn every_anomaly_kind_has_a_word_of_its_own() {
        let kinds = [
            AnomalyKind::PrimaryHeader,
            AnomalyKind::BackupHeader,
            AnomalyKind::BackupPlacement,
            AnomalyKind::HeadersDisagree,
            AnomalyKind::SectorZero,
            AnomalyKind::ProtectiveMbr,
            AnomalyKind::HybridMbr,
            AnomalyKind::StaleGpt,
            AnomalyKind::OutOfRange,
            AnomalyKind::Overlap,
            AnomalyKind::PastEnd,
            AnomalyKind::Chain,
            AnomalyKind::SecondExtended,
            AnomalyKind::MapCount,
            AnomalyKind::MapEnd,
            AnomalyKind::UnreadTable,
            AnomalyKind::ChainLayout,
            AnomalyKind::Untyped,
            AnomalyKind::OverTable,
            AnomalyKind::ResidualEntry,
            AnomalyKind::DuplicateGuid,
            AnomalyKind::ReservedBytes,
        ];
        let words: std::collections::BTreeSet<&str> = kinds.iter().map(|k| k.as_str()).collect();
        assert_eq!(words.len(), kinds.len(), "{words:?}");
        for word in words {
            assert!(
                word.bytes().all(|b| b.is_ascii_lowercase() || b == b' '),
                "{word}"
            );
        }
        let anomaly = Anomaly::new(AnomalyKind::BackupPlacement, 4096, "the detail".to_string());
        assert_eq!(
            anomaly.to_string(),
            "backup placement (conformance) at byte 4096: the detail"
        );
        // The partitions it lists follow, as a table's do.
        let mut listing = anomaly;
        listing.partitions = locate(Cursor::new(mbr_disk(4 << 20, &[(2, 0x83, 2048, 2048)])))
            .expect("an MBR")
            .partitions;
        assert!(
            listing
                .to_string()
                .ends_with(": the detail: 2 at 1048576 for 1048576 bytes"),
            "{listing}"
        );
    }

    #[test]
    fn overlapping_partitions_are_each_reported_once() {
        let disk = mbr_disk(
            4 << 20,
            &[
                (1, 0x83, 2048, 4096),
                (2, 0x83, 4096, 1024),
                (3, 0x83, 5000, 1024),
                (4, 0x83, 6144, 1024),
            ],
        );
        let table = locate(Cursor::new(&disk)).expect("an MBR");
        let overlapping: Vec<_> = table
            .anomalies
            .iter()
            .filter(|a| a.kind == AnomalyKind::Overlap)
            .map(|a| a.offset)
            .collect();
        // Records 2 and 3 begin inside record 1; record 4 begins where record 1 ends.
        assert_eq!(overlapping, [446 + 16, 446 + 32]);
    }

    /// A disk of `size` bytes whose sector 0 is an MBR holding `records`, each `(slot, type,
    /// start, sectors)`.
    pub(crate) fn mbr_disk(size: usize, records: &[(usize, u8, u32, u32)]) -> Vec<u8> {
        let mut disk = vec![0u8; size];
        disk[440..444].copy_from_slice(&0x5054_A0EEu32.to_le_bytes());
        for &(slot, system_id, start, sectors) in records {
            put_record(&mut disk[..512], slot, 0, system_id, start, sectors);
        }
        disk[510] = 0x55;
        disk[511] = 0xAA;
        disk
    }

    /// Write an MBR record into slot `slot` (1 to 4) of `sector`.
    pub(crate) fn put_record(
        sector: &mut [u8],
        slot: usize,
        boot: u8,
        system_id: u8,
        start: u32,
        sectors: u32,
    ) {
        let at = 446 + 16 * (slot - 1);
        sector[at] = boot;
        sector[at + 4] = system_id;
        sector[at + 8..at + 12].copy_from_slice(&start.to_le_bytes());
        sector[at + 12..at + 16].copy_from_slice(&sectors.to_le_bytes());
    }

    /// One GPT partition entry: `(index from 1, first LBA, last LBA, name)`, typed as a Linux
    /// filesystem.
    pub(crate) type GptEntry<'a> = (u32, u64, u64, &'a str);

    /// The Linux filesystem type GUID, as a GPT stores it.
    pub(crate) const LINUX: [u8; 16] = [
        0xAF, 0x3D, 0xC6, 0x0F, 0x83, 0x84, 0x72, 0x47, 0x8E, 0x79, 0x3D, 0x69, 0xD8, 0x47, 0x7D,
        0xE4,
    ];

    /// The layout of a GPT disk to build.
    pub(crate) struct Gpt<'a> {
        pub(crate) block: usize,
        pub(crate) size: usize,
        pub(crate) entries: u32,
        pub(crate) entry_size: u32,
        pub(crate) used: &'a [GptEntry<'a>],
    }

    impl<'a> Gpt<'a> {
        /// A disk of `size` bytes at `block` bytes a block, with 128 entries of 128 bytes.
        pub(crate) fn new(block: usize, size: usize, used: &'a [GptEntry<'a>]) -> Self {
            Self {
                block,
                size,
                entries: 128,
                entry_size: 128,
                used,
            }
        }

        /// The disk, as the specification lays it out: a protective MBR, the primary header at
        /// LBA 1 and its array from LBA 2, and the backup array and header at the end.
        pub(crate) fn build(&self) -> Vec<u8> {
            let block = self.block as u64;
            let blocks = (self.size / self.block) as u64;
            let mut disk = vec![0u8; self.size];
            let protective = u32::try_from(blocks - 1).unwrap_or(u32::MAX);
            put_record(&mut disk[..512], 1, 0, 0xEE, 1, protective);
            disk[510] = 0x55;
            disk[511] = 0xAA;

            let array_bytes = (self.entries * self.entry_size) as usize;
            let array_blocks = array_bytes.div_ceil(self.block) as u64;
            let mut array = vec![0u8; array_bytes];
            for &(index, first, last, name) in self.used {
                let at = (index as usize - 1) * self.entry_size as usize;
                let e = &mut array[at..at + 128];
                e[..16].copy_from_slice(&LINUX);
                e[16..32].copy_from_slice(&[index as u8; 16]);
                e[32..40].copy_from_slice(&first.to_le_bytes());
                e[40..48].copy_from_slice(&last.to_le_bytes());
                for (i, unit) in name.encode_utf16().enumerate() {
                    e[56 + 2 * i..58 + 2 * i].copy_from_slice(&unit.to_le_bytes());
                }
            }
            let first_usable = 2 + array_blocks;
            let last_usable = blocks - 2 - array_blocks;
            let backup_array = blocks - 1 - array_blocks;
            let primary = self.header(1, blocks - 1, 2, first_usable, last_usable, &array);
            let backup = self.header(
                blocks - 1,
                1,
                backup_array,
                first_usable,
                last_usable,
                &array,
            );
            put(&mut disk, block, 1, &primary);
            put(&mut disk, block, 2, &array);
            put(&mut disk, block, backup_array, &array);
            put(&mut disk, block, blocks - 1, &backup);
            disk
        }

        fn header(
            &self,
            my_lba: u64,
            alternate: u64,
            entry_lba: u64,
            first_usable: u64,
            last_usable: u64,
            array: &[u8],
        ) -> Vec<u8> {
            let mut h = vec![0u8; 92];
            h[..8].copy_from_slice(b"EFI PART");
            h[8..12].copy_from_slice(&0x0001_0000u32.to_le_bytes());
            h[12..16].copy_from_slice(&92u32.to_le_bytes());
            h[24..32].copy_from_slice(&my_lba.to_le_bytes());
            h[32..40].copy_from_slice(&alternate.to_le_bytes());
            h[40..48].copy_from_slice(&first_usable.to_le_bytes());
            h[48..56].copy_from_slice(&last_usable.to_le_bytes());
            h[56..72].copy_from_slice(&[0xD1; 16]);
            h[72..80].copy_from_slice(&entry_lba.to_le_bytes());
            h[80..84].copy_from_slice(&self.entries.to_le_bytes());
            h[84..88].copy_from_slice(&self.entry_size.to_le_bytes());
            h[88..92].copy_from_slice(&(!crc32(!0, array)).to_le_bytes());
            seal(&mut h);
            h
        }
    }

    /// Write `bytes` at block `lba` of `block` bytes.
    pub(crate) fn put(disk: &mut [u8], block: u64, lba: u64, bytes: &[u8]) {
        let at = (lba * block) as usize;
        disk[at..at + bytes.len()].copy_from_slice(bytes);
    }

    /// Recompute the `HeaderCRC32` of the header that begins `header`.
    pub(crate) fn seal(header: &mut [u8]) {
        let size = get_u32(header, 12) as usize;
        header[16..20].copy_from_slice(&[0; 4]);
        let crc = !crc32(!0, &header[..size]);
        header[16..20].copy_from_slice(&crc.to_le_bytes());
    }

    /// A disk of `size` bytes holding an APM whose entries after the map's own are `parts`,
    /// each `(type, name, start, blocks)`, at 512 bytes a block.
    pub(crate) fn apm_disk(size: usize, parts: &[(&[u8], &[u8], u32, u32)]) -> Vec<u8> {
        apm_disk_at(512, size, parts)
    }

    /// [`apm_disk`] with blocks of `block` bytes: block 0 records them, each entry opens a
    /// block of its own, and starts and counts are in them, as macOS's tools lay out a map on a
    /// device of that block (observed).
    pub(crate) fn apm_disk_at(
        block: usize,
        size: usize,
        parts: &[(&[u8], &[u8], u32, u32)],
    ) -> Vec<u8> {
        let mut disk = vec![0u8; size];
        disk[0..2].copy_from_slice(b"ER");
        disk[2..4].copy_from_slice(&(block as u16).to_be_bytes());
        disk[4..8].copy_from_slice(&((size / block) as u32).to_be_bytes());
        let count = 1 + parts.len() as u32;
        let map: [(&[u8], &[u8], u32, u32); 1] = [(b"Apple_partition_map", b"Apple", 1, 63)];
        for (i, &(type_name, name, start, blocks)) in map.iter().chain(parts).enumerate() {
            let e = &mut disk[block * (i + 1)..block * (i + 1) + 512];
            e[0..2].copy_from_slice(b"PM");
            e[4..8].copy_from_slice(&count.to_be_bytes());
            e[8..12].copy_from_slice(&start.to_be_bytes());
            e[12..16].copy_from_slice(&blocks.to_be_bytes());
            e[16..16 + name.len()].copy_from_slice(name);
            e[48..48 + type_name.len()].copy_from_slice(type_name);
            e[84..88].copy_from_slice(&blocks.to_be_bytes());
            e[88..92].copy_from_slice(&0x33u32.to_be_bytes());
        }
        disk
    }
}
